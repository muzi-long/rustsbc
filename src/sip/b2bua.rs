use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rsipstack::dialog::DialogId;
use rsipstack::dialog::authenticate::Credential;
use rsipstack::dialog::dialog::{Dialog, DialogState, DialogStateReceiver, TerminatedReason};
use rsipstack::dialog::invitation::InviteOption;
use rsipstack::dialog::invite_dialog::InviteDialog;
use rsipstack::sip::prelude::HeadersExt;
use rsipstack::sip::{Header, Method, StatusCode, Uri};
use rsipstack::transaction::transaction::Transaction;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::config::{MediaMode, RuntimeConfig};
use crate::media::rtp::MediaBridge;
use crate::media::sdp;
use crate::sip::RealmRuntime;
use crate::sip::router::{ResolvedCandidate, RoutePlan, RoutingEngine};
use crate::state::{ActiveCallRecord, AppState};
use crate::storage::NewCdr;

const RTP_WATCHDOG_SECS: u64 = 120;

pub struct B2buaContext {
    pub state: Arc<AppState>,
    pub router: Arc<RoutingEngine>,
    pub realms: Arc<std::collections::HashMap<String, Arc<RealmRuntime>>>,
}

pub async fn handle_inbound_invite(
    ctx: Arc<B2buaContext>,
    inbound_realm: Arc<RealmRuntime>,
    cfg: Arc<RuntimeConfig>,
    src_ip: Option<IpAddr>,
    mut tx: Transaction,
) {
    let caller = tx
        .original
        .from_header()
        .ok()
        .and_then(|h| h.uri().ok())
        .and_then(|u| u.user().map(ToString::to_string))
        .unwrap_or_else(|| "anonymous".to_string());
    let callee = tx
        .original
        .uri
        .user()
        .map(ToString::to_string)
        .unwrap_or_default();
    let call_id_a = tx
        .original
        .call_id_header()
        .map(|c| c.value().to_string())
        .unwrap_or_else(|_| Uuid::new_v4().to_string());

    let plan = ctx
        .router
        .resolve(&cfg, &inbound_realm.name, src_ip, &caller, &callee);

    let candidates = match plan {
        RoutePlan::Candidates(list) if !list.is_empty() => list,
        RoutePlan::Registrar {
            route_name,
            media_mode,
        } => {
            let bindings = ctx.state.locations.lookup(&callee);
            if bindings.is_empty() {
                info!(%call_id_a, %caller, %callee, "callee not registered -> 404");
                tokio::spawn(async move {
                    tx.reply(StatusCode::NotFound).await.ok();
                });
                return;
            }
            bindings
                .into_iter()
                .map(|b| ResolvedCandidate {
                    route_name: route_name.clone(),
                    peer_name: format!("reg:{}", b.username),
                    outbound_realm: b.realm,
                    target: b.target_addr.to_string(),
                    media_mode,
                    failover_on_5xx: true,
                    auth_username: None,
                    auth_password: None,
                })
                .collect()
        }
        RoutePlan::Webhook { .. } => {
            info!(%call_id_a, %caller, %callee, "webhook routing not enabled yet -> 501");
            tokio::spawn(async move {
                tx.reply(StatusCode::NotImplemented).await.ok();
            });
            return;
        }
        _ => {
            info!(
                %call_id_a,
                realm = %inbound_realm.name,
                %caller,
                %callee,
                "no route matched -> 404"
            );
            tokio::spawn(async move {
                tx.reply(StatusCode::NotFound).await.ok();
            });
            return;
        }
    };

    let raw_offer_a = String::from_utf8_lossy(&tx.original.body).to_string();
    let parsed_offer_a = if raw_offer_a.trim().is_empty() {
        None
    } else {
        match sdp::parse_sdp(&raw_offer_a) {
            Ok(p) => Some(p),
            Err(e) => {
                warn!(%call_id_a, error = %e, "invalid inbound SDP -> 488");
                tokio::spawn(async move {
                    tx.reply(StatusCode::NotAcceptableHere).await.ok();
                });
                return;
            }
        }
    };

    // 为当前呼叫创建独立的 Leg A 状态通道
    let (leg_a_tx, leg_a_rx) = inbound_realm.dialog_layer.new_dialog_state_channel();
    let leg_a = match inbound_realm
        .dialog_layer
        .get_or_create_server_invite(&tx, leg_a_tx, None, None)
    {
        Ok(d) => d,
        Err(e) => {
            warn!(%call_id_a, error = %e, "failed to create leg A server dialog");
            tokio::spawn(async move {
                tx.reply(StatusCode::ServerInternalError).await.ok();
            });
            return;
        }
    };

    // 驱动 A 腿 UAS 事务（100 Trying / CANCEL / ACK）
    {
        let mut d = leg_a.clone();
        tokio::spawn(async move {
            if let Err(e) = d.handle(&mut tx).await {
                debug!(error = %e, "leg A invite transaction finished");
            }
        });
    }

    let session_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();
    let hangup_token = CancellationToken::new();

    let first = &candidates[0];
    ctx.state.register_call(ActiveCallRecord {
        id: session_id.clone(),
        call_id: call_id_a.clone(),
        caller: caller.clone(),
        callee: callee.clone(),
        inbound_realm: inbound_realm.name.clone(),
        outbound_realm: first.outbound_realm.clone(),
        peer: first.peer_name.clone(),
        state: "ringing".to_string(),
        media_mode: match first.media_mode {
            MediaMode::Anchor => "anchor".to_string(),
            MediaMode::Bypass => "bypass".to_string(),
        },
        started_at,
        answered_at: None,
        bridge: None,
        hangup: hangup_token.clone(),
    });

    info!(
        %session_id,
        %call_id_a,
        inbound_realm = %inbound_realm.name,
        %caller,
        %callee,
        candidates = candidates.len(),
        "b2bua call started"
    );

    tokio::spawn(async move {
        let outcome = run_b2bua_session(
            ctx.clone(),
            session_id.clone(),
            inbound_realm.clone(),
            leg_a.clone(),
            leg_a_rx,
            caller.clone(),
            callee.clone(),
            raw_offer_a,
            parsed_offer_a,
            candidates,
            hangup_token,
        )
        .await;

        inbound_realm.dialog_layer.remove_dialog(&leg_a.id());
        ctx.state.unregister_call(&session_id);

        let ended_at = Utc::now();
        let duration_secs = outcome
            .answered_at
            .map(|ans| (ended_at - ans).num_seconds().max(0))
            .unwrap_or(0);

        let cdr = NewCdr {
            call_id: call_id_a,
            caller,
            callee,
            inbound_realm: inbound_realm.name.clone(),
            outbound_realm: outcome.outbound_realm,
            started_at: started_at.to_rfc3339(),
            answered_at: outcome.answered_at.map(|t| t.to_rfc3339()),
            ended_at: ended_at.to_rfc3339(),
            duration_secs,
            hangup_cause: outcome.hangup_cause,
        };
        if let Err(e) = ctx.state.storage.insert_cdr(&cdr) {
            warn!(%session_id, error = %e, "failed to persist CDR");
        }
    });
}

struct SessionOutcome {
    outbound_realm: String,
    answered_at: Option<chrono::DateTime<Utc>>,
    hangup_cause: String,
}

#[allow(clippy::too_many_arguments)]
async fn run_b2bua_session(
    ctx: Arc<B2buaContext>,
    session_id: String,
    inbound_realm: Arc<RealmRuntime>,
    leg_a: InviteDialog,
    mut leg_a_rx: DialogStateReceiver,
    caller: String,
    callee: String,
    raw_offer_a: String,
    parsed_offer_a: Option<sdp::ParsedSdp>,
    candidates: Vec<ResolvedCandidate>,
    hangup_token: CancellationToken,
) -> SessionOutcome {
    let mut last_realm = candidates[0].outbound_realm.clone();
    let mut last_status = StatusCode::ServiceUnavailable;

    for (idx, cand) in candidates.iter().enumerate() {
        last_realm = cand.outbound_realm.clone();
        let Some(outbound_realm) = ctx.realms.get(&cand.outbound_realm).cloned() else {
            warn!(%session_id, realm = %cand.outbound_realm, "outbound realm not running");
            continue;
        };

        // 1. 准备媒体桥（Anchor 模式分配双腿 UDP 端口并重写 B 腿 Offer SDP）
        let (bridge, b_offer_sdp) = match (&parsed_offer_a, cand.media_mode) {
            (Some(parsed_a), MediaMode::Anchor) => {
                match MediaBridge::start(
                    &inbound_realm.ports,
                    &outbound_realm.ports,
                    parsed_a.remote_rtp,
                    parsed_a.remote_rtcp,
                )
                .await
                {
                    Ok(br) => {
                        let (b_rtp, b_rtcp) = br.leg_b_ports();
                        match sdp::rewrite_sdp(
                            &raw_offer_a,
                            outbound_realm.rtp_advertise_ip,
                            b_rtp,
                            Some(b_rtcp),
                        ) {
                            Ok(rewritten) => (Some(Arc::new(br)), Some(rewritten)),
                            Err(e) => {
                                warn!(%session_id, error = %e, "rewrite B-leg offer SDP failed");
                                br.stop();
                                continue;
                            }
                        }
                    }
                    Err(e) => {
                        warn!(%session_id, error = %e, "failed to allocate media bridge");
                        continue;
                    }
                }
            }
            (Some(_), MediaMode::Bypass) => (None, Some(raw_offer_a.clone())),
            (None, _) => (None, None),
        };

        // 2. 发起 B 腿 INVITE（独立 Call-ID / Tag / Contact，彻底隐藏 A 腿拓扑）
        let from_host = outbound_realm.sip_advertise.to_string();
        let caller_uri = match Uri::try_from(format!("sip:{caller}@{from_host}").as_str()) {
            Ok(u) => u,
            Err(e) => {
                warn!(%session_id, error = %e, "invalid caller URI");
                continue;
            }
        };
        let callee_uri = match Uri::try_from(format!("sip:{callee}@{}", cand.target).as_str()) {
            Ok(u) => u,
            Err(e) => {
                warn!(%session_id, error = %e, target = %cand.target, "invalid callee URI");
                continue;
            }
        };
        let contact_uri = match Uri::try_from(format!("sip:rustsbc@{from_host}").as_str()) {
            Ok(u) => u,
            Err(_) => caller_uri.clone(),
        };

        let credential = match (&cand.auth_username, &cand.auth_password) {
            (Some(u), Some(p)) if !u.is_empty() => Some(Credential {
                username: u.clone(),
                password: p.clone(),
                realm: None,
                auth_username: None,
            }),
            _ => None,
        };

        let invite_opt = InviteOption {
            caller: caller_uri,
            callee: callee_uri,
            contact: contact_uri,
            content_type: b_offer_sdp.as_ref().map(|_| "application/sdp".to_string()),
            offer: b_offer_sdp.as_ref().map(|s| s.as_bytes().to_vec()),
            credential,
            ..Default::default()
        };

        ctx.state.traces.record(
            "out",
            &outbound_realm.name,
            &session_id,
            "INVITE",
            &caller,
            &callee,
            &cand.target,
            b_offer_sdp.clone().unwrap_or_default(),
        );

        let (leg_b_tx, mut leg_b_rx) = outbound_realm.dialog_layer.new_dialog_state_channel();
        let dl_b = outbound_realm.dialog_layer.clone();
        let invite_fut = tokio::spawn(async move { dl_b.do_invite(invite_opt, leg_b_tx).await });
        tokio::pin!(invite_fut);

        let mut leg_b_id: Option<DialogId> = None;
        let mut caller_cancelled = false;
        let mut admin_aborted = false;

        let invite_result = loop {
            tokio::select! {
                res = &mut invite_fut => {
                    break Some(res);
                }
                _ = hangup_token.cancelled() => {
                    admin_aborted = true;
                    break None;
                }
                st_a = leg_a_rx.recv() => {
                    if let Some(DialogState::Terminated(_, _)) = st_a {
                        caller_cancelled = true;
                        break None;
                    }
                }
                st_b = leg_b_rx.recv() => {
                    if let Some(state) = st_b {
                        match state {
                            DialogState::Calling(id) | DialogState::Trying(id) => {
                                leg_b_id = Some(id);
                            }
                            DialogState::Early(id, resp) => {
                                leg_b_id = Some(id);
                                forward_early_media(
                                    &leg_a,
                                    &inbound_realm,
                                    bridge.as_ref(),
                                    &resp,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        };

        // 如果在呼叫建立期间主叫 CANCEL 或管理员强拆，取消 B 腿并处理 200 OK 竞态
        if caller_cancelled || admin_aborted {
            if let Some(bid) = &leg_b_id
                && let Some(Dialog::Invite(db)) = outbound_realm.dialog_layer.get_dialog(bid)
            {
                let _ = db.cancel().await;
            }
            if admin_aborted {
                let _ = leg_a.reject(Some(StatusCode::ServiceUnavailable), None);
            }
            // 等待极短时间处理可能已到达的 200 OK 竞态
            if let Ok(Ok(Ok((leg_b, Some(resp))))) =
                tokio::time::timeout(Duration::from_millis(500), invite_fut).await
            {
                if u16::from(resp.status_code) == 200 {
                    let _ = leg_b.bye().await;
                }
                outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
            } else if let Some(bid) = &leg_b_id {
                outbound_realm.dialog_layer.remove_dialog(bid);
            }
            if let Some(br) = bridge {
                br.stop();
            }
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: if caller_cancelled {
                    "caller_cancel".into()
                } else {
                    "admin_abort".into()
                },
            };
        }

        let Some(Ok(Ok((leg_b, Some(resp))))) = invite_result else {
            warn!(%session_id, peer = %cand.peer_name, "outbound INVITE transport/timeout error");
            if let Some(br) = bridge {
                br.stop();
            }
            if let Some(bid) = &leg_b_id {
                outbound_realm.dialog_layer.remove_dialog(bid);
            }
            let has_more = idx + 1 < candidates.len();
            if cand.failover_on_5xx && has_more {
                info!(%session_id, peer = %cand.peer_name, "failover to next peer");
                continue;
            }
            let _ = leg_a.reject(Some(StatusCode::ServiceUnavailable), None);
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: "upstream_error".into(),
            };
        };

        let code = u16::from(resp.status_code.clone());
        last_status = resp.status_code.clone();
        ctx.state.traces.record(
            "in",
            &outbound_realm.name,
            &session_id,
            &format!("{code} {}", resp.status_code),
            &caller,
            &callee,
            &cand.target,
            String::from_utf8_lossy(&resp.body).into_owned(),
        );

        if code != 200 {
            outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
            if let Some(br) = bridge {
                br.stop();
            }
            let should_failover =
                cand.failover_on_5xx && (code == 408 || (500..=599).contains(&code));
            if should_failover && idx + 1 < candidates.len() {
                info!(%session_id, peer = %cand.peer_name, code, "upstream rejected, failing over");
                continue;
            }
            let _ = leg_a.reject(Some(resp.status_code), None);
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: format!("upstream_{code}"),
            };
        }

        // 3. B 腿 200 OK：绑定远端媒体地址，重写 A 腿 200 SDP，进入通话态
        let raw_answer_b = String::from_utf8_lossy(&resp.body).to_string();
        let a_answer_sdp = if !raw_answer_b.trim().is_empty() {
            if let Some(br) = &bridge {
                if let Ok(parsed_b) = sdp::parse_sdp(&raw_answer_b) {
                    br.update_leg_b_remote(parsed_b.remote_rtp, parsed_b.remote_rtcp);
                }
                let (a_rtp, a_rtcp) = br.leg_a_ports();
                match sdp::rewrite_sdp(
                    &raw_answer_b,
                    inbound_realm.rtp_advertise_ip,
                    a_rtp,
                    Some(a_rtcp),
                ) {
                    Ok(rewritten) => Some(rewritten),
                    Err(e) => {
                        warn!(%session_id, error = %e, "rewrite A-leg answer SDP failed");
                        let _ = leg_b.bye().await;
                        let _ = leg_a.reject(Some(StatusCode::ServerInternalError), None);
                        br.stop();
                        outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
                        return SessionOutcome {
                            outbound_realm: last_realm,
                            answered_at: None,
                            hangup_cause: "sdp_rewrite_error".into(),
                        };
                    }
                }
            } else {
                Some(raw_answer_b.clone())
            }
        } else {
            None
        };

        let headers = a_answer_sdp
            .as_ref()
            .map(|_| vec![Header::ContentType("application/sdp".into())]);
        let body = a_answer_sdp.as_ref().map(|s| s.as_bytes().to_vec());
        if let Err(e) = leg_a.accept(headers, body) {
            warn!(%session_id, error = %e, "failed to send 200 OK to leg A");
            let _ = leg_b.bye().await;
            if let Some(br) = bridge {
                br.stop();
            }
            outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: "leg_a_accept_failed".into(),
            };
        }

        let answered_at = Utc::now();
        ctx.state.mark_call_answered(
            &session_id,
            &outbound_realm.name,
            &cand.peer_name,
            bridge.clone(),
        );
        info!(
            %session_id,
            peer = %cand.peer_name,
            inbound_realm = %inbound_realm.name,
            outbound_realm = %outbound_realm.name,
            "b2bua call answered"
        );

        // 4. 通话态事件循环（双向 BYE / re-INVITE / 管理员强拆 / RTP 静默超时）
        let cause = run_in_call_loop(
            &session_id,
            &leg_a,
            &mut leg_a_rx,
            &leg_b,
            &mut leg_b_rx,
            a_answer_sdp.as_deref(),
            b_offer_sdp.as_deref(),
            bridge.as_ref(),
            &hangup_token,
        )
        .await;

        if let Some(br) = bridge {
            let st = br.stats();
            info!(
                %session_id,
                cause = %cause,
                leg_a_rx = st.leg_a_rx_packets,
                leg_b_rx = st.leg_b_rx_packets,
                "b2bua call ended"
            );
            br.stop();
        }
        outbound_realm.dialog_layer.remove_dialog(&leg_b.id());

        return SessionOutcome {
            outbound_realm: last_realm,
            answered_at: Some(answered_at),
            hangup_cause: cause,
        };
    }

    let _ = leg_a.reject(Some(last_status), None);
    SessionOutcome {
        outbound_realm: last_realm,
        answered_at: None,
        hangup_cause: "all_candidates_failed".into(),
    }
}

fn forward_early_media(
    leg_a: &InviteDialog,
    inbound_realm: &RealmRuntime,
    bridge: Option<&Arc<MediaBridge>>,
    resp: &rsipstack::sip::Response,
) {
    let raw = String::from_utf8_lossy(&resp.body);
    if !raw.trim().is_empty() {
        let rewritten = if let Some(br) = bridge {
            if let Ok(parsed_b) = sdp::parse_sdp(&raw) {
                br.update_leg_b_remote(parsed_b.remote_rtp, parsed_b.remote_rtcp);
            }
            let (a_rtp, a_rtcp) = br.leg_a_ports();
            sdp::rewrite_sdp(&raw, inbound_realm.rtp_advertise_ip, a_rtp, Some(a_rtcp)).ok()
        } else {
            Some(raw.into_owned())
        };
        if let Some(sdp_body) = rewritten {
            let _ = leg_a.ringing(
                Some(vec![Header::ContentType("application/sdp".into())]),
                Some(sdp_body.into_bytes()),
            );
            return;
        }
    }
    let _ = leg_a.ringing(None, None);
}

#[allow(clippy::too_many_arguments)]
async fn run_in_call_loop(
    session_id: &str,
    leg_a: &InviteDialog,
    leg_a_rx: &mut DialogStateReceiver,
    leg_b: &InviteDialog,
    leg_b_rx: &mut DialogStateReceiver,
    leg_a_sdp: Option<&str>,
    leg_b_sdp: Option<&str>,
    bridge: Option<&Arc<MediaBridge>>,
    hangup_token: &CancellationToken,
) -> String {
    let mut watchdog = tokio::time::interval(Duration::from_secs(5));
    watchdog.tick().await;

    loop {
        tokio::select! {
            _ = hangup_token.cancelled() => {
                info!(%session_id, "admin or shutdown hangup requested");
                let _ = tokio::join!(leg_a.bye(), leg_b.bye());
                return "admin_hangup".to_string();
            }
            _ = watchdog.tick(), if bridge.is_some() => {
                if let Some(br) = bridge
                    && br.idle_duration() >= Duration::from_secs(RTP_WATCHDOG_SECS)
                {
                    warn!(%session_id, "RTP inactivity timeout -> sending BYE to both legs");
                    let _ = tokio::join!(leg_a.bye(), leg_b.bye());
                    return "rtp_timeout".to_string();
                }
            }
            st_a = leg_a_rx.recv() => {
                match st_a {
                    Some(DialogState::Terminated(_, reason)) => {
                        let _ = leg_b.bye().await;
                        return reason_label("leg_a", reason);
                    }
                    Some(DialogState::Updated(_, req, handle)) => {
                        handle_in_dialog_update(req, handle, leg_a_sdp, bridge, true).await;
                    }
                    Some(DialogState::Options(_, _, h))
                    | Some(DialogState::Info(_, _, h))
                    | Some(DialogState::Notify(_, _, h))
                    | Some(DialogState::Message(_, _, h)) => {
                        let _ = h.reply(StatusCode::OK).await;
                    }
                    None => {
                        let _ = leg_b.bye().await;
                        return "leg_a_closed".to_string();
                    }
                    _ => {}
                }
            }
            st_b = leg_b_rx.recv() => {
                match st_b {
                    Some(DialogState::Terminated(_, reason)) => {
                        let _ = leg_a.bye().await;
                        return reason_label("leg_b", reason);
                    }
                    Some(DialogState::Updated(_, req, handle)) => {
                        handle_in_dialog_update(req, handle, leg_b_sdp, bridge, false).await;
                    }
                    Some(DialogState::Options(_, _, h))
                    | Some(DialogState::Info(_, _, h))
                    | Some(DialogState::Notify(_, _, h))
                    | Some(DialogState::Message(_, _, h)) => {
                        let _ = h.reply(StatusCode::OK).await;
                    }
                    None => {
                        let _ = leg_a.bye().await;
                        return "leg_b_closed".to_string();
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn handle_in_dialog_update(
    req: rsipstack::sip::Request,
    handle: rsipstack::dialog::dialog::TransactionHandle,
    current_sdp: Option<&str>,
    bridge: Option<&Arc<MediaBridge>>,
    is_leg_a: bool,
) {
    if let Ok(body) = std::str::from_utf8(&req.body)
        && !body.trim().is_empty()
        && let Ok(parsed) = sdp::parse_sdp(body)
        && let Some(br) = bridge
    {
        if is_leg_a {
            br.update_leg_a_remote(parsed.remote_rtp, parsed.remote_rtcp);
        } else {
            br.update_leg_b_remote(parsed.remote_rtp, parsed.remote_rtcp);
        }
    }
    let with_sdp = !req.body.is_empty() || req.method == Method::Invite;
    match (with_sdp, current_sdp) {
        (true, Some(sdp)) => {
            let _ = handle
                .respond(
                    StatusCode::OK,
                    Some(vec![Header::ContentType("application/sdp".into())]),
                    Some(sdp.as_bytes().to_vec()),
                )
                .await;
        }
        _ => {
            let _ = handle.reply(StatusCode::OK).await;
        }
    }
}

fn reason_label(side: &str, reason: TerminatedReason) -> String {
    match reason {
        TerminatedReason::UacBye | TerminatedReason::UasBye => format!("{side}_bye"),
        TerminatedReason::UacCancel => format!("{side}_cancel"),
        TerminatedReason::Timeout => format!("{side}_timeout"),
        _ => format!("{side}_terminated"),
    }
}
