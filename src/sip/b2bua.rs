use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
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

use crate::config::{HeaderAction, HeaderRule, MediaMode, MediaProfile, RuntimeConfig};
use crate::media::rtp::MediaBridge;
use crate::media::sdp;
use crate::media::webrtc::{self, WebRtcBridge};
use crate::sip::RealmRuntime;
use crate::sip::router::{ResolvedCandidate, RoutePlan, RoutingEngine};
use crate::state::{ActiveCallRecord, ActiveMedia, AppState};
use crate::storage::NewCdr;
use crate::webhook;

const RTP_WATCHDOG_SECS: u64 = 120;

pub struct B2buaContext {
    pub state: Arc<AppState>,
    pub router: Arc<RoutingEngine>,
    pub realms: Arc<ArcSwap<std::collections::HashMap<String, Arc<RealmRuntime>>>>,
}

enum SessionMedia {
    Plain(Arc<MediaBridge>),
    InboundWebRtc {
        bridge: Arc<WebRtcBridge>,
        webrtc_answer_sdp: String,
    },
    OutboundWebRtc {
        bridge: Arc<WebRtcBridge>,
        plain_answer_sdp: String,
    },
    Bypass,
}

impl SessionMedia {
    fn to_active(&self) -> Option<ActiveMedia> {
        match self {
            Self::Plain(b) => Some(ActiveMedia::Plain(b.clone())),
            Self::InboundWebRtc { bridge, .. } | Self::OutboundWebRtc { bridge, .. } => {
                Some(ActiveMedia::WebRtc(bridge.clone()))
            }
            Self::Bypass => None,
        }
    }

    fn stop(&self) {
        match self {
            Self::Plain(b) => b.stop(),
            Self::InboundWebRtc { bridge, .. } | Self::OutboundWebRtc { bridge, .. } => {
                bridge.stop()
            }
            Self::Bypass => {}
        }
    }

    fn idle_duration(&self) -> Option<Duration> {
        match self {
            Self::Plain(b) => Some(b.idle_duration()),
            Self::InboundWebRtc { bridge, .. } | Self::OutboundWebRtc { bridge, .. } => {
                Some(bridge.idle_duration())
            }
            Self::Bypass => None,
        }
    }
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

    let plan = ctx.router.resolve(
        &cfg,
        Some(&ctx.state.peer_health),
        &inbound_realm.name,
        src_ip,
        &caller,
        &callee,
    );

    let candidates = match plan {
        RoutePlan::Candidates { candidates } if !candidates.is_empty() => candidates,
        RoutePlan::Registrar {
            route_name,
            media_mode,
            header_rules,
        } => {
            let bindings = ctx.state.locations.lookup(&callee);
            if bindings.is_empty() {
                info!(%call_id_a, %caller, %callee, "callee not registered -> 404");
                ctx.state.traces.record(
                    &call_id_a,
                    "A",
                    "out",
                    &inbound_realm.name,
                    &call_id_a,
                    "404 Not Found",
                    &caller,
                    &callee,
                    &src_ip.map(|i| i.to_string()).unwrap_or_default(),
                    "SIP/2.0 404 Not Found (callee not registered)\r\n".into(),
                );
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
                    transport: b.transport,
                    media_profile: MediaProfile::Rtp,
                    media_mode,
                    failover_on_5xx: true,
                    auth_username: None,
                    auth_password: None,
                    header_rules: header_rules.clone(),
                })
                .collect()
        }
        RoutePlan::Webhook {
            route_name,
            url,
            header_rules,
        } => {
            let Some(dyn_route) = webhook::resolve_dynamic_route(
                &url,
                &inbound_realm.name,
                &caller,
                &callee,
                src_ip.map(|ip| ip.to_string()),
            )
            .await
            else {
                info!(%call_id_a, %url, "webhook dynamic route unavailable -> 503");
                tokio::spawn(async move {
                    tx.reply(StatusCode::ServiceUnavailable).await.ok();
                });
                return;
            };
            vec![ResolvedCandidate {
                route_name,
                peer_name: format!("webhook:{}", dyn_route.target),
                outbound_realm: dyn_route.outbound_realm,
                target: dyn_route.target,
                transport: None,
                media_profile: MediaProfile::Rtp,
                media_mode: dyn_route.media_mode,
                failover_on_5xx: false,
                auth_username: dyn_route.auth_username,
                auth_password: dyn_route.auth_password,
                header_rules,
            }]
        }
        _ => {
            info!(
                %call_id_a,
                realm = %inbound_realm.name,
                %caller,
                %callee,
                "no route matched -> 404"
            );
            ctx.state.traces.record(
                &call_id_a,
                "A",
                "out",
                &inbound_realm.name,
                &call_id_a,
                "404 Not Found",
                &caller,
                &callee,
                &src_ip.map(|i| i.to_string()).unwrap_or_default(),
                "SIP/2.0 404 Not Found (no route matched)\r\n".into(),
            );
            tokio::spawn(async move {
                tx.reply(StatusCode::NotFound).await.ok();
            });
            return;
        }
    };

    let raw_offer_a = String::from_utf8_lossy(&tx.original.body).to_string();
    let inbound_is_webrtc = webrtc::is_webrtc_sdp(&raw_offer_a);
    let parsed_offer_a = if raw_offer_a.trim().is_empty() || inbound_is_webrtc {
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
        media_mode: if inbound_is_webrtc || first.media_profile == MediaProfile::Webrtc {
            "webrtc".to_string()
        } else {
            match first.media_mode {
                MediaMode::Anchor => "anchor".to_string(),
                MediaMode::Bypass => "bypass".to_string(),
            }
        },
        started_at,
        answered_at: None,
        media: None,
        hangup: hangup_token.clone(),
    });

    info!(
        %session_id,
        %call_id_a,
        inbound_realm = %inbound_realm.name,
        %caller,
        %callee,
        inbound_is_webrtc,
        candidates = candidates.len(),
        "b2bua call started"
    );

    tokio::spawn(async move {
        let outcome = run_b2bua_session(
            ctx.clone(),
            session_id.clone(),
            call_id_a.clone(),
            inbound_realm.clone(),
            leg_a.clone(),
            leg_a_rx,
            src_ip,
            caller.clone(),
            callee.clone(),
            raw_offer_a,
            inbound_is_webrtc,
            parsed_offer_a,
            candidates,
            cfg.hep_target.clone(),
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
    call_id_a: String,
    inbound_realm: Arc<RealmRuntime>,
    leg_a: InviteDialog,
    mut leg_a_rx: DialogStateReceiver,
    leg_a_src_ip: Option<IpAddr>,
    caller: String,
    callee: String,
    raw_offer_a: String,
    inbound_is_webrtc: bool,
    parsed_offer_a: Option<sdp::ParsedSdp>,
    candidates: Vec<ResolvedCandidate>,
    hep_target: Option<String>,
    hangup_token: CancellationToken,
) -> SessionOutcome {
    let mut last_realm = candidates[0].outbound_realm.clone();
    let mut last_status = StatusCode::ServiceUnavailable;
    let leg_a_peer = leg_a_src_ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "caller".into());
    let leg_a_adv_ip = inbound_realm.rtp_advertise_for(
        parsed_offer_a
            .as_ref()
            .and_then(|p| p.remote_rtp.map(|a| a.ip()))
            .or(leg_a_src_ip),
    );

    for (idx, cand) in candidates.iter().enumerate() {
        last_realm = cand.outbound_realm.clone();
        let realms_snap = ctx.realms.load();
        let Some(outbound_realm) = realms_snap.get(&cand.outbound_realm).cloned() else {
            warn!(%session_id, realm = %cand.outbound_realm, "outbound realm not running");
            continue;
        };
        let target_ip = cand.target.parse::<SocketAddr>().ok().map(|a| a.ip());
        let leg_b_adv_ip = outbound_realm.rtp_advertise_for(target_ip);

        // 1. 按媒体形态自动构建 Plain RTP 或 WebRTC <-> Plain RTP 媒体桥
        let (session_media, b_offer_sdp) = if inbound_is_webrtc {
            match WebRtcBridge::start_from_webrtc_offer(
                &inbound_realm.ports,
                &outbound_realm.ports,
                leg_a_adv_ip,
                leg_b_adv_ip,
                &raw_offer_a,
            )
            .await
            {
                Ok((br, webrtc_answer, plain_offer)) => (
                    SessionMedia::InboundWebRtc {
                        bridge: Arc::new(br),
                        webrtc_answer_sdp: webrtc_answer,
                    },
                    Some(plain_offer),
                ),
                Err(e) => {
                    warn!(%session_id, error = %e, "failed to start inbound WebRTC bridge");
                    continue;
                }
            }
        } else if cand.media_profile == MediaProfile::Webrtc {
            let initial_a = parsed_offer_a.as_ref().and_then(|p| p.remote_rtp);
            match WebRtcBridge::start_to_webrtc_offer(
                &outbound_realm.ports,
                &inbound_realm.ports,
                leg_b_adv_ip,
                leg_a_adv_ip,
                initial_a,
            )
            .await
            {
                Ok((br, webrtc_offer, plain_answer)) => (
                    SessionMedia::OutboundWebRtc {
                        bridge: Arc::new(br),
                        plain_answer_sdp: plain_answer,
                    },
                    Some(webrtc_offer),
                ),
                Err(e) => {
                    warn!(%session_id, error = %e, "failed to start outbound WebRTC bridge");
                    continue;
                }
            }
        } else {
            match (&parsed_offer_a, cand.media_mode) {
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
                            match sdp::rewrite_sdp(&raw_offer_a, leg_b_adv_ip, b_rtp, Some(b_rtcp))
                            {
                                Ok(rewritten) => {
                                    (SessionMedia::Plain(Arc::new(br)), Some(rewritten))
                                }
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
                (Some(_), MediaMode::Bypass) => (SessionMedia::Bypass, Some(raw_offer_a.clone())),
                (None, _) => (SessionMedia::Bypass, None),
            }
        };

        // 2. 构造 B 腿 INVITE（独立 Call-ID/Tag/Contact + 可选 401/407 凭据 + Header 改写规则）
        let from_host = outbound_realm.sip_advertise_for(target_ip).to_string();
        let caller_uri = match Uri::try_from(format!("sip:{caller}@{from_host}").as_str()) {
            Ok(u) => u,
            Err(e) => {
                warn!(%session_id, error = %e, "invalid caller URI");
                session_media.stop();
                continue;
            }
        };
        let callee_uri_str = match cand.transport.as_deref() {
            Some(tr) if !tr.is_empty() && !tr.eq_ignore_ascii_case("udp") => {
                format!("sip:{callee}@{};transport={tr}", cand.target)
            }
            _ => format!("sip:{callee}@{}", cand.target),
        };
        let callee_uri = match Uri::try_from(callee_uri_str.as_str()) {
            Ok(u) => u,
            Err(e) => {
                warn!(%session_id, error = %e, target = %cand.target, "invalid callee URI");
                session_media.stop();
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

        let extra_headers = build_extra_headers(&cand.header_rules);
        let call_id_b = format!("sbc-{}", Uuid::new_v4().simple());
        ctx.state.traces.bind_call_id(&call_id_b, &call_id_a);

        let invite_opt = InviteOption {
            caller: caller_uri,
            callee: callee_uri,
            contact: contact_uri,
            content_type: b_offer_sdp.as_ref().map(|_| "application/sdp".to_string()),
            offer: b_offer_sdp.as_ref().map(|s| s.as_bytes().to_vec()),
            headers: extra_headers,
            credential,
            call_id: Some(call_id_b.clone()),
            ..Default::default()
        };

        ctx.state.traces.record_with_hep(
            &call_id_a,
            "B",
            "out",
            &outbound_realm.name,
            &call_id_b,
            "INVITE",
            &caller,
            &callee,
            &cand.target,
            format!(
                "INVITE {callee_uri_str} SIP/2.0\r\nCall-ID: {call_id_b}\r\nFrom: sip:{caller}@{from_host}\r\nTo: {callee_uri_str}\r\n\r\n{}",
                b_offer_sdp.as_deref().unwrap_or("")
            ),
            hep_target.as_deref(),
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
                                let early_code = u16::from(resp.status_code.clone());
                                ctx.state.traces.record_with_hep(
                                    &call_id_a,
                                    "B",
                                    "in",
                                    &outbound_realm.name,
                                    &call_id_b,
                                    &format!("{early_code} {}", resp.status_code),
                                    &caller,
                                    &callee,
                                    &cand.target,
                                    resp.to_string(),
                                    hep_target.as_deref(),
                                );
                                forward_early_media(
                                    &leg_a,
                                    leg_a_adv_ip,
                                    &session_media,
                                    &resp,
                                );
                                ctx.state.traces.record(
                                    &call_id_a,
                                    "A",
                                    "out",
                                    &inbound_realm.name,
                                    &call_id_a,
                                    &format!("{early_code} Ringing"),
                                    &caller,
                                    &callee,
                                    &leg_a_peer,
                                    format!("SIP/2.0 {early_code} Ringing\r\n"),
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        };

        if caller_cancelled || admin_aborted {
            if let Some(bid) = &leg_b_id
                && let Some(Dialog::Invite(db)) = outbound_realm.dialog_layer.get_dialog(bid)
            {
                let _ = db.cancel().await;
            }
            if admin_aborted {
                let _ = leg_a.reject(Some(StatusCode::ServiceUnavailable), None);
            }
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
            session_media.stop();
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
            session_media.stop();
            if let Some(bid) = &leg_b_id {
                outbound_realm.dialog_layer.remove_dialog(bid);
            }
            if cand.failover_on_5xx && idx + 1 < candidates.len() {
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
        ctx.state.traces.record_with_hep(
            &call_id_a,
            "B",
            "in",
            &outbound_realm.name,
            &call_id_b,
            &format!("{code} {}", resp.status_code),
            &caller,
            &callee,
            &cand.target,
            resp.to_string(),
            hep_target.as_deref(),
        );

        if code != 200 {
            outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
            session_media.stop();
            let should_failover =
                cand.failover_on_5xx && (code == 408 || (500..=599).contains(&code));
            if should_failover && idx + 1 < candidates.len() {
                info!(%session_id, peer = %cand.peer_name, code, "upstream rejected, failing over");
                continue;
            }
            ctx.state.traces.record(
                &call_id_a,
                "A",
                "out",
                &inbound_realm.name,
                &call_id_a,
                &format!("{code} {}", resp.status_code),
                &caller,
                &callee,
                &leg_a_peer,
                format!("SIP/2.0 {code} {}\r\n", resp.status_code),
            );
            let _ = leg_a.reject(Some(resp.status_code), None);
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: format!("upstream_{code}"),
            };
        }

        // 3. B 腿 200 OK：绑定远端媒体地址并生成 A 腿 200 OK SDP
        let raw_answer_b = String::from_utf8_lossy(&resp.body).to_string();
        let a_answer_sdp = match &session_media {
            SessionMedia::Plain(br) if !raw_answer_b.trim().is_empty() => {
                if let Ok(parsed_b) = sdp::parse_sdp(&raw_answer_b) {
                    br.update_leg_b_remote(parsed_b.remote_rtp, parsed_b.remote_rtcp);
                }
                let (a_rtp, a_rtcp) = br.leg_a_ports();
                match sdp::rewrite_sdp(&raw_answer_b, leg_a_adv_ip, a_rtp, Some(a_rtcp)) {
                    Ok(rewritten) => Some(rewritten),
                    Err(e) => {
                        warn!(%session_id, error = %e, "rewrite A-leg answer SDP failed");
                        let _ = leg_b.bye().await;
                        let _ = leg_a.reject(Some(StatusCode::ServerInternalError), None);
                        session_media.stop();
                        outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
                        return SessionOutcome {
                            outbound_realm: last_realm,
                            answered_at: None,
                            hangup_cause: "sdp_rewrite_error".into(),
                        };
                    }
                }
            }
            SessionMedia::InboundWebRtc {
                bridge,
                webrtc_answer_sdp,
            } => {
                if let Ok(parsed_b) = sdp::parse_sdp(&raw_answer_b) {
                    bridge.update_plain_remote(parsed_b.remote_rtp);
                }
                Some(webrtc_answer_sdp.clone())
            }
            SessionMedia::OutboundWebRtc {
                bridge,
                plain_answer_sdp,
            } => {
                if !raw_answer_b.trim().is_empty() {
                    bridge.accept_webrtc_answer(raw_answer_b);
                }
                Some(plain_answer_sdp.clone())
            }
            SessionMedia::Bypass if !raw_answer_b.trim().is_empty() => Some(raw_answer_b),
            _ => None,
        };

        let headers = a_answer_sdp
            .as_ref()
            .map(|_| vec![Header::ContentType("application/sdp".into())]);
        let body = a_answer_sdp.as_ref().map(|s| s.as_bytes().to_vec());
        if let Err(e) = leg_a.accept(headers, body) {
            warn!(%session_id, error = %e, "failed to send 200 OK to leg A");
            let _ = leg_b.bye().await;
            session_media.stop();
            outbound_realm.dialog_layer.remove_dialog(&leg_b.id());
            return SessionOutcome {
                outbound_realm: last_realm,
                answered_at: None,
                hangup_cause: "leg_a_accept_failed".into(),
            };
        }
        ctx.state.traces.record_with_hep(
            &call_id_a,
            "A",
            "out",
            &inbound_realm.name,
            &call_id_a,
            "200 OK",
            &caller,
            &callee,
            &leg_a_peer,
            format!(
                "SIP/2.0 200 OK\r\nCall-ID: {call_id_a}\r\nContent-Type: application/sdp\r\n\r\n{}",
                a_answer_sdp.as_deref().unwrap_or("")
            ),
            hep_target.as_deref(),
        );

        let answered_at = Utc::now();
        ctx.state.mark_call_answered(
            &session_id,
            &outbound_realm.name,
            &cand.peer_name,
            session_media.to_active(),
        );
        info!(
            %session_id,
            peer = %cand.peer_name,
            inbound_realm = %inbound_realm.name,
            outbound_realm = %outbound_realm.name,
            "b2bua call answered"
        );

        let cause = run_in_call_loop(
            &session_id,
            &leg_a,
            &mut leg_a_rx,
            &leg_b,
            &mut leg_b_rx,
            a_answer_sdp.as_deref(),
            b_offer_sdp.as_deref(),
            &session_media,
            &hangup_token,
        )
        .await;

        if cause.starts_with("leg_a") || cause == "admin_hangup" || cause == "rtp_timeout" {
            ctx.state.traces.record(
                &call_id_a,
                "B",
                "out",
                &outbound_realm.name,
                &call_id_b,
                "BYE",
                &caller,
                &callee,
                &cand.target,
                format!(
                    "BYE sip:{callee}@{} SIP/2.0\r\nCall-ID: {call_id_b}\r\nReason: {cause}\r\n",
                    cand.target
                ),
            );
        }
        if cause.starts_with("leg_b") || cause == "admin_hangup" || cause == "rtp_timeout" {
            ctx.state.traces.record(
                &call_id_a,
                "A",
                "out",
                &inbound_realm.name,
                &call_id_a,
                "BYE",
                &caller,
                &callee,
                &leg_a_peer,
                format!("BYE sip:{caller}@{leg_a_peer} SIP/2.0\r\nCall-ID: {call_id_a}\r\nReason: {cause}\r\n"),
            );
        }

        session_media.stop();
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

fn build_extra_headers(rules: &[HeaderRule]) -> Option<Vec<Header>> {
    let mut out = Vec::new();
    for r in rules {
        match r.action {
            HeaderAction::Add | HeaderAction::Set if !r.name.trim().is_empty() => {
                out.push(Header::Other(
                    r.name.trim().to_string(),
                    r.value.trim().to_string(),
                ));
            }
            _ => {}
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn forward_early_media(
    leg_a: &InviteDialog,
    leg_a_adv_ip: IpAddr,
    media: &SessionMedia,
    resp: &rsipstack::sip::Response,
) {
    let raw = String::from_utf8_lossy(&resp.body);
    if !raw.trim().is_empty() {
        let rewritten = match media {
            SessionMedia::Plain(br) => {
                if let Ok(parsed_b) = sdp::parse_sdp(&raw) {
                    br.update_leg_b_remote(parsed_b.remote_rtp, parsed_b.remote_rtcp);
                }
                let (a_rtp, a_rtcp) = br.leg_a_ports();
                sdp::rewrite_sdp(&raw, leg_a_adv_ip, a_rtp, Some(a_rtcp)).ok()
            }
            SessionMedia::InboundWebRtc {
                bridge,
                webrtc_answer_sdp,
            } => {
                if let Ok(parsed_b) = sdp::parse_sdp(&raw) {
                    bridge.update_plain_remote(parsed_b.remote_rtp);
                }
                Some(webrtc_answer_sdp.clone())
            }
            SessionMedia::OutboundWebRtc {
                plain_answer_sdp, ..
            } => Some(plain_answer_sdp.clone()),
            SessionMedia::Bypass => Some(raw.into_owned()),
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
    media: &SessionMedia,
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
            _ = watchdog.tick() => {
                if let Some(idle) = media.idle_duration()
                    && idle >= Duration::from_secs(RTP_WATCHDOG_SECS)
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
                        handle_in_dialog_update(req, handle, leg_a_sdp, media, true).await;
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
                        handle_in_dialog_update(req, handle, leg_b_sdp, media, false).await;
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
    media: &SessionMedia,
    is_leg_a: bool,
) {
    if let Ok(body) = std::str::from_utf8(&req.body)
        && !body.trim().is_empty()
        && let Ok(parsed) = sdp::parse_sdp(body)
        && let SessionMedia::Plain(br) = media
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
