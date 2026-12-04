pub mod b2bua;
pub mod health;
pub mod registrar;
pub mod router;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rsipstack::EndpointBuilder;
use rsipstack::dialog::dialog::Dialog;
use rsipstack::dialog::dialog_layer::DialogLayer;
use rsipstack::sip::prelude::{HeadersExt, ToTypedHeader};
use rsipstack::sip::{Header, Host, Method, SipMessage, StatusCode};
use rsipstack::transaction::endpoint::MessageInspector;
use rsipstack::transaction::{Endpoint, TransactionReceiver};
use rsipstack::transport::udp::UdpConnection;
use rsipstack::transport::{
    SipAddr, SipConnection, TcpListenerConnection, TlsConfig, TlsListenerConnection,
    TransportLayer, WebSocketListenerConnection,
};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{RealmConfig, SipTransport};
use crate::guard::GuardDecision;
use crate::media::rtp::PortAllocator;
use crate::sip::b2bua::B2buaContext;
use crate::sip::router::RoutingEngine;
use crate::state::AppState;

const DRAIN_RETRY_AFTER_SECS: u32 = 30;

pub struct RealmRuntime {
    pub name: String,
    pub local_addr: SocketAddr,
    pub explicit_sip_advertise: Option<SocketAddr>,
    pub explicit_rtp_advertise_ip: Option<IpAddr>,
    pub rtp_bind_ip: IpAddr,
    pub endpoint: Endpoint,
    pub dialog_layer: Arc<DialogLayer>,
    pub ports: Arc<PortAllocator>,
    cancel: CancellationToken,
}

impl RealmRuntime {
    /// 根据对端 IP 计算本 Realm 应该宣告的 RTP IP（显式配置 > 绑定单播 IP > 按路由探测本机出向 IP > 127.0.0.1）。
    pub fn rtp_advertise_for(&self, peer_ip: Option<IpAddr>) -> IpAddr {
        if let Some(ip) = self.explicit_rtp_advertise_ip {
            return ip;
        }
        if !self.rtp_bind_ip.is_unspecified() {
            return self.rtp_bind_ip;
        }
        if let Some(sip_adv) = self.explicit_sip_advertise {
            return sip_adv.ip();
        }
        if let Some(local) = probe_local_ip_for(peer_ip) {
            return local;
        }
        if !self.local_addr.ip().is_unspecified() {
            return self.local_addr.ip();
        }
        IpAddr::from([127, 0, 0, 1])
    }

    /// 根据对端 IP 计算本 Realm 应该写入 From/Contact 的 SIP 地址。
    pub fn sip_advertise_for(&self, peer_ip: Option<IpAddr>) -> SocketAddr {
        if let Some(adv) = self.explicit_sip_advertise {
            return adv;
        }
        if !self.local_addr.ip().is_unspecified() {
            return self.local_addr;
        }
        let ip = probe_local_ip_for(peer_ip).unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
        SocketAddr::new(ip, self.local_addr.port())
    }

    async fn bind(cfg: &RealmConfig, state: &Arc<AppState>) -> Result<Self> {
        let cancel = CancellationToken::new();
        let transport_layer = TransportLayer::new(cancel.clone());

        let sip_bind: SocketAddr = cfg
            .sip_bind
            .parse()
            .with_context(|| format!("Realm {} sip_bind 解析失败", cfg.name))?;
        let external: Option<SocketAddr> = match &cfg.sip_advertise {
            Some(adv) => Some(
                adv.parse()
                    .with_context(|| format!("Realm {} sip_advertise 解析失败", cfg.name))?,
            ),
            None => None,
        };

        let mut bound_port = sip_bind.port();
        if cfg.transports.contains(&SipTransport::Udp) {
            let udp =
                UdpConnection::create_connection(sip_bind, external, Some(cancel.child_token()))
                    .await
                    .with_context(|| {
                        format!("Realm {} 绑定 SIP UDP {} 失败", cfg.name, sip_bind)
                    })?;
            bound_port = udp
                .get_addr()
                .get_socketaddr()
                .map(|a| a.port())
                .unwrap_or(sip_bind.port());
            transport_layer.add_transport(udp.into());
        }

        if cfg.transports.contains(&SipTransport::Tcp) {
            let tcp_bind = SocketAddr::new(sip_bind.ip(), bound_port);
            let tcp = TcpListenerConnection::new(tcp_bind, external)
                .await
                .with_context(|| format!("Realm {} 绑定 SIP TCP {} 失败", cfg.name, tcp_bind))?;
            transport_layer.add_transport(tcp.into());
        }

        if cfg.transports.contains(&SipTransport::Tls)
            && let Some(tls_str) = &cfg.tls_bind
            && !tls_str.trim().is_empty()
        {
            let tls_addr: SocketAddr = tls_str
                .parse()
                .with_context(|| format!("Realm {} tls_bind 解析失败: {tls_str}", cfg.name))?;
            let cert_bundle = state.storage.ensure_default_tls_cert()?;
            let tls_ext = external.map(|e| SocketAddr::new(e.ip(), tls_addr.port()));
            let tls_cfg = TlsConfig {
                cert: Some(cert_bundle.cert_pem.into_bytes()),
                key: Some(cert_bundle.key_pem.into_bytes()),
                client_cert: None,
                client_key: None,
                ca_certs: None,
                sni_hostname: None,
            };
            let tls_listener = TlsListenerConnection::new(tls_addr, tls_ext, tls_cfg)
                .await
                .with_context(|| format!("Realm {} 绑定 SIP TLS {} 失败", cfg.name, tls_addr))?;
            state.register_tls_listener(tls_listener.clone());
            transport_layer.add_transport(tls_listener.into());
            info!(realm = %cfg.name, %tls_addr, "SIP TLS listener bound");
        }

        let want_ws = cfg.transports.contains(&SipTransport::Ws);
        let want_wss = cfg.transports.contains(&SipTransport::Wss);
        if (want_ws || want_wss)
            && let Some(ws_str) = &cfg.wss_bind
            && !ws_str.trim().is_empty()
        {
            let ws_addr: SocketAddr = ws_str
                .parse()
                .with_context(|| format!("Realm {} wss_bind 解析失败: {ws_str}", cfg.name))?;
            let ws_ext = external.map(|e| SocketAddr::new(e.ip(), ws_addr.port()));
            let ws_listener = WebSocketListenerConnection::new(ws_addr, ws_ext, want_wss)
                .await
                .with_context(|| format!("Realm {} 绑定 SIP WS/WSS {} 失败", cfg.name, ws_addr))?;
            transport_layer.add_transport(ws_listener.into());
            info!(realm = %cfg.name, %ws_addr, secure = want_wss, "SIP WebSocket listener bound");
        }

        let local_addr = SocketAddr::new(sip_bind.ip(), bound_port);
        let rtp_bind_ip: IpAddr = cfg
            .rtp_bind_ip
            .parse()
            .with_context(|| format!("Realm {} rtp_bind_ip 解析失败", cfg.name))?;
        let explicit_rtp_advertise_ip = match &cfg.rtp_advertise_ip {
            Some(s) => Some(
                s.parse()
                    .with_context(|| format!("Realm {} rtp_advertise_ip 解析失败", cfg.name))?,
            ),
            None => None,
        };

        let inspector = SbcMessageInspector {
            state: state.clone(),
            realm_name: cfg.name.clone(),
            local_addr,
            explicit_sip_advertise: external,
        };
        let endpoint = EndpointBuilder::new()
            .with_cancel_token(cancel.clone())
            .with_transport_layer(transport_layer)
            .with_user_agent("RustSBC/0.1")
            .with_inspector(Box::new(inspector))
            .build();
        let dialog_layer = Arc::new(DialogLayer::new(endpoint.inner.clone()));
        let ports = Arc::new(PortAllocator::new(
            rtp_bind_ip,
            cfg.rtp_port_min,
            cfg.rtp_port_max,
        ));

        info!(
            realm = %cfg.name,
            %local_addr,
            sip_advertise = ?external,
            rtp_advertise_ip = ?explicit_rtp_advertise_ip,
            rtp_range = %format!("{}..={}", cfg.rtp_port_min, cfg.rtp_port_max),
            "SIP realm bound"
        );

        Ok(Self {
            name: cfg.name.clone(),
            local_addr,
            explicit_sip_advertise: external,
            explicit_rtp_advertise_ip,
            rtp_bind_ip,
            endpoint,
            dialog_layer,
            ports,
            cancel,
        })
    }

    fn shutdown(&self) {
        self.cancel.cancel();
        self.endpoint.shutdown();
    }
}

fn probe_local_ip_for(peer_ip: Option<IpAddr>) -> Option<IpAddr> {
    let target_ip = peer_ip?;
    let bind_addr = if target_ip.is_ipv6() {
        SocketAddr::new(IpAddr::from([0u16; 8]), 0)
    } else {
        SocketAddr::new(IpAddr::from([0u8; 4]), 0)
    };
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(SocketAddr::new(target_ip, 5060)).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

/// 传输层真实 SIP 报文拦截器：
/// 1. 在 `0.0.0.0` 绑定且未配置显式 `sip_advertise` 时，将出向顶层 `Via` 修正为对端可达的真实出向本机 IP（避免回环/跨网段泄露无关网卡 IP）；
/// 2. 完整抓取真实收发的每一条 SIP/SDP 报文（含 INVITE/180/200/ACK/BYE/CANCEL/REGISTER/401/481 等）写入异步 `traces.db`。
struct SbcMessageInspector {
    state: Arc<AppState>,
    realm_name: String,
    local_addr: SocketAddr,
    explicit_sip_advertise: Option<SocketAddr>,
}

impl SbcMessageInspector {
    fn record_wire(&self, msg: &SipMessage, direction: &str, peer: Option<&SipAddr>) {
        let (method_or_status, cseq_method, call_id, from_user, to_user, is_options_ping) =
            match msg {
                SipMessage::Request(req) => {
                    let in_dialog = req
                        .to_header()
                        .ok()
                        .and_then(|t| t.tag().ok().flatten())
                        .is_some();
                    let call_id = req
                        .call_id_header()
                        .map(|c| c.value().to_string())
                        .unwrap_or_default();
                    let from_u = req
                        .from_header()
                        .ok()
                        .and_then(|h| h.uri().ok())
                        .and_then(|u| u.user().map(ToString::to_string))
                        .unwrap_or_default();
                    let to_u = req
                        .to_header()
                        .ok()
                        .and_then(|h| h.uri().ok())
                        .and_then(|u| u.user().map(ToString::to_string))
                        .unwrap_or_default();
                    (
                        req.method.to_string(),
                        Some(req.method),
                        call_id,
                        from_u,
                        to_u,
                        req.method == Method::Options && !in_dialog,
                    )
                }
                SipMessage::Response(resp) => {
                    let cseq_method = resp.cseq_header().ok().and_then(|c| c.method().ok());
                    let call_id = resp
                        .call_id_header()
                        .map(|c| c.value().to_string())
                        .unwrap_or_default();
                    let from_u = resp
                        .from_header()
                        .ok()
                        .and_then(|h| h.uri().ok())
                        .and_then(|u| u.user().map(ToString::to_string))
                        .unwrap_or_default();
                    let to_u = resp
                        .to_header()
                        .ok()
                        .and_then(|h| h.uri().ok())
                        .and_then(|u| u.user().map(ToString::to_string))
                        .unwrap_or_default();
                    let base = resp.status_code.to_string();
                    let label = match cseq_method {
                        Some(Method::Bye) => format!("{base} (BYE)"),
                        Some(Method::Cancel) => format!("{base} (CANCEL)"),
                        _ => base,
                    };
                    (
                        label,
                        cseq_method,
                        call_id,
                        from_u,
                        to_u,
                        cseq_method == Some(Method::Options),
                    )
                }
            };

        if is_options_ping || call_id.is_empty() {
            return;
        }

        let (session_id, is_leg_b) = self.state.traces.resolve_session(&call_id);
        let leg = if cseq_method == Some(Method::Register) {
            "REG"
        } else if is_leg_b {
            "B"
        } else {
            "A"
        };

        let peer_str = peer
            .map(|a| a.addr.to_string())
            .or_else(|| match msg {
                SipMessage::Request(req) => extract_source_addr(req).map(|a| a.to_string()),
                SipMessage::Response(_) => None,
            })
            .unwrap_or_else(|| "unknown".into());

        let hep_target = self.state.config.load().hep_target.clone();
        self.state.traces.record_with_hep(
            &session_id,
            leg,
            direction,
            &self.realm_name,
            &call_id,
            &method_or_status,
            &from_user,
            &to_user,
            &peer_str,
            msg.to_string(),
            hep_target.as_deref(),
        );
    }
}

impl MessageInspector for SbcMessageInspector {
    fn before_send(&self, mut msg: SipMessage, dest: Option<&SipAddr>) -> SipMessage {
        if self.explicit_sip_advertise.is_none()
            && self.local_addr.ip().is_unspecified()
            && let SipMessage::Request(ref mut req) = msg
        {
            let dest_ip = dest
                .and_then(|d| d.get_socketaddr().ok())
                .map(|a| a.ip())
                .or(match req.uri.host_with_port.host {
                    Host::IpAddr(ip) => Some(ip),
                    _ => None,
                });
            if let Some(egress_ip) = probe_local_ip_for(dest_ip)
                && let Ok(via_hdr) = req.via_header_mut()
                && let Ok(mut typed_via) = via_hdr.typed()
                && typed_via.uri.host_with_port.host != Host::IpAddr(egress_ip)
            {
                typed_via.uri.host_with_port.host = Host::IpAddr(egress_ip);
                let _ = via_hdr.update_first_value(|_| Ok(typed_via.into()));
            }
        }
        self.record_wire(&msg, "out", dest);
        msg
    }

    fn after_received(&self, msg: SipMessage, from: Option<&SipAddr>) -> SipMessage {
        // rsipstack 在接收入口传 Some(from)，在内部 inform_tu_response 时再传 None；
        // 仅记录 Some(from) 避免响应重复入库并保留真实传输层源地址。
        if from.is_some() {
            self.record_wire(&msg, "in", from);
        }
        msg
    }
}

/// 多 Realm SIP/B2BUA/Registrar 运行引擎（支持配置变更时自动热重建 Realm 监听器）。
pub struct SbcEngine {
    realms: Arc<ArcSwap<HashMap<String, Arc<RealmRuntime>>>>,
    shutdown: CancellationToken,
}

impl SbcEngine {
    pub async fn start(state: Arc<AppState>, shutdown: CancellationToken) -> Result<Self> {
        let realms = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let router = Arc::new(RoutingEngine::new());
        let ctx = Arc::new(B2buaContext {
            state: state.clone(),
            router,
            realms: realms.clone(),
        });

        let initial_cfg = state.config.load();
        let initial_realms_cfg = initial_cfg.realms.clone();
        bind_and_spawn_realms(&initial_realms_cfg, &state, &realms, &ctx).await?;

        // 启动上游 Peer OPTIONS 健康探活
        health::spawn_health_prober(state.clone(), shutdown.clone());

        // 后台：Realm 热重建监听 + Location 过期清理 + UDP NAT 保活 + 优雅停机
        let realms_bg = realms.clone();
        let state_bg = state.clone();
        let ctx_bg = ctx.clone();
        let token = shutdown.clone();
        tokio::spawn(async move {
            let mut active_realms_cfg = initial_realms_cfg;
            let mut prune_tick = tokio::time::interval(std::time::Duration::from_secs(10));
            let mut keepalive_tick = tokio::time::interval(std::time::Duration::from_secs(25));
            let ka_sock = UdpSocket::bind("0.0.0.0:0").await.ok();
            prune_tick.tick().await;
            keepalive_tick.tick().await;
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = state_bg.realm_reload.notified() => {
                        let new_cfg = state_bg.config.load();
                        if new_cfg.realms != active_realms_cfg {
                            info!("detected realms configuration change, hot-rebinding SIP listeners");
                            // 先停掉旧监听器以释放端口
                            let old_map = realms_bg.load_full();
                            for r in old_map.values() {
                                r.shutdown();
                            }
                            state_bg.clear_tls_listeners();
                            realms_bg.store(Arc::new(HashMap::new()));
                            tokio::time::sleep(std::time::Duration::from_millis(120)).await;

                            match bind_and_spawn_realms(&new_cfg.realms, &state_bg, &realms_bg, &ctx_bg).await {
                                Ok(()) => {
                                    active_realms_cfg = new_cfg.realms.clone();
                                    let active_names: HashSet<String> = new_cfg
                                        .realms
                                        .iter()
                                        .filter(|r| r.enabled)
                                        .map(|r| r.name.clone())
                                        .collect();
                                    let rem = state_bg.locations.prune_missing_realms(&active_names);
                                    state_bg.active_registrations.store(rem as u64, Ordering::Relaxed);
                                    info!(realms = ?active_names, "SIP realms hot-rebound successfully");
                                }
                                Err(e) => {
                                    error!(error = %e, "failed to hot-rebind SIP realms");
                                }
                            }
                        }
                    }
                    _ = prune_tick.tick() => {
                        let remaining = state_bg.locations.prune_expired();
                        state_bg.active_registrations.store(remaining as u64, Ordering::Relaxed);
                    }
                    _ = keepalive_tick.tick() => {
                        let live_cfg = state_bg.config.load();
                        if live_cfg.registrar.nat_keepalive_secs > 0
                            && let Some(ref sock) = ka_sock
                        {
                            for reg in state_bg.locations.list_all() {
                                if reg.transport == "udp"
                                    && let Ok(addr) = reg.target_addr.parse::<SocketAddr>()
                                {
                                    let _ = sock.send_to(b"\r\n\r\n", addr).await;
                                }
                            }
                        }
                    }
                }
            }
            info!("shutting down SIP realms and active calls");
            state_bg.hangup_all_calls();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let current = realms_bg.load();
            for r in current.values() {
                r.shutdown();
            }
            state_bg.traces.flush();
        });

        Ok(Self { realms, shutdown })
    }

    pub fn realm_local_addr(&self, name: &str) -> Option<SocketAddr> {
        self.realms.load().get(name).map(|r| r.local_addr)
    }

    pub fn stop(&self) {
        self.shutdown.cancel();
    }
}

async fn bind_and_spawn_realms(
    realm_cfgs: &[RealmConfig],
    state: &Arc<AppState>,
    realms_slot: &Arc<ArcSwap<HashMap<String, Arc<RealmRuntime>>>>,
    ctx: &Arc<B2buaContext>,
) -> Result<()> {
    let mut realms_map = HashMap::new();
    for rc in realm_cfgs.iter().filter(|r| r.enabled) {
        let rt = Arc::new(RealmRuntime::bind(rc, state).await?);
        realms_map.insert(rc.name.clone(), rt);
    }
    for realm in realms_map.values() {
        let incoming = realm.endpoint.incoming_transactions()?;
        let ep = realm.endpoint.inner.clone();
        let r_name = realm.name.clone();
        tokio::spawn(async move {
            if let Err(e) = ep.serve().await {
                error!(realm = %r_name, error = %e, "SIP endpoint stopped");
            }
        });
        tokio::spawn(incoming_loop(incoming, realm.clone(), ctx.clone()));
    }
    realms_slot.store(Arc::new(realms_map));
    Ok(())
}

async fn incoming_loop(
    mut incoming: TransactionReceiver,
    realm: Arc<RealmRuntime>,
    ctx: Arc<B2buaContext>,
) {
    while let Some(mut tx) = incoming.recv().await {
        let method = tx.original.method;
        let in_dialog = tx
            .original
            .to_header()
            .ok()
            .and_then(|t| t.tag().ok().flatten())
            .is_some();

        let cfg = ctx.state.config.load();
        let src_addr = extract_source_addr(&tx.original);
        let src_ip = src_addr.map(|a| a.ip());

        if !in_dialog
            && method != Method::Ack
            && let Some(ip) = src_ip
        {
            let ua = extract_user_agent(&tx.original);
            if let GuardDecision::Drop(reason) =
                ctx.state.guard.check(&cfg.security, ip, ua.as_deref())
            {
                ctx.state.blocked_packets.fetch_add(1, Ordering::Relaxed);
                warn!(realm = %realm.name, %ip, ?reason, %method, "edge guard silently dropped request");
                continue;
            }
        }

        if !in_dialog
            && matches!(method, Method::Invite | Method::Options)
            && ctx.state.is_draining()
        {
            tokio::spawn(async move {
                tx.reply_with(
                    StatusCode::ServiceUnavailable,
                    vec![Header::RetryAfter(
                        DRAIN_RETRY_AFTER_SECS.to_string().into(),
                    )],
                    None,
                )
                .await
                .ok();
            });
            continue;
        }

        if method == Method::Register && !in_dialog {
            let st = ctx.state.clone();
            let rname = realm.name.clone();
            tokio::spawn(async move {
                registrar::handle_register(st, cfg, rname, src_addr, tx).await;
            });
            continue;
        }

        if method == Method::Invite && !in_dialog {
            b2bua::handle_inbound_invite(ctx.clone(), realm.clone(), cfg, src_ip, tx).await;
            continue;
        }

        if let Some(Dialog::Invite(mut dialog)) = realm.dialog_layer.match_dialog(&tx) {
            tokio::spawn(async move {
                if let Err(e) = dialog.handle(&mut tx).await {
                    debug!(error = %e, "in-dialog transaction handling finished with error");
                }
            });
            continue;
        }

        let status = match method {
            Method::Ack => continue,
            Method::Options => StatusCode::OK,
            Method::Bye | Method::Cancel | Method::Invite | Method::Update | Method::Info => {
                StatusCode::CallTransactionDoesNotExist
            }
            _ => StatusCode::MethodNotAllowed,
        };
        tokio::spawn(async move {
            tx.reply(status).await.ok();
        });
    }
}

fn extract_source_addr(req: &rsipstack::sip::Request) -> Option<SocketAddr> {
    let via = req.via_header().ok()?;
    let (_, hp) = SipConnection::parse_target_from_via(via).ok()?;
    let port = hp.port.map(u16::from).unwrap_or(5060);
    match hp.host {
        rsipstack::sip::Host::IpAddr(ip) => Some(SocketAddr::new(ip, port)),
        _ => None,
    }
}

fn extract_user_agent(req: &rsipstack::sip::Request) -> Option<String> {
    for h in req.headers.iter() {
        if let Header::UserAgent(ua) = h {
            return Some(ua.value().to_string());
        }
    }
    None
}
