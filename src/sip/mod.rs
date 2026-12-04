pub mod b2bua;
pub mod health;
pub mod registrar;
pub mod router;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use rsipstack::EndpointBuilder;
use rsipstack::dialog::dialog::Dialog;
use rsipstack::dialog::dialog_layer::DialogLayer;
use rsipstack::sip::prelude::HeadersExt;
use rsipstack::sip::{Header, Method, StatusCode};
use rsipstack::transaction::{Endpoint, TransactionReceiver};
use rsipstack::transport::udp::UdpConnection;
use rsipstack::transport::{
    SipConnection, TcpListenerConnection, TlsConfig, TlsListenerConnection, TransportLayer,
    WebSocketListenerConnection,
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
    pub sip_advertise: SocketAddr,
    pub rtp_advertise_ip: IpAddr,
    pub endpoint: Endpoint,
    pub dialog_layer: Arc<DialogLayer>,
    pub ports: Arc<PortAllocator>,
    cancel: CancellationToken,
}

impl RealmRuntime {
    async fn bind(cfg: &RealmConfig, state: &AppState) -> Result<Self> {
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
        let sip_advertise = external.unwrap_or_else(|| {
            if local_addr.ip().is_unspecified() {
                SocketAddr::new(IpAddr::from([127, 0, 0, 1]), bound_port)
            } else {
                local_addr
            }
        });

        let rtp_bind_ip: IpAddr = cfg
            .rtp_bind_ip
            .parse()
            .with_context(|| format!("Realm {} rtp_bind_ip 解析失败", cfg.name))?;
        let rtp_advertise_ip = match &cfg.rtp_advertise_ip {
            Some(s) => s
                .parse()
                .with_context(|| format!("Realm {} rtp_advertise_ip 解析失败", cfg.name))?,
            None => {
                if !rtp_bind_ip.is_unspecified() {
                    rtp_bind_ip
                } else {
                    sip_advertise.ip()
                }
            }
        };

        let endpoint = EndpointBuilder::new()
            .with_cancel_token(cancel.clone())
            .with_transport_layer(transport_layer)
            .with_user_agent("RustSBC/0.1")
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
            %sip_advertise,
            %rtp_advertise_ip,
            rtp_range = %format!("{}..={}", cfg.rtp_port_min, cfg.rtp_port_max),
            "SIP realm bound"
        );

        Ok(Self {
            name: cfg.name.clone(),
            local_addr,
            sip_advertise,
            rtp_advertise_ip,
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

/// 多 Realm SIP/B2BUA/Registrar 运行引擎。
pub struct SbcEngine {
    realms: Arc<HashMap<String, Arc<RealmRuntime>>>,
    shutdown: CancellationToken,
}

impl SbcEngine {
    pub async fn start(state: Arc<AppState>, shutdown: CancellationToken) -> Result<Self> {
        let cfg = state.config.load();
        let mut realms_map = HashMap::new();
        for rc in cfg.realms.iter().filter(|r| r.enabled) {
            let rt = Arc::new(RealmRuntime::bind(rc, &state).await?);
            realms_map.insert(rc.name.clone(), rt);
        }
        let realms = Arc::new(realms_map);
        let router = Arc::new(RoutingEngine::new());
        let ctx = Arc::new(B2buaContext {
            state: state.clone(),
            router,
            realms: realms.clone(),
        });

        for realm in realms.values() {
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

        // 启动上游 Peer OPTIONS 健康探活
        health::spawn_health_prober(state.clone(), shutdown.clone());

        // 后台：Location 过期清理 + UDP NAT 保活 + 优雅停机
        let shutdown_realms = realms.clone();
        let shutdown_state = state.clone();
        let token = shutdown.clone();
        tokio::spawn(async move {
            let mut prune_tick = tokio::time::interval(std::time::Duration::from_secs(10));
            let mut keepalive_tick = tokio::time::interval(std::time::Duration::from_secs(25));
            let ka_sock = UdpSocket::bind("0.0.0.0:0").await.ok();
            prune_tick.tick().await;
            keepalive_tick.tick().await;
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = prune_tick.tick() => {
                        let remaining = shutdown_state.locations.prune_expired();
                        shutdown_state.active_registrations.store(remaining as u64, Ordering::Relaxed);
                    }
                    _ = keepalive_tick.tick() => {
                        let live_cfg = shutdown_state.config.load();
                        if live_cfg.registrar.nat_keepalive_secs > 0
                            && let Some(ref sock) = ka_sock
                        {
                            for reg in shutdown_state.locations.list_all() {
                                if let Ok(addr) = reg.target_addr.parse::<SocketAddr>() {
                                    let _ = sock.send_to(b"\r\n\r\n", addr).await;
                                }
                            }
                        }
                    }
                }
            }
            info!("shutting down SIP realms and active calls");
            shutdown_state.hangup_all_calls();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            for r in shutdown_realms.values() {
                r.shutdown();
            }
        });

        Ok(Self { realms, shutdown })
    }

    pub fn realm_local_addr(&self, name: &str) -> Option<SocketAddr> {
        self.realms.get(name).map(|r| r.local_addr)
    }

    pub fn stop(&self) {
        self.shutdown.cancel();
    }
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

        if method != Method::Options {
            let call_id = tx
                .original
                .call_id_header()
                .map(|c| c.value().to_string())
                .unwrap_or_default();
            let from_u = tx
                .original
                .from_header()
                .ok()
                .and_then(|h| h.uri().ok())
                .and_then(|u| u.user().map(ToString::to_string))
                .unwrap_or_default();
            let to_u = tx
                .original
                .to_header()
                .ok()
                .and_then(|h| h.uri().ok())
                .and_then(|u| u.user().map(ToString::to_string))
                .unwrap_or_default();
            ctx.state.traces.record_with_hep(
                "in",
                &realm.name,
                &call_id,
                &method.to_string(),
                &from_u,
                &to_u,
                &src_addr
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                tx.original.to_string(),
                cfg.hep_target.as_deref(),
            );
        }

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
