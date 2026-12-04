use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::state::AppState;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const UNHEALTHY_THRESHOLD: u32 = 3;

#[derive(Debug, Clone, Serialize)]
pub struct PeerHealthStatus {
    pub name: String,
    pub realm: String,
    pub target: String,
    pub online: bool,
    pub rtt_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub last_checked_at: String,
}

#[derive(Default)]
pub struct PeerHealthTable {
    entries: Mutex<HashMap<String, PeerHealthStatus>>,
}

impl PeerHealthTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_healthy(&self, peer_name: &str) -> bool {
        self.entries
            .lock()
            .expect("peer health lock")
            .get(peer_name)
            .is_none_or(|e| e.online)
    }

    pub fn record_success(&self, name: &str, realm: &str, target: &str, rtt_ms: u64) {
        let mut map = self.entries.lock().expect("peer health lock");
        map.insert(
            name.to_string(),
            PeerHealthStatus {
                name: name.to_string(),
                realm: realm.to_string(),
                target: target.to_string(),
                online: true,
                rtt_ms: Some(rtt_ms),
                consecutive_failures: 0,
                last_checked_at: Utc::now().to_rfc3339(),
            },
        );
    }

    pub fn record_failure(&self, name: &str, realm: &str, target: &str) {
        let mut map = self.entries.lock().expect("peer health lock");
        let prev_fails = map.get(name).map(|e| e.consecutive_failures).unwrap_or(0);
        let fails = prev_fails.saturating_add(1);
        let online = fails < UNHEALTHY_THRESHOLD;
        map.insert(
            name.to_string(),
            PeerHealthStatus {
                name: name.to_string(),
                realm: realm.to_string(),
                target: target.to_string(),
                online,
                rtt_ms: None,
                consecutive_failures: fails,
                last_checked_at: Utc::now().to_rfc3339(),
            },
        );
    }

    pub fn list_all(&self) -> Vec<PeerHealthStatus> {
        let map = self.entries.lock().expect("peer health lock");
        let mut out: Vec<_> = map.values().cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

/// 启动后台上游 SIP OPTIONS 探活协程。
pub fn spawn_health_prober(state: Arc<AppState>, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {
                    let cfg = state.config.load();
                    for peer in cfg.peers.iter().filter(|p| p.enabled && p.options_ping) {
                        let st = state.clone();
                        let name = peer.name.clone();
                        let realm = peer.realm.clone();
                        let target = peer.target.clone();
                        tokio::spawn(async move {
                            match probe_sip_options(&target).await {
                                Ok(rtt_ms) => {
                                    debug!(peer = %name, %target, rtt_ms, "OPTIONS probe ok");
                                    st.peer_health.record_success(&name, &realm, &target, rtt_ms);
                                }
                                Err(e) => {
                                    warn!(peer = %name, %target, error = %e, "OPTIONS probe failed");
                                    st.peer_health.record_failure(&name, &realm, &target);
                                }
                            }
                        });
                    }
                }
            }
        }
    });
}

/// 向目标 SIP 节点发送轻量 UDP OPTIONS 报文并测量 RTT（任何合法 SIP 响应如 200/404/405 均视为节点存活）。
pub async fn probe_sip_options(target: &str) -> anyhow::Result<u64> {
    let addr: SocketAddr = tokio::net::lookup_host(target)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("无法解析目标地址: {target}"))?;
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let local = sock.local_addr()?;
    let branch = format!("z9hG4bK{}", Uuid::new_v4().simple());
    let call_id = format!("probe-{}", Uuid::new_v4().simple());
    let msg = format!(
        "OPTIONS sip:{target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local};rport;branch={branch}\r\n\
         From: <sip:rustsbc@{local}>;tag=probe\r\n\
         To: <sip:{target}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: RustSBC-HealthCheck\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let t0 = Instant::now();
    sock.send_to(msg.as_bytes(), addr).await?;
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(PROBE_TIMEOUT, sock.recv_from(&mut buf)).await??;
    let resp = std::str::from_utf8(&buf[..n]).unwrap_or("");
    if resp.starts_with("SIP/2.0 ") {
        Ok(t0.elapsed().as_millis() as u64)
    } else {
        anyhow::bail!("收到非 SIP 响应")
    }
}
