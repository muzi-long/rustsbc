use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rsipstack::transport::TlsListenerConnection;
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::config::{RuntimeConfig, SharedConfig};
use crate::guard::EdgeGuard;
use crate::media::rtp::{MediaBridge, MediaStats};
use crate::media::webrtc::WebRtcBridge;
use crate::sip::health::PeerHealthTable;
use crate::sip::registrar::LocationStore;
use crate::storage::Storage;
use crate::trace::SipTraceBuffer;

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeMetrics {
    pub active_calls: u64,
    pub total_calls: u64,
    pub active_registrations: u64,
    pub blocked_packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemStatus {
    pub version: &'static str,
    pub mode: &'static str,
    pub started_at: String,
    pub uptime_secs: i64,
    pub active_revision: i64,
    pub realms_count: usize,
    pub peers_count: usize,
    pub routes_count: usize,
    pub metrics: RuntimeMetrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveCallSnapshot {
    pub id: String,
    pub call_id: String,
    pub caller: String,
    pub callee: String,
    pub inbound_realm: String,
    pub outbound_realm: String,
    pub peer: String,
    pub state: String,
    pub media_mode: String,
    pub started_at: String,
    pub answered_at: Option<String>,
    pub duration_secs: i64,
    pub media: MediaStats,
}

#[derive(Clone)]
pub enum ActiveMedia {
    Plain(Arc<MediaBridge>),
    WebRtc(Arc<WebRtcBridge>),
}

impl ActiveMedia {
    pub fn stats(&self) -> MediaStats {
        match self {
            Self::Plain(b) => b.stats(),
            Self::WebRtc(b) => b.stats(),
        }
    }
}

pub struct ActiveCallRecord {
    pub id: String,
    pub call_id: String,
    pub caller: String,
    pub callee: String,
    pub inbound_realm: String,
    pub outbound_realm: String,
    pub peer: String,
    pub state: String,
    pub media_mode: String,
    pub started_at: DateTime<Utc>,
    pub answered_at: Option<DateTime<Utc>>,
    pub media: Option<ActiveMedia>,
    pub hangup: CancellationToken,
}

pub struct AppState {
    pub config: SharedConfig,
    pub storage: Arc<Storage>,
    pub guard: Arc<EdgeGuard>,
    pub locations: Arc<LocationStore>,
    pub traces: Arc<SipTraceBuffer>,
    pub peer_health: Arc<PeerHealthTable>,
    pub jwt_secret: String,
    pub started_at: DateTime<Utc>,
    pub active_revision: AtomicI64,
    pub draining: AtomicBool,
    pub active_calls: AtomicU64,
    pub total_calls: AtomicU64,
    pub active_registrations: AtomicU64,
    pub blocked_packets: AtomicU64,
    calls: Mutex<HashMap<String, ActiveCallRecord>>,
    tls_listeners: Mutex<Vec<TlsListenerConnection>>,
    pub realm_reload: Arc<Notify>,
}

impl AppState {
    pub fn new(
        initial_config: RuntimeConfig,
        active_revision: i64,
        storage: Arc<Storage>,
        jwt_secret: String,
    ) -> Self {
        let guard = Arc::new(EdgeGuard::new());
        if let Ok(bans) = storage.list_bans() {
            guard.sync_bans(&bans);
        }
        let traces = SipTraceBuffer::open_beside(storage.db_path()).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "open traces.db failed, falling back to in-memory trace db");
            SipTraceBuffer::in_memory()
        });
        let locations = Arc::new(LocationStore::with_storage(storage.clone()));
        let restored_regs = locations.total_count() as u64;
        Self {
            config: SharedConfig::new(initial_config),
            storage,
            guard,
            locations,
            traces: Arc::new(traces),
            peer_health: Arc::new(PeerHealthTable::new()),
            jwt_secret,
            started_at: Utc::now(),
            active_revision: AtomicI64::new(active_revision),
            draining: AtomicBool::new(false),
            active_calls: AtomicU64::new(0),
            total_calls: AtomicU64::new(0),
            active_registrations: AtomicU64::new(restored_regs),
            blocked_packets: AtomicU64::new(0),
            calls: Mutex::new(HashMap::new()),
            tls_listeners: Mutex::new(Vec::new()),
            realm_reload: Arc::new(Notify::new()),
        }
    }

    /// 通知 SbcEngine 检查网络域配置变化并自动热重建 Realm 监听器。
    pub fn notify_config_changed(&self) {
        self.realm_reload.notify_one();
    }

    pub fn clear_tls_listeners(&self) {
        self.tls_listeners
            .lock()
            .expect("tls listeners lock")
            .clear();
    }

    pub fn register_tls_listener(&self, listener: TlsListenerConnection) {
        self.tls_listeners
            .lock()
            .expect("tls listeners lock")
            .push(listener);
    }

    pub async fn reload_tls_certs(&self, cert_pem: &[u8], key_pem: &[u8]) {
        let listeners = self
            .tls_listeners
            .lock()
            .expect("tls listeners lock")
            .clone();
        for l in listeners {
            let _ = l
                .reload_tls_config(cert_pem.to_vec(), key_pem.to_vec())
                .await;
        }
    }

    pub fn sync_bans_from_storage(&self) {
        if let Ok(bans) = self.storage.list_bans() {
            self.guard.sync_bans(&bans);
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Relaxed);
    }

    pub fn register_call(&self, rec: ActiveCallRecord) {
        let id = rec.id.clone();
        self.calls.lock().expect("calls lock").insert(id, rec);
        self.active_calls.fetch_add(1, Ordering::Relaxed);
        self.total_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn mark_call_answered(
        &self,
        id: &str,
        outbound_realm: &str,
        peer: &str,
        media: Option<ActiveMedia>,
    ) {
        if let Some(rec) = self.calls.lock().expect("calls lock").get_mut(id) {
            rec.state = "answered".to_string();
            rec.outbound_realm = outbound_realm.to_string();
            rec.peer = peer.to_string();
            rec.answered_at = Some(Utc::now());
            if media.is_some() {
                rec.media = media;
            }
        }
    }

    pub fn unregister_call(&self, id: &str) {
        if self.calls.lock().expect("calls lock").remove(id).is_some() {
            let _ = self
                .active_calls
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
        }
    }

    pub fn hangup_call(&self, id: &str) -> bool {
        if let Some(rec) = self.calls.lock().expect("calls lock").get(id) {
            rec.hangup.cancel();
            true
        } else {
            false
        }
    }

    pub fn hangup_all_calls(&self) {
        let map = self.calls.lock().expect("calls lock");
        for rec in map.values() {
            rec.hangup.cancel();
        }
    }

    pub fn list_active_calls(&self) -> Vec<ActiveCallSnapshot> {
        let now = Utc::now();
        let map = self.calls.lock().expect("calls lock");
        let mut out: Vec<ActiveCallSnapshot> = map
            .values()
            .map(|r| ActiveCallSnapshot {
                id: r.id.clone(),
                call_id: r.call_id.clone(),
                caller: r.caller.clone(),
                callee: r.callee.clone(),
                inbound_realm: r.inbound_realm.clone(),
                outbound_realm: r.outbound_realm.clone(),
                peer: r.peer.clone(),
                state: r.state.clone(),
                media_mode: r.media_mode.clone(),
                started_at: r.started_at.to_rfc3339(),
                answered_at: r.answered_at.map(|t| t.to_rfc3339()),
                duration_secs: (now - r.started_at).num_seconds().max(0),
                media: r.media.as_ref().map(|b| b.stats()).unwrap_or_default(),
            })
            .collect();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out
    }

    pub fn status(&self) -> SystemStatus {
        let cfg = self.config.load();
        let now = Utc::now();
        SystemStatus {
            version: env!("CARGO_PKG_VERSION"),
            mode: if self.is_draining() {
                "draining"
            } else {
                "running"
            },
            started_at: self.started_at.to_rfc3339(),
            uptime_secs: (now - self.started_at).num_seconds().max(0),
            active_revision: self.active_revision.load(Ordering::Relaxed),
            realms_count: cfg.realms.len(),
            peers_count: cfg.peers.len(),
            routes_count: cfg.routes.len(),
            metrics: RuntimeMetrics {
                active_calls: self.active_calls.load(Ordering::Relaxed),
                total_calls: self.total_calls.load(Ordering::Relaxed),
                active_registrations: self.active_registrations.load(Ordering::Relaxed),
                blocked_packets: self.blocked_packets.load(Ordering::Relaxed),
            },
        }
    }

    pub fn render_prometheus(&self) -> String {
        let st = self.status();
        format!(
            "# HELP rustsbc_active_calls Current active B2BUA sessions\n\
             # TYPE rustsbc_active_calls gauge\n\
             rustsbc_active_calls {}\n\
             # HELP rustsbc_total_calls Total calls handled since start\n\
             # TYPE rustsbc_total_calls counter\n\
             rustsbc_total_calls {}\n\
             # HELP rustsbc_active_registrations Current active SIP registrations\n\
             # TYPE rustsbc_active_registrations gauge\n\
             rustsbc_active_registrations {}\n\
             # HELP rustsbc_blocked_packets_total Packets dropped by edge guard\n\
             # TYPE rustsbc_blocked_packets_total counter\n\
             rustsbc_blocked_packets_total {}\n\
             # HELP rustsbc_draining Whether node is in drain mode (1=draining)\n\
             # TYPE rustsbc_draining gauge\n\
             rustsbc_draining {}\n",
            st.metrics.active_calls,
            st.metrics.total_calls,
            st.metrics.active_registrations,
            st.metrics.blocked_packets,
            if self.is_draining() { 1 } else { 0 }
        )
    }
}
