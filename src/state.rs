use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::config::{RuntimeConfig, SharedConfig};
use crate::storage::Storage;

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

pub struct AppState {
    pub config: SharedConfig,
    pub storage: Arc<Storage>,
    pub jwt_secret: String,
    pub started_at: DateTime<Utc>,
    pub active_revision: AtomicI64,
    pub draining: AtomicBool,
    pub active_calls: AtomicU64,
    pub total_calls: AtomicU64,
    pub active_registrations: AtomicU64,
    pub blocked_packets: AtomicU64,
}

impl AppState {
    pub fn new(
        initial_config: RuntimeConfig,
        active_revision: i64,
        storage: Arc<Storage>,
        jwt_secret: String,
    ) -> Self {
        Self {
            config: SharedConfig::new(initial_config),
            storage,
            jwt_secret,
            started_at: Utc::now(),
            active_revision: AtomicI64::new(active_revision),
            draining: AtomicBool::new(false),
            active_calls: AtomicU64::new(0),
            total_calls: AtomicU64::new(0),
            active_registrations: AtomicU64::new(0),
            blocked_packets: AtomicU64::new(0),
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Relaxed);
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
