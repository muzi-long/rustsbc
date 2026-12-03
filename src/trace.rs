use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use serde::Serialize;

const MAX_TRACE_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct SipTraceEvent {
    pub seq: u64,
    pub timestamp: String,
    pub direction: String,
    pub realm: String,
    pub call_id: String,
    pub method_or_status: String,
    pub from_user: String,
    pub to_user: String,
    pub peer_addr: String,
    pub raw_message: String,
}

/// 内存环形 SIP 信令追踪缓冲（定长零泄漏，供 Web 控制台可视化排查）。
pub struct SipTraceBuffer {
    seq: AtomicU64,
    events: Mutex<VecDeque<SipTraceEvent>>,
}

impl Default for SipTraceBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SipTraceBuffer {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            events: Mutex::new(VecDeque::with_capacity(MAX_TRACE_EVENTS)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        direction: &str,
        realm: &str,
        call_id: &str,
        method_or_status: &str,
        from_user: &str,
        to_user: &str,
        peer_addr: &str,
        raw_message: String,
    ) {
        let ev = SipTraceEvent {
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now().to_rfc3339(),
            direction: direction.to_string(),
            realm: realm.to_string(),
            call_id: call_id.to_string(),
            method_or_status: method_or_status.to_string(),
            from_user: from_user.to_string(),
            to_user: to_user.to_string(),
            peer_addr: peer_addr.to_string(),
            raw_message,
        };
        let mut q = self.events.lock().expect("trace lock");
        if q.len() >= MAX_TRACE_EVENTS {
            q.pop_front();
        }
        q.push_back(ev);
    }

    pub fn query(&self, filter: Option<&str>, limit: usize) -> Vec<SipTraceEvent> {
        let q = self.events.lock().expect("trace lock");
        let needle = filter.map(|s| s.trim().to_ascii_lowercase());
        q.iter()
            .rev()
            .filter(|ev| match &needle {
                Some(n) if !n.is_empty() => {
                    ev.call_id.to_ascii_lowercase().contains(n)
                        || ev.from_user.to_ascii_lowercase().contains(n)
                        || ev.to_user.to_ascii_lowercase().contains(n)
                        || ev.method_or_status.to_ascii_lowercase().contains(n)
                        || ev.peer_addr.to_ascii_lowercase().contains(n)
                }
                _ => true,
            })
            .take(limit)
            .cloned()
            .collect()
    }
}
