use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use serde::Serialize;

const MAX_TRACE_EVENTS: usize = 2000;
const MAX_CALL_ID_ALIASES: usize = 2000;

#[derive(Debug, Clone, Serialize)]
pub struct SipTraceEvent {
    pub seq: u64,
    pub timestamp: String,
    pub timestamp_ms: i64,
    /// 同一通通话（包含 A 腿与 B 腿）或同一注册流程的统一关联 ID
    pub session_id: String,
    /// "A" (入局腿) | "B" (出局腿) | "REG" (注册)
    pub leg: String,
    /// "in" | "out"
    pub direction: String,
    pub realm: String,
    pub call_id: String,
    pub method_or_status: String,
    pub from_user: String,
    pub to_user: String,
    pub peer_addr: String,
    pub raw_message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SipTraceSessionSummary {
    pub session_id: String,
    /// "call" | "register" | "other"
    pub kind: String,
    pub realm: String,
    pub from_user: String,
    pub to_user: String,
    pub started_at: String,
    pub last_at: String,
    pub status: String,
    pub event_count: usize,
    pub legs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SipTraceSessionDetail {
    pub summary: SipTraceSessionSummary,
    pub events: Vec<SipTraceEvent>,
}

/// 内存环形 SIP 信令追踪缓冲：支持按通话合并（A/B 双腿关联）+ 可选 HOMER HEP v3 UDP 导出。
pub struct SipTraceBuffer {
    seq: AtomicU64,
    events: Mutex<VecDeque<SipTraceEvent>>,
    /// B 腿 Call-ID -> A 腿 session_id 映射，保证被叫挂机 BYE 也能合并到同一通话
    call_id_aliases: Mutex<HashMap<String, String>>,
    hep_sock: Option<UdpSocket>,
}

impl Default for SipTraceBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SipTraceBuffer {
    pub fn new() -> Self {
        let hep_sock = UdpSocket::bind("0.0.0.0:0").ok();
        if let Some(ref s) = hep_sock {
            let _ = s.set_nonblocking(true);
        }
        Self {
            seq: AtomicU64::new(1),
            events: Mutex::new(VecDeque::with_capacity(MAX_TRACE_EVENTS)),
            call_id_aliases: Mutex::new(HashMap::new()),
            hep_sock,
        }
    }

    /// 绑定 B 腿 Call-ID 到主通话 session_id，便于后续 B 腿入局 BYE/re-INVITE 自动归并。
    pub fn bind_call_id(&self, leg_call_id: &str, session_id: &str) {
        if leg_call_id.is_empty() || session_id.is_empty() || leg_call_id == session_id {
            return;
        }
        let mut map = self.call_id_aliases.lock().expect("alias lock");
        if map.len() >= MAX_CALL_ID_ALIASES {
            map.clear();
        }
        map.insert(leg_call_id.to_string(), session_id.to_string());
    }

    /// 解析任意 Call-ID 对应的归并 session_id（命中 B 腿别名时同时判定 leg="B"）。
    pub fn resolve_session(&self, call_id: &str) -> (String, bool) {
        let map = self.call_id_aliases.lock().expect("alias lock");
        if let Some(sid) = map.get(call_id) {
            (sid.clone(), true)
        } else {
            (call_id.to_string(), false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        session_id: &str,
        leg: &str,
        direction: &str,
        realm: &str,
        call_id: &str,
        method_or_status: &str,
        from_user: &str,
        to_user: &str,
        peer_addr: &str,
        raw_message: String,
    ) {
        self.record_with_hep(
            session_id,
            leg,
            direction,
            realm,
            call_id,
            method_or_status,
            from_user,
            to_user,
            peer_addr,
            raw_message,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_hep(
        &self,
        session_id: &str,
        leg: &str,
        direction: &str,
        realm: &str,
        call_id: &str,
        method_or_status: &str,
        from_user: &str,
        to_user: &str,
        peer_addr: &str,
        raw_message: String,
        hep_target: Option<&str>,
    ) {
        if let Some(target) = hep_target
            && let Some(ref sock) = self.hep_sock
            && let Ok(dst) = target.parse::<SocketAddr>()
        {
            let remote = peer_addr
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| "127.0.0.1:5060".parse().unwrap());
            let local: SocketAddr = "127.0.0.1:5060".parse().unwrap();
            let (src, dst_sip) = if direction == "in" {
                (remote, local)
            } else {
                (local, remote)
            };
            let pkt = encode_hep_v3(src, dst_sip, raw_message.as_bytes(), 1);
            let _ = sock.send_to(&pkt, dst);
        }

        let now = Utc::now();
        let ev = SipTraceEvent {
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: now.to_rfc3339(),
            timestamp_ms: now.timestamp_millis(),
            session_id: session_id.to_string(),
            leg: leg.to_string(),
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
                    ev.session_id.to_ascii_lowercase().contains(n)
                        || ev.call_id.to_ascii_lowercase().contains(n)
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

    /// 按 `session_id` 合并通话/注册记录，按最近活动时间倒序返回摘要列表。
    pub fn list_sessions(
        &self,
        filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Vec<SipTraceSessionSummary> {
        let q = self.events.lock().expect("trace lock");
        let mut grouped: HashMap<&str, Vec<&SipTraceEvent>> = HashMap::new();
        for ev in q.iter() {
            grouped.entry(ev.session_id.as_str()).or_default().push(ev);
        }

        let needle = filter.map(|s| s.trim().to_ascii_lowercase());
        let kind_want = kind_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        let mut summaries: Vec<(u64, SipTraceSessionSummary)> = grouped
            .into_values()
            .filter_map(|evs| {
                let summary = build_summary(&evs)?;
                if let Some(ref kw) = kind_want
                    && summary.kind != *kw
                {
                    return None;
                }
                if let Some(ref n) = needle
                    && !n.is_empty()
                {
                    let matched = summary.session_id.to_ascii_lowercase().contains(n)
                        || summary.from_user.to_ascii_lowercase().contains(n)
                        || summary.to_user.to_ascii_lowercase().contains(n)
                        || summary.status.to_ascii_lowercase().contains(n)
                        || summary.realm.to_ascii_lowercase().contains(n)
                        || evs
                            .iter()
                            .any(|e| e.peer_addr.to_ascii_lowercase().contains(n));
                    if !matched {
                        return None;
                    }
                }
                let last_seq = evs.last().map(|e| e.seq).unwrap_or(0);
                Some((last_seq, summary))
            })
            .collect();

        summaries.sort_by(|a, b| b.0.cmp(&a.0));
        summaries.into_iter().take(limit).map(|(_, s)| s).collect()
    }

    /// 获取单通通话/注册的完整时序事件（按时间正序排列，供流程图渲染）。
    pub fn get_session(&self, session_id: &str) -> Option<SipTraceSessionDetail> {
        let q = self.events.lock().expect("trace lock");
        let evs: Vec<&SipTraceEvent> = q.iter().filter(|e| e.session_id == session_id).collect();
        let summary = build_summary(&evs)?;
        let events = evs.into_iter().cloned().collect();
        Some(SipTraceSessionDetail { summary, events })
    }
}

fn build_summary(evs: &[&SipTraceEvent]) -> Option<SipTraceSessionSummary> {
    let first = evs.first()?;
    let last = evs.last()?;

    let kind = if evs
        .iter()
        .any(|e| e.method_or_status.eq_ignore_ascii_case("INVITE") || e.leg == "B")
    {
        "call"
    } else if evs
        .iter()
        .any(|e| e.method_or_status.eq_ignore_ascii_case("REGISTER") || e.leg == "REG")
    {
        "register"
    } else {
        "other"
    };

    // 选择最具代表性的状态（优先结束/应答/错误码，其次最新事件）
    let status = evs
        .iter()
        .rev()
        .find(|e| {
            let m = e.method_or_status.as_str();
            m == "BYE"
                || m == "CANCEL"
                || m.starts_with('2')
                || m.starts_with('4')
                || m.starts_with('5')
                || m.starts_with('6')
                || m.starts_with("18")
        })
        .map(|e| e.method_or_status.clone())
        .unwrap_or_else(|| last.method_or_status.clone());

    let mut legs = Vec::new();
    for e in evs {
        if !legs.contains(&e.leg) {
            legs.push(e.leg.clone());
        }
    }

    Some(SipTraceSessionSummary {
        session_id: first.session_id.clone(),
        kind: kind.to_string(),
        realm: first.realm.clone(),
        from_user: first.from_user.clone(),
        to_user: first.to_user.clone(),
        started_at: first.timestamp.clone(),
        last_at: last.timestamp.clone(),
        status,
        event_count: evs.len(),
        legs,
    })
}

/// 编码标准 HOMER HEP v3 UDP 数据包（Magic `HEP3` + 通用 Chunk 头）。
pub fn encode_hep_v3(src: SocketAddr, dst: SocketAddr, payload: &[u8], node_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(96 + payload.len());
    let now = Utc::now();
    let is_v6 = src.is_ipv6() || dst.is_ipv6();

    push_hep_chunk(&mut body, 0x0001, &[if is_v6 { 10 } else { 2 }]);
    push_hep_chunk(&mut body, 0x0002, &[17]);
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            push_hep_chunk(&mut body, 0x0003, &s.octets());
            push_hep_chunk(&mut body, 0x0004, &d.octets());
        }
        (s, d) => {
            let s6 = match s {
                IpAddr::V6(v) => v.octets(),
                IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
            };
            let d6 = match d {
                IpAddr::V6(v) => v.octets(),
                IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
            };
            push_hep_chunk(&mut body, 0x0005, &s6);
            push_hep_chunk(&mut body, 0x0006, &d6);
        }
    }
    push_hep_chunk(&mut body, 0x0007, &src.port().to_be_bytes());
    push_hep_chunk(&mut body, 0x0008, &dst.port().to_be_bytes());
    push_hep_chunk(&mut body, 0x0009, &(now.timestamp() as u32).to_be_bytes());
    push_hep_chunk(
        &mut body,
        0x000a,
        &now.timestamp_subsec_micros().to_be_bytes(),
    );
    push_hep_chunk(&mut body, 0x000b, &[1]);
    push_hep_chunk(&mut body, 0x000c, &node_id.to_be_bytes());
    push_hep_chunk(&mut body, 0x000f, payload);

    let total_len = (6 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(b"HEP3");
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

fn push_hep_chunk(buf: &mut Vec<u8>, chunk_type: u16, data: &[u8]) {
    let len = (6 + data.len()) as u16;
    buf.extend_from_slice(&0x0000u16.to_be_bytes());
    buf.extend_from_slice(&chunk_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hep_v3_packet_has_valid_header_and_length() {
        let payload = b"INVITE sip:9000@127.0.0.1 SIP/2.0\r\n\r\n";
        let pkt = encode_hep_v3(
            "10.0.0.1:5060".parse().unwrap(),
            "10.0.0.2:5060".parse().unwrap(),
            payload,
            101,
        );
        assert_eq!(&pkt[0..4], b"HEP3");
        let declared_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        assert_eq!(declared_len, pkt.len());
        assert!(pkt.ends_with(payload));
    }

    #[test]
    fn trace_groups_leg_a_and_leg_b_into_single_session() {
        let buf = SipTraceBuffer::new();
        buf.bind_call_id("leg-b-cid", "leg-a-cid");
        buf.record(
            "leg-a-cid",
            "A",
            "in",
            "lan",
            "leg-a-cid",
            "INVITE",
            "1001",
            "1002",
            "127.0.0.1:50001",
            "INVITE A".into(),
        );
        buf.record(
            "leg-a-cid",
            "B",
            "out",
            "lan",
            "leg-b-cid",
            "INVITE",
            "1001",
            "1002",
            "127.0.0.1:50002",
            "INVITE B".into(),
        );
        let (sid, is_b) = buf.resolve_session("leg-b-cid");
        assert_eq!(sid, "leg-a-cid");
        assert!(is_b);
        buf.record(
            &sid,
            "B",
            "in",
            "lan",
            "leg-b-cid",
            "BYE",
            "1002",
            "1001",
            "127.0.0.1:50002",
            "BYE B".into(),
        );

        let sessions = buf.list_sessions(None, Some("call"), 20);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].event_count, 3);
        assert_eq!(sessions[0].status, "BYE");
        assert_eq!(sessions[0].legs, vec!["A", "B"]);

        let detail = buf.get_session("leg-a-cid").unwrap();
        assert_eq!(detail.events.len(), 3);
        assert_eq!(detail.events[0].method_or_status, "INVITE");
        assert_eq!(detail.events[2].method_or_status, "BYE");
    }
}
