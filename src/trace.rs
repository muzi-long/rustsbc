use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, UdpSocket};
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

/// 内存环形 SIP 信令追踪缓冲（定长零泄漏）+ 可选 HOMER HEP v3 UDP 导出。
pub struct SipTraceBuffer {
    seq: AtomicU64,
    events: Mutex<VecDeque<SipTraceEvent>>,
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
            hep_sock,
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
        self.record_with_hep(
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

/// 编码标准 HOMER HEP v3 UDP 数据包（Magic `HEP3` + 通用 Chunk 头）。
pub fn encode_hep_v3(src: SocketAddr, dst: SocketAddr, payload: &[u8], node_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(96 + payload.len());
    let now = Utc::now();
    let is_v6 = src.is_ipv6() || dst.is_ipv6();

    // Chunk 0x0001: IP protocol family (2 = IPv4, 10 = IPv6)
    push_hep_chunk(&mut body, 0x0001, &[if is_v6 { 10 } else { 2 }]);
    // Chunk 0x0002: IP protocol ID (17 = UDP)
    push_hep_chunk(&mut body, 0x0002, &[17]);
    // Chunk 0x0003 / 0x0004: IPv4 src/dst (or 0x0005 / 0x0006 for IPv6)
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
    // Chunk 0x0007 / 0x0008: src/dst port
    push_hep_chunk(&mut body, 0x0007, &src.port().to_be_bytes());
    push_hep_chunk(&mut body, 0x0008, &dst.port().to_be_bytes());
    // Chunk 0x0009 / 0x000a: timestamp seconds / microseconds
    push_hep_chunk(&mut body, 0x0009, &(now.timestamp() as u32).to_be_bytes());
    push_hep_chunk(
        &mut body,
        0x000a,
        &now.timestamp_subsec_micros().to_be_bytes(),
    );
    // Chunk 0x000b: Protocol type (1 = SIP)
    push_hep_chunk(&mut body, 0x000b, &[1]);
    // Chunk 0x000c: Capture agent ID
    push_hep_chunk(&mut body, 0x000c, &node_id.to_be_bytes());
    // Chunk 0x000f: Captured payload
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
    buf.extend_from_slice(&0x0000u16.to_be_bytes()); // Generic vendor ID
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
}
