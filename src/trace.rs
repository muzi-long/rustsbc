use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use rusqlite::{Connection, params};
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::warn;

const TRACE_QUEUE_CAP: usize = 4096;
const BATCH_MAX_SIZE: usize = 128;
const BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
const RETENTION_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_MAX_ROWS: i64 = 50_000;
const DEFAULT_RETENTION_HOURS: i64 = 72;
const MAX_CALL_ID_ALIASES: usize = 4096;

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

enum WriterCmd {
    Event(Box<SipTraceEvent>),
    Flush(std::sync::mpsc::Sender<()>),
}

/// 独立 SQLite (`traces.db`, WAL) + 异步有界队列批量写入的 SIP 信令追踪存储：
/// - SIP 主路径仅 `try_send`，绝不阻塞或 OOM；
/// - 与业务配置库 `rustsbc.db` 物理分离，无锁竞争；
/// - 自动按时间（72h）与行数上限（50,000）滚动清理防磁盘膨胀。
pub struct SipTraceBuffer {
    read_conn: Arc<Mutex<Connection>>,
    tx: mpsc::Sender<WriterCmd>,
    call_id_aliases: Mutex<HashMap<String, String>>,
    hep_sock: Option<UdpSocket>,
}

impl SipTraceBuffer {
    /// 基于主库路径自动在同目录创建 `traces.db`（或在单测中传 `:memory:`）。
    pub fn open_beside(main_db_path: &Path) -> anyhow::Result<Self> {
        let trace_path = if main_db_path.to_string_lossy() == ":memory:" {
            main_db_path.to_path_buf()
        } else {
            let parent = main_db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;
            parent.join("traces.db")
        };
        Self::open(&trace_path)
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && path.to_string_lossy() != ":memory:"
        {
            std::fs::create_dir_all(parent)?;
        }
        let writer_conn = open_trace_conn(path)?;
        let read_conn = if path.to_string_lossy() == ":memory:" {
            // 仅单测 :memory: 共用连接
            Arc::new(Mutex::new(writer_conn))
        } else {
            let reader = open_trace_conn(path)?;
            let (tx, rx) = mpsc::channel::<WriterCmd>(TRACE_QUEUE_CAP);
            spawn_writer_thread(writer_conn, rx);
            return Ok(Self {
                read_conn: Arc::new(Mutex::new(reader)),
                tx,
                call_id_aliases: Mutex::new(HashMap::new()),
                hep_sock: bind_hep_sock(),
            });
        };

        let (tx, mut rx) = mpsc::channel::<WriterCmd>(TRACE_QUEUE_CAP);
        let shared_conn = read_conn.clone();
        std::thread::Builder::new()
            .name("rustsbc-trace-mem".into())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        WriterCmd::Event(ev) => {
                            let conn = shared_conn.lock().expect("trace conn lock");
                            let _ = insert_batch(&conn, std::slice::from_ref(ev.as_ref()));
                        }
                        WriterCmd::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            })?;

        Ok(Self {
            read_conn,
            tx,
            call_id_aliases: Mutex::new(HashMap::new()),
            hep_sock: bind_hep_sock(),
        })
    }

    /// 供单测快速构造内存 SQLite 实例。
    pub fn in_memory() -> Self {
        Self::open(Path::new(":memory:")).expect("open in-memory trace db")
    }

    /// 等待异步写入队列刷盘（用于测试断言与优雅停机）。
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        if self.tx.try_send(WriterCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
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
            seq: 0,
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
        // 非阻塞入队：极端洪泛时宁可丢弃追踪事件，也不阻塞真实通话或导致内存暴涨
        let _ = self.tx.try_send(WriterCmd::Event(Box::new(ev)));
    }

    pub fn query(&self, filter: Option<&str>, limit: usize) -> Vec<SipTraceEvent> {
        self.flush();
        let conn = self.read_conn.lock().expect("trace read lock");
        let needle = filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_ascii_lowercase()));

        let sql = if needle.is_some() {
            "SELECT seq, timestamp, timestamp_ms, session_id, leg, direction, realm, call_id, method_or_status, from_user, to_user, peer_addr, raw_message
             FROM sip_traces
             WHERE lower(session_id) LIKE ?1
                OR lower(call_id) LIKE ?1
                OR lower(from_user) LIKE ?1
                OR lower(to_user) LIKE ?1
                OR lower(method_or_status) LIKE ?1
                OR lower(peer_addr) LIKE ?1
             ORDER BY seq DESC
             LIMIT ?2"
        } else {
            "SELECT seq, timestamp, timestamp_ms, session_id, leg, direction, realm, call_id, method_or_status, from_user, to_user, peer_addr, raw_message
             FROM sip_traces
             ORDER BY seq DESC
             LIMIT ?1"
        };

        let Ok(mut stmt) = conn.prepare(sql) else {
            return Vec::new();
        };
        let rows = if let Some(pat) = needle {
            stmt.query_map(params![pat, limit as i64], map_trace_row)
        } else {
            stmt.query_map(params![limit as i64], map_trace_row)
        };
        rows.map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// 按 `session_id` 合并通话/注册记录（直接走 SQLite 索引聚合，零内存堆积）。
    pub fn list_sessions(
        &self,
        filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Vec<SipTraceSessionSummary> {
        self.flush();
        let conn = self.read_conn.lock().expect("trace read lock");

        // 先按最新活动时间取出最近的候选 session_id（适当放大窗口用于 kind/关键词过滤）
        let fetch_limit = (limit * 4).clamp(50, 1000) as i64;
        let Ok(mut id_stmt) = conn.prepare(
            "SELECT session_id, MAX(seq) AS last_seq
             FROM sip_traces
             GROUP BY session_id
             ORDER BY last_seq DESC
             LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let session_ids: Vec<String> = id_stmt
            .query_map(params![fetch_limit], |r| r.get::<_, String>(0))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();

        let needle = filter.map(|s| s.trim().to_ascii_lowercase());
        let kind_want = kind_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        let Ok(mut ev_stmt) = conn.prepare(
            "SELECT seq, timestamp, timestamp_ms, session_id, leg, direction, realm, call_id, method_or_status, from_user, to_user, peer_addr, ''
             FROM sip_traces
             WHERE session_id = ?1
             ORDER BY seq ASC",
        ) else {
            return Vec::new();
        };

        let mut out = Vec::with_capacity(limit);
        for sid in session_ids {
            let events: Vec<SipTraceEvent> = ev_stmt
                .query_map(params![sid], map_trace_row)
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            let refs: Vec<&SipTraceEvent> = events.iter().collect();
            let Some(summary) = build_summary(&refs) else {
                continue;
            };
            if let Some(ref kw) = kind_want
                && summary.kind != *kw
            {
                continue;
            }
            if let Some(ref n) = needle
                && !n.is_empty()
            {
                let matched = summary.session_id.to_ascii_lowercase().contains(n)
                    || summary.from_user.to_ascii_lowercase().contains(n)
                    || summary.to_user.to_ascii_lowercase().contains(n)
                    || summary.status.to_ascii_lowercase().contains(n)
                    || summary.realm.to_ascii_lowercase().contains(n)
                    || events
                        .iter()
                        .any(|e| e.peer_addr.to_ascii_lowercase().contains(n));
                if !matched {
                    continue;
                }
            }
            out.push(summary);
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    /// 获取单通通话/注册的完整时序事件（按 seq 正序，含完整 SIP/SDP 原文）。
    pub fn get_session(&self, session_id: &str) -> Option<SipTraceSessionDetail> {
        self.flush();
        let conn = self.read_conn.lock().expect("trace read lock");
        let mut stmt = conn
            .prepare(
                "SELECT seq, timestamp, timestamp_ms, session_id, leg, direction, realm, call_id, method_or_status, from_user, to_user, peer_addr, raw_message
                 FROM sip_traces
                 WHERE session_id = ?1
                 ORDER BY seq ASC",
            )
            .ok()?;
        let events: Vec<SipTraceEvent> = stmt
            .query_map(params![session_id], map_trace_row)
            .ok()?
            .filter_map(Result::ok)
            .collect();
        let refs: Vec<&SipTraceEvent> = events.iter().collect();
        let summary = build_summary(&refs)?;
        Some(SipTraceSessionDetail { summary, events })
    }
}

fn open_trace_conn(path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(3))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS sip_traces (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             timestamp TEXT NOT NULL,
             timestamp_ms INTEGER NOT NULL,
             session_id TEXT NOT NULL,
             leg TEXT NOT NULL,
             direction TEXT NOT NULL,
             realm TEXT NOT NULL,
             call_id TEXT NOT NULL,
             method_or_status TEXT NOT NULL,
             from_user TEXT NOT NULL,
             to_user TEXT NOT NULL,
             peer_addr TEXT NOT NULL,
             raw_message TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_sip_traces_session_seq ON sip_traces(session_id, seq);
         CREATE INDEX IF NOT EXISTS idx_sip_traces_ts ON sip_traces(timestamp_ms);",
    )?;
    Ok(conn)
}

fn spawn_writer_thread(mut conn: Connection, mut rx: mpsc::Receiver<WriterCmd>) {
    let _ = std::thread::Builder::new()
        .name("rustsbc-trace-writer".into())
        .spawn(move || {
            let mut batch: Vec<SipTraceEvent> = Vec::with_capacity(BATCH_MAX_SIZE);
            let mut last_flush = Instant::now();
            let mut last_prune = Instant::now();

            loop {
                match rx.try_recv() {
                    Ok(WriterCmd::Event(ev)) => {
                        batch.push(*ev);
                        if batch.len() >= BATCH_MAX_SIZE {
                            flush_batch(&mut conn, &mut batch);
                            last_flush = Instant::now();
                        }
                    }
                    Ok(WriterCmd::Flush(ack)) => {
                        flush_batch(&mut conn, &mut batch);
                        last_flush = Instant::now();
                        let _ = ack.send(());
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        if !batch.is_empty() && last_flush.elapsed() >= BATCH_FLUSH_INTERVAL {
                            flush_batch(&mut conn, &mut batch);
                            last_flush = Instant::now();
                        }
                        if last_prune.elapsed() >= RETENTION_CHECK_INTERVAL {
                            prune_old_traces(&conn, DEFAULT_RETENTION_HOURS, DEFAULT_MAX_ROWS);
                            last_prune = Instant::now();
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flush_batch(&mut conn, &mut batch);
                        break;
                    }
                }
            }
        });
}

fn flush_batch(conn: &mut Connection, batch: &mut Vec<SipTraceEvent>) {
    if batch.is_empty() {
        return;
    }
    if let Err(e) = insert_batch_tx(conn, batch) {
        warn!(error = %e, count = batch.len(), "failed to persist SIP trace batch");
    }
    batch.clear();
}

fn insert_batch_tx(conn: &mut Connection, events: &[SipTraceEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    insert_batch(&tx, events)?;
    tx.commit()
}

fn insert_batch(conn: &Connection, events: &[SipTraceEvent]) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO sip_traces (
            timestamp, timestamp_ms, session_id, leg, direction, realm,
            call_id, method_or_status, from_user, to_user, peer_addr, raw_message
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    for ev in events {
        stmt.execute(params![
            ev.timestamp,
            ev.timestamp_ms,
            ev.session_id,
            ev.leg,
            ev.direction,
            ev.realm,
            ev.call_id,
            ev.method_or_status,
            ev.from_user,
            ev.to_user,
            ev.peer_addr,
            ev.raw_message,
        ])?;
    }
    Ok(())
}

fn prune_old_traces(conn: &Connection, retention_hours: i64, max_rows: i64) {
    let cutoff_ms = (Utc::now() - chrono::Duration::hours(retention_hours)).timestamp_millis();
    let _ = conn.execute(
        "DELETE FROM sip_traces WHERE timestamp_ms < ?1",
        params![cutoff_ms],
    );
    let _ = conn.execute(
        "DELETE FROM sip_traces
         WHERE seq <= COALESCE(
             (SELECT seq FROM sip_traces ORDER BY seq DESC LIMIT 1 OFFSET ?1),
             -1
         )",
        params![max_rows],
    );
}

fn map_trace_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SipTraceEvent> {
    Ok(SipTraceEvent {
        seq: r.get::<_, i64>(0)? as u64,
        timestamp: r.get(1)?,
        timestamp_ms: r.get(2)?,
        session_id: r.get(3)?,
        leg: r.get(4)?,
        direction: r.get(5)?,
        realm: r.get(6)?,
        call_id: r.get(7)?,
        method_or_status: r.get(8)?,
        from_user: r.get(9)?,
        to_user: r.get(10)?,
        peer_addr: r.get(11)?,
        raw_message: r.get(12)?,
    })
}

fn bind_hep_sock() -> Option<UdpSocket> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = s.set_nonblocking(true);
    Some(s)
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
    fn trace_persists_to_sqlite_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let trace_db = dir.path().join("traces.db");
        {
            let buf = SipTraceBuffer::open(&trace_db).unwrap();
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
            buf.flush();
        }

        // 模拟进程重启：重新打开 traces.db，所有历史会话与明细完整保留
        let reopened = SipTraceBuffer::open(&trace_db).unwrap();
        let sessions = reopened.list_sessions(None, Some("call"), 20);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].event_count, 3);
        assert_eq!(sessions[0].status, "BYE");
        assert_eq!(sessions[0].legs, vec!["A", "B"]);

        let detail = reopened.get_session("leg-a-cid").unwrap();
        assert_eq!(detail.events.len(), 3);
        assert_eq!(detail.events[0].raw_message, "INVITE A");
        assert_eq!(detail.events[2].raw_message, "BYE B");
    }
}
