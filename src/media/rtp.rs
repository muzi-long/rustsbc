use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

const RTP_VERSION: u8 = 2;
const MAX_PACKET_SIZE: usize = 2048;
const LATCH_SILENCE: Duration = Duration::from_secs(1);
const LATCH_MIN_PACKETS: u32 = 5;
const LATCH_MAX_GAP: Duration = Duration::from_millis(200);

/// Realm 级 UDP 端口池：按偶数 RTP + 奇数 RTCP 成对分配。
pub struct PortAllocator {
    bind_ip: IpAddr,
    min: u16,
    max: u16,
    cursor: AtomicU16,
}

impl PortAllocator {
    pub fn new(bind_ip: IpAddr, min: u16, max: u16) -> Self {
        let even_min = if min % 2 == 1 { min + 1 } else { min };
        Self {
            bind_ip,
            min: even_min,
            max,
            cursor: AtomicU16::new(even_min),
        }
    }

    pub fn bind_ip(&self) -> IpAddr {
        self.bind_ip
    }

    /// 绑定一对 (RTP 偶数端口, RTCP 奇数端口) UDP Socket。
    pub async fn bind_pair(&self) -> Result<(UdpSocket, UdpSocket)> {
        if self.min >= self.max {
            bail!("RTP 端口段无效: {}..={}", self.min, self.max);
        }
        let total_pairs = ((self.max - self.min) / 2).max(1) as usize;
        for _ in 0..=total_pairs {
            let port = self.next_even_port();
            if port >= self.max {
                continue;
            }
            let rtp_addr = SocketAddr::new(self.bind_ip, port);
            let rtcp_addr = SocketAddr::new(self.bind_ip, port + 1);
            if let Ok(rtp_sock) = UdpSocket::bind(rtp_addr).await
                && let Ok(rtcp_sock) = UdpSocket::bind(rtcp_addr).await
            {
                return Ok((rtp_sock, rtcp_sock));
            }
        }
        bail!(
            "RTP 端口池耗尽 ({} {}..={})",
            self.bind_ip,
            self.min,
            self.max
        )
    }

    fn next_even_port(&self) -> u16 {
        let mut cur = self.cursor.load(Ordering::Relaxed);
        loop {
            let next = if cur + 2 >= self.max {
                self.min
            } else {
                cur + 2
            };
            match self
                .cursor
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return cur,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// 对称 RTP/RTCP 来源防劫持锁（Latch）：
/// - SDP 声明地址优先于未知地址；
/// - 首次合法包锁定真实 NAT 来源；
/// - 锁定后丢弃其他来源，除非原来源静默 >= 1s 且新来源连续发送 5 包；
/// - re-INVITE 变更远端 SDP 时重置。
#[derive(Debug)]
pub struct SymmetricLatch {
    sdp: Option<SocketAddr>,
    current: Option<SocketAddr>,
    last_rx: Option<Instant>,
    candidate: Option<(SocketAddr, u32, Instant)>,
}

impl SymmetricLatch {
    pub fn new(sdp: Option<SocketAddr>) -> Self {
        Self {
            sdp,
            current: None,
            last_rx: None,
            candidate: None,
        }
    }

    pub fn destination(&self) -> Option<SocketAddr> {
        self.current.or(self.sdp)
    }

    pub fn update_sdp(&mut self, sdp: Option<SocketAddr>) {
        if self.sdp != sdp {
            *self = Self::new(sdp);
        }
    }

    pub fn accept(&mut self, from: SocketAddr, now: Instant) -> bool {
        if self.current == Some(from) {
            self.last_rx = Some(now);
            self.candidate = None;
            return true;
        }
        let silent = self
            .last_rx
            .is_none_or(|t| now.saturating_duration_since(t) >= LATCH_SILENCE);
        let take = if self.current.is_none() || self.sdp == Some(from) {
            true
        } else {
            let count = match self.candidate {
                Some((addr, n, last))
                    if addr == from && now.saturating_duration_since(last) <= LATCH_MAX_GAP =>
                {
                    n + 1
                }
                _ => 1,
            };
            self.candidate = Some((from, count, now));
            silent && count >= LATCH_MIN_PACKETS
        };
        if !take {
            return false;
        }
        debug!(%from, prev = ?self.current, "media latch locked");
        self.current = Some(from);
        self.last_rx = Some(now);
        self.candidate = None;
        true
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct MediaStats {
    pub leg_a_rx_packets: u64,
    pub leg_b_rx_packets: u64,
    pub leg_a_rx_bytes: u64,
    pub leg_b_rx_bytes: u64,
}

#[derive(Debug)]
struct BridgeCounters {
    leg_a_rx_packets: AtomicU64,
    leg_b_rx_packets: AtomicU64,
    leg_a_rx_bytes: AtomicU64,
    leg_b_rx_bytes: AtomicU64,
    /// 最近一次收到任意一侧 RTP 包的时间（距启动的毫秒数）
    last_rtp_ms: AtomicU64,
}

/// 零转码双向 RTP/RTCP 中继桥（连接 B2BUA 的 A 腿与 B 腿）。
pub struct MediaBridge {
    leg_a_ports: (u16, u16),
    leg_b_ports: (u16, u16),
    latch_a_rtp: Arc<Mutex<SymmetricLatch>>,
    latch_b_rtp: Arc<Mutex<SymmetricLatch>>,
    latch_a_rtcp: Arc<Mutex<SymmetricLatch>>,
    latch_b_rtcp: Arc<Mutex<SymmetricLatch>>,
    counters: Arc<BridgeCounters>,
    started_at: Instant,
    cancel: CancellationToken,
}

impl MediaBridge {
    pub async fn start(
        alloc_a: &PortAllocator,
        alloc_b: &PortAllocator,
        initial_a_rtp: Option<SocketAddr>,
        initial_a_rtcp: Option<SocketAddr>,
    ) -> Result<Self> {
        let (a_rtp, a_rtcp) = alloc_a.bind_pair().await?;
        let (b_rtp, b_rtcp) = alloc_b.bind_pair().await?;

        let leg_a_ports = (a_rtp.local_addr()?.port(), a_rtcp.local_addr()?.port());
        let leg_b_ports = (b_rtp.local_addr()?.port(), b_rtcp.local_addr()?.port());

        let a_rtp = Arc::new(a_rtp);
        let b_rtp = Arc::new(b_rtp);
        let a_rtcp = Arc::new(a_rtcp);
        let b_rtcp = Arc::new(b_rtcp);

        let latch_a_rtp = Arc::new(Mutex::new(SymmetricLatch::new(initial_a_rtp)));
        let latch_b_rtp = Arc::new(Mutex::new(SymmetricLatch::new(None)));
        let latch_a_rtcp = Arc::new(Mutex::new(SymmetricLatch::new(initial_a_rtcp)));
        let latch_b_rtcp = Arc::new(Mutex::new(SymmetricLatch::new(None)));

        let started_at = Instant::now();
        let counters = Arc::new(BridgeCounters {
            leg_a_rx_packets: AtomicU64::new(0),
            leg_b_rx_packets: AtomicU64::new(0),
            leg_a_rx_bytes: AtomicU64::new(0),
            leg_b_rx_bytes: AtomicU64::new(0),
            last_rtp_ms: AtomicU64::new(0),
        });
        let cancel = CancellationToken::new();

        // A -> B RTP
        tokio::spawn(relay_loop(
            a_rtp.clone(),
            b_rtp.clone(),
            latch_a_rtp.clone(),
            latch_b_rtp.clone(),
            counters.clone(),
            true,
            true,
            started_at,
            cancel.clone(),
        ));
        // B -> A RTP
        tokio::spawn(relay_loop(
            b_rtp.clone(),
            a_rtp.clone(),
            latch_b_rtp.clone(),
            latch_a_rtp.clone(),
            counters.clone(),
            false,
            true,
            started_at,
            cancel.clone(),
        ));
        // A -> B RTCP
        tokio::spawn(relay_loop(
            a_rtcp.clone(),
            b_rtcp.clone(),
            latch_a_rtcp.clone(),
            latch_b_rtcp.clone(),
            counters.clone(),
            true,
            false,
            started_at,
            cancel.clone(),
        ));
        // B -> A RTCP
        tokio::spawn(relay_loop(
            b_rtcp.clone(),
            a_rtcp.clone(),
            latch_b_rtcp.clone(),
            latch_a_rtcp.clone(),
            counters.clone(),
            false,
            false,
            started_at,
            cancel.clone(),
        ));

        info!(
            leg_a_rtp = leg_a_ports.0,
            leg_b_rtp = leg_b_ports.0,
            "media bridge started"
        );

        Ok(Self {
            leg_a_ports,
            leg_b_ports,
            latch_a_rtp,
            latch_b_rtp,
            latch_a_rtcp,
            latch_b_rtcp,
            counters,
            started_at,
            cancel,
        })
    }

    pub fn leg_a_ports(&self) -> (u16, u16) {
        self.leg_a_ports
    }

    pub fn leg_b_ports(&self) -> (u16, u16) {
        self.leg_b_ports
    }

    pub fn update_leg_a_remote(&self, rtp: Option<SocketAddr>, rtcp: Option<SocketAddr>) {
        self.latch_a_rtp.lock().expect("latch").update_sdp(rtp);
        self.latch_a_rtcp.lock().expect("latch").update_sdp(rtcp);
    }

    pub fn update_leg_b_remote(&self, rtp: Option<SocketAddr>, rtcp: Option<SocketAddr>) {
        self.latch_b_rtp.lock().expect("latch").update_sdp(rtp);
        self.latch_b_rtcp.lock().expect("latch").update_sdp(rtcp);
    }

    pub fn stats(&self) -> MediaStats {
        MediaStats {
            leg_a_rx_packets: self.counters.leg_a_rx_packets.load(Ordering::Relaxed),
            leg_b_rx_packets: self.counters.leg_b_rx_packets.load(Ordering::Relaxed),
            leg_a_rx_bytes: self.counters.leg_a_rx_bytes.load(Ordering::Relaxed),
            leg_b_rx_bytes: self.counters.leg_b_rx_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn idle_duration(&self) -> Duration {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let last_ms = self.counters.last_rtp_ms.load(Ordering::Relaxed);
        Duration::from_millis(elapsed_ms.saturating_sub(last_ms))
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for MediaBridge {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_loop(
    rx_sock: Arc<UdpSocket>,
    tx_sock: Arc<UdpSocket>,
    rx_latch: Arc<Mutex<SymmetricLatch>>,
    tx_latch: Arc<Mutex<SymmetricLatch>>,
    counters: Arc<BridgeCounters>,
    is_leg_a: bool,
    is_rtp: bool,
    started_at: Instant,
    cancel: CancellationToken,
) {
    let mut buf = [0u8; MAX_PACKET_SIZE];
    loop {
        let recv = tokio::select! {
            _ = cancel.cancelled() => return,
            r = rx_sock.recv_from(&mut buf) => r,
        };
        let Ok((n, from)) = recv else {
            continue;
        };
        if n < 8 || (buf[0] >> 6) != RTP_VERSION {
            continue;
        }
        let now = Instant::now();
        let accepted = rx_latch.lock().expect("latch").accept(from, now);
        if !accepted {
            continue;
        }
        if is_rtp {
            counters
                .last_rtp_ms
                .store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
            if is_leg_a {
                counters.leg_a_rx_packets.fetch_add(1, Ordering::Relaxed);
                counters
                    .leg_a_rx_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
            } else {
                counters.leg_b_rx_packets.fetch_add(1, Ordering::Relaxed);
                counters
                    .leg_b_rx_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        let dst = tx_latch.lock().expect("latch").destination();
        if let Some(target) = dst {
            let _ = tx_sock.send_to(&buf[..n], target).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_rtp_packet(seq: u16) -> Vec<u8> {
        let mut p = vec![0x80, 0x08]; // V=2, PT=8 (PCMA)
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes()); // ts
        p.extend_from_slice(&0x1234_5678u32.to_be_bytes()); // ssrc
        p.extend_from_slice(&[0x55; 160]);
        p
    }

    #[tokio::test]
    async fn media_bridge_relays_bidirectionally_and_blocks_spoof() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let alloc_a = PortAllocator::new(lo, 32000, 32100);
        let alloc_b = PortAllocator::new(lo, 32200, 32300);

        let ep_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ep_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let bridge = MediaBridge::start(&alloc_a, &alloc_b, Some(ep_a.local_addr().unwrap()), None)
            .await
            .unwrap();
        bridge.update_leg_b_remote(Some(ep_b.local_addr().unwrap()), None);

        let a_dst = SocketAddr::new(lo, bridge.leg_a_ports().0);
        let b_dst = SocketAddr::new(lo, bridge.leg_b_ports().0);

        // A -> B
        let pkt_a = fake_rtp_packet(1);
        ep_a.send_to(&pkt_a, a_dst).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), ep_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], pkt_a.as_slice());

        // B -> A
        let pkt_b = fake_rtp_packet(2);
        ep_b.send_to(&pkt_b, b_dst).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), ep_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], pkt_b.as_slice());

        // Spoofed packet to Leg A port must be dropped
        spoof.send_to(&fake_rtp_packet(99), a_dst).await.unwrap();
        let res = tokio::time::timeout(Duration::from_millis(150), ep_b.recv_from(&mut buf)).await;
        assert!(res.is_err(), "spoofed RTP should not be forwarded");

        let st = bridge.stats();
        assert_eq!(st.leg_a_rx_packets, 1);
        assert_eq!(st.leg_b_rx_packets, 1);
        bridge.stop();
    }
}
