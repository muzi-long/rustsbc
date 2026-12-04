use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::media::{Direction, MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::media::rtp::{MediaStats, PortAllocator, SymmetricLatch};

const RTP_VERSION: u8 = 2;

/// 检测 SDP 是否为 WebRTC（包含 RTP/SAVPF 或 ICE/DTLS 属性）。
pub fn is_webrtc_sdp(sdp: &str) -> bool {
    sdp.contains("SAVPF") || sdp.contains("a=ice-ufrag:") || sdp.contains("a=fingerprint:")
}

/// 从普通 RTP 包中解析最小 RFC 3550 头信息与 payload 切片。
fn parse_raw_rtp(buf: &[u8]) -> Option<(bool, u8, u16, u32, &[u8])> {
    if buf.len() < 12 || (buf[0] >> 6) != RTP_VERSION {
        return None;
    }
    let padding = (buf[0] & 0x20) != 0;
    let extension = (buf[0] & 0x10) != 0;
    let cc = (buf[0] & 0x0F) as usize;
    let marker = (buf[1] & 0x80) != 0;
    let pt = buf[1] & 0x7F;
    let seq = u16::from_be_bytes([buf[2], buf[3]]);
    let ts = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut off = 12 + cc * 4;
    if buf.len() < off {
        return None;
    }
    if extension {
        if buf.len() < off + 4 {
            return None;
        }
        let words = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4 + words * 4;
        if buf.len() < off {
            return None;
        }
    }
    let mut end = buf.len();
    if padding {
        let pad = *buf.last()? as usize;
        if pad == 0 || end < off + pad {
            return None;
        }
        end -= pad;
    }
    Some((marker, pt, seq, ts, &buf[off..end]))
}

/// 将 str0m 解密出的 RTP 包序列化为标准 RFC 3550 明文 UDP 包。
fn build_raw_rtp(pt: u8, marker: bool, seq: u16, ts: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.push(RTP_VERSION << 6);
    out.push(((marker as u8) << 7) | (pt & 0x7F));
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// 生成给明文 RTP 侧（如 FreeSWITCH / SIP Trunk）的 SDP（支持 PCMA / PCMU / Opus / telephone-event）。
pub fn build_plain_rtp_sdp(advertise_ip: IpAddr, rtp_port: u16) -> String {
    let ip_ver = if advertise_ip.is_ipv6() { "IP6" } else { "IP4" };
    format!(
        "v=0\r\n\
         o=rustsbc 1000 1 IN {ip_ver} {advertise_ip}\r\n\
         s=rustsbc-webrtc-gw\r\n\
         c=IN {ip_ver} {advertise_ip}\r\n\
         t=0 0\r\n\
         m=audio {rtp_port} RTP/AVP 8 0 111 101\r\n\
         a=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:111 opus/48000/2\r\n\
         a=rtpmap:101 telephone-event/8000\r\n\
         a=fmtp:101 0-16\r\n\
         a=ptime:20\r\n\
         a=sendrecv\r\n"
    )
}

#[derive(Debug)]
struct WebRtcCounters {
    webrtc_rx_packets: AtomicU64,
    plain_rx_packets: AtomicU64,
    webrtc_rx_bytes: AtomicU64,
    plain_rx_bytes: AtomicU64,
    last_rtp_ms: AtomicU64,
}

/// WebRTC（ICE-Lite + DTLS-SRTP + RTCP-mux）↔ Plain RTP/AVP 零转码双向桥接器。
pub struct WebRtcBridge {
    plain_port: u16,
    webrtc_port: u16,
    plain_latch: Arc<Mutex<SymmetricLatch>>,
    counters: Arc<WebRtcCounters>,
    started_at: Instant,
    answer_tx: Mutex<Option<oneshot::Sender<String>>>,
    cancel: CancellationToken,
}

impl WebRtcBridge {
    fn build_rtc(local_candidate_addr: SocketAddr) -> Result<Rtc> {
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_pcma(true, false)
            .enable_pcmu(true, false)
            .enable_opus(true, false)
            .enable_g722(true, false)
            .build(Instant::now());
        let cand = Candidate::host(local_candidate_addr, "udp")
            .context("构建 WebRTC ICE-Lite host candidate 失败")?;
        rtc.add_local_candidate(cand);
        Ok(rtc)
    }

    /// 场景 1：入局为 WebRTC Offer（如浏览器 JsSIP），出局为明文 RTP（如内网 FreeSWITCH/Trunk）。
    /// 返回 `(bridge, webrtc_answer_sdp, plain_offer_sdp)`。
    pub async fn start_from_webrtc_offer(
        webrtc_alloc: &PortAllocator,
        plain_alloc: &PortAllocator,
        webrtc_adv_ip: IpAddr,
        plain_adv_ip: IpAddr,
        webrtc_offer_sdp: &str,
    ) -> Result<(Self, String, String)> {
        let (webrtc_sock, _unused_rtcp) = webrtc_alloc.bind_pair().await?;
        let (plain_sock, _plain_rtcp) = plain_alloc.bind_pair().await?;

        let webrtc_local = webrtc_sock.local_addr()?;
        let webrtc_cand = SocketAddr::new(webrtc_adv_ip, webrtc_local.port());
        let plain_port = plain_sock.local_addr()?.port();

        let mut rtc = Self::build_rtc(webrtc_cand)?;
        let offer = SdpOffer::from_sdp_string(webrtc_offer_sdp)
            .map_err(|e| anyhow!("解析 WebRTC SDP Offer 失败: {e}"))?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| anyhow!("生成 WebRTC SDP Answer 失败: {e}"))?;
        let webrtc_answer_sdp = answer.to_sdp_string();
        let plain_offer_sdp = build_plain_rtp_sdp(plain_adv_ip, plain_port);

        let bridge = Self::spawn_loop(
            rtc,
            webrtc_sock,
            plain_sock,
            webrtc_cand,
            plain_port,
            None,
            None,
            None,
        );

        info!(
            webrtc_port = webrtc_local.port(),
            plain_port, "WebRTC <-> Plain RTP bridge started (inbound WebRTC)"
        );

        Ok((bridge, webrtc_answer_sdp, plain_offer_sdp))
    }

    /// 场景 2：入局为明文 RTP Offer（如 FreeSWITCH / Trunk），出局呼叫 WebRTC 浏览器。
    /// 返回 `(bridge, webrtc_offer_sdp, plain_answer_sdp)`；收到浏览器 200 OK 后需调用 `accept_webrtc_answer`。
    pub async fn start_to_webrtc_offer(
        webrtc_alloc: &PortAllocator,
        plain_alloc: &PortAllocator,
        webrtc_adv_ip: IpAddr,
        plain_adv_ip: IpAddr,
        initial_plain_remote: Option<SocketAddr>,
    ) -> Result<(Self, String, String)> {
        let (webrtc_sock, _unused_rtcp) = webrtc_alloc.bind_pair().await?;
        let (plain_sock, _plain_rtcp) = plain_alloc.bind_pair().await?;

        let webrtc_local = webrtc_sock.local_addr()?;
        let webrtc_cand = SocketAddr::new(webrtc_adv_ip, webrtc_local.port());
        let plain_port = plain_sock.local_addr()?.port();

        let mut rtc = Self::build_rtc(webrtc_cand)?;
        let mut sdp_api = rtc.sdp_api();
        let mid = sdp_api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (offer, pending) = sdp_api
            .apply()
            .ok_or_else(|| anyhow!("创建 WebRTC SDP Offer 失败"))?;
        let webrtc_offer_sdp = offer.to_sdp_string();
        let plain_answer_sdp = build_plain_rtp_sdp(plain_adv_ip, plain_port);

        let (ans_tx, ans_rx) = oneshot::channel();
        let bridge = Self::spawn_loop(
            rtc,
            webrtc_sock,
            plain_sock,
            webrtc_cand,
            plain_port,
            initial_plain_remote,
            Some(mid),
            Some((pending, ans_rx)),
        );
        *bridge.answer_tx.lock().expect("answer_tx lock") = Some(ans_tx);

        info!(
            webrtc_port = webrtc_local.port(),
            plain_port, "Plain RTP <-> WebRTC bridge started (outbound WebRTC)"
        );

        Ok((bridge, webrtc_offer_sdp, plain_answer_sdp))
    }

    pub fn accept_webrtc_answer(&self, answer_sdp: String) {
        if let Some(tx) = self.answer_tx.lock().expect("answer_tx lock").take() {
            let _ = tx.send(answer_sdp);
        }
    }

    pub fn update_plain_remote(&self, rtp: Option<SocketAddr>) {
        self.plain_latch
            .lock()
            .expect("plain latch")
            .update_sdp(rtp);
    }

    pub fn plain_port(&self) -> u16 {
        self.plain_port
    }

    pub fn webrtc_port(&self) -> u16 {
        self.webrtc_port
    }

    pub fn stats(&self) -> MediaStats {
        MediaStats {
            leg_a_rx_packets: self.counters.webrtc_rx_packets.load(Ordering::Relaxed),
            leg_b_rx_packets: self.counters.plain_rx_packets.load(Ordering::Relaxed),
            leg_a_rx_bytes: self.counters.webrtc_rx_bytes.load(Ordering::Relaxed),
            leg_b_rx_bytes: self.counters.plain_rx_bytes.load(Ordering::Relaxed),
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

    #[allow(clippy::too_many_arguments)]
    fn spawn_loop(
        mut rtc: Rtc,
        webrtc_sock: UdpSocket,
        plain_sock: UdpSocket,
        webrtc_cand: SocketAddr,
        plain_port: u16,
        initial_plain_remote: Option<SocketAddr>,
        mut active_mid: Option<Mid>,
        mut pending_answer: Option<(SdpPendingOffer, oneshot::Receiver<String>)>,
    ) -> Self {
        let webrtc_port = webrtc_cand.port();
        let plain_latch = Arc::new(Mutex::new(SymmetricLatch::new(initial_plain_remote)));
        let started_at = Instant::now();
        let counters = Arc::new(WebRtcCounters {
            webrtc_rx_packets: AtomicU64::new(0),
            plain_rx_packets: AtomicU64::new(0),
            webrtc_rx_bytes: AtomicU64::new(0),
            plain_rx_bytes: AtomicU64::new(0),
            last_rtp_ms: AtomicU64::new(0),
        });
        let cancel = CancellationToken::new();

        let latch_c = plain_latch.clone();
        let counters_c = counters.clone();
        let cancel_c = cancel.clone();

        tokio::spawn(async move {
            let mut webrtc_buf = [0u8; 2048];
            let mut plain_buf = [0u8; 2048];
            let mut tx_seq: u64 = 1;
            let mut connected = false;

            loop {
                // 1. 排空 str0m 所有待处理输出（STUN / DTLS / SRTP / Event）
                let next_timeout = loop {
                    match rtc.poll_output() {
                        Ok(Output::Timeout(t)) => break t,
                        Ok(Output::Transmit(tx)) => {
                            let _ = webrtc_sock.send_to(&tx.contents, tx.destination).await;
                        }
                        Ok(Output::Event(ev)) => match ev {
                            Event::Connected => {
                                connected = true;
                                debug!("WebRTC ICE+DTLS connected");
                            }
                            Event::MediaAdded(m) => {
                                if active_mid.is_none() {
                                    active_mid = Some(m.mid);
                                }
                            }
                            Event::RtpPacket(pkt) => {
                                counters_c.webrtc_rx_packets.fetch_add(1, Ordering::Relaxed);
                                counters_c
                                    .webrtc_rx_bytes
                                    .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                                counters_c.last_rtp_ms.store(
                                    started_at.elapsed().as_millis() as u64,
                                    Ordering::Relaxed,
                                );
                                let dst = latch_c.lock().expect("latch").destination();
                                if let Some(target) = dst {
                                    let raw = build_raw_rtp(
                                        *pkt.header.payload_type,
                                        pkt.header.marker,
                                        pkt.header.sequence_number,
                                        pkt.header.timestamp,
                                        *pkt.header.ssrc,
                                        &pkt.payload,
                                    );
                                    let _ = plain_sock.send_to(&raw, target).await;
                                }
                            }
                            Event::Closed => return,
                            _ => {}
                        },
                        Err(e) => {
                            warn!(error = %e, "str0m poll_output error");
                            return;
                        }
                    }
                };

                let sleep_dur = next_timeout.saturating_duration_since(Instant::now());
                let sleep_fut = tokio::time::sleep(sleep_dur);

                // 等待：取消 / 待接受的 Answer / WebRTC UDP 收包 / 明文 RTP 收包 / 定时器
                if let Some((pending, mut ans_rx)) = pending_answer.take() {
                    tokio::select! {
                        _ = cancel_c.cancelled() => return,
                        ans = &mut ans_rx => {
                            if let Ok(sdp_str) = ans
                                && let Ok(ans_obj) = SdpAnswer::from_sdp_string(&sdp_str)
                                && let Err(e) = rtc.sdp_api().accept_answer(pending, ans_obj)
                            {
                                warn!(error = %e, "accept WebRTC answer failed");
                                return;
                            }
                        }
                        _ = sleep_fut => {
                            pending_answer = Some((pending, ans_rx));
                            let _ = rtc.handle_input(Input::Timeout(Instant::now()));
                        }
                        Ok((n, source)) = webrtc_sock.recv_from(&mut webrtc_buf) => {
                            pending_answer = Some((pending, ans_rx));
                            if let Ok(recv) = Receive::new(Protocol::Udp, source, webrtc_cand, &webrtc_buf[..n]) {
                                let _ = rtc.handle_input(Input::Receive(Instant::now(), recv));
                            }
                        }
                    }
                    continue;
                }

                tokio::select! {
                    _ = cancel_c.cancelled() => return,
                    _ = sleep_fut => {
                        let _ = rtc.handle_input(Input::Timeout(Instant::now()));
                    }
                    Ok((n, source)) = webrtc_sock.recv_from(&mut webrtc_buf) => {
                        if let Ok(recv) = Receive::new(Protocol::Udp, source, webrtc_cand, &webrtc_buf[..n]) {
                            let _ = rtc.handle_input(Input::Receive(Instant::now(), recv));
                        }
                    }
                    Ok((n, source)) = plain_sock.recv_from(&mut plain_buf) => {
                        let now = Instant::now();
                        let accepted = latch_c.lock().expect("latch").accept(source, now);
                        if !accepted || !connected {
                            continue;
                        }
                        if let Some((marker, pt_val, _seq, ts, payload)) = parse_raw_rtp(&plain_buf[..n]) {
                            counters_c.plain_rx_packets.fetch_add(1, Ordering::Relaxed);
                            counters_c.plain_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            counters_c.last_rtp_ms.store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if let Some(mid) = active_mid
                                && let Some(stream_tx) = rtc.direct_api().stream_tx_by_mid(mid, None)
                            {
                                let seq_no: SeqNo = tx_seq.into();
                                tx_seq += 1;
                                let write = RtpWrite::new(
                                    Pt::new_with_value(pt_val),
                                    seq_no,
                                    ts,
                                    now,
                                    payload.to_vec(),
                                )
                                .marker(marker);
                                stream_tx.write_rtp(write);
                            }
                        }
                    }
                }
            }
        });

        Self {
            plain_port,
            webrtc_port,
            plain_latch,
            counters,
            started_at,
            answer_tx: Mutex::new(None),
            cancel,
        }
    }
}

impl Drop for WebRtcBridge {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn webrtc_ice_lite_dtls_srtp_to_plain_rtp_bidirectional_relay() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let alloc_w = PortAllocator::new(lo, 36000, 36100);
        let alloc_p = PortAllocator::new(lo, 36200, 36300);

        // 1. 模拟浏览器全功能 WebRTC 客户端（Full ICE + DTLS + SRTP）
        let browser_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let browser_addr = browser_sock.local_addr().unwrap();
        let mut browser_rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_pcma(true, false)
            .build(Instant::now());
        browser_rtc.add_local_candidate(Candidate::host(browser_addr, "udp").unwrap());
        let mut sdp_api = browser_rtc.sdp_api();
        let browser_mid =
            sdp_api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (offer, pending) = sdp_api.apply().unwrap();
        let offer_str = offer.to_sdp_string();
        assert!(is_webrtc_sdp(&offer_str));

        // 2. 启动 RustSBC WebRtcBridge（ICE-Lite + DTLS-SRTP <-> Plain RTP）
        let (bridge, answer_str, plain_offer) =
            WebRtcBridge::start_from_webrtc_offer(&alloc_w, &alloc_p, lo, lo, &offer_str)
                .await
                .unwrap();
        assert!(is_webrtc_sdp(&answer_str));
        assert!(plain_offer.contains("RTP/AVP"));

        // 浏览器接受 Answer
        let ans = SdpAnswer::from_sdp_string(&answer_str).unwrap();
        browser_rtc.sdp_api().accept_answer(pending, ans).unwrap();

        // 3. 模拟内网 Plain RTP 节点（回显收到的所有明文 RTP 包）
        let plain_peer = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let plain_peer_addr = plain_peer.local_addr().unwrap();
        bridge.update_plain_remote(Some(plain_peer_addr));

        let echo_cancel = CancellationToken::new();
        let ec = echo_cancel.clone();
        let pp = plain_peer.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    _ = ec.cancelled() => break,
                    Ok((n, from)) = pp.recv_from(&mut buf) => {
                        let _ = pp.send_to(&buf[..n], from).await;
                    }
                }
            }
        });

        // 4. 驱动浏览器端完成 ICE + DTLS 握手，发一帧加密 SRTP PCMA，并等待明文回显后再加密返回浏览器
        let payload_sent = vec![0xABu8; 160];
        let mut sent = false;
        let mut received_back: Option<Vec<u8>> = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 2048];

        while Instant::now() < deadline && received_back.is_none() {
            let timeout = loop {
                match browser_rtc.poll_output().unwrap() {
                    Output::Timeout(t) => break t,
                    Output::Transmit(tx) => {
                        browser_sock
                            .send_to(&tx.contents, tx.destination)
                            .await
                            .unwrap();
                    }
                    Output::Event(Event::Connected) => {
                        if !sent {
                            let mut direct = browser_rtc.direct_api();
                            let stx = direct
                                .stream_tx_by_mid(browser_mid, None)
                                .expect("browser stream_tx");
                            stx.write_rtp(RtpWrite::new(
                                Pt::new_with_value(8),
                                1u64.into(),
                                160,
                                Instant::now(),
                                payload_sent.clone(),
                            ));
                            sent = true;
                        }
                    }
                    Output::Event(Event::RtpPacket(pkt)) => {
                        received_back = Some(pkt.payload.to_vec());
                        break Instant::now();
                    }
                    _ => {}
                }
            };
            if received_back.is_some() {
                break;
            }
            let wait = timeout
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {
                    browser_rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
                }
                Ok((n, source)) = browser_sock.recv_from(&mut buf) => {
                    let recv = Receive::new(Protocol::Udp, source, browser_addr, &buf[..n]).unwrap();
                    browser_rtc.handle_input(Input::Receive(Instant::now(), recv)).unwrap();
                }
            }
        }

        echo_cancel.cancel();
        let echoed = received_back.expect("browser must receive SRTP audio echoed via Plain RTP");
        assert_eq!(echoed, payload_sent);
        let st = bridge.stats();
        assert!(st.leg_a_rx_packets >= 1);
        assert!(st.leg_b_rx_packets >= 1);
        bridge.stop();
    }
}
