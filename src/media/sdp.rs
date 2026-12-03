use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, bail};

/// 从 SDP 中提取出的音频媒体端点信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSdp {
    pub remote_rtp: Option<SocketAddr>,
    pub remote_rtcp: Option<SocketAddr>,
    pub is_hold: bool,
}

/// 解析 SDP 中的音频媒体地址（保留所有编码，不做编码限制）。
pub fn parse_sdp(sdp: &str) -> Result<ParsedSdp> {
    let mut session_ip: Option<IpAddr> = None;
    let mut media_ip: Option<IpAddr> = None;
    let mut audio_port: Option<u16> = None;
    let mut rtcp_port: Option<u16> = None;
    let mut rtcp_ip: Option<IpAddr> = None;
    let mut in_audio = false;
    let mut seen_audio = false;
    let mut is_hold = false;

    for raw in sdp.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("m=") {
            if seen_audio && in_audio {
                in_audio = false;
                continue;
            }
            let mut parts = rest.split_whitespace();
            let media = parts.next().unwrap_or("");
            in_audio = media == "audio" && !seen_audio;
            if in_audio {
                seen_audio = true;
                audio_port = parts.next().and_then(|p| p.parse::<u16>().ok());
            }
        } else if let Some(rest) = line.strip_prefix("c=") {
            // c=IN IP4 1.2.3.4[/ttl]
            let ip = rest
                .split_whitespace()
                .nth(2)
                .and_then(|a| a.split('/').next())
                .and_then(|a| a.parse::<IpAddr>().ok());
            if in_audio {
                media_ip = ip;
            } else if !seen_audio {
                session_ip = ip;
            }
        } else if in_audio {
            if let Some(rest) = line.strip_prefix("a=rtcp:") {
                // a=rtcp:40001 [IN IP4 1.2.3.4]
                let mut parts = rest.split_whitespace();
                rtcp_port = parts.next().and_then(|p| p.parse::<u16>().ok());
                if parts.next().is_some() && parts.next().is_some() {
                    rtcp_ip = parts.next().and_then(|a| a.parse::<IpAddr>().ok());
                }
            } else if line == "a=sendonly" || line == "a=inactive" {
                is_hold = true;
            }
        }
    }

    if !seen_audio {
        bail!("SDP 中缺少 m=audio 媒体行");
    }

    let ip = media_ip.or(session_ip);
    if ip.is_some_and(|a| a.is_unspecified()) {
        is_hold = true;
    }

    let remote_rtp = match (ip, audio_port) {
        (Some(ip), Some(port)) if port != 0 && !ip.is_unspecified() => {
            Some(SocketAddr::new(ip, port))
        }
        _ => None,
    };

    let remote_rtcp = match (rtcp_ip.or(ip), rtcp_port, audio_port) {
        (Some(ip), Some(p), _) if p != 0 && !ip.is_unspecified() => Some(SocketAddr::new(ip, p)),
        (Some(ip), None, Some(p)) if p != 0 && p < u16::MAX && !ip.is_unspecified() => {
            Some(SocketAddr::new(ip, p + 1))
        }
        _ => None,
    };

    Ok(ParsedSdp {
        remote_rtp,
        remote_rtcp,
        is_hold,
    })
}

/// 边界 SDP 重写：隐藏原端 IP，把 `o=`、`c=`、`m=audio`、`a=rtcp` 替换为指定 Realm 的宣告地址与分配端口，
/// 同时完整保留所有编解码、rtpmap、fmtp、telephone-event(DTMF) 与方向属性。
pub fn rewrite_sdp(
    raw_sdp: &str,
    advertise_ip: IpAddr,
    rtp_port: u16,
    rtcp_port: Option<u16>,
) -> Result<String> {
    let ip_ver = if advertise_ip.is_ipv6() { "IP6" } else { "IP4" };
    let mut out = String::with_capacity(raw_sdp.len() + 64);
    let mut in_audio = false;
    let mut seen_audio = false;

    for raw in raw_sdp.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("o=") {
            // o=<username> <sess-id> <sess-version> <nettype> <addrtype> <unicast-address>
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 6 {
                out.push_str(&format!(
                    "o=rustsbc {} {} IN {} {}\r\n",
                    parts[1], parts[2], ip_ver, advertise_ip
                ));
            } else {
                out.push_str(&format!("o=rustsbc 1 1 IN {ip_ver} {advertise_ip}\r\n"));
            }
            continue;
        }

        if line.starts_with("c=") {
            out.push_str(&format!("c=IN {ip_ver} {advertise_ip}\r\n"));
            continue;
        }

        if let Some(rest) = line.strip_prefix("m=") {
            if seen_audio && in_audio {
                in_audio = false;
            }
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 4 && parts[0] == "audio" && !seen_audio {
                seen_audio = true;
                in_audio = true;
                let orig_port = parts[1].parse::<u16>().unwrap_or(0);
                let target_port = if orig_port == 0 { 0 } else { rtp_port };
                out.push_str(&format!(
                    "m=audio {} {} {}\r\n",
                    target_port,
                    parts[2],
                    parts[3..].join(" ")
                ));
                continue;
            }
        }

        if in_audio && line.starts_with("a=rtcp:") {
            if let Some(rp) = rtcp_port {
                out.push_str(&format!("a=rtcp:{rp} IN {ip_ver} {advertise_ip}\r\n"));
            }
            continue;
        }

        out.push_str(line);
        out.push_str("\r\n");
    }

    if !seen_audio {
        bail!("SDP 重写失败：缺少 m=audio 媒体行");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SDP: &str = "v=0\r\n\
o=freeswitch 12345 1 IN IP4 172.16.0.20\r\n\
s=FreeSWITCH\r\n\
c=IN IP4 172.16.0.20\r\n\
t=0 0\r\n\
m=audio 25000 RTP/AVP 8 0 101\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=fmtp:101 0-16\r\n\
a=rtcp:25001 IN IP4 172.16.0.20\r\n\
a=ptime:20\r\n\
a=sendrecv\r\n";

    #[test]
    fn parse_and_rewrite_hides_origin_and_preserves_codecs() {
        let parsed = parse_sdp(SAMPLE_SDP).unwrap();
        assert_eq!(
            parsed.remote_rtp,
            Some("172.16.0.20:25000".parse().unwrap())
        );
        assert_eq!(
            parsed.remote_rtcp,
            Some("172.16.0.20:25001".parse().unwrap())
        );
        assert!(!parsed.is_hold);

        let rewritten =
            rewrite_sdp(SAMPLE_SDP, "1.2.3.4".parse().unwrap(), 30000, Some(30001)).unwrap();
        assert!(!rewritten.contains("172.16.0.20"));
        assert!(rewritten.contains("o=rustsbc 12345 1 IN IP4 1.2.3.4\r\n"));
        assert!(rewritten.contains("c=IN IP4 1.2.3.4\r\n"));
        assert!(rewritten.contains("m=audio 30000 RTP/AVP 8 0 101\r\n"));
        assert!(rewritten.contains("a=rtpmap:101 telephone-event/8000\r\n"));
        assert!(rewritten.contains("a=rtcp:30001 IN IP4 1.2.3.4\r\n"));
    }
}
