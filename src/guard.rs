use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use ipnet::IpNet;

use crate::config::SecurityConfig;
use crate::storage::SecurityBan;

const MAX_RATE_ENTRIES: usize = 65_536;
const STALE_ENTRY_AGE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardReason {
    Banned,
    DeniedCidr,
    NotAllowedCidr,
    ScannerUserAgent,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    Drop(GuardReason),
}

#[derive(Debug, Clone)]
struct BanEntry {
    net: IpNet,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// 入口边界防护：在 SIP 事务/会话创建前过滤封禁 IP、ACL、扫描器 UA 与高频洪泛。
pub struct EdgeGuard {
    bans: ArcSwap<Vec<BanEntry>>,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl Default for EdgeGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeGuard {
    pub fn new() -> Self {
        Self {
            bans: ArcSwap::from_pointee(Vec::new()),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// 从 SQLite 封禁表同步最新黑名单快照（无锁读，写入原子替换）。
    pub fn sync_bans(&self, records: &[SecurityBan]) {
        let now = Utc::now();
        let parsed: Vec<BanEntry> = records
            .iter()
            .filter_map(|r| {
                let net = parse_ip_or_cidr(&r.ip)?;
                let expires_at = r
                    .expires_at
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                if expires_at.is_some_and(|exp| exp <= now) {
                    return None;
                }
                Some(BanEntry { net, expires_at })
            })
            .collect();
        self.bans.store(Arc::new(parsed));
    }

    pub fn check(
        &self,
        cfg: &SecurityConfig,
        source_ip: IpAddr,
        user_agent: Option<&str>,
    ) -> GuardDecision {
        self.check_at(cfg, source_ip, user_agent, Instant::now(), Utc::now())
    }

    pub fn check_at(
        &self,
        cfg: &SecurityConfig,
        source_ip: IpAddr,
        user_agent: Option<&str>,
        now_mono: Instant,
        now_utc: DateTime<Utc>,
    ) -> GuardDecision {
        if !cfg.enable_guard {
            return GuardDecision::Allow;
        }

        // 1. 动态/手动黑名单
        let bans = self.bans.load();
        for b in bans.iter() {
            if b.expires_at.is_some_and(|exp| exp <= now_utc) {
                continue;
            }
            if b.net.contains(&source_ip) {
                return GuardDecision::Drop(GuardReason::Banned);
            }
        }

        // 2. 静态拒绝网段
        for cidr in &cfg.deny_cidrs {
            if parse_ip_or_cidr(cidr).is_some_and(|net| net.contains(&source_ip)) {
                return GuardDecision::Drop(GuardReason::DeniedCidr);
            }
        }

        // 3. 静态白名单（非空时仅放行白名单）
        if !cfg.allow_cidrs.is_empty() {
            let allowed = cfg
                .allow_cidrs
                .iter()
                .any(|cidr| parse_ip_or_cidr(cidr).is_some_and(|net| net.contains(&source_ip)));
            if !allowed {
                return GuardDecision::Drop(GuardReason::NotAllowedCidr);
            }
        }

        // 4. 扫描器 User-Agent 指纹静默丢弃
        if let Some(ua) = user_agent {
            let ua_lower = ua.to_ascii_lowercase();
            for pat in &cfg.drop_scanner_user_agents {
                if !pat.is_empty() && ua_lower.contains(&pat.to_ascii_lowercase()) {
                    return GuardDecision::Drop(GuardReason::ScannerUserAgent);
                }
            }
        }

        // 5. Per-IP 令牌桶限流
        if cfg.max_packets_per_sec_per_ip > 0 {
            let rate = cfg.max_packets_per_sec_per_ip as f64;
            let burst = (rate * 2.0).max(10.0);
            let mut map = self.buckets.lock().expect("rate limiter lock");
            if map.len() >= MAX_RATE_ENTRIES {
                map.retain(|_, b| {
                    now_mono.saturating_duration_since(b.last_refill) < STALE_ENTRY_AGE
                });
            }
            let entry = map.entry(source_ip).or_insert(Bucket {
                tokens: burst,
                last_refill: now_mono,
            });
            let elapsed = now_mono
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * rate).min(burst);
            entry.last_refill = now_mono;
            if entry.tokens < 1.0 {
                return GuardDecision::Drop(GuardReason::RateLimited);
            }
            entry.tokens -= 1.0;
        }

        GuardDecision::Allow
    }
}

pub fn parse_ip_or_cidr(raw: &str) -> Option<IpNet> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(net);
    }
    trimmed.parse::<IpAddr>().ok().map(IpNet::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_blocks_scanner_and_bans() {
        let guard = EdgeGuard::new();
        let cfg = SecurityConfig::default();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        assert_eq!(
            guard.check(&cfg, ip, Some("MicroSIP/3.21")),
            GuardDecision::Allow
        );
        assert_eq!(
            guard.check(&cfg, ip, Some("friendly-scanner")),
            GuardDecision::Drop(GuardReason::ScannerUserAgent)
        );

        guard.sync_bans(&[SecurityBan {
            id: 1,
            ip: "203.0.113.0/24".into(),
            reason: "test".into(),
            expires_at: None,
            created_at: Utc::now().to_rfc3339(),
        }]);
        assert_eq!(
            guard.check(&cfg, ip, Some("MicroSIP/3.21")),
            GuardDecision::Drop(GuardReason::Banned)
        );
    }

    #[test]
    fn guard_enforces_allowlist_and_rate_limit() {
        let guard = EdgeGuard::new();
        let cfg = SecurityConfig {
            allow_cidrs: vec!["10.0.0.0/8".into()],
            max_packets_per_sec_per_ip: 5,
            ..SecurityConfig::default()
        };
        let denied: IpAddr = "192.168.1.5".parse().unwrap();
        let allowed: IpAddr = "10.1.2.3".parse().unwrap();

        assert_eq!(
            guard.check(&cfg, denied, None),
            GuardDecision::Drop(GuardReason::NotAllowedCidr)
        );

        let now = Instant::now();
        let utc = Utc::now();
        // burst = max(5*2, 10) = 10
        for _ in 0..10 {
            assert_eq!(
                guard.check_at(&cfg, allowed, None, now, utc),
                GuardDecision::Allow
            );
        }
        assert_eq!(
            guard.check_at(&cfg, allowed, None, now, utc),
            GuardDecision::Drop(GuardReason::RateLimited)
        );
        // 1 秒后补充 5 个令牌
        assert_eq!(
            guard.check_at(&cfg, allowed, None, now + Duration::from_secs(1), utc),
            GuardDecision::Allow
        );
    }
}
