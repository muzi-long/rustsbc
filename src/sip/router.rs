use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use regex::Regex;

use crate::config::{LbPolicy, MediaMode, PeerConfig, RouteTarget, RuntimeConfig};
use crate::guard::parse_ip_or_cidr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCandidate {
    pub route_name: String,
    pub peer_name: String,
    pub outbound_realm: String,
    pub target: String,
    pub media_mode: MediaMode,
    pub failover_on_5xx: bool,
    pub auth_username: Option<String>,
    pub auth_password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePlan {
    Candidates(Vec<ResolvedCandidate>),
    Registrar {
        route_name: String,
        media_mode: MediaMode,
    },
    Webhook {
        route_name: String,
        url: String,
    },
    NoMatch,
}

#[derive(Default)]
pub struct RoutingEngine {
    rr_counters: Mutex<HashMap<String, usize>>,
}

impl RoutingEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// 识别来源 IP 命中的 Peer（在同一个 inbound_realm 内按 match_cidrs 匹配）。
    pub fn identify_source_peer<'a>(
        cfg: &'a RuntimeConfig,
        inbound_realm: &str,
        source_ip: Option<IpAddr>,
    ) -> Option<&'a PeerConfig> {
        let ip = source_ip?;
        cfg.peers.iter().find(|p| {
            p.enabled
                && p.realm == inbound_realm
                && p.match_cidrs
                    .iter()
                    .any(|c| parse_ip_or_cidr(c).is_some_and(|net| net.contains(&ip)))
        })
    }

    pub fn resolve(
        &self,
        cfg: &RuntimeConfig,
        inbound_realm: &str,
        source_ip: Option<IpAddr>,
        caller: &str,
        callee: &str,
    ) -> RoutePlan {
        let source_peer =
            Self::identify_source_peer(cfg, inbound_realm, source_ip).map(|p| p.name.as_str());

        let mut routes: Vec<_> = cfg
            .routes
            .iter()
            .filter(|r| r.enabled && r.inbound_realm == inbound_realm)
            .collect();
        routes.sort_by_key(|r| r.priority);

        for route in routes {
            if let Some(expected_peer) = route.source_peer.as_deref()
                && source_peer != Some(expected_peer)
            {
                continue;
            }
            if let Some(pat) = route.caller_pattern.as_deref()
                && !pat.is_empty()
                && !regex_matches(pat, caller)
            {
                continue;
            }
            if let Some(pat) = route.callee_pattern.as_deref()
                && !pat.is_empty()
                && !regex_matches(pat, callee)
            {
                continue;
            }

            return match &route.target {
                RouteTarget::Peer { name } => {
                    let Some(peer) = cfg.peers.iter().find(|p| p.enabled && p.name == *name) else {
                        continue;
                    };
                    RoutePlan::Candidates(vec![ResolvedCandidate {
                        route_name: route.name.clone(),
                        peer_name: peer.name.clone(),
                        outbound_realm: peer.realm.clone(),
                        target: peer.target.clone(),
                        media_mode: route.media_mode,
                        failover_on_5xx: false,
                        auth_username: peer.auth_username.clone(),
                        auth_password: peer.auth_password.clone(),
                    }])
                }
                RouteTarget::PeerGroup { name } => {
                    let Some(group) = cfg.peer_groups.iter().find(|g| g.name == *name) else {
                        continue;
                    };
                    let mut peers: Vec<&PeerConfig> = group
                        .peers
                        .iter()
                        .filter_map(|pn| cfg.peers.iter().find(|p| p.enabled && p.name == *pn))
                        .collect();
                    if peers.is_empty() {
                        continue;
                    }
                    match group.policy {
                        LbPolicy::RoundRobin | LbPolicy::LeastCalls => {
                            let idx = self.next_rr(&group.name, peers.len());
                            peers.rotate_left(idx);
                        }
                        LbPolicy::Weighted => {
                            peers.sort_by(|a, b| b.weight.cmp(&a.weight));
                        }
                        LbPolicy::Failover => {}
                    }
                    let candidates = peers
                        .into_iter()
                        .map(|peer| ResolvedCandidate {
                            route_name: route.name.clone(),
                            peer_name: peer.name.clone(),
                            outbound_realm: peer.realm.clone(),
                            target: peer.target.clone(),
                            media_mode: route.media_mode,
                            failover_on_5xx: group.failover_on_5xx,
                            auth_username: peer.auth_username.clone(),
                            auth_password: peer.auth_password.clone(),
                        })
                        .collect();
                    RoutePlan::Candidates(candidates)
                }
                RouteTarget::Registrar => RoutePlan::Registrar {
                    route_name: route.name.clone(),
                    media_mode: route.media_mode,
                },
                RouteTarget::Webhook { url } => RoutePlan::Webhook {
                    route_name: route.name.clone(),
                    url: url.clone(),
                },
            };
        }

        RoutePlan::NoMatch
    }

    fn next_rr(&self, group_name: &str, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let mut map = self.rr_counters.lock().expect("rr lock");
        let counter = map.entry(group_name.to_string()).or_insert(0);
        let cur = *counter % len;
        *counter = counter.wrapping_add(1);
        cur
    }
}

fn regex_matches(pattern: &str, value: &str) -> bool {
    Regex::new(pattern).is_ok_and(|re| re.is_match(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MediaProfile, PeerGroupConfig, RouteConfig, TopologyMode};

    #[test]
    fn round_robin_and_failover_order() {
        let mut cfg = RuntimeConfig::preset(TopologyMode::ExtToInt, "172.16.0.10", Some("1.2.3.4"));
        cfg.peers.push(PeerConfig {
            name: "pbx-backup".into(),
            realm: "private".into(),
            target: "172.16.0.21:5090".into(),
            match_cidrs: vec!["172.16.0.21/32".into()],
            media_profile: MediaProfile::Rtp,
            weight: 50,
            max_calls: 500,
            options_ping: true,
            ping_interval_secs: 30,
            auth_username: None,
            auth_password: None,
            enabled: true,
        });
        cfg.peer_groups = vec![PeerGroupConfig {
            name: "internal-pbx".into(),
            policy: LbPolicy::RoundRobin,
            peers: vec!["pbx-primary".into(), "pbx-backup".into()],
            failover_on_5xx: true,
        }];
        cfg.routes = vec![RouteConfig {
            name: "ext-to-pbx".into(),
            priority: 10,
            inbound_realm: "public".into(),
            source_peer: None,
            caller_pattern: Some("^100".into()),
            callee_pattern: Some("^9".into()),
            target: RouteTarget::PeerGroup {
                name: "internal-pbx".into(),
            },
            media_mode: MediaMode::Anchor,
            enabled: true,
        }];

        let engine = RoutingEngine::new();
        let p1 = engine.resolve(&cfg, "public", None, "1001", "9000");
        let p2 = engine.resolve(&cfg, "public", None, "1001", "9000");
        let p3 = engine.resolve(&cfg, "public", None, "2000", "9000");

        let RoutePlan::Candidates(c1) = p1 else {
            panic!("expected candidates");
        };
        let RoutePlan::Candidates(c2) = p2 else {
            panic!("expected candidates");
        };
        assert_eq!(c1[0].peer_name, "pbx-primary");
        assert_eq!(c1[1].peer_name, "pbx-backup");
        assert_eq!(c2[0].peer_name, "pbx-backup");
        assert_eq!(c2[1].peer_name, "pbx-primary");
        assert_eq!(p3, RoutePlan::NoMatch);
    }
}
