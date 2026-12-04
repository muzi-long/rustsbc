use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use regex::Regex;
use serde::Serialize;

use crate::config::{
    HeaderRule, LbPolicy, MediaMode, MediaProfile, PeerConfig, RouteTarget, RuntimeConfig,
};
use crate::guard::parse_ip_or_cidr;
use crate::sip::health::PeerHealthTable;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedCandidate {
    pub route_name: String,
    pub peer_name: String,
    pub outbound_realm: String,
    pub target: String,
    pub transport: Option<String>,
    pub media_profile: MediaProfile,
    pub media_mode: MediaMode,
    pub failover_on_5xx: bool,
    pub auth_username: Option<String>,
    pub auth_password: Option<String>,
    pub header_rules: Vec<HeaderRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutePlan {
    Candidates {
        candidates: Vec<ResolvedCandidate>,
    },
    Registrar {
        route_name: String,
        media_mode: MediaMode,
        header_rules: Vec<HeaderRule>,
    },
    Webhook {
        route_name: String,
        url: String,
        header_rules: Vec<HeaderRule>,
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
        health: Option<&PeerHealthTable>,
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
                    RoutePlan::Candidates {
                        candidates: vec![ResolvedCandidate {
                            route_name: route.name.clone(),
                            peer_name: peer.name.clone(),
                            outbound_realm: peer.realm.clone(),
                            target: peer.target.clone(),
                            transport: None,
                            media_profile: peer.media_profile,
                            media_mode: route.media_mode,
                            failover_on_5xx: false,
                            auth_username: peer.auth_username.clone(),
                            auth_password: peer.auth_password.clone(),
                            header_rules: route.header_rules.clone(),
                        }],
                    }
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
                    // 健康节点优先排在前面，故障节点降级兜底
                    if let Some(ht) = health {
                        peers.sort_by_key(|p| !ht.is_healthy(&p.name));
                    }
                    let candidates = peers
                        .into_iter()
                        .map(|peer| ResolvedCandidate {
                            route_name: route.name.clone(),
                            peer_name: peer.name.clone(),
                            outbound_realm: peer.realm.clone(),
                            target: peer.target.clone(),
                            transport: None,
                            media_profile: peer.media_profile,
                            media_mode: route.media_mode,
                            failover_on_5xx: group.failover_on_5xx,
                            auth_username: peer.auth_username.clone(),
                            auth_password: peer.auth_password.clone(),
                            header_rules: route.header_rules.clone(),
                        })
                        .collect();
                    RoutePlan::Candidates { candidates }
                }
                RouteTarget::Registrar => RoutePlan::Registrar {
                    route_name: route.name.clone(),
                    media_mode: route.media_mode,
                    header_rules: route.header_rules.clone(),
                },
                RouteTarget::Webhook { url } => RoutePlan::Webhook {
                    route_name: route.name.clone(),
                    url: url.clone(),
                    header_rules: route.header_rules.clone(),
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
    use crate::config::{PeerGroupConfig, RouteConfig, TopologyMode};

    #[test]
    fn round_robin_and_health_priority() {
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
            header_rules: Vec::new(),
            enabled: true,
        }];

        let engine = RoutingEngine::new();
        let health = PeerHealthTable::new();
        // 连续 3 次失败后 pbx-primary 变为不健康
        for _ in 0..3 {
            health.record_failure("pbx-primary", "private", "172.16.0.10:5090");
        }
        let RoutePlan::Candidates { candidates } =
            engine.resolve(&cfg, Some(&health), "public", None, "1001", "9000")
        else {
            panic!("expected candidates");
        };
        assert_eq!(candidates[0].peer_name, "pbx-backup");
    }
}
