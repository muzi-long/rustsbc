use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// 引导配置（rustsbc.toml），仅管启动期参数；业务配置在 SQLite 中按版本管理。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BootstrapConfig {
    pub server: ServerBootstrap,
    pub storage: StorageBootstrap,
    pub auth: AuthBootstrap,
    pub log: LogBootstrap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerBootstrap {
    pub admin_listen: String,
    pub admin_tls: Option<String>,
}

impl Default for ServerBootstrap {
    fn default() -> Self {
        Self {
            admin_listen: "0.0.0.0:8080".to_string(),
            admin_tls: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageBootstrap {
    pub db_path: String,
}

impl Default for StorageBootstrap {
    fn default() -> Self {
        Self {
            db_path: "./data/rustsbc.db".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthBootstrap {
    pub initial_username: String,
    pub initial_password: String,
    pub jwt_secret: String,
}

impl Default for AuthBootstrap {
    fn default() -> Self {
        Self {
            initial_username: "admin".to_string(),
            initial_password: String::new(),
            jwt_secret: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogBootstrap {
    pub level: String,
    pub format: String,
}

impl Default for LogBootstrap {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "pretty".to_string(),
        }
    }
}

impl BootstrapConfig {
    pub fn load_or_default(path: Option<&Path>) -> Result<Self> {
        let mut cfg = match path {
            Some(p) if p.exists() => {
                let raw = std::fs::read_to_string(p)
                    .with_context(|| format!("读取引导配置失败: {}", p.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("解析引导配置失败: {}", p.display()))?
            }
            Some(p) => {
                bail!("引导配置文件不存在: {}", p.display());
            }
            None => Self::default(),
        };

        if let Ok(pw) = std::env::var("RUSTSBC_ADMIN_PASSWORD")
            && !pw.is_empty()
        {
            cfg.auth.initial_password = pw;
        }
        if let Ok(listen) = std::env::var("RUSTSBC_ADMIN_LISTEN")
            && !listen.is_empty()
        {
            cfg.server.admin_listen = listen;
        }
        if let Ok(db) = std::env::var("RUSTSBC_DB_PATH")
            && !db.is_empty()
        {
            cfg.storage.db_path = db;
        }
        Ok(cfg)
    }
}

// ============================================================================
// 动态业务配置（SQLite 持久化 + ArcSwap 原子快照热生效）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RuntimeConfig {
    pub topology: TopologyMode,
    pub realms: Vec<RealmConfig>,
    pub peers: Vec<PeerConfig>,
    pub peer_groups: Vec<PeerGroupConfig>,
    pub routes: Vec<RouteConfig>,
    pub registrar: RegistrarConfig,
    pub security: SecurityConfig,
    /// 可选 HOMER HEP v3 UDP 导出目标（如 127.0.0.1:9060）
    pub hep_target: Option<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self::preset(TopologyMode::ExtToInt, "127.0.0.1", None)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TopologyMode {
    ExtToInt,
    ExtToExt,
    LanOnly,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SipTransport {
    Udp,
    Tcp,
    Tls,
    Ws,
    Wss,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaProfile {
    Rtp,
    SdesSrtp,
    Webrtc,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaMode {
    Anchor,
    Bypass,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RealmConfig {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub sip_bind: String,
    #[serde(default)]
    pub sip_advertise: Option<String>,
    pub transports: Vec<SipTransport>,
    #[serde(default)]
    pub tls_bind: Option<String>,
    #[serde(default)]
    pub wss_bind: Option<String>,
    pub rtp_bind_ip: String,
    #[serde(default)]
    pub rtp_advertise_ip: Option<String>,
    pub rtp_port_min: u16,
    pub rtp_port_max: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PeerConfig {
    pub name: String,
    pub realm: String,
    /// 目标地址（例如 172.16.0.20:5060）
    pub target: String,
    /// 允许入局匹配的源 IP/CIDR 列表
    #[serde(default)]
    pub match_cidrs: Vec<String>,
    pub media_profile: MediaProfile,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_max_calls")]
    pub max_calls: u32,
    #[serde(default = "default_true")]
    pub options_ping: bool,
    #[serde(default = "default_ping_interval")]
    pub ping_interval_secs: u64,
    #[serde(default)]
    pub auth_username: Option<String>,
    #[serde(default)]
    pub auth_password: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LbPolicy {
    RoundRobin,
    Weighted,
    LeastCalls,
    Failover,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PeerGroupConfig {
    pub name: String,
    pub policy: LbPolicy,
    pub peers: Vec<String>,
    #[serde(default = "default_true")]
    pub failover_on_5xx: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouteTarget {
    Peer { name: String },
    PeerGroup { name: String },
    Registrar,
    Webhook { url: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HeaderAction {
    Add,
    Set,
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderRule {
    pub action: HeaderAction,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteConfig {
    pub name: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub inbound_realm: String,
    #[serde(default)]
    pub source_peer: Option<String>,
    #[serde(default)]
    pub caller_pattern: Option<String>,
    #[serde(default)]
    pub callee_pattern: Option<String>,
    pub target: RouteTarget,
    #[serde(default = "default_media_mode")]
    pub media_mode: MediaMode,
    #[serde(default)]
    pub header_rules: Vec<HeaderRule>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RegistrarConfig {
    pub enabled: bool,
    pub default_expires: u32,
    pub min_expires: u32,
    pub max_expires: u32,
    pub nat_keepalive_secs: u32,
    /// 可选外部 HTTP 鉴权地址；为空则仅使用本地 SQLite 账号表
    pub auth_webhook_url: Option<String>,
    /// 注册/注销事件推送 Webhook
    pub event_webhook_url: Option<String>,
}

impl Default for RegistrarConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_expires: 120,
            min_expires: 30,
            max_expires: 3600,
            nat_keepalive_secs: 25,
            auth_webhook_url: None,
            event_webhook_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SecurityConfig {
    pub enable_guard: bool,
    /// 空表示不限制来源 IP；非空则仅放行列表内 CIDR
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub max_packets_per_sec_per_ip: u32,
    pub max_register_fail_before_ban: u32,
    pub auto_ban_secs: u64,
    pub drop_scanner_user_agents: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enable_guard: true,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            max_packets_per_sec_per_ip: 100,
            max_register_fail_before_ban: 10,
            auto_ban_secs: 3600,
            drop_scanner_user_agents: vec![
                "friendly-scanner".to_string(),
                "sipvicious".to_string(),
                "sipcli".to_string(),
                "VaxSIPUserAgent".to_string(),
            ],
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_weight() -> u32 {
    100
}
fn default_max_calls() -> u32 {
    1000
}
fn default_ping_interval() -> u64 {
    30
}
fn default_priority() -> i32 {
    100
}
fn default_media_mode() -> MediaMode {
    MediaMode::Anchor
}

impl RuntimeConfig {
    /// 生成三种开箱即用的拓扑预设：外网↔内网、外网↔外网、纯内网。
    pub fn preset(mode: TopologyMode, private_ip: &str, public_ip: Option<&str>) -> Self {
        let priv_ip = if private_ip.trim().is_empty() {
            "127.0.0.1"
        } else {
            private_ip.trim()
        };
        let pub_ip = public_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        match mode {
            TopologyMode::ExtToInt => {
                let sip_adv = pub_ip.as_ref().map(|ip| format!("{ip}:5060"));
                Self {
                    topology: TopologyMode::ExtToInt,
                    realms: vec![
                        RealmConfig {
                            name: "public".into(),
                            description: "ECS 公网接入域（1:1 NAT EIP）".into(),
                            sip_bind: "0.0.0.0:5060".into(),
                            sip_advertise: sip_adv,
                            transports: vec![
                                SipTransport::Udp,
                                SipTransport::Tcp,
                                SipTransport::Wss,
                            ],
                            tls_bind: Some("0.0.0.0:5061".into()),
                            wss_bind: Some("0.0.0.0:8443".into()),
                            rtp_bind_ip: "0.0.0.0".into(),
                            rtp_advertise_ip: pub_ip,
                            rtp_port_min: 20000,
                            rtp_port_max: 40000,
                            enabled: true,
                        },
                        RealmConfig {
                            name: "private".into(),
                            description: "ECS 内网域（对接 FreeSWITCH / PBX）".into(),
                            sip_bind: format!("{priv_ip}:5080"),
                            sip_advertise: None,
                            transports: vec![SipTransport::Udp, SipTransport::Tcp],
                            tls_bind: None,
                            wss_bind: None,
                            rtp_bind_ip: priv_ip.into(),
                            rtp_advertise_ip: None,
                            rtp_port_min: 40002,
                            rtp_port_max: 50000,
                            enabled: true,
                        },
                    ],
                    peers: vec![PeerConfig {
                        name: "pbx-primary".into(),
                        realm: "private".into(),
                        target: format!("{priv_ip}:5090"),
                        match_cidrs: vec![format!("{priv_ip}/32")],
                        media_profile: MediaProfile::Rtp,
                        weight: 100,
                        max_calls: 1000,
                        options_ping: true,
                        ping_interval_secs: 30,
                        auth_username: None,
                        auth_password: None,
                        enabled: true,
                    }],
                    peer_groups: vec![PeerGroupConfig {
                        name: "internal-pbx".into(),
                        policy: LbPolicy::RoundRobin,
                        peers: vec!["pbx-primary".into()],
                        failover_on_5xx: true,
                    }],
                    routes: vec![
                        RouteConfig {
                            name: "ext-to-pbx".into(),
                            priority: 10,
                            inbound_realm: "public".into(),
                            source_peer: None,
                            caller_pattern: None,
                            callee_pattern: Some(".*".into()),
                            target: RouteTarget::PeerGroup {
                                name: "internal-pbx".into(),
                            },
                            media_mode: MediaMode::Anchor,
                            header_rules: Vec::new(),
                            enabled: true,
                        },
                        RouteConfig {
                            name: "pbx-to-registered-users".into(),
                            priority: 20,
                            inbound_realm: "private".into(),
                            source_peer: Some("pbx-primary".into()),
                            caller_pattern: None,
                            callee_pattern: Some(".*".into()),
                            target: RouteTarget::Registrar,
                            media_mode: MediaMode::Anchor,
                            header_rules: Vec::new(),
                            enabled: true,
                        },
                    ],
                    registrar: RegistrarConfig::default(),
                    security: SecurityConfig::default(),
                    hep_target: None,
                }
            }
            TopologyMode::ExtToExt => {
                let sip_adv = pub_ip.as_ref().map(|ip| format!("{ip}:5060"));
                Self {
                    topology: TopologyMode::ExtToExt,
                    realms: vec![RealmConfig {
                        name: "public".into(),
                        description: "ECS 公网中继域（外网↔外网锚定）".into(),
                        sip_bind: "0.0.0.0:5060".into(),
                        sip_advertise: sip_adv,
                        transports: vec![
                            SipTransport::Udp,
                            SipTransport::Tcp,
                            SipTransport::Tls,
                            SipTransport::Wss,
                        ],
                        tls_bind: Some("0.0.0.0:5061".into()),
                        wss_bind: Some("0.0.0.0:8443".into()),
                        rtp_bind_ip: "0.0.0.0".into(),
                        rtp_advertise_ip: pub_ip,
                        rtp_port_min: 20000,
                        rtp_port_max: 40000,
                        enabled: true,
                    }],
                    peers: Vec::new(),
                    peer_groups: Vec::new(),
                    routes: vec![RouteConfig {
                        name: "public-to-registered".into(),
                        priority: 10,
                        inbound_realm: "public".into(),
                        source_peer: None,
                        caller_pattern: None,
                        callee_pattern: Some(".*".into()),
                        target: RouteTarget::Registrar,
                        media_mode: MediaMode::Anchor,
                        header_rules: Vec::new(),
                        enabled: true,
                    }],
                    registrar: RegistrarConfig::default(),
                    security: SecurityConfig::default(),
                    hep_target: None,
                }
            }
            TopologyMode::LanOnly | TopologyMode::Custom => Self {
                topology: TopologyMode::LanOnly,
                realms: vec![RealmConfig {
                    name: "lan".into(),
                    description: "纯内网边界域".into(),
                    sip_bind: format!("{priv_ip}:5060"),
                    sip_advertise: None,
                    transports: vec![SipTransport::Udp, SipTransport::Tcp],
                    tls_bind: None,
                    wss_bind: None,
                    rtp_bind_ip: priv_ip.into(),
                    rtp_advertise_ip: None,
                    rtp_port_min: 20000,
                    rtp_port_max: 40000,
                    enabled: true,
                }],
                peers: Vec::new(),
                peer_groups: Vec::new(),
                routes: vec![RouteConfig {
                    name: "lan-to-registered".into(),
                    priority: 10,
                    inbound_realm: "lan".into(),
                    source_peer: None,
                    caller_pattern: None,
                    callee_pattern: Some(".*".into()),
                    target: RouteTarget::Registrar,
                    media_mode: MediaMode::Anchor,
                    header_rules: Vec::new(),
                    enabled: true,
                }],
                registrar: RegistrarConfig::default(),
                security: SecurityConfig {
                    enable_guard: false,
                    ..SecurityConfig::default()
                },
                hep_target: None,
            },
        }
    }

    /// 全量配置校验，防止将非法配置写入 SQLite 或替换运行时快照。
    pub fn validate(&self) -> Result<()> {
        if self.realms.is_empty() {
            bail!("至少需要配置 1 个 Realm 网络域");
        }

        let mut realm_names = HashSet::new();
        let mut rtp_ranges: Vec<(&str, u16, u16)> = Vec::new();
        for realm in &self.realms {
            if realm.name.trim().is_empty() {
                bail!("Realm 名称不能为空");
            }
            if !realm_names.insert(realm.name.as_str()) {
                bail!("Realm 名称重复: {}", realm.name);
            }
            realm.sip_bind.parse::<SocketAddr>().with_context(|| {
                format!("Realm {} 的 sip_bind 非法: {}", realm.name, realm.sip_bind)
            })?;
            if let Some(adv) = &realm.sip_advertise {
                adv.parse::<SocketAddr>().with_context(|| {
                    format!("Realm {} 的 sip_advertise 非法: {adv}", realm.name)
                })?;
            }
            realm.rtp_bind_ip.parse::<IpAddr>().with_context(|| {
                format!(
                    "Realm {} 的 rtp_bind_ip 非法: {}",
                    realm.name, realm.rtp_bind_ip
                )
            })?;
            if let Some(adv_ip) = &realm.rtp_advertise_ip {
                adv_ip.parse::<IpAddr>().with_context(|| {
                    format!("Realm {} 的 rtp_advertise_ip 非法: {adv_ip}", realm.name)
                })?;
            }
            if realm.rtp_port_min < 1024
                || realm.rtp_port_max <= realm.rtp_port_min
                || (realm.rtp_port_max - realm.rtp_port_min) < 10
            {
                bail!(
                    "Realm {} 的 RTP 端口段非法 ({}..={})",
                    realm.name,
                    realm.rtp_port_min,
                    realm.rtp_port_max
                );
            }
            if realm.transports.is_empty() {
                bail!("Realm {} 至少需要启用 1 种 SIP 传输协议", realm.name);
            }
            for &(other_name, omin, omax) in &rtp_ranges {
                if realm.rtp_port_min <= omax && realm.rtp_port_max >= omin {
                    bail!(
                        "Realm {} ({}..={}) 与 {} ({}..={}) 的 RTP 端口段重叠",
                        realm.name,
                        realm.rtp_port_min,
                        realm.rtp_port_max,
                        other_name,
                        omin,
                        omax
                    );
                }
            }
            rtp_ranges.push((&realm.name, realm.rtp_port_min, realm.rtp_port_max));
        }

        let mut peer_names = HashSet::new();
        for peer in &self.peers {
            if peer.name.trim().is_empty() {
                bail!("Peer 名称不能为空");
            }
            if !peer_names.insert(peer.name.as_str()) {
                bail!("Peer 名称重复: {}", peer.name);
            }
            if !realm_names.contains(peer.realm.as_str()) {
                bail!("Peer {} 引用了不存在的 Realm: {}", peer.name, peer.realm);
            }
            for cidr in &peer.match_cidrs {
                validate_cidr(cidr)
                    .with_context(|| format!("Peer {} 的 match_cidrs 非法: {cidr}", peer.name))?;
            }
        }

        let mut group_names = HashSet::new();
        for group in &self.peer_groups {
            if group.name.trim().is_empty() {
                bail!("PeerGroup 名称不能为空");
            }
            if !group_names.insert(group.name.as_str()) {
                bail!("PeerGroup 名称重复: {}", group.name);
            }
            for p in &group.peers {
                if !peer_names.contains(p.as_str()) {
                    bail!("PeerGroup {} 引用了不存在的 Peer: {p}", group.name);
                }
            }
        }

        for route in &self.routes {
            if !realm_names.contains(route.inbound_realm.as_str()) {
                bail!(
                    "路由 {} 引用了不存在的 inbound_realm: {}",
                    route.name,
                    route.inbound_realm
                );
            }
            if let Some(sp) = &route.source_peer
                && !peer_names.contains(sp.as_str())
            {
                bail!("路由 {} 引用了不存在的 source_peer: {sp}", route.name);
            }
            match &route.target {
                RouteTarget::Peer { name } => {
                    if !peer_names.contains(name.as_str()) {
                        bail!("路由 {} 目标 Peer 不存在: {name}", route.name);
                    }
                }
                RouteTarget::PeerGroup { name } => {
                    if !group_names.contains(name.as_str()) {
                        bail!("路由 {} 目标 PeerGroup 不存在: {name}", route.name);
                    }
                }
                RouteTarget::Registrar => {}
                RouteTarget::Webhook { url } => {
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        bail!(
                            "路由 {} 的 Webhook URL 必须以 http:// 或 https:// 开头",
                            route.name
                        );
                    }
                }
            }
        }

        if self.registrar.min_expires == 0
            || self.registrar.default_expires < self.registrar.min_expires
            || self.registrar.max_expires < self.registrar.default_expires
        {
            bail!(
                "Registrar 过期时间满足条件应为: 0 < min_expires <= default_expires <= max_expires"
            );
        }

        for cidr in &self.security.allow_cidrs {
            validate_cidr(cidr).with_context(|| format!("security.allow_cidrs 非法: {cidr}"))?;
        }
        for cidr in &self.security.deny_cidrs {
            validate_cidr(cidr).with_context(|| format!("security.deny_cidrs 非法: {cidr}"))?;
        }

        Ok(())
    }
}

pub fn validate_cidr(input: &str) -> Result<()> {
    let trimmed = input.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part.parse().context("IP 格式错误")?;
        let prefix: u8 = prefix_part.parse().context("前缀长度格式错误")?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            bail!("CIDR 前缀长度超出范围: {prefix} > {max}");
        }
        Ok(())
    } else {
        trimmed.parse::<IpAddr>().context("IP 格式错误")?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct SharedConfig {
    inner: ArcSwap<RuntimeConfig>,
}

impl SharedConfig {
    pub fn new(cfg: RuntimeConfig) -> Self {
        Self {
            inner: ArcSwap::from_pointee(cfg),
        }
    }

    pub fn load(&self) -> Arc<RuntimeConfig> {
        self.inner.load_full()
    }

    pub fn swap(&self, cfg: RuntimeConfig) {
        self.inner.store(Arc::new(cfg));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid() {
        for mode in [
            TopologyMode::ExtToInt,
            TopologyMode::ExtToExt,
            TopologyMode::LanOnly,
        ] {
            let cfg = RuntimeConfig::preset(mode, "172.16.0.10", Some("1.2.3.4"));
            cfg.validate().expect("preset config must be valid");
        }
    }

    #[test]
    fn reject_overlapping_rtp_ports() {
        let mut cfg = RuntimeConfig::preset(TopologyMode::ExtToInt, "172.16.0.10", Some("1.2.3.4"));
        cfg.realms[1].rtp_port_min = 35000;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn cidr_validation_works() {
        assert!(validate_cidr("10.0.0.0/8").is_ok());
        assert!(validate_cidr("192.168.1.10").is_ok());
        assert!(validate_cidr("10.0.0.0/33").is_err());
        assert!(validate_cidr("not-an-ip").is_err());
    }
}
