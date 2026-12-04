use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rsipstack::dialog::authenticate::verify_digest;
use rsipstack::sip::prelude::{HeadersExt, ToTypedHeader};
use rsipstack::sip::{Header, Method, StatusCode};
use rsipstack::transaction::transaction::Transaction;
use serde::Serialize;
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::RuntimeConfig;
use crate::state::AppState;
use crate::storage::{Storage, random_token};
use crate::webhook::{self, RegisterEventPayload};

const NONCE_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct LocationBinding {
    pub id: String,
    pub username: String,
    pub realm: String,
    pub contact_uri: String,
    /// NAT 感知的真实可达地址（优先使用传输层源 SocketAddr）
    pub target_addr: SocketAddr,
    /// 注册时使用的传输协议（udp / tcp / tls / ws / wss）
    pub transport: Option<String>,
    pub user_agent: String,
    pub registered_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistrationSnapshot {
    pub id: String,
    pub username: String,
    pub realm: String,
    pub contact_uri: String,
    pub target_addr: String,
    pub transport: String,
    pub user_agent: String,
    pub registered_at: String,
    pub expires_at: String,
    pub remaining_secs: i64,
}

#[derive(Default)]
pub struct LocationStore {
    bindings: Mutex<HashMap<String, Vec<LocationBinding>>>,
    nonces: Mutex<HashMap<String, Instant>>,
    auth_failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    storage: Option<Arc<Storage>>,
}

impl LocationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 绑定持久化存储并自动从 SQLite 恢复未过期的在线注册记录。
    pub fn with_storage(storage: Arc<Storage>) -> Self {
        let mut map: HashMap<String, Vec<LocationBinding>> = HashMap::new();
        match storage.load_active_locations() {
            Ok(rows) => {
                let count = rows.len();
                for b in rows {
                    map.entry(b.username.clone()).or_default().push(b);
                }
                if count > 0 {
                    info!(
                        restored = count,
                        "restored active SIP registrations from SQLite"
                    );
                }
            }
            Err(e) => {
                warn!(error = %e, "failed to restore SIP registrations from SQLite");
            }
        }
        Self {
            bindings: Mutex::new(map),
            nonces: Mutex::new(HashMap::new()),
            auth_failures: Mutex::new(HashMap::new()),
            storage: Some(storage),
        }
    }

    pub fn total_count(&self) -> usize {
        self.bindings
            .lock()
            .expect("location lock")
            .values()
            .map(Vec::len)
            .sum()
    }

    pub fn issue_nonce(&self) -> String {
        let nonce = random_token(16);
        let now = Instant::now();
        let mut map = self.nonces.lock().expect("nonce lock");
        if map.len() > 8192 {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < NONCE_TTL);
        }
        map.insert(nonce.clone(), now);
        nonce
    }

    pub fn validate_nonce(&self, nonce: &str) -> bool {
        let now = Instant::now();
        let map = self.nonces.lock().expect("nonce lock");
        map.get(nonce)
            .is_some_and(|ts| now.saturating_duration_since(*ts) < NONCE_TTL)
    }

    pub fn record_auth_failure(&self, ip: IpAddr) -> u32 {
        let now = Instant::now();
        let mut map = self.auth_failures.lock().expect("auth fail lock");
        let entry = map.entry(ip).or_insert((0, now));
        if now.saturating_duration_since(entry.1) > Duration::from_secs(300) {
            *entry = (1, now);
        } else {
            entry.0 += 1;
            entry.1 = now;
        }
        entry.0
    }

    pub fn clear_auth_failures(&self, ip: IpAddr) {
        self.auth_failures
            .lock()
            .expect("auth fail lock")
            .remove(&ip);
    }

    pub fn upsert(&self, binding: LocationBinding, max_contacts: u32) -> usize {
        let now = Utc::now();
        let username = binding.username.clone();
        let (total, user_snapshot) = {
            let mut map = self.bindings.lock().expect("location lock");
            let list = map.entry(username.clone()).or_default();
            list.retain(|b| b.expires_at > now);
            if let Some(existing) = list.iter_mut().find(|b| {
                b.contact_uri == binding.contact_uri || b.target_addr == binding.target_addr
            }) {
                *existing = binding;
            } else {
                list.push(binding);
                let max = max_contacts.max(1) as usize;
                while list.len() > max {
                    list.remove(0);
                }
            }
            let snap = list.clone();
            let total = map.values().map(Vec::len).sum();
            (total, snap)
        };
        if let Some(ref storage) = self.storage
            && let Err(e) = storage.replace_user_locations(&username, &user_snapshot)
        {
            warn!(%username, error = %e, "failed to persist SIP location binding");
        }
        total
    }

    pub fn unregister(
        &self,
        username: &str,
        contact_uri: Option<&str>,
        target_addr: Option<SocketAddr>,
    ) -> usize {
        let (total, user_snapshot) = {
            let mut map = self.bindings.lock().expect("location lock");
            let mut snap = Vec::new();
            if let Some(list) = map.get_mut(username) {
                match contact_uri {
                    Some(uri) if uri.trim() != "*" => list.retain(|b| {
                        b.contact_uri != uri && target_addr.is_none_or(|addr| b.target_addr != addr)
                    }),
                    _ => list.clear(),
                }
                snap = list.clone();
                if list.is_empty() {
                    map.remove(username);
                }
            }
            let total = map.values().map(Vec::len).sum();
            (total, snap)
        };
        if let Some(ref storage) = self.storage
            && let Err(e) = storage.replace_user_locations(username, &user_snapshot)
        {
            warn!(%username, error = %e, "failed to persist SIP unregister");
        }
        total
    }

    pub fn lookup(&self, username: &str) -> Vec<LocationBinding> {
        let now = Utc::now();
        let mut map = self.bindings.lock().expect("location lock");
        let Some(list) = map.get_mut(username) else {
            return Vec::new();
        };
        list.retain(|b| b.expires_at > now);
        let out = list.clone();
        if list.is_empty() {
            map.remove(username);
        }
        out
    }

    pub fn kick(&self, binding_id: &str) -> (bool, usize) {
        let (removed, total) = {
            let mut map = self.bindings.lock().expect("location lock");
            let mut removed = false;
            map.retain(|_, list| {
                let before = list.len();
                list.retain(|b| b.id != binding_id);
                if list.len() != before {
                    removed = true;
                }
                !list.is_empty()
            });
            let total = map.values().map(Vec::len).sum();
            (removed, total)
        };
        if removed
            && let Some(ref storage) = self.storage
            && let Err(e) = storage.delete_location(binding_id)
        {
            warn!(%binding_id, error = %e, "failed to delete kicked SIP location");
        }
        (removed, total)
    }

    pub fn prune_expired(&self) -> usize {
        let now = Utc::now();
        let (remaining, changed) = {
            let mut map = self.bindings.lock().expect("location lock");
            let mut changed = false;
            map.retain(|_, list| {
                let before = list.len();
                list.retain(|b| b.expires_at > now);
                if list.len() != before {
                    changed = true;
                }
                !list.is_empty()
            });
            (map.values().map(Vec::len).sum(), changed)
        };
        if changed
            && let Some(ref storage) = self.storage
            && let Err(e) = storage.delete_expired_locations(now.timestamp_millis())
        {
            warn!(error = %e, "failed to prune expired SIP locations from SQLite");
        }
        remaining
    }

    pub fn prune_missing_realms(&self, active_realms: &HashSet<String>) -> usize {
        let (remaining, removed_ids) = {
            let mut map = self.bindings.lock().expect("location lock");
            let mut removed_ids = Vec::new();
            map.retain(|_, list| {
                list.retain(|b| {
                    let keep = active_realms.contains(&b.realm);
                    if !keep {
                        removed_ids.push(b.id.clone());
                    }
                    keep
                });
                !list.is_empty()
            });
            (map.values().map(Vec::len).sum(), removed_ids)
        };
        if !removed_ids.is_empty()
            && let Some(ref storage) = self.storage
            && let Err(e) = storage.delete_locations_by_ids(&removed_ids)
        {
            warn!(error = %e, "failed to prune removed-realm SIP locations from SQLite");
        }
        remaining
    }

    pub fn list_all(&self) -> Vec<RegistrationSnapshot> {
        let now = Utc::now();
        let mut map = self.bindings.lock().expect("location lock");
        let mut out = Vec::new();
        map.retain(|_, list| {
            list.retain(|b| b.expires_at > now);
            for b in list.iter() {
                out.push(RegistrationSnapshot {
                    id: b.id.clone(),
                    username: b.username.clone(),
                    realm: b.realm.clone(),
                    contact_uri: b.contact_uri.clone(),
                    target_addr: b.target_addr.to_string(),
                    transport: b.transport.clone().unwrap_or_else(|| "udp".into()),
                    user_agent: b.user_agent.clone(),
                    registered_at: b.registered_at.to_rfc3339(),
                    expires_at: b.expires_at.to_rfc3339(),
                    remaining_secs: (b.expires_at - now).num_seconds().max(0),
                });
            }
            !list.is_empty()
        });
        out.sort_by(|a, b| a.username.cmp(&b.username));
        out
    }
}

/// 处理入局 SIP REGISTER：RFC 3261 Digest 鉴权、暴力破解自动封禁、NAT 源地址绑定与 Location 维护。
pub async fn handle_register(
    state: Arc<AppState>,
    cfg: Arc<RuntimeConfig>,
    realm_name: String,
    src_addr: Option<SocketAddr>,
    mut tx: Transaction,
) {
    if !cfg.registrar.enabled {
        let _ = tx.reply(StatusCode::MethodNotAllowed).await;
        return;
    }

    let aor_user = tx
        .original
        .to_header()
        .ok()
        .and_then(|h| h.uri().ok())
        .and_then(|u| u.user().map(ToString::to_string))
        .unwrap_or_default();
    let reg_call_id = tx
        .original
        .call_id_header()
        .map(|c| c.value().to_string())
        .unwrap_or_default();
    let peer_str = src_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "unknown".into());
    if aor_user.is_empty() {
        let _ = tx.reply(StatusCode::BadRequest).await;
        return;
    }

    // 1. 提取 Authorization 头；缺失或 nonce 过期则回 401 Challenge
    let auth_header = tx.original.headers.iter().find_map(|h| match h {
        Header::Authorization(a) => Some(a.clone()),
        _ => None,
    });

    let Some(raw_auth) = auth_header else {
        send_challenge(
            &state,
            &realm_name,
            &reg_call_id,
            &aor_user,
            &peer_str,
            &mut tx,
        )
        .await;
        return;
    };

    let raw_auth_val = raw_auth.value().to_string();
    let Ok(typed_auth) = rsipstack::sip::typed::Authorization::parse(&raw_auth_val) else {
        send_challenge(
            &state,
            &realm_name,
            &reg_call_id,
            &aor_user,
            &peer_str,
            &mut tx,
        )
        .await;
        return;
    };

    if !state.locations.validate_nonce(&typed_auth.nonce) {
        send_challenge(
            &state,
            &realm_name,
            &reg_call_id,
            &aor_user,
            &peer_str,
            &mut tx,
        )
        .await;
        return;
    }

    // 2. 查 SQLite 本地账号，未命中且配置了外部 Auth Webhook 时调用外部鉴权
    let (expected_password, max_contacts, canonical_user) = match state
        .storage
        .find_enabled_account(&typed_auth.username, &realm_name)
    {
        Ok(Some(acc)) => (acc.password, acc.max_contacts, acc.username),
        Ok(None) => {
            if let Some(url) = cfg.registrar.auth_webhook_url.as_deref()
                && !url.trim().is_empty()
                && let Some(ext) =
                    webhook::fetch_auth_account(url, &typed_auth.username, &realm_name).await
                && ext.enabled
            {
                (ext.password, ext.max_contacts, typed_auth.username.clone())
            } else {
                on_auth_failed(
                    &state,
                    &cfg,
                    src_addr,
                    &typed_auth.username,
                    "account_not_found",
                );
                let _ = tx.reply(StatusCode::Forbidden).await;
                return;
            }
        }
        Err(e) => {
            warn!(error = %e, "query sip_accounts failed");
            let _ = tx.reply(StatusCode::ServerInternalError).await;
            return;
        }
    };

    if !verify_digest(
        &typed_auth,
        &expected_password,
        &Method::Register,
        &raw_auth_val,
    ) {
        on_auth_failed(&state, &cfg, src_addr, &typed_auth.username, "bad_digest");
        let _ = tx.reply(StatusCode::Forbidden).await;
        return;
    }

    if let Some(addr) = src_addr {
        state.locations.clear_auth_failures(addr.ip());
    }

    // 3. 计算有效 Expires 与 Contact
    let requested_expires = extract_expires(&tx.original).unwrap_or(cfg.registrar.default_expires);
    let contact_raw = tx
        .original
        .contact_header()
        .ok()
        .map(|c| c.value().trim().to_string());
    let contact_uri_opt = tx
        .original
        .contact_header()
        .ok()
        .and_then(|c| c.typed().ok())
        .map(|c| c.uri.to_string());

    if requested_expires == 0 {
        let unregister_key = if contact_raw.as_deref() == Some("*") {
            Some("*")
        } else {
            contact_uri_opt.as_deref()
        };
        let total = state
            .locations
            .unregister(&canonical_user, unregister_key, src_addr);
        state
            .active_registrations
            .store(total as u64, Ordering::Relaxed);
        info!(
            realm = %realm_name,
            user = %canonical_user,
            "SIP user unregistered"
        );
        if let Some(url) = cfg.registrar.event_webhook_url.clone()
            && !url.trim().is_empty()
        {
            webhook::emit_register_event(
                url,
                RegisterEventPayload {
                    event: "unregister".into(),
                    username: canonical_user.clone(),
                    realm: realm_name.clone(),
                    target_addr: src_addr.map(|a| a.to_string()).unwrap_or_default(),
                    expires: 0,
                    user_agent: String::new(),
                },
            );
        }
        let _ = tx
            .reply_with(StatusCode::OK, vec![Header::Expires(0.into())], None)
            .await;
        state.traces.record(
            &reg_call_id,
            "REG",
            "out",
            &realm_name,
            &reg_call_id,
            "200 OK (Unregister)",
            &canonical_user,
            &canonical_user,
            &peer_str,
            "SIP/2.0 200 OK\r\nExpires: 0\r\n".into(),
        );
        return;
    }

    let granted = requested_expires
        .max(cfg.registrar.min_expires)
        .min(cfg.registrar.max_expires);

    let Some(target_addr) = src_addr.or_else(|| extract_contact_socket_addr(&tx.original)) else {
        let _ = tx.reply(StatusCode::BadRequest).await;
        return;
    };

    let contact_uri =
        contact_uri_opt.unwrap_or_else(|| format!("sip:{canonical_user}@{target_addr}"));

    let user_agent = tx
        .original
        .headers
        .iter()
        .find_map(|h| match h {
            Header::UserAgent(ua) => Some(ua.value().to_string()),
            _ => None,
        })
        .unwrap_or_default();

    let transport = tx
        .original
        .via_header()
        .ok()
        .and_then(|v| rsipstack::transport::SipConnection::parse_target_from_via(v).ok())
        .map(|(t, _)| t.to_string().to_ascii_lowercase());

    let now = Utc::now();
    let binding = LocationBinding {
        id: Uuid::new_v4().to_string(),
        username: canonical_user.clone(),
        realm: realm_name.clone(),
        contact_uri: contact_uri.clone(),
        target_addr,
        transport,
        user_agent: user_agent.clone(),
        registered_at: now,
        expires_at: now + chrono::Duration::seconds(granted as i64),
    };

    let total = state.locations.upsert(binding, max_contacts);
    state
        .active_registrations
        .store(total as u64, Ordering::Relaxed);

    info!(
        realm = %realm_name,
        user = %canonical_user,
        %target_addr,
        expires = granted,
        "SIP user registered"
    );

    if let Some(url) = cfg.registrar.event_webhook_url.clone()
        && !url.trim().is_empty()
    {
        webhook::emit_register_event(
            url,
            RegisterEventPayload {
                event: "register".into(),
                username: canonical_user,
                realm: realm_name.clone(),
                target_addr: target_addr.to_string(),
                expires: granted,
                user_agent,
            },
        );
    }

    let reply_contact = format!("<{contact_uri}>;expires={granted}");
    let _ = tx
        .reply_with(
            StatusCode::OK,
            vec![
                Header::Contact(reply_contact.clone().into()),
                Header::Expires(granted.into()),
            ],
            None,
        )
        .await;
    state.traces.record(
        &reg_call_id,
        "REG",
        "out",
        &realm_name,
        &reg_call_id,
        "200 OK",
        &aor_user,
        &aor_user,
        &peer_str,
        format!("SIP/2.0 200 OK\r\nContact: {reply_contact}\r\nExpires: {granted}\r\n"),
    );
}

async fn send_challenge(
    state: &AppState,
    realm_name: &str,
    call_id: &str,
    user: &str,
    peer: &str,
    tx: &mut Transaction,
) {
    let nonce = state.locations.issue_nonce();
    let challenge =
        format!(r#"Digest realm="{realm_name}", nonce="{nonce}", qop="auth", algorithm=MD5"#);
    let _ = tx
        .reply_with(
            StatusCode::Unauthorized,
            vec![Header::WwwAuthenticate(challenge.clone().into())],
            None,
        )
        .await;
    state.traces.record(
        call_id,
        "REG",
        "out",
        realm_name,
        call_id,
        "401 Unauthorized",
        user,
        user,
        peer,
        format!("SIP/2.0 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\n"),
    );
}

fn on_auth_failed(
    state: &AppState,
    cfg: &RuntimeConfig,
    src_addr: Option<SocketAddr>,
    username: &str,
    reason: &str,
) {
    warn!(%username, %reason, src = ?src_addr, "SIP REGISTER auth failed");
    if let Some(addr) = src_addr
        && cfg.security.enable_guard
        && cfg.security.max_register_fail_before_ban > 0
    {
        let fails = state.locations.record_auth_failure(addr.ip());
        if fails >= cfg.security.max_register_fail_before_ban {
            warn!(
                ip = %addr.ip(),
                fails,
                ban_secs = cfg.security.auto_ban_secs,
                "auto-banning IP due to repeated REGISTER auth failures"
            );
            let _ = state.storage.add_ban(
                &addr.ip().to_string(),
                &format!("REGISTER 鉴权连续失败 {fails} 次"),
                Some(cfg.security.auto_ban_secs),
            );
            state.sync_bans_from_storage();
            state.locations.clear_auth_failures(addr.ip());
        }
    }
}

fn extract_expires(req: &rsipstack::sip::Request) -> Option<u32> {
    // 优先检查 Contact 头中的 expires 参数
    if let Ok(contact) = req.contact_header() {
        let val = contact.value();
        for part in val.split(';').skip(1) {
            if let Some((k, v)) = part.trim().split_once('=')
                && k.trim().eq_ignore_ascii_case("expires")
                && let Ok(secs) = v.trim().trim_matches('"').parse::<u32>()
            {
                return Some(secs);
            }
        }
    }
    for h in req.headers.iter() {
        if let Header::Expires(exp) = h
            && let Ok(v) = exp.value().trim().parse::<u32>()
        {
            return Some(v);
        }
    }
    None
}

fn extract_contact_socket_addr(req: &rsipstack::sip::Request) -> Option<SocketAddr> {
    let contact = req.contact_header().ok()?.typed().ok()?;
    let uri = contact.uri;
    let port = uri.host_with_port.port.map(u16::from).unwrap_or(5060);
    match uri.host_with_port.host {
        rsipstack::sip::Host::IpAddr(ip) => Some(SocketAddr::new(ip, port)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_store_upsert_max_contacts_and_kick() {
        let store = LocationStore::new();
        let now = Utc::now();
        let b1 = LocationBinding {
            id: "b1".into(),
            username: "1001".into(),
            realm: "public".into(),
            contact_uri: "sip:1001@1.1.1.1:5060".into(),
            target_addr: "1.1.1.1:5060".parse().unwrap(),
            transport: Some("udp".into()),
            user_agent: "MicroSIP".into(),
            registered_at: now,
            expires_at: now + chrono::Duration::seconds(120),
        };
        let b2 = LocationBinding {
            id: "b2".into(),
            username: "1001".into(),
            realm: "public".into(),
            contact_uri: "sip:1001@2.2.2.2:5060".into(),
            target_addr: "2.2.2.2:5060".parse().unwrap(),
            transport: Some("tcp".into()),
            user_agent: "Linphone".into(),
            registered_at: now,
            expires_at: now + chrono::Duration::seconds(120),
        };

        assert_eq!(store.upsert(b1, 1), 1);
        // max_contacts = 1 -> evicts b1
        assert_eq!(store.upsert(b2, 1), 1);
        let found = store.lookup("1001");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "b2");

        let (kicked, total) = store.kick("b2");
        assert!(kicked);
        assert_eq!(total, 0);
    }

    #[test]
    fn location_store_persists_across_restart_and_skips_expired() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("loc_test.db");
        let now = Utc::now();

        {
            let storage = Arc::new(Storage::open(&db).unwrap());
            let store = LocationStore::with_storage(storage);
            store.upsert(
                LocationBinding {
                    id: "active-1".into(),
                    username: "1001".into(),
                    realm: "lan".into(),
                    contact_uri: "sip:1001@127.0.0.1:5061".into(),
                    target_addr: "127.0.0.1:5061".parse().unwrap(),
                    transport: Some("udp".into()),
                    user_agent: "MicroSIP".into(),
                    registered_at: now,
                    expires_at: now + chrono::Duration::seconds(300),
                },
                3,
            );
            store.upsert(
                LocationBinding {
                    id: "expired-1".into(),
                    username: "1002".into(),
                    realm: "lan".into(),
                    contact_uri: "sip:1002@127.0.0.1:5062".into(),
                    target_addr: "127.0.0.1:5062".parse().unwrap(),
                    transport: Some("udp".into()),
                    user_agent: "Linphone".into(),
                    registered_at: now - chrono::Duration::seconds(600),
                    expires_at: now - chrono::Duration::seconds(10),
                },
                3,
            );
        }

        // 模拟进程重启：仅未过期的 1001 应被恢复
        let storage2 = Arc::new(Storage::open(&db).unwrap());
        let restored = LocationStore::with_storage(storage2);
        assert_eq!(restored.total_count(), 1);
        let list = restored.lookup("1001");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "active-1");
        assert!(restored.lookup("1002").is_empty());

        // 踢下线后再次重启，应保持已删除
        let (kicked, total) = restored.kick("active-1");
        assert!(kicked);
        assert_eq!(total, 0);

        let storage3 = Arc::new(Storage::open(&db).unwrap());
        let restored2 = LocationStore::with_storage(storage3);
        assert_eq!(restored2.total_count(), 0);
    }
}
