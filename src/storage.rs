use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use ring::pbkdf2;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::config::{AuthBootstrap, RuntimeConfig};

const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRevisionSummary {
    pub revision: i64,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SipAccount {
    pub id: i64,
    pub username: String,
    pub realm: String,
    pub password: String,
    pub display_name: String,
    pub max_contacts: u32,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewSipAccount {
    pub username: String,
    pub realm: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "default_max_contacts")]
    pub max_contacts: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_max_contacts() -> u32 {
    3
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityBan {
    pub id: i64,
    pub ip: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrRecord {
    pub id: i64,
    pub call_id: String,
    pub caller: String,
    pub callee: String,
    pub inbound_realm: String,
    pub outbound_realm: String,
    pub started_at: String,
    pub answered_at: Option<String>,
    pub ended_at: String,
    pub duration_secs: i64,
    pub hangup_cause: String,
}

#[derive(Debug, Clone)]
pub struct NewCdr {
    pub call_id: String,
    pub caller: String,
    pub callee: String,
    pub inbound_realm: String,
    pub outbound_realm: String,
    pub started_at: String,
    pub answered_at: Option<String>,
    pub ended_at: String,
    pub duration_secs: i64,
    pub hangup_cause: String,
}

#[derive(Debug)]
pub struct InitOutcome {
    pub jwt_secret: String,
    pub initial_generated_password: Option<String>,
    pub active_revision: i64,
    pub runtime_config: RuntimeConfig,
}

pub struct Storage {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建数据库目录失败: {}", parent.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("打开 SQLite 数据库失败: {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;
        let storage = Self {
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        };
        storage.migrate()?;
        Ok(storage)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS config_revisions (
                revision INTEGER PRIMARY KEY AUTOINCREMENT,
                config_json TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sip_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                realm TEXT NOT NULL,
                password TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                max_contacts INTEGER NOT NULL DEFAULT 3,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(username, realm)
            );
            CREATE TABLE IF NOT EXISTS security_bans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL UNIQUE,
                reason TEXT NOT NULL DEFAULT '',
                expires_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cdrs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                call_id TEXT NOT NULL,
                caller TEXT NOT NULL,
                callee TEXT NOT NULL,
                inbound_realm TEXT NOT NULL,
                outbound_realm TEXT NOT NULL,
                started_at TEXT NOT NULL,
                answered_at TEXT,
                ended_at TEXT NOT NULL,
                duration_secs INTEGER NOT NULL DEFAULT 0,
                hangup_cause TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS tls_certs (
                name TEXT PRIMARY KEY,
                cert_pem TEXT NOT NULL,
                key_pem TEXT NOT NULL,
                is_self_signed INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sip_locations (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                realm TEXT NOT NULL,
                contact_uri TEXT NOT NULL,
                target_addr TEXT NOT NULL,
                transport TEXT,
                user_agent TEXT NOT NULL DEFAULT '',
                registered_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                expires_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sip_locations_user ON sip_locations(username);
            CREATE INDEX IF NOT EXISTS idx_sip_locations_exp ON sip_locations(expires_at_ms);",
        )?;
        Ok(())
    }

    pub fn bootstrap(&self, auth: &AuthBootstrap) -> Result<InitOutcome> {
        let jwt_secret = self.ensure_jwt_secret(&auth.jwt_secret)?;
        let initial_generated_password = self.ensure_initial_admin(auth)?;
        let (active_revision, runtime_config) = self.ensure_initial_config()?;
        Ok(InitOutcome {
            jwt_secret,
            initial_generated_password,
            active_revision,
            runtime_config,
        })
    }

    fn ensure_jwt_secret(&self, configured: &str) -> Result<String> {
        if !configured.trim().is_empty() {
            return Ok(configured.trim().to_string());
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'jwt_secret'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(secret) = existing {
            return Ok(secret);
        }
        let secret = random_token(32);
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('jwt_secret', ?1)",
            params![secret],
        )?;
        Ok(secret)
    }

    fn ensure_initial_admin(&self, auth: &AuthBootstrap) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(None);
        }
        let username = if auth.initial_username.trim().is_empty() {
            "admin"
        } else {
            auth.initial_username.trim()
        };
        let (plain_pw, generated) = if auth.initial_password.trim().is_empty() {
            let gen_pw = random_token(12);
            (gen_pw.clone(), Some(gen_pw))
        } else {
            (auth.initial_password.trim().to_string(), None)
        };
        let hash = hash_password(&plain_pw);
        conn.execute(
            "INSERT INTO admin_users (username, password_hash, role, created_at) VALUES (?1, ?2, 'admin', ?3)",
            params![username, hash, now_iso()],
        )?;
        Ok(generated)
    }

    fn ensure_initial_config(&self) -> Result<(i64, RuntimeConfig)> {
        if let Some(latest) = self.load_latest_config()? {
            return Ok(latest);
        }
        let default_cfg = RuntimeConfig::default();
        let rev = self.save_config(&default_cfg, "初始化默认配置", "system")?;
        Ok((rev, default_cfg))
    }

    pub fn verify_admin(&self, username: &str, password: &str) -> Result<Option<AdminUser>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row: Option<(i64, String, String, String, String)> = conn
            .query_row(
                "SELECT id, username, password_hash, role, created_at FROM admin_users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        match row {
            Some((id, uname, hash, role, created_at)) if verify_password(password, &hash) => {
                Ok(Some(AdminUser {
                    id,
                    username: uname,
                    role,
                    created_at,
                }))
            }
            _ => Ok(None),
        }
    }

    pub fn reset_admin_password(&self, username: &str, new_password: &str) -> Result<()> {
        let hash = hash_password(new_password);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let updated = conn.execute(
            "UPDATE admin_users SET password_hash = ?1 WHERE username = ?2",
            params![hash, username],
        )?;
        if updated == 0 {
            conn.execute(
                "INSERT INTO admin_users (username, password_hash, role, created_at) VALUES (?1, ?2, 'admin', ?3)",
                params![username, hash, now_iso()],
            )?;
        }
        Ok(())
    }

    pub fn load_latest_config(&self) -> Result<Option<(i64, RuntimeConfig)>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT revision, config_json FROM config_revisions ORDER BY revision DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((rev, json)) => {
                let cfg: RuntimeConfig = serde_json::from_str(&json)?;
                Ok(Some((rev, cfg)))
            }
            None => Ok(None),
        }
    }

    pub fn load_config_by_revision(&self, revision: i64) -> Result<Option<RuntimeConfig>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let json: Option<String> = conn
            .query_row(
                "SELECT config_json FROM config_revisions WHERE revision = ?1",
                params![revision],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn save_config(&self, cfg: &RuntimeConfig, note: &str, actor: &str) -> Result<i64> {
        cfg.validate()?;
        let json = serde_json::to_string(cfg)?;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO config_revisions (config_json, note, created_by, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![json, note, actor, now_iso()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_revisions(&self, limit: usize) -> Result<Vec<ConfigRevisionSummary>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT revision, note, created_by, created_at
             FROM config_revisions
             ORDER BY revision DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(ConfigRevisionSummary {
                    revision: r.get(0)?,
                    note: r.get(1)?,
                    created_by: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_accounts(&self) -> Result<Vec<SipAccount>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, username, realm, password, display_name, max_contacts, enabled, created_at
             FROM sip_accounts
             ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let enabled: i64 = r.get(6)?;
                Ok(SipAccount {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    realm: r.get(2)?,
                    password: r.get(3)?,
                    display_name: r.get(4)?,
                    max_contacts: r.get::<_, i64>(5)? as u32,
                    enabled: enabled != 0,
                    created_at: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn create_account(&self, input: &NewSipAccount) -> Result<SipAccount> {
        if input.username.trim().is_empty() || input.realm.trim().is_empty() {
            bail!("用户名和域不能为空");
        }
        if input.password.trim().is_empty() {
            bail!("SIP 密码不能为空");
        }
        let created_at = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO sip_accounts (username, realm, password, display_name, max_contacts, enabled, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                input.username.trim(),
                input.realm.trim(),
                input.password.trim(),
                input.display_name.trim(),
                input.max_contacts.max(1) as i64,
                if input.enabled { 1 } else { 0 },
                created_at
            ],
        )?;
        Ok(SipAccount {
            id: conn.last_insert_rowid(),
            username: input.username.trim().to_string(),
            realm: input.realm.trim().to_string(),
            password: input.password.trim().to_string(),
            display_name: input.display_name.trim().to_string(),
            max_contacts: input.max_contacts.max(1),
            enabled: input.enabled,
            created_at,
        })
    }

    pub fn delete_account(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn.execute("DELETE FROM sip_accounts WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// 鉴权查找启用中的 SIP 账号：优先精确匹配 (username, realm)，若客户端将服务器 IP 作为 realm 则按 username 回落匹配。
    pub fn find_enabled_account(&self, username: &str, realm: &str) -> Result<Option<SipAccount>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SipAccount> {
            let enabled: i64 = r.get(6)?;
            Ok(SipAccount {
                id: r.get(0)?,
                username: r.get(1)?,
                realm: r.get(2)?,
                password: r.get(3)?,
                display_name: r.get(4)?,
                max_contacts: r.get::<_, i64>(5)? as u32,
                enabled: enabled != 0,
                created_at: r.get(7)?,
            })
        };
        let exact = conn
            .query_row(
                "SELECT id, username, realm, password, display_name, max_contacts, enabled, created_at
                 FROM sip_accounts
                 WHERE username = ?1 AND realm = ?2 AND enabled = 1
                 LIMIT 1",
                params![username, realm],
                map_row,
            )
            .optional()?;
        if exact.is_some() {
            return Ok(exact);
        }
        let fallback = conn
            .query_row(
                "SELECT id, username, realm, password, display_name, max_contacts, enabled, created_at
                 FROM sip_accounts
                 WHERE username = ?1 AND enabled = 1
                 LIMIT 1",
                params![username],
                map_row,
            )
            .optional()?;
        Ok(fallback)
    }

    pub fn list_bans(&self) -> Result<Vec<SecurityBan>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, ip, reason, expires_at, created_at FROM security_bans ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SecurityBan {
                    id: r.get(0)?,
                    ip: r.get(1)?,
                    reason: r.get(2)?,
                    expires_at: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn add_ban(&self, ip: &str, reason: &str, ttl_secs: Option<u64>) -> Result<SecurityBan> {
        crate::config::validate_cidr(ip).context("封禁目标必须是合法 IP 或 CIDR")?;
        let created_at = now_iso();
        let expires_at =
            ttl_secs.map(|s| (Utc::now() + chrono::Duration::seconds(s as i64)).to_rfc3339());
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO security_bans (ip, reason, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at",
            params![ip.trim(), reason.trim(), expires_at, created_at],
        )?;
        let id: i64 = conn.query_row(
            "SELECT id FROM security_bans WHERE ip = ?1",
            params![ip.trim()],
            |r| r.get(0),
        )?;
        Ok(SecurityBan {
            id,
            ip: ip.trim().to_string(),
            reason: reason.trim().to_string(),
            expires_at,
            created_at,
        })
    }

    pub fn remove_ban(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn.execute("DELETE FROM security_bans WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn insert_cdr(&self, cdr: &NewCdr) -> Result<i64> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO cdrs (call_id, caller, callee, inbound_realm, outbound_realm, started_at, answered_at, ended_at, duration_secs, hangup_cause)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                cdr.call_id,
                cdr.caller,
                cdr.callee,
                cdr.inbound_realm,
                cdr.outbound_realm,
                cdr.started_at,
                cdr.answered_at,
                cdr.ended_at,
                cdr.duration_secs,
                cdr.hangup_cause,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_cdrs(&self, limit: usize) -> Result<Vec<CdrRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, call_id, caller, callee, inbound_realm, outbound_realm, started_at, answered_at, ended_at, duration_secs, hangup_cause
             FROM cdrs
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(CdrRecord {
                    id: r.get(0)?,
                    call_id: r.get(1)?,
                    caller: r.get(2)?,
                    callee: r.get(3)?,
                    inbound_realm: r.get(4)?,
                    outbound_realm: r.get(5)?,
                    started_at: r.get(6)?,
                    answered_at: r.get(7)?,
                    ended_at: r.get(8)?,
                    duration_secs: r.get(9)?,
                    hangup_cause: r.get(10)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn ensure_default_tls_cert(&self) -> Result<crate::tls::TlsCertBundle> {
        if let Some(existing) = self.get_tls_cert("default")? {
            return Ok(existing);
        }
        let (cert_pem, key_pem) = crate::tls::generate_self_signed(&[])?;
        self.save_tls_cert("default", &cert_pem, &key_pem, true)
    }

    pub fn get_tls_cert(&self, name: &str) -> Result<Option<crate::tls::TlsCertBundle>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.query_row(
            "SELECT name, cert_pem, key_pem, is_self_signed, updated_at FROM tls_certs WHERE name = ?1",
            params![name],
            |r| {
                let ss: i64 = r.get(3)?;
                Ok(crate::tls::TlsCertBundle {
                    name: r.get(0)?,
                    cert_pem: r.get(1)?,
                    key_pem: r.get(2)?,
                    is_self_signed: ss != 0,
                    updated_at: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn save_tls_cert(
        &self,
        name: &str,
        cert_pem: &str,
        key_pem: &str,
        is_self_signed: bool,
    ) -> Result<crate::tls::TlsCertBundle> {
        crate::tls::validate_pem_pair(cert_pem, key_pem)?;
        let updated_at = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO tls_certs (name, cert_pem, key_pem, is_self_signed, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
               cert_pem = excluded.cert_pem,
               key_pem = excluded.key_pem,
               is_self_signed = excluded.is_self_signed,
               updated_at = excluded.updated_at",
            params![
                name,
                cert_pem,
                key_pem,
                if is_self_signed { 1 } else { 0 },
                updated_at
            ],
        )?;
        Ok(crate::tls::TlsCertBundle {
            name: name.to_string(),
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
            is_self_signed,
            updated_at,
        })
    }

    /// 读取所有未过期的 SIP 注册绑定（重启后自动恢复在线终端，不丢失分机状态）。
    pub fn load_active_locations(&self) -> Result<Vec<crate::sip::registrar::LocationBinding>> {
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let _ = conn.execute(
            "DELETE FROM sip_locations WHERE expires_at_ms <= ?1",
            params![now_ms],
        );
        let mut stmt = conn.prepare(
            "SELECT id, username, realm, contact_uri, target_addr, transport, user_agent, registered_at, expires_at
             FROM sip_locations
             WHERE expires_at_ms > ?1
             ORDER BY registered_at ASC",
        )?;
        let rows = stmt.query_map(params![now_ms], |r| {
            let id: String = r.get(0)?;
            let username: String = r.get(1)?;
            let realm: String = r.get(2)?;
            let contact_uri: String = r.get(3)?;
            let target_str: String = r.get(4)?;
            let transport: Option<String> = r.get(5)?;
            let user_agent: String = r.get(6)?;
            let reg_str: String = r.get(7)?;
            let exp_str: String = r.get(8)?;
            Ok((
                id,
                username,
                realm,
                contact_uri,
                target_str,
                transport,
                user_agent,
                reg_str,
                exp_str,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                username,
                realm,
                contact_uri,
                target_str,
                transport,
                user_agent,
                reg_str,
                exp_str,
            ) = row?;
            let Ok(target_addr) = target_str.parse::<SocketAddr>() else {
                continue;
            };
            let Ok(registered_at) =
                DateTime::parse_from_rfc3339(&reg_str).map(|d| d.with_timezone(&Utc))
            else {
                continue;
            };
            let Ok(expires_at) =
                DateTime::parse_from_rfc3339(&exp_str).map(|d| d.with_timezone(&Utc))
            else {
                continue;
            };
            out.push(crate::sip::registrar::LocationBinding {
                id,
                username,
                realm,
                contact_uri,
                target_addr,
                transport,
                user_agent,
                registered_at,
                expires_at,
            });
        }
        Ok(out)
    }

    /// 原子同步单个用户的当前全部在线绑定（覆盖写入，避免并发残留脏数据）。
    pub fn replace_user_locations(
        &self,
        username: &str,
        bindings: &[crate::sip::registrar::LocationBinding],
    ) -> Result<()> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM sip_locations WHERE username = ?1",
            params![username],
        )?;
        if !bindings.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT INTO sip_locations (
                    id, username, realm, contact_uri, target_addr, transport,
                    user_agent, registered_at, expires_at, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for b in bindings {
                stmt.execute(params![
                    b.id,
                    b.username,
                    b.realm,
                    b.contact_uri,
                    b.target_addr.to_string(),
                    b.transport,
                    b.user_agent,
                    b.registered_at.to_rfc3339(),
                    b.expires_at.to_rfc3339(),
                    b.expires_at.timestamp_millis(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_location(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute("DELETE FROM sip_locations WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn delete_expired_locations(&self, now_ms: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "DELETE FROM sip_locations WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(())
    }

    pub fn delete_locations_by_ids(&self, ids: &[String]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare("DELETE FROM sip_locations WHERE id = ?1")?;
            for id in ids {
                stmt.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn now_iso() -> String {
    let dt: DateTime<Utc> = Utc::now();
    dt.to_rfc3339()
}

pub fn random_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        &salt,
        password.as_bytes(),
        &mut out,
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    format!(
        "pbkdf2${PBKDF2_ITERATIONS}${}${}",
        b64.encode(salt),
        b64.encode(out)
    )
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let mut parts = encoded.split('$');
    let (Some("pbkdf2"), Some(iters_str), Some(salt_b64), Some(hash_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let Ok(iters) = iters_str.parse::<u32>() else {
        return false;
    };
    let Some(nz_iters) = NonZeroU32::new(iters) else {
        return false;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let (Ok(salt), Ok(expected)) = (b64.decode(salt_b64), b64.decode(hash_b64)) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        nz_iters,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let h = hash_password("s3cret-pass");
        assert!(verify_password("s3cret-pass", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn storage_bootstrap_and_revisions() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let storage = Storage::open(&db).unwrap();
        let outcome = storage.bootstrap(&AuthBootstrap::default()).unwrap();
        assert!(outcome.initial_generated_password.is_some());
        assert_eq!(outcome.active_revision, 1);

        let pw = outcome.initial_generated_password.unwrap();
        assert!(storage.verify_admin("admin", &pw).unwrap().is_some());
        assert!(storage.verify_admin("admin", "bad").unwrap().is_none());

        let acc = storage
            .create_account(&NewSipAccount {
                username: "1001".into(),
                realm: "public".into(),
                password: "pwd".into(),
                display_name: "Agent 1".into(),
                max_contacts: 2,
                enabled: true,
            })
            .unwrap();
        assert_eq!(storage.list_accounts().unwrap().len(), 1);
        assert!(storage.delete_account(acc.id).unwrap());
    }
}
