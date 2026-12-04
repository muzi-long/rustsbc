use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::MediaMode;

const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Serialize)]
pub struct AuthWebhookReq<'a> {
    pub username: &'a str,
    pub realm: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct AuthWebhookResp {
    pub password: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_contacts")]
    pub max_contacts: u32,
}

fn default_true() -> bool {
    true
}
fn default_max_contacts() -> u32 {
    3
}

#[derive(Debug, Serialize)]
pub struct RegisterEventPayload {
    pub event: String,
    pub username: String,
    pub realm: String,
    pub target_addr: String,
    pub expires: u32,
    pub user_agent: String,
}

#[derive(Debug, Serialize)]
pub struct DynamicRouteReq<'a> {
    pub inbound_realm: &'a str,
    pub caller: &'a str,
    pub callee: &'a str,
    pub source_ip: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DynamicRouteResp {
    pub target: String,
    pub outbound_realm: String,
    #[serde(default = "default_media_mode")]
    pub media_mode: MediaMode,
    #[serde(default)]
    pub auth_username: Option<String>,
    #[serde(default)]
    pub auth_password: Option<String>,
}

fn default_media_mode() -> MediaMode {
    MediaMode::Anchor
}

fn client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(WEBHOOK_TIMEOUT)
        .build()
        .ok()
}

/// 外部 Registrar HTTP 鉴权查询。
pub async fn fetch_auth_account(url: &str, username: &str, realm: &str) -> Option<AuthWebhookResp> {
    let cli = client()?;
    match cli
        .post(url)
        .json(&AuthWebhookReq { username, realm })
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp.json::<AuthWebhookResp>().await.ok(),
        Ok(resp) => {
            warn!(%url, status = %resp.status(), "auth webhook returned non-success");
            None
        }
        Err(e) => {
            warn!(%url, error = %e, "auth webhook request failed");
            None
        }
    }
}

/// 异步推送注册/注销事件（不阻塞 SIP 主流程）。
pub fn emit_register_event(url: String, payload: RegisterEventPayload) {
    tokio::spawn(async move {
        let Some(cli) = client() else {
            return;
        };
        if let Err(e) = cli.post(&url).json(&payload).send().await {
            warn!(%url, error = %e, "register event webhook failed");
        }
    });
}

/// 外部动态路由查询（RouteTarget::Webhook）。
pub async fn resolve_dynamic_route(
    url: &str,
    inbound_realm: &str,
    caller: &str,
    callee: &str,
    source_ip: Option<String>,
) -> Option<DynamicRouteResp> {
    let cli = client()?;
    match cli
        .post(url)
        .json(&DynamicRouteReq {
            inbound_realm,
            caller,
            callee,
            source_ip,
        })
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp.json::<DynamicRouteResp>().await.ok(),
        Ok(resp) => {
            warn!(%url, status = %resp.status(), "route webhook returned non-success");
            None
        }
        Err(e) => {
            warn!(%url, error = %e, "route webhook request failed");
            None
        }
    }
}
