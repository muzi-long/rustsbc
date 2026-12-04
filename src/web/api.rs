use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::config::{RuntimeConfig, TopologyMode};
use crate::sip::router::RoutingEngine;
use crate::state::AppState;
use crate::storage::NewSipAccount;
use crate::web::auth::{Claims, sign_token};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(health))
        .route("/auth/login", post(login))
        .route("/auth/me", get(me))
        .route("/status", get(status))
        .route("/system/reload", post(reload))
        .route("/system/drain", post(drain))
        .route("/system/resume", post(resume))
        .route("/config", get(get_config).put(put_config))
        .route("/config/revisions", get(list_revisions))
        .route("/config/rollback/{revision}", post(rollback_config))
        .route("/config/apply-preset", post(apply_preset))
        .route("/config/export", get(export_config_toml))
        .route("/config/import", post(import_config_toml))
        .route("/routes/test", post(test_route))
        .route("/peers/status", get(list_peer_health))
        .route("/certs", get(get_cert).put(put_cert))
        .route("/certs/regenerate", post(regenerate_cert))
        .route("/accounts", get(list_accounts).post(create_account))
        .route("/accounts/{id}", delete(delete_account))
        .route("/security/bans", get(list_bans).post(add_ban))
        .route("/security/bans/{id}", delete(remove_ban))
        .route("/calls", get(list_calls))
        .route("/calls/{id}/hangup", post(hangup_call))
        .route("/cdrs", get(list_cdrs))
        .route("/registrations", get(list_registrations))
        .route("/registrations/{id}", delete(kick_registration))
        .route("/traces", get(list_traces))
        .route("/traces/sessions", get(list_trace_sessions))
        .route("/traces/sessions/{session_id}", get(get_trace_session))
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    (status, Json(ApiError { error: msg.into() }))
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "mode": if state.is_draining() { "draining" } else { "running" }
    }))
}

pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.render_prometheus(),
    )
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResp {
    token: String,
    username: String,
    role: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginReq>,
) -> Result<Json<LoginResp>, (StatusCode, Json<ApiError>)> {
    let user = state
        .storage
        .verify_admin(&req.username, &req.password)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "用户名或密码错误"))?;
    let token = sign_token(&user.username, &user.role, &state.jwt_secret);
    Ok(Json(LoginResp {
        token,
        username: user.username,
        role: user.role,
    }))
}

async fn me(claims: Claims) -> Json<Claims> {
    Json(claims)
}

async fn status(_claims: Claims, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.status())
}

async fn reload(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let Some((rev, cfg)) = state
        .storage
        .load_latest_config()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    else {
        return Err(err_resp(StatusCode::NOT_FOUND, "未找到配置快照"));
    };
    cfg.validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.config.swap(cfg);
    state.active_revision.store(rev, Ordering::Relaxed);
    state.notify_config_changed();
    Ok(Json(
        serde_json::json!({ "reloaded": true, "revision": rev }),
    ))
}

async fn drain(_claims: Claims, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.set_draining(true);
    Json(serde_json::json!({ "mode": "draining" }))
}

async fn resume(_claims: Claims, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.set_draining(false);
    Json(serde_json::json!({ "mode": "running" }))
}

#[derive(Serialize)]
struct ConfigEnvelope {
    revision: i64,
    config: RuntimeConfig,
}

async fn get_config(_claims: Claims, State(state): State<Arc<AppState>>) -> Json<ConfigEnvelope> {
    Json(ConfigEnvelope {
        revision: state.active_revision.load(Ordering::Relaxed),
        config: (*state.config.load()).clone(),
    })
}

#[derive(Deserialize)]
struct PutConfigReq {
    config: RuntimeConfig,
    #[serde(default)]
    note: String,
}

async fn put_config(
    claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PutConfigReq>,
) -> Result<Json<ConfigEnvelope>, (StatusCode, Json<ApiError>)> {
    req.config
        .validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let note = if req.note.trim().is_empty() {
        "Web 控制台更新配置"
    } else {
        req.note.trim()
    };
    let rev = state
        .storage
        .save_config(&req.config, note, &claims.sub)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.config.swap(req.config.clone());
    state.active_revision.store(rev, Ordering::Relaxed);
    state.notify_config_changed();
    Ok(Json(ConfigEnvelope {
        revision: rev,
        config: req.config,
    }))
}

async fn list_revisions(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let list = state
        .storage
        .list_revisions(50)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(list))
}

async fn rollback_config(
    claims: Claims,
    Path(revision): Path<i64>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<ConfigEnvelope>, (StatusCode, Json<ApiError>)> {
    let target = state
        .storage
        .load_config_by_revision(revision)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("版本 #{revision} 不存在")))?;
    let note = format!("回滚至版本 #{revision}");
    let new_rev = state
        .storage
        .save_config(&target, &note, &claims.sub)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.config.swap(target.clone());
    state.active_revision.store(new_rev, Ordering::Relaxed);
    state.notify_config_changed();
    Ok(Json(ConfigEnvelope {
        revision: new_rev,
        config: target,
    }))
}

#[derive(Deserialize)]
struct ApplyPresetReq {
    mode: TopologyMode,
    private_ip: String,
    #[serde(default)]
    public_ip: Option<String>,
}

async fn apply_preset(
    claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApplyPresetReq>,
) -> Result<Json<ConfigEnvelope>, (StatusCode, Json<ApiError>)> {
    let cfg = RuntimeConfig::preset(req.mode, &req.private_ip, req.public_ip.as_deref());
    cfg.validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let note = format!("应用拓扑预设: {:?}", req.mode);
    let rev = state
        .storage
        .save_config(&cfg, &note, &claims.sub)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.config.swap(cfg.clone());
    state.active_revision.store(rev, Ordering::Relaxed);
    state.notify_config_changed();
    Ok(Json(ConfigEnvelope {
        revision: rev,
        config: cfg,
    }))
}

async fn export_config_toml(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let cfg = state.config.load();
    let body = toml::to_string_pretty(&*cfg)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((
        StatusCode::OK,
        [("content-type", "application/toml; charset=utf-8")],
        body,
    ))
}

#[derive(Deserialize)]
struct ImportTomlReq {
    toml: String,
    #[serde(default)]
    note: String,
}

async fn import_config_toml(
    claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportTomlReq>,
) -> Result<Json<ConfigEnvelope>, (StatusCode, Json<ApiError>)> {
    let cfg: RuntimeConfig = toml::from_str(&req.toml)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("TOML 解析失败: {e}")))?;
    cfg.validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let note = if req.note.trim().is_empty() {
        "导入 TOML 配置"
    } else {
        req.note.trim()
    };
    let rev = state
        .storage
        .save_config(&cfg, note, &claims.sub)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.config.swap(cfg.clone());
    state.active_revision.store(rev, Ordering::Relaxed);
    state.notify_config_changed();
    Ok(Json(ConfigEnvelope {
        revision: rev,
        config: cfg,
    }))
}

#[derive(Deserialize)]
struct RouteTestReq {
    inbound_realm: String,
    #[serde(default)]
    source_ip: Option<String>,
    caller: String,
    callee: String,
}

async fn test_route(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RouteTestReq>,
) -> impl IntoResponse {
    let cfg = state.config.load();
    let src_ip = req
        .source_ip
        .as_deref()
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
    let engine = RoutingEngine::new();
    let plan = engine.resolve(
        &cfg,
        Some(&state.peer_health),
        &req.inbound_realm,
        src_ip,
        &req.caller,
        &req.callee,
    );
    Json(plan)
}

async fn list_peer_health(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    Json(state.peer_health.list_all())
}

async fn get_cert(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let bundle = state
        .storage
        .ensure_default_tls_cert()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(bundle.to_info()))
}

#[derive(Deserialize)]
struct PutCertReq {
    cert_pem: String,
    key_pem: String,
}

async fn put_cert(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PutCertReq>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let bundle = state
        .storage
        .save_tls_cert("default", &req.cert_pem, &req.key_pem, false)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state
        .reload_tls_certs(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())
        .await;
    Ok(Json(bundle.to_info()))
}

#[derive(Deserialize)]
struct RegenCertReq {
    #[serde(default)]
    sans: Vec<String>,
}

async fn regenerate_cert(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegenCertReq>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let (cert_pem, key_pem) = crate::tls::generate_self_signed(&req.sans)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let bundle = state
        .storage
        .save_tls_cert("default", &cert_pem, &key_pem, true)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    state
        .reload_tls_certs(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())
        .await;
    Ok(Json(bundle.to_info()))
}

async fn list_accounts(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let rows = state
        .storage
        .list_accounts()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

async fn create_account(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<NewSipAccount>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let created = state
        .storage
        .create_account(&req)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn delete_account(
    _claims: Claims,
    Path(id): Path<i64>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let ok = state
        .storage
        .delete_account(id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !ok {
        return Err(err_resp(StatusCode::NOT_FOUND, "账号不存在"));
    }
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn list_bans(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let rows = state
        .storage
        .list_bans()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct AddBanReq {
    ip: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

async fn add_ban(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddBanReq>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let ban = state
        .storage
        .add_ban(&req.ip, &req.reason, req.ttl_secs)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    state.sync_bans_from_storage();
    Ok((StatusCode::CREATED, Json(ban)))
}

async fn remove_ban(
    _claims: Claims,
    Path(id): Path<i64>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let ok = state
        .storage
        .remove_ban(id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !ok {
        return Err(err_resp(StatusCode::NOT_FOUND, "封禁记录不存在"));
    }
    state.sync_bans_from_storage();
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn list_calls(_claims: Claims, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.list_active_calls())
}

async fn hangup_call(
    _claims: Claims,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    if state.hangup_call(&id) {
        Ok(Json(serde_json::json!({ "hangup": true, "id": id })))
    } else {
        Err(err_resp(StatusCode::NOT_FOUND, "通话不存在或已结束"))
    }
}

async fn list_cdrs(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let rows = state
        .storage
        .list_cdrs(100)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

async fn list_registrations(
    _claims: Claims,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    Json(state.locations.list_all())
}

async fn kick_registration(
    _claims: Claims,
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let (removed, total) = state.locations.kick(&id);
    state
        .active_registrations
        .store(total as u64, Ordering::Relaxed);
    if !removed {
        return Err(err_resp(StatusCode::NOT_FOUND, "在线终端不存在"));
    }
    Ok(Json(serde_json::json!({ "kicked": true, "id": id })))
}

#[derive(Deserialize)]
struct TraceQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default = "default_trace_limit")]
    limit: usize,
}

fn default_trace_limit() -> usize {
    100
}

async fn list_traces(
    _claims: Claims,
    Query(query): Query<TraceQuery>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let limit = query.limit.clamp(1, 500);
    Json(state.traces.query(query.q.as_deref(), limit))
}

async fn list_trace_sessions(
    _claims: Claims,
    Query(query): Query<TraceQuery>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let limit = query.limit.clamp(1, 200);
    Json(
        state
            .traces
            .list_sessions(query.q.as_deref(), query.kind.as_deref(), limit),
    )
}

async fn get_trace_session(
    _claims: Claims,
    Path(session_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    state
        .traces
        .get_session(&session_id)
        .map(Json)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "未找到该通话追踪记录"))
}
