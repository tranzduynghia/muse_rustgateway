use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use crate::cookies::test_session_online;
use crate::models::{PublicSettingsView, TunnelConfig};
use crate::security::{constant_time_eq, is_https_request};
use crate::AppState;

const DASHBOARD_HTML: &str = include_str!("../dashboard.html");

/// Phục vụ Dashboard nhúng sẵn; nếu có `?dgk=<token>` hợp lệ thì đặt cookie `HttpOnly; Secure; SameSite=Lax`.
pub async fn serve_dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let settings = state.storage.get_settings().await;
    let mut resp = Html(DASHBOARD_HTML).into_response();

    if !settings.dashboard_token.is_empty() {
        if let Some(dgk) = q.get("dgk") {
            if constant_time_eq(dgk, &settings.dashboard_token) {
                let secure = if is_https_request(&headers) {
                    "; Secure"
                } else {
                    ""
                };
                let cookie = format!(
                    "muse_dgk={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{}",
                    settings.dashboard_token, secure
                );
                if let Ok(hv) = header::HeaderValue::from_str(&cookie) {
                    resp.headers_mut().insert(header::SET_COOKIE, hv);
                }
            }
        }
    }
    resp
}

/// Lightweight health check cho Render (`GET /api/health`).
pub async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let tunnel = state.tunnel.status().await;
    Json(json!({
        "ok": true,
        "service": "muse-gateway-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "time": Utc::now(),
        "tunnel_running": tunnel.running,
        "tunnel_url": tunnel.public_url,
    }))
}

pub async fn overview(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sessions = state.storage.list_sessions().await;
    let keys = state.storage.list_keys().await;
    let tasks = state.tasks.list_all_admin().await;
    let tunnel = state.tunnel.status().await;
    let telegram = state.telegram.status().await;
    let license = state.license.status().await;
    let browser = state.driver.detect_browser_executable();

    Json(json!({
        "accounts_total": sessions.len(),
        "accounts_active": sessions.iter().filter(|a| a.enabled && a.status == crate::models::AccountStatus::Active).count(),
        "keys_total": keys.len(),
        "tasks_total": tasks.len(),
        "browser_detected": browser,
        "tunnel": tunnel,
        "telegram": telegram,
        "license": license,
    }))
}

// -----------------------------------------------------------------------------
// ACCOUNTS / SESSIONS & AUTO COOKIE CAPTURE
// -----------------------------------------------------------------------------

pub async fn list_sessions(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sessions = state.storage.list_sessions().await;
    // Che bớt phần giữa cookie khi trả danh sách cho UI
    let masked: Vec<Value> = sessions
        .into_iter()
        .map(|s| {
            let preview = if s.cookies.len() > 24 {
                format!("{}...{}", &s.cookies[..12], &s.cookies[s.cookies.len() - 8..])
            } else {
                "***".to_string()
            };
            json!({
                "id": s.id,
                "name": s.name,
                "cookie_preview": preview,
                "proxy": s.proxy,
                "enabled": s.enabled,
                "status": s.status,
                "last_error": s.last_error,
                "cooldown_until": s.cooldown_until,
                "auto_refresh": s.auto_refresh,
                "login_email": s.login_email,
                "updated_at": s.updated_at,
            })
        })
        .collect();
    Json(json!({ "sessions": masked }))
}

#[derive(Deserialize)]
pub struct UpsertSessionReq {
    pub id: Option<String>,
    pub name: Option<String>,
    pub cookies: String,
    pub proxy: Option<String>,
    pub auto_refresh: Option<bool>,
    pub login_email: Option<String>,
}

pub async fn create_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpsertSessionReq>,
) -> Response {
    match state
        .storage
        .upsert_session(
            req.id,
            req.name,
            &req.cookies,
            req.proxy,
            req.auto_refresh,
            req.login_email,
        )
        .await
    {
        Ok(acc) => Json(json!({ "ok": true, "account": acc })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn delete_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    match state.storage.delete_session(&id).await {
        Ok(deleted) => Json(json!({ "ok": deleted })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct TestSessionReq {
    pub id: Option<String>,
    pub cookies: Option<String>,
    pub proxy: Option<String>,
}

pub async fn test_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TestSessionReq>,
) -> Response {
    let (cookies, proxy) = if let Some(id) = req.id.as_deref() {
        match state.storage.get_session(id).await {
            Some(acc) => (acc.cookies, req.proxy.or(acc.proxy)),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "Không tìm thấy tài khoản." })),
                )
                    .into_response()
            }
        }
    } else if let Some(c) = req.cookies {
        (c, req.proxy)
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cần cung cấp id hoặc cookies." })),
        )
            .into_response();
    };

    let result = test_session_online(&cookies, proxy.as_deref()).await;
    Json(result).into_response()
}

pub async fn refresh_session_cookie(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let Some(acc) = state.storage.get_session(&id).await else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Không tìm thấy tài khoản." })))
            .into_response();
    };
    match state.driver.refresh_account_cookies(&acc).await {
        Ok(count) => Json(json!({
            "ok": true,
            "captured_count": count,
            "message": format!("Đã tự động làm mới {count} cookie cho tài khoản \"{}\".", acc.name)
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct StartCaptureReq {
    pub account_id: Option<String>,
    pub account_name: Option<String>,
    pub proxy: Option<String>,
    pub login_email: Option<String>,
    pub login_password: Option<String>,
}

pub async fn start_cookie_capture(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartCaptureReq>,
) -> Response {
    match state
        .driver
        .start_cookie_capture(
            req.account_id,
            req.account_name,
            req.proxy,
            req.login_email,
            req.login_password,
        )
        .await
    {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn list_cookie_captures(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "jobs": state.driver.list_capture_jobs().await }))
}

pub async fn get_cookie_capture(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    match state.driver.get_capture_job(&id).await {
        Some(job) => Json(job).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "Không tìm thấy phiên capture." })))
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct InteractCaptureReq {
    pub action: String, // "click" | "type" | "enter" | "goto"
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub text: Option<String>,
}

pub async fn interact_cookie_capture(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<InteractCaptureReq>,
) -> Response {
    match state
        .driver
        .interact_cookie_capture(&id, &req.action, req.x, req.y, req.text.as_deref())
        .await
    {
        Ok(job) => Json(job).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn cancel_cookie_capture(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let ok = state.driver.cancel_capture_job(&id).await;
    Json(json!({ "cancelled": ok }))
}

// -----------------------------------------------------------------------------
// API KEYS
// -----------------------------------------------------------------------------

pub async fn list_keys(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "keys": state.storage.list_keys().await }))
}

#[derive(Deserialize)]
pub struct CreateKeyReq {
    pub name: Option<String>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
}

pub async fn create_key(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateKeyReq>,
) -> Response {
    match state
        .storage
        .create_key(req.name.unwrap_or_default(), req.allowed_models)
        .await
    {
        Ok(k) => Json(json!({ "ok": true, "key": k })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
            .into_response(),
    }
}

pub async fn delete_key(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state.storage.delete_key(&id).await {
        Ok(ok) => Json(json!({ "ok": ok })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
            .into_response(),
    }
}

// -----------------------------------------------------------------------------
// CLOUDFLARE TUNNEL (NHẬP TỰ DO & CHẠY TỪ ĐẦU)
// -----------------------------------------------------------------------------

pub async fn tunnel_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let status = state.tunnel.status().await;
    let settings = state.storage.get_settings().await;
    Json(json!({
        "status": status,
        "config": {
            "enabled": settings.tunnel.enabled,
            "mode": settings.tunnel.mode,
            "token_set": !settings.tunnel.token.is_empty(),
            "public_url": settings.tunnel.public_url,
            "target_url": settings.tunnel.target_url,
            "extra_args": settings.tunnel.extra_args,
            "auto_restart": settings.tunnel.auto_restart
        }
    }))
}

#[derive(Deserialize)]
pub struct StartTunnelReq {
    pub mode: Option<String>,
    pub token: Option<String>,
    pub public_url: Option<String>,
    pub target_url: Option<String>,
    pub extra_args: Option<String>,
    pub auto_restart: Option<bool>,
}

pub async fn tunnel_start(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartTunnelReq>,
) -> Response {
    let updated = match state
        .storage
        .update_settings(|s| {
            s.tunnel.enabled = true;
            if let Some(m) = req.mode.as_deref() {
                s.tunnel.mode = m.trim().to_string();
            }
            if let Some(t) = req.token.as_deref() {
                s.tunnel.token = t.trim().to_string();
            }
            if let Some(u) = req.public_url.as_deref() {
                s.tunnel.public_url = u.trim().to_string();
            }
            if let Some(target) = req.target_url.as_deref() {
                s.tunnel.target_url = target.trim().to_string();
            }
            if let Some(extra) = req.extra_args.as_deref() {
                s.tunnel.extra_args = extra.trim().to_string();
            }
            if let Some(ar) = req.auto_restart {
                s.tunnel.auto_restart = ar;
            }
        })
        .await
    {
        Ok(s) => s,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
                .into_response()
        }
    };

    let tcfg: TunnelConfig = updated.tunnel;
    match state.tunnel.start(tcfg).await {
        Ok(st) => Json(json!({ "ok": true, "status": st })).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn tunnel_stop(State(state): State<Arc<AppState>>) -> Response {
    let _ = state.tunnel.stop().await;
    let _ = state
        .storage
        .update_settings(|s| {
            s.tunnel.enabled = false;
        })
        .await;
    Json(json!({ "ok": true, "status": state.tunnel.status().await })).into_response()
}

// -----------------------------------------------------------------------------
// TASKS, MEDIA, TELEGRAM, LICENSE, SETTINGS, USAGE
// -----------------------------------------------------------------------------

pub async fn admin_list_tasks(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "tasks": state.tasks.list_all_admin().await }))
}

#[derive(Deserialize)]
pub struct DownloadZipReq {
    pub files: Vec<String>,
}

pub async fn download_tasks_zip(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DownloadZipReq>,
) -> Response {
    match state.media.build_zip_bytes(&req.files) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/zip")
            .header(
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"muse-media.zip\"",
            )
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn list_media(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "files": state.media.list_files().await }))
}

pub async fn serve_media(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    state.media.serve_media(&name, &headers).await
}

pub async fn get_telegram(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.telegram.status().await)
}

#[derive(Deserialize)]
pub struct UpdateTelegramReq {
    pub enabled: Option<bool>,
    pub token: Option<String>,
    pub allowed_chats: Option<Vec<String>>,
}

pub async fn update_telegram(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateTelegramReq>,
) -> Response {
    if let Err(e) = state
        .storage
        .update_settings(|s| {
            if let Some(en) = req.enabled {
                s.telegram_enabled = en;
            }
            if let Some(tok) = req.token.as_deref() {
                if !tok.trim().is_empty() {
                    s.telegram_token = tok.trim().to_string();
                }
            }
            if let Some(chats) = req.allowed_chats {
                s.telegram_allowed_chats = chats
                    .into_iter()
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect();
            }
        })
        .await
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
            .into_response();
    }
    state.telegram.start_if_enabled().await;
    Json(state.telegram.status().await).into_response()
}

pub async fn get_license(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.license.status().await)
}

#[derive(Deserialize)]
pub struct ActivateLicenseReq {
    pub key: String,
}

pub async fn activate_license(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ActivateLicenseReq>,
) -> Response {
    match state.license.activate(&req.key).await {
        Ok(st) => Json(st).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

/// Trả về `PublicSettingsView` đã che `telegram_token`, `dashboard_token`, `tunnel.token` (fix MG-SEC-08).
pub async fn get_settings(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let s = state.storage.get_settings().await;
    Json(PublicSettingsView::from(&s))
}

#[derive(Deserialize)]
pub struct PatchSettingsReq {
    pub lanes_per_account: Option<usize>,
    pub cookie_auto_refresh_mins: Option<u64>,
}

pub async fn patch_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PatchSettingsReq>,
) -> Response {
    match state
        .storage
        .update_settings(|s| {
            if let Some(l) = req.lanes_per_account {
                s.lanes_per_account = l.clamp(1, 8);
            }
            if let Some(m) = req.cookie_auto_refresh_mins {
                s.cookie_auto_refresh_mins = m;
            }
        })
        .await
    {
        Ok(s) => Json(PublicSettingsView::from(&s)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() })))
            .into_response(),
    }
}

pub async fn list_usage(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "usage": state.storage.list_usage().await }))
}
