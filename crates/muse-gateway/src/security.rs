use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::Url;

use crate::models::ApiKeyRecord;
use crate::AppState;

/// So sánh chuỗi hằng thời gian chống timing attack.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Kiểm tra địa chỉ IP có nằm trong dải nội bộ/cấm SSRF hay không.
/// Chuẩn hóa IPv6 128-bit, IPv4-mapped (::ffff:...) và NAT64 (64:ff9b::/96) (fix MG-SEC-05).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 -> 4 byte cuối là IPv4
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_blocked_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 169 && o[1] == 254) // AWS/GCP/Render metadata
}

/// Phân giải DNS và trả về danh sách SocketAddr công khai đã xác thực để ghim kết nối
/// chống DNS Rebinding (fix MG-SEC-05).
pub async fn resolve_and_validate_url(raw_url: &str) -> Result<(Url, SocketAddr), String> {
    let parsed = Url::parse(raw_url).map_err(|_| "URL không hợp lệ".to_string())?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("Chỉ cho phép giao thức http/https".to_string()),
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL thiếu hostname".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Không xác định được cổng".to_string())?;

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("Không phân giải được DNS cho {host}: {e}"))?;

    let mut chosen: Option<SocketAddr> = None;
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(format!("Từ chối kết nối tới IP nội bộ: {}", addr.ip()));
        }
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }
    let addr = chosen.ok_or_else(|| "Không tìm thấy địa chỉ IP hợp lệ".to_string())?;
    Ok((parsed, addr))
}

/// Xác thực API key cho các endpoint /v1/*.
pub async fn resolve_api_key(state: &AppState, headers: &HeaderMap) -> Option<ApiKeyRecord> {
    let keys = state.storage.list_keys().await;
    let active_keys: Vec<ApiKeyRecord> = keys.into_iter().filter(|k| k.enabled).collect();
    if active_keys.is_empty() {
        // Nếu chưa tạo key nào, trả về key mặc định "open" khi chạy nội bộ
        return Some(ApiKeyRecord {
            id: "open".to_string(),
            name: "open".to_string(),
            key: String::new(),
            allowed_models: vec![],
            enabled: true,
            created_at: chrono::Utc::now(),
        });
    }

    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")).unwrap_or(s).trim())
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(|s| s.trim()))?;

    if provided.is_empty() {
        return None;
    }

    active_keys
        .into_iter()
        .find(|k| constant_time_eq(&k.key, provided))
}

pub fn key_allows_model(key: &ApiKeyRecord, model: &str) -> bool {
    if key.allowed_models.is_empty() {
        return true;
    }
    key.allowed_models
        .iter()
        .any(|m| m == "*" || m.eq_ignore_ascii_case(model))
}

/// Middleware bảo vệ toàn bộ `/api/*` (trừ `/api/health` và `/api/media/*`):
/// - Không bị bypass bởi đường dẫn chứa dấu chấm (fix MG-SEC-07)
/// - Chặn `Origin: null` và kiểm tra CSRF trên mọi phương thức ghi (fix MG-SEC-07)
/// - Xác thực `dashboard_token` qua cookie `HttpOnly; Secure` hoặc header `X-Dashboard-Token`
pub async fn admin_guard_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    if path == "/api/health" || path.starts_with("/api/media/") {
        return next.run(req).await;
    }

    // 1. Kiểm tra CSRF cho các phương thức thay đổi trạng thái
    let method = req.method().clone();
    if matches!(method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE) {
        if let Some(origin_val) = req.headers().get(header::ORIGIN) {
            let origin_str = origin_val.to_str().unwrap_or("").trim();
            if origin_str.eq_ignore_ascii_case("null") || origin_str.is_empty() {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Origin không hợp lệ (chặn Origin: null)." })),
                )
                    .into_response();
            }
            if let Ok(parsed_origin) = Url::parse(origin_str) {
                let req_host = req
                    .headers()
                    .get("x-forwarded-host")
                    .or_else(|| req.headers().get(header::HOST))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let origin_host = parsed_origin
                    .host_str()
                    .map(|h| match parsed_origin.port() {
                        Some(p) => format!("{h}:{p}").to_ascii_lowercase(),
                        None => h.to_ascii_lowercase(),
                    })
                    .unwrap_or_default();
                let origin_host_no_port = parsed_origin
                    .host_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let req_host_no_port = req_host.split(':').next().unwrap_or("");
                if !req_host.is_empty()
                    && origin_host != req_host
                    && origin_host_no_port != req_host_no_port
                {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "error": "Cross-site Origin bị từ chối." })),
                    )
                        .into_response();
                }
            } else {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Header Origin sai định dạng." })),
                )
                    .into_response();
            }
        }
    }

    // 2. Xác thực Dashboard Token (bắt buộc khi cấu hình MUSE_DASHBOARD_TOKEN trên Render)
    let settings = state.storage.get_settings().await;
    if !settings.dashboard_token.is_empty() {
        let header_tok = req
            .headers()
            .get("x-dashboard-token")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());

        let cookie_tok = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| extract_cookie_value(raw, "muse_dgk"));

        let query_tok = req.uri().query().and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "dgk")
                .map(|(_, v)| v.into_owned())
        });

        let matched = header_tok
            .as_deref()
            .map(|t| constant_time_eq(t, &settings.dashboard_token))
            .unwrap_or(false)
            || cookie_tok
                .as_deref()
                .map(|t| constant_time_eq(t, &settings.dashboard_token))
                .unwrap_or(false)
            || query_tok
                .as_deref()
                .map(|t| constant_time_eq(t, &settings.dashboard_token))
                .unwrap_or(false);

        if !matched {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "Thiếu hoặc sai Dashboard Token. Mở /?dgk=<MUSE_DASHBOARD_TOKEN> hoặc gửi header X-Dashboard-Token."
                })),
            )
                .into_response();
        }
    }

    next.run(req).await
}

pub fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}
