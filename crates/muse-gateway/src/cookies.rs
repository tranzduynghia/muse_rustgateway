use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct JsonCookieItem {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct J2TeamExport {
    cookies: Vec<JsonCookieItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionTestResult {
    pub valid: bool,
    pub status: u16,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

/// Lọc bỏ ký tự điều khiển CR/LF/NUL tránh HTTP header injection (fix MG-SEC-14).
fn sanitize_cookie_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

/// Chuẩn hóa chuỗi cookie đầu vào từ raw `k=v; k2=v2`, mảng JSON, hoặc J2TEAM Cookies JSON.
pub fn normalize_cookie_input(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Chuỗi cookie rỗng."));
    }

    let mut map: BTreeMap<String, String> = BTreeMap::new();

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<JsonCookieItem>>(trimmed) {
            for item in items {
                let k = sanitize_cookie_token(&item.name);
                let v = sanitize_cookie_token(&item.value);
                if !k.is_empty() && !k.contains(';') && !k.contains('=') {
                    map.insert(k, v);
                }
            }
        } else if let Ok(j2) = serde_json::from_str::<J2TeamExport>(trimmed) {
            for item in j2.cookies {
                let k = sanitize_cookie_token(&item.name);
                let v = sanitize_cookie_token(&item.value);
                if !k.is_empty() && !k.contains(';') && !k.contains('=') {
                    map.insert(k, v);
                }
            }
        }
    }

    if map.is_empty() {
        for part in trimmed.split(';') {
            let p = sanitize_cookie_token(part);
            if let Some((k, v)) = p.split_once('=') {
                let key = sanitize_cookie_token(k);
                let val = sanitize_cookie_token(v);
                if !key.is_empty() {
                    map.insert(key, val);
                }
            }
        }
    }

    if map.is_empty() {
        return Err(anyhow!("Không trích xuất được cặp cookie hợp lệ nào."));
    }

    Ok(map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; "))
}

pub fn parse_cookie_pairs(cookie_header: &str) -> Vec<(String, String)> {
    cookie_header
        .split(';')
        .filter_map(|part| {
            let (k, v) = part.trim().split_once('=')?;
            let key = sanitize_cookie_token(k);
            let val = sanitize_cookie_token(v);
            if key.is_empty() {
                None
            } else {
                Some((key, val))
            }
        })
        .collect()
}

/// Kiểm tra tính hợp lệ của cookie trên `muse.ai/api/session` — có hỗ trợ đi qua proxy
/// riêng của tài khoản (khắc phục lỗi testSessionOnline bỏ qua proxy ở bản cũ).
pub async fn test_session_online(cookie_header: &str, proxy: Option<&str>) -> SessionTestResult {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");

    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        match reqwest::Proxy::all(p) {
            Ok(px) => builder = builder.proxy(px),
            Err(e) => {
                return SessionTestResult {
                    valid: false,
                    status: 0,
                    message: format!("Proxy không hợp lệ: {e}"),
                    data: None,
                };
            }
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return SessionTestResult {
                valid: false,
                status: 0,
                message: format!("Không khởi tạo được HTTP client: {e}"),
                data: None,
            };
        }
    };

    match client
        .get("https://muse.ai/api/session")
        .header("Cookie", sanitize_cookie_token(cookie_header))
        .header("Accept", "application/json, text/plain, */*")
        .header("Referer", "https://muse.ai/")
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if status == 200 {
                let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
                SessionTestResult {
                    valid: true,
                    status,
                    message: "Cookie hợp lệ và đang hoạt động.".to_string(),
                    data: parsed,
                }
            } else {
                SessionTestResult {
                    valid: false,
                    status,
                    message: format!("HTTP {status}: Session không hợp lệ hoặc đã hết hạn."),
                    data: None,
                }
            }
        }
        Err(e) => SessionTestResult {
            valid: false,
            status: 0,
            message: format!("Lỗi kết nối tới muse.ai: {e}"),
            data: None,
        },
    }
}
