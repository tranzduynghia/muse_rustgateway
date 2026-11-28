use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProfile {
    pub id: String,
    pub name: String,
    pub cookies: String,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub status: AccountStatus,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub cooldown_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub auto_refresh: bool,
    #[serde(default)]
    pub login_email: Option<String>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    #[default]
    Active,
    Cooldown,
    Dead,
    Refreshing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub key: String,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

/// Cấu hình Cloudflare Tunnel tự do (không giới hạn cố định).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Chế độ "named" (dùng token) hoặc "quick" (trycloudflare) hoặc "custom" (tự do tham số).
    #[serde(default = "default_tunnel_mode")]
    pub mode: String,
    /// Token Cloudflare Tunnel tự do (hoặc để trống cho quick tunnel).
    #[serde(default)]
    pub token: String,
    /// URL đích công khai tùy chỉnh (vd: https://muse.domain.com).
    #[serde(default)]
    pub public_url: String,
    /// Địa chỉ local cần forward (mặc định http://127.0.0.1:$PORT, cho phép nhập tự do).
    #[serde(default)]
    pub target_url: String,
    /// Tham số dòng lệnh bổ sung tự do cho cloudflared (tách bằng shlex, không qua shell).
    #[serde(default)]
    pub extra_args: String,
    /// Tự động khởi động lại khi cloudflared ngắt kết nối.
    #[serde(default = "default_true")]
    pub auto_restart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub running: bool,
    pub mode: String,
    pub public_url: Option<String>,
    pub target_url: String,
    pub pid: Option<u32>,
    pub started_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub dashboard_token: String,
    #[serde(default)]
    pub telegram_token: String,
    #[serde(default)]
    pub telegram_allowed_chats: Vec<String>,
    #[serde(default)]
    pub telegram_enabled: bool,
    #[serde(default = "default_one")]
    pub lanes_per_account: usize,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default = "default_30")]
    pub cookie_auto_refresh_mins: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            dashboard_token: String::new(),
            telegram_token: String::new(),
            telegram_allowed_chats: Vec::new(),
            telegram_enabled: false,
            lanes_per_account: 1,
            tunnel: TunnelConfig::default(),
            cookie_auto_refresh_mins: 30,
        }
    }
}

/// Phiên bản che bí mật trả về cho GET/PATCH /api/settings (fix MG-SEC-08).
#[derive(Debug, Clone, Serialize)]
pub struct PublicSettingsView {
    pub dashboard_token_set: bool,
    pub telegram_token_set: bool,
    pub telegram_allowed_chats: Vec<String>,
    pub telegram_enabled: bool,
    pub lanes_per_account: usize,
    pub tunnel: TunnelConfigView,
    pub cookie_auto_refresh_mins: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelConfigView {
    pub enabled: bool,
    pub mode: String,
    pub token_set: bool,
    pub public_url: String,
    pub target_url: String,
    pub extra_args: String,
    pub auto_restart: bool,
}

impl From<&AppSettings> for PublicSettingsView {
    fn from(s: &AppSettings) -> Self {
        Self {
            dashboard_token_set: !s.dashboard_token.is_empty(),
            telegram_token_set: !s.telegram_token.is_empty(),
            telegram_allowed_chats: s.telegram_allowed_chats.clone(),
            telegram_enabled: s.telegram_enabled,
            lanes_per_account: s.lanes_per_account,
            tunnel: TunnelConfigView {
                enabled: s.tunnel.enabled,
                mode: s.tunnel.mode.clone(),
                token_set: !s.tunnel.token.is_empty(),
                public_url: s.tunnel.public_url.clone(),
                target_url: s.tunnel.target_url.clone(),
                extra_args: s.tunnel.extra_args.clone(),
                auto_restart: s.tunnel.auto_restart,
            },
            cookie_auto_refresh_mins: s.cookie_auto_refresh_mins,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaInfo {
    pub name: String,
    pub url: String,
    pub kind: String, // "image" | "video" | "audio"
    pub mime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResult {
    pub text: String,
    pub media: Vec<String>,
    pub media_info: Vec<MediaInfo>,
    pub partial: bool,
    pub thread_url: Option<String>,
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub model: String,
    pub kind: String,
    pub prompt: String,
    pub status: TaskStatus,
    /// Phân quyền theo key_id bất biến thay vì key_name (fix MG-SEC-10).
    pub owner_key_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub result: Option<ChatResult>,
    pub error: Option<String>,
    #[serde(skip_serializing)]
    pub webhook_url: Option<String>,
    #[serde(skip_serializing)]
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieCaptureJob {
    pub id: String,
    pub account_id: Option<String>,
    pub account_name: String,
    pub status: String, // "starting" | "waiting_login" | "captured" | "failed" | "cancelled"
    pub message: String,
    pub current_url: Option<String>,
    pub screenshot_b64: Option<String>,
    pub captured_count: usize,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageEntry {
    pub ts: DateTime<Utc>,
    pub endpoint: String,
    pub model: String,
    pub key_id: String,
    pub account_id: Option<String>,
    pub ok: bool,
    pub latency_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_one() -> usize {
    1
}

fn default_30() -> u64 {
    30
}

fn default_tunnel_mode() -> String {
    "quick".to_string()
}
