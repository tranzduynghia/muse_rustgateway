use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub media_dir: PathBuf,
    pub chrome_path: Option<String>,
    pub lanes_per_account: usize,
    pub media_max_mb: u64,
    pub media_ttl_hours: u64,
    pub media_ephemeral: bool,
    pub dashboard_token: Option<String>,
    pub env_api_key: Option<String>,
    pub env_cookies: Option<String>,
    /// Cloudflare Tunnel: tự động khởi chạy ngay khi boot nếu bật hoặc có token.
    pub tunnel_auto_start: bool,
    pub tunnel_token: Option<String>,
    pub tunnel_public_url: Option<String>,
    pub tunnel_extra_args: Option<String>,
    /// License Ed25519
    pub license_required: bool,
    pub license_public_key_b64: Option<String>,
    pub license_server_url: Option<String>,
    /// Auto cookie refresh interval (phút), 0 = tắt vòng lặp tự làm mới nền
    pub cookie_auto_refresh_mins: u64,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let host = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("MUSE_HOST"))
            .unwrap_or_else(|_| "0.0.0.0".to_string());

        let port = std::env::var("PORT")
            .or_else(|_| std::env::var("MUSE_PORT"))
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(1412);

        let data_dir = std::env::var("MUSE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));

        let media_dir = data_dir.join("media");

        let chrome_path = std::env::var("MUSE_CHROME_PATH")
            .or_else(|_| std::env::var("CHROME_PATH"))
            .or_else(|_| std::env::var("PUPPETEER_EXECUTABLE_PATH"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let lanes_per_account = std::env::var("MUSE_LANES_PER_ACCOUNT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, 8);

        let media_max_mb = std::env::var("MUSE_MEDIA_MAX_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(256);

        let media_ttl_hours = std::env::var("MUSE_MEDIA_TTL_HOURS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(24);

        let media_ephemeral = std::env::var("MUSE_MEDIA_EPHEMERAL")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        let dashboard_token = env_non_empty("MUSE_DASHBOARD_TOKEN");
        let env_api_key = env_non_empty("MUSE_API_KEY");
        let env_cookies = env_non_empty("MUSE_COOKIES");

        let tunnel_token = env_non_empty("CLOUDFLARE_TUNNEL_TOKEN")
            .or_else(|| env_non_empty("CF_TUNNEL_TOKEN"));
        let tunnel_public_url = env_non_empty("CLOUDFLARE_TUNNEL_URL")
            .or_else(|| env_non_empty("CF_TUNNEL_PUBLIC_URL"));
        let tunnel_extra_args = env_non_empty("CLOUDFLARE_TUNNEL_ARGS");
        // Lắng nghe tunnel từ đầu: mặc định bật khi có token hoặc MUSE_TUNNEL_AUTO_START != "0"
        let tunnel_auto_start = std::env::var("MUSE_TUNNEL_AUTO_START")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);

        let license_required = std::env::var("MUSE_LICENSE_REQUIRED")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let license_public_key_b64 = env_non_empty("MUSE_LICENSE_PUBLIC_KEY");
        let license_server_url = env_non_empty("MUSE_LICENSE_SERVER_URL");

        let cookie_auto_refresh_mins = std::env::var("MUSE_COOKIE_REFRESH_MINS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30);

        Self {
            host,
            port,
            data_dir,
            media_dir,
            chrome_path,
            lanes_per_account,
            media_max_mb,
            media_ttl_hours,
            media_ephemeral,
            dashboard_token,
            env_api_key,
            env_cookies,
            tunnel_auto_start,
            tunnel_token,
            tunnel_public_url,
            tunnel_extra_args,
            license_required,
            license_public_key_b64,
            license_server_url,
            cookie_auto_refresh_mins,
        }
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
