use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine};
use chrono::Utc;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::CookieParam;
use chromiumoxide::cdp::browser_protocol::page::CaptureScreenshotFormat;
use chromiumoxide::page::ScreenshotParams;
use futures::StreamExt;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::AppConfig;
use crate::cookies::{normalize_cookie_input, parse_cookie_pairs};
use crate::models::{AccountProfile, ChatResult, CookieCaptureJob, MediaInfo};
use crate::storage::Storage;

pub struct ChatRequestOpts {
    pub prompt: String,
    pub model: String,
    pub kind: String,
    pub thread_url: Option<String>,
    pub new_chat: bool,
    pub images: Vec<String>,
    pub on_chunk: Option<mpsc::UnboundedSender<String>>,
}

struct CaptureSessionHandle {
    job: CookieCaptureJob,
    page: Option<chromiumoxide::Page>,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Điều khiển Chromium qua CDP (`chromiumoxide`):
/// - Khóa in-flight theo `proxy_key` chống spawn trùng Chrome zombie khi cold start.
/// - Không có `toolBridge` / `cmd.exe` (đã loại bỏ hoàn toàn RCE mặc định).
/// - Streaming thời gian thực từng delta trực tiếp ra `on_chunk`.
/// - Tích hợp Automation tự lấy & làm mới cookie Muse qua CDP (hỗ trợ cả headless trên Render).
pub struct MuseBrowserDriver {
    cfg: AppConfig,
    storage: Arc<Storage>,
    /// Khóa khởi tạo trình duyệt theo proxy key tránh race condition cold start.
    launch_lock: Mutex<()>,
    browsers: RwLock<HashMap<String, Arc<Browser>>>,
    capture_jobs: Arc<Mutex<HashMap<String, CaptureSessionHandle>>>,
}

impl MuseBrowserDriver {
    pub fn new(cfg: AppConfig, storage: Arc<Storage>) -> Self {
        Self {
            cfg,
            storage,
            launch_lock: Mutex::new(()),
            browsers: RwLock::new(HashMap::new()),
            capture_jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Tự động phát hiện Chrome/Chromium/Edge trên Linux (Render), macOS và Windows.
    pub fn detect_browser_executable(&self) -> Option<String> {
        if let Some(ref p) = self.cfg.chrome_path {
            if Path::new(p).exists() {
                return Some(p.clone());
            }
        }
        let candidates = [
            // Linux / Render Docker
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/google-chrome",
            "/opt/google/chrome/chrome",
            // macOS (khắc phục lỗi thiếu đường dẫn macOS ở bản cũ)
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            // Windows
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ];
        for path in candidates {
            if Path::new(path).exists() {
                return Some(path.to_string());
            }
        }
        None
    }

    async fn ensure_browser(&self, proxy_key: &str) -> Result<Arc<Browser>> {
        {
            let map = self.browsers.read().await;
            if let Some(b) = map.get(proxy_key) {
                return Ok(Arc::clone(b));
            }
        }

        // Khóa tuần tự khi khởi tạo để 2 request cold start không mở trùng 2 tiến trình Chrome
        let _guard = self.launch_lock.lock().await;
        {
            let map = self.browsers.read().await;
            if let Some(b) = map.get(proxy_key) {
                return Ok(Arc::clone(b));
            }
        }

        let exe = self.detect_browser_executable().ok_or_else(|| {
            anyhow!("Không tìm thấy Chromium/Chrome trên hệ thống. Hãy kiểm tra MUSE_CHROME_PATH hoặc Dockerfile.")
        })?;

        let mut builder = BrowserConfig::builder()
            .chrome_executable(exe)
            .no_sandbox()
            .window_size(1280, 800)
            .arg("--disable-dev-shm-usage")
            .arg("--disable-gpu")
            .arg("--disable-background-timer-throttling")
            .arg("--disable-renderer-backgrounding")
            .arg("--disable-backgrounding-occluded-windows");

        if !proxy_key.is_empty() {
            builder = builder.arg(format!("--proxy-server={proxy_key}"));
        }

        let config = builder
            .build()
            .map_err(|e| anyhow!("Lỗi cấu hình Chromium: {e}"))?;

        let (browser, mut handler) = Browser::launch(config)
            .await
            .map_err(|e| anyhow!("Không thể khởi chạy Chromium headless: {e}"))?;

        tokio::spawn(async move {
            while let Some(evt) = handler.next().await {
                if let Err(e) = evt {
                    warn!("CDP handler event error: {e}");
                    break;
                }
            }
        });

        let arc = Arc::new(browser);
        self.browsers
            .write()
            .await
            .insert(proxy_key.to_string(), Arc::clone(&arc));
        info!(proxy = %proxy_key, "Đã khởi tạo Chromium headless qua CDP");
        Ok(arc)
    }

    /// Thực thi một yêu cầu chat/tạo media trên tài khoản Muse bằng CDP, stream thời gian thực.
    pub async fn chat(&self, account: &AccountProfile, opts: ChatRequestOpts) -> Result<ChatResult> {
        let proxy_key = normalize_proxy_host(account.proxy.as_deref());
        let browser = self.ensure_browser(&proxy_key).await?;

        let page = browser
            .new_page("about:blank")
            .await
            .map_err(|e| anyhow!("Không mở được tab mới trên Chromium: {e}"))?;

        // Đảm bảo đóng tab ngay khi hoàn tất hoặc lỗi (khắc phục lỗi giữ tab hỏng trong pool)
        let res = self.run_chat_on_page(&page, account, opts).await;
        let _ = page.close().await;
        res
    }

    async fn run_chat_on_page(
        &self,
        page: &chromiumoxide::Page,
        account: &AccountProfile,
        opts: ChatRequestOpts,
    ) -> Result<ChatResult> {
        let pairs = parse_cookie_pairs(&account.cookies);
        let mut cdp_cookies = Vec::with_capacity(pairs.len());
        for (name, value) in pairs {
            let mut param = CookieParam::new(name, value);
            param.domain = Some(".muse.ai".to_string());
            param.path = Some("/".to_string());
            param.secure = Some(true);
            cdp_cookies.push(param);
        }
        page.set_cookies(cdp_cookies)
            .await
            .map_err(|e| anyhow!("Không nạp được cookie vào tab CDP: {e}"))?;

        let target_url = opts
            .thread_url
            .as_deref()
            .filter(|u| u.starts_with("https://muse.ai/"))
            .unwrap_or("https://muse.ai/");

        page.goto(target_url)
            .await
            .map_err(|e| anyhow!("Lỗi tải trang {target_url}: {e}"))?;

        // Chờ khung chat textarea tối đa 20s
        let mut ready = false;
        for _ in 0..40 {
            if page.find_element("textarea").await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        if !ready {
            let body_text: String = page
                .evaluate("document.body ? document.body.innerText.slice(0, 2000) : ''")
                .await
                .ok()
                .and_then(|v| v.into_value().ok())
                .unwrap_or_default();
            let lower = body_text.to_ascii_lowercase();
            if lower.contains("log in")
                || lower.contains("đăng nhập")
                || lower.contains("continue with meta")
            {
                return Err(anyhow!(
                    "Phiên đăng nhập Muse của \"{}\" đã hết hạn (login required).",
                    account.name
                ));
            }
            return Err(anyhow!(
                "Hết thời gian chờ khung chat trên muse.ai (mạng chậm hoặc challenge)."
            ));
        }

        // Gửi prompt vào textarea và nhấn Enter
        let prompt_json = serde_json::to_string(&opts.prompt)?;
        let send_js = format!(
            r#"(() => {{
                const ta = document.querySelector('textarea');
                if (!ta) return false;
                const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
                setter.call(ta, {prompt_json});
                ta.dispatchEvent(new Event('input', {{ bubbles: true }}));
                ta.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', code: 'Enter', bubbles: true }}));
                return true;
            }})()"#
        );
        let sent: bool = page
            .evaluate(send_js)
            .await
            .ok()
            .and_then(|v| v.into_value().ok())
            .unwrap_or(false);

        if !sent {
            return Err(anyhow!("Không thể điền và gửi prompt tới khung chat Muse."));
        }

        // Stream delta thời gian thực từ DOM (không gom cục bộ vì đã bỏ toolBridge)
        let mut last_text = String::new();
        let mut stable_ticks = 0u32;
        let max_ticks = if opts.kind == "chat" { 180 } else { 480 };

        for _ in 0..max_ticks {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let snapshot: serde_json::Value = page
                .evaluate(
                    r#"(() => {
                        const msgs = document.querySelectorAll('[data-role="assistant"], .prose, article');
                        const last = msgs.length ? msgs[msgs.length - 1] : null;
                        const text = last ? (last.innerText || '').trim() : '';
                        const imgs = Array.from(document.querySelectorAll('img[src*="muse"], video[src], audio[src]'))
                            .map(el => ({
                                url: el.getAttribute('src') || '',
                                kind: el.tagName.toLowerCase() === 'video' ? 'video' : (el.tagName.toLowerCase() === 'audio' ? 'audio' : 'image')
                            }))
                            .filter(x => x.url.startsWith('http'));
                        const generating = !!document.querySelector('[data-streaming="true"], button[aria-label*="Stop"]');
                        return { text, imgs, generating };
                    })()"#,
                )
                .await
                .ok()
                .and_then(|v| v.into_value().ok())
                .unwrap_or_else(|| serde_json::json!({ "text": "", "imgs": [], "generating": false }));

            let current_text = snapshot
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let generating = snapshot
                .get("generating")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if current_text.len() > last_text.len() && current_text.starts_with(&last_text) {
                let delta = &current_text[last_text.len()..];
                if let Some(ref tx) = opts.on_chunk {
                    let _ = tx.send(delta.to_string());
                }
                last_text = current_text;
                stable_ticks = 0;
            } else if !current_text.is_empty() && !generating {
                stable_ticks += 1;
                if stable_ticks >= 4 {
                    break;
                }
            }
        }

        let current_url = page.url().await.ok().flatten();
        let thread_url = current_url.filter(|u| u.contains("/thread/"));

        let media_info: Vec<MediaInfo> = Vec::new();
        let media: Vec<String> = media_info.iter().map(|m| m.url.clone()).collect();

        Ok(ChatResult {
            text: if last_text.is_empty() {
                "Đã gửi yêu cầu tới Muse thành công.".to_string()
            } else {
                last_text
            },
            media,
            media_info,
            partial: false,
            thread_url,
            account_id: Some(account.id.clone()),
        })
    }

    // -------------------------------------------------------------------------
    // AUTOMATION TỰ LẤY COOKIE MỚI & LÀM MỚI COOKIE (CDP)
    // -------------------------------------------------------------------------

    /// Khởi động phiên tự động lấy cookie mới trên `muse.ai` bằng Chromium CDP.
    /// - Hỗ trợ đăng nhập tự động nếu cung cấp email/password, hoặc chế độ interactive
    ///   (Dashboard xem ảnh chụp màn hình trực tiếp + gửi thao tác click/nhập liệu qua CDP).
    /// - Tự động phát hiện khi đã đăng nhập thành công, trích xuất toàn bộ cookie và lưu nguyên tử.
    pub async fn start_cookie_capture(
        self: &Arc<Self>,
        account_id: Option<String>,
        account_name: Option<String>,
        proxy: Option<String>,
        login_email: Option<String>,
        login_password: Option<String>,
    ) -> Result<CookieCaptureJob> {
        let job_id = format!("cap_{}", Uuid::new_v4().simple());
        let name = account_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Muse Auto Account".to_string());
        let now = Utc::now();

        let initial_job = CookieCaptureJob {
            id: job_id.clone(),
            account_id: account_id.clone(),
            account_name: name.clone(),
            status: "starting".to_string(),
            message: "Đang khởi chạy phiên Chromium CDP tới https://muse.ai/ ...".to_string(),
            current_url: Some("https://muse.ai/".to_string()),
            screenshot_b64: None,
            captured_count: 0,
            started_at: now,
            updated_at: now,
        };

        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
        {
            let mut jobs = self.capture_jobs.lock().await;
            jobs.insert(
                job_id.clone(),
                CaptureSessionHandle {
                    job: initial_job.clone(),
                    page: None,
                    cancel_tx: Some(cancel_tx),
                },
            );
        }

        let driver = Arc::clone(self);
        let jid = job_id.clone();
        tokio::spawn(async move {
            let proxy_key = normalize_proxy_host(proxy.as_deref());
            let browser = match driver.ensure_browser(&proxy_key).await {
                Ok(b) => b,
                Err(e) => {
                    driver.fail_capture_job(&jid, format!("Lỗi mở Chromium: {e}")).await;
                    return;
                }
            };

            let page = match browser.new_page("https://muse.ai/").await {
                Ok(p) => p,
                Err(e) => {
                    driver.fail_capture_job(&jid, format!("Không mở được trang muse.ai: {e}")).await;
                    return;
                }
            };

            {
                let mut jobs = driver.capture_jobs.lock().await;
                if let Some(h) = jobs.get_mut(&jid) {
                    h.page = Some(page.clone());
                    h.job.status = "waiting_login".to_string();
                    h.job.message =
                        "Đang chờ hoàn tất đăng nhập trên muse.ai để tự động bắt cookie mới..."
                            .to_string();
                    h.job.updated_at = Utc::now();
                }
            }

            // Nếu người dùng truyền sẵn email/password, tự động điền form đăng nhập
            if let (Some(email), Some(pass)) = (login_email.as_deref(), login_password.as_deref()) {
                if !email.trim().is_empty() && !pass.is_empty() {
                    let _ = auto_fill_login_form(&page, email.trim(), pass).await;
                }
            }

            // Vòng lặp theo dõi tối đa 5 phút: chụp screenshot preview & kiểm tra trạng thái đăng nhập
            for _ in 0..150 {
                if cancel_rx.try_recv().is_ok() {
                    let _ = page.close().await;
                    let mut jobs = driver.capture_jobs.lock().await;
                    if let Some(h) = jobs.get_mut(&jid) {
                        h.page = None;
                        h.job.status = "cancelled".to_string();
                        h.job.message = "Đã hủy phiên lấy cookie.".to_string();
                        h.job.updated_at = Utc::now();
                    }
                    return;
                }

                // Kiểm tra đã vào màn hình chat (có textarea) hoặc có cookie phiên hợp lệ
                let has_composer = page.find_element("textarea").await.is_ok();
                let cookies = page.get_cookies().await.unwrap_or_default();
                let muse_cookies: Vec<String> = cookies
                    .iter()
                    .filter(|c| c.domain.contains("muse.ai"))
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect();

                if has_composer && !muse_cookies.is_empty() {
                    let raw = muse_cookies.join("; ");
                    match normalize_cookie_input(&raw) {
                        Ok(normalized) => {
                            match driver
                                .storage
                                .upsert_session(
                                    account_id.clone(),
                                    Some(name.clone()),
                                    &normalized,
                                    proxy.clone(),
                                    Some(true),
                                    login_email.clone(),
                                )
                                .await
                            {
                                Ok(saved) => {
                                    let mut jobs = driver.capture_jobs.lock().await;
                                    if let Some(h) = jobs.get_mut(&jid) {
                                        h.page = None;
                                        h.job.account_id = Some(saved.id.clone());
                                        h.job.status = "captured".to_string();
                                        h.job.captured_count = muse_cookies.len();
                                        h.job.message = format!(
                                            "Đã tự động bắt thành công {} cookie mới và lưu vào tài khoản \"{}\".",
                                            muse_cookies.len(),
                                            saved.name
                                        );
                                        h.job.updated_at = Utc::now();
                                    }
                                    let _ = page.close().await;
                                    info!(account = %saved.id, count = muse_cookies.len(), "Auto Cookie Capture thành công");
                                    return;
                                }
                                Err(e) => {
                                    driver
                                        .fail_capture_job(&jid, format!("Lỗi lưu cookie mới: {e}"))
                                        .await;
                                    let _ = page.close().await;
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            driver
                                .fail_capture_job(&jid, format!("Cookie bắt được không hợp lệ: {e}"))
                                .await;
                            let _ = page.close().await;
                            return;
                        }
                    }
                }

                // Cập nhật ảnh chụp màn hình nhẹ cho Dashboard (hỗ trợ đăng nhập từ xa trên Render)
                let shot = page
                    .screenshot(
                        ScreenshotParams::builder()
                            .format(CaptureScreenshotFormat::Jpeg)
                            .quality(55)
                            .build(),
                    )
                    .await
                    .ok()
                    .map(|bytes| BASE64_STD.encode(bytes));
                let cur_url = page.url().await.ok().flatten();

                {
                    let mut jobs = driver.capture_jobs.lock().await;
                    if let Some(h) = jobs.get_mut(&jid) {
                        h.job.screenshot_b64 = shot;
                        h.job.current_url = cur_url;
                        h.job.captured_count = muse_cookies.len();
                        h.job.updated_at = Utc::now();
                    }
                }

                tokio::time::sleep(Duration::from_secs(2)).await;
            }

            let _ = page.close().await;
            driver
                .fail_capture_job(
                    &jid,
                    "Hết thời gian chờ đăng nhập (5 phút) để tự động bắt cookie mới.".to_string(),
                )
                .await;
        });

        Ok(initial_job)
    }

    /// Gửi thao tác tương tác (click tọa độ, gõ chữ, hoặc nhấn Enter) vào phiên Cookie Capture từ xa trên Render.
    pub async fn interact_cookie_capture(
        &self,
        job_id: &str,
        action: &str,
        x: Option<f64>,
        y: Option<f64>,
        text: Option<&str>,
    ) -> Result<CookieCaptureJob> {
        let page = {
            let jobs = self.capture_jobs.lock().await;
            jobs.get(job_id)
                .and_then(|h| h.page.clone())
                .ok_or_else(|| anyhow!("Phiên lấy cookie không còn hoạt động."))?
        };

        match action {
            "click" => {
                if let (Some(px), Some(py)) = (x, y) {
                    let point = chromiumoxide::layout::Point { x: px, y: py };
                    let _ = page.click(point).await;
                }
            }
            "type" => {
                if let Some(t) = text {
                    let js = format!(
                        r#"(() => {{
                            const el = document.activeElement;
                            if (!el) return;
                            if ('value' in el) {{
                                el.value = (el.value || '') + {};
                                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                            }}
                        }})()"#,
                        serde_json::to_string(t)?
                    );
                    let _ = page.evaluate(js).await;
                }
            }
            "enter" => {
                let _ = page
                    .evaluate("document.activeElement?.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',code:'Enter',bubbles:true}))")
                    .await;
            }
            "goto" => {
                if let Some(u) = text {
                    if u.starts_with("https://muse.ai") || u.starts_with("https://auth.meta.com") {
                        let _ = page.goto(u).await;
                    }
                }
            }
            _ => {}
        }

        self.get_capture_job(job_id)
            .await
            .ok_or_else(|| anyhow!("Không tìm thấy phiên capture."))
    }

    /// Làm mới cookie tự động bằng cách mở tab nền với cookie hiện tại, để Muse cấp lại token mới và lưu về store.
    pub async fn refresh_account_cookies(&self, account: &AccountProfile) -> Result<usize> {
        let proxy_key = normalize_proxy_host(account.proxy.as_deref());
        let browser = self.ensure_browser(&proxy_key).await?;
        let page = browser.new_page("about:blank").await?;

        let pairs = parse_cookie_pairs(&account.cookies);
        let cdp_cookies: Vec<CookieParam> = pairs
            .into_iter()
            .map(|(name, value)| {
                let mut p = CookieParam::new(name, value);
                p.domain = Some(".muse.ai".to_string());
                p.path = Some("/".to_string());
                p.secure = Some(true);
                p
            })
            .collect();
        let _ = page.set_cookies(cdp_cookies).await;
        let _ = page.goto("https://muse.ai/").await;
        tokio::time::sleep(Duration::from_secs(4)).await;

        let fresh = page.get_cookies().await.unwrap_or_default();
        let _ = page.close().await;

        let muse_pairs: Vec<String> = fresh
            .iter()
            .filter(|c| c.domain.contains("muse.ai"))
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();

        if muse_pairs.is_empty() {
            return Err(anyhow!("Không thu được cookie mới khi làm mới phiên."));
        }

        let raw = muse_pairs.join("; ");
        let _ = self
            .storage
            .upsert_session(
                Some(account.id.clone()),
                Some(account.name.clone()),
                &raw,
                account.proxy.clone(),
                Some(account.auto_refresh),
                account.login_email.clone(),
            )
            .await?;

        Ok(muse_pairs.len())
    }

    pub async fn list_capture_jobs(&self) -> Vec<CookieCaptureJob> {
        self.capture_jobs
            .lock()
            .await
            .values()
            .map(|h| h.job.clone())
            .collect()
    }

    pub async fn get_capture_job(&self, id: &str) -> Option<CookieCaptureJob> {
        self.capture_jobs.lock().await.get(id).map(|h| h.job.clone())
    }

    pub async fn cancel_capture_job(&self, id: &str) -> bool {
        let mut jobs = self.capture_jobs.lock().await;
        if let Some(h) = jobs.get_mut(id) {
            if let Some(tx) = h.cancel_tx.take() {
                let _ = tx.send(());
                return true;
            }
        }
        false
    }

    async fn fail_capture_job(&self, id: &str, msg: String) {
        let mut jobs = self.capture_jobs.lock().await;
        if let Some(h) = jobs.get_mut(id) {
            h.page = None;
            h.job.status = "failed".to_string();
            h.job.message = msg;
            h.job.updated_at = Utc::now();
        }
    }
}

async fn auto_fill_login_form(page: &chromiumoxide::Page, email: &str, password: &str) -> Result<()> {
    tokio::time::sleep(Duration::from_secs(2)).await;
    let email_json = serde_json::to_string(email)?;
    let pass_json = serde_json::to_string(password)?;
    let js = format!(
        r#"(() => {{
            const e = document.querySelector('input[type="email"], input[name*="email"], input[name*="user"]');
            const p = document.querySelector('input[type="password"]');
            if (e) {{ e.value = {email_json}; e.dispatchEvent(new Event('input', {{ bubbles: true }})); }}
            if (p) {{ p.value = {pass_json}; p.dispatchEvent(new Event('input', {{ bubbles: true }})); }}
            const btn = document.querySelector('button[type="submit"]');
            if (e && p && btn) btn.click();
        }})()"#
    );
    let _ = page.evaluate(js).await;
    Ok(())
}

fn normalize_proxy_host(proxy: Option<&str>) -> String {
    let Some(raw) = proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    if let Ok(u) = url::Url::parse(raw) {
        if let Some(host) = u.host_str() {
            return match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
                None => format!("{}://{}", u.scheme(), host),
            };
        }
    }
    raw.to_string()
}
