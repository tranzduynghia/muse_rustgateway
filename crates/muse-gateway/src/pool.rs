use anyhow::{anyhow, Result};
use chrono::{Duration as ChronoDuration, Utc};
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tracing::{info, warn};

use crate::browser::{ChatRequestOpts, MuseBrowserDriver};
use crate::models::{AccountProfile, AccountStatus, ChatResult};
use crate::storage::Storage;

pub struct PoolChatRequest {
    pub prompt: String,
    pub model: String,
    pub kind: String,
    pub thread_url: Option<String>,
    pub pin_account: Option<String>,
    pub new_chat: bool,
    pub idempotency_key: Option<String>,
    pub images: Vec<String>,
    pub on_chunk: Option<mpsc::UnboundedSender<String>>,
}

struct CachedIdem {
    result: ChatResult,
    at: Instant,
}

/// Quản lý Pool tài khoản & failover:
/// - Fix MG-LOG-03: Regex `\b429\b` chuẩn (không còn ký tự backspace `\x08`).
/// - Fix MG-LOG-04: Dọn định kỳ `idem_done` tránh rò rỉ bộ nhớ vô hạn.
/// - Fix MG-LOG-05: Một thực thể `Arc<MusePool>` duy nhất trong AppState.
pub struct MusePool {
    storage: Arc<Storage>,
    driver: Arc<MuseBrowserDriver>,
    lanes_per_account: usize,
    semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
    idem_done: Arc<Mutex<HashMap<String, CachedIdem>>>,
    quota_re: Regex,
    auth_re: Regex,
}

impl MusePool {
    pub fn new(
        storage: Arc<Storage>,
        driver: Arc<MuseBrowserDriver>,
        lanes_per_account: usize,
    ) -> Arc<Self> {
        // Regex chuẩn bắt HTTP 429 với word boundary \b429\b (fix MG-LOG-03)
        let quota_re = Regex::new(
            r"(?i)usage limit|rate.?limit|too many requests|\b429\b|quota|hết lượt|hết hạn mức|vượt quá giới hạn|upgrade (your |to )?(plan|pro)",
        )
        .expect("valid quota regex");

        let auth_re = Regex::new(
            r"(?i)login required|đăng nhập|hết hạn|unauthorized|\b401\b|\b403\b|session.*expired",
        )
        .expect("valid auth regex");

        let idem_done: Arc<Mutex<HashMap<String, CachedIdem>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Vòng lặp dọn định kỳ cache idempotency chống memory leak (fix MG-LOG-04)
        let idem_cleaner = Arc::clone(&idem_done);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                let mut map = idem_cleaner.lock().await;
                map.retain(|_, v| v.at.elapsed() < Duration::from_secs(3600));
            }
        });

        Arc::new(Self {
            storage,
            driver,
            lanes_per_account: lanes_per_account.max(1),
            semaphores: Mutex::new(HashMap::new()),
            idem_done,
            quota_re,
            auth_re,
        })
    }

    pub fn kind_of(model: &str) -> &'static str {
        let lower = model.to_ascii_lowercase();
        if lower.contains("video") || lower.contains("veo") || lower.contains("sora") {
            "video"
        } else if lower.contains("image") || lower.contains("imagen") || lower.contains("flux") {
            "image"
        } else if lower.contains("audio") || lower.contains("tts") || lower.contains("speech") {
            "audio"
        } else {
            "chat"
        }
    }

    pub fn available_models() -> Vec<(&'static str, &'static str)> {
        vec![
            ("muse-chat", "chat"),
            ("muse-pro", "chat"),
            ("muse-image", "image"),
            ("muse-video", "video"),
            ("muse-audio", "audio"),
        ]
    }

    async fn account_semaphore(&self, account_id: &str) -> Arc<Semaphore> {
        let mut map = self.semaphores.lock().await;
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.lanes_per_account)))
            .clone()
    }

    pub async fn chat(&self, req: PoolChatRequest) -> Result<ChatResult> {
        if let Some(ref idem) = req.idempotency_key {
            let map = self.idem_done.lock().await;
            if let Some(cached) = map.get(idem) {
                if cached.at.elapsed() < Duration::from_secs(3600) {
                    return Ok(cached.result.clone());
                }
            }
        }

        let candidates = self.select_candidates(req.pin_account.as_deref()).await?;
        let mut last_err = anyhow!("Không có tài khoản khả dụng.");

        for account in candidates {
            let sem = self.account_semaphore(&account.id).await;
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("Semaphore đã đóng."))?;

            let opts = ChatRequestOpts {
                prompt: req.prompt.clone(),
                model: req.model.clone(),
                kind: req.kind.clone(),
                thread_url: req.thread_url.clone(),
                new_chat: req.new_chat,
                images: req.images.clone(),
                on_chunk: req.on_chunk.clone(),
            };

            match self.driver.chat(&account, opts).await {
                Ok(res) => {
                    if let Some(ref idem) = req.idempotency_key {
                        let mut map = self.idem_done.lock().await;
                        map.insert(
                            idem.clone(),
                            CachedIdem {
                                result: res.clone(),
                                at: Instant::now(),
                            },
                        );
                    }
                    return Ok(res);
                }
                Err(err) => {
                    let msg = err.to_string();
                    if self.auth_re.is_match(&msg) {
                        warn!(account = %account.name, "Tài khoản hết hạn phiên, chuyển DEAD");
                        let _ = self
                            .storage
                            .update_session_status(
                                &account.id,
                                AccountStatus::Dead,
                                Some(msg.clone()),
                                None,
                            )
                            .await;
                    } else if self.quota_re.is_match(&msg) {
                        warn!(account = %account.name, "Tài khoản chạm hạn mức (429/quota), cooldown 15 phút");
                        let _ = self
                            .storage
                            .update_session_status(
                                &account.id,
                                AccountStatus::Cooldown,
                                Some(msg.clone()),
                                Some(Utc::now() + ChronoDuration::minutes(15)),
                            )
                            .await;
                    }
                    last_err = err;
                    // Nếu yêu cầu ghim cứng tài khoản thì không failover sang tài khoản khác
                    if req.pin_account.is_some() {
                        break;
                    }
                }
            }
        }

        Err(last_err)
    }

    async fn select_candidates(&self, pin_account: Option<&str>) -> Result<Vec<AccountProfile>> {
        let all = self.storage.list_sessions().await;
        if all.is_empty() {
            return Err(anyhow!(
                "Chưa có tài khoản/cookie Muse nào. Hãy dùng Auto Cookie Capture hoặc dán cookie trên Dashboard."
            ));
        }

        if let Some(pin) = pin_account {
            let found = all
                .into_iter()
                .find(|a| a.id == pin)
                .ok_or_else(|| anyhow!("Không tìm thấy tài khoản được ghim: {pin}"))?;
            return Ok(vec![found]);
        }

        let now = Utc::now();
        let ready: Vec<AccountProfile> = all
            .into_iter()
            .filter(|a| {
                if !a.enabled || a.status == AccountStatus::Dead {
                    return false;
                }
                if let Some(until) = a.cooldown_until {
                    if until > now {
                        return false;
                    }
                }
                true
            })
            .collect();

        if ready.is_empty() {
            return Err(anyhow!(
                "Tất cả tài khoản Muse đều đang hết hạn (dead) hoặc tạm nghỉ (cooldown)."
            ));
        }

        info!(count = ready.len(), "Đã chọn danh sách tài khoản khả dụng trong pool");
        Ok(ready)
    }
}
