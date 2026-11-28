use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::pool::{MusePool, PoolChatRequest};
use crate::storage::Storage;

#[derive(Debug, Clone, Serialize)]
pub struct TelegramStatus {
    pub running: bool,
    pub enabled: bool,
    pub token_set: bool,
    pub allowed_chats: Vec<String>,
    pub last_error: Option<String>,
}

struct TgState {
    running: bool,
    last_error: Option<String>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Telegram Bot long-polling:
/// - Mặc định KHÓA khi `telegram_allowed_chats` rỗng (fix MG-SEC-09).
/// - Không bao giờ kích hoạt thực thi shell (`toolBridge` đã bị loại bỏ).
pub struct TelegramService {
    storage: Arc<Storage>,
    pool: Arc<MusePool>,
    state: Arc<Mutex<TgState>>,
}

impl TelegramService {
    pub fn new(storage: Arc<Storage>, pool: Arc<MusePool>) -> Self {
        Self {
            storage,
            pool,
            state: Arc::new(Mutex::new(TgState {
                running: false,
                last_error: None,
                stop_tx: None,
            })),
        }
    }

    pub async fn status(&self) -> TelegramStatus {
        let s = self.storage.get_settings().await;
        let g = self.state.lock().await;
        TelegramStatus {
            running: g.running,
            enabled: s.telegram_enabled,
            token_set: !s.telegram_token.is_empty(),
            allowed_chats: s.telegram_allowed_chats,
            last_error: g.last_error.clone(),
        }
    }

    pub async fn stop(&self) {
        let mut g = self.state.lock().await;
        if let Some(tx) = g.stop_tx.take() {
            let _ = tx.send(());
        }
        g.running = false;
    }

    pub async fn start_if_enabled(&self) {
        let s = self.storage.get_settings().await;
        if !s.telegram_enabled || s.telegram_token.trim().is_empty() {
            self.stop().await;
            return;
        }
        self.stop().await;

        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
        {
            let mut g = self.state.lock().await;
            g.running = true;
            g.last_error = None;
            g.stop_tx = Some(stop_tx);
        }

        let storage = Arc::clone(&self.storage);
        let pool = Arc::clone(&self.pool);
        let state = Arc::clone(&self.state);
        let token = s.telegram_token.trim().to_string();

        info!("Khởi động Telegram Bot long-polling");

        tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(35))
                .build()
                .unwrap_or_default();
            let mut offset: i64 = 0;

            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }

                let url = format!(
                    "https://api.telegram.org/bot{token}/getUpdates?timeout=25&offset={offset}"
                );

                match client.get(&url).send().await {
                    Ok(resp) => {
                        if let Ok(body) = resp.json::<Value>().await {
                            if let Some(updates) = body.get("result").and_then(|v| v.as_array()) {
                                for upd in updates {
                                    if let Some(uid) = upd.get("update_id").and_then(|v| v.as_i64())
                                    {
                                        offset = uid + 1;
                                    }
                                    handle_update(&client, &token, &storage, &pool, upd).await;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("Telegram polling error: {e}");
                        let mut g = state.lock().await;
                        g.last_error = Some(e.to_string());
                        drop(g);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }

            let mut g = state.lock().await;
            g.running = false;
        });
    }
}

async fn handle_update(
    client: &reqwest::Client,
    token: &str,
    storage: &Arc<Storage>,
    pool: &Arc<MusePool>,
    upd: &Value,
) {
    let Some(msg) = upd.get("message") else {
        return;
    };
    let Some(chat_id) = msg.pointer("/chat/id").and_then(|v| v.as_i64()) else {
        return;
    };
    let text = msg
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if text.is_empty() {
        return;
    }

    let settings = storage.get_settings().await;
    let chat_str = chat_id.to_string();

    // Fail-closed: nếu danh sách telegram_allowed_chats rỗng, từ chối mọi người dùng (fix MG-SEC-09)
    if settings.telegram_allowed_chats.is_empty()
        || !settings.telegram_allowed_chats.iter().any(|c| c.trim() == chat_str)
    {
        let reply = format!(
            "Chat này chưa được cấp phép sử dụng bot.\nChat ID của bạn: {chat_id}\nHãy thêm ID này vào mục Allowed Chats trên Dashboard Muse Gateway."
        );
        send_telegram_message(client, token, chat_id, &reply).await;
        return;
    }

    if text == "/start" || text == "/help" {
        send_telegram_message(
            client,
            token,
            chat_id,
            "Muse Gateway Rust đã sẵn sàng. Gửi tin nhắn bất kỳ để chat với Muse hoặc dùng /status để xem tình trạng pool.",
        )
        .await;
        return;
    }

    if text == "/status" {
        let accs = storage.list_sessions().await;
        let active = accs
            .iter()
            .filter(|a| a.enabled && a.status == crate::models::AccountStatus::Active)
            .count();
        send_telegram_message(
            client,
            token,
            chat_id,
            &format!("Trạng thái Pool: {active}/{} tài khoản đang hoạt động.", accs.len()),
        )
        .await;
        return;
    }

    let res = pool
        .chat(PoolChatRequest {
            prompt: text.to_string(),
            model: "muse-chat".to_string(),
            kind: "chat".to_string(),
            thread_url: None,
            pin_account: None,
            new_chat: false,
            idempotency_key: None,
            images: vec![],
            on_chunk: None,
        })
        .await;

    match res {
        Ok(r) => {
            let reply: String = r.text.chars().take(3800).collect();
            send_telegram_message(client, token, chat_id, &reply).await;
        }
        Err(e) => {
            send_telegram_message(client, token, chat_id, &format!("Lỗi xử lý: {e}")).await;
        }
    }
}

async fn send_telegram_message(client: &reqwest::Client, token: &str, chat_id: i64, text: &str) {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let _ = client
        .post(url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": text,
        }))
        .send()
        .await;
}
