use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::warn;
use uuid::Uuid;

use crate::models::{TaskRecord, TaskStatus};
use crate::pool::{MusePool, PoolChatRequest};
use crate::security::resolve_and_validate_url;

type HmacSha256 = Hmac<Sha256>;

pub struct TaskService {
    pool: Arc<MusePool>,
    tasks: Arc<RwLock<HashMap<String, TaskRecord>>>,
}

impl TaskService {
    pub fn new(pool: Arc<MusePool>) -> Arc<Self> {
        Arc::new(Self {
            pool,
            tasks: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub async fn submit(
        self: &Arc<Self>,
        model: String,
        prompt: String,
        owner_key_id: String,
        images: Vec<String>,
        webhook_url: Option<String>,
        webhook_secret: Option<String>,
    ) -> TaskRecord {
        let id = format!("task_{}", Uuid::new_v4().simple());
        let kind = MusePool::kind_of(&model).to_string();
        let now = Utc::now();

        let rec = TaskRecord {
            id: id.clone(),
            model: model.clone(),
            kind: kind.clone(),
            prompt: prompt.clone(),
            status: TaskStatus::Queued,
            owner_key_id,
            created_at: now,
            updated_at: now,
            result: None,
            error: None,
            webhook_url: webhook_url.clone(),
            webhook_secret: webhook_secret.clone(),
        };

        self.tasks.write().await.insert(id.clone(), rec.clone());

        let svc = Arc::clone(self);
        let tid = id.clone();
        tokio::spawn(async move {
            svc.set_status(&tid, TaskStatus::Running, None, None).await;
            let res = svc
                .pool
                .chat(PoolChatRequest {
                    prompt,
                    model,
                    kind,
                    thread_url: None,
                    pin_account: None,
                    new_chat: true,
                    idempotency_key: Some(tid.clone()),
                    images,
                    on_chunk: None,
                })
                .await;

            match res {
                Ok(chat_res) => {
                    svc.set_status(&tid, TaskStatus::Succeeded, Some(chat_res), None)
                        .await;
                }
                Err(e) => {
                    svc.set_status(&tid, TaskStatus::Failed, None, Some(e.to_string()))
                        .await;
                }
            }

            if let Some(url) = webhook_url.filter(|u| !u.trim().is_empty()) {
                if let Some(final_rec) = svc.get_admin(&tid).await {
                    deliver_webhook(&url, webhook_secret.as_deref(), &final_rec).await;
                }
            }
        });

        rec
    }

    async fn set_status(
        &self,
        id: &str,
        status: TaskStatus,
        result: Option<crate::models::ChatResult>,
        error: Option<String>,
    ) {
        let mut map = self.tasks.write().await;
        if let Some(t) = map.get_mut(id) {
            t.status = status;
            t.result = result;
            t.error = error;
            t.updated_at = Utc::now();
        }
    }

    /// Lấy danh sách task lọc theo `owner_key_id` bất biến (fix MG-SEC-10).
    pub async fn list_for_owner(&self, owner_key_id: &str) -> Vec<TaskRecord> {
        let mut list: Vec<TaskRecord> = self
            .tasks
            .read()
            .await
            .values()
            .filter(|t| t.owner_key_id == owner_key_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub async fn list_all_admin(&self) -> Vec<TaskRecord> {
        let mut list: Vec<TaskRecord> = self.tasks.read().await.values().cloned().collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub async fn get_for_owner(&self, id: &str, owner_key_id: &str) -> Option<TaskRecord> {
        self.tasks
            .read()
            .await
            .get(id)
            .filter(|t| t.owner_key_id == owner_key_id)
            .cloned()
    }

    pub async fn get_admin(&self, id: &str) -> Option<TaskRecord> {
        self.tasks.read().await.get(id).cloned()
    }

    pub async fn cancel(&self, id: &str, owner_key_id: Option<&str>) -> bool {
        let mut map = self.tasks.write().await;
        if let Some(t) = map.get_mut(id) {
            if let Some(owner) = owner_key_id {
                if t.owner_key_id != owner {
                    return false;
                }
            }
            if matches!(t.status, TaskStatus::Queued | TaskStatus::Running) {
                t.status = TaskStatus::Cancelled;
                t.updated_at = Utc::now();
                return true;
            }
        }
        false
    }
}

/// Gửi webhook có ghim DNS chống SSRF / DNS Rebinding (fix MG-SEC-05).
async fn deliver_webhook(raw_url: &str, secret: Option<&str>, record: &TaskRecord) {
    let (parsed, pinned_addr) = match resolve_and_validate_url(raw_url).await {
        Ok(v) => v,
        Err(reason) => {
            warn!(url = %raw_url, reason = %reason, "Từ chối gửi webhook do vi phạm SSRF guard");
            return;
        }
    };

    let Some(host) = parsed.host_str() else {
        return;
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, pinned_addr)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("Không tạo được webhook client: {e}");
            return;
        }
    };

    let payload = match serde_json::to_vec(record) {
        Ok(b) => b,
        Err(_) => return,
    };

    let mut req = client
        .post(parsed)
        .header("Content-Type", "application/json")
        .body(payload.clone());

    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        if let Ok(mut mac) = HmacSha256::new_from_slice(sec.as_bytes()) {
            mac.update(&payload);
            let sig = hex::encode(mac.finalize().into_bytes());
            req = req.header("X-Muse-Signature", format!("sha256={sig}"));
        }
    }

    if let Err(e) = req.send().await {
        warn!("Gửi webhook thất bại: {e}");
    }
}
