use anyhow::{Context, Result};
use chrono::Utc;
use serde::{de::DeserializeOwned, Serialize};
use std::path::{Path, PathBuf};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::cookies::normalize_cookie_input;
use crate::models::{AccountProfile, AccountStatus, ApiKeyRecord, AppSettings, UsageEntry};

pub struct Storage {
    data_dir: PathBuf,
    sessions: RwLock<Vec<AccountProfile>>,
    keys: RwLock<Vec<ApiKeyRecord>>,
    settings: RwLock<AppSettings>,
    usage: RwLock<Vec<UsageEntry>>,
}

impl Storage {
    pub fn load_or_init(cfg: &AppConfig) -> Result<Self> {
        std::fs::create_dir_all(&cfg.data_dir)
            .with_context(|| format!("Không thể tạo thư mục data: {:?}", cfg.data_dir))?;
        std::fs::create_dir_all(&cfg.media_dir)
            .with_context(|| format!("Không thể tạo thư mục media: {:?}", cfg.media_dir))?;

        let mut sessions: Vec<AccountProfile> =
            read_json_or_default(&cfg.data_dir.join("sessions.json"));
        let mut keys: Vec<ApiKeyRecord> = read_json_or_default(&cfg.data_dir.join("keys.json"));
        let mut settings: AppSettings = read_json_or_default(&cfg.data_dir.join("settings.json"));
        let usage: Vec<UsageEntry> = read_json_or_default(&cfg.data_dir.join("usage.json"));

        // Đồng bộ các giá trị env-pinned cho Render (vì disk Render là ephemeral)
        if let Some(ref tok) = cfg.dashboard_token {
            if settings.dashboard_token.is_empty() {
                settings.dashboard_token = tok.clone();
            }
        }
        settings.lanes_per_account = cfg.lanes_per_account;
        settings.cookie_auto_refresh_mins = cfg.cookie_auto_refresh_mins;

        if cfg.tunnel_auto_start {
            settings.tunnel.enabled = true;
        }
        if let Some(ref tok) = cfg.tunnel_token {
            settings.tunnel.token = tok.clone();
            settings.tunnel.mode = "named".to_string();
        }
        if let Some(ref url) = cfg.tunnel_public_url {
            settings.tunnel.public_url = url.clone();
        }
        if let Some(ref extra) = cfg.tunnel_extra_args {
            settings.tunnel.extra_args = extra.clone();
        }
        if settings.tunnel.target_url.is_empty() {
            settings.tunnel.target_url = format!("http://127.0.0.1:{}", cfg.port);
        }

        if let Some(ref env_key) = cfg.env_api_key {
            if !keys.iter().any(|k| k.key == *env_key) {
                keys.push(ApiKeyRecord {
                    id: "env-primary".to_string(),
                    name: "Render Env Key".to_string(),
                    key: env_key.clone(),
                    allowed_models: vec![],
                    enabled: true,
                    created_at: Utc::now(),
                });
            }
        }

        if let Some(ref raw_cookie) = cfg.env_cookies {
            if let Ok(normalized) = normalize_cookie_input(raw_cookie) {
                if !sessions.iter().any(|s| s.id == "env-account") {
                    let now = Utc::now();
                    sessions.push(AccountProfile {
                        id: "env-account".to_string(),
                        name: "Render Env Account".to_string(),
                        cookies: normalized,
                        proxy: None,
                        enabled: true,
                        status: AccountStatus::Active,
                        last_error: None,
                        cooldown_until: None,
                        auto_refresh: true,
                        login_email: None,
                        created_at: now,
                        updated_at: now,
                    });
                }
            }
        }

        let store = Self {
            data_dir: cfg.data_dir.clone(),
            sessions: RwLock::new(sessions),
            keys: RwLock::new(keys),
            settings: RwLock::new(settings),
            usage: RwLock::new(usage),
        };
        store.persist_all_sync()?;
        Ok(store)
    }

    fn persist_all_sync(&self) -> Result<()> {
        if let Ok(g) = self.sessions.try_read() {
            write_json_atomic(&self.data_dir.join("sessions.json"), &*g)?;
        }
        if let Ok(g) = self.keys.try_read() {
            write_json_atomic(&self.data_dir.join("keys.json"), &*g)?;
        }
        if let Ok(g) = self.settings.try_read() {
            write_json_atomic(&self.data_dir.join("settings.json"), &*g)?;
        }
        Ok(())
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub async fn list_sessions(&self) -> Vec<AccountProfile> {
        self.sessions.read().await.clone()
    }

    pub async fn get_session(&self, id: &str) -> Option<AccountProfile> {
        self.sessions.read().await.iter().find(|s| s.id == id).cloned()
    }

    /// Tạo hoặc cập nhật session bằng UUIDv4 chống ghi đè Date.now() (fix MG-LOG-06).
    pub async fn upsert_session(
        &self,
        id: Option<String>,
        name: Option<String>,
        raw_cookies: &str,
        proxy: Option<String>,
        auto_refresh: Option<bool>,
        login_email: Option<String>,
    ) -> Result<AccountProfile> {
        let cookies = normalize_cookie_input(raw_cookies)?;
        let mut guard = self.sessions.write().await;
        let now = Utc::now();
        let target_id = id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("acc_{}", Uuid::new_v4().simple()));

        if let Some(existing) = guard.iter_mut().find(|s| s.id == target_id) {
            if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
                existing.name = n;
            }
            existing.cookies = cookies;
            if proxy.is_some() {
                existing.proxy = proxy.filter(|p| !p.trim().is_empty());
            }
            if let Some(ar) = auto_refresh {
                existing.auto_refresh = ar;
            }
            if login_email.is_some() {
                existing.login_email = login_email;
            }
            existing.status = AccountStatus::Active;
            existing.last_error = None;
            existing.cooldown_until = None;
            existing.updated_at = now;
            let cloned = existing.clone();
            write_json_atomic(&self.data_dir.join("sessions.json"), &*guard)?;
            return Ok(cloned);
        }

        let display_name = name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Muse Account {}", guard.len() + 1));

        let profile = AccountProfile {
            id: target_id,
            name: display_name,
            cookies,
            proxy: proxy.filter(|p| !p.trim().is_empty()),
            enabled: true,
            status: AccountStatus::Active,
            last_error: None,
            cooldown_until: None,
            auto_refresh: auto_refresh.unwrap_or(true),
            login_email,
            created_at: now,
            updated_at: now,
        };
        guard.push(profile.clone());
        write_json_atomic(&self.data_dir.join("sessions.json"), &*guard)?;
        Ok(profile)
    }

    pub async fn update_session_status(
        &self,
        id: &str,
        status: AccountStatus,
        last_error: Option<String>,
        cooldown_until: Option<chrono::DateTime<Utc>>,
    ) -> Result<()> {
        let mut guard = self.sessions.write().await;
        if let Some(acc) = guard.iter_mut().find(|s| s.id == id) {
            acc.status = status;
            acc.last_error = last_error;
            acc.cooldown_until = cooldown_until;
            acc.updated_at = Utc::now();
            write_json_atomic(&self.data_dir.join("sessions.json"), &*guard)?;
        }
        Ok(())
    }

    pub async fn delete_session(&self, id: &str) -> Result<bool> {
        let mut guard = self.sessions.write().await;
        let before = guard.len();
        guard.retain(|s| s.id != id);
        let removed = guard.len() < before;
        if removed {
            write_json_atomic(&self.data_dir.join("sessions.json"), &*guard)?;
        }
        Ok(removed)
    }

    pub async fn list_keys(&self) -> Vec<ApiKeyRecord> {
        self.keys.read().await.clone()
    }

    pub async fn create_key(&self, name: String, allowed_models: Vec<String>) -> Result<ApiKeyRecord> {
        let mut guard = self.keys.write().await;
        let rec = ApiKeyRecord {
            id: format!("key_{}", Uuid::new_v4().simple()),
            name: if name.trim().is_empty() {
                format!("API Key {}", guard.len() + 1)
            } else {
                name.trim().to_string()
            },
            key: format!("mg-{}", Uuid::new_v4().simple()),
            allowed_models,
            enabled: true,
            created_at: Utc::now(),
        };
        guard.push(rec.clone());
        write_json_atomic(&self.data_dir.join("keys.json"), &*guard)?;
        Ok(rec)
    }

    pub async fn delete_key(&self, id: &str) -> Result<bool> {
        let mut guard = self.keys.write().await;
        let before = guard.len();
        guard.retain(|k| k.id != id);
        let removed = guard.len() < before;
        if removed {
            write_json_atomic(&self.data_dir.join("keys.json"), &*guard)?;
        }
        Ok(removed)
    }

    pub async fn get_settings(&self) -> AppSettings {
        self.settings.read().await.clone()
    }

    pub async fn update_settings<F>(&self, updater: F) -> Result<AppSettings>
    where
        F: FnOnce(&mut AppSettings),
    {
        let mut guard = self.settings.write().await;
        updater(&mut guard);
        write_json_atomic(&self.data_dir.join("settings.json"), &*guard)?;
        Ok(guard.clone())
    }

    pub async fn record_usage(&self, entry: UsageEntry) {
        let mut guard = self.usage.write().await;
        guard.push(entry);
        // Giữ tối đa 5.000 bản ghi gần nhất tránh phình RAM/disk trên Render
        if guard.len() > 5000 {
            let drain_count = guard.len() - 5000;
            guard.drain(0..drain_count);
        }
        let _ = write_json_atomic(&self.data_dir.join("usage.json"), &*guard);
    }

    pub async fn list_usage(&self) -> Vec<UsageEntry> {
        self.usage.read().await.clone()
    }
}

pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<T>(&s).ok())
        .unwrap_or_default()
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("data"),
        Uuid::new_v4().simple()
    ));
    let bytes = serde_json::to_vec_pretty(value)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
