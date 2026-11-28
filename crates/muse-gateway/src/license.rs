use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tokio::sync::RwLock;

use crate::config::AppConfig;
use crate::storage::{read_json_or_default, write_json_atomic};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub e: String,
    /// Dùng u64 đầy đủ (0 = vĩnh viễn) — khắc phục lỗi tràn 32-bit `| 0` (MG-LOG-01).
    pub x: u64,
    pub h: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedVerdict {
    pub ok: bool,
    pub kid: String,
    pub h: String,
    pub exp: u64,
    pub reason: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredLicense {
    pub key: String,
    pub verdict: Option<SignedVerdict>,
    pub verdict_sig: Option<String>,
    pub verified_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LicenseStatus {
    pub required: bool,
    pub licensed: bool,
    pub email: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub hwid: String,
    pub reason: String,
}

pub struct LicenseService {
    required: bool,
    public_key: Option<VerifyingKey>,
    server_url: Option<String>,
    file_path: PathBuf,
    hwid: String,
    stored: RwLock<StoredLicense>,
}

impl LicenseService {
    pub fn new(cfg: &AppConfig) -> Self {
        let public_key = cfg
            .license_public_key_b64
            .as_deref()
            .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim()).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|arr| VerifyingKey::from_bytes(&arr).ok());

        let file_path = cfg.data_dir.join("license.json");
        let stored: StoredLicense = read_json_or_default(&file_path);
        let hwid = compute_machine_hwid();

        Self {
            required: cfg.license_required,
            public_key,
            server_url: cfg.license_server_url.clone(),
            file_path,
            hwid,
            stored: RwLock::new(stored),
        }
    }

    pub fn hwid(&self) -> &str {
        &self.hwid
    }

    /// Xác thực trạng thái license hiện tại.
    /// - Từ chối verdict có `h` rỗng (fix MG-SEC-02).
    /// - Ưu tiên `exp` từ online verdict đã ký Ed25519 khi gia hạn (fix MG-LOG-02).
    pub async fn status(&self) -> LicenseStatus {
        if !self.required {
            return LicenseStatus {
                required: false,
                licensed: true,
                email: None,
                expires_at_ms: None,
                hwid: self.hwid.clone(),
                reason: "community_open".to_string(),
            };
        }

        let stored = self.stored.read().await.clone();
        if stored.key.trim().is_empty() {
            return LicenseStatus {
                required: true,
                licensed: false,
                email: None,
                expires_at_ms: None,
                hwid: self.hwid.clone(),
                reason: "missing_license_key".to_string(),
            };
        }

        let Some(vk) = &self.public_key else {
            return LicenseStatus {
                required: true,
                licensed: false,
                email: None,
                expires_at_ms: None,
                hwid: self.hwid.clone(),
                reason: "missing_public_key".to_string(),
            };
        };

        let payload = match verify_key_signature(&stored.key, vk) {
            Ok(p) => p,
            Err(e) => {
                return LicenseStatus {
                    required: true,
                    licensed: false,
                    email: None,
                    expires_at_ms: None,
                    hwid: self.hwid.clone(),
                    reason: e.to_string(),
                };
            }
        };

        let now_ms = Utc::now().timestamp_millis().max(0) as u64;

        // Nếu có online verdict hợp lệ đã ký bằng Ed25519, ưu tiên dùng nó (hỗ trợ /admin/extend)
        if let (Some(v), Some(sig_b64)) = (&stored.verdict, &stored.verdict_sig) {
            if verify_verdict_signature(v, sig_b64, vk).is_ok() {
                if !v.ok {
                    return LicenseStatus {
                        required: true,
                        licensed: false,
                        email: Some(payload.e),
                        expires_at_ms: Some(v.exp),
                        hwid: self.hwid.clone(),
                        reason: format!("online_denied:{}", v.reason),
                    };
                }
                // Chặn bypass bằng hwid rỗng (fix MG-SEC-02)
                if v.h.trim().is_empty() || v.h != self.hwid {
                    return LicenseStatus {
                        required: true,
                        licensed: false,
                        email: Some(payload.e),
                        expires_at_ms: Some(v.exp),
                        hwid: self.hwid.clone(),
                        reason: "verdict_hwid_mismatch".to_string(),
                    };
                }
                if v.exp > 0 && now_ms > v.exp {
                    return LicenseStatus {
                        required: true,
                        licensed: false,
                        email: Some(payload.e),
                        expires_at_ms: Some(v.exp),
                        hwid: self.hwid.clone(),
                        reason: "license_expired".to_string(),
                    };
                }
                return LicenseStatus {
                    required: true,
                    licensed: true,
                    email: Some(payload.e),
                    expires_at_ms: if v.exp > 0 { Some(v.exp) } else { None },
                    hwid: self.hwid.clone(),
                    reason: "ok_online".to_string(),
                };
            }
        }

        // Kiểm tra offline fallback (khi không dùng license server)
        if self.server_url.is_some() {
            return LicenseStatus {
                required: true,
                licensed: false,
                email: Some(payload.e),
                expires_at_ms: if payload.x > 0 { Some(payload.x) } else { None },
                hwid: self.hwid.clone(),
                reason: "online_verification_required".to_string(),
            };
        }

        if !payload.h.is_empty() && payload.h != self.hwid {
            return LicenseStatus {
                required: true,
                licensed: false,
                email: Some(payload.e),
                expires_at_ms: if payload.x > 0 { Some(payload.x) } else { None },
                hwid: self.hwid.clone(),
                reason: "hwid_mismatch".to_string(),
            };
        }

        if payload.x > 0 && now_ms > payload.x {
            return LicenseStatus {
                required: true,
                licensed: false,
                email: Some(payload.e),
                expires_at_ms: Some(payload.x),
                hwid: self.hwid.clone(),
                reason: "license_expired".to_string(),
            };
        }

        LicenseStatus {
            required: true,
            licensed: true,
            email: Some(payload.e),
            expires_at_ms: if payload.x > 0 { Some(payload.x) } else { None },
            hwid: self.hwid.clone(),
            reason: "ok_offline".to_string(),
        }
    }

    /// Kích hoạt license key (kèm xác thực nonce chống replay nếu có server online - fix MG-SEC-11).
    pub async fn activate(&self, key: &str) -> Result<LicenseStatus> {
        let key = key.trim();
        let vk = self
            .public_key
            .as_ref()
            .ok_or_else(|| anyhow!("Thiếu MUSE_LICENSE_PUBLIC_KEY để xác thực chữ ký Ed25519."))?;

        let _payload = verify_key_signature(key, vk)?;

        let mut stored = StoredLicense {
            key: key.to_string(),
            verdict: None,
            verdict_sig: None,
            verified_at_ms: Utc::now().timestamp_millis().max(0) as u64,
        };

        if let Some(ref base) = self.server_url {
            let mut nonce_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);

            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()?;

            let resp = client
                .post(format!("{}/activate", base.trim_end_matches('/')))
                .json(&serde_json::json!({
                    "key": key,
                    "hwid": self.hwid,
                    "nonce": nonce,
                }))
                .send()
                .await?;

            let body: serde_json::Value = resp.json().await?;
            let verdict: SignedVerdict = serde_json::from_value(
                body.get("verdict")
                    .cloned()
                    .ok_or_else(|| anyhow!("Phản hồi máy chủ thiếu verdict"))?,
            )?;
            let sig = body
                .get("sig")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Phản hồi máy chủ thiếu chữ ký sig"))?
                .to_string();

            verify_verdict_signature(&verdict, &sig, vk)?;

            // Đối chiếu nonce chống replay (fix MG-SEC-11)
            if verdict.nonce != nonce {
                return Err(anyhow!("Nonce phản hồi không khớp (nghi ngờ replay)."));
            }
            // Chặn hwid rỗng (fix MG-SEC-02)
            if verdict.ok && (verdict.h.trim().is_empty() || verdict.h != self.hwid) {
                return Err(anyhow!("Verdict không khớp HWID của máy hiện tại."));
            }

            stored.verdict = Some(verdict);
            stored.verdict_sig = Some(sig);
        }

        write_json_atomic(&self.file_path, &stored)?;
        *self.stored.write().await = stored;
        Ok(self.status().await)
    }
}

pub fn verify_key_signature(key: &str, vk: &VerifyingKey) -> Result<LicensePayload> {
    let parts: Vec<&str> = key.split('.').collect();
    if parts.len() != 3 || parts[0] != "MUSE1" {
        return Err(anyhow!("Định dạng license key không hợp lệ (cần tiền tố MUSE1)."));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| anyhow!("Payload base64url không hợp lệ."))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| anyhow!("Chữ ký base64url không hợp lệ."))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("Độ dài chữ ký Ed25519 không hợp lệ."))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&payload_bytes, &sig)
        .map_err(|_| anyhow!("Chữ ký license Ed25519 không hợp lệ."))?;
    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)?;
    Ok(payload)
}

pub fn verify_verdict_signature(
    verdict: &SignedVerdict,
    sig_b64: &str,
    vk: &VerifyingKey,
) -> Result<()> {
    let canonical = serde_json::to_vec(verdict)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.trim())
        .map_err(|_| anyhow!("Chữ ký verdict không hợp lệ."))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("Độ dài chữ ký verdict không hợp lệ."))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&canonical, &sig)
        .map_err(|_| anyhow!("Chữ ký verdict Ed25519 không khớp."))?;
    Ok(())
}

fn compute_machine_hwid() -> String {
    let mut hasher = Sha256::new();
    for key in ["RENDER_SERVICE_ID", "RENDER_INSTANCE_ID", "HOSTNAME"] {
        if let Ok(v) = std::env::var(key) {
            hasher.update(v.as_bytes());
        }
    }
    if let Ok(mid) = std::fs::read_to_string("/etc/machine-id") {
        hasher.update(mid.trim().as_bytes());
    }
    hasher.update(b"muse-gateway-rs-v2");
    hex::encode(&hasher.finalize()[..16])
}
