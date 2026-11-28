use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LicensePayload {
    e: String,
    /// u64 đầy đủ (fix lỗi tràn số nguyên 32-bit MG-LOG-01)
    x: u64,
    h: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyRecord {
    kid: String,
    email: String,
    exp_ms: u64,
    revoked: bool,
    hwids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedVerdict {
    ok: bool,
    kid: String,
    h: String,
    exp: u64,
    reason: String,
    nonce: String,
}

struct ServerState {
    signing_key: SigningKey,
    admin_token: String,
    max_hwids: usize,
    db_path: PathBuf,
    records: RwLock<HashMap<String, KeyRecord>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8787);

    let admin_token = std::env::var("LICENSE_ADMIN_TOKEN")
        .unwrap_or_else(|_| "change-me-admin-token".to_string());
    let max_hwids: usize = std::env::var("MAX_HWIDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let db_path = PathBuf::from(
        std::env::var("LICENSE_DB_PATH").unwrap_or_else(|_| "./license-db.json".to_string()),
    );

    let signing_key = load_or_generate_signing_key();
    let pub_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    info!("Ed25519 Public Key (MUSE_LICENSE_PUBLIC_KEY): {pub_b64}");

    let initial: HashMap<String, KeyRecord> = std::fs::read_to_string(&db_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let state = Arc::new(ServerState {
        signing_key,
        admin_token,
        max_hwids,
        db_path,
        records: RwLock::new(initial),
    });

    let app = Router::new()
        .route("/health", get(|| async { Json(serde_json::json!({ "ok": true })) }))
        .route("/activate", post(handle_activate))
        .route("/verify", post(handle_verify))
        .route("/admin/mint", post(admin_mint))
        .route("/admin/extend", post(admin_extend))
        .route("/admin/revoke", post(admin_revoke))
        .route("/admin/unrevoke", post(admin_unrevoke))
        .route("/admin/unbind", post(admin_unbind))
        .route("/admin/list", get(admin_list))
        // Giới hạn thân request 64KB chống DoS (fix MG-SEC-13)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("Muse License Server (Rust Ed25519) lắng nghe tại http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn load_or_generate_signing_key() -> SigningKey {
    if let Ok(b64) = std::env::var("LICENSE_PRIVATE_KEY_B64") {
        if let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64.trim()) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return SigningKey::from_bytes(&arr);
            }
        }
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    SigningKey::from_bytes(&seed)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn check_admin(state: &ServerState, headers: &HeaderMap) -> bool {
    let tok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).trim())
        .or_else(|| headers.get("x-admin-token").and_then(|v| v.to_str().ok()).map(|s| s.trim()));
    tok.map(|t| constant_time_eq(t, &state.admin_token))
        .unwrap_or(false)
}

fn sign_verdict(sk: &SigningKey, verdict: &SignedVerdict) -> serde_json::Value {
    let bytes = serde_json::to_vec(verdict).unwrap_or_default();
    let sig = sk.sign(&bytes);
    serde_json::json!({
        "verdict": verdict,
        "sig": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    })
}

fn key_id(key: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    hex::encode(&h.finalize()[..12])
}

#[derive(Deserialize)]
struct CheckReq {
    key: String,
    hwid: String,
    #[serde(default)]
    nonce: String,
}

async fn handle_activate(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<CheckReq>,
) -> impl IntoResponse {
    check_license(&state, req, true).await
}

async fn handle_verify(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<CheckReq>,
) -> impl IntoResponse {
    check_license(&state, req, false).await
}

async fn check_license(state: &ServerState, req: CheckReq, bind: bool) -> Response {
    let norm_hwid = req.hwid.trim().to_string();
    let kid = key_id(&req.key);

    // Chặn tuyệt đối bypass bằng hwid rỗng (fix MG-SEC-02)
    if norm_hwid.is_empty() {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: String::new(),
            exp: 0,
            reason: "hwid_required".to_string(),
            nonce: req.nonce,
        };
        return (StatusCode::BAD_REQUEST, Json(sign_verdict(&state.signing_key, &v))).into_response();
    }

    let parts: Vec<&str> = req.key.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != "MUSE1" {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: norm_hwid,
            exp: 0,
            reason: "invalid_format".to_string(),
            nonce: req.nonce,
        };
        return (StatusCode::BAD_REQUEST, Json(sign_verdict(&state.signing_key, &v))).into_response();
    }

    let payload_bytes = match URL_SAFE_NO_PAD.decode(parts[1]) {
        Ok(b) => b,
        Err(_) => {
            let v = SignedVerdict {
                ok: false,
                kid,
                h: norm_hwid,
                exp: 0,
                reason: "invalid_payload".to_string(),
                nonce: req.nonce,
            };
            return (StatusCode::BAD_REQUEST, Json(sign_verdict(&state.signing_key, &v))).into_response();
        }
    };
    let sig_ok = URL_SAFE_NO_PAD
        .decode(parts[2])
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .map(|arr| {
            state
                .signing_key
                .verifying_key()
                .verify(&payload_bytes, &Signature::from_bytes(&arr))
                .is_ok()
        })
        .unwrap_or(false);

    if !sig_ok {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: norm_hwid,
            exp: 0,
            reason: "bad_signature".to_string(),
            nonce: req.nonce,
        };
        return (StatusCode::FORBIDDEN, Json(sign_verdict(&state.signing_key, &v))).into_response();
    }

    let payload: LicensePayload = match serde_json::from_slice(&payload_bytes) {
        Ok(p) => p,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "bad json" }))).into_response(),
    };

    let mut map = state.records.write().await;
    let rec = map.entry(kid.clone()).or_insert_with(|| KeyRecord {
        kid: kid.clone(),
        email: payload.e.clone(),
        exp_ms: payload.x,
        revoked: false,
        hwids: Vec::new(),
    });

    if rec.revoked {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: norm_hwid,
            exp: rec.exp_ms,
            reason: "revoked".to_string(),
            nonce: req.nonce,
        };
        return Json(sign_verdict(&state.signing_key, &v)).into_response();
    }

    let now_ms = Utc::now().timestamp_millis().max(0) as u64;
    if rec.exp_ms > 0 && now_ms > rec.exp_ms {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: norm_hwid,
            exp: rec.exp_ms,
            reason: "expired".to_string(),
            nonce: req.nonce,
        };
        return Json(sign_verdict(&state.signing_key, &v)).into_response();
    }

    if !payload.h.is_empty() && payload.h != norm_hwid {
        let v = SignedVerdict {
            ok: false,
            kid,
            h: payload.h,
            exp: rec.exp_ms,
            reason: "hwid_locked".to_string(),
            nonce: req.nonce,
        };
        return Json(sign_verdict(&state.signing_key, &v)).into_response();
    }

    let exp_ms = rec.exp_ms;
    let mut need_persist = false;

    if !rec.hwids.contains(&norm_hwid) {
        if bind && rec.hwids.len() < state.max_hwids {
            rec.hwids.push(norm_hwid.clone());
            need_persist = true;
        } else {
            let v = SignedVerdict {
                ok: false,
                kid,
                h: norm_hwid,
                exp: exp_ms,
                reason: "max_hwids_reached".to_string(),
                nonce: req.nonce,
            };
            return Json(sign_verdict(&state.signing_key, &v)).into_response();
        }
    }

    if need_persist {
        persist_db(&state.db_path, &map);
    }

    let v = SignedVerdict {
        ok: true,
        kid,
        h: norm_hwid,
        exp: exp_ms,
        reason: "ok".to_string(),
        nonce: req.nonce,
    };
    Json(sign_verdict(&state.signing_key, &v)).into_response()
}

#[derive(Deserialize)]
struct MintReq {
    email: String,
    #[serde(default)]
    expires_at_ms: u64,
    #[serde(default)]
    hwid: String,
}

async fn admin_mint(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<MintReq>,
) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let payload = LicensePayload {
        e: req.email.trim().to_string(),
        x: req.expires_at_ms,
        h: req.hwid.trim().to_string(),
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let sig = state.signing_key.sign(&payload_bytes);
    let key = format!(
        "MUSE1.{}.{}",
        URL_SAFE_NO_PAD.encode(&payload_bytes),
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    let kid = key_id(&key);
    let mut map = state.records.write().await;
    map.insert(
        kid.clone(),
        KeyRecord {
            kid: kid.clone(),
            email: payload.e,
            exp_ms: payload.x,
            revoked: false,
            hwids: vec![],
        },
    );
    persist_db(&state.db_path, &map);
    Json(serde_json::json!({ "ok": true, "kid": kid, "key": key })).into_response()
}

#[derive(Deserialize)]
struct ExtendReq {
    kid: String,
    new_expires_at_ms: u64,
}

async fn admin_extend(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<ExtendReq>,
) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut map = state.records.write().await;
    if let Some(updated) = map.get_mut(&req.kid).map(|rec| {
        rec.exp_ms = req.new_expires_at_ms;
        rec.clone()
    }) {
        persist_db(&state.db_path, &map);
        return Json(serde_json::json!({ "ok": true, "record": updated })).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[derive(Deserialize)]
struct KidReq {
    kid: String,
}

async fn admin_revoke(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<KidReq>,
) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut map = state.records.write().await;
    if let Some(rec) = map.get_mut(&req.kid) {
        rec.revoked = true;
        persist_db(&state.db_path, &map);
        return Json(serde_json::json!({ "ok": true })).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn admin_unrevoke(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<KidReq>,
) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut map = state.records.write().await;
    if let Some(rec) = map.get_mut(&req.kid) {
        rec.revoked = false;
        persist_db(&state.db_path, &map);
        return Json(serde_json::json!({ "ok": true })).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn admin_unbind(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<KidReq>,
) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut map = state.records.write().await;
    if let Some(rec) = map.get_mut(&req.kid) {
        rec.hwids.clear();
        persist_db(&state.db_path, &map);
        return Json(serde_json::json!({ "ok": true })).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn admin_list(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    if !check_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let map = state.records.read().await;
    let list: Vec<&KeyRecord> = map.values().collect();
    Json(serde_json::json!({ "records": list })).into_response()
}

fn persist_db(path: &PathBuf, map: &HashMap<String, KeyRecord>) {
    if let Ok(bytes) = serde_json::to_vec_pretty(map) {
        let _ = std::fs::write(path, bytes);
    }
}
