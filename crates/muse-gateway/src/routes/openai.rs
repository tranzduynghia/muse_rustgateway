use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

use crate::models::UsageEntry;
use crate::pool::{MusePool, PoolChatRequest};
use crate::prompt::{
    collect_image_urls, extract_prompt_from_chat_messages, extract_prompt_from_responses_input,
};
use crate::security::{key_allows_model, resolve_api_key};
use crate::AppState;

pub async fn list_models() -> impl IntoResponse {
    let now = Utc::now().timestamp();
    let data: Vec<Value> = MusePool::available_models()
        .into_iter()
        .map(|(id, kind)| {
            json!({
                "id": id,
                "object": "model",
                "created": now,
                "owned_by": "muse-gateway-rs",
                "kind": kind
            })
        })
        .collect();
    Json(json!({ "object": "list", "data": data }))
}

pub async fn get_model(Path(model): Path<String>) -> Response {
    let now = Utc::now().timestamp();
    if let Some((id, kind)) = MusePool::available_models()
        .into_iter()
        .find(|(m, _)| m.eq_ignore_ascii_case(&model))
    {
        Json(json!({
            "id": id,
            "object": "model",
            "created": now,
            "owned_by": "muse-gateway-rs",
            "kind": kind
        }))
        .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "message": format!("Model không tồn tại: {model}"), "type": "invalid_request_error" } })),
        )
            .into_response()
    }
}

/// `POST /v1/chat/completions` — hỗ trợ streaming SSE thời gian thực (không gom cục bộ)
/// kèm giữ lịch sử hội thoại/system prompt.
pub async fn chat_completions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let t0 = Instant::now();
    let lic = state.license.status().await;
    if !lic.licensed {
        return (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({ "error": { "message": format!("License không hợp lệ: {}", lic.reason), "type": "license_error" } })),
        )
            .into_response();
    }

    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "message": "Invalid or missing API key.", "type": "authentication_error" } })),
        )
            .into_response();
    };

    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse-chat")
        .to_string();

    if !key_allows_model(&api_key, &model) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": { "message": format!("API key không được phép dùng model \"{model}\"."), "type": "permission_error" } })),
        )
            .into_response();
    }

    let messages = body
        .get("messages")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let thread_url = body
        .get("thread")
        .or_else(|| body.get("thread_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let prompt = extract_prompt_from_chat_messages(&messages, thread_url.is_some());
    if prompt.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Không trích xuất được nội dung prompt từ messages.", "type": "invalid_request_error" } })),
        )
            .into_response();
    }

    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let new_chat = body.get("new_chat").and_then(|v| v.as_bool()).unwrap_or(false);
    let pin_account = body
        .get("account")
        .or_else(|| body.get("account_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let idempotency_key = body
        .get("idempotency_key")
        .or_else(|| body.get("task_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let images = collect_image_urls(&messages);
    let kind = MusePool::kind_of(&model).to_string();
    let completion_id = format!("chatcmpl-{}", Uuid::new_v4().simple());
    let created = Utc::now().timestamp();

    if stream {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let (sse_tx, sse_rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();

        let st = Arc::clone(&state);
        let key_id = api_key.id.clone();
        let mdl = model.clone();
        let cid = completion_id.clone();

        // Forward từng chunk nhận từ CDP sang SSE ngay lập tức (real-time TTFT)
        let sse_chunk_tx = sse_tx.clone();
        let mdl_chunk = model.clone();
        let cid_chunk = completion_id.clone();
        tokio::spawn(async move {
            let mut rx_stream = UnboundedReceiverStream::new(rx);
            while let Some(chunk) = rx_stream.next().await {
                let payload = json!({
                    "id": cid_chunk,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": mdl_chunk,
                    "choices": [{
                        "index": 0,
                        "delta": { "content": chunk },
                        "finish_reason": Value::Null
                    }]
                });
                let _ = sse_chunk_tx.send(Ok(Event::default().data(payload.to_string())));
            }
        });

        tokio::spawn(async move {
            let res = st
                .pool
                .chat(PoolChatRequest {
                    prompt,
                    model: mdl.clone(),
                    kind,
                    thread_url,
                    pin_account,
                    new_chat,
                    idempotency_key,
                    images,
                    on_chunk: Some(tx),
                })
                .await;

            match res {
                Ok(r) => {
                    st.storage
                        .record_usage(UsageEntry {
                            ts: Utc::now(),
                            endpoint: "/v1/chat/completions".to_string(),
                            model: mdl.clone(),
                            key_id,
                            account_id: r.account_id.clone(),
                            ok: true,
                            latency_ms: t0.elapsed().as_millis() as u64,
                        })
                        .await;

                    let done_chunk = json!({
                        "id": cid,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": mdl,
                        "choices": [{
                            "index": 0,
                            "delta": {},
                            "finish_reason": "stop"
                        }],
                        "muse": {
                            "account_id": r.account_id,
                            "thread_url": r.thread_url,
                            "media": r.media_info
                        }
                    });
                    let _ = sse_tx.send(Ok(Event::default().data(done_chunk.to_string())));
                    let _ = sse_tx.send(Ok(Event::default().data("[DONE]")));
                }
                Err(e) => {
                    st.storage
                        .record_usage(UsageEntry {
                            ts: Utc::now(),
                            endpoint: "/v1/chat/completions".to_string(),
                            model: mdl,
                            key_id,
                            account_id: None,
                            ok: false,
                            latency_ms: t0.elapsed().as_millis() as u64,
                        })
                        .await;
                    let err_payload = json!({ "error": { "message": e.to_string(), "type": "server_error" } });
                    let _ = sse_tx.send(Ok(Event::default().data(err_payload.to_string())));
                    let _ = sse_tx.send(Ok(Event::default().data("[DONE]")));
                }
            }
        });

        let stream_out = UnboundedReceiverStream::new(sse_rx);
        return Sse::new(stream_out)
            .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ka"))
            .into_response();
    }

    // Non-streaming JSON response
    match state
        .pool
        .chat(PoolChatRequest {
            prompt,
            model: model.clone(),
            kind,
            thread_url,
            pin_account,
            new_chat,
            idempotency_key,
            images,
            on_chunk: None,
        })
        .await
    {
        Ok(r) => {
            state
                .storage
                .record_usage(UsageEntry {
                    ts: Utc::now(),
                    endpoint: "/v1/chat/completions".to_string(),
                    model: model.clone(),
                    key_id: api_key.id,
                    account_id: r.account_id.clone(),
                    ok: true,
                    latency_ms: t0.elapsed().as_millis() as u64,
                })
                .await;

            Json(json!({
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": r.text },
                    "finish_reason": "stop"
                }],
                "muse": {
                    "account_id": r.account_id,
                    "thread_url": r.thread_url,
                    "media": r.media_info
                }
            }))
            .into_response()
        }
        Err(e) => {
            state
                .storage
                .record_usage(UsageEntry {
                    ts: Utc::now(),
                    endpoint: "/v1/chat/completions".to_string(),
                    model,
                    key_id: api_key.id,
                    account_id: None,
                    ok: false,
                    latency_ms: t0.elapsed().as_millis() as u64,
                })
                .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "message": e.to_string(), "type": "server_error" } })),
            )
                .into_response()
        }
    }
}

/// `POST /v1/responses` — OpenAI Responses API (đã loại bỏ hoàn toàn `<cwd>` local read).
pub async fn responses_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let lic = state.license.status().await;
    if !lic.licensed {
        return (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({ "error": { "message": format!("License required: {}", lic.reason) } })),
        )
            .into_response();
    }
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "message": "Invalid or missing API key." } })),
        )
            .into_response();
    };

    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse-chat")
        .to_string();
    if !key_allows_model(&api_key, &model) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": { "message": format!("Model không được phép: {model}") } })),
        )
            .into_response();
    }

    let input = body.get("input").cloned().unwrap_or(Value::Null);
    let instructions = body.get("instructions").and_then(|v| v.as_str());
    let prompt = extract_prompt_from_responses_input(&input, instructions);
    if prompt.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Thiếu input hợp lệ." } })),
        )
            .into_response();
    }

    let kind = MusePool::kind_of(&model).to_string();
    match state
        .pool
        .chat(PoolChatRequest {
            prompt,
            model: model.clone(),
            kind,
            thread_url: None,
            pin_account: None,
            new_chat: false,
            idempotency_key: None,
            images: vec![],
            on_chunk: None,
        })
        .await
    {
        Ok(r) => Json(json!({
            "id": format!("resp_{}", Uuid::new_v4().simple()),
            "object": "response",
            "created_at": Utc::now().timestamp(),
            "model": model,
            "status": "completed",
            "output_text": r.text,
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{ "type": "output_text", "text": r.text }]
            }],
            "muse": { "account_id": r.account_id, "thread_url": r.thread_url, "media": r.media_info }
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "message": e.to_string() } })),
        )
            .into_response(),
    }
}

pub async fn images_generations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse-image")
        .to_string();
    if !key_allows_model(&api_key, &model) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Model forbidden" }))).into_response();
    }
    let prompt = body
        .get("prompt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if prompt.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Thiếu prompt" }))).into_response();
    }

    match state
        .pool
        .chat(PoolChatRequest {
            prompt,
            model,
            kind: "image".to_string(),
            thread_url: None,
            pin_account: None,
            new_chat: true,
            idempotency_key: None,
            images: vec![],
            on_chunk: None,
        })
        .await
    {
        Ok(r) => {
            let data: Vec<Value> = r
                .media
                .iter()
                .map(|url| json!({ "url": url, "revised_prompt": r.text }))
                .collect();
            Json(json!({ "created": Utc::now().timestamp(), "data": data, "text": r.text }))
                .into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn audio_speech(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse-audio")
        .to_string();
    if !key_allows_model(&api_key, &model) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Model forbidden" }))).into_response();
    }
    let input = body
        .get("input")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if input.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Thiếu input văn bản" })))
            .into_response();
    }

    match state
        .pool
        .chat(PoolChatRequest {
            prompt: input,
            model,
            kind: "audio".to_string(),
            thread_url: None,
            pin_account: None,
            new_chat: true,
            idempotency_key: None,
            images: vec![],
            on_chunk: None,
        })
        .await
    {
        Ok(r) => Json(json!({
            "object": "audio.speech",
            "media": r.media_info,
            "text": r.text
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn v1_list_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    let tasks = state.tasks.list_for_owner(&api_key.id).await;
    Json(json!({ "data": tasks })).into_response()
}

pub async fn v1_create_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse-chat")
        .to_string();
    if !key_allows_model(&api_key, &model) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Model forbidden" }))).into_response();
    }
    let prompt = body
        .get("prompt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if prompt.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Thiếu prompt" }))).into_response();
    }
    let webhook_url = body
        .get("webhook_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let webhook_secret = body
        .get("webhook_secret")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let rec = state
        .tasks
        .submit(model, prompt, api_key.id, vec![], webhook_url, webhook_secret)
        .await;
    (StatusCode::ACCEPTED, Json(rec)).into_response()
}

pub async fn v1_get_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    match state.tasks.get_for_owner(&id, &api_key.id).await {
        Some(t) => Json(t).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "Không tìm thấy task" }))).into_response(),
    }
}

pub async fn v1_cancel_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    };
    let ok = state.tasks.cancel(&id, Some(&api_key.id)).await;
    Json(json!({ "cancelled": ok })).into_response()
}

