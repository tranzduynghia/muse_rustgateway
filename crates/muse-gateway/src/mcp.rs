use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::{json, Value};
use std::sync::Arc;

use crate::pool::MusePool;
use crate::security::{key_allows_model, resolve_api_key};
use crate::AppState;

/// MCP Streamable HTTP endpoint (`POST /v1/mcp`):
/// Hỗ trợ đầy đủ chat, image, video và audio (.mp3/.wav) — khắc phục MG-LOG-07.
pub async fn handle_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    let lic = state.license.status().await;
    if !lic.licensed {
        return (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({ "error": { "code": -32002, "message": format!("License required: {}", lic.reason) } })),
        );
    }

    let Some(api_key) = resolve_api_key(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": -32001, "message": "Invalid or missing API key." } })),
        );
    };

    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "muse-gateway-rs", "version": env!("CARGO_PKG_VERSION") }
        })),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "muse_generate",
                    "description": "Gửi yêu cầu tạo văn bản, ảnh, video hoặc âm thanh (.mp3/.wav) qua Muse Gateway.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "model": {
                                "type": "string",
                                "enum": ["muse-chat", "muse-pro", "muse-image", "muse-video", "muse-audio"],
                                "default": "muse-chat"
                            },
                            "prompt": { "type": "string" },
                            "output_format": {
                                "type": "string",
                                "enum": ["text", "image", "video", "audio", "mp3", "wav"]
                            }
                        },
                        "required": ["prompt"]
                    }
                },
                {
                    "name": "muse_task_status",
                    "description": "Kiểm tra trạng thái tác vụ bất đồng bộ theo task_id.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "task_id": { "type": "string" }
                        },
                        "required": ["task_id"]
                    }
                }
            ]
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            match tool_name {
                "muse_generate" => {
                    let model = args
                        .get("model")
                        .and_then(|v| v.as_str())
                        .unwrap_or("muse-chat")
                        .to_string();
                    let prompt = args
                        .get("prompt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();

                    if prompt.is_empty() {
                        Err((-32602, "Thiếu tham số prompt".to_string()))
                    } else if !key_allows_model(&api_key, &model) {
                        Err((-32003, format!("API key không được phép dùng model {model}")))
                    } else {
                        let task = state
                            .tasks
                            .submit(model, prompt, api_key.id.clone(), vec![], None, None)
                            .await;
                        Ok(json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&task).unwrap_or_default()
                            }]
                        }))
                    }
                }
                "muse_task_status" => {
                    let tid = args
                        .get("task_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    match state.tasks.get_for_owner(tid, &api_key.id).await {
                        Some(rec) => Ok(json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&rec).unwrap_or_default()
                            }]
                        })),
                        None => Err((-32602, format!("Không tìm thấy task_id: {tid}"))),
                    }
                }
                _ => Err((-32601, format!("Không hỗ trợ tool MCP: {tool_name}"))),
            }
        }
        "ping" => Ok(json!({})),
        _ => Err((-32601, format!("Method không được hỗ trợ: {method}"))),
    };

    let _ = MusePool::available_models();

    match result {
        Ok(res) => (
            StatusCode::OK,
            Json(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
        ),
        Err((code, msg)) => (
            StatusCode::OK,
            Json(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })),
        ),
    }
}
