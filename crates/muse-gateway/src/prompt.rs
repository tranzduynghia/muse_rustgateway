use serde_json::Value;

const CONTEXT_PREFIXES: &[&str] = &[
    "<environment_context",
    "<user_instructions",
    "<permissions",
    "<collaboration_mode",
    "<turn_aborted",
    "# agents.md",
    "# personality",
    "you are a helpful assistant. you will be presented with a user prompt",
    "provide a short title for a task",
];

fn is_context_envelope(text: &str) -> bool {
    let head: String = text.trim_start().chars().take(160).collect();
    let lower = head.to_ascii_lowercase();
    CONTEXT_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub fn extract_text_from_content(content: &Value) -> String {
    match content {
        Value::String(s) => s.trim().to_string(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.as_str()),
                Value::Object(map) => map
                    .get("text")
                    .or_else(|| map.get("input_text"))
                    .and_then(|v| v.as_str()),
                _ => None,
            })
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => map
            .get("text")
            .or_else(|| map.get("content"))
            .map(extract_text_from_content)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Trích xuất prompt cho `/v1/chat/completions`.
/// Khác với bản cũ chỉ lấy đúng tin nhắn cuối cùng, phiên bản Rust giữ lại `system` prompt
/// và lịch sử hội thoại gần nhất khi không gắn với `thread_id` có sẵn.
pub fn extract_prompt_from_chat_messages(messages: &[Value], has_existing_thread: bool) -> String {
    if messages.is_empty() {
        return String::new();
    }

    if has_existing_thread {
        // Khi tiếp tục thread sẵn có trên Muse, chỉ cần gửi tin nhắn user cuối cùng.
        for msg in messages.iter().rev() {
            let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if role == "user" {
                let text = msg
                    .get("content")
                    .map(extract_text_from_content)
                    .unwrap_or_default();
                if !text.is_empty() && !is_context_envelope(&text) {
                    return text;
                }
            }
        }
    }

    let mut system_parts = Vec::new();
    let mut turns: Vec<(String, String)> = Vec::new();

    for msg in messages {
        let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("user");
        let text = msg
            .get("content")
            .map(extract_text_from_content)
            .unwrap_or_default();
        if text.is_empty() || is_context_envelope(&text) {
            continue;
        }
        if role == "system" || role == "developer" {
            system_parts.push(text);
        } else {
            turns.push((role.to_string(), text));
        }
    }

    if turns.is_empty() {
        return system_parts.join("\n\n");
    }

    // Nếu chỉ có 1 lượt user duy nhất và không có system prompt -> trả nguyên văn
    if system_parts.is_empty() && turns.len() == 1 {
        return turns[0].1.clone();
    }

    // Gộp system prompt + tối đa 12 lượt hội thoại gần nhất
    let mut out = String::new();
    if !system_parts.is_empty() {
        out.push_str("[System Instructions]\n");
        out.push_str(&system_parts.join("\n"));
        out.push_str("\n\n");
    }

    let start = turns.len().saturating_sub(12);
    for (role, text) in &turns[start..] {
        let label = match role.as_str() {
            "assistant" => "Assistant",
            _ => "User",
        };
        out.push_str(&format!("{label}: {text}\n"));
    }
    out.trim().to_string()
}

/// Trích xuất prompt cho `/v1/responses` (đã loại bỏ hoàn toàn đọc `<cwd>` cục bộ - fix MG-SEC-03).
pub fn extract_prompt_from_responses_input(input: &Value, instructions: Option<&str>) -> String {
    let core = match input {
        Value::String(s) => s.trim().to_string(),
        Value::Array(items) => extract_prompt_from_chat_messages(items, false),
        Value::Object(_) => extract_text_from_content(input),
        _ => String::new(),
    };

    match instructions.map(str::trim).filter(|s| !s.is_empty()) {
        Some(inst) if !core.is_empty() => format!("[System Instructions]\n{inst}\n\n{core}"),
        Some(inst) => inst.to_string(),
        None => core,
    }
}

/// Thu thập danh sách URL / data URI hình ảnh từ tin nhắn user cuối cùng.
pub fn collect_image_urls(messages: &[Value]) -> Vec<String> {
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(|v| v.as_str()) == Some("user"));

    let Some(content) = last_user.and_then(|m| m.get("content")).and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    content
        .iter()
        .filter_map(|part| {
            let t = part.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if t == "image_url" || t == "input_image" {
                part.get("image_url")
                    .and_then(|v| v.as_str().or_else(|| v.get("url").and_then(|u| u.as_str())))
                    .or_else(|| part.get("url").and_then(|v| v.as_str()))
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
        .collect()
}
