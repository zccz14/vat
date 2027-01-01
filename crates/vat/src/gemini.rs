//! Native Google Gemini API (`POST /v1beta/models/{model}:generateContent` and
//! `:streamGenerateContent`) frontend for Vat.
//!
//! Strictly targets `GuestKind::Antigravity` profiles — cross-guest / cross-protocol
//! requests are rejected directly without protocol translation.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use vat_core::clock::now_unix_ms;
use vat_core::fs_layout::{GuestKind, ToolSpec};
use vat_core::prefix::{Message, Role, ToolCallSummary};
use vat_core::runtime::{ChatRequest, ChatResponse, FinishReason, RuntimeError};
use vat_core::transcript::TokenUsage;

use crate::api::{
    AppState, REQ_SEQ, check_browser_origin_and_host, extract_gateway_api_key,
    vat_response_headers, verify_gateway_key_str,
};

#[derive(Debug, Default, Deserialize)]
pub(crate) struct GeminiQuery {
    #[serde(default)]
    alt: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GeminiGenerateContentRequest {
    #[serde(default, alias = "system_instruction")]
    system_instruction: Option<Value>,
    #[serde(default)]
    contents: Vec<Value>,
    #[serde(default)]
    tools: Vec<Value>,
}

#[syntropy::track]
pub(crate) async fn gemini_list_models(
    State(state): State<AppState>,
    Query(query): Query<GeminiQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_gemini_gateway_auth(&state, &headers, query.key.as_deref()) {
        return resp;
    }

    let models: Vec<Value> = state
        .manager
        .list_exposed_models_for_guest(GuestKind::Antigravity)
        .into_iter()
        .map(|entry| {
            let explicit_name = format!("models/{}/{}", entry.profile_id, entry.id);
            json!({
                "name": format!("models/{}", entry.id),
                "baseModelId": entry.upstream_model,
                "displayName": entry.id,
                "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
                "profileId": entry.profile_id,
                "explicitName": explicit_name,
                "guestKind": entry.guest_kind,
                "isDefault": entry.is_default,
            })
        })
        .collect();

    Json(json!({ "models": models })).into_response()
}

#[syntropy::track]
pub(crate) async fn gemini_generate_content(
    State(state): State<AppState>,
    Path(model_action): Path<String>,
    Query(query): Query<GeminiQuery>,
    headers: HeaderMap,
    Json(req): Json<GeminiGenerateContentRequest>,
) -> Response {
    if let Err(resp) = check_gemini_gateway_auth(&state, &headers, query.key.as_deref()) {
        return resp;
    }

    let (model, is_stream) = match parse_model_action(&model_action) {
        Ok(parsed) => parsed,
        Err(msg) => return gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg),
    };

    let system_prompt = match parse_system_instruction(req.system_instruction.as_ref()) {
        Ok(s) => s,
        Err(msg) => return gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg),
    };

    let messages = match parse_gemini_contents(&req.contents) {
        Ok(m) => m,
        Err(msg) => return gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg),
    };

    let tools = match parse_gemini_tools(&req.tools) {
        Ok(t) => t,
        Err(msg) => return gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg),
    };

    let chat_req = ChatRequest {
        required_guest: GuestKind::Antigravity,
        model,
        system_prompt,
        tools,
        messages,
    };

    match state.manager.execute(chat_req).await {
        Ok(resp) => {
            let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts_ms = now_unix_ms();
            let resp_id = format!("resp_vat_{ts_ms}_{seq}");
            let mut resp_headers = vat_response_headers(&resp);

            if is_stream {
                if query
                    .alt
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case("sse"))
                {
                    let sse_body = render_gemini_sse(&resp_id, &resp);
                    resp_headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream; charset=utf-8"),
                    );
                    resp_headers
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                    return (StatusCode::OK, resp_headers, sse_body).into_response();
                }
                let body = build_gemini_response_object(&resp_id, &resp);
                return (StatusCode::OK, resp_headers, Json(vec![body])).into_response();
            }

            let body = build_gemini_response_object(&resp_id, &resp);
            (StatusCode::OK, resp_headers, Json(body)).into_response()
        }
        Err(err) => gemini_runtime_error_response(err),
    }
}

#[syntropy::guardrail(reason = "Gemini gateway authentication gate")]
fn check_gemini_gateway_auth(
    state: &AppState,
    headers: &HeaderMap,
    query_key: Option<&str>,
) -> Result<(), Response> {
    if let Err(msg) = check_browser_origin_and_host(state, headers) {
        return Err(gemini_error_response(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            msg.to_string(),
        ));
    }
    if extract_gateway_api_key(state, headers) {
        return Ok(());
    }
    let goog_header = headers
        .get("x-goog-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(provided) =
        goog_header.or_else(|| query_key.map(str::trim).filter(|s| !s.is_empty()))
        && verify_gateway_key_str(state, provided)
    {
        return Ok(());
    }
    Err(gemini_error_response(
        StatusCode::UNAUTHORIZED,
        "UNAUTHENTICATED",
        "invalid or missing x-goog-api-key / Authorization Bearer token".to_string(),
    ))
}

fn parse_model_action(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim().trim_start_matches('/');
    let (model_part, action) = trimmed.rsplit_once(':').ok_or_else(|| {
        format!(
            "invalid Gemini model path `{trimmed}`; expected `<model>:generateContent` or `<model>:streamGenerateContent`"
        )
    })?;
    let is_stream = match action {
        "generateContent" => false,
        "streamGenerateContent" => true,
        other => {
            return Err(format!(
                "unsupported Gemini action `:{other}`; expected `:generateContent` or `:streamGenerateContent`"
            ));
        }
    };
    let model = model_part
        .trim()
        .strip_prefix("models/")
        .unwrap_or(model_part.trim())
        .trim();
    if model.is_empty() {
        return Err("missing model identifier before Gemini action".to_string());
    }
    Ok((model.to_string(), is_stream))
}

fn parse_system_instruction(raw: Option<&Value>) -> Result<String, String> {
    let Some(val) = raw else {
        return Ok(String::new());
    };
    match val {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Object(map) => {
            let Some(parts) = map.get("parts").and_then(Value::as_array) else {
                return Err("`systemInstruction` must contain a `parts` array".to_string());
            };
            let mut texts = Vec::new();
            for part in parts {
                let obj = part.as_object().ok_or_else(|| {
                    "every `systemInstruction.parts` entry must be an object".to_string()
                })?;
                if let Some(t) = obj.get("text").and_then(Value::as_str) {
                    texts.push(t.to_string());
                } else {
                    return Err("`systemInstruction.parts` only supports `text` parts".to_string());
                }
            }
            Ok(texts.join("\n"))
        }
        _ => Err("`systemInstruction` must be an object or string".to_string()),
    }
}

fn reject_unsupported_part_keys(obj: &serde_json::Map<String, Value>) -> Result<(), String> {
    for unsupported in [
        "inlineData",
        "inline_data",
        "fileData",
        "file_data",
        "videoMetadata",
        "video_metadata",
        "executableCode",
        "executable_code",
        "codeExecutionResult",
        "code_execution_result",
    ] {
        if obj.contains_key(unsupported) {
            return Err(format!(
                "unsupported Gemini content part `{unsupported}`; vat supports `text`, `functionCall`, and `functionResponse` only"
            ));
        }
    }
    Ok(())
}

fn parse_gemini_contents(contents: &[Value]) -> Result<Vec<Message>, String> {
    if contents.is_empty() {
        return Err("`contents` must not be empty".to_string());
    }
    let mut messages = Vec::new();
    let mut pending_calls_by_name: HashMap<String, VecDeque<String>> = HashMap::new();

    for (turn_idx, entry) in contents.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| "every `contents` item must be a JSON object".to_string())?;
        let role = obj.get("role").and_then(Value::as_str).unwrap_or("user");
        let parts = obj
            .get("parts")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("`contents[{turn_idx}]` missing `parts` array"))?;

        match role {
            "user" | "function" => {
                let mut text_parts = Vec::new();
                let mut tool_results = Vec::new();
                for (part_idx, part) in parts.iter().enumerate() {
                    let pobj = part.as_object().ok_or_else(|| {
                        format!("`contents[{turn_idx}].parts[{part_idx}]` must be an object")
                    })?;
                    reject_unsupported_part_keys(pobj)?;

                    if let Some(fr) = pobj
                        .get("functionResponse")
                        .or_else(|| pobj.get("function_response"))
                    {
                        let frobj = fr.as_object().ok_or_else(|| {
                            "`functionResponse` must be a JSON object".to_string()
                        })?;
                        let name = frobj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                "`functionResponse` missing non-empty `name`".to_string()
                            })?;
                        let call_id = frobj
                            .get("id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .or_else(|| {
                                pending_calls_by_name
                                    .get_mut(name)
                                    .and_then(VecDeque::pop_front)
                            })
                            .unwrap_or_else(|| format!("gemini_call_{turn_idx}_{part_idx}"));
                        let response_val = frobj.get("response").ok_or_else(|| {
                            "`functionResponse` missing `response` payload".to_string()
                        })?;
                        let out = match response_val {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        tool_results.push(Message::tool_result(call_id, out));
                    } else if let Some(t) = pobj.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    } else {
                        return Err(format!(
                            "unsupported part in `contents[{turn_idx}].parts[{part_idx}]`; expected `text` or `functionResponse`"
                        ));
                    }
                }
                messages.extend(tool_results);
                if !text_parts.is_empty() {
                    messages.push(Message::text(Role::User, text_parts.join("\n")));
                }
            }
            "model" => {
                let mut text_parts = Vec::new();
                let mut tool_calls = Vec::new();
                for (part_idx, part) in parts.iter().enumerate() {
                    let pobj = part.as_object().ok_or_else(|| {
                        format!("`contents[{turn_idx}].parts[{part_idx}]` must be an object")
                    })?;
                    if pobj.get("thought").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    reject_unsupported_part_keys(pobj)?;

                    if let Some(fc) = pobj
                        .get("functionCall")
                        .or_else(|| pobj.get("function_call"))
                    {
                        let fcobj = fc
                            .as_object()
                            .ok_or_else(|| "`functionCall` must be a JSON object".to_string())?;
                        let name = fcobj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| "`functionCall` missing non-empty `name`".to_string())?
                            .to_string();
                        let id = fcobj
                            .get("id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| format!("gemini_call_{turn_idx}_{part_idx}"));
                        let args = fcobj
                            .get("args")
                            .cloned()
                            .unwrap_or_else(|| json!({}))
                            .to_string();
                        pending_calls_by_name
                            .entry(name.clone())
                            .or_default()
                            .push_back(id.clone());
                        tool_calls.push(ToolCallSummary {
                            id,
                            name,
                            arguments: args,
                        });
                    } else if let Some(t) = pobj.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    } else {
                        return Err(format!(
                            "unsupported part in `contents[{turn_idx}].parts[{part_idx}]`; expected `text` or `functionCall`"
                        ));
                    }
                }
                messages.push(Message {
                    role: Role::Assistant,
                    content: text_parts.join("\n"),
                    tool_call_id: None,
                    tool_calls,
                });
            }
            other => {
                return Err(format!(
                    "unsupported Gemini content role `{other}`; expected `user`, `model`, or `function`"
                ));
            }
        }
    }

    if messages.is_empty() {
        return Err("`contents` did not contain any conversational turns".to_string());
    }
    Ok(messages)
}

fn parse_gemini_tools(raw_tools: &[Value]) -> Result<Vec<ToolSpec>, String> {
    let mut specs = Vec::new();
    for tool in raw_tools {
        let obj = tool
            .as_object()
            .ok_or_else(|| "every `tools` entry must be a JSON object".to_string())?;
        for key in obj.keys() {
            if key != "functionDeclarations" && key != "function_declarations" {
                return Err(format!(
                    "unsupported Gemini tool field `{key}`; only `functionDeclarations` are supported"
                ));
            }
        }
        let decls = obj
            .get("functionDeclarations")
            .or_else(|| obj.get("function_declarations"))
            .and_then(Value::as_array)
            .ok_or_else(|| "tool object missing `functionDeclarations` array".to_string())?;

        for decl in decls {
            let dobj = decl
                .as_object()
                .ok_or_else(|| "every `functionDeclarations` item must be an object".to_string())?;
            let name = dobj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "functionDeclaration missing non-empty `name`".to_string())?
                .to_string();
            let description = dobj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let input_schema = dobj
                .get("parameters")
                .or_else(|| dobj.get("parametersJsonSchema"))
                .or_else(|| dobj.get("parameters_json_schema"))
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            specs.push(ToolSpec {
                name,
                description,
                input_schema,
            });
        }
    }
    Ok(specs)
}

fn gemini_usage_to_json(usage: &TokenUsage) -> Value {
    let total = usage
        .input_tokens
        .saturating_add(usage.output_tokens)
        .saturating_add(usage.reasoning_output_tokens);
    let mut obj = serde_json::Map::new();
    obj.insert("promptTokenCount".to_string(), json!(usage.input_tokens));
    obj.insert(
        "candidatesTokenCount".to_string(),
        json!(usage.output_tokens),
    );
    obj.insert("totalTokenCount".to_string(), json!(total));
    if usage.cache_read_input_tokens > 0 {
        obj.insert(
            "cachedContentTokenCount".to_string(),
            json!(usage.cache_read_input_tokens),
        );
    }
    if usage.reasoning_output_tokens > 0 {
        obj.insert(
            "thoughtsTokenCount".to_string(),
            json!(usage.reasoning_output_tokens),
        );
    }
    Value::Object(obj)
}

fn build_gemini_parts(resp: &ChatResponse) -> Vec<Value> {
    match resp.finish_reason {
        FinishReason::Stop => vec![json!({ "text": resp.content })],
        FinishReason::ToolCalls => resp
            .tool_calls
            .iter()
            .map(|tc| {
                let args: Value = serde_json::from_str(&tc.arguments).unwrap_or_else(|_| json!({}));
                json!({
                    "functionCall": {
                        "id": tc.id,
                        "name": tc.name,
                        "args": args,
                    }
                })
            })
            .collect(),
    }
}

fn build_gemini_response_object(resp_id: &str, resp: &ChatResponse) -> Value {
    json!({
        "responseId": resp_id,
        "modelVersion": resp.model,
        "candidates": [
            {
                "index": 0,
                "content": {
                    "role": "model",
                    "parts": build_gemini_parts(resp),
                },
                "finishReason": "STOP",
            }
        ],
        "usageMetadata": gemini_usage_to_json(&resp.usage),
    })
}

fn render_gemini_sse(resp_id: &str, resp: &ChatResponse) -> String {
    let mut out = String::new();
    match resp.finish_reason {
        FinishReason::Stop => {
            let chunks = split_utf8_chunks(&resp.content, 64);
            if chunks.is_empty() {
                let frame = json!({
                    "responseId": resp_id,
                    "modelVersion": resp.model,
                    "candidates": [{
                        "index": 0,
                        "content": { "role": "model", "parts": [{ "text": "" }] },
                        "finishReason": "STOP",
                    }],
                    "usageMetadata": gemini_usage_to_json(&resp.usage),
                });
                out.push_str(&format!("data: {frame}\n\n"));
            } else {
                let last_idx = chunks.len() - 1;
                for (i, chunk) in chunks.into_iter().enumerate() {
                    let frame = if i == last_idx {
                        json!({
                            "responseId": resp_id,
                            "modelVersion": resp.model,
                            "candidates": [{
                                "index": 0,
                                "content": { "role": "model", "parts": [{ "text": chunk }] },
                                "finishReason": "STOP",
                            }],
                            "usageMetadata": gemini_usage_to_json(&resp.usage),
                        })
                    } else {
                        json!({
                            "responseId": resp_id,
                            "modelVersion": resp.model,
                            "candidates": [{
                                "index": 0,
                                "content": { "role": "model", "parts": [{ "text": chunk }] },
                            }],
                        })
                    };
                    out.push_str(&format!("data: {frame}\n\n"));
                }
            }
        }
        FinishReason::ToolCalls => {
            let frame = build_gemini_response_object(resp_id, resp);
            out.push_str(&format!("data: {frame}\n\n"));
        }
    }
    out
}

fn split_utf8_chunks(text: &str, max_chars: usize) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut buf = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        buf.push(ch);
        count += 1;
        if count >= max_chars {
            chunks.push(std::mem::take(&mut buf));
            count = 0;
        }
    }
    if !buf.is_empty() {
        chunks.push(buf);
    }
    chunks
}

fn gemini_error_response(status: StatusCode, grpc_status: &str, message: String) -> Response {
    let body = json!({
        "error": {
            "code": status.as_u16(),
            "message": message,
            "status": grpc_status,
        }
    });
    (status, Json(body)).into_response()
}

fn gemini_runtime_error_response(err: RuntimeError) -> Response {
    match err {
        RuntimeError::InvalidRequest(msg) => {
            gemini_error_response(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", msg)
        }
        RuntimeError::TurnTimeout(d) => gemini_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "DEADLINE_EXCEEDED",
            format!("guest turn timed out after {d:?}"),
        ),
        RuntimeError::CapacityExceeded(max) => gemini_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "RESOURCE_EXHAUSTED",
            format!("live vat capacity exceeded (max_vats={max})"),
        ),
        RuntimeError::GuestExited { status, stderr } => gemini_error_response(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            format!("guest exited prematurely ({status}): {stderr}"),
        ),
        other => gemini_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            other.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vat_core::runtime::RouteKind;

    #[test]
    fn parses_model_action_including_explicit_profile_prefix() {
        assert_eq!(
            parse_model_action("gemini-3.1-pro-preview-vat:generateContent").unwrap(),
            ("gemini-3.1-pro-preview-vat".to_string(), false)
        );
        assert_eq!(
            parse_model_action("agy-flash/gemini-3.8-flash-high-vat:streamGenerateContent")
                .unwrap(),
            ("agy-flash/gemini-3.8-flash-high-vat".to_string(), true)
        );
        assert!(parse_model_action("gemini-3.1-pro-preview:countTokens").is_err());
        assert!(parse_model_action(":generateContent").is_err());
    }

    #[test]
    fn parses_contents_tool_id_matching_and_rejects_unsupported_parts_and_tools() {
        let contents = vec![
            json!({"role": "user", "parts": [{"text": "Look up key"}]}),
            json!({"role": "model", "parts": [
                {"text": "thinking...", "thought": true},
                {"functionCall": {"id": "call_live_1", "name": "lookup", "args": {"k": "v"}}}
            ]}),
            // Omit `id` on functionResponse (Google SDK / Norm behavior) -> matches prior call_live_1.
            json!({"role": "user", "parts": [
                {"functionResponse": {"name": "lookup", "response": {"answer": 42}}}
            ]}),
        ];
        let msgs = parse_gemini_contents(&contents).unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].role, Role::User);
        assert_eq!(msgs[1].tool_calls[0].id, "call_live_1");
        assert_eq!(msgs[2].tool_call_id.as_deref(), Some("call_live_1"));
        assert!(msgs[2].content.contains("42"));

        // Unsupported multimodal part is rejected.
        let bad_part = vec![json!({
            "role": "user",
            "parts": [{"inlineData": {"mimeType": "image/png", "data": "AAAA"}}]
        })];
        assert!(parse_gemini_contents(&bad_part).is_err());

        // Unsupported built-in Google tool is rejected.
        let bad_tool = vec![json!({"googleSearch": {}})];
        assert!(parse_gemini_tools(&bad_tool).is_err());

        // Valid functionDeclarations parse cleanly.
        let tools = vec![json!({
            "functionDeclarations": [{
                "name": "lookup",
                "description": "Lookup key",
                "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
            }]
        })];
        let specs = parse_gemini_tools(&tools).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "lookup");
    }

    #[test]
    fn renders_gemini_json_and_sse_for_text_and_function_calls() {
        let text_resp = ChatResponse {
            vat_id: "vat-1".into(),
            session_id: "conv-1".into(),
            profile_id: "agy".into(),
            guest_kind: "antigravity".into(),
            route: RouteKind::ColdReplay,
            model: "gemini-3.1-pro-preview-vat".into(),
            finish_reason: FinishReason::Stop,
            content: "Hello from Gemini.".into(),
            tool_calls: vec![],
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 20,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 40,
                reasoning_output_tokens: 10,
            },
        };
        let body = build_gemini_response_object("resp_vat_1", &text_resp);
        assert_eq!(body["candidates"][0]["content"]["role"], "model");
        assert_eq!(
            body["candidates"][0]["content"]["parts"][0]["text"],
            "Hello from Gemini."
        );
        assert_eq!(body["candidates"][0]["finishReason"], "STOP");
        assert_eq!(body["usageMetadata"]["promptTokenCount"], 100);
        assert_eq!(body["usageMetadata"]["candidatesTokenCount"], 20);
        assert_eq!(body["usageMetadata"]["cachedContentTokenCount"], 40);
        assert_eq!(body["usageMetadata"]["thoughtsTokenCount"], 10);
        assert_eq!(body["usageMetadata"]["totalTokenCount"], 130);

        let sse = render_gemini_sse("resp_vat_1", &text_resp);
        assert!(sse.starts_with("data: "));
        assert!(sse.contains("Hello from Gemini."));
        assert!(sse.contains("\"finishReason\":\"STOP\""));

        let tool_resp = ChatResponse {
            finish_reason: FinishReason::ToolCalls,
            content: String::new(),
            tool_calls: vec![ToolCallSummary {
                id: "call_1".into(),
                name: "lookup".into(),
                arguments: r#"{"k":"v"}"#.into(),
            }],
            ..text_resp
        };
        let tool_body = build_gemini_response_object("resp_vat_2", &tool_resp);
        assert_eq!(
            tool_body["candidates"][0]["content"]["parts"][0]["functionCall"]["id"],
            "call_1"
        );
        assert_eq!(
            tool_body["candidates"][0]["content"]["parts"][0]["functionCall"]["name"],
            "lookup"
        );
        assert_eq!(
            tool_body["candidates"][0]["content"]["parts"][0]["functionCall"]["args"]["k"],
            "v"
        );
    }
}
