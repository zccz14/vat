use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vat_core::auth::{AuthStatus, AuthUpdate};
use vat_core::clock::now_unix_ms;
use vat_core::egress::EgressStats;
use vat_core::fs_layout::{GuestKind, ToolSpec};
use vat_core::oauth::{DeviceAuthStartRequest, OAuthCallbackRequest, OAuthStartRequest};
use vat_core::prefix::{Message, Role, ToolCallSummary};
use vat_core::runtime::{ChatRequest, ChatResponse, FinishReason, RuntimeError, VatManager};
use vat_core::transcript::TokenUsage;

const OBSERVATORY_HTML: &str = include_str!("ui.html");
pub(crate) static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<VatManager>,
    pub api_key: Option<String>,
}

pub fn build_app(manager: Arc<VatManager>) -> Router {
    build_app_with_api_key(manager, None)
}

pub fn build_app_with_api_key(manager: Arc<VatManager>, api_key: Option<String>) -> Router {
    let api_key = api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let state = AppState { manager, api_key };
    Router::new()
        .route("/", get(index_ui))
        .route("/healthz", get(healthz))
        .route("/v1/vats", get(list_vats))
        .route("/v1/models", get(list_models))
        .route("/v1/telemetry", get(get_telemetry))
        .route(
            "/v1/auth",
            get(get_auth).put(update_auth).delete(clear_auth),
        )
        .route("/v1/auth/oauth/start", post(start_oauth_login))
        .route("/v1/auth/oauth/callback", post(complete_oauth_callback))
        .route("/v1/auth/device/start", post(start_device_login))
        .route("/v1/auth/device/{session_id}", get(get_device_login_status))
        .route("/v1/messages", post(anthropic_messages))
        .route("/v1/responses", post(crate::responses::openai_responses))
        .with_state(state)
}

pub(crate) fn extract_gateway_api_key(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected) = state.api_key.as_deref() else {
        return true;
    };

    let candidate = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| {
                    raw.strip_prefix("Bearer ")
                        .or_else(|| raw.strip_prefix("bearer "))
                })
                .map(str::trim)
        });

    matches!(
        candidate,
        Some(provided) if constant_time_eq(provided.as_bytes(), expected.as_bytes())
    )
}

fn check_gateway_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if extract_gateway_api_key(state, headers) {
        Ok(())
    } else {
        Err(anthropic_error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid or missing x-api-key".to_string(),
        ))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn index_ui() -> Html<&'static str> {
    Html(OBSERVATORY_HTML)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    guest_kind: String,
    isolation_mode: String,
    virtual_fs: bool,
    model_suffix: String,
    active_vats: usize,
    max_vats: usize,
    reaped_vats: u64,
    pending_oracle_calls: usize,
    gateway_auth_enabled: bool,
    claude_auth_configured: bool,
    guest_auth_configured: bool,
    otel_enabled: bool,
    egress: Option<EgressStats>,
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    let overview = state.manager.overview().await;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        guest_kind: overview.guest_kind,
        isolation_mode: overview.isolation_mode,
        virtual_fs: overview.virtual_fs,
        model_suffix: overview.model_suffix,
        active_vats: overview.active_vats,
        max_vats: overview.max_vats,
        reaped_vats: overview.reaped_vats,
        pending_oracle_calls: overview.pending_oracle_calls,
        gateway_auth_enabled: state.api_key.is_some(),
        claude_auth_configured: overview.auth.configured,
        guest_auth_configured: overview.auth.configured,
        otel_enabled: overview.otel.is_some(),
        egress: overview.egress,
    })
}

async fn list_vats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.overview().await).into_response()
}

async fn list_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let guest_kind = state.manager.effective_guest_kind();
    let bases: &[&str] = match guest_kind {
        GuestKind::Codex => &["gpt-6.3-astra", "gpt-5.4", "gpt-5.3-codex"],
        GuestKind::Antigravity => &[
            "gemini-3.1-pro-preview",
            "gemini-3.8-flash-high",
            "gemini-4-neon-xhigh",
        ],
        GuestKind::Auto | GuestKind::Claude => {
            &["claude-sonnet-4-6", "claude-opus-4-6", "claude-haiku-4-5"]
        }
    };
    let created = now_unix_ms() / 1000;
    let data: Vec<Value> = bases
        .iter()
        .map(|base| {
            let exposed = state.manager.format_exposed_model(base);
            json!({
                "id": exposed,
                "object": "model",
                "created": created,
                "owned_by": "vat",
                "upstream_model": base,
                "guest_kind": guest_kind.as_str(),
            })
        })
        .collect();
    Json(json!({
        "object": "list",
        "model_suffix": state.manager.model_suffix(),
        "data": data,
    }))
    .into_response()
}

async fn get_telemetry(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.otel_summary()).into_response()
}

// ---------------------------------------------------------------------------
// Host Claude Auth Management (/v1/auth)
// ---------------------------------------------------------------------------

async fn get_auth(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let status: AuthStatus = state
        .manager
        .auth()
        .status_for(state.manager.effective_guest_kind());
    Json(status).into_response()
}

async fn update_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AuthUpdate>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let _guard = state.manager.auth().lock_refresh().await;
    match state
        .manager
        .auth()
        .update_for(state.manager.effective_guest_kind(), req)
    {
        Ok(status) => Json(status).into_response(),
        Err(msg) => anthropic_error_response(StatusCode::BAD_REQUEST, "invalid_request_error", msg),
    }
}

async fn clear_auth(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let _guard = state.manager.auth().lock_refresh().await;
    match state
        .manager
        .auth()
        .clear_for(state.manager.effective_guest_kind())
    {
        Ok(status) => Json(status).into_response(),
        Err(msg) => anthropic_error_response(StatusCode::INTERNAL_SERVER_ERROR, "api_error", msg),
    }
}

async fn start_oauth_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<OAuthStartRequest>>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let label = payload.and_then(|Json(req)| req.label);
    let started = state.manager.oauth().start_oauth(label);
    Json(started).into_response()
}

async fn complete_oauth_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OAuthCallbackRequest>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state
        .manager
        .oauth()
        .complete_oauth_callback(req, state.manager.auth())
        .await
    {
        Ok(status) => Json(status).into_response(),
        Err(msg) => anthropic_error_response(StatusCode::BAD_REQUEST, "invalid_request_error", msg),
    }
}

async fn start_device_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<DeviceAuthStartRequest>>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let label = payload.and_then(|Json(req)| req.label);
    match state
        .manager
        .oauth()
        .start_device_auth(label, Arc::clone(state.manager.auth()))
        .await
    {
        Ok(started) => Json(started).into_response(),
        Err(msg) => anthropic_error_response(StatusCode::BAD_GATEWAY, "api_error", msg),
    }
}

async fn get_device_login_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.oauth().device_auth_status(&session_id) {
        Some(status) => Json(status).into_response(),
        None => anthropic_error_response(
            StatusCode::NOT_FOUND,
            "not_found_error",
            format!("unknown device auth session `{session_id}`"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Anthropic Messages (/v1/messages)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AnthropicRequest {
    #[serde(default = "default_model")]
    model: String,
    #[serde(default)]
    system: Option<Value>,
    messages: Vec<AnthropicMessage>,
    #[serde(default)]
    tools: Vec<AnthropicTool>,
    #[serde(default)]
    stream: bool,
}

#[derive(Debug, Deserialize)]
struct AnthropicMessage {
    role: String,
    content: Value,
}

#[derive(Debug, Deserialize)]
struct AnthropicTool {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_schema")]
    input_schema: Value,
}

fn default_model() -> String {
    "claude-sonnet-4-5".to_string()
}

fn default_schema() -> Value {
    json!({"type": "object", "properties": {}})
}

async fn anthropic_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AnthropicRequest>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }

    let wants_stream = req.stream;
    let system_prompt = req
        .system
        .as_ref()
        .map(extract_anthropic_text)
        .unwrap_or_default();

    let mut messages = Vec::new();
    for m in req.messages {
        match m.role.as_str() {
            "user" => match &m.content {
                Value::String(s) => messages.push(Message::text(Role::User, s.clone())),
                Value::Array(blocks) => {
                    let mut text_parts = Vec::new();
                    let mut tool_results = Vec::new();
                    for b in blocks {
                        match b.get("type").and_then(Value::as_str) {
                            Some("tool_result") => {
                                let id = b
                                    .get("tool_use_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let out = b
                                    .get("content")
                                    .map(extract_anthropic_text)
                                    .unwrap_or_default();
                                tool_results.push(Message::tool_result(id, out));
                            }
                            Some("text") => {
                                if let Some(t) = b.get("text").and_then(Value::as_str) {
                                    text_parts.push(t.to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                    messages.extend(tool_results);
                    if !text_parts.is_empty() {
                        messages.push(Message::text(Role::User, text_parts.join("\n")));
                    }
                }
                other => messages.push(Message::text(Role::User, other.to_string())),
            },
            "assistant" => match &m.content {
                Value::String(s) => messages.push(Message::text(Role::Assistant, s.clone())),
                Value::Array(blocks) => {
                    let mut text_parts = Vec::new();
                    let mut tool_calls = Vec::new();
                    for b in blocks {
                        match b.get("type").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(t) = b.get("text").and_then(Value::as_str) {
                                    text_parts.push(t.to_string());
                                }
                            }
                            Some("tool_use") => {
                                let id = b
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let name = b
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let args = b
                                    .get("input")
                                    .cloned()
                                    .unwrap_or_else(|| json!({}))
                                    .to_string();
                                tool_calls.push(ToolCallSummary {
                                    id,
                                    name,
                                    arguments: args,
                                });
                            }
                            _ => {}
                        }
                    }
                    messages.push(Message {
                        role: Role::Assistant,
                        content: text_parts.join("\n"),
                        tool_call_id: None,
                        tool_calls,
                    });
                }
                other => messages.push(Message::text(Role::Assistant, other.to_string())),
            },
            other => {
                return anthropic_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_error",
                    format!("unsupported message role: {other}"),
                );
            }
        }
    }

    let tools: Vec<ToolSpec> = req
        .tools
        .into_iter()
        .map(|t| ToolSpec {
            name: t.name,
            description: t.description,
            input_schema: t.input_schema,
        })
        .collect();

    let chat_req = ChatRequest {
        model: req.model,
        system_prompt,
        tools,
        messages,
    };

    match state.manager.execute(chat_req).await {
        Ok(resp) => {
            let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = now_unix_ms();
            let msg_id = format!("msg_vat_{ts}_{seq}");
            let mut resp_headers = vat_response_headers(&resp);

            if wants_stream {
                let sse_body = render_anthropic_sse(&msg_id, &resp);
                resp_headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream; charset=utf-8"),
                );
                resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                return (StatusCode::OK, resp_headers, sse_body).into_response();
            }

            let (stop_reason, content_blocks) = match resp.finish_reason {
                FinishReason::Stop => (
                    "end_turn",
                    vec![json!({
                        "type": "text",
                        "text": resp.content,
                    })],
                ),
                FinishReason::ToolCalls => {
                    let blocks = resp
                        .tool_calls
                        .into_iter()
                        .map(|tc| {
                            let input: Value =
                                serde_json::from_str(&tc.arguments).unwrap_or_else(|_| json!({}));
                            json!({
                                "type": "tool_use",
                                "id": tc.id,
                                "name": tc.name,
                                "input": input,
                            })
                        })
                        .collect();
                    ("tool_use", blocks)
                }
            };

            let body = json!({
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": resp.model,
                "content": content_blocks,
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null,
                "usage": usage_to_json(&resp.usage),
            });

            (StatusCode::OK, resp_headers, Json(body)).into_response()
        }
        Err(err) => runtime_error_response(err),
    }
}

pub(crate) fn vat_response_headers(resp: &ChatResponse) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(resp.route.as_str()) {
        headers.insert("x-vat-route", v);
    }
    if let Ok(v) = HeaderValue::from_str(&resp.vat_id) {
        headers.insert("x-vat-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&resp.session_id) {
        headers.insert("x-vat-session-id", v);
    }
    headers
}

fn usage_to_json(usage: &TokenUsage) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("input_tokens".to_string(), json!(usage.input_tokens));
    obj.insert("output_tokens".to_string(), json!(usage.output_tokens));
    if usage.cache_creation_input_tokens > 0 {
        obj.insert(
            "cache_creation_input_tokens".to_string(),
            json!(usage.cache_creation_input_tokens),
        );
    }
    if usage.cache_read_input_tokens > 0 {
        obj.insert(
            "cache_read_input_tokens".to_string(),
            json!(usage.cache_read_input_tokens),
        );
    }
    if usage.reasoning_output_tokens > 0 {
        obj.insert(
            "reasoning_output_tokens".to_string(),
            json!(usage.reasoning_output_tokens),
        );
    }
    Value::Object(obj)
}

pub(crate) fn push_sse_event(out: &mut String, event: &str, data: &Value) {
    out.push_str("event: ");
    out.push_str(event);
    out.push('\n');
    out.push_str("data: ");
    out.push_str(&data.to_string());
    out.push_str("\n\n");
}

fn render_anthropic_sse(msg_id: &str, resp: &ChatResponse) -> String {
    let mut out = String::new();
    let mut start_usage = serde_json::Map::new();
    start_usage.insert("input_tokens".to_string(), json!(resp.usage.input_tokens));
    start_usage.insert("output_tokens".to_string(), json!(0));
    if resp.usage.cache_creation_input_tokens > 0 {
        start_usage.insert(
            "cache_creation_input_tokens".to_string(),
            json!(resp.usage.cache_creation_input_tokens),
        );
    }
    if resp.usage.cache_read_input_tokens > 0 {
        start_usage.insert(
            "cache_read_input_tokens".to_string(),
            json!(resp.usage.cache_read_input_tokens),
        );
    }

    push_sse_event(
        &mut out,
        "message_start",
        &json!({
            "type": "message_start",
            "message": {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": resp.model,
                "content": [],
                "stop_reason": Value::Null,
                "stop_sequence": Value::Null,
                "usage": Value::Object(start_usage),
            }
        }),
    );

    let stop_reason = match resp.finish_reason {
        FinishReason::Stop => {
            push_sse_event(
                &mut out,
                "content_block_start",
                &json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": { "type": "text", "text": "" },
                }),
            );
            if !resp.content.is_empty() {
                push_sse_event(
                    &mut out,
                    "content_block_delta",
                    &json!({
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": { "type": "text_delta", "text": resp.content },
                    }),
                );
            }
            push_sse_event(
                &mut out,
                "content_block_stop",
                &json!({ "type": "content_block_stop", "index": 0 }),
            );
            "end_turn"
        }
        FinishReason::ToolCalls => {
            for (idx, tc) in resp.tool_calls.iter().enumerate() {
                push_sse_event(
                    &mut out,
                    "content_block_start",
                    &json!({
                        "type": "content_block_start",
                        "index": idx,
                        "content_block": {
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": {},
                        },
                    }),
                );
                push_sse_event(
                    &mut out,
                    "content_block_delta",
                    &json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": tc.arguments,
                        },
                    }),
                );
                push_sse_event(
                    &mut out,
                    "content_block_stop",
                    &json!({ "type": "content_block_stop", "index": idx }),
                );
            }
            "tool_use"
        }
    };

    push_sse_event(
        &mut out,
        "message_delta",
        &json!({
            "type": "message_delta",
            "delta": {
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null,
            },
            "usage": {
                "output_tokens": resp.usage.output_tokens,
            }
        }),
    );
    push_sse_event(&mut out, "message_stop", &json!({ "type": "message_stop" }));
    out
}

fn extract_anthropic_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| {
                if b.get("type").and_then(Value::as_str) == Some("text") {
                    b.get("text").and_then(Value::as_str)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn runtime_error_response(err: RuntimeError) -> Response {
    let (status, error_type) = match &err {
        RuntimeError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request_error"),
        RuntimeError::VatNotFound(_) | RuntimeError::SnapshotNotFound(_) => {
            (StatusCode::NOT_FOUND, "not_found_error")
        }
        RuntimeError::InvalidState(_, _) => (StatusCode::CONFLICT, "invalid_request_error"),
        RuntimeError::TurnTimeout(_) => (StatusCode::GATEWAY_TIMEOUT, "timeout_error"),
        RuntimeError::CapacityExceeded(_) => (StatusCode::SERVICE_UNAVAILABLE, "overloaded_error"),
        RuntimeError::GuestExited { .. } | RuntimeError::Oracle(_) | RuntimeError::Io(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "api_error")
        }
    };
    anthropic_error_response(status, error_type, err.to_string())
}

fn anthropic_error_response(status: StatusCode, error_type: &str, message: String) -> Response {
    (
        status,
        Json(json!({
            "type": "error",
            "error": {
                "type": error_type,
                "message": message,
            }
        })),
    )
        .into_response()
}
