use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vat_core::clock::now_unix_ms;
use vat_core::egress::EgressStats;
use vat_core::fs_layout::ToolSpec;
use vat_core::prefix::{Message, Role, ToolCallSummary};
use vat_core::runtime::{ChatRequest, FinishReason, RuntimeError, RuntimeOverview, VatManager};

const OBSERVATORY_HTML: &str = include_str!("ui.html");
static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<VatManager>,
}

pub fn build_app(manager: Arc<VatManager>) -> Router {
    let state = AppState { manager };
    Router::new()
        .route("/", get(index_ui))
        .route("/healthz", get(healthz))
        .route("/v1/vats", get(list_vats))
        .route("/v1/messages", post(anthropic_messages))
        .with_state(state)
}

async fn index_ui() -> Html<&'static str> {
    Html(OBSERVATORY_HTML)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    isolation_mode: String,
    active_vats: usize,
    pending_oracle_calls: usize,
    egress: Option<EgressStats>,
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    let overview = state.manager.overview().await;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        isolation_mode: overview.isolation_mode,
        active_vats: overview.active_vats,
        pending_oracle_calls: overview.pending_oracle_calls,
        egress: overview.egress,
    })
}

async fn list_vats(State(state): State<AppState>) -> Json<RuntimeOverview> {
    Json(state.manager.overview().await)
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
    Json(req): Json<AnthropicRequest>,
) -> Response {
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
                "id": format!("msg_vat_{ts}_{seq}"),
                "type": "message",
                "role": "assistant",
                "model": resp.model,
                "content": content_blocks,
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null,
            });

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
            (StatusCode::OK, headers, Json(body)).into_response()
        }
        Err(err) => runtime_error_response(err),
    }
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
