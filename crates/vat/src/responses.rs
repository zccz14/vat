//! Native OpenAI Responses API (`POST /v1/responses`) frontend for Vat.
//!
//! Translates standard OpenAI Responses requests (string or structured `input`
//! items including `message`, `function_call`, and `function_call_output`,
//! `instructions`, `tools`, and `stream`) into stateless `ChatRequest` turns
//! executed by `VatManager`, and formats both JSON and SSE responses with
//! OpenAI-native `output`, `output_text`, and `usage` details.

use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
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
    AppState, REQ_SEQ, check_browser_origin_and_host, extract_gateway_api_key, push_sse_event,
    vat_response_headers,
};

#[derive(Debug, Deserialize)]
pub(crate) struct OpenAiResponsesRequest {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    instructions: Option<String>,
    input: Value,
    #[serde(default)]
    tools: Vec<Value>,
    #[serde(default)]
    stream: bool,
}

#[syntropy::track]
pub(crate) async fn openai_responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenAiResponsesRequest>,
) -> Response {
    if let Err(resp) = check_openai_gateway_auth(&state, &headers) {
        return resp;
    }

    let wants_stream = req.stream;
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            state
                .manager
                .format_exposed_model(state.manager.default_model_for(GuestKind::Codex))
        });

    let (system_prompt, messages) =
        match parse_responses_input(req.instructions.as_deref(), &req.input) {
            Ok(parsed) => parsed,
            Err(msg) => {
                return openai_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_error",
                    Some("input"),
                    None,
                    msg,
                );
            }
        };

    let (tools, normalized_tools_json) = match parse_responses_tools(&req.tools) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return openai_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                Some("tools"),
                None,
                msg,
            );
        }
    };

    let chat_req = ChatRequest {
        required_guest: GuestKind::Codex,
        model,
        system_prompt,
        tools,
        messages,
    };

    match state.manager.execute(chat_req).await {
        Ok(resp) => {
            let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts_ms = now_unix_ms();
            let created_at = ts_ms / 1000;
            let resp_id = format!("resp_vat_{ts_ms}_{seq}");
            let mut resp_headers = vat_response_headers(&resp);

            if wants_stream {
                let sse_body = render_responses_sse(
                    &resp_id,
                    created_at,
                    req.instructions.as_deref(),
                    &normalized_tools_json,
                    &resp,
                );
                resp_headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream; charset=utf-8"),
                );
                resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                return (StatusCode::OK, resp_headers, sse_body).into_response();
            }

            let body = build_response_object(
                &resp_id,
                created_at,
                "completed",
                req.instructions.as_deref(),
                &normalized_tools_json,
                &resp,
                true,
            );
            (StatusCode::OK, resp_headers, Json(body)).into_response()
        }
        Err(err) => openai_runtime_error_response(err),
    }
}

#[syntropy::guardrail(reason = "OpenAI Responses gateway authentication gate")]
fn check_openai_gateway_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if let Err(msg) = check_browser_origin_and_host(state, headers) {
        return Err(openai_error_response(
            StatusCode::FORBIDDEN,
            "permission_error",
            None,
            Some("origin_or_host_forbidden"),
            msg.to_string(),
        ));
    }
    if extract_gateway_api_key(state, headers) {
        Ok(())
    } else {
        Err(openai_error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            None,
            Some("invalid_api_key"),
            "invalid or missing Authorization Bearer token / x-api-key".to_string(),
        ))
    }
}

fn parse_responses_input(
    instructions: Option<&str>,
    input: &Value,
) -> Result<(String, Vec<Message>), String> {
    let mut system_parts = Vec::new();
    if let Some(inst) = instructions.map(str::trim).filter(|s| !s.is_empty()) {
        system_parts.push(inst.to_string());
    }

    let mut messages: Vec<Message> = Vec::new();
    match input {
        Value::String(s) => {
            if s.is_empty() {
                return Err("input string must not be empty".to_string());
            }
            messages.push(Message::text(Role::User, s.clone()));
        }
        Value::Array(items) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    messages.push(Message::text(Role::User, text.to_string()));
                    continue;
                }
                let item_type = item.get("type").and_then(Value::as_str);
                match item_type {
                    Some("function_call") => {
                        let id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if name.is_empty() {
                            return Err("function_call item missing non-empty `name`".to_string());
                        }
                        let arguments = match item.get("arguments") {
                            Some(Value::String(s)) => s.clone(),
                            Some(v) => v.to_string(),
                            None => "{}".to_string(),
                        };
                        let tc = ToolCallSummary {
                            id,
                            name,
                            arguments,
                        };
                        if let Some(last) = messages.last_mut()
                            && last.role == Role::Assistant
                            && last.tool_call_id.is_none()
                        {
                            last.tool_calls.push(tc);
                        } else {
                            messages.push(Message {
                                role: Role::Assistant,
                                content: String::new(),
                                tool_call_id: None,
                                tool_calls: vec![tc],
                            });
                        }
                    }
                    Some("function_call_output") => {
                        let call_id = item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if call_id.is_empty() {
                            return Err(
                                "function_call_output item missing non-empty `call_id`".to_string()
                            );
                        }
                        let out = item
                            .get("output")
                            .map(extract_responses_text)
                            .unwrap_or_default();
                        messages.push(Message::tool_result(call_id, out));
                    }
                    Some("reasoning") => {
                        // Reasoning items echoed back from prior responses are non-conversational.
                    }
                    Some("message") | None => {
                        let Some(role) = item.get("role").and_then(Value::as_str) else {
                            return Err(
                                "input item must specify `type` or message `role`".to_string()
                            );
                        };
                        let content = item
                            .get("content")
                            .map(extract_responses_text)
                            .unwrap_or_default();
                        match role {
                            "system" | "developer" => {
                                if !content.trim().is_empty() {
                                    system_parts.push(content);
                                }
                            }
                            "user" => messages.push(Message::text(Role::User, content)),
                            "assistant" => messages.push(Message::text(Role::Assistant, content)),
                            other => {
                                return Err(format!("unsupported input message role: {other}"));
                            }
                        }
                    }
                    Some(other) => {
                        return Err(format!("unsupported input item type: {other}"));
                    }
                }
            }
        }
        _ => {
            return Err("`input` must be a string or an array of input items".to_string());
        }
    }

    if messages.is_empty() {
        return Err("`input` must contain at least one conversational or tool item".to_string());
    }

    Ok((system_parts.join("\n\n"), messages))
}

fn parse_responses_tools(raw_tools: &[Value]) -> Result<(Vec<ToolSpec>, Vec<Value>), String> {
    let mut specs = Vec::new();
    let mut normalized = Vec::new();

    for tool in raw_tools {
        let tool_type = tool
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("function");
        if tool_type != "function" {
            return Err(format!(
                "unsupported tool type `{tool_type}`; only `function` tools are supported"
            ));
        }

        // Accept standard Responses flat shape `{type, name, description, parameters}`
        // as well as Chat Completions nested shape `{type, function: {...}}`.
        let inner = tool.get("function").unwrap_or(tool);
        let name = inner
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "function tool missing non-empty `name`".to_string())?
            .to_string();
        let description = inner
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let parameters = inner
            .get("parameters")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));

        normalized.push(json!({
            "type": "function",
            "name": name,
            "description": description,
            "parameters": parameters,
            "strict": inner.get("strict").and_then(Value::as_bool).unwrap_or(false),
        }));
        specs.push(ToolSpec {
            name,
            description,
            input_schema: parameters,
        });
    }

    Ok((specs, normalized))
}

fn extract_responses_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p {
                Value::String(s) => Some(s.as_str()),
                Value::Object(_) => match p.get("type").and_then(Value::as_str) {
                    Some("input_text" | "output_text" | "text") | None => {
                        p.get("text").and_then(Value::as_str)
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn responses_usage_to_json(usage: &TokenUsage) -> Value {
    json!({
        "input_tokens": usage.input_tokens,
        "input_tokens_details": {
            "cached_tokens": usage.cache_read_input_tokens,
        },
        "output_tokens": usage.output_tokens,
        "output_tokens_details": {
            "reasoning_tokens": usage.reasoning_output_tokens,
        },
        "total_tokens": usage.input_tokens.saturating_add(usage.output_tokens),
    })
}

fn build_output_items(resp_id: &str, resp: &ChatResponse) -> (Vec<Value>, String) {
    match resp.finish_reason {
        FinishReason::Stop => {
            let msg_id = format!("msg_{resp_id}");
            let item = json!({
                "id": msg_id,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{
                    "type": "output_text",
                    "text": resp.content,
                    "annotations": [],
                }],
            });
            (vec![item], resp.content.clone())
        }
        FinishReason::ToolCalls => {
            let items = resp
                .tool_calls
                .iter()
                .enumerate()
                .map(|(idx, tc)| {
                    json!({
                        "id": format!("fc_{resp_id}_{idx}"),
                        "type": "function_call",
                        "status": "completed",
                        "call_id": tc.id,
                        "name": tc.name,
                        "arguments": tc.arguments,
                    })
                })
                .collect();
            (items, String::new())
        }
    }
}

fn build_response_object(
    resp_id: &str,
    created_at: i64,
    status: &str,
    instructions: Option<&str>,
    tools_json: &[Value],
    resp: &ChatResponse,
    include_final_output: bool,
) -> Value {
    let (output, output_text, usage) = if include_final_output {
        let (items, text) = build_output_items(resp_id, resp);
        (items, text, responses_usage_to_json(&resp.usage))
    } else {
        (Vec::new(), String::new(), Value::Null)
    };

    let inst_value = instructions
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);

    json!({
        "id": resp_id,
        "object": "response",
        "created_at": created_at,
        "status": status,
        "error": Value::Null,
        "incomplete_details": Value::Null,
        "instructions": inst_value,
        "model": resp.model,
        "output": output,
        "output_text": output_text,
        "parallel_tool_calls": true,
        "tool_choice": "auto",
        "tools": tools_json,
        "usage": usage,
        "metadata": {
            "vat_id": resp.vat_id,
            "vat_route": resp.route.as_str(),
            "vat_session_id": resp.session_id,
        },
    })
}

fn render_responses_sse(
    resp_id: &str,
    created_at: i64,
    instructions: Option<&str>,
    tools_json: &[Value],
    resp: &ChatResponse,
) -> String {
    let mut out = String::new();
    let mut seq = 0u64;
    let mut emit = |event: &str, mut payload: Value| {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("type".to_string(), json!(event));
            obj.insert("sequence_number".to_string(), json!(seq));
        }
        seq += 1;
        push_sse_event(&mut out, event, &payload);
    };

    let in_progress = build_response_object(
        resp_id,
        created_at,
        "in_progress",
        instructions,
        tools_json,
        resp,
        false,
    );
    emit("response.created", json!({ "response": in_progress }));
    emit("response.in_progress", json!({ "response": in_progress }));

    match resp.finish_reason {
        FinishReason::Stop => {
            let msg_id = format!("msg_{resp_id}");
            emit(
                "response.output_item.added",
                json!({
                    "output_index": 0,
                    "item": {
                        "id": msg_id,
                        "type": "message",
                        "status": "in_progress",
                        "role": "assistant",
                        "content": [],
                    },
                }),
            );
            emit(
                "response.content_part.added",
                json!({
                    "item_id": msg_id,
                    "output_index": 0,
                    "content_index": 0,
                    "part": {
                        "type": "output_text",
                        "text": "",
                        "annotations": [],
                    },
                }),
            );
            if !resp.content.is_empty() {
                emit(
                    "response.output_text.delta",
                    json!({
                        "item_id": msg_id,
                        "output_index": 0,
                        "content_index": 0,
                        "delta": resp.content,
                    }),
                );
            }
            emit(
                "response.output_text.done",
                json!({
                    "item_id": msg_id,
                    "output_index": 0,
                    "content_index": 0,
                    "text": resp.content,
                }),
            );
            emit(
                "response.content_part.done",
                json!({
                    "item_id": msg_id,
                    "output_index": 0,
                    "content_index": 0,
                    "part": {
                        "type": "output_text",
                        "text": resp.content,
                        "annotations": [],
                    },
                }),
            );
            emit(
                "response.output_item.done",
                json!({
                    "output_index": 0,
                    "item": {
                        "id": msg_id,
                        "type": "message",
                        "status": "completed",
                        "role": "assistant",
                        "content": [{
                            "type": "output_text",
                            "text": resp.content,
                            "annotations": [],
                        }],
                    },
                }),
            );
        }
        FinishReason::ToolCalls => {
            for (idx, tc) in resp.tool_calls.iter().enumerate() {
                let fc_id = format!("fc_{resp_id}_{idx}");
                emit(
                    "response.output_item.added",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": fc_id,
                            "type": "function_call",
                            "status": "in_progress",
                            "call_id": tc.id,
                            "name": tc.name,
                            "arguments": "",
                        },
                    }),
                );
                if !tc.arguments.is_empty() {
                    emit(
                        "response.function_call_arguments.delta",
                        json!({
                            "item_id": fc_id,
                            "output_index": idx,
                            "delta": tc.arguments,
                        }),
                    );
                }
                emit(
                    "response.function_call_arguments.done",
                    json!({
                        "item_id": fc_id,
                        "output_index": idx,
                        "arguments": tc.arguments,
                    }),
                );
                emit(
                    "response.output_item.done",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": fc_id,
                            "type": "function_call",
                            "status": "completed",
                            "call_id": tc.id,
                            "name": tc.name,
                            "arguments": tc.arguments,
                        },
                    }),
                );
            }
        }
    }

    let completed = build_response_object(
        resp_id,
        created_at,
        "completed",
        instructions,
        tools_json,
        resp,
        true,
    );
    emit("response.completed", json!({ "response": completed }));
    out
}

fn openai_runtime_error_response(err: RuntimeError) -> Response {
    let (status, error_type, code) = match &err {
        RuntimeError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request_error", None),
        RuntimeError::VatNotFound(_) | RuntimeError::SnapshotNotFound(_) => {
            (StatusCode::NOT_FOUND, "not_found_error", Some("not_found"))
        }
        RuntimeError::InvalidState(_, _) => (
            StatusCode::CONFLICT,
            "invalid_request_error",
            Some("conflict"),
        ),
        RuntimeError::TurnTimeout(_) => {
            (StatusCode::GATEWAY_TIMEOUT, "server_error", Some("timeout"))
        }
        RuntimeError::CapacityExceeded(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            Some("overloaded"),
        ),
        RuntimeError::ConfigDb(vat_core::config_db::ConfigDbError::InvalidInput(_)) => (
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            Some("invalid_request"),
        ),
        RuntimeError::ConfigDb(vat_core::config_db::ConfigDbError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "not_found_error", Some("not_found"))
        }
        RuntimeError::GuestExited { .. }
        | RuntimeError::Oracle(_)
        | RuntimeError::Io(_)
        | RuntimeError::ConfigDb(_) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    openai_error_response(status, error_type, None, code, err.to_string())
}

fn openai_error_response(
    status: StatusCode,
    error_type: &str,
    param: Option<&str>,
    code: Option<&str>,
    message: String,
) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "message": message,
                "type": error_type,
                "param": param,
                "code": code,
            }
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vat_core::runtime::RouteKind;

    #[test]
    fn parses_string_and_structured_tool_roundtrip_input() {
        let (sys, msgs) = parse_responses_input(Some("Be concise."), &json!("Hello")).unwrap();
        assert_eq!(sys, "Be concise.");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].role, Role::User);
        assert_eq!(msgs[0].content, "Hello");

        let structured = json!([
            {"type": "message", "role": "developer", "content": "Follow JSON."},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Weather?"}]},
            {"type": "reasoning", "id": "rs_1", "summary": []},
            {"type": "function_call", "call_id": "call_1", "name": "get_weather", "arguments": "{\"city\":\"NYC\"}"},
            {"type": "function_call", "call_id": "call_2", "name": "get_time", "arguments": "{\"tz\":\"UTC\"}"},
            {"type": "function_call_output", "call_id": "call_1", "output": "{\"temp\":22}"},
            {"type": "function_call_output", "call_id": "call_2", "output": "12:00"}
        ]);
        let (sys2, msgs2) = parse_responses_input(Some("Top rule."), &structured).unwrap();
        assert_eq!(sys2, "Top rule.\n\nFollow JSON.");
        assert_eq!(msgs2.len(), 4);
        assert_eq!(msgs2[0].role, Role::User);
        assert_eq!(msgs2[1].role, Role::Assistant);
        assert_eq!(msgs2[1].tool_calls.len(), 2);
        assert_eq!(msgs2[1].tool_calls[0].id, "call_1");
        assert_eq!(msgs2[1].tool_calls[1].name, "get_time");
        assert_eq!(msgs2[2].role, Role::Tool);
        assert_eq!(msgs2[2].tool_call_id.as_deref(), Some("call_1"));
        assert_eq!(msgs2[3].tool_call_id.as_deref(), Some("call_2"));
    }

    #[test]
    fn parses_flat_and_nested_function_tools() {
        let raw = vec![
            json!({
                "type": "function",
                "name": "calc",
                "description": "Compute",
                "parameters": {"type": "object", "properties": {"expr": {"type": "string"}}}
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "lookup",
                    "description": "Search",
                    "parameters": {"type": "object"}
                }
            }),
        ];
        let (specs, norm) = parse_responses_tools(&raw).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "calc");
        assert_eq!(specs[1].name, "lookup");
        assert_eq!(norm[1]["name"], "lookup");
    }

    #[test]
    fn builds_json_and_sse_for_text_and_tool_calls() {
        let usage = TokenUsage {
            input_tokens: 1200,
            output_tokens: 80,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 900,
            reasoning_output_tokens: 35,
        };
        let text_resp = ChatResponse {
            vat_id: "vat-1".into(),
            profile_id: "default".into(),
            guest_kind: "codex".into(),
            session_id: "sess-1".into(),
            route: RouteKind::ColdReplay,
            model: "gpt-6.3-astra".into(),
            finish_reason: FinishReason::Stop,
            content: "OK_RESPONSES".into(),
            tool_calls: vec![],
            usage: usage.clone(),
        };
        let body = build_response_object(
            "resp_vat_1",
            1_700_000_000,
            "completed",
            Some("Be short"),
            &[],
            &text_resp,
            true,
        );
        assert_eq!(body["object"], "response");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["output_text"], "OK_RESPONSES");
        assert_eq!(body["output"][0]["type"], "message");
        assert_eq!(body["usage"]["input_tokens"], 1200);
        assert_eq!(body["usage"]["input_tokens_details"]["cached_tokens"], 900);
        assert_eq!(body["usage"]["output_tokens"], 80);
        assert_eq!(
            body["usage"]["output_tokens_details"]["reasoning_tokens"],
            35
        );
        assert_eq!(body["usage"]["total_tokens"], 1280);

        let sse = render_responses_sse("resp_vat_1", 1_700_000_000, None, &[], &text_resp);
        assert!(sse.contains("event: response.created\n"));
        assert!(sse.contains("event: response.output_text.delta\n"));
        assert!(sse.contains("\"delta\":\"OK_RESPONSES\""));
        assert!(sse.contains("event: response.completed\n"));

        let tool_resp = ChatResponse {
            finish_reason: FinishReason::ToolCalls,
            content: String::new(),
            tool_calls: vec![ToolCallSummary {
                id: "call_abc".into(),
                name: "get_weather".into(),
                arguments: "{\"city\":\"Tokyo\"}".into(),
            }],
            ..text_resp
        };
        let tool_sse = render_responses_sse("resp_vat_2", 1_700_000_000, None, &[], &tool_resp);
        assert!(tool_sse.contains("event: response.function_call_arguments.delta\n"));
        assert!(tool_sse.contains("\"call_id\":\"call_abc\""));
        assert!(tool_sse.contains("event: response.completed\n"));
    }
}
