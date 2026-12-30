use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vat_core::auth::{AuthStatus, AuthUpdate};
use vat_core::clock::now_unix_ms;
use vat_core::config_db::{ConfigDbError, GuestProfileInput};
use vat_core::egress::EgressStats;
use vat_core::fs_layout::ToolSpec;
use vat_core::oauth::{
    DeviceAuthStartRequest, DeviceAuthState, OAuthCallbackRequest, OAuthStartRequest,
};
use vat_core::prefix::{Message, Role, ToolCallSummary};
use vat_core::runtime::{ChatRequest, ChatResponse, FinishReason, RuntimeError, VatManager};
use vat_core::transcript::TokenUsage;

const CONTROL_PANEL_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/panel.html"));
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
        .route("/v1/monitor", get(get_monitor))
        .route("/v1/monitor/events", delete(clear_monitor_events))
        .route("/v1/profiles", get(list_profiles).post(create_profile))
        .route(
            "/v1/profiles/{id}",
            get(get_profile).put(update_profile).delete(delete_profile),
        )
        .route(
            "/v1/profiles/{id}/auth",
            get(get_profile_auth)
                .put(update_profile_auth)
                .delete(clear_profile_auth),
        )
        .route(
            "/v1/profiles/{id}/auth/oauth/callback",
            post(complete_profile_oauth_callback),
        )
        .route("/v1/meta", get(list_meta))
        .route("/v1/meta/{key}", put(set_meta).delete(delete_meta))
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
    Html(CONTROL_PANEL_HTML)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    db_path: String,
    profiles_count: usize,
    enabled_profiles_count: usize,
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
    let profiles_count = overview.profiles.len();
    let enabled_profiles_count = overview
        .profiles
        .iter()
        .filter(|p| p.profile.enabled)
        .count();
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        db_path: overview.db_path,
        profiles_count,
        enabled_profiles_count,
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
    let created = now_unix_ms() / 1000;
    let data: Vec<Value> = state
        .manager
        .list_all_exposed_models()
        .into_iter()
        .map(|entry| {
            let explicit_id = format!("{}/{}", entry.profile_id, entry.id);
            json!({
                "id": entry.id,
                "explicit_id": explicit_id,
                "object": "model",
                "created": created,
                "owned_by": "vat",
                "upstream_model": entry.upstream_model,
                "guest_kind": entry.guest_kind.as_str(),
                "profile_id": entry.profile_id,
                "is_default": entry.is_default,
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

async fn get_monitor(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.monitor_snapshot().await).into_response()
}

async fn clear_monitor_events(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let cleared = state.manager.clear_monitor_events();
    Json(json!({ "cleared": cleared })).into_response()
}

// ---------------------------------------------------------------------------
// Multi-Guest Profile & SQLite Control Plane (/v1/profiles, /v1/meta)
// ---------------------------------------------------------------------------

async fn list_profiles(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.list_profiles() {
        Ok(profiles) => Json(json!({
            "db_path": state.manager.db().path().display().to_string(),
            "profiles": profiles,
        }))
        .into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn get_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.get_profile_view(&id) {
        Ok(Some(view)) => Json(view).into_response(),
        Ok(None) => config_db_error_response(ConfigDbError::NotFound(id)),
        Err(err) => config_db_error_response(err),
    }
}

async fn create_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<GuestProfileInput>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.upsert_profile(input).await {
        Ok(view) => (StatusCode::CREATED, Json(view)).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn update_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut input): Json<GuestProfileInput>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    input.id = id;
    match state.manager.upsert_profile(input).await {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn delete_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.delete_profile(&id).await {
        Ok(true) => Json(json!({ "deleted": true, "id": id })).into_response(),
        Ok(false) => config_db_error_response(ConfigDbError::NotFound(id)),
        Err(err) => config_db_error_response(err),
    }
}

async fn get_profile_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.get_profile_auth_status(&id) {
        Ok(status) => Json(status).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn update_profile_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<AuthUpdate>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let _guard = state.manager.auth().lock_refresh().await;
    match state.manager.update_profile_auth(&id, req) {
        Ok(status) => Json(status).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn clear_profile_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    let _guard = state.manager.auth().lock_refresh().await;
    match state.manager.clear_profile_auth(&id) {
        Ok(status) => Json(status).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn complete_profile_oauth_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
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
        Ok(_) => {
            if let Err(err) = state.manager.sync_legacy_auth_to_profile(Some(&id)) {
                return config_db_error_response(err);
            }
            match state.manager.get_profile_auth_status(&id) {
                Ok(status) => Json(status).into_response(),
                Err(err) => config_db_error_response(err),
            }
        }
        Err(msg) => anthropic_error_response(StatusCode::BAD_REQUEST, "invalid_request_error", msg),
    }
}

#[derive(Debug, Deserialize)]
struct MetaValueRequest {
    value: String,
}

async fn list_meta(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.db().list_meta() {
        Ok(entries) => Json(json!({
            "db_path": state.manager.db().path().display().to_string(),
            "entries": entries,
        }))
        .into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn set_meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(req): Json<MetaValueRequest>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.db().set_meta(&key, &req.value) {
        Ok(()) => Json(json!({ "key": key, "value": req.value })).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn delete_meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.db().delete_meta(&key) {
        Ok(deleted) => Json(json!({ "deleted": deleted, "key": key })).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

// ---------------------------------------------------------------------------
// Default-Profile Auth & OAuth Management (/v1/auth)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct ProfileQuery {
    #[serde(default)]
    profile_id: Option<String>,
}

async fn get_auth(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    if let Some(default_profile) = state.manager.default_profile()
        && let Ok(status) = state.manager.get_profile_auth_status(&default_profile.id)
    {
        return Json(status).into_response();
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
    if let Some(default_profile) = state.manager.default_profile() {
        return match state.manager.update_profile_auth(&default_profile.id, req) {
            Ok(status) => Json(status).into_response(),
            Err(err) => config_db_error_response(err),
        };
    }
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
    if let Some(default_profile) = state.manager.default_profile() {
        return match state.manager.clear_profile_auth(&default_profile.id) {
            Ok(status) => Json(status).into_response(),
            Err(err) => config_db_error_response(err),
        };
    }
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
    Query(query): Query<ProfileQuery>,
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
        Ok(status) => {
            let _ = state
                .manager
                .sync_legacy_auth_to_profile(query.profile_id.as_deref());
            Json(status).into_response()
        }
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
    Query(query): Query<ProfileQuery>,
) -> Response {
    if let Err(resp) = check_gateway_auth(&state, &headers) {
        return resp;
    }
    match state.manager.oauth().device_auth_status(&session_id) {
        Some(status) => {
            if status.status == DeviceAuthState::Completed {
                let _ = state
                    .manager
                    .sync_legacy_auth_to_profile(query.profile_id.as_deref());
            }
            Json(status).into_response()
        }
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
    #[serde(default)]
    model: Option<String>,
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
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            state
                .manager
                .format_exposed_model(state.manager.default_model())
        });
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
        model,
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
    if let Ok(v) = HeaderValue::from_str(&resp.profile_id) {
        headers.insert("x-vat-profile-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(resp.guest_kind.as_str()) {
        headers.insert("x-vat-guest-kind", v);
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

fn config_db_error_response(err: ConfigDbError) -> Response {
    let (status, error_type) = match &err {
        ConfigDbError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request_error"),
        ConfigDbError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found_error"),
        ConfigDbError::Sqlite(_) | ConfigDbError::Io(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "api_error")
        }
    };
    anthropic_error_response(status, error_type, err.to_string())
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
        RuntimeError::ConfigDb(ConfigDbError::InvalidInput(_)) => {
            (StatusCode::BAD_REQUEST, "invalid_request_error")
        }
        RuntimeError::ConfigDb(ConfigDbError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "not_found_error")
        }
        RuntimeError::GuestExited { .. }
        | RuntimeError::Oracle(_)
        | RuntimeError::Io(_)
        | RuntimeError::ConfigDb(_) => (StatusCode::INTERNAL_SERVER_ERROR, "api_error"),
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    use vat_core::runtime::VatConfig;

    use super::*;

    async fn read_json(resp: Response) -> Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn profiles_auth_meta_and_models_control_plane_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "vat-api-control-plane-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let mut cfg = VatConfig::new(dir.clone(), PathBuf::from("vat-oracle"), "claude");
        cfg.enable_egress_proxy = false;
        cfg.enable_otel = false;
        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app(manager);

        // Initial seeded profile shows up in /healthz and /v1/profiles
        let health = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/healthz")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(health["status"], "ok");
        assert_eq!(health["profiles_count"], 1);
        assert_eq!(health["enabled_profiles_count"], 1);
        assert!(
            health["db_path"]
                .as_str()
                .unwrap()
                .ends_with("default.sqlite3")
        );

        // Create a Codex profile and an Antigravity profile
        let create_codex = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "codex-main",
                            "label": "Codex Main",
                            "guest_kind": "codex",
                            "enabled": true,
                            "is_default": false,
                            "model_patterns": ["gpt-*", "o3*"],
                            "exposed_models": ["gpt-6.3-astra"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_codex.status(), StatusCode::CREATED);
        let codex_view = read_json(create_codex).await;
        assert_eq!(codex_view["id"], "codex-main");
        assert_eq!(codex_view["guest_kind"], "codex");

        // Update profile auth in SQLite
        let put_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/profiles/codex-main/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "api_key",
                            "secret": "sk-test-codex-12345678",
                            "label": "Codex Key"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_auth.status(), StatusCode::OK);
        let auth_body = read_json(put_auth).await;
        assert_eq!(auth_body["configured"], true);
        assert_eq!(auth_body["mode"], "api_key");

        // /v1/models lists models from both profiles with profile_id and explicit_id
        let models = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/models")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        let data = models["data"].as_array().unwrap();
        assert!(
            data.iter()
                .any(|m| m["profile_id"] == "claude" && m["guest_kind"] == "claude")
        );
        assert!(data.iter().any(|m| {
            m["profile_id"] == "codex-main"
                && m["guest_kind"] == "codex"
                && m["explicit_id"] == "codex-main/gpt-6.3-astra-vat"
        }));

        // /v1/meta CRUD
        let put_meta = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/meta/ui.cluster_name")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"value": "macmini-lab"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_meta.status(), StatusCode::OK);

        let meta_list = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/meta")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(meta_list["entries"]["ui.cluster_name"], "macmini-lab");

        // Delete codex-main succeeds; deleting last remaining profile fails 400
        let del_codex = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/profiles/codex-main")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_codex.status(), StatusCode::OK);

        let del_last = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/profiles/claude")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_last.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
