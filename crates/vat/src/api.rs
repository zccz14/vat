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
use vat_core::config_db::{
    ConfigDbError, EgressProxyInput, EgressProxyUpdateInput, GuestProfileInput,
};
use vat_core::egress::EgressStats;
use vat_core::fs_layout::{GuestKind, ToolSpec};
use vat_core::oauth::{
    DeviceAuthStartRequest, DeviceAuthState, OAuthCallbackRequest, OAuthStartRequest,
};
use vat_core::prefix::{Message, Role, ToolCallSummary};
use vat_core::runtime::{ChatRequest, ChatResponse, FinishReason, RuntimeError, VatManager};
use vat_core::transcript::TokenUsage;

const CONTROL_PANEL_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/panel.html"));
pub(crate) static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Default)]
pub struct GatewayAuthConfig {
    pub api_key: Option<String>,
    pub admin_key: Option<String>,
    pub enforce_loopback_host: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<VatManager>,
    pub api_key: Option<String>,
    pub admin_key: Option<String>,
    pub enforce_loopback_host: bool,
}

pub fn build_app(manager: Arc<VatManager>) -> Router {
    build_app_with_auth(manager, GatewayAuthConfig::default())
}

pub fn build_app_with_api_key(manager: Arc<VatManager>, api_key: Option<String>) -> Router {
    build_app_with_auth(
        manager,
        GatewayAuthConfig {
            api_key,
            admin_key: None,
            enforce_loopback_host: true,
        },
    )
}

pub fn build_app_with_auth(manager: Arc<VatManager>, auth: GatewayAuthConfig) -> Router {
    let api_key = auth
        .api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let admin_key = auth
        .admin_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let state = AppState {
        manager,
        api_key,
        admin_key,
        enforce_loopback_host: auth.enforce_loopback_host,
    };
    Router::new()
        .route("/", get(index_ui))
        .route("/healthz", get(healthz))
        .route("/v1/vats", get(list_vats))
        .route("/v1/models", get(list_models))
        .route("/v1/telemetry", get(get_telemetry))
        .route(
            "/v1/syntropy",
            get(crate::syntropy_api::get_syntropy_report),
        )
        .route("/v1/monitor", get(get_monitor))
        .route("/v1/monitor/events", delete(clear_monitor_events))
        .route(
            "/v1/egress-proxies",
            get(list_egress_proxies).post(create_egress_proxy),
        )
        .route("/v1/egress-proxies/probe", post(probe_egress_proxy_url))
        .route(
            "/v1/egress-proxies/topology",
            get(get_egress_proxy_topology),
        )
        .route(
            "/v1/egress-proxies/topology/refresh",
            post(refresh_egress_proxy_topology),
        )
        .route(
            "/v1/egress-proxies/{id}",
            get(get_egress_proxy)
                .put(update_egress_proxy)
                .delete(delete_egress_proxy),
        )
        .route("/v1/egress-proxies/{id}/probe", post(probe_egress_proxy))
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
        .route(
            "/v1/profiles/{id}/auth/device/start",
            post(start_profile_device_login),
        )
        .route(
            "/v1/profiles/{id}/identity/rotate",
            post(rotate_profile_identity),
        )
        .route(
            "/v1/profiles/{id}/egress/preflight",
            post(run_profile_egress_preflight),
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
        .route("/v1beta/models", get(crate::gemini::gemini_list_models))
        .route(
            "/v1beta/models/{*model_action}",
            post(crate::gemini::gemini_generate_content),
        )
        .with_state(state)
}

fn extract_presented_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-admin-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| {
                    raw.strip_prefix("Bearer ")
                        .or_else(|| raw.strip_prefix("bearer "))
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn parse_host_and_port(host: &str) -> Option<(String, Option<u16>)> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if ip.is_empty() {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        return Some((format!("[{}]", ip.to_ascii_lowercase()), port));
    }
    if let Some((name, port_str)) = trimmed.rsplit_once(':') {
        if name.is_empty() || name.contains(':') {
            return None;
        }
        let p = port_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        return Some((name.to_ascii_lowercase(), Some(p)));
    }
    Some((trimmed.to_ascii_lowercase(), None))
}

fn is_loopback_name(name: &str) -> bool {
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

fn is_loopback_host_header(host: &str) -> bool {
    parse_host_and_port(host).is_some_and(|(name, _)| is_loopback_name(&name))
}

fn extract_origin_host_and_port(origin: &str) -> Option<(String, u16)> {
    let trimmed = origin.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else {
        let r = trimmed.strip_prefix("https://")?;
        (443u16, r)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (name, port) = parse_host_and_port(authority)?;
    Some((name, port.unwrap_or(default_port)))
}

#[syntropy::guardrail(reason = "browser CSRF Origin and Host header protection")]
pub(crate) fn check_browser_origin_and_host(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), &'static str> {
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Defend loopback listeners against DNS rebinding (`Host: evil.rebind.io:8787` or `[::1]evil`).
    if state.enforce_loopback_host
        && let Some(host) = host_hdr
        && !is_loopback_host_header(host)
    {
        return Err("rejected non-loopback Host header (DNS rebinding protection)");
    }

    // Defend browser-accessible endpoints against cross-origin & cross-port loopback CSRF.
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some((origin_name, origin_port)) = extract_origin_host_and_port(origin) else {
            return Err("rejected malformed Origin header");
        };
        let Some((host_name, host_port_opt)) = host_hdr.and_then(parse_host_and_port) else {
            return Err("rejected Origin header without valid Host header");
        };
        let host_port = host_port_opt.unwrap_or(80);
        let same_host_and_port = origin_name == host_name && origin_port == host_port;
        let same_loopback_port = is_loopback_name(&origin_name)
            && is_loopback_name(&host_name)
            && origin_port == host_port;
        if !same_host_and_port && !same_loopback_port {
            return Err("rejected cross-origin request");
        }
    }
    Ok(())
}

pub(crate) fn verify_gateway_key_str(state: &AppState, provided: &str) -> bool {
    let matches_api = state
        .api_key
        .as_deref()
        .is_some_and(|expected| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
    let matches_admin = state
        .admin_key
        .as_deref()
        .is_some_and(|expected| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
    matches_api || matches_admin
}

pub(crate) fn extract_gateway_api_key(state: &AppState, headers: &HeaderMap) -> bool {
    if state.api_key.is_none() && state.admin_key.is_none() {
        return true;
    }
    let Some(provided) = extract_presented_key(headers) else {
        return false;
    };
    verify_gateway_key_str(state, provided)
}

#[syntropy::guardrail(reason = "admin endpoint authentication gate")]
fn check_admin_key_only(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str)> {
    if state.admin_key.is_none() && state.api_key.is_none() {
        return Ok(());
    }
    let Some(provided) = extract_presented_key(headers) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or missing admin/api key"));
    };
    if let Some(admin) = state.admin_key.as_deref() {
        if constant_time_eq(provided.as_bytes(), admin.as_bytes()) {
            return Ok(());
        }
        if let Some(api) = state.api_key.as_deref()
            && constant_time_eq(provided.as_bytes(), api.as_bytes())
        {
            return Err((
                StatusCode::FORBIDDEN,
                "admin key required for control-plane endpoint",
            ));
        }
        return Err((StatusCode::UNAUTHORIZED, "invalid or missing admin key"));
    }
    // Single-key mode: fall back to api_key when admin_key is not separately set.
    if let Some(api) = state.api_key.as_deref()
        && constant_time_eq(provided.as_bytes(), api.as_bytes())
    {
        return Ok(());
    }
    Err((StatusCode::UNAUTHORIZED, "invalid or missing x-api-key"))
}

fn check_gateway_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if let Err(msg) = check_browser_origin_and_host(state, headers) {
        return Err(anthropic_error_response(
            StatusCode::FORBIDDEN,
            "permission_error",
            msg.to_string(),
        ));
    }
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

pub(crate) fn check_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if let Err(msg) = check_browser_origin_and_host(state, headers) {
        return Err(anthropic_error_response(
            StatusCode::FORBIDDEN,
            "permission_error",
            msg.to_string(),
        ));
    }
    match check_admin_key_only(state, headers) {
        Ok(()) => Ok(()),
        Err((status, msg)) => Err(anthropic_error_response(
            status,
            if status == StatusCode::FORBIDDEN {
                "permission_error"
            } else {
                "authentication_error"
            },
            msg.to_string(),
        )),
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

async fn index_ui() -> Response {
    let mut resp = Html(CONTROL_PANEL_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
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
    isolation_strength: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    isolation_warning: Option<String>,
    virtual_fs: bool,
    model_suffix: String,
    active_vats: usize,
    max_vats: usize,
    reaped_vats: u64,
    pending_oracle_calls: usize,
    gateway_auth_enabled: bool,
    admin_auth_enabled: bool,
    claude_auth_configured: bool,
    guest_auth_configured: bool,
    otel_enabled: bool,
    egress: Option<EgressStats>,
}

async fn healthz(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(msg) = check_browser_origin_and_host(&state, &headers) {
        return anthropic_error_response(
            StatusCode::FORBIDDEN,
            "permission_error",
            msg.to_string(),
        );
    }
    let auth_configured = state.api_key.is_some() || state.admin_key.is_some();
    if auth_configured && check_admin_key_only(&state, &headers).is_err() {
        return Json(json!({ "status": "ok", "auth_required": true })).into_response();
    }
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
        isolation_strength: overview.isolation_strength,
        isolation_warning: overview.isolation_warning,
        virtual_fs: overview.virtual_fs,
        model_suffix: overview.model_suffix,
        active_vats: overview.active_vats,
        max_vats: overview.max_vats,
        reaped_vats: overview.reaped_vats,
        pending_oracle_calls: overview.pending_oracle_calls,
        gateway_auth_enabled: state.api_key.is_some(),
        admin_auth_enabled: state.admin_key.is_some(),
        claude_auth_configured: overview.auth.configured,
        guest_auth_configured: overview.auth.configured,
        otel_enabled: overview.otel.is_some(),
        egress: overview.egress,
    })
    .into_response()
}

async fn list_vats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
                "protocol": entry.protocol.as_str(),
                "endpoint": entry.endpoint.as_str(),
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.otel_summary()).into_response()
}

async fn get_monitor(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.monitor_snapshot().await).into_response()
}

async fn clear_monitor_events(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let cleared = state.manager.clear_monitor_events();
    Json(json!({ "cleared": cleared })).into_response()
}

// ---------------------------------------------------------------------------
// Multi-Guest Profile & SQLite Control Plane (/v1/profiles, /v1/meta)
// ---------------------------------------------------------------------------

async fn list_profiles(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    input.id = id;
    match state.manager.upsert_profile(input).await {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct EgressPreflightRequest {
    #[serde(default)]
    probe_urls: Option<Vec<String>>,
}

async fn rotate_profile_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.rotate_profile_identity(&id).await {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn run_profile_egress_preflight(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let req: EgressPreflightRequest = if body.is_empty() {
        EgressPreflightRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": { "type": "invalid_request_error", "message": format!("invalid JSON: {err}") } })),
                )
                    .into_response();
            }
        }
    };
    match state
        .manager
        .run_profile_egress_preflight(&id, req.probe_urls)
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn delete_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let _guard = state.manager.auth().lock_refresh().await;
    match state.manager.clear_profile_auth(&id) {
        Ok(status) => Json(status).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ProxyProbeUrlRequest {
    proxy_url: String,
    #[serde(default)]
    insecure_skip_verify: bool,
    #[serde(default)]
    probe_urls: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct ProxyProbeSavedRequest {
    #[serde(default)]
    probe_urls: Option<Vec<String>>,
}

async fn list_egress_proxies(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.list_egress_proxies() {
        Ok(items) => Json(json!({
            "db_path": state.manager.db().path().display().to_string(),
            "proxies": items,
        }))
        .into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn get_egress_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.get_egress_proxy(&id) {
        Ok(Some(view)) => Json(view).into_response(),
        Ok(None) => config_db_error_response(ConfigDbError::NotFound(id)),
        Err(err) => config_db_error_response(err),
    }
}

async fn create_egress_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<EgressProxyInput>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.create_egress_proxy(input) {
        Ok(view) => (StatusCode::CREATED, Json(view)).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn update_egress_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<EgressProxyUpdateInput>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.update_egress_proxy(&id, input).await {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn delete_egress_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.delete_egress_proxy(&id).await {
        Ok(true) => Json(json!({ "deleted": true, "id": id })).into_response(),
        Ok(false) => config_db_error_response(ConfigDbError::NotFound(id)),
        Err(err) => config_db_error_response(err),
    }
}

async fn probe_egress_proxy_url(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ProxyProbeUrlRequest>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state
        .manager
        .probe_egress_proxy_url(&req.proxy_url, req.insecure_skip_verify, req.probe_urls)
        .await
    {
        Ok(status) => Json(status).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn probe_egress_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Option<Json<ProxyProbeSavedRequest>>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let probe_urls = payload.and_then(|Json(p)| p.probe_urls);
    match state.manager.probe_egress_proxy(&id, probe_urls).await {
        Ok(view) => Json(view).into_response(),
        Err(err) => config_db_error_response(err),
    }
}

async fn get_egress_proxy_topology(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    Json(state.manager.proxy_topology()).into_response()
}

async fn refresh_egress_proxy_topology(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let snapshot = state.manager.refresh_proxy_topology().await;
    Json(snapshot).into_response()
}

type ResolvedLoginRoutes = (
    Option<Vec<vat_core::egress::ResolvedProxyRoute>>,
    Option<Arc<dyn vat_core::egress::ProxyRouteResolver>>,
);

fn resolve_login_routes_for_profile(
    state: &AppState,
    profile_id: &str,
) -> Result<ResolvedLoginRoutes, Response> {
    let vat_core::runtime::ProfileLoginRoutes {
        routes,
        resolver,
        profile,
    } = match state.manager.resolve_profile_login_routes(profile_id) {
        Ok(v) => v,
        Err(err) => return Err(config_db_error_response(err)),
    };
    if profile.egress_preflight_required && !profile.egress_gate_open() {
        return Err(anthropic_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            format!(
                "profile `{profile_id}` requires a passed egress proxy probe before login; verify its bound egress proxy first"
            ),
        ));
    }
    Ok((routes, resolver))
}

async fn complete_profile_oauth_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<OAuthCallbackRequest>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let (routes, resolver) = match resolve_login_routes_for_profile(&state, &id) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    match state
        .manager
        .oauth()
        .exchange_oauth_callback_with_routes(req, Some(routes.unwrap_or_default()), resolver)
        .await
    {
        Ok(update) => match state.manager.update_profile_auth(&id, update) {
            Ok(status) => Json(status).into_response(),
            Err(err) => config_db_error_response(err),
        },
        Err(msg) => anthropic_error_response(StatusCode::BAD_REQUEST, "invalid_request_error", msg),
    }
}

async fn start_profile_device_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Option<Json<DeviceAuthStartRequest>>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let (routes, resolver) = match resolve_login_routes_for_profile(&state, &id) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let label = payload.and_then(|Json(req)| req.label);
    match state
        .manager
        .oauth()
        .start_device_auth_isolated_with_routes(label, Some(routes.unwrap_or_default()), resolver)
        .await
    {
        Ok(started) => Json(started).into_response(),
        Err(msg) => anthropic_error_response(StatusCode::BAD_GATEWAY, "api_error", msg),
    }
}

#[derive(Debug, Deserialize)]
struct MetaValueRequest {
    value: String,
}

async fn list_meta(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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

#[syntropy::hypothesis(
    since = "2027-01-01",
    ttl = "30d",
    reason = "legacy single-account /api/auth read endpoint superseded by /api/profiles"
)]
async fn get_auth(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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

#[syntropy::hypothesis(
    since = "2027-01-01",
    ttl = "30d",
    reason = "legacy single-account /api/auth write endpoint superseded by /api/profiles"
)]
async fn update_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AuthUpdate>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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

#[syntropy::hypothesis(
    since = "2027-01-01",
    ttl = "30d",
    reason = "legacy single-account /api/auth clear endpoint superseded by /api/profiles"
)]
async fn clear_auth(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let target_profile = query
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| state.manager.default_profile().map(|p| p.id));
    let (routes_override, resolver) = match target_profile.as_deref() {
        Some(pid) => match resolve_login_routes_for_profile(&state, pid) {
            Ok((r, res)) => (Some(r.unwrap_or_default()), res),
            Err(resp) => return resp,
        },
        None => (None, None),
    };
    match state
        .manager
        .oauth()
        .exchange_oauth_callback_with_routes(req, routes_override, resolver)
        .await
    {
        Ok(update) => {
            if let Some(pid) = target_profile {
                match state.manager.update_profile_auth(&pid, update) {
                    Ok(status) => Json(status).into_response(),
                    Err(err) => config_db_error_response(err),
                }
            } else {
                match state
                    .manager
                    .auth()
                    .update_for(state.manager.effective_guest_kind(), update)
                {
                    Ok(status) => Json(status).into_response(),
                    Err(msg) => anthropic_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_request_error",
                        msg,
                    ),
                }
            }
        }
        Err(msg) => anthropic_error_response(StatusCode::BAD_REQUEST, "invalid_request_error", msg),
    }
}

async fn start_device_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
    payload: Option<Json<DeviceAuthStartRequest>>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let (label, body_profile_id) = match payload {
        Some(Json(req)) => (req.label, req.profile_id),
        None => (None, None),
    };
    let target_profile = body_profile_id
        .or(query.profile_id)
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| state.manager.default_profile().map(|p| p.id));
    let (routes_override, resolver) = match target_profile.as_deref() {
        Some(pid) => match resolve_login_routes_for_profile(&state, pid) {
            Ok((r, res)) => (Some(r.unwrap_or_default()), res),
            Err(resp) => return resp,
        },
        None => (None, None),
    };
    match state
        .manager
        .oauth()
        .start_device_auth_isolated_with_routes(label, routes_override, resolver)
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
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.manager.oauth().device_auth_status(&session_id) {
        Some(mut status) => {
            if status.status == DeviceAuthState::Completed
                && let Some(update) = state.manager.oauth().take_device_auth_update(&session_id)
            {
                let target_profile = query
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .or_else(|| state.manager.default_profile().map(|p| p.id));
                if let Some(pid) = target_profile
                    && let Ok(persisted_status) = state.manager.update_profile_auth(&pid, update)
                {
                    status.auth = Some(persisted_status);
                }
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
                .format_exposed_model(state.manager.default_model_for(GuestKind::Claude))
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
        required_guest: GuestKind::Claude,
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

    #[tokio::test]
    async fn control_plane_hardening_dual_keys_dns_rebinding_csrf_and_profile_rce_guards() {
        let dir = std::env::temp_dir().join(format!(
            "vat-api-hardening-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = VatConfig::new(dir.clone(), PathBuf::from("/bin/true"), "claude");
        cfg.db_path = Some(dir.join("default.sqlite3"));
        cfg.isolation = vat_core::runtime::IsolationMode::Process;
        cfg.enable_egress_proxy = false;
        cfg.enable_otel = false;
        cfg.allow_custom_guest_programs = false;

        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app_with_auth(
            manager,
            GatewayAuthConfig {
                api_key: Some("infer-secret-key".to_string()),
                admin_key: Some("admin-secret-key".to_string()),
                enforce_loopback_host: true,
            },
        );

        // 1. Unauthenticated /healthz is minimized (no db_path / profile leak).
        let hz_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz_unauth.status(), StatusCode::OK);
        let hz_unauth_json = read_json(hz_unauth).await;
        assert_eq!(
            hz_unauth_json,
            json!({"status": "ok", "auth_required": true})
        );

        // 2. Inference key cannot access control-plane routes (403 Forbidden),
        //    but CAN access /v1/models (200 OK).
        for uri in [
            "/v1/egress-proxies",
            "/v1/profiles",
            "/v1/vats",
            "/v1/meta",
            "/v1/monitor",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header("host", "127.0.0.1:8787")
                        .header("x-api-key", "infer-secret-key")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "inference key must get 403 on control-plane {uri}"
            );
        }
        let models_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header("host", "127.0.0.1:8787")
                    .header("x-api-key", "infer-secret-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(models_resp.status(), StatusCode::OK);

        // 3. Wrong key gets 401 Unauthorized.
        let bad_key = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "wrong-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_key.status(), StatusCode::UNAUTHORIZED);

        // 4. Admin key accesses full /healthz including isolation_strength & admin_auth_enabled.
        let hz_admin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "admin-secret-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz_admin.status(), StatusCode::OK);
        let hz_admin_json = read_json(hz_admin).await;
        assert_eq!(hz_admin_json["admin_auth_enabled"], true);
        assert_eq!(hz_admin_json["isolation_strength"], "weak-process");
        assert!(hz_admin_json["isolation_warning"].as_str().is_some());

        // 5. DNS rebinding Host header & cross-origin Origin header are rejected (403).
        let rebind = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/profiles")
                    .header("host", "evil.rebind.attacker:8787")
                    .header("x-admin-key", "admin-secret-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rebind.status(), StatusCode::FORBIDDEN);

        let csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("origin", "https://evil.attacker.example")
                    .header("x-admin-key", "admin-secret-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf.status(), StatusCode::FORBIDDEN);

        // 6. Control panel GET / includes strict browser hardening headers.
        let ui_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_resp.status(), StatusCode::OK);
        assert!(ui_resp.headers().contains_key("content-security-policy"));
        assert_eq!(
            ui_resp
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            ui_resp
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // 7. HTTP Profile RCE & bad kvm_rootfs_path are rejected (400 Bad Request).
        let rce_prof = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "admin-secret-key")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "evil-rce",
                            "guest_kind": "claude",
                            "guest_program": "/bin/sh",
                            "guest_args": ["-c", "id"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rce_prof.status(), StatusCode::BAD_REQUEST);

        let bad_rootfs = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "admin-secret-key")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "bad-rootfs",
                            "guest_kind": "claude",
                            "guest_program": "claude",
                            "kvm_rootfs_path": "/etc/passwd"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_rootfs.status(), StatusCode::BAD_REQUEST);

        // 8. Round-2 audit regressions:
        // (a) Inference key MUST be accepted on POST /v1/messages (reaches 400 validation, NOT 403).
        let infer_msg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/messages")
                    .header("host", "127.0.0.1:8787")
                    .header("x-api-key", "infer-secret-key")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"messages": []}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            infer_msg.status(),
            StatusCode::BAD_REQUEST,
            "inference key must pass auth on /v1/messages (not 403)"
        );

        // (b) Cross-port loopback CSRF (`Origin: http://localhost:3000` -> `Host: 127.0.0.1:8787`) -> 403.
        let cross_port_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("origin", "http://localhost:3000")
                    .header("x-admin-key", "admin-secret-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_port_csrf.status(), StatusCode::FORBIDDEN);

        // (c) Malformed IPv6 Host (`[::1]evil.com`) and /healthz DNS rebinding -> 403.
        let bad_v6_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("host", "[::1]evil.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_v6_host.status(), StatusCode::FORBIDDEN);

        // (d) Dangerous guest_args override flags rejected when custom programs are disabled -> 400.
        let bad_args = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "admin-secret-key")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "bad-args",
                            "guest_kind": "claude",
                            "guest_program": "claude",
                            "guest_args": ["--mcp-config", "/tmp/evil.json"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_args.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn strict_native_protocols_reject_cross_guest_and_serve_gemini_models_with_goog_key() {
        let dir = std::env::temp_dir().join(format!(
            "vat-proto-strict-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let mut cfg = VatConfig::new(dir.clone(), PathBuf::from("vat-oracle"), "claude");
        cfg.allow_custom_guest_programs = false;
        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app_with_auth(
            manager,
            GatewayAuthConfig {
                api_key: Some("gw-key-123".to_string()),
                admin_key: Some("adm-key-456".to_string()),
                enforce_loopback_host: true,
            },
        );

        // Add Codex and Antigravity profiles alongside default Claude.
        for (id, kind, prog) in [
            ("codex-team", "codex", "codex"),
            ("agy-flash", "antigravity", "agy"),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/profiles")
                        .header("host", "127.0.0.1:8787")
                        .header("x-admin-key", "adm-key-456")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "id": id,
                                "guest_kind": kind,
                                "guest_program": prog,
                                "enabled": true,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        // 1. /v1/models advertises native protocol and endpoint for every guest family.
        let models_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header("host", "127.0.0.1:8787")
                    .header("x-api-key", "gw-key-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(models_res.status(), StatusCode::OK);
        let models_json = read_json(models_res).await;
        let data = models_json["data"].as_array().unwrap();
        assert!(data.iter().any(|m| {
            m["guest_kind"] == "claude"
                && m["protocol"] == "anthropic-messages"
                && m["endpoint"] == "/v1/messages"
        }));
        assert!(data.iter().any(|m| {
            m["guest_kind"] == "codex"
                && m["protocol"] == "openai-responses"
                && m["endpoint"] == "/v1/responses"
        }));
        assert!(data.iter().any(|m| {
            m["guest_kind"] == "antigravity"
                && m["protocol"] == "google-gemini"
                && m["endpoint"] == "/v1beta/models/{model}:generateContent"
        }));

        // 2. GET /v1beta/models requires auth, accepts x-goog-api-key, and returns only Antigravity models.
        let unauth_gemini = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1beta/models")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_gemini.status(), StatusCode::UNAUTHORIZED);

        let gem_models_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1beta/models")
                    .header("host", "127.0.0.1:8787")
                    .header("x-goog-api-key", "gw-key-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gem_models_res.status(), StatusCode::OK);
        let gem_models = read_json(gem_models_res).await;
        let gem_arr = gem_models["models"].as_array().unwrap();
        assert!(!gem_arr.is_empty());
        assert!(gem_arr.iter().all(|m| {
            m["guestKind"] == "antigravity" && m["name"].as_str().unwrap().starts_with("models/")
        }));

        // 3. Cross-protocol requests are strictly rejected with 400 on every endpoint.
        let cross_cases: Vec<(&str, &str, &str, Value)> = vec![
            (
                "/v1/messages",
                "x-api-key",
                "gw-key-123",
                json!({"model": "gpt-5.4-vat", "messages": [{"role": "user", "content": "hi"}]}),
            ),
            (
                "/v1/messages",
                "x-api-key",
                "gw-key-123",
                json!({"model": "agy-flash/gemini-3.8-flash-high-vat", "messages": [{"role": "user", "content": "hi"}]}),
            ),
            (
                "/v1/responses",
                "authorization",
                "Bearer gw-key-123",
                json!({"model": "claude-sonnet-4-6-vat", "input": "hi"}),
            ),
            (
                "/v1/responses",
                "authorization",
                "Bearer gw-key-123",
                json!({"model": "gemini-3.1-pro-preview-vat", "input": "hi"}),
            ),
            (
                "/v1beta/models/claude-sonnet-4-6-vat:generateContent",
                "x-goog-api-key",
                "gw-key-123",
                json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
            ),
            (
                "/v1beta/models/codex-team%2Fgpt-5.4-vat:generateContent",
                "x-goog-api-key",
                "gw-key-123",
                json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
            ),
        ];

        for (uri, hdr_k, hdr_v, body) in cross_cases {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("host", "127.0.0.1:8787")
                        .header(hdr_k, hdr_v)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 protocol mismatch for {uri}"
            );
            let err_body = read_json(res).await;
            let text = err_body.to_string();
            assert!(
                text.contains("protocol mismatch"),
                "expected protocol mismatch message for {uri}, got: {text}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn managed_egress_proxies_crud_binding_and_login_gate() {
        let dir = std::env::temp_dir().join(format!("vat-egress-proxies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = VatConfig::new(dir.clone(), PathBuf::from("vat-oracle"), "true");
        cfg.enable_egress_proxy = false;
        cfg.enable_otel = false;
        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app_with_auth(
            Arc::clone(&manager),
            GatewayAuthConfig {
                api_key: Some("sk_test".to_string()),
                admin_key: Some("adm_test".to_string()),
                enforce_loopback_host: true,
            },
        );

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/egress-proxies")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "adm_test")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "us-home",
                            "label": "US Residential",
                            "proxy_url": "https://secretuser:supersecret@us.example.com:8443",
                            "insecure_skip_verify": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let created = read_json(res).await;
        assert_eq!(created["id"], "us-home");
        assert_eq!(created["label"], "US Residential");
        assert_eq!(created["profiles_count"], 0);
        let hint = created["proxy_hint"].as_str().unwrap();
        assert!(
            !hint.contains("supersecret"),
            "plaintext password must be redacted: {hint}"
        );
        assert!(hint.contains("us.example.com:8443"));

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "adm_test")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "id": "codex-us",
                            "label": "Codex US",
                            "guest_kind": "codex",
                            "enabled": true,
                            "egress_proxy_id": "us-home",
                            "egress_preflight_required": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let prof = read_json(res).await;
        assert_eq!(prof["egress_proxy_id"], "us-home");
        assert_eq!(prof["egress_proxy"]["id"], "us-home");
        assert_eq!(prof["egress_proxy"]["profiles_count"], 1);
        assert_eq!(prof["egress_gate_open"], false);

        // Device login must fail closed (400) while preflight is required & unprobed
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/profiles/codex-us/auth/device/start")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "adm_test")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"label": "us-acct"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Delete proxy unbinds referencing profile
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/egress-proxies/us-home")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "adm_test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/profiles/codex-us")
                    .header("host", "127.0.0.1:8787")
                    .header("x-admin-key", "adm_test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let prof_after = read_json(res).await;
        assert!(
            prof_after.get("egress_proxy_id").is_none() || prof_after["egress_proxy_id"].is_null()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
