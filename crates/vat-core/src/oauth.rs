//! Host-side dual-mode OAuth login manager for Codex CLI credentials:
//! 1. OAuth Authorization Code + PKCE with Callback URL Parsing (default).
//! 2. Device Code Flow (RFC 8628 / OpenAI `deviceauth`, optional).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::auth::{AuthMode, AuthStatus, AuthUpdate, ClaudeAuthStore};
use crate::clock::now_unix_ms;
use crate::egress::{UpstreamProxyConfig, UpstreamProxyScheme, build_upstream_proxy_tls_config};
use crate::fs_layout::GuestKind;

pub const CODEX_OAUTH_ISSUER: &str = "https://auth.openai.com";
pub const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_OAUTH_REDIRECT_URI: &str = "http://127.0.0.1:1455/auth/callback";
pub const CODEX_OAUTH_SCOPE: &str =
    "openid profile email offline_access api.connectors.read api.connectors.invoke";
const CODEX_USER_AGENT: &str = "codex_cli_rs/0.178.0";
const DEFAULT_SESSION_TTL_MS: i64 = 15 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub issuer_base: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub upstream_proxy: Option<UpstreamProxyConfig>,
    pub session_ttl_ms: i64,
}

impl OAuthConfig {
    pub fn codex_default(upstream_proxy: Option<UpstreamProxyConfig>) -> Self {
        Self {
            issuer_base: CODEX_OAUTH_ISSUER.to_string(),
            client_id: CODEX_OAUTH_CLIENT_ID.to_string(),
            redirect_uri: CODEX_OAUTH_REDIRECT_URI.to_string(),
            upstream_proxy,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OAuthStartRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStartResponse {
    pub session_id: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OAuthCallbackRequest {
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeviceAuthStartRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthStartResponse {
    pub session_id: String,
    pub verification_url: String,
    pub user_code: String,
    pub interval_secs: u64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAuthState {
    Pending,
    Completed,
    Expired,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthStatusResponse {
    pub session_id: String,
    pub status: DeviceAuthState,
    pub verification_url: String,
    pub user_code: String,
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthStatus>,
}

#[derive(Debug, Clone)]
struct PendingOAuthSession {
    session_id: String,
    state: String,
    code_verifier: String,
    label: Option<String>,
    expires_at_ms: i64,
}

#[derive(Debug, Clone)]
struct DeviceSessionRecord {
    status: DeviceAuthState,
    verification_url: String,
    user_code: String,
    expires_at_ms: i64,
    error: Option<String>,
    auth: Option<AuthStatus>,
    pending_update: Option<AuthUpdate>,
}

pub struct OAuthManager {
    config: OAuthConfig,
    oauth_sessions: RwLock<HashMap<String, PendingOAuthSession>>,
    device_sessions: Arc<RwLock<HashMap<String, DeviceSessionRecord>>>,
}

impl OAuthManager {
    pub fn new(config: OAuthConfig) -> Self {
        Self {
            config,
            oauth_sessions: RwLock::new(HashMap::new()),
            device_sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn start_oauth(&self, label: Option<String>) -> OAuthStartResponse {
        let now = now_unix_ms();
        let expires_at_ms = now + self.config.session_ttl_ms;
        let session_id = format!("oauth_{}", Uuid::new_v4().simple());
        let code_verifier = random_base64url(48);
        let code_challenge = pkce_s256_challenge(&code_verifier);
        let state = random_base64url(32);

        let authorize_url = format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={}&scope={}&id_token_add_organizations=true&codex_cli_simplified_flow=true&originator=codex_cli_rs",
            self.config.issuer_base.trim_end_matches('/'),
            url_encode(&self.config.client_id),
            url_encode(&self.config.redirect_uri),
            url_encode(&code_challenge),
            url_encode(&state),
            url_encode(CODEX_OAUTH_SCOPE),
        );

        let clean_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut sessions = self.oauth_sessions.write().unwrap();
        sessions.retain(|_, s| s.expires_at_ms > now);
        sessions.insert(
            session_id.clone(),
            PendingOAuthSession {
                session_id: session_id.clone(),
                state,
                code_verifier,
                label: clean_label,
                expires_at_ms,
            },
        );

        OAuthStartResponse {
            session_id,
            authorize_url,
            redirect_uri: self.config.redirect_uri.clone(),
            expires_at_ms,
        }
    }

    pub async fn complete_oauth_callback(
        &self,
        req: OAuthCallbackRequest,
        auth_store: &ClaudeAuthStore,
    ) -> Result<AuthStatus, String> {
        let (code, state_opt) = extract_callback_code_and_state(&req)?;
        let now = now_unix_ms();

        let pending = {
            let mut sessions = self.oauth_sessions.write().unwrap();
            sessions.retain(|_, s| s.expires_at_ms > now);

            let matched_id = if let Some(st) = state_opt.as_deref() {
                sessions
                    .values()
                    .find(|s| constant_time_eq_str(&s.state, st))
                    .map(|s| s.session_id.clone())
            } else if let Some(sid) = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sessions.get(sid).map(|s| s.session_id.clone())
            } else if sessions.len() == 1 {
                sessions.keys().next().cloned()
            } else {
                None
            };

            let Some(id) = matched_id else {
                return Err(
                    "no matching or unexpired OAuth session found; start a new OAuth flow and paste the full callback URL"
                        .to_string(),
                );
            };
            let sess = sessions.remove(&id).unwrap();
            if let Some(expected_sid) = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && expected_sid != sess.session_id
            {
                return Err("OAuth callback state does not match session_id".to_string());
            }
            if let Some(st) = state_opt.as_deref()
                && !constant_time_eq_str(&sess.state, st)
            {
                return Err("OAuth callback state mismatch".to_string());
            }
            sess
        };

        let token_payload = exchange_authorization_code(
            &self.config,
            &code,
            &pending.code_verifier,
            &self.config.redirect_uri,
        )
        .await?;

        let label = req
            .label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(pending.label);
        persist_codex_tokens(auth_store, &token_payload, label).await
    }

    /// Exchanges an OAuth callback into a profile-scoped `AuthUpdate` WITHOUT
    /// touching the global legacy singleton `auth_store`, eliminating concurrent
    /// multi-profile OAuth overwrites.
    pub async fn exchange_oauth_callback(
        &self,
        req: OAuthCallbackRequest,
    ) -> Result<AuthUpdate, String> {
        self.exchange_oauth_callback_with_proxy(req, None).await
    }

    pub async fn exchange_oauth_callback_with_proxy(
        &self,
        req: OAuthCallbackRequest,
        upstream_proxy_override: Option<Option<UpstreamProxyConfig>>,
    ) -> Result<AuthUpdate, String> {
        let (code, state_opt) = extract_callback_code_and_state(&req)?;
        let now = now_unix_ms();

        let pending = {
            let mut sessions = self.oauth_sessions.write().unwrap();
            sessions.retain(|_, s| s.expires_at_ms > now);

            let matched_id = if let Some(st) = state_opt.as_deref() {
                sessions
                    .values()
                    .find(|s| constant_time_eq_str(&s.state, st))
                    .map(|s| s.session_id.clone())
            } else if let Some(sid) = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sessions.get(sid).map(|s| s.session_id.clone())
            } else if sessions.len() == 1 {
                sessions.keys().next().cloned()
            } else {
                None
            };

            let Some(id) = matched_id else {
                return Err(
                    "no matching or unexpired OAuth session found; start a new OAuth flow and paste the full callback URL"
                        .to_string(),
                );
            };
            let sess = sessions.remove(&id).unwrap();
            if let Some(expected_sid) = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && expected_sid != sess.session_id
            {
                return Err("OAuth callback state does not match session_id".to_string());
            }
            if let Some(st) = state_opt.as_deref()
                && !constant_time_eq_str(&sess.state, st)
            {
                return Err("OAuth callback state mismatch".to_string());
            }
            sess
        };

        let mut effective_cfg = self.config.clone();
        if let Some(proxy_override) = upstream_proxy_override {
            effective_cfg.upstream_proxy = proxy_override;
        }
        let token_payload = exchange_authorization_code(
            &effective_cfg,
            &code,
            &pending.code_verifier,
            &effective_cfg.redirect_uri,
        )
        .await?;

        let label = req
            .label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(pending.label);
        build_codex_auth_update(&token_payload, label)
    }

    /// Starts a Codex Device Code login session without mutating any shared global
    /// `ClaudeAuthStore`. The resulting `AuthUpdate` is stored exclusively on this
    /// session record and consumed once via `take_device_auth_update`.
    pub async fn start_device_auth_isolated(
        &self,
        label: Option<String>,
    ) -> Result<DeviceAuthStartResponse, String> {
        self.start_device_auth_inner(label, None, None).await
    }

    pub async fn start_device_auth_isolated_with_proxy(
        &self,
        label: Option<String>,
        upstream_proxy_override: Option<Option<UpstreamProxyConfig>>,
    ) -> Result<DeviceAuthStartResponse, String> {
        self.start_device_auth_inner(label, None, upstream_proxy_override)
            .await
    }

    pub async fn start_device_auth(
        &self,
        label: Option<String>,
        auth_store: Arc<ClaudeAuthStore>,
    ) -> Result<DeviceAuthStartResponse, String> {
        self.start_device_auth_inner(label, Some(auth_store), None)
            .await
    }

    async fn start_device_auth_inner(
        &self,
        label: Option<String>,
        auth_store: Option<Arc<ClaudeAuthStore>>,
        upstream_proxy_override: Option<Option<UpstreamProxyConfig>>,
    ) -> Result<DeviceAuthStartResponse, String> {
        let mut effective_cfg = self.config.clone();
        if let Some(proxy_override) = upstream_proxy_override {
            effective_cfg.upstream_proxy = proxy_override;
        }
        let usercode_url = format!(
            "{}/api/accounts/deviceauth/usercode",
            effective_cfg.issuer_base.trim_end_matches('/')
        );
        let req_body = serde_json::to_string(&json!({
            "client_id": effective_cfg.client_id,
        }))
        .map_err(|e| format!("serialize deviceauth usercode request: {e}"))?;

        let (status, resp_body) = post_http(
            &usercode_url,
            "application/json",
            req_body.as_bytes(),
            effective_cfg.upstream_proxy.as_ref(),
        )
        .await?;
        if status != 200 {
            return Err(format!(
                "device code initiation failed (HTTP {status}): {}",
                summarize_error_body(&resp_body)
            ));
        }

        let parsed: Value = serde_json::from_str(&resp_body)
            .map_err(|e| format!("invalid deviceauth usercode response JSON: {e}"))?;
        let device_auth_id = parsed
            .get("device_auth_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "deviceauth response missing device_auth_id".to_string())?
            .to_string();
        let user_code = parsed
            .get("user_code")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "deviceauth response missing user_code".to_string())?
            .to_string();
        let interval_secs = parse_interval_secs(parsed.get("interval")).clamp(1, 30);

        let now = now_unix_ms();
        let expires_at_ms = now + self.config.session_ttl_ms;
        let session_id = format!("device_{}", Uuid::new_v4().simple());
        let verification_url = format!(
            "{}/codex/device",
            self.config.issuer_base.trim_end_matches('/')
        );

        {
            let mut map = self.device_sessions.write().unwrap();
            map.retain(|_, v| v.expires_at_ms > now - 60_000);
            map.insert(
                session_id.clone(),
                DeviceSessionRecord {
                    status: DeviceAuthState::Pending,
                    verification_url: verification_url.clone(),
                    user_code: user_code.clone(),
                    expires_at_ms,
                    error: None,
                    auth: None,
                    pending_update: None,
                },
            );
        }

        let cfg = effective_cfg;
        let sessions = Arc::clone(&self.device_sessions);
        let bg_session_id = session_id.clone();
        let bg_user_code = user_code.clone();
        let clean_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        tokio::spawn(async move {
            poll_device_auth_loop(
                cfg,
                sessions,
                auth_store,
                bg_session_id,
                device_auth_id,
                bg_user_code,
                interval_secs,
                expires_at_ms,
                clean_label,
            )
            .await;
        });

        Ok(DeviceAuthStartResponse {
            session_id,
            verification_url,
            user_code,
            interval_secs,
            expires_at_ms,
        })
    }

    pub fn device_auth_status(&self, session_id: &str) -> Option<DeviceAuthStatusResponse> {
        let map = self.device_sessions.read().unwrap();
        let rec = map.get(session_id)?;
        let status = if rec.status == DeviceAuthState::Pending && now_unix_ms() >= rec.expires_at_ms
        {
            DeviceAuthState::Expired
        } else {
            rec.status
        };
        Some(DeviceAuthStatusResponse {
            session_id: session_id.to_string(),
            status,
            verification_url: rec.verification_url.clone(),
            user_code: rec.user_code.clone(),
            expires_at_ms: rec.expires_at_ms,
            error: rec.error.clone(),
            auth: rec.auth.clone(),
        })
    }

    /// Atomically takes the completed `AuthUpdate` produced by a specific Device Code
    /// session so the caller can persist it directly to the target profile's SQLite row
    /// without cross-profile contamination through a shared store.
    pub fn take_device_auth_update(&self, session_id: &str) -> Option<AuthUpdate> {
        let mut map = self.device_sessions.write().unwrap();
        map.get_mut(session_id)?.pending_update.take()
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_device_auth_loop(
    cfg: OAuthConfig,
    sessions: Arc<RwLock<HashMap<String, DeviceSessionRecord>>>,
    auth_store: Option<Arc<ClaudeAuthStore>>,
    session_id: String,
    device_auth_id: String,
    user_code: String,
    interval_secs: u64,
    expires_at_ms: i64,
    label: Option<String>,
) {
    let poll_url = format!(
        "{}/api/accounts/deviceauth/token",
        cfg.issuer_base.trim_end_matches('/')
    );
    let device_redirect = format!(
        "{}/deviceauth/callback",
        cfg.issuer_base.trim_end_matches('/')
    );
    let poll_body = json!({
        "device_auth_id": device_auth_id,
        "user_code": user_code,
    })
    .to_string();

    while now_unix_ms() < expires_at_ms {
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
        if now_unix_ms() >= expires_at_ms {
            break;
        }
        let res = post_http(
            &poll_url,
            "application/json",
            poll_body.as_bytes(),
            cfg.upstream_proxy.as_ref(),
        )
        .await;
        let (status, body) = match res {
            Ok(pair) => pair,
            Err(err) => {
                set_device_error(&sessions, &session_id, format!("device poll error: {err}"));
                return;
            }
        };
        if status == 403 || status == 404 {
            continue;
        }
        if status != 200 {
            set_device_error(
                &sessions,
                &session_id,
                format!(
                    "device poll failed (HTTP {status}): {}",
                    summarize_error_body(&body)
                ),
            );
            return;
        }
        let parsed: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                set_device_error(
                    &sessions,
                    &session_id,
                    format!("invalid device token JSON: {e}"),
                );
                return;
            }
        };
        let Some(auth_code) = parsed.get("authorization_code").and_then(Value::as_str) else {
            set_device_error(
                &sessions,
                &session_id,
                "device token response missing authorization_code".to_string(),
            );
            return;
        };
        let Some(code_verifier) = parsed.get("code_verifier").and_then(Value::as_str) else {
            set_device_error(
                &sessions,
                &session_id,
                "device token response missing code_verifier".to_string(),
            );
            return;
        };
        match exchange_authorization_code(&cfg, auth_code, code_verifier, &device_redirect).await {
            Ok(tokens) => match build_codex_auth_update(&tokens, label) {
                Ok(update) => {
                    let status_res = if let Some(store) = &auth_store {
                        let _guard = store.lock_refresh().await;
                        store.update_for(crate::fs_layout::GuestKind::Codex, update.clone())
                    } else {
                        crate::auth::build_persisted_auth(update.clone()).map(|persisted| {
                            crate::auth::status_from_stored_with_fallback(
                                crate::fs_layout::GuestKind::Codex,
                                &persisted,
                                false,
                            )
                        })
                    };
                    match status_res {
                        Ok(auth_status) => {
                            if let Some(rec) = sessions.write().unwrap().get_mut(&session_id) {
                                rec.status = DeviceAuthState::Completed;
                                rec.auth = Some(auth_status);
                                rec.pending_update = if auth_store.is_none() {
                                    Some(update)
                                } else {
                                    None
                                };
                                rec.error = None;
                            }
                            return;
                        }
                        Err(err) => {
                            set_device_error(&sessions, &session_id, err);
                            return;
                        }
                    }
                }
                Err(err) => {
                    set_device_error(&sessions, &session_id, err);
                    return;
                }
            },
            Err(err) => {
                set_device_error(&sessions, &session_id, err);
                return;
            }
        }
    }
    if let Some(rec) = sessions.write().unwrap().get_mut(&session_id)
        && rec.status == DeviceAuthState::Pending
    {
        rec.status = DeviceAuthState::Expired;
    }
}

fn set_device_error(
    sessions: &Arc<RwLock<HashMap<String, DeviceSessionRecord>>>,
    session_id: &str,
    err: String,
) {
    if let Some(rec) = sessions.write().unwrap().get_mut(session_id) {
        rec.status = DeviceAuthState::Error;
        rec.error = Some(err);
    }
}

async fn exchange_authorization_code(
    cfg: &OAuthConfig,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> Result<Value, String> {
    let token_url = format!("{}/oauth/token", cfg.issuer_base.trim_end_matches('/'));
    let form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        url_encode(code),
        url_encode(redirect_uri),
        url_encode(&cfg.client_id),
        url_encode(code_verifier),
    );
    let (status, body) = post_http(
        &token_url,
        "application/x-www-form-urlencoded",
        form.as_bytes(),
        cfg.upstream_proxy.as_ref(),
    )
    .await?;
    if status != 200 {
        return Err(format!(
            "OAuth token exchange failed (HTTP {status}): {}",
            summarize_error_body(&body)
        ));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid token exchange response JSON: {e}"))
}

fn build_codex_auth_update(tokens: &Value, label: Option<String>) -> Result<AuthUpdate, String> {
    let access_token = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OAuth token response missing access_token".to_string())?;
    let id_token = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let account_id =
        extract_chatgpt_account_id(id_token).or_else(|| extract_chatgpt_account_id(access_token));

    let mut token_obj = serde_json::Map::new();
    token_obj.insert("id_token".to_string(), Value::String(id_token.to_string()));
    token_obj.insert(
        "access_token".to_string(),
        Value::String(access_token.to_string()),
    );
    token_obj.insert(
        "refresh_token".to_string(),
        Value::String(refresh_token.to_string()),
    );
    if let Some(acct) = account_id {
        token_obj.insert("account_id".to_string(), Value::String(acct));
    }
    let auth_json = json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": Value::Null,
        "tokens": Value::Object(token_obj),
        "last_refresh": rfc3339_utc_now(),
    });
    Ok(AuthUpdate {
        mode: AuthMode::CredentialsJson,
        secret: Some(
            serde_json::to_string_pretty(&auth_json)
                .map_err(|e| format!("serialize auth.json: {e}"))?,
        ),
        label,
    })
}

async fn persist_codex_tokens(
    auth_store: &ClaudeAuthStore,
    tokens: &Value,
    label: Option<String>,
) -> Result<AuthStatus, String> {
    let update = build_codex_auth_update(tokens, label)?;
    let _guard = auth_store.lock_refresh().await;
    auth_store.update_for(GuestKind::Codex, update)
}

pub fn extract_callback_code_and_state(
    req: &OAuthCallbackRequest,
) -> Result<(String, Option<String>), String> {
    let mut code = req
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut state = req
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(raw_url) = req
        .callback_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let without_fragment = raw_url.split('#').next().unwrap_or(raw_url);
        let query = if let Some((_, q)) = without_fragment.split_once('?') {
            q
        } else if without_fragment.contains('=') {
            without_fragment
        } else {
            return Err(
                "callback_url must contain query parameters such as ?code=...&state=..."
                    .to_string(),
            );
        };
        let params = parse_query_params(query);
        if let Some(err) = params.get("error") {
            let desc = params
                .get("error_description")
                .map(|d| format!(": {d}"))
                .unwrap_or_default();
            return Err(format!("OAuth provider returned error `{err}`{desc}"));
        }
        if code.is_none() {
            code = params.get("code").filter(|s| !s.is_empty()).cloned();
        }
        if state.is_none() {
            state = params.get("state").filter(|s| !s.is_empty()).cloned();
        }
    }
    let code = code.ok_or_else(|| {
        "missing authorization `code` in callback_url or request payload".to_string()
    })?;
    Ok((code, state))
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        if !k.is_empty() {
            out.insert(k, v);
        }
    }
    out
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn random_base64url(num_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(num_bytes);
    while buf.len() < num_bytes {
        buf.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    buf.truncate(num_bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_chatgpt_account_id(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(|o| o.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .or_else(|| claims.get("chatgpt_account_id").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_interval_secs(val: Option<&Value>) -> u64 {
    match val {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(5),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(5),
        _ => 5,
    }
}

fn summarize_error_body(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v
            .get("error_description")
            .or_else(|| v.get("error").and_then(|e| e.get("message")))
            .or_else(|| v.get("error"))
            .and_then(Value::as_str)
    {
        return msg.to_string();
    }
    let trimmed = body.trim();
    if trimmed.len() > 240 {
        format!("{}...", &trimmed[..240])
    } else {
        trimmed.to_string()
    }
}

fn rfc3339_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

async fn post_http(
    url: &str,
    content_type: &str,
    body: &[u8],
    upstream_proxy: Option<&UpstreamProxyConfig>,
) -> Result<(u16, String), String> {
    let (is_https, host, port, path) = parse_http_url(url)?;
    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {CODEX_USER_AGENT}\r\nAccept: application/json\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if is_https {
        if let Some(proxy) = upstream_proxy {
            match proxy.scheme {
                UpstreamProxyScheme::Http => {
                    let tcp = TcpStream::connect((proxy.host.as_str(), proxy.port))
                        .await
                        .map_err(|e| format!("connect upstream proxy: {e}"))?;
                    let tunneled = establish_connect_tunnel(tcp, proxy, &host, port).await?;
                    let tls = wrap_standard_tls(tunneled, &host).await?;
                    return exchange_http_post(tls, req_head.as_bytes(), body).await;
                }
                UpstreamProxyScheme::Https => {
                    let tcp = TcpStream::connect((proxy.host.as_str(), proxy.port))
                        .await
                        .map_err(|e| format!("connect upstream HTTPS proxy: {e}"))?;
                    let proxy_tls =
                        wrap_proxy_tls(tcp, &proxy.host, proxy.insecure_skip_verify).await?;
                    let tunneled = establish_connect_tunnel(proxy_tls, proxy, &host, port).await?;
                    let tls = wrap_standard_tls(tunneled, &host).await?;
                    return exchange_http_post(tls, req_head.as_bytes(), body).await;
                }
            }
        }
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("connect {host}:{port}: {e}"))?;
        let tls = wrap_standard_tls(tcp, &host).await?;
        exchange_http_post(tls, req_head.as_bytes(), body).await
    } else {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("connect {host}:{port}: {e}"))?;
        exchange_http_post(tcp, req_head.as_bytes(), body).await
    }
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported OAuth URL scheme: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, p_part) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority: {authority}"))?;
        let p = match p_part.strip_prefix(':') {
            Some(ps) => ps
                .parse::<u16>()
                .map_err(|_| format!("invalid port: {ps}"))?,
            None => default_port,
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port: {ps}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(format!("missing host in URL: {url}"));
    }
    Ok((is_https, host, port, path))
}

async fn establish_connect_tunnel<S>(
    stream: S,
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<S, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = format!("{target_host}:{target_port}");
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy.proxy_auth_header() {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    let mut buf = BufReader::new(stream);
    buf.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write proxy CONNECT: {e}"))?;
    buf.flush()
        .await
        .map_err(|e| format!("flush proxy CONNECT: {e}"))?;
    let mut status_line = String::new();
    buf.read_line(&mut status_line)
        .await
        .map_err(|e| format!("read proxy CONNECT status: {e}"))?;
    if status_line.split_whitespace().nth(1) != Some("200") {
        return Err(format!(
            "upstream proxy rejected CONNECT: {}",
            status_line.trim()
        ));
    }
    loop {
        let mut hdr = String::new();
        let n = buf
            .read_line(&mut hdr)
            .await
            .map_err(|e| format!("read proxy CONNECT headers: {e}"))?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    Ok(buf.into_inner())
}

async fn wrap_proxy_tls<S>(
    stream: S,
    host: &str,
    insecure_skip_verify: bool,
) -> Result<tokio_rustls::client::TlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tls_cfg = build_upstream_proxy_tls_config(insecure_skip_verify)
        .map_err(|e| format!("upstream proxy TLS config: {e}"))?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid TLS server name `{host}`: {e}"))?;
    TlsConnector::from(Arc::new(tls_cfg))
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("TLS handshake with upstream proxy `{host}` failed: {e}"))
}

async fn wrap_standard_tls<S>(
    stream: S,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls versions: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid TLS server name `{host}`: {e}"))?;
    TlsConnector::from(Arc::new(tls_cfg))
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("TLS handshake with `{host}` failed: {e}"))
}

async fn exchange_http_post<S>(
    mut stream: S,
    head: &[u8],
    body: &[u8],
) -> Result<(u16, String), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(head)
        .await
        .map_err(|e| format!("write HTTP request head: {e}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| format!("write HTTP request body: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush HTTP request: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut status_line))
        .await
        .map_err(|_| "HTTP response timed out".to_string())?
        .map_err(|e| format!("read HTTP status line: {e}"))?;
    if n == 0 {
        return Err("empty HTTP response".to_string());
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let m = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read HTTP header: {e}"))?;
        if m == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }
    let raw_body = if is_chunked {
        read_chunked_body(&mut reader).await?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len.min(4 * 1024 * 1024)];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("read HTTP body: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read HTTP body to EOF: {e}"))?;
        buf
    };
    Ok((status, String::from_utf8_lossy(&raw_body).into_owned()))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .await
            .map_err(|e| format!("read chunk size: {e}"))?;
        if n == 0 {
            break;
        }
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_str, 16)
            .map_err(|_| format!("invalid chunk size `{hex_str}`"))?;
        if chunk_len == 0 {
            break;
        }
        let mut chunk = vec![0u8; chunk_len];
        reader
            .read_exact(&mut chunk)
            .await
            .map_err(|e| format!("read chunk payload: {e}"))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf).await;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn fake_jwt(payload: &Value) -> String {
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(payload).unwrap());
        format!("{h}.{p}.sig")
    }

    #[test]
    fn parses_callback_url_query_and_provider_errors() {
        let (code, state) = extract_callback_code_and_state(&OAuthCallbackRequest {
            callback_url: Some(
                "http://127.0.0.1:1455/auth/callback?code=ac.1.test%2Bcode&state=st_123&scope=openid"
                    .to_string(),
            ),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(code, "ac.1.test+code");
        assert_eq!(state.as_deref(), Some("st_123"));

        let err = extract_callback_code_and_state(&OAuthCallbackRequest {
            callback_url: Some(
                "http://127.0.0.1:1455/auth/callback?error=access_denied&error_description=user+cancelled"
                    .to_string(),
            ),
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.contains("access_denied"));
        assert!(err.contains("user cancelled"));
    }

    #[tokio::test]
    async fn oauth_pkce_callback_exchanges_code_and_persists_codex_auth_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id_tok = fake_jwt(&json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct_oauth_77" }
        }));
        let acc_tok = fake_jwt(&json!({ "exp": 4_102_444_800_i64 }));
        let resp_json = json!({
            "id_token": id_tok,
            "access_token": acc_tok,
            "refresh_token": "ref_secret_oauth_1"
        })
        .to_string();
        let seen_form = Arc::new(RwLock::new(String::new()));
        let seen_clone = Arc::clone(&seen_form);
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut expected_total: Option<usize> = None;
            while expected_total.is_none_or(|t| raw.len() < t) {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + content_len);
                }
            }
            let req = String::from_utf8_lossy(&raw).into_owned();
            if let Some((_, body)) = req.split_once("\r\n\r\n") {
                *seen_clone.write().unwrap() = body.to_string();
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        });

        let dir = std::env::temp_dir().join(format!("vat-oauth-test-{}", Uuid::new_v4().simple()));
        let store = ClaudeAuthStore::open(&dir).unwrap();
        let mgr = OAuthManager::new(OAuthConfig {
            issuer_base: format!("http://{addr}"),
            client_id: CODEX_OAUTH_CLIENT_ID.to_string(),
            redirect_uri: CODEX_OAUTH_REDIRECT_URI.to_string(),
            upstream_proxy: None,
            session_ttl_ms: 60_000,
        });

        let started = mgr.start_oauth(Some("live-oauth".to_string()));
        assert!(started.authorize_url.contains("code_challenge_method=S256"));
        let query = started.authorize_url.split_once('?').unwrap().1;
        let state = parse_query_params(query).get("state").unwrap().clone();

        let status = mgr
            .complete_oauth_callback(
                OAuthCallbackRequest {
                    callback_url: Some(format!(
                        "http://127.0.0.1:1455/auth/callback?code=ac.mock.99&state={state}"
                    )),
                    ..Default::default()
                },
                &store,
            )
            .await
            .unwrap();
        assert!(status.configured);
        assert_eq!(
            status.masked_preview.as_deref(),
            Some("auth.json (chatgpt)")
        );
        assert_eq!(status.label.as_deref(), Some("live-oauth"));
        assert!(!status.expired);

        let form = seen_form.read().unwrap().clone();
        assert!(form.contains("grant_type=authorization_code"));
        assert!(form.contains("code=ac.mock.99"));
        assert!(form.contains("code_verifier="));

        let guest_home = dir.join("guest-home");
        store
            .seed_vat_home_for(
                GuestKind::Codex,
                &guest_home,
                std::path::Path::new("/vat/workspace"),
            )
            .unwrap();
        let seeded: Value = serde_json::from_str(
            &std::fs::read_to_string(guest_home.join(".codex/auth.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(seeded["tokens"]["account_id"], "acct_oauth_77");
        assert_eq!(seeded["tokens"]["refresh_token"], "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn device_auth_polls_until_completed_and_persists_codex_auth_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id_tok = fake_jwt(&json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct_dev_42" }
        }));
        let acc_tok = fake_jwt(&json!({ "exp": 4_102_444_800_i64 }));
        tokio::spawn(async move {
            let mut poll_count = 0usize;
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let (code, body) = match path {
                    "/api/accounts/deviceauth/usercode" => (
                        "200 OK",
                        json!({"device_auth_id": "dev_id_1", "user_code": "ABCD-12345", "interval": "1"}).to_string(),
                    ),
                    "/api/accounts/deviceauth/token" => {
                        poll_count += 1;
                        if poll_count == 1 {
                            ("403 Forbidden", json!({"error": {"code": "deviceauth_authorization_pending"}}).to_string())
                        } else {
                            ("200 OK", json!({"authorization_code": "ac.device.ok", "code_verifier": "ver_device_123"}).to_string())
                        }
                    }
                    "/oauth/token" => (
                        "200 OK",
                        json!({"id_token": id_tok, "access_token": acc_tok, "refresh_token": "ref_dev_secret"}).to_string(),
                    ),
                    _ => ("404 Not Found", "{}".to_string()),
                };
                let reply = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });

        let dir = std::env::temp_dir().join(format!("vat-device-test-{}", Uuid::new_v4().simple()));
        let store = Arc::new(ClaudeAuthStore::open(&dir).unwrap());
        let mgr = OAuthManager::new(OAuthConfig {
            issuer_base: format!("http://{addr}"),
            client_id: CODEX_OAUTH_CLIENT_ID.to_string(),
            redirect_uri: CODEX_OAUTH_REDIRECT_URI.to_string(),
            upstream_proxy: None,
            session_ttl_ms: 60_000,
        });

        let started = mgr
            .start_device_auth(Some("dev-flow".to_string()), Arc::clone(&store))
            .await
            .unwrap();
        assert_eq!(started.user_code, "ABCD-12345");

        let mut final_st = None;
        for _ in 0..40 {
            if let Some(st) = mgr.device_auth_status(&started.session_id)
                && st.status == DeviceAuthState::Completed
            {
                final_st = Some(st);
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let st = final_st.expect("device auth should complete");
        assert_eq!(
            st.auth.as_ref().and_then(|a| a.masked_preview.as_deref()),
            Some("auth.json (chatgpt)")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
