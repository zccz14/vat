//! Host-side guest Agent credential & non-interactive onboarding store.
//!
//! Centralizes Claude Code and Codex CLI credentials on the host under
//! `<data_dir>/auth/claude-auth.json` (mode `0600`, retaining path for backward
//! compatibility):
//! - Claude Code: `CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`),
//!   `ANTHROPIC_API_KEY`, or `~/.claude/.credentials.json` (stripping
//!   `refreshToken` on guest copies) + pre-seeded `.claude.json` &
//!   `.claude/settings.json`.
//! - Codex CLI: `OPENAI_API_KEY` / `CODEX_API_KEY`, or `~/.codex/auth.json`
//!   (stripping `tokens.refresh_token` on guest copies) + pre-seeded
//!   `$CODEX_HOME/config.toml` (`approval_policy = "never"`,
//!   `sandbox_mode = "danger-full-access"`, `cli_auth_credentials_store = "file"`).

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::clock::now_unix_ms;
use crate::fs_layout::GuestKind;
use crate::safe_fs;

/// Credential mode configured for guest CLI sessions (Claude Code or Codex CLI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    None,
    /// Subscription / OAuth token (`claude setup-token` for Claude,
    /// `CODEX_API_KEY` / bearer token for Codex).
    #[serde(rename = "oauth_token")]
    OAuthToken,
    /// Provider API key (`ANTHROPIC_API_KEY` for Claude, `OPENAI_API_KEY` +
    /// `CODEX_API_KEY` for Codex).
    ApiKey,
    /// Raw CLI credentials JSON payload (`~/.claude/.credentials.json` for
    /// Claude or `~/.codex/auth.json` for Codex), seeded at mode `0600` with
    /// single-use refresh tokens stripped from guest copies.
    CredentialsJson,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OAuthToken => "oauth_token",
            Self::ApiKey => "api_key",
            Self::CredentialsJson => "credentials_json",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "oauth_token" | "oauth" => Self::OAuthToken,
            "api_key" | "apikey" => Self::ApiKey,
            "credentials_json" | "credentials" => Self::CredentialsJson,
            _ => Self::None,
        }
    }
}

/// Where the currently active credential originates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthSource {
    None,
    Store,
    Env,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedAuth {
    pub mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// Payload accepted by `PUT /v1/auth` to configure or clear guest credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUpdate {
    pub mode: AuthMode,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

/// Redacted credential status returned by `GET /v1/auth` and `RuntimeOverview`.
/// Never contains raw tokens or keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatus {
    pub mode: AuthMode,
    pub source: AuthSource,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    pub expired: bool,
    pub onboarding_seeded: bool,
    pub updated_at_ms: i64,
}

/// Host-side centralized guest credential manager with serialized refresh lock.
pub struct ClaudeAuthStore {
    store_path: PathBuf,
    state: RwLock<PersistedAuth>,
    /// Guards OAuth credential updates/refreshes so concurrent Vats never race
    /// on single-use refresh token rotation.
    refresh_lock: Mutex<()>,
}

impl ClaudeAuthStore {
    /// Opens or initializes `<data_dir>/auth/claude-auth.json`.
    pub fn open(data_dir: &Path) -> std::io::Result<Self> {
        let auth_dir = data_dir.join("auth");
        std::fs::create_dir_all(&auth_dir)?;
        set_dir_mode_0700(&auth_dir);

        let store_path = auth_dir.join("claude-auth.json");
        let persisted = if store_path.exists() {
            let raw = std::fs::read_to_string(&store_path)?;
            serde_json::from_str::<PersistedAuth>(&raw).unwrap_or_default()
        } else {
            PersistedAuth::default()
        };

        Ok(Self {
            store_path,
            state: RwLock::new(persisted),
            refresh_lock: Mutex::new(()),
        })
    }

    /// Acquires the host-wide OAuth refresh mutex.
    pub async fn lock_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.refresh_lock.lock().await
    }

    /// Updates and atomically persists host guest credentials (mode `0600`).
    pub fn update(&self, req: AuthUpdate) -> Result<AuthStatus, String> {
        self.update_for(GuestKind::Claude, req)
    }

    /// Returns a snapshot of the persisted auth state (for one-time migration).
    pub fn snapshot(&self) -> PersistedAuth {
        self.state.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Updates credentials and returns redacted status scoped to `guest_kind`.
    pub fn update_for(&self, guest_kind: GuestKind, req: AuthUpdate) -> Result<AuthStatus, String> {
        let next = build_persisted_auth(req)?;
        self.write_persisted(&next)
            .map_err(|e| format!("persist auth store: {e}"))?;
        if let Ok(mut guard) = self.state.write() {
            *guard = next;
        }
        Ok(self.status_for(guest_kind))
    }

    /// Clears any stored credentials (reverts to env fallback or unconfigured).
    pub fn clear(&self) -> Result<AuthStatus, String> {
        self.clear_for(GuestKind::Claude)
    }

    /// Clears stored credentials and returns status scoped to `guest_kind`.
    pub fn clear_for(&self, guest_kind: GuestKind) -> Result<AuthStatus, String> {
        self.update_for(
            guest_kind,
            AuthUpdate {
                mode: AuthMode::None,
                secret: None,
                label: None,
            },
        )
    }

    /// Returns redacted status for Claude Code (backward-compatible default).
    pub fn status(&self) -> AuthStatus {
        self.status_for(GuestKind::Claude)
    }

    /// Returns redacted status snapshot scoped to `guest_kind`.
    pub fn status_for(&self, guest_kind: GuestKind) -> AuthStatus {
        let stored = self.snapshot();
        status_from_stored(guest_kind, &stored)
    }

    /// Returns environment variable overrides for Claude Code.
    pub fn env_overrides(&self) -> Vec<(String, String)> {
        self.env_overrides_for(GuestKind::Claude)
    }

    /// Returns environment variable overrides to inject into a guest Vat for
    /// `guest_kind`.
    pub fn env_overrides_for(&self, guest_kind: GuestKind) -> Vec<(String, String)> {
        let stored = self.snapshot();
        env_overrides_from_stored(guest_kind, &stored)
    }

    /// Pre-seeds a Vat's isolated `HOME` directory for Claude Code.
    pub fn seed_vat_home(&self, home_dir: &Path, guest_workspace: &Path) -> std::io::Result<()> {
        self.seed_vat_home_for(GuestKind::Claude, home_dir, guest_workspace)
    }

    /// Pre-seeds a Vat's isolated `HOME` directory with non-interactive
    /// onboarding/config files (and credentials JSON when configured in
    /// `CredentialsJson` mode) for the selected guest kind.
    pub fn seed_vat_home_for(
        &self,
        guest_kind: GuestKind,
        home_dir: &Path,
        guest_workspace: &Path,
    ) -> std::io::Result<()> {
        let stored = self.snapshot();
        seed_vat_home_from_stored(guest_kind, &stored, home_dir, guest_workspace)
    }

    fn write_persisted(&self, data: &PersistedAuth) -> std::io::Result<()> {
        if let Some(parent) = self.store_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(data).map_err(std::io::Error::other)?;
        let tmp = self.store_path.with_extension("json.tmp");
        write_secret_file(&tmp, &body)?;
        std::fs::rename(&tmp, &self.store_path)?;
        Ok(())
    }
}

/// Validates an `AuthUpdate` payload and normalizes it into a `PersistedAuth` record.
pub fn build_persisted_auth(req: AuthUpdate) -> Result<PersistedAuth, String> {
    let now = now_unix_ms();
    match req.mode {
        AuthMode::None => Ok(PersistedAuth {
            mode: AuthMode::None,
            secret: None,
            label: None,
            expires_at_ms: None,
            updated_at_ms: now,
        }),
        AuthMode::OAuthToken | AuthMode::ApiKey => {
            let token = req
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "mode `{}` requires a non-empty `secret` token",
                        req.mode.as_str()
                    )
                })?
                .to_string();
            Ok(PersistedAuth {
                mode: req.mode,
                secret: Some(token),
                label: clean_opt(req.label),
                expires_at_ms: None,
                updated_at_ms: now,
            })
        }
        AuthMode::CredentialsJson => {
            let raw = req
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "mode `credentials_json` requires a non-empty JSON payload".to_string()
                })?;
            let parsed: Value =
                serde_json::from_str(raw).map_err(|e| format!("invalid credentials JSON: {e}"))?;
            if !parsed.is_object() {
                return Err("credentials JSON must be an object".to_string());
            }
            let expires_at_ms = extract_credentials_expires_at(&parsed);
            let normalized = serde_json::to_string_pretty(&parsed)
                .map_err(|e| format!("serialize credentials JSON: {e}"))?;
            Ok(PersistedAuth {
                mode: AuthMode::CredentialsJson,
                secret: Some(normalized),
                label: clean_opt(req.label),
                expires_at_ms,
                updated_at_ms: now,
            })
        }
    }
}

/// Computes redacted `AuthStatus` from a stored credential record with host-env fallback.
pub fn status_from_stored(guest_kind: GuestKind, stored: &PersistedAuth) -> AuthStatus {
    status_from_stored_with_fallback(guest_kind, stored, true)
}

/// Computes redacted `AuthStatus` from a stored credential record.
/// When `allow_env_fallback` is `false` (used for non-default multi-account profiles),
/// host environment variables are never inspected or exposed.
pub fn status_from_stored_with_fallback(
    guest_kind: GuestKind,
    stored: &PersistedAuth,
    allow_env_fallback: bool,
) -> AuthStatus {
    let now = now_unix_ms();
    if stored.mode != AuthMode::None
        && let Some(secret) = stored.secret.as_deref()
        && !secret.is_empty()
    {
        let expired = stored.expires_at_ms.is_some_and(|exp| exp <= now);
        return AuthStatus {
            mode: stored.mode,
            source: AuthSource::Store,
            configured: true,
            masked_preview: Some(mask_secret(stored.mode, secret)),
            label: stored.label.clone(),
            expires_at_ms: stored.expires_at_ms,
            expired,
            onboarding_seeded: true,
            updated_at_ms: stored.updated_at_ms,
        };
    }

    if allow_env_fallback && let Some((mode, val)) = read_env_credential_for(guest_kind) {
        return AuthStatus {
            mode,
            source: AuthSource::Env,
            configured: true,
            masked_preview: Some(mask_secret(mode, &val)),
            label: Some("host-env".to_string()),
            expires_at_ms: None,
            expired: false,
            onboarding_seeded: true,
            updated_at_ms: 0,
        };
    }

    AuthStatus {
        mode: AuthMode::None,
        source: AuthSource::None,
        configured: false,
        masked_preview: None,
        label: None,
        expires_at_ms: None,
        expired: false,
        onboarding_seeded: true,
        updated_at_ms: stored.updated_at_ms,
    }
}

/// Computes guest process environment variable overrides from a stored credential record.
pub fn env_overrides_from_stored(
    guest_kind: GuestKind,
    stored: &PersistedAuth,
) -> Vec<(String, String)> {
    env_overrides_from_stored_with_fallback(guest_kind, stored, true)
}

/// Computes guest environment overrides from a stored credential record.
/// When `allow_env_fallback` is `false` (used for non-default multi-account
/// profiles), an unconfigured profile never silently inherits host env keys.
pub fn env_overrides_from_stored_with_fallback(
    guest_kind: GuestKind,
    stored: &PersistedAuth,
    allow_env_fallback: bool,
) -> Vec<(String, String)> {
    match guest_kind {
        GuestKind::Codex => match (stored.mode, stored.secret.as_deref()) {
            (AuthMode::ApiKey, Some(key)) if !key.is_empty() => vec![
                ("OPENAI_API_KEY".to_string(), key.to_string()),
                ("CODEX_API_KEY".to_string(), key.to_string()),
            ],
            (AuthMode::OAuthToken, Some(tok)) if !tok.is_empty() => {
                vec![("CODEX_API_KEY".to_string(), tok.to_string())]
            }
            (AuthMode::CredentialsJson, Some(_)) => Vec::new(),
            _ if allow_env_fallback => match read_env_credential_for(GuestKind::Codex) {
                Some((AuthMode::ApiKey, key)) => vec![
                    ("OPENAI_API_KEY".to_string(), key.clone()),
                    ("CODEX_API_KEY".to_string(), key),
                ],
                Some((AuthMode::OAuthToken, tok)) => {
                    vec![("CODEX_API_KEY".to_string(), tok)]
                }
                _ => Vec::new(),
            },
            _ => Vec::new(),
        },
        GuestKind::Antigravity => match (stored.mode, stored.secret.as_deref()) {
            (AuthMode::ApiKey, Some(key)) if !key.is_empty() => {
                vec![("GEMINI_API_KEY".to_string(), key.to_string())]
            }
            (AuthMode::OAuthToken | AuthMode::CredentialsJson, Some(_)) => Vec::new(),
            _ if allow_env_fallback => match read_env_credential_for(GuestKind::Antigravity) {
                Some((AuthMode::ApiKey, key)) => vec![("GEMINI_API_KEY".to_string(), key)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        },
        GuestKind::Auto | GuestKind::Claude => match (stored.mode, stored.secret.as_deref()) {
            (AuthMode::OAuthToken, Some(tok)) if !tok.is_empty() => {
                vec![("CLAUDE_CODE_OAUTH_TOKEN".to_string(), tok.to_string())]
            }
            (AuthMode::ApiKey, Some(key)) if !key.is_empty() => {
                vec![("ANTHROPIC_API_KEY".to_string(), key.to_string())]
            }
            (AuthMode::CredentialsJson, Some(_)) => Vec::new(),
            _ if allow_env_fallback => match read_env_credential_for(GuestKind::Claude) {
                Some((AuthMode::OAuthToken, tok)) => {
                    vec![("CLAUDE_CODE_OAUTH_TOKEN".to_string(), tok)]
                }
                Some((AuthMode::ApiKey, key)) => vec![("ANTHROPIC_API_KEY".to_string(), key)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        },
    }
}

/// Seeds a Vat's isolated `HOME` directory using a specific stored credential record.
pub fn seed_vat_home_from_stored(
    guest_kind: GuestKind,
    stored: &PersistedAuth,
    home_dir: &Path,
    guest_workspace: &Path,
) -> std::io::Result<()> {
    seed_vat_home_from_stored_with_fallback(guest_kind, stored, home_dir, guest_workspace, true)
}

pub fn seed_vat_home_from_stored_with_fallback(
    guest_kind: GuestKind,
    stored: &PersistedAuth,
    home_dir: &Path,
    guest_workspace: &Path,
    allow_env_fallback: bool,
) -> std::io::Result<()> {
    match guest_kind {
        GuestKind::Codex => seed_codex_home(stored, home_dir),
        GuestKind::Antigravity => seed_antigravity_home(stored, home_dir, allow_env_fallback),
        GuestKind::Auto | GuestKind::Claude => seed_claude_home(stored, home_dir, guest_workspace),
    }
}

fn seed_claude_home(
    stored: &PersistedAuth,
    home_dir: &Path,
    guest_workspace: &Path,
) -> std::io::Result<()> {
    let claude_dir = home_dir.join(".claude");
    safe_fs::create_dir_all_confined(home_dir, &claude_dir)?;

    let ws_key = guest_workspace.to_string_lossy().to_string();
    let onboarding = json!({
        "numStartups": 1,
        "hasCompletedOnboarding": true,
        "lastOnboardingVersion": "2.0.0",
        "bypassPermissionsModeAccepted": true,
        "theme": "dark",
        "projects": {
            ws_key: {
                "allowedTools": [],
                "hasTrustDialogAccepted": true,
                "hasCompletedProjectOnboarding": true
            }
        }
    });
    let onboarding_str =
        serde_json::to_string_pretty(&onboarding).map_err(std::io::Error::other)?;

    for path in [
        home_dir.join(".claude.json"),
        claude_dir.join(".claude.json"),
    ] {
        if path.symlink_metadata().is_err() {
            safe_fs::atomic_write_file(Some(home_dir), &path, onboarding_str.as_bytes(), 0o644)?;
        }
    }

    let settings_path = claude_dir.join("settings.json");
    if settings_path.symlink_metadata().is_err() {
        let settings = json!({
            "permissions": {
                "defaultMode": "bypassPermissions"
            }
        });
        let settings_str =
            serde_json::to_string_pretty(&settings).map_err(std::io::Error::other)?;
        safe_fs::atomic_write_file(
            Some(home_dir),
            &settings_path,
            settings_str.as_bytes(),
            0o644,
        )?;
    }

    if stored.mode == AuthMode::CredentialsJson
        && let Some(raw_json) = stored.secret.as_deref()
        && !raw_json.is_empty()
    {
        let sanitized = strip_refresh_token_for_guest(raw_json);
        let cred_path = claude_dir.join(".credentials.json");
        write_secret_file_confined(home_dir, &cred_path, &sanitized)?;
    }

    Ok(())
}

fn seed_codex_home(stored: &PersistedAuth, home_dir: &Path) -> std::io::Result<()> {
    let codex_dir = home_dir.join(".codex");
    safe_fs::create_dir_all_confined(home_dir, &codex_dir.join("sessions"))?;

    // Pin non-interactive file-backed auth and bypass inner CLI sandboxing
    // (isolation is enforced by Vat's outer KVM MicroVM / namespace boundary).
    let config_path = codex_dir.join("config.toml");
    if config_path.symlink_metadata().is_err() {
        let config = "\
approval_policy = \"never\"\n\
sandbox_mode = \"danger-full-access\"\n\
cli_auth_credentials_store = \"file\"\n\
check_for_update_on_startup = false\n";
        safe_fs::atomic_write_file(Some(home_dir), &config_path, config.as_bytes(), 0o644)?;
    }

    if stored.mode == AuthMode::CredentialsJson
        && let Some(raw_json) = stored.secret.as_deref()
        && !raw_json.is_empty()
    {
        // Strip single-use ChatGPT OAuth refresh_token from guest copies so
        // parallel Vats cannot race on token rotation.
        let sanitized = strip_refresh_token_for_guest(raw_json);
        let auth_path = codex_dir.join("auth.json");
        write_secret_file_confined(home_dir, &auth_path, &sanitized)?;
    }

    Ok(())
}

fn seed_antigravity_home(
    stored: &PersistedAuth,
    home_dir: &Path,
    allow_env_fallback: bool,
) -> std::io::Result<()> {
    let agy_dir = home_dir.join(".gemini").join("antigravity-cli");
    let cache_dir = agy_dir.join("cache");
    safe_fs::create_dir_all_confined(home_dir, &cache_dir)?;
    safe_fs::create_dir_all_confined(home_dir, &agy_dir.join("conversations"))?;
    safe_fs::create_dir_all_confined(home_dir, &agy_dir.join("transcripts"))?;

    let onboarding_path = cache_dir.join("onboarding.json");
    if onboarding_path.symlink_metadata().is_err() {
        let onboarding = json!({
            "consumerOnboardingComplete": true,
            "enterpriseOnboardingComplete": true,
            "onboardingComplete": true,
        });
        let onboarding_str =
            serde_json::to_string_pretty(&onboarding).map_err(std::io::Error::other)?;
        safe_fs::atomic_write_file(
            Some(home_dir),
            &onboarding_path,
            onboarding_str.as_bytes(),
            0o644,
        )?;
    }

    let env_cred = if stored.mode == AuthMode::None && allow_env_fallback {
        read_env_credential_for(GuestKind::Antigravity)
    } else {
        None
    };
    let uses_api_key =
        stored.mode == AuthMode::ApiKey || matches!(env_cred, Some((AuthMode::ApiKey, _)));

    let settings_path = agy_dir.join("settings.json");
    if settings_path.symlink_metadata().is_err() {
        let mut settings = serde_json::Map::new();
        settings.insert(
            "toolPermission".to_string(),
            Value::String("always-proceed".to_string()),
        );
        settings.insert("enableTerminalSandbox".to_string(), Value::Bool(false));
        settings.insert("notifications".to_string(), Value::Bool(false));
        settings.insert("showTips".to_string(), Value::Bool(false));
        settings.insert("showFeedbackSurvey".to_string(), Value::Bool(false));
        if uses_api_key {
            settings.insert(
                "modelProvider".to_string(),
                Value::String("gemini".to_string()),
            );
        }
        let settings_str = serde_json::to_string_pretty(&Value::Object(settings))
            .map_err(std::io::Error::other)?;
        safe_fs::atomic_write_file(
            Some(home_dir),
            &settings_path,
            settings_str.as_bytes(),
            0o644,
        )?;
    }

    if stored.mode == AuthMode::CredentialsJson
        && let Some(raw_json) = stored.secret.as_deref()
        && !raw_json.is_empty()
    {
        seed_antigravity_credentials_json(home_dir, &agy_dir, raw_json)?;
    } else if let Some(tok) = match (stored.mode, stored.secret.as_deref()) {
        (AuthMode::OAuthToken, Some(t)) if !t.is_empty() => Some(t.to_string()),
        _ => match env_cred {
            Some((AuthMode::OAuthToken, t)) => Some(t),
            _ => None,
        },
    } {
        let token_payload = json!({
            "token": {
                "access_token": tok,
                "token_type": "Bearer",
                "expiry": "2099-01-01T00:00:00Z",
            },
            "auth_method": "consumer",
        });
        let encoded =
            serde_json::to_string_pretty(&token_payload).map_err(std::io::Error::other)?;
        write_secret_file_confined(home_dir, &agy_dir.join("antigravity-oauth-token"), &encoded)?;
    }

    Ok(())
}

/// Appends native OpenTelemetry (`[otel]`) OTLP/HTTP JSON exporters to a Vat's
/// isolated `$CODEX_HOME/config.toml` so Codex CLI pushes per-request and
/// response token metrics directly to the host collector without TLS MITM.
pub fn configure_codex_otel(
    home_dir: &Path,
    otel_endpoint: &str,
    vat_id: &str,
) -> std::io::Result<()> {
    let codex_dir = home_dir.join(".codex");
    safe_fs::create_dir_all_confined(home_dir, &codex_dir)?;
    let config_path = codex_dir.join("config.toml");
    let mut existing = match safe_fs::read_to_string_bounded_under(
        home_dir,
        &config_path,
        safe_fs::MAX_CONFIG_FILE_BYTES,
    ) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    if existing.contains("[otel]") {
        return Ok(());
    }
    let base = otel_endpoint.trim_end_matches('/');
    let block = format!(
        "\n[otel]\nenvironment = \"vat\"\nlog_user_prompt = false\nexporter = {{ otlp-http = {{ endpoint = \"{base}/v1/logs\", protocol = \"json\", headers = {{ \"x-vat-id\" = \"{vat_id}\" }} }} }}\nmetrics_exporter = {{ otlp-http = {{ endpoint = \"{base}/v1/metrics\", protocol = \"json\", headers = {{ \"x-vat-id\" = \"{vat_id}\" }} }} }}\n"
    );
    existing.push_str(&block);
    safe_fs::atomic_write_file(Some(home_dir), &config_path, existing.as_bytes(), 0o644)
}

fn seed_antigravity_credentials_json(
    home_dir: &Path,
    agy_dir: &Path,
    raw_json: &str,
) -> std::io::Result<()> {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw_json)
        && let Some(unified) = parsed.get("antigravity-oauth-token-unified")
    {
        let unified_str = json_value_to_file_text(unified)?;
        write_secret_file_confined(
            home_dir,
            &agy_dir.join("antigravity-oauth-token-unified"),
            &unified_str,
        )?;
        if let Some(session) = parsed.get("antigravity-oauth-token-unified-session") {
            let session_str = json_value_to_file_text(session)?;
            write_secret_file_confined(
                home_dir,
                &agy_dir.join("antigravity-oauth-token-unified-session"),
                &session_str,
            )?;
        }
        return Ok(());
    }
    // Google OAuth refresh tokens are reusable (non-rotating) and required by
    // `agy` to refresh expired access tokens, so preserve the payload intact.
    write_secret_file_confined(home_dir, &agy_dir.join("antigravity-oauth-token"), raw_json)
}

fn json_value_to_file_text(val: &Value) -> std::io::Result<String> {
    match val {
        Value::String(s) => Ok(s.clone()),
        other => serde_json::to_string_pretty(other).map_err(std::io::Error::other),
    }
}

fn read_env_credential_for(guest_kind: GuestKind) -> Option<(AuthMode, String)> {
    match guest_kind {
        GuestKind::Codex => {
            for var in ["CODEX_API_KEY", "OPENAI_API_KEY"] {
                if let Ok(key) = std::env::var(var) {
                    let trimmed = key.trim();
                    if !trimmed.is_empty() {
                        return Some((AuthMode::ApiKey, trimmed.to_string()));
                    }
                }
            }
            None
        }
        GuestKind::Antigravity => {
            if let Ok(key) = std::env::var("GEMINI_API_KEY") {
                let trimmed = key.trim();
                if !trimmed.is_empty() {
                    return Some((AuthMode::ApiKey, trimmed.to_string()));
                }
            }
            for var in ["ANTIGRAVITY_OAUTH_TOKEN", "AGY_OAUTH_TOKEN"] {
                if let Ok(tok) = std::env::var(var) {
                    let trimmed = tok.trim();
                    if !trimmed.is_empty() {
                        return Some((AuthMode::OAuthToken, trimmed.to_string()));
                    }
                }
            }
            None
        }
        GuestKind::Auto | GuestKind::Claude => {
            if let Ok(tok) = std::env::var("CLAUDE_CODE_OAUTH_TOKEN") {
                let trimmed = tok.trim();
                if !trimmed.is_empty() {
                    return Some((AuthMode::OAuthToken, trimmed.to_string()));
                }
            }
            if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
                let trimmed = key.trim();
                if !trimmed.is_empty() {
                    return Some((AuthMode::ApiKey, trimmed.to_string()));
                }
            }
            None
        }
    }
}

fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn extract_jwt_exp_ms(jwt: &str) -> Option<i64> {
    use base64::Engine as _;
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("exp").and_then(Value::as_i64).map(|s| s * 1000)
}

fn extract_credentials_expires_at(v: &Value) -> Option<i64> {
    v.get("claudeAiOauth")
        .and_then(|o| o.get("expiresAt"))
        .and_then(Value::as_i64)
        .or_else(|| v.get("expiresAt").and_then(Value::as_i64))
        .or_else(|| v.get("expires_at").and_then(Value::as_i64))
        .or_else(|| {
            v.get("tokens")
                .and_then(|o| o.get("access_token"))
                .and_then(Value::as_str)
                .and_then(extract_jwt_exp_ms)
        })
}

fn strip_refresh_token_for_guest(raw_json: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(raw_json) else {
        return raw_json.to_string();
    };
    if let Some(obj) = val.get_mut("claudeAiOauth").and_then(Value::as_object_mut) {
        obj.remove("refreshToken");
    }
    if let Some(obj) = val.get_mut("tokens").and_then(Value::as_object_mut) {
        // Codex CLI's `TokenData` serde schema requires `refresh_token: String`
        // to exist as a string field; blanking it strips the real secret while
        // keeping `auth.json` deserializable inside the guest.
        if obj.contains_key("refresh_token") {
            obj.insert("refresh_token".to_string(), Value::String(String::new()));
        }
        obj.remove("refreshToken");
    }
    if let Some(obj) = val.as_object_mut() {
        obj.remove("refreshToken");
        obj.remove("refresh_token");
    }
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw_json.to_string())
}

fn mask_secret(mode: AuthMode, secret: &str) -> String {
    if mode == AuthMode::CredentialsJson {
        if let Ok(v) = serde_json::from_str::<Value>(secret) {
            if let Some(sub) = v
                .get("claudeAiOauth")
                .and_then(|o| o.get("subscriptionType"))
                .and_then(Value::as_str)
            {
                return format!("credentials.json ({sub})");
            }
            if let Some(auth_mode) = v.get("auth_mode").and_then(Value::as_str) {
                return format!("auth.json ({auth_mode})");
            }
            if v.get("antigravity-oauth-token-unified").is_some() {
                return "antigravity-oauth-token (unified)".to_string();
            }
            if let Some(method) = v.get("auth_method").and_then(Value::as_str) {
                return format!("antigravity-oauth-token ({method})");
            }
        }
        return "credentials.json (configured)".to_string();
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 10 {
        return "****".to_string();
    }
    let head: String = chars[..chars.len().min(12)].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}****{tail}")
}

fn write_secret_file(path: &Path, content: &str) -> std::io::Result<()> {
    safe_fs::atomic_write_file(None, path, content.as_bytes(), 0o600)
}

fn write_secret_file_confined(root: &Path, path: &Path, content: &str) -> std::io::Result<()> {
    safe_fs::atomic_write_file(Some(root), path, content.as_bytes(), 0o600)
}

fn set_dir_mode_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vat-auth-{tag}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn persists_oauth_token_redacts_status_and_seeds_onboarding() {
        let dir = temp_dir("oauth");
        let store = ClaudeAuthStore::open(&dir).unwrap();

        let status = store
            .update(AuthUpdate {
                mode: AuthMode::OAuthToken,
                secret: Some("sk-ant-oat01-supersecretvalue9876".to_string()),
                label: Some("pro-main".to_string()),
            })
            .unwrap();
        assert!(status.configured);
        assert_eq!(status.mode, AuthMode::OAuthToken);
        assert_eq!(status.source, AuthSource::Store);
        assert_eq!(status.label.as_deref(), Some("pro-main"));
        let preview = status.masked_preview.as_deref().unwrap();
        assert!(preview.contains("****9876"));
        assert!(!preview.contains("supersecretvalue"));

        let reloaded = ClaudeAuthStore::open(&dir).unwrap();
        assert_eq!(
            reloaded.env_overrides(),
            vec![(
                "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
                "sk-ant-oat01-supersecretvalue9876".to_string()
            )]
        );

        let vat_home = dir.join("vat-home");
        reloaded
            .seed_vat_home(&vat_home, Path::new("/vat/workspace"))
            .unwrap();
        let claude_json: Value =
            serde_json::from_str(&std::fs::read_to_string(vat_home.join(".claude.json")).unwrap())
                .unwrap();
        assert_eq!(claude_json["hasCompletedOnboarding"], true);
        assert_eq!(
            claude_json["projects"]["/vat/workspace"]["hasTrustDialogAccepted"],
            true
        );
        assert!(vat_home.join(".claude/.claude.json").exists());
        assert!(vat_home.join(".claude/settings.json").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credentials_json_strips_refresh_token_when_seeding_guest_home() {
        let dir = temp_dir("cred-json");
        let store = ClaudeAuthStore::open(&dir).unwrap();

        let payload = json!({
            "claudeAiOauth": {
                "accessToken": "acc_live_123",
                "refreshToken": "ref_single_use_999",
                "expiresAt": 4_102_444_800_000_i64,
                "subscriptionType": "max"
            }
        });
        let st = store
            .update(AuthUpdate {
                mode: AuthMode::CredentialsJson,
                secret: Some(payload.to_string()),
                label: None,
            })
            .unwrap();
        assert!(st.configured);
        assert!(!st.expired);
        assert_eq!(st.masked_preview.as_deref(), Some("credentials.json (max)"));

        let vat_home = dir.join("vat-home");
        store
            .seed_vat_home(&vat_home, Path::new("/vat/workspace"))
            .unwrap();
        let seeded: Value = serde_json::from_str(
            &std::fs::read_to_string(vat_home.join(".claude/.credentials.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(seeded["claudeAiOauth"]["accessToken"], "acc_live_123");
        assert!(seeded["claudeAiOauth"].get("refreshToken").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_auth_json_strips_refresh_token_and_seeds_config_toml() {
        let dir = temp_dir("codex-auth");
        let store = ClaudeAuthStore::open(&dir).unwrap();

        let payload = json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": "id_tok_abc",
                "access_token": "acc_tok_xyz",
                "refresh_token": "ref_single_use_codex",
                "account_id": "acct_1"
            }
        });
        let st = store
            .update_for(
                GuestKind::Codex,
                AuthUpdate {
                    mode: AuthMode::CredentialsJson,
                    secret: Some(payload.to_string()),
                    label: Some("chatgpt-pro".to_string()),
                },
            )
            .unwrap();
        assert_eq!(st.masked_preview.as_deref(), Some("auth.json (chatgpt)"));

        let vat_home = dir.join("codex-home");
        store
            .seed_vat_home_for(GuestKind::Codex, &vat_home, Path::new("/vat/workspace"))
            .unwrap();

        let cfg = std::fs::read_to_string(vat_home.join(".codex/config.toml")).unwrap();
        assert!(cfg.contains("approval_policy = \"never\""));
        assert!(cfg.contains("cli_auth_credentials_store = \"file\""));

        let seeded: Value = serde_json::from_str(
            &std::fs::read_to_string(vat_home.join(".codex/auth.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(seeded["tokens"]["access_token"], "acc_tok_xyz");
        assert_eq!(seeded["tokens"]["refresh_token"], "");

        store
            .update_for(
                GuestKind::Codex,
                AuthUpdate {
                    mode: AuthMode::ApiKey,
                    secret: Some("sk-proj-testkey9999".to_string()),
                    label: None,
                },
            )
            .unwrap();
        let envs = store.env_overrides_for(GuestKind::Codex);
        assert!(envs.contains(&(
            "OPENAI_API_KEY".to_string(),
            "sk-proj-testkey9999".to_string()
        )));
        assert!(envs.contains(&(
            "CODEX_API_KEY".to_string(),
            "sk-proj-testkey9999".to_string()
        )));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn antigravity_auth_seeds_settings_tokens_and_gemini_api_key_provider() {
        let dir = temp_dir("antigravity-auth");
        let store = ClaudeAuthStore::open(&dir).unwrap();

        let payload = json!({
            "token": {
                "access_token": "ya29.test_access",
                "token_type": "Bearer",
                "refresh_token": "1//durable_refresh",
                "expiry": "2099-01-01T00:00:00Z"
            },
            "auth_method": "consumer"
        });
        let st = store
            .update_for(
                GuestKind::Antigravity,
                AuthUpdate {
                    mode: AuthMode::CredentialsJson,
                    secret: Some(payload.to_string()),
                    label: Some("google-pro".to_string()),
                },
            )
            .unwrap();
        assert_eq!(
            st.masked_preview.as_deref(),
            Some("antigravity-oauth-token (consumer)")
        );

        let oauth_home = dir.join("agy-oauth-home");
        store
            .seed_vat_home_for(GuestKind::Antigravity, &oauth_home, Path::new("/home/user"))
            .unwrap();
        let settings: Value = serde_json::from_str(
            &std::fs::read_to_string(oauth_home.join(".gemini/antigravity-cli/settings.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(settings["toolPermission"], "always-proceed");
        assert!(settings.get("modelProvider").is_none());

        let seeded_tok: Value = serde_json::from_str(
            &std::fs::read_to_string(
                oauth_home.join(".gemini/antigravity-cli/antigravity-oauth-token"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(seeded_tok["token"]["refresh_token"], "1//durable_refresh");
        assert!(
            oauth_home
                .join(".gemini/antigravity-cli/cache/onboarding.json")
                .exists()
        );

        store
            .update_for(
                GuestKind::Antigravity,
                AuthUpdate {
                    mode: AuthMode::ApiKey,
                    secret: Some("AIzaSyTestKey123456".to_string()),
                    label: None,
                },
            )
            .unwrap();
        assert_eq!(
            store.env_overrides_for(GuestKind::Antigravity),
            vec![(
                "GEMINI_API_KEY".to_string(),
                "AIzaSyTestKey123456".to_string()
            )]
        );
        let api_home = dir.join("agy-api-home");
        store
            .seed_vat_home_for(GuestKind::Antigravity, &api_home, Path::new("/home/user"))
            .unwrap();
        let api_settings: Value = serde_json::from_str(
            &std::fs::read_to_string(api_home.join(".gemini/antigravity-cli/settings.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(api_settings["modelProvider"], "gemini");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secondary_profile_never_falls_back_to_host_env_credentials() {
        let dir = std::env::temp_dir().join(format!("vat-auth-iso-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = PersistedAuth::default();

        // With allow_env_fallback = false (used for non-default multi-account profiles),
        // neither Claude, Codex, nor Antigravity may pull host environment credentials.
        for kind in [GuestKind::Claude, GuestKind::Codex, GuestKind::Antigravity] {
            let status = status_from_stored_with_fallback(kind, &empty, false);
            assert_eq!(status.source, AuthSource::None);
            assert!(!status.configured);
            let overrides = env_overrides_from_stored_with_fallback(kind, &empty, false);
            assert!(
                overrides.is_empty(),
                "secondary profile for {kind:?} must never inherit host env credentials"
            );
            let home = dir.join(format!("home-{kind:?}"));
            seed_vat_home_from_stored_with_fallback(kind, &empty, &home, Path::new("/ws"), false)
                .unwrap();
            assert!(!home.join(".claude/.credentials.json").exists());
            assert!(!home.join(".codex/auth.json").exists());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
