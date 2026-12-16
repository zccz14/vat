//! Host-side Claude account credential & non-interactive onboarding store.
//!
//! Keeps long-lived subscription OAuth tokens (`CLAUDE_CODE_OAUTH_TOKEN` from
//! `claude setup-token`), Anthropic API keys (`ANTHROPIC_API_KEY`), or raw
//! `~/.claude/.credentials.json` blobs centralized on the host under
//! `<data_dir>/auth/claude-auth.json` (mode `0600`). Every Vat receives:
//! - Pre-seeded `.claude.json` & `.claude/settings.json` so unmodified `claude`
//!   never blocks on first-run onboarding or workspace trust prompts;
//! - Ephemeral credential injection (env var or `.credentials.json`) without
//!   ever exposing raw secrets over read-only telemetry endpoints.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::clock::now_unix_ms;

/// Credential mode configured for guest Claude Code CLI sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    None,
    /// Long-lived Claude Pro/Max subscription token (`claude setup-token`),
    /// injected as `CLAUDE_CODE_OAUTH_TOKEN`.
    #[serde(rename = "oauth_token")]
    OAuthToken,
    /// Anthropic Console key, injected as `ANTHROPIC_API_KEY`.
    ApiKey,
    /// Raw Claude Code `.credentials.json` JSON payload seeded into
    /// `<home>/.claude/.credentials.json` (mode `0600`).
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
struct PersistedAuth {
    mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
    #[serde(default)]
    updated_at_ms: i64,
}

/// Payload accepted by `PUT /v1/auth` to configure or clear Claude credentials.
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

/// Host-side centralized Claude credential manager with serialized refresh lock.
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

    /// Updates and atomically persists host Claude credentials (mode `0600`).
    pub fn update(&self, req: AuthUpdate) -> Result<AuthStatus, String> {
        let now = now_unix_ms();
        let next = match req.mode {
            AuthMode::None => PersistedAuth {
                mode: AuthMode::None,
                secret: None,
                label: None,
                expires_at_ms: None,
                updated_at_ms: now,
            },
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
                PersistedAuth {
                    mode: req.mode,
                    secret: Some(token),
                    label: clean_opt(req.label),
                    expires_at_ms: None,
                    updated_at_ms: now,
                }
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
                let parsed: Value = serde_json::from_str(raw)
                    .map_err(|e| format!("invalid credentials JSON: {e}"))?;
                if !parsed.is_object() {
                    return Err("credentials JSON must be an object".to_string());
                }
                let expires_at_ms = extract_credentials_expires_at(&parsed);
                let normalized = serde_json::to_string_pretty(&parsed)
                    .map_err(|e| format!("serialize credentials JSON: {e}"))?;
                PersistedAuth {
                    mode: AuthMode::CredentialsJson,
                    secret: Some(normalized),
                    label: clean_opt(req.label),
                    expires_at_ms,
                    updated_at_ms: now,
                }
            }
        };

        self.write_persisted(&next)
            .map_err(|e| format!("persist auth store: {e}"))?;
        if let Ok(mut guard) = self.state.write() {
            *guard = next;
        }
        Ok(self.status())
    }

    /// Clears any stored credentials (reverts to env fallback or unconfigured).
    pub fn clear(&self) -> Result<AuthStatus, String> {
        self.update(AuthUpdate {
            mode: AuthMode::None,
            secret: None,
            label: None,
        })
    }

    /// Returns a redacted status snapshot suitable for UI and telemetry.
    pub fn status(&self) -> AuthStatus {
        let now = now_unix_ms();
        let stored = self.state.read().map(|g| g.clone()).unwrap_or_default();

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
                label: stored.label,
                expires_at_ms: stored.expires_at_ms,
                expired,
                onboarding_seeded: true,
                updated_at_ms: stored.updated_at_ms,
            };
        }

        if let Some((mode, val)) = read_env_credential() {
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

    /// Returns environment variable overrides to inject into a guest Vat.
    pub fn env_overrides(&self) -> Vec<(String, String)> {
        let stored = self.state.read().map(|g| g.clone()).unwrap_or_default();
        match (stored.mode, stored.secret) {
            (AuthMode::OAuthToken, Some(tok)) if !tok.is_empty() => {
                vec![("CLAUDE_CODE_OAUTH_TOKEN".to_string(), tok)]
            }
            (AuthMode::ApiKey, Some(key)) if !key.is_empty() => {
                vec![("ANTHROPIC_API_KEY".to_string(), key)]
            }
            (AuthMode::CredentialsJson, Some(_)) => Vec::new(),
            _ => match read_env_credential() {
                Some((AuthMode::OAuthToken, tok)) => {
                    vec![("CLAUDE_CODE_OAUTH_TOKEN".to_string(), tok)]
                }
                Some((AuthMode::ApiKey, key)) => vec![("ANTHROPIC_API_KEY".to_string(), key)],
                _ => Vec::new(),
            },
        }
    }

    /// Pre-seeds a Vat's isolated `HOME` directory with non-interactive Claude
    /// Code onboarding/trust files (and `.credentials.json` when configured in
    /// `CredentialsJson` mode) so unmodified `claude` never stalls on first-run
    /// setup dialogs.
    pub fn seed_vat_home(&self, home_dir: &Path, guest_workspace: &Path) -> std::io::Result<()> {
        let claude_dir = home_dir.join(".claude");
        std::fs::create_dir_all(&claude_dir)?;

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

        // Claude Code checks both `$HOME/.claude.json` and `$CLAUDE_CONFIG_DIR/.claude.json`
        // depending on whether `CLAUDE_CONFIG_DIR` is set.
        for path in [
            home_dir.join(".claude.json"),
            claude_dir.join(".claude.json"),
        ] {
            if !path.exists() {
                std::fs::write(&path, &onboarding_str)?;
            }
        }

        let settings_path = claude_dir.join("settings.json");
        if !settings_path.exists() {
            let settings = json!({
                "permissions": {
                    "defaultMode": "bypassPermissions"
                }
            });
            let settings_str =
                serde_json::to_string_pretty(&settings).map_err(std::io::Error::other)?;
            std::fs::write(&settings_path, settings_str)?;
        }

        let stored = self.state.read().map(|g| g.clone()).unwrap_or_default();
        if stored.mode == AuthMode::CredentialsJson
            && let Some(raw_json) = stored.secret.as_deref()
            && !raw_json.is_empty()
        {
            // Strip refreshToken from guest-visible copy so parallel Vats cannot
            // race on single-use refresh token rotation.
            let sanitized = strip_refresh_token_for_guest(raw_json);
            let cred_path = claude_dir.join(".credentials.json");
            write_secret_file(&cred_path, &sanitized)?;
        }

        Ok(())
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

fn read_env_credential() -> Option<(AuthMode, String)> {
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

fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn extract_credentials_expires_at(v: &Value) -> Option<i64> {
    v.get("claudeAiOauth")
        .and_then(|o| o.get("expiresAt"))
        .and_then(Value::as_i64)
        .or_else(|| v.get("expiresAt").and_then(Value::as_i64))
}

fn strip_refresh_token_for_guest(raw_json: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(raw_json) else {
        return raw_json.to_string();
    };
    if let Some(obj) = val.get_mut("claudeAiOauth").and_then(Value::as_object_mut) {
        obj.remove("refreshToken");
    }
    if let Some(obj) = val.as_object_mut() {
        obj.remove("refreshToken");
    }
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw_json.to_string())
}

fn mask_secret(mode: AuthMode, secret: &str) -> String {
    if mode == AuthMode::CredentialsJson {
        if let Ok(v) = serde_json::from_str::<Value>(secret)
            && let Some(sub) = v
                .get("claudeAiOauth")
                .and_then(|o| o.get("subscriptionType"))
                .and_then(Value::as_str)
        {
            return format!("credentials.json ({sub})");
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
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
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

        // Re-opening reads persisted state back.
        let reloaded = ClaudeAuthStore::open(&dir).unwrap();
        assert_eq!(
            reloaded.env_overrides(),
            vec![(
                "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
                "sk-ant-oat01-supersecretvalue9876".to_string()
            )]
        );

        // Seeding vat home writes onboarding & settings files.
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
}
