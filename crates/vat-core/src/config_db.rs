//! Host-side SQLite configuration & credential store (`default.sqlite3`).
//!
//! Enables a single `vat` instance to host multiple heterogeneous guest profiles
//! (e.g. Claude Code, OpenAI Codex CLI, Google Antigravity CLI, or multiple
//! accounts/configurations of the same family) simultaneously, each with its own
//! binary, driver mode, model routing patterns, optional KVM ext4 rootfs,
//! fail-closed egress allowlist, upstream proxy override, and isolated credentials.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::auth::{
    AuthMode, AuthStatus, AuthUpdate, PersistedAuth, build_persisted_auth,
    status_from_stored_with_fallback,
};
use crate::clock::now_unix_ms;
use crate::egress::{EgressPolicy, UpstreamProxyConfig};
use crate::egress_preflight::{EgressPreflightStatus, sanitize_locale, sanitize_timezone};
use crate::fs_layout::GuestKind;
use crate::guest_identity::GuestIdentity;
use crate::proxy_dial::HOST_NODE_ID;
use crate::proxy_mesh::{EdgeQuality, ResolvedRouteView};
use crate::runtime::{DriverMode, resolve_proxy_model};
use crate::safe_fs;

#[derive(Debug, Error)]
pub enum ConfigDbError {
    #[error("invalid profile configuration: {0}")]
    InvalidInput(String),
    #[error("profile not found: {0}")]
    NotFound(String),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Persisted configuration for one runnable guest CLI profile inside a single
/// multi-guest `vat` host instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestProfile {
    pub id: String,
    pub label: String,
    pub guest_kind: GuestKind,
    pub enabled: bool,
    pub is_default: bool,
    pub guest_program: String,
    #[serde(default)]
    pub guest_args: Vec<String>,
    pub driver_mode: DriverMode,
    #[serde(default)]
    pub model_patterns: Vec<String>,
    #[serde(default)]
    pub exposed_models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvm_rootfs_path: Option<String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_identity: Option<GuestIdentity>,
    #[serde(default)]
    pub egress_preflight_required: bool,
    #[serde(default = "default_true")]
    pub auto_align_timezone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_preflight_status: Option<EgressPreflightStatus>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl GuestProfile {
    /// Effective model routing patterns (falling back to family defaults when
    /// none were explicitly configured).
    pub fn effective_model_patterns(&self) -> Vec<String> {
        if self.model_patterns.is_empty() {
            default_model_patterns(self.guest_kind)
        } else {
            self.model_patterns.clone()
        }
    }

    /// Effective upstream models exposed on `GET /v1/models` (without proxy suffix).
    pub fn effective_exposed_models(&self) -> Vec<String> {
        if self.exposed_models.is_empty() {
            default_exposed_models(self.guest_kind)
        } else {
            self.exposed_models.clone()
        }
    }

    /// Effective fail-closed L3/L4 egress policy for this profile.
    pub fn build_egress_policy(
        &self,
        fallback_upstream: Option<UpstreamProxyConfig>,
        allow_private_ips: bool,
    ) -> Result<EgressPolicy, ConfigDbError> {
        let upstream = match self.upstream_proxy_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Some(
                UpstreamProxyConfig::parse(url)
                    .map_err(|e| ConfigDbError::InvalidInput(format!("upstream_proxy_url: {e}")))?,
            ),
            _ => fallback_upstream,
        };
        let mut policy = if self.egress_allow.is_empty() {
            EgressPolicy::for_guest(self.guest_kind)
        } else {
            EgressPolicy::with_allowed(self.egress_allow.iter().cloned(), allow_private_ips)
        };
        policy.allow_private_ips = allow_private_ips;
        Ok(policy.with_upstream_proxy(upstream))
    }

    /// Effective guest `TZ` (explicit manual override > auto-aligned preflight timezone).
    pub fn effective_timezone(&self) -> Option<String> {
        if let Some(tz) = self.guest_timezone.as_deref().and_then(sanitize_timezone) {
            return Some(tz);
        }
        if self.auto_align_timezone {
            return self
                .egress_preflight_status
                .as_ref()
                .filter(|s| s.is_passed())
                .and_then(|s| s.timezone.as_deref())
                .and_then(sanitize_timezone);
        }
        None
    }

    /// Effective guest `LANG` (explicit manual override > auto-aligned preflight locale).
    pub fn effective_locale(&self) -> Option<String> {
        if let Some(loc) = self.guest_locale.as_deref().and_then(sanitize_locale) {
            return Some(loc);
        }
        if self.auto_align_timezone {
            return self
                .egress_preflight_status
                .as_ref()
                .filter(|s| s.is_passed())
                .and_then(|s| s.locale.as_deref())
                .and_then(sanitize_locale);
        }
        None
    }

    /// Whether the profile's fail-closed egress gate is currently open.
    pub fn egress_gate_open(&self) -> bool {
        !self.egress_preflight_required
            || self
                .egress_preflight_status
                .as_ref()
                .is_some_and(EgressPreflightStatus::is_passed)
    }
}

/// Control-plane payload accepted by `POST /v1/profiles` and `PUT /v1/profiles/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestProfileInput {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    pub guest_kind: GuestKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub guest_program: Option<String>,
    #[serde(default)]
    pub guest_args: Vec<String>,
    #[serde(default)]
    pub driver_mode: Option<DriverMode>,
    #[serde(default)]
    pub model_patterns: Vec<String>,
    #[serde(default)]
    pub exposed_models: Vec<String>,
    #[serde(default)]
    pub kvm_rootfs_path: Option<String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
    #[serde(default)]
    pub egress_proxy_id: Option<String>,
    #[serde(default)]
    pub upstream_proxy_url: Option<String>,
    #[serde(default)]
    pub egress_preflight_required: bool,
    #[serde(default = "default_true")]
    pub auto_align_timezone: bool,
    #[serde(default)]
    pub guest_timezone: Option<String>,
    #[serde(default)]
    pub guest_locale: Option<String>,
}

fn default_true() -> bool {
    true
}

/// API-safe view combining a `GuestProfile` with its redacted credential status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressProxyRecord {
    pub id: String,
    pub label: String,
    pub proxy_url: String,
    pub insecure_skip_verify: bool,
    pub relay_enabled: bool,
    pub probe_status: Option<EgressPreflightStatus>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl EgressProxyRecord {
    pub fn to_upstream_config(&self) -> Result<UpstreamProxyConfig, ConfigDbError> {
        let mut cfg = UpstreamProxyConfig::parse(&self.proxy_url)
            .map_err(|e| ConfigDbError::InvalidInput(format!("proxy_url: {e}")))?;
        cfg.insecure_skip_verify = self.insecure_skip_verify;
        Ok(cfg)
    }

    pub fn to_view(&self, profiles_count: usize) -> EgressProxyView {
        let proxy_hint = UpstreamProxyConfig::parse(&self.proxy_url)
            .map(|c| c.redacted_url())
            .unwrap_or_else(|_| "<invalid-proxy>".to_string());
        EgressProxyView {
            id: self.id.clone(),
            label: self.label.clone(),
            proxy_hint,
            insecure_skip_verify: self.insecure_skip_verify,
            relay_enabled: self.relay_enabled,
            probe_status: self.probe_status.clone(),
            active_route: None,
            profiles_count,
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressProxyView {
    pub id: String,
    pub label: String,
    pub proxy_hint: String,
    pub insecure_skip_verify: bool,
    #[serde(default = "default_true")]
    pub relay_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_status: Option<EgressPreflightStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_route: Option<ResolvedRouteView>,
    pub profiles_count: usize,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProxyInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    pub proxy_url: String,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default = "default_true")]
    pub relay_enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressProxyUpdateInput {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: Option<bool>,
    #[serde(default)]
    pub relay_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileView {
    #[serde(flatten)]
    pub profile: GuestProfile,
    pub effective_model_patterns: Vec<String>,
    pub effective_exposed_models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_locale: Option<String>,
    pub egress_gate_open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy: Option<EgressProxyView>,
    pub auth: AuthStatus,
}

/// Resolved routing target for an inbound model request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfileRoute {
    pub profile: GuestProfile,
    pub upstream_model: String,
    pub exposed_model: String,
}

pub fn default_program_for_guest(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Codex => "codex",
        GuestKind::Antigravity => "agy",
        GuestKind::Auto | GuestKind::Claude => "claude",
    }
}

pub fn default_driver_for_guest(kind: GuestKind) -> DriverMode {
    match kind {
        GuestKind::Codex => DriverMode::PerTurn,
        GuestKind::Auto | GuestKind::Claude | GuestKind::Antigravity => DriverMode::Persistent,
    }
}

pub fn default_model_for_guest(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Codex => "gpt-5.4",
        GuestKind::Antigravity => "gemini-3.1-pro-preview",
        GuestKind::Auto | GuestKind::Claude => "claude-opus-4-6",
    }
}

pub fn default_model_patterns(kind: GuestKind) -> Vec<String> {
    match kind {
        GuestKind::Codex => vec![
            "gpt-*".to_string(),
            "o1*".to_string(),
            "o3*".to_string(),
            "o4*".to_string(),
            "codex-*".to_string(),
        ],
        GuestKind::Antigravity => vec!["gemini-*".to_string(), "antigravity-*".to_string()],
        GuestKind::Auto | GuestKind::Claude => vec!["claude-*".to_string()],
    }
}

pub fn normalize_guest_kind(kind: GuestKind) -> GuestKind {
    match kind {
        GuestKind::Codex => GuestKind::Codex,
        GuestKind::Antigravity => GuestKind::Antigravity,
        GuestKind::Auto | GuestKind::Claude => GuestKind::Claude,
    }
}

pub fn native_protocol_for_guest(kind: GuestKind) -> &'static str {
    match normalize_guest_kind(kind) {
        GuestKind::Codex => "openai-responses",
        GuestKind::Antigravity => "google-gemini",
        GuestKind::Auto | GuestKind::Claude => "anthropic-messages",
    }
}

pub fn native_endpoint_for_guest(kind: GuestKind) -> &'static str {
    match normalize_guest_kind(kind) {
        GuestKind::Codex => "/v1/responses",
        GuestKind::Antigravity => "/v1beta/models/{model}:generateContent",
        GuestKind::Auto | GuestKind::Claude => "/v1/messages",
    }
}

pub fn default_exposed_models(kind: GuestKind) -> Vec<String> {
    match kind {
        GuestKind::Codex => vec![
            "gpt-5.4".to_string(),
            "gpt-5.4-mini".to_string(),
            "gpt-5.3-codex".to_string(),
            "gpt-6.3-astra".to_string(),
        ],
        GuestKind::Antigravity => vec![
            "gemini-3.1-pro-preview".to_string(),
            "gemini-3.8-flash-high".to_string(),
            "gemini-4-neon-xhigh".to_string(),
        ],
        GuestKind::Auto | GuestKind::Claude => vec![
            "claude-opus-4-6".to_string(),
            "claude-sonnet-4-6".to_string(),
            "claude-haiku-4-5".to_string(),
        ],
    }
}

/// Reason why a request failed strict native-protocol profile routing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileRouteError {
    #[error("no enabled guest profile is configured")]
    NoEnabledProfiles,
    #[error(
        "no enabled {guest} profile is configured for native endpoint `{endpoint}` (protocol `{protocol}`); vat does not translate protocols across guests",
        guest = required_guest.as_str(),
        endpoint = native_endpoint_for_guest(*required_guest),
        protocol = native_protocol_for_guest(*required_guest)
    )]
    NoEnabledProfileForGuest { required_guest: GuestKind },
    #[error(
        "protocol mismatch: model `{requested_model}` targets {matched} guest{profile_hint} (native endpoint `{target_endpoint}`, protocol `{target_protocol}`), which is rejected on {required} endpoint `{required_endpoint}`; vat does not perform protocol translation",
        matched = matched_guest.as_str(),
        profile_hint = matched_profile_id
            .as_deref()
            .map(|id| format!(" profile `{id}`"))
            .unwrap_or_default(),
        target_endpoint = native_endpoint_for_guest(*matched_guest),
        target_protocol = native_protocol_for_guest(*matched_guest),
        required = required_guest.as_str(),
        required_endpoint = native_endpoint_for_guest(*required_guest)
    )]
    ProtocolMismatch {
        requested_model: String,
        required_guest: GuestKind,
        matched_guest: GuestKind,
        matched_profile_id: Option<String>,
    },
}

/// Resolves an inbound requested model string strictly to an enabled `GuestProfile`
/// belonging to `required_guest`. Cross-guest / cross-protocol requests are rejected
/// with `ProfileRouteError::ProtocolMismatch` because Vat does not translate protocols.
///
/// Precedence:
/// 1. Explicit `<profile_id>/<model>` prefix targeting an enabled profile (rejected if guest kind differs).
/// 2. Exact match against a profile's effective `exposed_models` (with or without `model_suffix`).
/// 3. Longest prefix/wildcard match against `model_patterns` (e.g. `claude-*`, `gpt-*`, `gemini-*`).
/// 4. Built-in default pattern check for other guest families (rejects obvious cross-vendor models).
/// 5. Fallback to the enabled `is_default` profile (or first enabled profile) within `required_guest`.
pub fn resolve_profile_for_guest(
    profiles: &[GuestProfile],
    requested_model: &str,
    model_suffix: &str,
    required_guest: GuestKind,
) -> Result<ResolvedProfileRoute, ProfileRouteError> {
    let required = normalize_guest_kind(required_guest);
    let enabled: Vec<&GuestProfile> = profiles.iter().filter(|p| p.enabled).collect();
    if enabled.is_empty() {
        return Err(ProfileRouteError::NoEnabledProfiles);
    }

    let trimmed = requested_model.trim();
    if let Some((prefix_id, rest)) = trimmed.split_once('/')
        && !prefix_id.is_empty()
        && !rest.is_empty()
        && let Some(profile) = enabled.iter().copied().find(|p| p.id == prefix_id)
    {
        let matched = normalize_guest_kind(profile.guest_kind);
        if matched != required {
            return Err(ProfileRouteError::ProtocolMismatch {
                requested_model: trimmed.to_string(),
                required_guest: required,
                matched_guest: matched,
                matched_profile_id: Some(profile.id.clone()),
            });
        }
        let (upstream, exposed) = resolve_proxy_model(rest, model_suffix);
        return Ok(ResolvedProfileRoute {
            profile: profile.clone(),
            upstream_model: upstream,
            exposed_model: exposed,
        });
    }

    let (upstream, exposed) = resolve_proxy_model(trimmed, model_suffix);
    if !upstream.is_empty() {
        // 2. Exact match against exposed_models (prefer same guest, reject if only another guest matches).
        if let Some(profile) = enabled.iter().copied().find(|p| {
            normalize_guest_kind(p.guest_kind) == required
                && p.effective_exposed_models()
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&upstream) || m.eq_ignore_ascii_case(trimmed))
        }) {
            return Ok(ResolvedProfileRoute {
                profile: profile.clone(),
                upstream_model: upstream,
                exposed_model: exposed,
            });
        }
        if let Some(other) = enabled.iter().copied().find(|p| {
            normalize_guest_kind(p.guest_kind) != required
                && p.effective_exposed_models()
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&upstream) || m.eq_ignore_ascii_case(trimmed))
        }) {
            return Err(ProfileRouteError::ProtocolMismatch {
                requested_model: trimmed.to_string(),
                required_guest: required,
                matched_guest: normalize_guest_kind(other.guest_kind),
                matched_profile_id: Some(other.id.clone()),
            });
        }

        // 3. Longest matching pattern across enabled profiles (ties favor required_guest).
        let mut best: Option<(usize, bool, &GuestProfile)> = None;
        for profile in &enabled {
            let same_guest = normalize_guest_kind(profile.guest_kind) == required;
            for pat in profile.effective_model_patterns() {
                if let Some(score) = pattern_match_score(&pat, &upstream)
                    && best.is_none_or(|(best_score, best_same, _)| {
                        score > best_score || (score == best_score && same_guest && !best_same)
                    })
                {
                    best = Some((score, same_guest, *profile));
                }
            }
        }
        if let Some((_, same_guest, profile)) = best {
            if !same_guest {
                return Err(ProfileRouteError::ProtocolMismatch {
                    requested_model: trimmed.to_string(),
                    required_guest: required,
                    matched_guest: normalize_guest_kind(profile.guest_kind),
                    matched_profile_id: Some(profile.id.clone()),
                });
            }
            return Ok(ResolvedProfileRoute {
                profile: profile.clone(),
                upstream_model: upstream,
                exposed_model: exposed,
            });
        }

        // 4. Reject obvious cross-vendor models even when that vendor has no profile yet.
        for other_kind in [GuestKind::Claude, GuestKind::Codex, GuestKind::Antigravity] {
            if other_kind == required {
                continue;
            }
            if default_model_patterns(other_kind)
                .iter()
                .any(|pat| pattern_match_score(pat, &upstream).is_some())
            {
                return Err(ProfileRouteError::ProtocolMismatch {
                    requested_model: trimmed.to_string(),
                    required_guest: required,
                    matched_guest: other_kind,
                    matched_profile_id: None,
                });
            }
        }
    }

    // 5. Default enabled profile fallback strictly within `required_guest`.
    let same_guest_profiles: Vec<&GuestProfile> = enabled
        .into_iter()
        .filter(|p| normalize_guest_kind(p.guest_kind) == required)
        .collect();
    if same_guest_profiles.is_empty() {
        return Err(ProfileRouteError::NoEnabledProfileForGuest {
            required_guest: required,
        });
    }
    let fallback = same_guest_profiles
        .iter()
        .copied()
        .find(|p| p.is_default)
        .unwrap_or(same_guest_profiles[0]);
    let target_model = if upstream.is_empty() {
        default_model_for_guest(fallback.guest_kind).to_string()
    } else {
        upstream
    };
    let (final_upstream, final_exposed) = resolve_proxy_model(&target_model, model_suffix);
    Ok(ResolvedProfileRoute {
        profile: fallback.clone(),
        upstream_model: final_upstream,
        exposed_model: final_exposed,
    })
}

fn pattern_match_score(pattern: &str, model: &str) -> Option<usize> {
    let pat = pattern.trim().to_ascii_lowercase();
    let cand = model.trim().to_ascii_lowercase();
    if pat.is_empty() || cand.is_empty() {
        return None;
    }
    if pat == "*" {
        return Some(1);
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        if cand.starts_with(prefix) {
            return Some(prefix.len() + 10);
        }
        return None;
    }
    if cand == pat {
        return Some(pat.len() + 1000);
    }
    None
}

/// Host-side SQLite database storing `app_meta`, `guest_profiles`, and per-profile
/// `guest_auth` records in WAL mode.
pub struct ConfigDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl ConfigDb {
    /// Opens or initializes the SQLite configuration database at `path` in WAL mode.
    pub fn open(path: &Path) -> Result<Self, ConfigDbError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            let is_vat_dir = parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| matches!(n, ".vat" | "vat" | "runtime"));
            if !existed || is_vat_dir {
                safe_fs::set_mode_0700(parent);
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS egress_proxies (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                proxy_url TEXT NOT NULL,
                insecure_skip_verify INTEGER NOT NULL DEFAULT 0,
                relay_enabled INTEGER NOT NULL DEFAULT 1,
                probe_status_json TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_topology_edges (
                from_id TEXT NOT NULL,
                to_id TEXT NOT NULL,
                reachable INTEGER NOT NULL DEFAULT 0,
                ewma_rtt_ms REAL,
                last_rtt_ms INTEGER,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                total_successes INTEGER NOT NULL DEFAULT 0,
                total_failures INTEGER NOT NULL DEFAULT 0,
                last_checked_ms INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                cooldown_until_ms INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (from_id, to_id)
            );
            CREATE TABLE IF NOT EXISTS guest_profiles (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                guest_kind TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                is_default INTEGER NOT NULL DEFAULT 0,
                guest_program TEXT NOT NULL,
                guest_args_json TEXT NOT NULL DEFAULT '[]',
                driver_mode TEXT NOT NULL,
                model_patterns_json TEXT NOT NULL DEFAULT '[]',
                exposed_models_json TEXT NOT NULL DEFAULT '[]',
                kvm_rootfs_path TEXT,
                egress_allow_json TEXT NOT NULL DEFAULT '[]',
                egress_proxy_id TEXT REFERENCES egress_proxies(id) ON DELETE SET NULL,
                upstream_proxy_url TEXT,
                guest_identity_json TEXT,
                egress_preflight_required INTEGER NOT NULL DEFAULT 0,
                auto_align_timezone INTEGER NOT NULL DEFAULT 1,
                guest_timezone TEXT,
                guest_locale TEXT,
                egress_preflight_json TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS guest_auth (
                profile_id TEXT PRIMARY KEY REFERENCES guest_profiles(id) ON DELETE CASCADE,
                mode TEXT NOT NULL,
                secret TEXT,
                label TEXT,
                expires_at_ms INTEGER,
                updated_at_ms INTEGER NOT NULL
            );",
        )?;

        migrate_guest_profiles_schema(&conn)?;
        migrate_egress_proxies_schema(&conn)?;
        let db = Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        };
        db.backfill_missing_identities()?;
        db.set_meta("schema_version", "3")?;
        harden_sqlite_file_modes(path);
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn journal_mode(&self) -> Result<String, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        Ok(mode)
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let val = conn
            .query_row("SELECT value FROM app_meta WHERE key = ?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), ConfigDbError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ConfigDbError::InvalidInput(
                "meta key cannot be empty".to_string(),
            ));
        }
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        conn.execute(
            "INSERT INTO app_meta (key, value, updated_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
            params![key, value, now_unix_ms()],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> Result<bool, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let rows = conn.execute("DELETE FROM app_meta WHERE key = ?1", [key])?;
        Ok(rows > 0)
    }

    pub fn list_meta(&self) -> Result<BTreeMap<String, String>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare("SELECT key, value FROM app_meta ORDER BY key ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn list_profiles(&self) -> Result<Vec<GuestProfile>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, label, guest_kind, enabled, is_default, guest_program, guest_args_json,
                    driver_mode, model_patterns_json, exposed_models_json, kvm_rootfs_path,
                    egress_allow_json, egress_proxy_id, upstream_proxy_url, guest_identity_json,
                    egress_preflight_required, auto_align_timezone, guest_timezone,
                    guest_locale, egress_preflight_json, created_at_ms, updated_at_ms
             FROM guest_profiles
             ORDER BY is_default DESC, created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_profile)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_profile(&self, id: &str) -> Result<Option<GuestProfile>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let profile = conn
            .query_row(
                "SELECT id, label, guest_kind, enabled, is_default, guest_program, guest_args_json,
                        driver_mode, model_patterns_json, exposed_models_json, kvm_rootfs_path,
                        egress_allow_json, egress_proxy_id, upstream_proxy_url, guest_identity_json,
                        egress_preflight_required, auto_align_timezone, guest_timezone,
                        guest_locale, egress_preflight_json, created_at_ms, updated_at_ms
                 FROM guest_profiles WHERE id = ?1",
                [id],
                row_to_profile,
            )
            .optional()?;
        Ok(profile)
    }

    pub fn default_profile(&self) -> Result<Option<GuestProfile>, ConfigDbError> {
        let profiles = self.list_profiles()?;
        Ok(profiles
            .iter()
            .find(|p| p.enabled && p.is_default)
            .or_else(|| profiles.iter().find(|p| p.enabled))
            .or_else(|| profiles.first())
            .cloned())
    }

    /// Creates or updates a `GuestProfile` transactionally.
    pub fn upsert_profile(&self, input: GuestProfileInput) -> Result<GuestProfile, ConfigDbError> {
        let id = validate_profile_id(&input.id)?;
        let resolved_kind = match input.guest_kind {
            GuestKind::Auto => {
                let prog = input.guest_program.as_deref().unwrap_or("claude");
                GuestKind::Auto.resolve(prog)
            }
            explicit => explicit,
        };
        let guest_program = input
            .guest_program
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| default_program_for_guest(resolved_kind).to_string());
        let label = input
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| id.clone());
        let driver_mode = input
            .driver_mode
            .unwrap_or_else(|| default_driver_for_guest(resolved_kind));
        let kvm_rootfs_path = input
            .kvm_rootfs_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let egress_proxy_id = input
            .egress_proxy_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let upstream_proxy_url = input
            .upstream_proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(url) = upstream_proxy_url.as_deref() {
            UpstreamProxyConfig::parse(url)
                .map_err(|e| ConfigDbError::InvalidInput(format!("upstream_proxy_url: {e}")))?;
        }
        let guest_timezone = match input.guest_timezone.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(sanitize_timezone(raw).ok_or_else(|| {
                ConfigDbError::InvalidInput(format!("invalid guest_timezone `{raw}`"))
            })?),
            _ => None,
        };
        let guest_locale = match input.guest_locale.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(sanitize_locale(raw).ok_or_else(|| {
                ConfigDbError::InvalidInput(format!("invalid guest_locale `{raw}`"))
            })?),
            _ => None,
        };

        let clean_vec = |items: Vec<String>| -> Vec<String> {
            items
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let guest_args = clean_vec(input.guest_args);
        let model_patterns = clean_vec(input.model_patterns);
        let exposed_models = clean_vec(input.exposed_models);
        let egress_allow = clean_vec(input.egress_allow);

        let guest_args_json = serde_json::to_string(&guest_args)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let model_patterns_json = serde_json::to_string(&model_patterns)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let exposed_models_json = serde_json::to_string(&exposed_models)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let egress_allow_json = serde_json::to_string(&egress_allow)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;

        let now = now_unix_ms();
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let tx = conn.transaction()?;

        let bound_proxy_probe_json: Option<String> = if let Some(pid) = egress_proxy_id.as_deref() {
            let row: Option<Option<String>> = tx
                .query_row(
                    "SELECT probe_status_json FROM egress_proxies WHERE id = ?1",
                    [pid],
                    |r| r.get(0),
                )
                .optional()?;
            match row {
                Some(probe_json) => probe_json,
                None => {
                    return Err(ConfigDbError::InvalidInput(format!(
                        "egress_proxy_id `{pid}` does not exist"
                    )));
                }
            }
        } else {
            None
        };

        let existing_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM guest_profiles", [], |r| r.get(0))?;
        type ExistingRow = (
            i64,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let existing_row: Option<ExistingRow> = tx
            .query_row(
                "SELECT created_at_ms, is_default, guest_identity_json, egress_proxy_id, upstream_proxy_url, egress_preflight_json
                 FROM guest_profiles WHERE id = ?1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;

        let is_default = if existing_count == 0 || input.is_default {
            true
        } else {
            existing_row
                .as_ref()
                .is_some_and(|(_, was_def, _, _, _, _)| *was_def != 0)
        };
        if is_default {
            tx.execute(
                "UPDATE guest_profiles SET is_default = 0 WHERE id != ?1",
                [&id],
            )?;
        }

        let created_at_ms = existing_row
            .as_ref()
            .map(|(c, _, _, _, _, _)| *c)
            .unwrap_or(now);
        let guest_identity_json = existing_row
            .as_ref()
            .and_then(|(_, _, id_json, _, _, _)| id_json.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                serde_json::to_string(&GuestIdentity::generate())
                    .expect("GuestIdentity serializes cleanly")
            });
        let egress_preflight_json = match existing_row.as_ref() {
            Some((_, _, _, old_pid, old_url, old_pf))
                if *old_pid == egress_proxy_id && *old_url == upstream_proxy_url =>
            {
                old_pf.clone().or(bound_proxy_probe_json)
            }
            _ => bound_proxy_probe_json,
        };
        tx.execute(
            "INSERT INTO guest_profiles (
                id, label, guest_kind, enabled, is_default, guest_program, guest_args_json,
                driver_mode, model_patterns_json, exposed_models_json, kvm_rootfs_path,
                egress_allow_json, egress_proxy_id, upstream_proxy_url, guest_identity_json,
                egress_preflight_required, auto_align_timezone, guest_timezone,
                guest_locale, egress_preflight_json, created_at_ms, updated_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
            ON CONFLICT(id) DO UPDATE SET
                label = excluded.label,
                guest_kind = excluded.guest_kind,
                enabled = excluded.enabled,
                is_default = excluded.is_default,
                guest_program = excluded.guest_program,
                guest_args_json = excluded.guest_args_json,
                driver_mode = excluded.driver_mode,
                model_patterns_json = excluded.model_patterns_json,
                exposed_models_json = excluded.exposed_models_json,
                kvm_rootfs_path = excluded.kvm_rootfs_path,
                egress_allow_json = excluded.egress_allow_json,
                egress_proxy_id = excluded.egress_proxy_id,
                upstream_proxy_url = excluded.upstream_proxy_url,
                guest_identity_json = excluded.guest_identity_json,
                egress_preflight_required = excluded.egress_preflight_required,
                auto_align_timezone = excluded.auto_align_timezone,
                guest_timezone = excluded.guest_timezone,
                guest_locale = excluded.guest_locale,
                egress_preflight_json = excluded.egress_preflight_json,
                updated_at_ms = excluded.updated_at_ms",
            params![
                id,
                label,
                resolved_kind.as_str(),
                if input.enabled { 1_i64 } else { 0_i64 },
                if is_default { 1_i64 } else { 0_i64 },
                guest_program,
                guest_args_json,
                driver_mode_to_str(driver_mode),
                model_patterns_json,
                exposed_models_json,
                kvm_rootfs_path,
                egress_allow_json,
                egress_proxy_id,
                upstream_proxy_url,
                guest_identity_json,
                if input.egress_preflight_required { 1_i64 } else { 0_i64 },
                if input.auto_align_timezone { 1_i64 } else { 0_i64 },
                guest_timezone,
                guest_locale,
                egress_preflight_json,
                created_at_ms,
                now,
            ],
        )?;
        tx.commit()?;
        drop(conn);

        self.get_profile(&id)?
            .ok_or_else(|| ConfigDbError::NotFound(id))
    }

    /// Deletes a profile (and cascades its `guest_auth` row). Refuses deleting
    /// the sole remaining profile so the gateway always retains a valid target.
    pub fn delete_profile(&self, id: &str) -> Result<bool, ConfigDbError> {
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let tx = conn.transaction()?;
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM guest_profiles", [], |r| r.get(0))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT is_default FROM guest_profiles WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(was_default) = exists else {
            return Ok(false);
        };
        if total <= 1 {
            return Err(ConfigDbError::InvalidInput(
                "cannot delete the last remaining guest profile".to_string(),
            ));
        }
        tx.execute("DELETE FROM guest_profiles WHERE id = ?1", [id])?;
        if was_default != 0
            && let Some(next_id) = tx
                .query_row(
                    "SELECT id FROM guest_profiles ORDER BY enabled DESC, created_at_ms ASC, id ASC LIMIT 1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
        {
            tx.execute(
                "UPDATE guest_profiles SET is_default = 1 WHERE id = ?1",
                [next_id],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn get_profile_auth(&self, profile_id: &str) -> Result<PersistedAuth, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let row = conn
            .query_row(
                "SELECT mode, secret, label, expires_at_ms, updated_at_ms
                 FROM guest_auth WHERE profile_id = ?1",
                [profile_id],
                |r| {
                    let mode_str: String = r.get(0)?;
                    Ok(PersistedAuth {
                        mode: AuthMode::parse(&mode_str),
                        secret: r.get(1)?,
                        label: r.get(2)?,
                        expires_at_ms: r.get(3)?,
                        updated_at_ms: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    pub fn set_profile_auth(
        &self,
        profile_id: &str,
        auth: &PersistedAuth,
    ) -> Result<(), ConfigDbError> {
        if self.get_profile(profile_id)?.is_none() {
            return Err(ConfigDbError::NotFound(profile_id.to_string()));
        }
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        conn.execute(
            "INSERT INTO guest_auth (profile_id, mode, secret, label, expires_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(profile_id) DO UPDATE SET
                 mode = excluded.mode,
                 secret = excluded.secret,
                 label = excluded.label,
                 expires_at_ms = excluded.expires_at_ms,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                profile_id,
                auth.mode.as_str(),
                auth.secret,
                auth.label,
                auth.expires_at_ms,
                auth.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn update_profile_auth(
        &self,
        profile_id: &str,
        req: AuthUpdate,
    ) -> Result<AuthStatus, ConfigDbError> {
        let profile = self
            .get_profile(profile_id)?
            .ok_or_else(|| ConfigDbError::NotFound(profile_id.to_string()))?;
        let next = build_persisted_auth(req).map_err(ConfigDbError::InvalidInput)?;
        self.set_profile_auth(profile_id, &next)?;
        Ok(status_from_stored_with_fallback(
            profile.guest_kind,
            &next,
            profile.is_default,
        ))
    }

    pub fn clear_profile_auth(&self, profile_id: &str) -> Result<AuthStatus, ConfigDbError> {
        self.update_profile_auth(
            profile_id,
            AuthUpdate {
                mode: AuthMode::None,
                secret: None,
                label: None,
            },
        )
    }

    pub fn profile_auth_status(&self, profile: &GuestProfile) -> Result<AuthStatus, ConfigDbError> {
        let stored = self.get_profile_auth(&profile.id)?;
        Ok(status_from_stored_with_fallback(
            profile.guest_kind,
            &stored,
            profile.is_default,
        ))
    }

    /// Rotates and persists a fresh randomized hardware & OS identity for `profile_id`.
    pub fn rotate_profile_identity(&self, profile_id: &str) -> Result<GuestProfile, ConfigDbError> {
        if self.get_profile(profile_id)?.is_none() {
            return Err(ConfigDbError::NotFound(profile_id.to_string()));
        }
        let identity = GuestIdentity::generate();
        let identity_json = serde_json::to_string(&identity)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        conn.execute(
            "UPDATE guest_profiles SET guest_identity_json = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![identity_json, now_unix_ms(), profile_id],
        )?;
        drop(conn);
        self.get_profile(profile_id)?
            .ok_or_else(|| ConfigDbError::NotFound(profile_id.to_string()))
    }

    /// Persists the latest egress preflight probe result for `profile_id`.
    pub fn set_profile_egress_preflight(
        &self,
        profile_id: &str,
        status: &EgressPreflightStatus,
    ) -> Result<GuestProfile, ConfigDbError> {
        if self.get_profile(profile_id)?.is_none() {
            return Err(ConfigDbError::NotFound(profile_id.to_string()));
        }
        let status_json = serde_json::to_string(status)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        conn.execute(
            "UPDATE guest_profiles SET egress_preflight_json = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![status_json, now_unix_ms(), profile_id],
        )?;
        drop(conn);
        self.get_profile(profile_id)?
            .ok_or_else(|| ConfigDbError::NotFound(profile_id.to_string()))
    }

    fn backfill_missing_identities(&self) -> Result<(), ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id FROM guest_profiles WHERE guest_identity_json IS NULL OR TRIM(guest_identity_json) = ''",
        )?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for id in ids {
            let identity_json = serde_json::to_string(&GuestIdentity::generate())
                .expect("GuestIdentity serializes cleanly");
            conn.execute(
                "UPDATE guest_profiles SET guest_identity_json = ?1 WHERE id = ?2",
                params![identity_json, id],
            )?;
        }
        Ok(())
    }

    pub fn list_egress_proxies(&self) -> Result<Vec<EgressProxyView>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT p.id, p.label, p.proxy_url, p.insecure_skip_verify, p.probe_status_json,
                    p.created_at_ms, p.updated_at_ms, p.relay_enabled,
                    (SELECT COUNT(*) FROM guest_profiles g WHERE g.egress_proxy_id = p.id) AS profiles_count
             FROM egress_proxies p
             ORDER BY p.created_at_ms ASC, p.id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let rec = row_to_egress_proxy(r)?;
            let count: i64 = r.get(8)?;
            Ok(rec.to_view(count.max(0) as usize))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_egress_proxy_records(&self) -> Result<Vec<EgressProxyRecord>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, label, proxy_url, insecure_skip_verify, probe_status_json,
                    created_at_ms, updated_at_ms, relay_enabled
             FROM egress_proxies
             ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_egress_proxy)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_topology_edges(&self) -> Result<Vec<EdgeQuality>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT from_id, to_id, reachable, ewma_rtt_ms, last_rtt_ms,
                    consecutive_failures, total_successes, total_failures,
                    last_checked_ms, last_error, cooldown_until_ms
             FROM proxy_topology_edges",
        )?;
        let rows = stmt.query_map([], |r| {
            let reachable_int: i64 = r.get(2)?;
            let last_rtt: Option<i64> = r.get(4)?;
            let consec: i64 = r.get(5)?;
            let ok_cnt: i64 = r.get(6)?;
            let fail_cnt: i64 = r.get(7)?;
            Ok(EdgeQuality {
                from_id: r.get(0)?,
                to_id: r.get(1)?,
                reachable: reachable_int != 0,
                ewma_rtt_ms: r.get(3)?,
                last_rtt_ms: last_rtt.map(|v| v.max(0) as u64),
                consecutive_failures: consec.max(0) as u32,
                total_successes: ok_cnt.max(0) as u64,
                total_failures: fail_cnt.max(0) as u64,
                last_checked_ms: r.get(8)?,
                last_error: r.get(9)?,
                cooldown_until_ms: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_topology_edge(&self, edge: &EdgeQuality) -> Result<(), ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        conn.execute(
            "INSERT INTO proxy_topology_edges (
                from_id, to_id, reachable, ewma_rtt_ms, last_rtt_ms,
                consecutive_failures, total_successes, total_failures,
                last_checked_ms, last_error, cooldown_until_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(from_id, to_id) DO UPDATE SET
                reachable = excluded.reachable,
                ewma_rtt_ms = excluded.ewma_rtt_ms,
                last_rtt_ms = excluded.last_rtt_ms,
                consecutive_failures = excluded.consecutive_failures,
                total_successes = excluded.total_successes,
                total_failures = excluded.total_failures,
                last_checked_ms = excluded.last_checked_ms,
                last_error = excluded.last_error,
                cooldown_until_ms = excluded.cooldown_until_ms",
            params![
                edge.from_id,
                edge.to_id,
                if edge.reachable { 1_i64 } else { 0_i64 },
                edge.ewma_rtt_ms,
                edge.last_rtt_ms.map(|v| v as i64),
                edge.consecutive_failures as i64,
                edge.total_successes as i64,
                edge.total_failures as i64,
                edge.last_checked_ms,
                edge.last_error,
                edge.cooldown_until_ms,
            ],
        )?;
        Ok(())
    }

    pub fn prune_topology_edges(&self, valid_proxy_ids: &[String]) -> Result<(), ConfigDbError> {
        let valid: std::collections::HashSet<&str> =
            valid_proxy_ids.iter().map(String::as_str).collect();
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let existing: Vec<(String, String)> = {
            let mut stmt = conn.prepare("SELECT from_id, to_id FROM proxy_topology_edges")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let tx = conn.transaction()?;
        for (from_id, to_id) in existing {
            let from_ok = from_id == HOST_NODE_ID || valid.contains(from_id.as_str());
            let to_ok = valid.contains(to_id.as_str());
            if !from_ok || !to_ok {
                tx.execute(
                    "DELETE FROM proxy_topology_edges WHERE from_id = ?1 AND to_id = ?2",
                    params![from_id, to_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_egress_proxy(&self, id: &str) -> Result<Option<EgressProxyRecord>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let rec = conn
            .query_row(
                "SELECT id, label, proxy_url, insecure_skip_verify, probe_status_json,
                        created_at_ms, updated_at_ms, relay_enabled
                 FROM egress_proxies WHERE id = ?1",
                [id],
                row_to_egress_proxy,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn get_egress_proxy_view(
        &self,
        id: &str,
    ) -> Result<Option<EgressProxyView>, ConfigDbError> {
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let view = conn
            .query_row(
                "SELECT p.id, p.label, p.proxy_url, p.insecure_skip_verify, p.probe_status_json,
                        p.created_at_ms, p.updated_at_ms, p.relay_enabled,
                        (SELECT COUNT(*) FROM guest_profiles g WHERE g.egress_proxy_id = p.id) AS profiles_count
                 FROM egress_proxies p WHERE p.id = ?1",
                [id],
                |r| {
                    let rec = row_to_egress_proxy(r)?;
                    let count: i64 = r.get(8)?;
                    Ok(rec.to_view(count.max(0) as usize))
                },
            )
            .optional()?;
        Ok(view)
    }

    pub fn create_egress_proxy(
        &self,
        input: EgressProxyInput,
    ) -> Result<EgressProxyView, ConfigDbError> {
        let proxy_url = input.proxy_url.trim().to_string();
        let parsed = UpstreamProxyConfig::parse(&proxy_url)
            .map_err(|e| ConfigDbError::InvalidInput(format!("proxy_url: {e}")))?;
        let id = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => validate_profile_id(raw)?,
            None => format!("px-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        };
        let label = input
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| parsed.redacted_url());
        let now = now_unix_ms();
        let conn = self.conn.lock().expect("config_db mutex poisoned");
        let exists: bool = conn
            .query_row("SELECT 1 FROM egress_proxies WHERE id = ?1", [&id], |_| {
                Ok(true)
            })
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(ConfigDbError::InvalidInput(format!(
                "egress proxy `{id}` already exists"
            )));
        }
        conn.execute(
            "INSERT INTO egress_proxies (
                id, label, proxy_url, insecure_skip_verify, relay_enabled, probe_status_json, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)",
            params![
                id,
                label,
                proxy_url,
                if input.insecure_skip_verify { 1_i64 } else { 0_i64 },
                if input.relay_enabled { 1_i64 } else { 0_i64 },
                now,
                now
            ],
        )?;
        drop(conn);
        self.get_egress_proxy_view(&id)?
            .ok_or_else(|| ConfigDbError::NotFound(id))
    }

    pub fn update_egress_proxy(
        &self,
        id: &str,
        input: EgressProxyUpdateInput,
    ) -> Result<(EgressProxyView, Vec<String>), ConfigDbError> {
        let now = now_unix_ms();
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let tx = conn.transaction()?;
        let existing: Option<EgressProxyRecord> = tx
            .query_row(
                "SELECT id, label, proxy_url, insecure_skip_verify, probe_status_json,
                        created_at_ms, updated_at_ms, relay_enabled
                 FROM egress_proxies WHERE id = ?1",
                [id],
                row_to_egress_proxy,
            )
            .optional()?;
        let Some(existing) = existing else {
            return Err(ConfigDbError::NotFound(id.to_string()));
        };
        let next_url = match input
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                UpstreamProxyConfig::parse(raw)
                    .map_err(|e| ConfigDbError::InvalidInput(format!("proxy_url: {e}")))?;
                raw.to_string()
            }
            None => existing.proxy_url.clone(),
        };
        let next_insecure = input
            .insecure_skip_verify
            .unwrap_or(existing.insecure_skip_verify);
        let next_relay = input.relay_enabled.unwrap_or(existing.relay_enabled);
        let next_label = match input.label.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => existing.label.clone(),
        };
        let endpoint_changed =
            next_url != existing.proxy_url || next_insecure != existing.insecure_skip_verify;
        let next_probe_json = if endpoint_changed {
            None
        } else {
            existing
                .probe_status
                .as_ref()
                .and_then(|s| serde_json::to_string(s).ok())
        };
        tx.execute(
            "UPDATE egress_proxies
             SET label = ?1, proxy_url = ?2, insecure_skip_verify = ?3,
                 relay_enabled = ?4, probe_status_json = ?5, updated_at_ms = ?6
             WHERE id = ?7",
            params![
                next_label,
                next_url,
                if next_insecure { 1_i64 } else { 0_i64 },
                if next_relay { 1_i64 } else { 0_i64 },
                next_probe_json,
                now,
                id
            ],
        )?;
        let affected_profiles: Vec<String> = {
            let mut stmt =
                tx.prepare("SELECT id FROM guest_profiles WHERE egress_proxy_id = ?1")?;
            let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if endpoint_changed && !affected_profiles.is_empty() {
            tx.execute(
                "UPDATE guest_profiles SET egress_preflight_json = NULL, updated_at_ms = ?1
                 WHERE egress_proxy_id = ?2",
                params![now, id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        let view = self
            .get_egress_proxy_view(id)?
            .ok_or_else(|| ConfigDbError::NotFound(id.to_string()))?;
        Ok((view, affected_profiles))
    }

    pub fn delete_egress_proxy(&self, id: &str) -> Result<(bool, Vec<String>), ConfigDbError> {
        let now = now_unix_ms();
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let tx = conn.transaction()?;
        let affected_profiles: Vec<String> = {
            let mut stmt =
                tx.prepare("SELECT id FROM guest_profiles WHERE egress_proxy_id = ?1")?;
            let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if !affected_profiles.is_empty() {
            tx.execute(
                "UPDATE guest_profiles
                 SET egress_proxy_id = NULL, egress_preflight_json = NULL, updated_at_ms = ?1
                 WHERE egress_proxy_id = ?2",
                params![now, id],
            )?;
        }
        let rows = tx.execute("DELETE FROM egress_proxies WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok((rows > 0, affected_profiles))
    }

    pub fn set_egress_proxy_probe_status(
        &self,
        id: &str,
        status: &EgressPreflightStatus,
    ) -> Result<(EgressProxyView, Vec<String>), ConfigDbError> {
        if self.get_egress_proxy(id)?.is_none() {
            return Err(ConfigDbError::NotFound(id.to_string()));
        }
        let status_json = serde_json::to_string(status)
            .map_err(|e| ConfigDbError::InvalidInput(e.to_string()))?;
        let now = now_unix_ms();
        let mut conn = self.conn.lock().expect("config_db mutex poisoned");
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE egress_proxies SET probe_status_json = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![status_json, now, id],
        )?;
        let affected_profiles: Vec<String> = {
            let mut stmt =
                tx.prepare("SELECT id FROM guest_profiles WHERE egress_proxy_id = ?1")?;
            let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if !affected_profiles.is_empty() {
            tx.execute(
                "UPDATE guest_profiles SET egress_preflight_json = ?1, updated_at_ms = ?2
                 WHERE egress_proxy_id = ?3",
                params![status_json, now, id],
            )?;
        }
        tx.commit()?;
        drop(conn);
        let view = self
            .get_egress_proxy_view(id)?
            .ok_or_else(|| ConfigDbError::NotFound(id.to_string()))?;
        Ok((view, affected_profiles))
    }

    pub fn resolve_profile_upstream_proxy(
        &self,
        profile: &GuestProfile,
        fallback: Option<UpstreamProxyConfig>,
    ) -> Result<(Option<UpstreamProxyConfig>, Option<EgressProxyView>), ConfigDbError> {
        if let Some(pid) = profile
            .egress_proxy_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let rec = self.get_egress_proxy(pid)?.ok_or_else(|| {
                ConfigDbError::InvalidInput(format!("bound egress proxy `{pid}` does not exist"))
            })?;
            let cfg = rec.to_upstream_config()?;
            let view = self.get_egress_proxy_view(pid)?;
            return Ok((Some(cfg), view));
        }
        if let Some(url) = profile
            .upstream_proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cfg = UpstreamProxyConfig::parse(url)
                .map_err(|e| ConfigDbError::InvalidInput(format!("upstream_proxy_url: {e}")))?;
            return Ok((Some(cfg), None));
        }
        Ok((fallback, None))
    }

    pub fn profile_view(&self, profile: GuestProfile) -> Result<ProfileView, ConfigDbError> {
        let auth = self.profile_auth_status(&profile)?;
        let egress_proxy = match profile.egress_proxy_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => self.get_egress_proxy_view(pid)?,
            _ => None,
        };
        let effective_model_patterns = profile.effective_model_patterns();
        let effective_exposed_models = profile.effective_exposed_models();
        let effective_timezone = profile.effective_timezone();
        let effective_locale = profile.effective_locale();
        let egress_gate_open = profile.egress_gate_open();
        Ok(ProfileView {
            profile,
            effective_model_patterns,
            effective_exposed_models,
            effective_timezone,
            effective_locale,
            egress_gate_open,
            egress_proxy,
            auth,
        })
    }

    pub fn list_profile_views(&self) -> Result<Vec<ProfileView>, ConfigDbError> {
        let profiles = self.list_profiles()?;
        let mut views = Vec::with_capacity(profiles.len());
        for profile in profiles {
            views.push(self.profile_view(profile)?);
        }
        Ok(views)
    }
}

fn migrate_guest_profiles_schema(conn: &Connection) -> Result<(), ConfigDbError> {
    let mut stmt = conn.prepare("PRAGMA table_info(guest_profiles)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let migrations: &[(&str, &str)] = &[
        (
            "guest_identity_json",
            "ALTER TABLE guest_profiles ADD COLUMN guest_identity_json TEXT",
        ),
        (
            "egress_preflight_required",
            "ALTER TABLE guest_profiles ADD COLUMN egress_preflight_required INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "auto_align_timezone",
            "ALTER TABLE guest_profiles ADD COLUMN auto_align_timezone INTEGER NOT NULL DEFAULT 1",
        ),
        (
            "guest_timezone",
            "ALTER TABLE guest_profiles ADD COLUMN guest_timezone TEXT",
        ),
        (
            "guest_locale",
            "ALTER TABLE guest_profiles ADD COLUMN guest_locale TEXT",
        ),
        (
            "egress_preflight_json",
            "ALTER TABLE guest_profiles ADD COLUMN egress_preflight_json TEXT",
        ),
        (
            "egress_proxy_id",
            "ALTER TABLE guest_profiles ADD COLUMN egress_proxy_id TEXT REFERENCES egress_proxies(id) ON DELETE SET NULL",
        ),
    ];
    for (col, sql) in migrations {
        if !cols.iter().any(|c| c == col) {
            conn.execute_batch(sql)?;
        }
    }
    Ok(())
}

fn validate_profile_id(raw: &str) -> Result<String, ConfigDbError> {
    let id = raw.trim().to_ascii_lowercase();
    if id.is_empty() || id.len() > 64 {
        return Err(ConfigDbError::InvalidInput(
            "profile `id` must be 1..=64 ASCII characters".to_string(),
        ));
    }
    let mut chars = id.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !first_ok || !rest_ok {
        return Err(ConfigDbError::InvalidInput(format!(
            "invalid profile `id` `{id}` (use lowercase letters, digits, `-`, `_`)"
        )));
    }
    Ok(id)
}

fn driver_mode_to_str(mode: DriverMode) -> &'static str {
    match mode {
        DriverMode::Persistent => "persistent",
        DriverMode::PerTurn => "per-turn",
    }
}

fn parse_driver_mode(raw: &str) -> DriverMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "per-turn" | "per_turn" => DriverMode::PerTurn,
        _ => DriverMode::Persistent,
    }
}

fn parse_guest_kind(raw: &str) -> GuestKind {
    match raw.trim().to_ascii_lowercase().as_str() {
        "codex" => GuestKind::Codex,
        "antigravity" | "agy" => GuestKind::Antigravity,
        _ => GuestKind::Claude,
    }
}

fn migrate_egress_proxies_schema(conn: &Connection) -> Result<(), ConfigDbError> {
    let mut stmt = conn.prepare("PRAGMA table_info(egress_proxies)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    if !cols.iter().any(|c| c == "relay_enabled") {
        conn.execute_batch(
            "ALTER TABLE egress_proxies ADD COLUMN relay_enabled INTEGER NOT NULL DEFAULT 1",
        )?;
    }
    Ok(())
}

fn row_to_egress_proxy(r: &rusqlite::Row<'_>) -> rusqlite::Result<EgressProxyRecord> {
    let insecure_int: i64 = r.get(3)?;
    let probe_json: Option<String> = r.get(4)?;
    let relay_int: i64 = r.get(7)?;
    Ok(EgressProxyRecord {
        id: r.get(0)?,
        label: r.get(1)?,
        proxy_url: r.get(2)?,
        insecure_skip_verify: insecure_int != 0,
        relay_enabled: relay_int != 0,
        probe_status: probe_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok()),
        created_at_ms: r.get(5)?,
        updated_at_ms: r.get(6)?,
    })
}

fn row_to_profile(r: &rusqlite::Row<'_>) -> rusqlite::Result<GuestProfile> {
    let guest_kind_str: String = r.get(2)?;
    let enabled_int: i64 = r.get(3)?;
    let default_int: i64 = r.get(4)?;
    let args_json: String = r.get(6)?;
    let driver_str: String = r.get(7)?;
    let patterns_json: String = r.get(8)?;
    let models_json: String = r.get(9)?;
    let egress_json: String = r.get(11)?;
    let identity_json: Option<String> = r.get(14)?;
    let preflight_req_int: i64 = r.get(15)?;
    let auto_tz_int: i64 = r.get(16)?;
    let preflight_json: Option<String> = r.get(19)?;

    Ok(GuestProfile {
        id: r.get(0)?,
        label: r.get(1)?,
        guest_kind: parse_guest_kind(&guest_kind_str),
        enabled: enabled_int != 0,
        is_default: default_int != 0,
        guest_program: r.get(5)?,
        guest_args: serde_json::from_str(&args_json).unwrap_or_default(),
        driver_mode: parse_driver_mode(&driver_str),
        model_patterns: serde_json::from_str(&patterns_json).unwrap_or_default(),
        exposed_models: serde_json::from_str(&models_json).unwrap_or_default(),
        kvm_rootfs_path: r.get(10)?,
        egress_allow: serde_json::from_str(&egress_json).unwrap_or_default(),
        egress_proxy_id: r.get(12)?,
        upstream_proxy_url: r.get(13)?,
        guest_identity: identity_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok()),
        egress_preflight_required: preflight_req_int != 0,
        auto_align_timezone: auto_tz_int != 0,
        guest_timezone: r.get(17)?,
        guest_locale: r.get(18)?,
        egress_preflight_status: preflight_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok()),
        created_at_ms: r.get(20)?,
        updated_at_ms: r.get(21)?,
    })
}

fn harden_sqlite_file_modes(path: &Path) {
    safe_fs::set_mode_0600(path);
    let base = path.as_os_str().to_string_lossy();
    safe_fs::set_mode_0600(Path::new(&format!("{base}-wal")));
    safe_fs::set_mode_0600(Path::new(&format!("{base}-shm")));
}

const ALLOWED_GUEST_PROGRAMS: &[&str] = &["claude", "codex", "agy", "antigravity"];
const ALLOWED_ROOTFS_EXTENSIONS: &[&str] = &["ext4", "img", "raw", "squashfs"];

/// Validates `guest_program` against the built-in CLI allowlist unless custom
/// guest programs are explicitly enabled. Prevents HTTP control-plane RCE.
pub fn validate_guest_program(program: &str, allow_custom: bool) -> Result<(), ConfigDbError> {
    let trimmed = program.trim();
    if trimmed.is_empty() {
        return Err(ConfigDbError::InvalidInput(
            "guest_program cannot be empty".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConfigDbError::InvalidInput(
            "guest_program contains illegal control characters".to_string(),
        ));
    }
    if allow_custom {
        return Ok(());
    }
    if ALLOWED_GUEST_PROGRAMS.contains(&trimmed) {
        return Ok(());
    }
    // Also allow canonical system bin paths whose exact basename is allowlisted.
    let p = Path::new(trimmed);
    if p.is_absolute()
        && let Some(parent) = p.parent().and_then(|d| d.to_str())
        && matches!(parent, "/usr/local/bin" | "/usr/bin" | "/opt/homebrew/bin")
        && let Some(base) = p.file_name().and_then(|n| n.to_str())
        && ALLOWED_GUEST_PROGRAMS.contains(&base)
    {
        return Ok(());
    }
    Err(ConfigDbError::InvalidInput(format!(
        "guest_program `{trimmed}` is not in the allowlist ({}) — restart vat with --allow-custom-guest-programs to permit custom binaries",
        ALLOWED_GUEST_PROGRAMS.join(", ")
    )))
}

const FORBIDDEN_GUEST_ARG_FLAGS: &[&str] = &[
    "--settings",
    "--setting-sources",
    "--mcp-config",
    "--strict-mcp-config",
    "--plugin-dir",
    "--add-dir",
    "--config",
    "-c",
    "--sandbox",
    "-s",
    "--ask-for-approval",
    "-a",
    "--dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "--cd",
    "-C",
];

/// Validates per-profile `guest_args` to reject control characters and (unless
/// `allow_custom` is enabled) CLI flags that override sandbox, workspace, or
/// MCP/settings boundaries.
pub fn validate_guest_args(args: &[String], allow_custom: bool) -> Result<(), ConfigDbError> {
    for raw in args {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ConfigDbError::InvalidInput(
                "guest_args contains illegal control characters".to_string(),
            ));
        }
        if allow_custom {
            continue;
        }
        let trimmed = raw.trim();
        let flag = trimmed.split('=').next().unwrap_or(trimmed);
        if FORBIDDEN_GUEST_ARG_FLAGS.contains(&flag) {
            return Err(ConfigDbError::InvalidInput(format!(
                "guest_args flag `{flag}` is forbidden unless vat runs with --allow-custom-guest-programs"
            )));
        }
    }
    Ok(())
}

/// Validates an optional `kvm_rootfs_path` to prevent mounting arbitrary host
/// secrets (such as `/etc/shadow` or `default.sqlite3`) as `/dev/vda`.
pub fn validate_kvm_rootfs_path(
    raw: &str,
    allowed_dir: Option<&Path>,
) -> Result<(), ConfigDbError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(ConfigDbError::InvalidInput(
            "kvm_rootfs_path must be an absolute path".to_string(),
        ));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    if !ext
        .as_deref()
        .is_some_and(|e| ALLOWED_ROOTFS_EXTENSIONS.contains(&e))
    {
        return Err(ConfigDbError::InvalidInput(format!(
            "kvm_rootfs_path must end with one of: {}",
            ALLOWED_ROOTFS_EXTENSIONS.join(", ")
        )));
    }
    if let Some(dir) = allowed_dir {
        let canon_dir = std::fs::canonicalize(dir).map_err(|e| {
            ConfigDbError::InvalidInput(format!("invalid kvm_rootfs_dir {}: {e}", dir.display()))
        })?;
        let canon_file = std::fs::canonicalize(path).map_err(|e| {
            ConfigDbError::InvalidInput(format!("kvm_rootfs_path `{trimmed}` not accessible: {e}"))
        })?;
        if !canon_file.starts_with(&canon_dir) {
            return Err(ConfigDbError::InvalidInput(format!(
                "kvm_rootfs_path `{trimmed}` escapes allowed rootfs directory {}",
                canon_dir.display()
            )));
        }
    }
    // If the file exists on disk, verify it is a real regular file (not a symlink or device).
    if path.symlink_metadata().is_ok() {
        safe_fs::open_regular_nofollow(path).map_err(|e| {
            ConfigDbError::InvalidInput(format!(
                "kvm_rootfs_path `{trimmed}` must be a regular non-symlink file: {e}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn temp_db_path(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vat-cfgdb-{tag}-{}", Uuid::new_v4().simple()));
        let db = dir.join("default.sqlite3");
        (dir, db)
    }

    #[test]
    fn sqlite_wal_meta_profiles_auth_and_cascade_work() {
        let (dir, path) = temp_db_path("crud");
        let db = ConfigDb::open(&path).unwrap();
        assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        assert_eq!(db.get_meta("schema_version").unwrap().as_deref(), Some("3"));

        db.set_meta("site_name", "vat-prod").unwrap();
        assert_eq!(
            db.get_meta("site_name").unwrap().as_deref(),
            Some("vat-prod")
        );
        assert!(db.delete_meta("site_name").unwrap());
        assert_eq!(db.get_meta("site_name").unwrap(), None);

        let claude = db
            .upsert_profile(GuestProfileInput {
                id: "claude".to_string(),
                label: Some("Claude Code".to_string()),
                guest_kind: GuestKind::Claude,
                enabled: true,
                is_default: false,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: Some("/srv/vat/claude-rootfs.ext4".to_string()),
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();
        assert!(claude.is_default);
        assert_eq!(claude.guest_program, "claude");

        let codex = db
            .upsert_profile(GuestProfileInput {
                id: "codex".to_string(),
                label: Some("OpenAI Codex".to_string()),
                guest_kind: GuestKind::Codex,
                enabled: true,
                is_default: true,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: Some("/srv/vat/codex-rootfs.ext4".to_string()),
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();
        assert!(codex.is_default);
        assert_eq!(codex.driver_mode, DriverMode::PerTurn);
        assert!(!db.get_profile("claude").unwrap().unwrap().is_default);

        let st = db
            .update_profile_auth(
                "codex",
                AuthUpdate {
                    mode: AuthMode::ApiKey,
                    secret: Some("sk-proj-testkey123456".to_string()),
                    label: Some("codex-team".to_string()),
                },
            )
            .unwrap();
        assert!(st.configured);
        assert_eq!(st.label.as_deref(), Some("codex-team"));
        assert_eq!(db.get_profile_auth("claude").unwrap().mode, AuthMode::None);

        // Deleting default promotes the remaining profile.
        assert!(db.delete_profile("codex").unwrap());
        assert!(db.get_profile("claude").unwrap().unwrap().is_default);
        // Deleting the last profile is refused.
        assert!(db.delete_profile("claude").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_models_across_heterogeneous_and_explicit_prefixed_profiles() {
        let (dir, path) = temp_db_path("route");
        let db = ConfigDb::open(&path).unwrap();
        let claude = db
            .upsert_profile(GuestProfileInput {
                id: "claude".to_string(),
                label: None,
                guest_kind: GuestKind::Claude,
                enabled: true,
                is_default: true,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: None,
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();
        let codex = db
            .upsert_profile(GuestProfileInput {
                id: "codex-work".to_string(),
                label: None,
                guest_kind: GuestKind::Codex,
                enabled: true,
                is_default: false,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: None,
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();
        let agy = db
            .upsert_profile(GuestProfileInput {
                id: "agy".to_string(),
                label: None,
                guest_kind: GuestKind::Antigravity,
                enabled: true,
                is_default: false,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: None,
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();

        let profiles = vec![claude, codex, agy];

        let r1 =
            resolve_profile_for_guest(&profiles, "gpt-5.4-vat", "-vat", GuestKind::Codex).unwrap();
        assert_eq!(r1.profile.id, "codex-work");
        assert_eq!(r1.upstream_model, "gpt-5.4");
        assert_eq!(r1.exposed_model, "gpt-5.4-vat");

        let r2 = resolve_profile_for_guest(
            &profiles,
            "gemini-3.1-pro-preview-vat",
            "-vat",
            GuestKind::Antigravity,
        )
        .unwrap();
        assert_eq!(r2.profile.id, "agy");
        assert_eq!(r2.upstream_model, "gemini-3.1-pro-preview");

        let r3 = resolve_profile_for_guest(&profiles, "claude-opus-4-6", "-vat", GuestKind::Claude)
            .unwrap();
        assert_eq!(r3.profile.id, "claude");

        let r4 = resolve_profile_for_guest(
            &profiles,
            "codex-work/custom-model-vat",
            "-vat",
            GuestKind::Codex,
        )
        .unwrap();
        assert_eq!(r4.profile.id, "codex-work");
        assert_eq!(r4.upstream_model, "custom-model");
        assert_eq!(r4.exposed_model, "custom-model-vat");

        let r5 = resolve_profile_for_guest(&profiles, "unknown-model", "-vat", GuestKind::Claude)
            .unwrap();
        assert_eq!(r5.profile.id, "claude");

        // Cross-protocol / cross-guest routing MUST be rejected (no protocol translation).
        assert!(matches!(
            resolve_profile_for_guest(&profiles, "gpt-5.4-vat", "-vat", GuestKind::Claude),
            Err(ProfileRouteError::ProtocolMismatch {
                required_guest: GuestKind::Claude,
                matched_guest: GuestKind::Codex,
                ..
            })
        ));
        assert!(matches!(
            resolve_profile_for_guest(
                &profiles,
                "gemini-3.1-pro-preview-vat",
                "-vat",
                GuestKind::Codex
            ),
            Err(ProfileRouteError::ProtocolMismatch {
                required_guest: GuestKind::Codex,
                matched_guest: GuestKind::Antigravity,
                ..
            })
        ));
        assert!(matches!(
            resolve_profile_for_guest(
                &profiles,
                "claude/claude-opus-4-6",
                "-vat",
                GuestKind::Antigravity
            ),
            Err(ProfileRouteError::ProtocolMismatch {
                required_guest: GuestKind::Antigravity,
                matched_guest: GuestKind::Claude,
                ..
            })
        ));
        // Even if only Claude is configured, requesting Codex/Antigravity endpoints or models fails.
        let claude_only = vec![profiles[0].clone()];
        assert!(matches!(
            resolve_profile_for_guest(&claude_only, "gpt-5.4", "-vat", GuestKind::Claude),
            Err(ProfileRouteError::ProtocolMismatch {
                required_guest: GuestKind::Claude,
                matched_guest: GuestKind::Codex,
                matched_profile_id: None,
                ..
            })
        ));
        assert!(matches!(
            resolve_profile_for_guest(&claude_only, "", "-vat", GuestKind::Codex),
            Err(ProfileRouteError::NoEnabledProfileForGuest {
                required_guest: GuestKind::Codex
            })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn db_and_wal_files_are_0600_and_profile_validators_reject_rce_and_bad_rootfs() {
        let dir = std::env::temp_dir().join(format!("vat-configdb-sec-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("default.sqlite3");
        let db = ConfigDb::open(&db_path).unwrap();
        db.set_meta("k", "v").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "sqlite db must be 0600");
            for suffix in ["-wal", "-shm"] {
                let sidecar = PathBuf::from(format!("{}{}", db_path.display(), suffix));
                if sidecar.exists() {
                    let smode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                    assert_eq!(smode, 0o600, "sqlite sidecar {suffix} must be 0600");
                }
            }
        }

        // Guest program allowlist
        assert!(validate_guest_program("claude", false).is_ok());
        assert!(validate_guest_program("codex", false).is_ok());
        assert!(validate_guest_program("agy", false).is_ok());
        assert!(validate_guest_program("/bin/sh", false).is_err());
        assert!(validate_guest_program("python3", false).is_err());
        assert!(validate_guest_program("/bin/sh", true).is_ok());

        // Guest args boundary validation
        assert!(validate_guest_args(&["--verbose".to_string()], false).is_ok());
        assert!(validate_guest_args(&["--mcp-config=/tmp/x".to_string()], false).is_err());
        assert!(validate_guest_args(&["-c".to_string(), "foo=bar".to_string()], false).is_err());
        assert!(validate_guest_args(&["bad\x00arg".to_string()], true).is_err());

        // KVM rootfs path validator
        let good_rootfs = dir.join("guest.ext4");
        std::fs::write(&good_rootfs, b"ext4").unwrap();
        assert!(validate_kvm_rootfs_path(good_rootfs.to_str().unwrap(), Some(&dir)).is_ok());

        // Reject relative paths, disallowed extensions, and outside-dir escapes.
        assert!(validate_kvm_rootfs_path("relative.ext4", None).is_err());
        let bad_ext = dir.join("passwd.txt");
        std::fs::write(&bad_ext, b"x").unwrap();
        assert!(validate_kvm_rootfs_path(bad_ext.to_str().unwrap(), Some(&dir)).is_err());

        let other_dir = std::env::temp_dir().join(format!("vat-other-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&other_dir).unwrap();
        let outside = other_dir.join("escape.ext4");
        std::fs::write(&outside, b"ext4").unwrap();
        assert!(validate_kvm_rootfs_path(outside.to_str().unwrap(), Some(&dir)).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("sym.ext4");
            std::os::unix::fs::symlink(&good_rootfs, &link).unwrap();
            assert!(validate_kvm_rootfs_path(link.to_str().unwrap(), Some(&dir)).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other_dir);
    }

    #[test]
    fn profile_identity_persistence_rotation_and_preflight_invalidation_work() {
        use crate::egress_preflight::{EgressPreflightStatus, PreflightState};

        let (dir, path) = temp_db_path("identity-preflight");
        let db = ConfigDb::open(&path).unwrap();

        let created = db
            .upsert_profile(GuestProfileInput {
                id: "jp-claude".to_string(),
                label: Some("JP Claude".to_string()),
                guest_kind: GuestKind::Claude,
                enabled: true,
                is_default: true,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: None,
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: Some("http://127.0.0.1:7890".to_string()),
                egress_preflight_required: true,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();

        let id1 = created
            .guest_identity
            .clone()
            .expect("profile should persist auto-generated hardware identity");
        assert!(id1.validate().is_ok());
        assert!(!created.egress_gate_open());
        assert_eq!(created.effective_timezone(), None);

        // Rotate identity and confirm persistence across reload.
        let rotated = db.rotate_profile_identity("jp-claude").unwrap();
        let id2 = rotated.guest_identity.expect("rotated identity");
        assert_ne!(id1.vm_uuid, id2.vm_uuid);
        assert_ne!(id1.machine_id, id2.machine_id);
        let reloaded = db.get_profile("jp-claude").unwrap().unwrap();
        assert_eq!(reloaded.guest_identity.as_ref(), Some(&id2));

        // Record passed preflight status -> gate opens & TZ/Locale auto-align.
        let passed = EgressPreflightStatus {
            state: PreflightState::Passed,
            checked_at_ms: 1_700_000_000_000,
            via_upstream_proxy: true,
            proxy_redacted: Some("http://127.0.0.1:7890".to_string()),
            exit_ip: Some("203.0.113.88".to_string()),
            country_code: Some("JP".to_string()),
            timezone: Some("Asia/Tokyo".to_string()),
            locale: Some("ja_JP.UTF-8".to_string()),
            probe_endpoint: Some("https://ipwho.is/".to_string()),
            latency_ms: Some(42),
            error: None,
            route_hops: None,
        };
        let after_pf = db
            .set_profile_egress_preflight("jp-claude", &passed)
            .unwrap();
        assert!(after_pf.egress_gate_open());
        assert_eq!(after_pf.effective_timezone().as_deref(), Some("Asia/Tokyo"));
        assert_eq!(after_pf.effective_locale().as_deref(), Some("ja_JP.UTF-8"));

        // Changing upstream_proxy_url must invalidate prior preflight status and close gate.
        let changed_proxy = db
            .upsert_profile(GuestProfileInput {
                id: "jp-claude".to_string(),
                label: Some("JP Claude".to_string()),
                guest_kind: GuestKind::Claude,
                enabled: true,
                is_default: true,
                guest_program: None,
                guest_args: vec![],
                driver_mode: None,
                model_patterns: vec![],
                exposed_models: vec![],
                kvm_rootfs_path: None,
                egress_proxy_id: None,
                egress_allow: vec![],
                upstream_proxy_url: Some("http://127.0.0.1:7891".to_string()),
                egress_preflight_required: true,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })
            .unwrap();
        assert!(changed_proxy.egress_preflight_status.is_none());
        assert!(!changed_proxy.egress_gate_open());
        // Hardware identity must stay intact across routine profile edits.
        assert_eq!(changed_proxy.guest_identity.as_ref(), Some(&id2));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
