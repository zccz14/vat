use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::auth::{
    AuthMode, AuthStatus, AuthUpdate, ClaudeAuthStore, PersistedAuth, configure_codex_otel,
    env_overrides_from_stored_with_fallback, seed_vat_home_from_stored_with_fallback,
    status_from_stored_with_fallback,
};
use crate::clock::{ClockSnapshot, DualClock, now_unix_ms};
use crate::config_db::{
    ConfigDb, ConfigDbError, EgressProxyInput, EgressProxyUpdateInput, EgressProxyView,
    GuestProfile, GuestProfileInput, ProfileView, ResolvedProfileRoute, default_model_for_guest,
    native_endpoint_for_guest, native_protocol_for_guest, normalize_guest_kind,
    resolve_profile_for_guest, validate_guest_args, validate_guest_program,
    validate_kvm_rootfs_path,
};
use crate::egress::{
    EgressHandler, EgressPolicy, EgressProxy, EgressStats, ProxyRouteResolver, ResolvedProxyRoute,
    UpstreamProxyConfig,
};
use crate::egress_preflight::{
    EgressPreflightStatus, run_egress_preflight, run_egress_preflight_with_routes,
};
use crate::fs_layout::{
    GuestKind, ToolSpec, materialize_workspace_with_options, session_file_path_for_guest,
    write_workspace_files,
};
use crate::kvm::{
    GUEST_CODEX_SQLITE_HOME, GUEST_HOME_DIR, GUEST_OTEL_ADDR, GUEST_TMP_DIR, GUEST_WORKSPACE_DIR,
    KvmConfig, KvmInstance, VmInfo, linux_kvm_supported,
};
use crate::monitor::{AccessStatus, BlockedVatView, BoundaryMonitor, MonitorSummary};
use crate::ns_init::NsBridge;
use crate::oauth::{OAuthConfig, OAuthManager};
use crate::oracle::{OracleBroker, ToolCallRequest, ToolCallResult};
use crate::oracle_server::OracleSocketServer;
use crate::otel::{OtelCollector, OtelSummary};
use crate::prefix::{
    Message, PrefixHash, PrefixRouter, Role, RouteDecision, ToolCallSummary, compute_prefix_hash,
};
use crate::proxy_mesh::{ProxyMesh, ProxyTopologySnapshot};
use crate::safe_fs;
use crate::transcript::{
    TokenUsage, TranscriptCursor, TranscriptEvent, materialize_session_for_guest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationMode {
    /// Picks Linux KVM MicroVM when KVM + initrd are available, else Linux
    /// unprivileged user+PID namespaces, else clean process isolation.
    Auto,
    /// Hardware-isolated Linux KVM MicroVM (`-enable-kvm -nic none`, virtiofs,
    /// virtio-vsock egress/oracle/control, QMP `stop`/`cont` clock freeze).
    LinuxKvm,
    /// Linux `unshare --user --map-root-user --pid --fork --mount-proc`.
    LinuxUserNs,
    /// Portable isolated environment & workspace without OS namespaces or KVM.
    Process,
}

impl IsolationMode {
    pub fn resolve(self, kvm_cfg: &KvmConfig) -> Self {
        match self {
            Self::Auto => {
                if linux_kvm_supported()
                    && kvm_cfg.kernel_path.as_ref().is_some_and(|p| p.exists())
                    && kvm_cfg.initrd_path.as_ref().is_some_and(|p| p.exists())
                {
                    Self::LinuxKvm
                } else if linux_userns_supported() {
                    Self::LinuxUserNs
                } else {
                    Self::Process
                }
            }
            other => other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::LinuxKvm => "linux-kvm",
            Self::LinuxUserNs => "linux-userns",
            Self::Process => "process",
        }
    }

    pub fn strength(self) -> IsolationStrength {
        match self {
            Self::LinuxKvm => IsolationStrength::Hardware,
            Self::LinuxUserNs => IsolationStrength::Namespace,
            Self::Process | Self::Auto => IsolationStrength::WeakProcess,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationStrength {
    Hardware,
    Namespace,
    WeakProcess,
}

impl IsolationStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Namespace => "namespace",
            Self::WeakProcess => "weak-process",
        }
    }

    pub fn warning(self) -> Option<&'static str> {
        match self {
            Self::Hardware => None,
            Self::Namespace => Some(
                "Namespace isolation enforces kernel network/PID isolation (--net), but shares host filesystem visibility outside workspace; use linux-kvm for full hardware isolation.",
            ),
            Self::WeakProcess => Some(
                "WEAK PROCESS ISOLATION: no KVM or Linux network namespace boundary; guest processes can bypass HTTP_PROXY and read host files. Do not run untrusted agents in process mode.",
            ),
        }
    }
}

pub fn linux_userns_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("unshare")
                .args([
                    "--user",
                    "--map-root-user",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                    "--net",
                    "true",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriverMode {
    /// Long-lived interactive guest reading stream-json user turns on stdin.
    Persistent,
    /// Spawns the guest per turn with `--resume <session_id>` and prompt args
    /// (still stays alive while blocked inside `vat-oracle`).
    PerTurn,
}

/// Default suffix appended to exposed proxy model IDs so downstream clients
/// clearly distinguish Vat-wrapped agent models from raw upstream models.
pub const DEFAULT_MODEL_SUFFIX: &str = "-vat";

/// Resolves an inbound requested model ID against the configured proxy
/// `suffix`, returning `(upstream_model, exposed_model)`.
///
/// - When `suffix` is non-empty (default `"-vat"`):
///   - `"gpt-6.3-astra-vat"` -> `("gpt-6.3-astra", "gpt-6.3-astra-vat")`
///   - `"gpt-6.3-astra"` -> `("gpt-6.3-astra", "gpt-6.3-astra-vat")`
/// - When `suffix` is empty, both values equal the trimmed requested model.
pub fn resolve_proxy_model(requested: &str, suffix: &str) -> (String, String) {
    let req = requested.trim();
    let suf = suffix.trim();
    if suf.is_empty() {
        return (req.to_string(), req.to_string());
    }
    if let Some(base) = req.strip_suffix(suf)
        && !base.is_empty()
    {
        return (base.to_string(), req.to_string());
    }
    (req.to_string(), format!("{req}{suf}"))
}

#[derive(Debug, Clone)]
pub struct VatConfig {
    pub data_dir: PathBuf,
    /// Optional explicit SQLite database path (defaults to `<data_dir>/default.sqlite3`).
    pub db_path: Option<PathBuf>,
    pub oracle_bin: PathBuf,
    pub guest_kind: GuestKind,
    pub guest_program: String,
    pub guest_args: Vec<String>,
    pub driver_mode: DriverMode,
    pub isolation: IsolationMode,
    pub kvm: KvmConfig,
    pub egress_policy: EgressPolicy,
    pub enable_egress_proxy: bool,
    pub enable_otel: bool,
    pub oauth: Option<OAuthConfig>,
    pub parallel_settle: Duration,
    pub turn_timeout: Duration,
    pub passthrough_env: Vec<String>,
    /// Idle Vat TTL before automatic VM/process reclamation (`0` disables TTL).
    pub idle_ttl: Duration,
    /// Suspended Vat TTL before automatic reclamation so abandoned tool calls
    /// can never permanently exhaust the live Vat pool (`0` disables TTL).
    pub suspended_ttl: Duration,
    /// Maximum retained on-disk snapshots (`0` disables cap; oldest evicted LRU).
    pub max_snapshots: usize,
    /// Maximum concurrent live Vats (`0` disables cap; oldest idle Vats are
    /// evicted LRU while preserving snapshots for transparent `ForkSnapshot`).
    pub max_vats: usize,
    /// Suffix attached to exposed proxy model IDs (default `"-vat"`; empty disables).
    pub model_suffix: String,
    /// When `false` (default), HTTP profile mutations only allow the built-in
    /// guest CLI allowlist (`claude`, `codex`, `agy`, `antigravity`).
    pub allow_custom_guest_programs: bool,
    /// Optional host directory constraining all profile `kvm_rootfs_path` files.
    pub kvm_rootfs_dir: Option<PathBuf>,
}

impl VatConfig {
    pub fn new(data_dir: PathBuf, oracle_bin: PathBuf, guest_program: impl Into<String>) -> Self {
        Self {
            data_dir,
            db_path: None,
            oracle_bin,
            guest_kind: GuestKind::Auto,
            guest_program: guest_program.into(),
            guest_args: Vec::new(),
            driver_mode: DriverMode::Persistent,
            isolation: IsolationMode::Auto,
            kvm: KvmConfig::default(),
            egress_policy: EgressPolicy::default(),
            enable_egress_proxy: true,
            enable_otel: true,
            oauth: None,
            parallel_settle: Duration::from_millis(80),
            turn_timeout: Duration::from_secs(120),
            passthrough_env: Vec::new(),
            idle_ttl: Duration::from_secs(600),
            suspended_ttl: Duration::from_secs(900),
            max_snapshots: 64,
            max_vats: 16,
            model_suffix: DEFAULT_MODEL_SUFFIX.to_string(),
            allow_custom_guest_programs: false,
            kvm_rootfs_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
    pub required_guest: GuestKind,
    pub model: String,
    pub system_prompt: String,
    pub tools: Vec<ToolSpec>,
    pub messages: Vec<Message>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    WakeSuspended,
    ResumeIdle,
    ForkSnapshot,
    ColdReplay,
}

impl RouteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WakeSuspended => "wake_suspended",
            Self::ResumeIdle => "resume_idle",
            Self::ForkSnapshot => "fork_snapshot",
            Self::ColdReplay => "cold_replay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolCalls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResponse {
    pub vat_id: String,
    pub session_id: String,
    pub profile_id: String,
    pub guest_kind: String,
    pub route: RouteKind,
    pub model: String,
    pub finish_reason: FinishReason,
    pub content: String,
    pub tool_calls: Vec<ToolCallSummary>,
    pub usage: TokenUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedModelEntry {
    pub id: String,
    pub upstream_model: String,
    pub profile_id: String,
    pub guest_kind: String,
    pub protocol: String,
    pub endpoint: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VatSummary {
    pub vat_id: String,
    pub session_id: String,
    pub profile_id: String,
    pub guest_kind: String,
    pub state: String,
    pub pending_oracle_calls: usize,
    pub history_len: usize,
    pub prefix_hash: Option<String>,
    pub clock: ClockSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub source_vat_id: String,
    pub session_id: String,
    pub profile_id: String,
    pub guest_kind: String,
    pub prefix_hash: String,
    pub history_len: usize,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeOverview {
    pub guest_kind: String,
    pub isolation_mode: String,
    pub isolation_strength: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_warning: Option<String>,
    pub virtual_fs: bool,
    pub model_suffix: String,
    pub driver_mode: DriverMode,
    pub db_path: String,
    pub active_vats: usize,
    pub suspended_vats: usize,
    pub idle_vats: usize,
    pub snapshots_count: usize,
    pub pending_oracle_calls: usize,
    pub reaped_vats: u64,
    pub max_vats: usize,
    pub idle_ttl_secs: u64,
    pub auth: AuthStatus,
    pub egress: Option<EgressStats>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub egress_by_profile: BTreeMap<String, EgressStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otel: Option<OtelSummary>,
    #[serde(default)]
    pub profiles: Vec<ProfileView>,
    pub vats: Vec<VatSummary>,
    pub snapshots: Vec<SnapshotSummary>,
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("vat not found: {0}")]
    VatNotFound(String),
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),
    #[error("vat {0} is in unexpected state: {1}")]
    InvalidState(String, String),
    #[error("guest process exited prematurely (status: {status}): {stderr}")]
    GuestExited { status: String, stderr: String },
    #[error("turn timed out after {0:?}")]
    TurnTimeout(Duration),
    #[error("live vat capacity exceeded (max_vats={0}; all live vats are active or suspended)")]
    CapacityExceeded(usize),
    #[error("oracle error: {0}")]
    Oracle(#[from] crate::oracle::OracleError),
    #[error("config db error: {0}")]
    ConfigDb(#[from] ConfigDbError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VatState {
    Idle,
    Running,
    Suspended { pending_call_ids: Vec<String> },
}

impl VatState {
    fn label(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Suspended { .. } => "suspended",
        }
    }
}

struct PersistentGuest {
    child: Child,
    stdin: ChildStdin,
    stderr_buf: Arc<Mutex<String>>,
}

struct PerTurnGuest {
    child: Child,
    stderr_buf: Arc<Mutex<String>>,
}

struct VatInstance {
    vat_id: String,
    session_id: String,
    profile_id: String,
    guest_kind: GuestKind,
    guest_program: String,
    guest_args: Vec<String>,
    driver_mode: DriverMode,
    egress_proxy_url: Option<String>,
    root_dir: PathBuf,
    workspace_dir: PathBuf,
    home_dir: PathBuf,
    session_file: PathBuf,
    guest_workspace_dir: PathBuf,
    guest_home_dir: PathBuf,
    guest_tmp_dir: PathBuf,
    guest_session_file: PathBuf,
    clock: DualClock,
    oracle: OracleBroker,
    _oracle_server: Option<OracleSocketServer>,
    ns_bridge: Option<NsBridge>,
    kvm: Option<KvmInstance>,
    kvm_persistent_started: bool,
    cursor: TranscriptCursor,
    state: VatState,
    system_prompt: String,
    history: Vec<Message>,
    prefix_hash: Option<PrefixHash>,
    persistent: Option<PersistentGuest>,
    per_turn: Option<PerTurnGuest>,
    last_activity_ms: i64,
}

struct SnapshotRecord {
    snapshot_id: String,
    source_vat_id: String,
    session_id: String,
    profile_id: String,
    guest_kind: GuestKind,
    prefix_hash: PrefixHash,
    history: Vec<Message>,
    workspace_dir: PathBuf,
    home_dir: PathBuf,
    source_session_file: PathBuf,
    created_at_ms: i64,
}

enum TurnOutcome {
    AssistantFinal {
        text: String,
        usage: TokenUsage,
    },
    OracleCalls {
        calls: Vec<ToolCallRequest>,
        usage: TokenUsage,
    },
}

/// Core Brain-in-a-Vat orchestration engine.
///
/// Manages isolated vat instances (Linux KVM MicroVM, Linux userns, or portable
/// process), prefix-tree routing, per-vat Oracle channels, local `.jsonl`
/// transcript observation, dual-clock pause/relax accounting (backed by QMP
/// `stop`/`cont` under KVM), idle safe-point snapshots, and fail-closed L3/L4
/// egress with optional dedicated upstream HTTP/HTTPS proxy chaining.
struct ManagerInner {
    router: RwLock<PrefixRouter>,
    vats: RwLock<HashMap<String, Arc<Mutex<VatInstance>>>>,
    reaped_vats: AtomicU64,
}

pub struct ProfileLoginRoutes {
    pub routes: Option<Vec<ResolvedProxyRoute>>,
    pub resolver: Option<Arc<dyn ProxyRouteResolver>>,
    pub profile: GuestProfile,
}

pub struct VatManager {
    config: VatConfig,
    db: Arc<ConfigDb>,
    seeded_profile_id: String,
    effective_guest_kind: GuestKind,
    effective_driver_mode: DriverMode,
    effective_isolation: IsolationMode,
    egress_proxy: Option<EgressProxy>,
    profile_egress: RwLock<HashMap<String, EgressProxy>>,
    proxy_mesh: Arc<ProxyMesh>,
    mesh_task: Option<tokio::task::JoinHandle<()>>,
    otel_collector: Option<OtelCollector>,
    monitor: Arc<BoundaryMonitor>,
    auth: Arc<ClaudeAuthStore>,
    oauth: Arc<OAuthManager>,
    inner: Arc<ManagerInner>,
    snapshots: RwLock<HashMap<String, SnapshotRecord>>,
    reaper_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for VatManager {
    fn drop(&mut self) {
        if let Some(handle) = self.reaper_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.mesh_task.take() {
            handle.abort();
        }
    }
}

impl VatManager {
    pub async fn new(config: VatConfig) -> Result<Self, RuntimeError> {
        let vats_dir = config.data_dir.join("vats");
        let snaps_dir = config.data_dir.join("snapshots");
        std::fs::create_dir_all(&vats_dir)?;
        std::fs::create_dir_all(&snaps_dir)?;
        safe_fs::set_mode_0700(&config.data_dir);
        safe_fs::set_mode_0700(&vats_dir);
        safe_fs::set_mode_0700(&snaps_dir);

        let effective_guest_kind = config.guest_kind.resolve(&config.guest_program);
        let effective_driver_mode = if is_codex_cli(&config.guest_program)
            && config.driver_mode == DriverMode::Persistent
        {
            DriverMode::PerTurn
        } else {
            config.driver_mode
        };
        let effective_isolation = config.isolation.resolve(&config.kvm);
        if effective_isolation == IsolationMode::LinuxKvm && !linux_kvm_supported() {
            return Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "linux-kvm isolation requested, but /dev/kvm or /dev/vhost-vsock is not accessible rw",
            )));
        }

        let db_path = config
            .db_path
            .clone()
            .unwrap_or_else(|| config.data_dir.join("default.sqlite3"));
        let db = Arc::new(ConfigDb::open(&db_path)?);
        let auth = Arc::new(ClaudeAuthStore::open(&config.data_dir)?);

        // Seed the initial default guest profile from CLI/VatConfig when the SQLite
        // database is brand new, preserving user-managed profiles across restarts.
        let seeded_profile_id = if db.list_profiles()?.is_empty() {
            let id = effective_guest_kind.as_str().to_string();
            let label = match effective_guest_kind {
                GuestKind::Codex => "OpenAI Codex CLI",
                GuestKind::Antigravity => "Google Antigravity CLI",
                GuestKind::Auto | GuestKind::Claude => "Claude Code",
            };
            db.upsert_profile(GuestProfileInput {
                id: id.clone(),
                label: Some(label.to_string()),
                guest_kind: effective_guest_kind,
                enabled: true,
                is_default: true,
                guest_program: Some(config.guest_program.clone()),
                guest_args: config.guest_args.clone(),
                driver_mode: Some(effective_driver_mode),
                model_patterns: Vec::new(),
                exposed_models: Vec::new(),
                kvm_rootfs_path: config
                    .kvm
                    .rootfs_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                egress_allow: Vec::new(),
                egress_proxy_id: None,
                upstream_proxy_url: None,
                egress_preflight_required: false,
                auto_align_timezone: true,
                guest_timezone: None,
                guest_locale: None,
            })?;
            // One-time import of legacy `<data_dir>/auth/claude-auth.json` if populated.
            let legacy = auth.snapshot();
            if legacy.mode != AuthMode::None {
                let _ = db.set_profile_auth(&id, &legacy);
            }
            id
        } else {
            db.default_profile()?
                .map(|p| p.id)
                .unwrap_or_else(|| effective_guest_kind.as_str().to_string())
        };

        let oauth_cfg = config.oauth.clone().unwrap_or_else(|| {
            OAuthConfig::codex_default(config.egress_policy.upstream_proxy.clone())
        });
        let oauth = Arc::new(OAuthManager::new(oauth_cfg));

        let monitor = Arc::new(BoundaryMonitor::default());
        let proxy_mesh = Arc::new(ProxyMesh::new(Arc::clone(&db)));
        let mesh_task = Some(Arc::clone(&proxy_mesh).spawn_background_loop());

        let egress_proxy = if config.enable_egress_proxy {
            let proxy = EgressProxy::bind_with_monitor(
                "127.0.0.1:0".parse().expect("valid loopback"),
                config.egress_policy.clone(),
                Some(seeded_profile_id.clone()),
                Some(Arc::clone(&monitor)),
            )
            .await?;
            Some(proxy)
        } else {
            None
        };

        let otel_collector = if config.enable_otel {
            Some(OtelCollector::bind("127.0.0.1:0".parse().expect("valid loopback")).await?)
        } else {
            None
        };

        let inner = Arc::new(ManagerInner {
            router: RwLock::new(PrefixRouter::new()),
            vats: RwLock::new(HashMap::new()),
            reaped_vats: AtomicU64::new(0),
        });

        let reaper_task = if !config.idle_ttl.is_zero() || !config.suspended_ttl.is_zero() {
            let inner_clone = Arc::clone(&inner);
            let ttl_ms = config.idle_ttl.as_millis().min(i64::MAX as u128) as i64;
            let susp_ttl_ms = config.suspended_ttl.as_millis().min(i64::MAX as u128) as i64;
            let base_ttl = if !config.idle_ttl.is_zero() {
                config.idle_ttl
            } else {
                config.suspended_ttl
            };
            let interval = (base_ttl / 2).clamp(Duration::from_millis(50), Duration::from_secs(15));
            Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let _ = reap_expired_idle(&inner_clone, ttl_ms, susp_ttl_ms).await;
                }
            }))
        } else {
            None
        };

        Ok(Self {
            config,
            db,
            seeded_profile_id,
            effective_guest_kind,
            effective_driver_mode,
            effective_isolation,
            egress_proxy,
            profile_egress: RwLock::new(HashMap::new()),
            proxy_mesh,
            mesh_task,
            otel_collector,
            monitor,
            auth,
            oauth,
            inner,
            snapshots: RwLock::new(HashMap::new()),
            reaper_task,
        })
    }

    pub fn db(&self) -> &Arc<ConfigDb> {
        &self.db
    }

    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    pub fn auth(&self) -> &Arc<ClaudeAuthStore> {
        &self.auth
    }

    pub fn oauth(&self) -> &Arc<OAuthManager> {
        &self.oauth
    }

    pub fn monitor(&self) -> &Arc<BoundaryMonitor> {
        &self.monitor
    }

    pub fn clear_monitor_events(&self) -> usize {
        self.monitor.clear_completed()
    }

    /// Returns a live boundary-access monitor snapshot combining all buffered
    /// network/file/tool events with real-time blocked and time-paused Vat state.
    pub async fn monitor_snapshot(&self) -> MonitorSummary {
        let now = now_unix_ms();
        let vat_arcs: Vec<Arc<Mutex<VatInstance>>> =
            self.inner.vats.read().await.values().cloned().collect();
        let mut blocked_vats = Vec::new();
        for vat_arc in vat_arcs {
            if let Ok(mut vat) = vat_arc.try_lock() {
                vat.clock.advance_host(now);
                let pending_calls = self.monitor.pending_events_for_vat(&vat.vat_id);
                let is_suspended = matches!(vat.state, VatState::Suspended { .. });
                let time_paused = vat.clock.is_paused();
                if is_suspended || time_paused || !pending_calls.is_empty() {
                    let clock = vat.clock.snapshot();
                    blocked_vats.push(BlockedVatView {
                        vat_id: vat.vat_id.clone(),
                        profile_id: vat.profile_id.clone(),
                        guest_kind: vat.guest_kind.as_str().to_string(),
                        session_id: vat.session_id.clone(),
                        state: vat.state.label().to_string(),
                        is_blocked: is_suspended || !pending_calls.is_empty(),
                        time_paused,
                        vcpu_frozen: is_suspended && vat.kvm.is_some(),
                        paused_elapsed_ms: vat.clock.current_pause_elapsed_ms(),
                        accumulated_pause_ms: clock.accumulated_pause_ms,
                        guest_wall_ms: clock.guest_wall_ms,
                        host_now_ms: clock.host_now_ms,
                        wall_drift_ms: clock.wall_drift_ms,
                        pending_calls,
                    });
                }
            }
        }
        blocked_vats.sort_by_key(|a| std::cmp::Reverse(a.paused_elapsed_ms));
        self.monitor.snapshot(blocked_vats)
    }

    pub fn list_profiles(&self) -> Result<Vec<ProfileView>, ConfigDbError> {
        let mut views = self.db.list_profile_views()?;
        // If legacy `self.auth` was updated directly in-process (e.g. unit/E2E helper)
        // and the seeded default profile has no SQLite auth row yet, reflect it.
        let legacy = self.auth.snapshot();
        if legacy.mode != AuthMode::None {
            for view in &mut views {
                if view.profile.id == self.seeded_profile_id && !view.auth.configured {
                    view.auth = status_from_stored_with_fallback(
                        view.profile.guest_kind,
                        &legacy,
                        view.profile.id == self.seeded_profile_id,
                    );
                }
            }
        }
        Ok(views)
    }

    fn build_profile_view(&self, profile: GuestProfile) -> Result<ProfileView, ConfigDbError> {
        let stored = self.effective_stored_auth(&profile);
        let auth = status_from_stored_with_fallback(
            profile.guest_kind,
            &stored,
            profile.id == self.seeded_profile_id,
        );
        let egress_proxy = match profile.egress_proxy_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => self
                .db
                .get_egress_proxy_view(pid)?
                .map(|v| self.attach_route_view(v)),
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

    fn attach_route_view(&self, mut view: EgressProxyView) -> EgressProxyView {
        view.active_route = self.proxy_mesh.active_route_view(&view.id);
        view
    }

    pub fn proxy_mesh(&self) -> &Arc<ProxyMesh> {
        &self.proxy_mesh
    }

    pub fn proxy_topology(&self) -> ProxyTopologySnapshot {
        self.proxy_mesh.topology_snapshot()
    }

    pub async fn refresh_proxy_topology(&self) -> ProxyTopologySnapshot {
        self.proxy_mesh.sync_nodes_from_db();
        self.proxy_mesh.refresh_topology().await
    }

    pub fn list_egress_proxies(&self) -> Result<Vec<EgressProxyView>, ConfigDbError> {
        let items = self.db.list_egress_proxies()?;
        Ok(items
            .into_iter()
            .map(|v| self.attach_route_view(v))
            .collect())
    }

    pub fn get_egress_proxy(&self, id: &str) -> Result<Option<EgressProxyView>, ConfigDbError> {
        Ok(self
            .db
            .get_egress_proxy_view(id)?
            .map(|v| self.attach_route_view(v)))
    }

    pub fn create_egress_proxy(
        &self,
        input: EgressProxyInput,
    ) -> Result<EgressProxyView, ConfigDbError> {
        let view = self.db.create_egress_proxy(input)?;
        self.proxy_mesh.sync_nodes_from_db();
        Ok(self.attach_route_view(view))
    }

    pub async fn update_egress_proxy(
        &self,
        id: &str,
        input: EgressProxyUpdateInput,
    ) -> Result<EgressProxyView, ConfigDbError> {
        let (view, affected) = self.db.update_egress_proxy(id, input)?;
        self.proxy_mesh.sync_nodes_from_db();
        if !affected.is_empty() {
            let mut cache = self.profile_egress.write().await;
            for pid in &affected {
                cache.remove(pid);
            }
        }
        Ok(self.attach_route_view(view))
    }

    pub async fn delete_egress_proxy(&self, id: &str) -> Result<bool, ConfigDbError> {
        let (deleted, affected) = self.db.delete_egress_proxy(id)?;
        if deleted {
            self.proxy_mesh.sync_nodes_from_db();
        }
        if !affected.is_empty() {
            let mut cache = self.profile_egress.write().await;
            for pid in &affected {
                cache.remove(pid);
            }
        }
        Ok(deleted)
    }

    pub async fn probe_egress_proxy_url(
        &self,
        proxy_url: &str,
        insecure_skip_verify: bool,
        probe_urls: Option<Vec<String>>,
    ) -> Result<EgressPreflightStatus, ConfigDbError> {
        let mut cfg = UpstreamProxyConfig::parse(proxy_url.trim())
            .map_err(|e| ConfigDbError::InvalidInput(format!("proxy_url: {e}")))?;
        cfg.insecure_skip_verify = insecure_skip_verify;
        let routes = self.proxy_mesh.candidate_routes_for_ad_hoc_exit(&cfg);
        Ok(run_egress_preflight_with_routes(
            &routes,
            None,
            probe_urls.as_deref(),
            Duration::from_secs(10),
        )
        .await)
    }

    pub async fn probe_egress_proxy(
        &self,
        id: &str,
        probe_urls: Option<Vec<String>>,
    ) -> Result<EgressProxyView, ConfigDbError> {
        let rec = self
            .db
            .get_egress_proxy(id)?
            .ok_or_else(|| ConfigDbError::NotFound(id.to_string()))?;
        let upstream = rec.to_upstream_config()?;
        let mut routes = self.proxy_mesh.candidate_routes(id);
        if routes.is_empty() {
            routes.push(ResolvedProxyRoute {
                hop_ids: vec![rec.id.clone()],
                hop_labels: vec![rec.label.clone()],
                hops: vec![upstream],
                estimated_rtt_ms: None,
            });
        }
        let status = run_egress_preflight_with_routes(
            &routes,
            Some(self.proxy_mesh.as_ref()),
            probe_urls.as_deref(),
            Duration::from_secs(10),
        )
        .await;
        let (view, affected) = self.db.set_egress_proxy_probe_status(id, &status)?;
        let passed = status.is_passed();
        for pid in &affected {
            if let Ok(Some(prof)) = self.db.get_profile(pid) {
                let gate_open = prof.egress_gate_open();
                if let Some(proxy) = self.profile_egress.read().await.get(pid) {
                    proxy.set_gate_open(gate_open);
                }
                if *pid == self.seeded_profile_id
                    && let Some(proxy) = &self.egress_proxy
                {
                    proxy.set_gate_open(gate_open);
                }
            }
        }
        let target = status
            .probe_endpoint
            .as_deref()
            .unwrap_or("egress_proxy_probe");
        if passed {
            let reason = format!(
                "proxy={} exit_ip={} tz={} locale={}",
                id,
                status.exit_ip.as_deref().unwrap_or("unknown"),
                status.timezone.as_deref().unwrap_or("unknown"),
                status.locale.as_deref().unwrap_or("unknown"),
            );
            let ev_id = self
                .monitor
                .start_network(None, "PROXY_PROBE", target, Some(reason));
            self.monitor
                .finish_network(ev_id, AccessStatus::Allowed, None, None, None);
        } else {
            self.monitor.record_network_denied(
                None,
                "PROXY_PROBE",
                target,
                AccessStatus::Denied,
                status
                    .error
                    .as_deref()
                    .unwrap_or("egress_proxy_probe_failed"),
            );
        }
        Ok(self.attach_route_view(view))
    }

    pub fn resolve_profile_login_routes(
        &self,
        profile_id: &str,
    ) -> Result<ProfileLoginRoutes, ConfigDbError> {
        let (upstream, _proxy_view, profile) = self.resolve_profile_upstream_proxy(profile_id)?;
        if let Some(pid) = profile
            .egress_proxy_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let routes = self.proxy_mesh.candidate_routes(pid);
            let resolver: Arc<dyn ProxyRouteResolver> = self.proxy_mesh.clone();
            return Ok(ProfileLoginRoutes {
                routes: Some(routes),
                resolver: Some(resolver),
                profile,
            });
        }
        let routes = upstream.map(|cfg| {
            vec![ResolvedProxyRoute {
                hop_ids: Vec::new(),
                hop_labels: vec![cfg.redacted_url()],
                hops: vec![cfg],
                estimated_rtt_ms: None,
            }]
        });
        Ok(ProfileLoginRoutes {
            routes,
            resolver: None,
            profile,
        })
    }

    pub fn resolve_profile_upstream_proxy(
        &self,
        profile_id: &str,
    ) -> Result<
        (
            Option<UpstreamProxyConfig>,
            Option<EgressProxyView>,
            GuestProfile,
        ),
        ConfigDbError,
    > {
        let profile = self
            .db
            .get_profile(profile_id)?
            .ok_or_else(|| ConfigDbError::NotFound(profile_id.to_string()))?;
        let (upstream, proxy_view) = self.db.resolve_profile_upstream_proxy(
            &profile,
            self.config.egress_policy.upstream_proxy.clone(),
        )?;
        Ok((upstream, proxy_view, profile))
    }

    pub fn get_profile_view(&self, id: &str) -> Result<Option<ProfileView>, ConfigDbError> {
        let Some(profile) = self.db.get_profile(id)? else {
            return Ok(None);
        };
        Ok(Some(self.build_profile_view(profile)?))
    }

    pub async fn upsert_profile(
        &self,
        input: GuestProfileInput,
    ) -> Result<ProfileView, ConfigDbError> {
        if let Some(prog) = input
            .guest_program
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_guest_program(prog, self.config.allow_custom_guest_programs)?;
        }
        validate_guest_args(&input.guest_args, self.config.allow_custom_guest_programs)?;
        if let Some(rootfs) = input
            .kvm_rootfs_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_kvm_rootfs_path(rootfs, self.config.kvm_rootfs_dir.as_deref())?;
        }
        let profile = self.db.upsert_profile(input)?;
        // Drop cached per-profile egress proxy so updated allowlists / upstream
        // proxy rules take effect immediately on the next Vat spawn.
        self.profile_egress.write().await.remove(&profile.id);
        self.build_profile_view(profile)
    }

    /// Rotates the persisted hardware & OS identity for `id` and evicts idle Vats
    /// for that profile so subsequent turns boot with the new identity.
    pub async fn rotate_profile_identity(&self, id: &str) -> Result<ProfileView, ConfigDbError> {
        let profile = self.db.rotate_profile_identity(id)?;
        let evicted = {
            let mut vats = self.inner.vats.write().await;
            let mut to_remove = Vec::new();
            for (vid, vat_arc) in vats.iter() {
                if let Ok(guard) = vat_arc.try_lock()
                    && guard.profile_id == id
                    && guard.state == VatState::Idle
                {
                    to_remove.push(vid.clone());
                }
            }
            let mut removed = Vec::new();
            for vid in to_remove {
                if let Some(v) = vats.remove(&vid) {
                    removed.push(v);
                }
            }
            removed
        };
        drop(evicted);
        self.build_profile_view(profile)
    }

    /// Runs a fail-closed egress preflight check for `id` over its effective
    /// upstream proxy, persists the result to SQLite, updates any cached egress
    /// proxy gate, and records the result in `BoundaryMonitor`.
    pub async fn run_profile_egress_preflight(
        &self,
        id: &str,
        probe_urls: Option<Vec<String>>,
    ) -> Result<ProfileView, ConfigDbError> {
        let (upstream, _proxy_view, profile) = self.resolve_profile_upstream_proxy(id)?;
        let status: EgressPreflightStatus = if let Some(pid) = profile
            .egress_proxy_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let mut routes = self.proxy_mesh.candidate_routes(pid);
            if routes.is_empty()
                && let Some(cfg) = upstream.clone()
            {
                routes.push(ResolvedProxyRoute {
                    hop_ids: vec![pid.to_string()],
                    hop_labels: vec![cfg.redacted_url()],
                    hops: vec![cfg],
                    estimated_rtt_ms: None,
                });
            }
            run_egress_preflight_with_routes(
                &routes,
                Some(self.proxy_mesh.as_ref()),
                probe_urls.as_deref(),
                Duration::from_secs(10),
            )
            .await
        } else {
            run_egress_preflight(
                upstream.as_ref(),
                probe_urls.as_deref(),
                Duration::from_secs(10),
            )
            .await
        };
        let updated = if let Some(pid) = profile
            .egress_proxy_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let _ = self.db.set_egress_proxy_probe_status(pid, &status)?;
            self.db
                .get_profile(id)?
                .ok_or_else(|| ConfigDbError::NotFound(id.to_string()))?
        } else {
            self.db.set_profile_egress_preflight(id, &status)?
        };
        let gate_open = updated.egress_gate_open();
        if let Some(proxy) = self.profile_egress.read().await.get(id) {
            proxy.set_gate_open(gate_open);
        }
        if id == self.seeded_profile_id
            && let Some(proxy) = &self.egress_proxy
        {
            proxy.set_gate_open(gate_open);
        }
        let target = status
            .probe_endpoint
            .as_deref()
            .unwrap_or("egress_preflight");
        if status.is_passed() {
            let reason = format!(
                "exit_ip={} tz={} locale={}",
                status.exit_ip.as_deref().unwrap_or("unknown"),
                status.timezone.as_deref().unwrap_or("unknown"),
                status.locale.as_deref().unwrap_or("unknown"),
            );
            let ev_id =
                self.monitor
                    .start_network(Some(id.to_string()), "PREFLIGHT", target, Some(reason));
            self.monitor
                .finish_network(ev_id, AccessStatus::Allowed, None, None, None);
        } else {
            self.monitor.record_network_denied(
                Some(id.to_string()),
                "PREFLIGHT",
                target,
                AccessStatus::Denied,
                status.error.as_deref().unwrap_or("egress_preflight_failed"),
            );
        }
        self.build_profile_view(updated)
    }

    pub async fn delete_profile(&self, id: &str) -> Result<bool, ConfigDbError> {
        let deleted = self.db.delete_profile(id)?;
        if deleted {
            self.profile_egress.write().await.remove(id);
        }
        Ok(deleted)
    }

    pub fn default_profile(&self) -> Option<GuestProfile> {
        self.db.default_profile().ok().flatten()
    }

    pub fn default_model_for(&self, required_guest: GuestKind) -> &'static str {
        default_model_for_guest(normalize_guest_kind(required_guest))
    }

    pub fn list_all_exposed_models(&self) -> Vec<ExposedModelEntry> {
        let profiles = self.db.list_profiles().unwrap_or_default();
        let mut out = Vec::new();
        for p in profiles.into_iter().filter(|p| p.enabled) {
            let kind = normalize_guest_kind(p.guest_kind);
            for upstream in p.effective_exposed_models() {
                let (_, exposed) = resolve_proxy_model(&upstream, &self.config.model_suffix);
                out.push(ExposedModelEntry {
                    id: exposed,
                    upstream_model: upstream,
                    profile_id: p.id.clone(),
                    guest_kind: kind.as_str().to_string(),
                    protocol: native_protocol_for_guest(kind).to_string(),
                    endpoint: native_endpoint_for_guest(kind).to_string(),
                    is_default: p.is_default,
                });
            }
        }
        out
    }

    pub fn list_exposed_models_for_guest(&self, guest_kind: GuestKind) -> Vec<ExposedModelEntry> {
        let target = normalize_guest_kind(guest_kind).as_str();
        self.list_all_exposed_models()
            .into_iter()
            .filter(|m| m.guest_kind == target)
            .collect()
    }

    pub fn get_profile_auth_status(&self, profile_id: &str) -> Result<AuthStatus, ConfigDbError> {
        let profile = self
            .db
            .get_profile(profile_id)?
            .ok_or_else(|| ConfigDbError::NotFound(profile_id.to_string()))?;
        let stored = self.effective_stored_auth(&profile);
        Ok(status_from_stored_with_fallback(
            profile.guest_kind,
            &stored,
            profile.id == self.seeded_profile_id,
        ))
    }

    pub fn update_profile_auth(
        &self,
        profile_id: &str,
        req: AuthUpdate,
    ) -> Result<AuthStatus, ConfigDbError> {
        let status = self.db.update_profile_auth(profile_id, req.clone())?;
        if profile_id == self.seeded_profile_id
            && let Ok(Some(profile)) = self.db.get_profile(profile_id)
        {
            let _ = self.auth.update_for(profile.guest_kind, req);
        }
        Ok(status)
    }

    pub fn clear_profile_auth(&self, profile_id: &str) -> Result<AuthStatus, ConfigDbError> {
        let status = self.db.clear_profile_auth(profile_id)?;
        if profile_id == self.seeded_profile_id
            && let Ok(Some(profile)) = self.db.get_profile(profile_id)
        {
            let _ = self.auth.clear_for(profile.guest_kind);
        }
        Ok(status)
    }

    pub fn sync_legacy_auth_to_profile(
        &self,
        profile_id: Option<&str>,
    ) -> Result<(), ConfigDbError> {
        let target_id = match profile_id {
            Some(id) => id.to_string(),
            None => self
                .default_profile()
                .map(|p| p.id)
                .unwrap_or_else(|| self.seeded_profile_id.clone()),
        };
        let snap = self.auth.snapshot();
        self.db.set_profile_auth(&target_id, &snap)
    }

    pub fn resolve_model_route(
        &self,
        requested_model: &str,
        required_guest: GuestKind,
    ) -> Result<ResolvedProfileRoute, RuntimeError> {
        let profiles = self.db.list_profiles()?;
        resolve_profile_for_guest(
            &profiles,
            requested_model,
            &self.config.model_suffix,
            required_guest,
        )
        .map_err(|err| RuntimeError::InvalidRequest(err.to_string()))
    }

    fn effective_stored_auth(&self, profile: &GuestProfile) -> PersistedAuth {
        let stored = self.db.get_profile_auth(&profile.id).unwrap_or_default();
        if stored.mode != AuthMode::None {
            return stored;
        }
        if profile.id == self.seeded_profile_id {
            let legacy = self.auth.snapshot();
            if legacy.mode != AuthMode::None {
                return legacy;
            }
        }
        stored
    }

    fn effective_driver_for_profile(profile: &GuestProfile) -> DriverMode {
        if is_codex_cli(&profile.guest_program) && profile.driver_mode == DriverMode::Persistent {
            DriverMode::PerTurn
        } else {
            profile.driver_mode
        }
    }

    async fn ensure_profile_egress(
        &self,
        profile: &GuestProfile,
    ) -> Result<Option<(String, EgressHandler)>, RuntimeError> {
        if !self.config.enable_egress_proxy {
            return Ok(None);
        }
        let gate_open = profile.egress_gate_open();
        // Keep the bootstrap egress_proxy for the seeded default profile when its
        // allowlist/upstream were not overridden in SQLite (preserves CLI/test overrides).
        if profile.id == self.seeded_profile_id
            && profile.egress_allow.is_empty()
            && profile.egress_proxy_id.is_none()
            && profile.upstream_proxy_url.is_none()
            && let Some(proxy) = &self.egress_proxy
        {
            proxy.set_gate_open(gate_open);
            return Ok(Some((proxy.proxy_url(), proxy.handler())));
        }

        if let Some(existing) = self.profile_egress.read().await.get(&profile.id) {
            existing.set_gate_open(gate_open);
            return Ok(Some((existing.proxy_url(), existing.handler())));
        }

        let (resolved_upstream, _) = self.db.resolve_profile_upstream_proxy(
            profile,
            self.config.egress_policy.upstream_proxy.clone(),
        )?;
        let mut policy = if profile.egress_allow.is_empty() {
            EgressPolicy::for_guest(profile.guest_kind)
        } else {
            EgressPolicy::with_allowed(
                profile.egress_allow.iter().cloned(),
                self.config.egress_policy.allow_private_ips,
            )
        };
        policy.allow_private_ips = self.config.egress_policy.allow_private_ips;
        let mut policy = policy.with_upstream_proxy(resolved_upstream);
        if let Some(pid) = profile
            .egress_proxy_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let resolver: Arc<dyn ProxyRouteResolver> = self.proxy_mesh.clone();
            policy = policy.with_mesh_exit(pid, resolver);
        }
        let proxy = EgressProxy::bind_with_gate(
            "127.0.0.1:0".parse().expect("valid loopback"),
            policy,
            Some(profile.id.clone()),
            Some(Arc::clone(&self.monitor)),
            gate_open,
        )
        .await?;
        let res = (proxy.proxy_url(), proxy.handler());
        self.profile_egress
            .write()
            .await
            .insert(profile.id.clone(), proxy);
        Ok(Some(res))
    }

    /// Reclaims idle Vats whose inactivity exceeds `config.idle_ttl`.
    /// Preserves all idle safe-point snapshots so returning sessions seamlessly
    /// hit `ForkSnapshot`.
    pub async fn reap_idle_vats(&self) -> usize {
        if self.config.idle_ttl.is_zero() && self.config.suspended_ttl.is_zero() {
            return 0;
        }
        let ttl_ms = self.config.idle_ttl.as_millis().min(i64::MAX as u128) as i64;
        let susp_ttl_ms = self.config.suspended_ttl.as_millis().min(i64::MAX as u128) as i64;
        reap_expired_idle(&self.inner, ttl_ms, susp_ttl_ms).await
    }

    async fn apply_turn_tool_allowlist(&self, vat: &VatInstance, tools: &[ToolSpec]) {
        let mut allowed: std::collections::HashSet<String> =
            tools.iter().map(|t| t.name.clone()).collect();
        if vat.kvm.is_some() && self.config.kvm.virtual_fs {
            for vfs_tool in [
                "vfs_read",
                "vfs_write",
                "vfs_list",
                "vfs_stat",
                "vfs_mkdir",
                "vfs_delete",
                "vfs_rename",
            ] {
                allowed.insert(vfs_tool.to_string());
            }
        }
        vat.oracle.set_allowed_tools(Some(allowed)).await;
    }

    async fn prune_excess_snapshots(&self) {
        let cap = self.config.max_snapshots;
        if cap == 0 {
            return;
        }
        let evicted = {
            let mut snaps = self.snapshots.write().await;
            let mut removed = Vec::new();
            while snaps.len() > cap {
                let Some(oldest_id) = snaps
                    .iter()
                    .min_by_key(|(_, rec)| rec.created_at_ms)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some(rec) = snaps.remove(&oldest_id) {
                    removed.push(rec);
                }
            }
            removed
        };
        if evicted.is_empty() {
            return;
        }
        {
            let mut router = self.inner.router.write().await;
            for rec in &evicted {
                router.unregister_snapshot(&rec.prefix_hash);
            }
        }
        for rec in evicted {
            if let Some(snap_root) = rec.workspace_dir.parent() {
                let _ = std::fs::remove_dir_all(snap_root);
            }
        }
    }

    async fn ensure_capacity(&self) -> Result<(), RuntimeError> {
        let _ = self.reap_idle_vats().await;
        if self.config.max_vats == 0 {
            return Ok(());
        }

        loop {
            let current = self.inner.vats.read().await.len();
            if current < self.config.max_vats {
                return Ok(());
            }
            if !evict_oldest_idle_vat(&self.inner).await {
                return Err(RuntimeError::CapacityExceeded(self.config.max_vats));
            }
        }
    }

    pub fn effective_guest_kind(&self) -> GuestKind {
        self.effective_guest_kind
    }

    pub fn effective_driver_mode(&self) -> DriverMode {
        self.effective_driver_mode
    }

    pub fn effective_isolation(&self) -> IsolationMode {
        self.effective_isolation
    }

    pub fn model_suffix(&self) -> &str {
        &self.config.model_suffix
    }

    pub fn format_exposed_model(&self, model: &str) -> String {
        resolve_proxy_model(model, &self.config.model_suffix).1
    }

    pub fn egress_proxy_url(&self) -> Option<String> {
        self.egress_proxy.as_ref().map(EgressProxy::proxy_url)
    }

    pub fn egress_stats(&self) -> Option<EgressStats> {
        self.egress_proxy.as_ref().map(EgressProxy::stats)
    }

    pub fn otel_endpoint_url(&self) -> Option<String> {
        self.otel_collector
            .as_ref()
            .map(OtelCollector::endpoint_url)
    }

    pub fn otel_summary(&self) -> Option<OtelSummary> {
        self.otel_collector.as_ref().map(OtelCollector::summary)
    }

    fn guest_otel_endpoint(&self) -> Option<String> {
        self.otel_collector.as_ref()?;
        if matches!(
            self.effective_isolation,
            IsolationMode::LinuxKvm | IsolationMode::LinuxUserNs
        ) {
            Some(format!("http://{GUEST_OTEL_ADDR}"))
        } else {
            self.otel_endpoint_url()
        }
    }

    pub async fn pending_oracle_calls(&self) -> usize {
        let vats: Vec<Arc<Mutex<VatInstance>>> =
            self.inner.vats.read().await.values().cloned().collect();
        let mut total = 0;
        for vat_arc in vats {
            let vat = vat_arc.lock().await;
            total += vat.oracle.pending_count().await;
        }
        total
    }

    pub async fn overview(&self) -> RuntimeOverview {
        let now = now_unix_ms();
        let vat_arcs: Vec<Arc<Mutex<VatInstance>>> =
            self.inner.vats.read().await.values().cloned().collect();

        let mut vats = Vec::with_capacity(vat_arcs.len());
        let mut pending_oracle_calls = 0usize;
        let mut suspended_vats = 0usize;
        let mut idle_vats = 0usize;

        for vat_arc in vat_arcs {
            let mut vat = vat_arc.lock().await;
            vat.clock.advance_host(now);
            let pending = vat.oracle.pending_count().await;
            pending_oracle_calls += pending;
            match vat.state {
                VatState::Suspended { .. } => suspended_vats += 1,
                VatState::Idle => idle_vats += 1,
                VatState::Running => {}
            }
            vats.push(VatSummary {
                vat_id: vat.vat_id.clone(),
                session_id: vat.session_id.clone(),
                profile_id: vat.profile_id.clone(),
                guest_kind: vat.guest_kind.as_str().to_string(),
                state: vat.state.label().to_string(),
                pending_oracle_calls: pending,
                history_len: vat.history.len(),
                prefix_hash: vat.prefix_hash.as_ref().map(|h| h.as_str().to_string()),
                clock: vat.clock.snapshot(),
                vm: vat.kvm.as_ref().map(KvmInstance::info),
            });
        }
        vats.sort_by(|a, b| a.vat_id.cmp(&b.vat_id));

        let mut snapshots: Vec<SnapshotSummary> = self
            .snapshots
            .read()
            .await
            .values()
            .map(|s| SnapshotSummary {
                snapshot_id: s.snapshot_id.clone(),
                source_vat_id: s.source_vat_id.clone(),
                session_id: s.session_id.clone(),
                profile_id: s.profile_id.clone(),
                guest_kind: s.guest_kind.as_str().to_string(),
                prefix_hash: s.prefix_hash.as_str().to_string(),
                history_len: s.history.len(),
                created_at_ms: s.created_at_ms,
            })
            .collect();
        snapshots.sort_by_key(|s| s.created_at_ms);

        let profiles = self.list_profiles().unwrap_or_default();
        let default_view = profiles
            .iter()
            .find(|p| p.profile.enabled && p.profile.is_default)
            .or_else(|| profiles.first());
        let default_kind = default_view
            .map(|p| p.profile.guest_kind)
            .unwrap_or(self.effective_guest_kind);
        let default_driver = default_view
            .map(|p| Self::effective_driver_for_profile(&p.profile))
            .unwrap_or(self.effective_driver_mode);
        let default_auth = default_view
            .map(|p| p.auth.clone())
            .unwrap_or_else(|| self.auth.status_for(self.effective_guest_kind));

        let mut egress_by_profile = BTreeMap::new();
        if let Some(proxy) = &self.egress_proxy {
            egress_by_profile.insert(self.seeded_profile_id.clone(), proxy.stats());
        }
        for (pid, proxy) in self.profile_egress.read().await.iter() {
            egress_by_profile.insert(pid.clone(), proxy.stats());
        }
        let egress = if egress_by_profile.is_empty() {
            None
        } else {
            let mut total_allowed = 0u64;
            let mut total_denied = 0u64;
            let mut total_forwarded = 0u64;
            let mut hosts: Vec<String> = Vec::new();
            let mut allow_private_ips = false;
            let mut upstream_proxy = None;
            for st in egress_by_profile.values() {
                total_allowed += st.allowed_connections;
                total_denied += st.denied_connections;
                total_forwarded += st.upstream_forwarded_connections;
                allow_private_ips |= st.allow_private_ips;
                for h in &st.allow_hosts {
                    if !hosts.contains(h) {
                        hosts.push(h.clone());
                    }
                }
                if upstream_proxy.is_none() {
                    upstream_proxy = st.upstream_proxy.clone();
                }
            }
            hosts.sort();
            Some(EgressStats {
                listen_addr: self
                    .egress_proxy
                    .as_ref()
                    .map(|p| p.local_addr().to_string())
                    .unwrap_or_default(),
                allowed_connections: total_allowed,
                denied_connections: total_denied,
                upstream_forwarded_connections: total_forwarded,
                upstream_proxy,
                allow_hosts: hosts,
                allow_private_ips,
                gate_open: egress_by_profile.values().all(|s| s.gate_open),
            })
        };

        let strength = self.effective_isolation.strength();
        RuntimeOverview {
            guest_kind: default_kind.as_str().to_string(),
            isolation_mode: self.effective_isolation.as_str().to_string(),
            isolation_strength: strength.as_str().to_string(),
            isolation_warning: strength.warning().map(str::to_string),
            virtual_fs: self.config.kvm.virtual_fs,
            model_suffix: self.config.model_suffix.clone(),
            driver_mode: default_driver,
            db_path: self.db.path().to_string_lossy().into_owned(),
            active_vats: vats.len(),
            suspended_vats,
            idle_vats,
            snapshots_count: snapshots.len(),
            pending_oracle_calls,
            reaped_vats: self.inner.reaped_vats.load(Ordering::Relaxed),
            max_vats: self.config.max_vats,
            idle_ttl_secs: self.config.idle_ttl.as_secs(),
            auth: default_auth,
            egress,
            egress_by_profile,
            otel: self.otel_summary(),
            profiles,
            vats,
            snapshots,
        }
    }

    /// Executes a stateless Messages/Responses request through the Brain-in-a-Vat runtime,
    /// routing automatically to the matching enabled `GuestProfile` from the host SQLite DB.
    pub async fn execute(&self, req: ChatRequest) -> Result<ChatResponse, RuntimeError> {
        if req.messages.is_empty() {
            return Err(RuntimeError::InvalidRequest(
                "messages must not be empty".to_string(),
            ));
        }

        let resolved = self.resolve_model_route(&req.model, req.required_guest)?;
        let scoped_sys = scoped_system_prompt(
            &resolved.profile.id,
            &resolved.upstream_model,
            &req.system_prompt,
        );
        let tool_names: Vec<String> = req.tools.iter().map(tool_spec_fingerprint).collect();
        let decision = {
            let router = self.inner.router.read().await;
            router.route(&scoped_sys, &tool_names, &req.messages)
        };

        match decision {
            RouteDecision::WakeSuspended {
                vat_id,
                delta_start,
            } => {
                self.handle_wake_suspended(&vat_id, &resolved, &req, &tool_names, delta_start)
                    .await
            }
            RouteDecision::ResumeIdle {
                vat_id,
                delta_start,
            } => {
                self.handle_resume_idle(&vat_id, &resolved, &req, &tool_names, delta_start)
                    .await
            }
            RouteDecision::ForkSnapshot {
                snapshot_id,
                delta_start,
            } => {
                self.handle_fork_snapshot(
                    &snapshot_id,
                    &resolved,
                    &scoped_sys,
                    &req,
                    &tool_names,
                    delta_start,
                )
                .await
            }
            RouteDecision::ColdReplay => {
                self.handle_cold_replay(&resolved, &scoped_sys, &req, &tool_names)
                    .await
            }
        }
    }

    async fn handle_wake_suspended(
        &self,
        vat_id: &str,
        resolved: &ResolvedProfileRoute,
        req: &ChatRequest,
        tool_names: &[String],
        delta_start: usize,
    ) -> Result<ChatResponse, RuntimeError> {
        let vat_arc = self
            .inner
            .vats
            .read()
            .await
            .get(vat_id)
            .cloned()
            .ok_or_else(|| RuntimeError::VatNotFound(vat_id.to_string()))?;

        let mut vat = vat_arc.lock().await;
        let expected_ids = match &vat.state {
            VatState::Suspended { pending_call_ids } => pending_call_ids.clone(),
            other => {
                return Err(RuntimeError::InvalidState(
                    vat_id.to_string(),
                    other.label().to_string(),
                ));
            }
        };

        let delta = &req.messages[delta_start..];
        let mut results_by_id: HashMap<String, String> = HashMap::new();
        for msg in delta {
            if let Some(id) = &msg.tool_call_id {
                results_by_id.insert(id.clone(), msg.content.clone());
            }
        }

        for id in &expected_ids {
            if !results_by_id.contains_key(id) {
                return Err(RuntimeError::InvalidRequest(format!(
                    "missing tool_result for suspended call_id `{id}`"
                )));
            }
        }

        // Unfreeze KVM vCPUs (QMP `cont`) or SIGCONT non-KVM guest so oracle responses arrive immediately.
        self.apply_turn_tool_allowlist(&vat, &req.tools).await;
        if let Some(kvm) = vat.kvm.as_mut() {
            kvm.resume_vm().await?;
        } else {
            signal_non_kvm_guest(&vat, false);
        }

        // Resume dual clock and deduct elapsed wait duration from guest monotonic time.
        let now = now_unix_ms();
        vat.clock.advance_host(now);
        let _paused = vat.clock.resume();
        vat.state = VatState::Running;
        vat.last_activity_ms = now;
        vat.history = req.messages.clone();

        // Wake every blocked `vat-oracle` process inside the live guest.
        for id in expected_ids {
            let output = results_by_id.remove(&id).unwrap_or_default();
            self.monitor.finish_oracle_call(&id, false, None);
            vat.oracle
                .complete_call(ToolCallResult {
                    call_id: id,
                    output,
                    is_error: false,
                })
                .await?;
        }

        let outcome = self.await_turn_outcome(&mut vat).await?;
        self.finalize_turn(
            &mut vat,
            &resolved.exposed_model,
            tool_names,
            RouteKind::WakeSuspended,
            outcome,
        )
        .await
    }

    async fn handle_resume_idle(
        &self,
        vat_id: &str,
        resolved: &ResolvedProfileRoute,
        req: &ChatRequest,
        tool_names: &[String],
        delta_start: usize,
    ) -> Result<ChatResponse, RuntimeError> {
        let vat_arc = self
            .inner
            .vats
            .read()
            .await
            .get(vat_id)
            .cloned()
            .ok_or_else(|| RuntimeError::VatNotFound(vat_id.to_string()))?;

        let mut vat = vat_arc.lock().await;
        if vat.state != VatState::Idle {
            return Err(RuntimeError::InvalidState(
                vat_id.to_string(),
                vat.state.label().to_string(),
            ));
        }

        let now = now_unix_ms();
        vat.clock.advance_host(now);
        vat.clock.snap_wall_to_host();
        if let Some(kvm) = vat.kvm.as_mut() {
            let _ = kvm.sync_wall_clock(now).await;
            let _ = kvm.clear_vfs_cache().await;
        }
        vat.state = VatState::Running;
        vat.last_activity_ms = now;
        vat.history = req.messages.clone();

        let prompt = format_delta_prompt(&req.messages[delta_start..]);
        self.apply_turn_tool_allowlist(&vat, &req.tools).await;
        self.dispatch_prompt(&mut vat, &resolved.upstream_model, &prompt, true)
            .await?;

        let outcome = self.await_turn_outcome(&mut vat).await?;
        self.finalize_turn(
            &mut vat,
            &resolved.exposed_model,
            tool_names,
            RouteKind::ResumeIdle,
            outcome,
        )
        .await
    }

    async fn handle_fork_snapshot(
        &self,
        snapshot_id: &str,
        resolved: &ResolvedProfileRoute,
        scoped_sys: &str,
        req: &ChatRequest,
        tool_names: &[String],
        delta_start: usize,
    ) -> Result<ChatResponse, RuntimeError> {
        let (snap_ws, snap_home, snap_session_file, snap_session_id) = {
            let snaps = self.snapshots.read().await;
            let snap = snaps
                .get(snapshot_id)
                .ok_or_else(|| RuntimeError::SnapshotNotFound(snapshot_id.to_string()))?;
            (
                snap.workspace_dir.clone(),
                snap.home_dir.clone(),
                snap.source_session_file.clone(),
                snap.session_id.clone(),
            )
        };

        self.ensure_capacity().await?;
        let vat_id = format!("vat_{}", Uuid::new_v4().simple());
        let root_dir = self.config.data_dir.join("vats").join(&vat_id);
        let (workspace_dir, home_dir, tmp_dir, guest_ws, guest_home, guest_tmp) =
            self.compute_vat_paths(&root_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        let profile = &resolved.profile;
        let guest_kind = profile.guest_kind;
        copy_dir_recursive(&snap_ws, &workspace_dir)?;
        copy_dir_recursive(&snap_home, &home_dir)?;
        self.monitor.record_file_event(
            profile.id.clone(),
            guest_kind.as_str(),
            vat_id.clone(),
            "fork_snapshot",
            format!("snapshots/{snapshot_id} -> vats/{vat_id}"),
            AccessStatus::Allowed,
            Some(format!("session={snap_session_id}")),
        );
        let stored_auth = self.effective_stored_auth(profile);
        seed_vat_home_from_stored_with_fallback(
            guest_kind,
            &stored_auth,
            &home_dir,
            &guest_ws,
            profile.id == self.seeded_profile_id,
        )?;
        if guest_kind == GuestKind::Codex
            && let Some(ep) = self.guest_otel_endpoint()
        {
            configure_codex_otel(&home_dir, &ep, &vat_id)?;
        }

        // Map native session transcript path (Claude project slug, Codex rollout, or Antigravity log).
        let new_session_file =
            session_file_path_for_guest(guest_kind, &home_dir, &guest_ws, &snap_session_id);
        let guest_session_file = if let Ok(rel) = new_session_file.strip_prefix(&home_dir) {
            guest_home.join(rel)
        } else {
            session_file_path_for_guest(guest_kind, &guest_home, &guest_ws, &snap_session_id)
        };
        if snap_session_file.symlink_metadata().is_ok() && snap_session_file != new_session_file {
            if let Some(parent) = new_session_file.parent() {
                safe_fs::create_dir_all_confined(&home_dir, parent)?;
            }
            safe_fs::ensure_confined_no_symlinks(&home_dir, &new_session_file, false)?;
            safe_fs::copy_file_nofollow(
                &snap_session_file,
                &new_session_file,
                safe_fs::MAX_SESSION_FILE_BYTES,
            )?;
        }

        let mut vat = self
            .create_vat_instance(
                vat_id.clone(),
                snap_session_id,
                profile,
                root_dir,
                workspace_dir,
                home_dir,
                new_session_file,
                guest_ws,
                guest_home,
                guest_tmp,
                guest_session_file,
                scoped_sys,
                req.messages.clone(),
            )
            .await?;
        // Seek past snapshotted transcript lines so we observe only the branched delta.
        vat.cursor.seek_to_end();

        let vat_arc = Arc::new(Mutex::new(vat));
        self.inner
            .vats
            .write()
            .await
            .insert(vat_id.clone(), Arc::clone(&vat_arc));

        let mut locked = vat_arc.lock().await;
        let prompt = format_delta_prompt(&req.messages[delta_start..]);
        self.apply_turn_tool_allowlist(&locked, &req.tools).await;
        self.dispatch_prompt(&mut locked, &resolved.upstream_model, &prompt, true)
            .await?;

        let outcome = self.await_turn_outcome(&mut locked).await?;
        self.finalize_turn(
            &mut locked,
            &resolved.exposed_model,
            tool_names,
            RouteKind::ForkSnapshot,
            outcome,
        )
        .await
    }

    async fn handle_cold_replay(
        &self,
        resolved: &ResolvedProfileRoute,
        scoped_sys: &str,
        req: &ChatRequest,
        tool_names: &[String],
    ) -> Result<ChatResponse, RuntimeError> {
        self.ensure_capacity().await?;
        let vat_id = format!("vat_{}", Uuid::new_v4().simple());
        let session_id = Uuid::new_v4().to_string();
        let root_dir = self.config.data_dir.join("vats").join(&vat_id);
        let (workspace_dir, home_dir, tmp_dir, guest_ws, guest_home, guest_tmp) =
            self.compute_vat_paths(&root_dir);
        let profile = &resolved.profile;
        let guest_kind = profile.guest_kind;
        std::fs::create_dir_all(&workspace_dir)?;
        std::fs::create_dir_all(&home_dir)?;
        std::fs::create_dir_all(&tmp_dir)?;
        let stored_auth = self.effective_stored_auth(profile);
        seed_vat_home_from_stored_with_fallback(
            guest_kind,
            &stored_auth,
            &home_dir,
            &guest_ws,
            profile.id == self.seeded_profile_id,
        )?;
        if guest_kind == GuestKind::Codex
            && let Some(ep) = self.guest_otel_endpoint()
        {
            configure_codex_otel(&home_dir, &ep, &vat_id)?;
        }

        // Materialize downstream system prompt and tools over the workspace filesystem (SOUL #4).
        let files = materialize_workspace_with_options(
            guest_kind,
            &req.system_prompt,
            &req.tools,
            "vat-oracle",
            self.config.kvm.virtual_fs,
        );
        write_workspace_files(&workspace_dir, &files)?;
        self.monitor.record_file_event(
            profile.id.clone(),
            guest_kind.as_str(),
            vat_id.clone(),
            "materialize_workspace",
            format!("vats/{vat_id}/workspace"),
            AccessStatus::Allowed,
            Some(format!("files={}, tools={}", files.len(), req.tools.len())),
        );

        let session_file =
            session_file_path_for_guest(guest_kind, &home_dir, &guest_ws, &session_id);
        let guest_session_file = if let Ok(rel) = session_file.strip_prefix(&home_dir) {
            guest_home.join(rel)
        } else {
            session_file_path_for_guest(guest_kind, &guest_home, &guest_ws, &session_id)
        };

        // If the request includes prior turns, synthesize a native `.jsonl`
        // transcript so the unmodified guest loads prior context cleanly (SOUL #7).
        let has_prior_history = req.messages.len() > 1;
        let (prior_history, delta_slice) = if has_prior_history {
            (
                &req.messages[..req.messages.len() - 1],
                &req.messages[req.messages.len() - 1..],
            )
        } else {
            (&req.messages[..0], &req.messages[..])
        };

        if !prior_history.is_empty() {
            materialize_session_for_guest(
                guest_kind,
                &session_file,
                &session_id,
                &guest_ws,
                prior_history,
            )?;
        }

        let mut vat = self
            .create_vat_instance(
                vat_id.clone(),
                session_id,
                profile,
                root_dir,
                workspace_dir,
                home_dir,
                session_file,
                guest_ws,
                guest_home,
                guest_tmp,
                guest_session_file,
                scoped_sys,
                req.messages.clone(),
            )
            .await?;
        vat.cursor.seek_to_end();

        let vat_arc = Arc::new(Mutex::new(vat));
        self.inner
            .vats
            .write()
            .await
            .insert(vat_id.clone(), Arc::clone(&vat_arc));

        let mut locked = vat_arc.lock().await;
        let (prompt, should_resume) = if guest_kind == GuestKind::Antigravity && has_prior_history {
            (
                format_antigravity_cold_replay_prompt(prior_history, delta_slice),
                false,
            )
        } else {
            (format_delta_prompt(delta_slice), has_prior_history)
        };
        self.apply_turn_tool_allowlist(&locked, &req.tools).await;
        self.dispatch_prompt(
            &mut locked,
            &resolved.upstream_model,
            &prompt,
            should_resume,
        )
        .await?;

        let outcome = self.await_turn_outcome(&mut locked).await?;
        self.finalize_turn(
            &mut locked,
            &resolved.exposed_model,
            tool_names,
            RouteKind::ColdReplay,
            outcome,
        )
        .await
    }

    fn compute_vat_paths(
        &self,
        root_dir: &Path,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
        if self.effective_isolation == IsolationMode::LinuxKvm {
            let share_dir = root_dir.join("share");
            let ws = share_dir.join("workspace");
            let home = share_dir.join("home");
            let tmp = share_dir.join("tmp");
            (
                ws,
                home,
                tmp,
                PathBuf::from(GUEST_WORKSPACE_DIR),
                PathBuf::from(GUEST_HOME_DIR),
                PathBuf::from(GUEST_TMP_DIR),
            )
        } else {
            let ws = root_dir.join("workspace");
            let home = root_dir.join("home");
            let tmp = root_dir.join("tmp");
            (ws.clone(), home.clone(), tmp.clone(), ws, home, tmp)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_vat_instance(
        &self,
        vat_id: String,
        session_id: String,
        profile: &GuestProfile,
        root_dir: PathBuf,
        workspace_dir: PathBuf,
        home_dir: PathBuf,
        session_file: PathBuf,
        guest_workspace_dir: PathBuf,
        guest_home_dir: PathBuf,
        guest_tmp_dir: PathBuf,
        guest_session_file: PathBuf,
        system_prompt: &str,
        history: Vec<Message>,
    ) -> Result<VatInstance, RuntimeError> {
        let mut effective_profile = profile.clone();
        if effective_profile.egress_preflight_required && !effective_profile.egress_gate_open() {
            if effective_profile.egress_preflight_status.is_none() {
                let view = self
                    .run_profile_egress_preflight(&effective_profile.id, None)
                    .await
                    .map_err(RuntimeError::ConfigDb)?;
                effective_profile = view.profile;
            }
            if !effective_profile.egress_gate_open() {
                let err_detail = effective_profile
                    .egress_preflight_status
                    .as_ref()
                    .and_then(|s| s.error.as_deref())
                    .unwrap_or("egress preflight has not passed");
                return Err(RuntimeError::InvalidRequest(format!(
                    "egress preflight gate closed for profile `{}` (fail-closed): {err_detail}",
                    effective_profile.id
                )));
            }
        }
        let profile = &effective_profile;
        let oracle = OracleBroker::new();
        let egress_pair = self.ensure_profile_egress(profile).await?;
        let mut egress_proxy_url = egress_pair.as_ref().map(|(url, _)| url.clone());
        let egress_handler = egress_pair.map(|(_, h)| h);
        let otel_handler = self.otel_collector.as_ref().map(OtelCollector::handler);

        let (oracle_server, ns_bridge, kvm) = if self.effective_isolation == IsolationMode::LinuxKvm
        {
            let run_dir = root_dir.join("run");
            let share_dir = root_dir.join("share");
            let mut kvm_cfg = self.config.kvm.clone();
            kvm_cfg.rootfs_path = resolve_kvm_rootfs_for_profile(
                profile,
                self.config.kvm_rootfs_dir.as_deref(),
                kvm_cfg.rootfs_path.as_deref(),
            );
            kvm_cfg.identity = profile.guest_identity.clone();
            let vm = KvmInstance::boot(
                &vat_id,
                &run_dir,
                &share_dir,
                &kvm_cfg,
                oracle.clone(),
                egress_handler,
                otel_handler,
            )
            .await?;
            (None, None, Some(vm))
        } else {
            // Expose `vat-oracle` inside `<workspace>/.oracle/bin/vat-oracle`.
            install_oracle_bin(&workspace_dir, &self.config.oracle_bin)?;
            let sock_path = root_dir.join("run").join("oracle.sock");
            let server = OracleSocketServer::bind(sock_path, oracle.clone())?;
            let bridge = if self.effective_isolation == IsolationMode::LinuxUserNs {
                let b =
                    NsBridge::start(&root_dir.join("run"), &vat_id, egress_handler, otel_handler)?;
                if b.egress_sock().is_some() {
                    egress_proxy_url =
                        Some(format!("http://{}", crate::kvm::GUEST_EGRESS_PROXY_ADDR));
                }
                Some(b)
            } else {
                None
            };
            (Some(server), bridge, None)
        };

        let driver_mode = Self::effective_driver_for_profile(profile);
        let cursor = TranscriptCursor::new_for_guest(
            session_file.clone(),
            profile.guest_kind,
            Some(home_dir.clone()),
            Some(session_id.clone()),
        );
        Ok(VatInstance {
            vat_id,
            session_id,
            profile_id: profile.id.clone(),
            guest_kind: profile.guest_kind,
            guest_program: profile.guest_program.clone(),
            guest_args: profile.guest_args.clone(),
            driver_mode,
            egress_proxy_url,
            root_dir,
            workspace_dir,
            home_dir,
            session_file,
            guest_workspace_dir,
            guest_home_dir,
            guest_tmp_dir,
            guest_session_file,
            clock: DualClock::new(now_unix_ms()),
            oracle,
            _oracle_server: oracle_server,
            ns_bridge,
            kvm,
            kvm_persistent_started: false,
            cursor,
            state: VatState::Running,
            system_prompt: system_prompt.to_string(),
            history,
            prefix_hash: None,
            persistent: None,
            per_turn: None,
            last_activity_ms: now_unix_ms(),
        })
    }

    async fn dispatch_prompt(
        &self,
        vat: &mut VatInstance,
        model: &str,
        prompt: &str,
        resume: bool,
    ) -> Result<(), RuntimeError> {
        vat.last_activity_ms = now_unix_ms();
        let (upstream_model, _) = resolve_proxy_model(model, &self.config.model_suffix);
        let model = upstream_model.as_str();
        if vat.kvm.is_some() {
            return self.dispatch_prompt_kvm(vat, model, prompt, resume).await;
        }

        let capture_stdout =
            vat.guest_kind == GuestKind::Antigravity && is_antigravity_cli(&vat.guest_program);

        match vat.driver_mode {
            DriverMode::Persistent => {
                if vat.persistent.is_none() {
                    let stdout_stdio = open_guest_stdout_stdio(capture_stdout, &vat.session_file)?;
                    let mut cmd = self.build_guest_command(vat, model, resume, None);
                    cmd.stdin(Stdio::piped())
                        .stdout(stdout_stdio)
                        .stderr(Stdio::piped());
                    let mut child = cmd.spawn()?;
                    let stdin = child.stdin.take().ok_or_else(|| {
                        RuntimeError::Io(std::io::Error::other("missing guest stdin"))
                    })?;
                    let stderr_buf = spawn_stderr_collector(child.stderr.take());
                    vat.persistent = Some(PersistentGuest {
                        child,
                        stdin,
                        stderr_buf,
                    });
                }

                let persistent = vat.persistent.as_mut().expect("persistent guest spawned");
                let line = format_persistent_user_line(vat.guest_kind, prompt);
                persistent.stdin.write_all(line.as_bytes()).await?;
                persistent.stdin.write_all(b"\n").await?;
                persistent.stdin.flush().await?;
                Ok(())
            }
            DriverMode::PerTurn => {
                // Clean up any finished previous turn handle.
                if let Some(mut prev) = vat.per_turn.take() {
                    let _ = prev.child.kill().await;
                }
                let stdout_stdio = open_guest_stdout_stdio(capture_stdout, &vat.session_file)?;
                let mut cmd = self.build_guest_command(vat, model, resume, Some(prompt));
                cmd.stdin(Stdio::null())
                    .stdout(stdout_stdio)
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn()?;
                let stderr_buf = spawn_stderr_collector(child.stderr.take());
                vat.per_turn = Some(PerTurnGuest { child, stderr_buf });
                Ok(())
            }
        }
    }

    async fn dispatch_prompt_kvm(
        &self,
        vat: &mut VatInstance,
        model: &str,
        prompt: &str,
        resume: bool,
    ) -> Result<(), RuntimeError> {
        let is_real_cli = is_claude_cli(&vat.guest_program)
            || is_codex_cli(&vat.guest_program)
            || is_antigravity_cli(&vat.guest_program);
        let mut guest_env = BTreeMap::new();
        guest_env.insert(
            "HOME".to_string(),
            vat.guest_home_dir.to_string_lossy().into_owned(),
        );
        guest_env.insert("USER".to_string(), "user".to_string());
        guest_env.insert("LOGNAME".to_string(), "user".to_string());
        guest_env.insert(
            "TMPDIR".to_string(),
            vat.guest_tmp_dir.to_string_lossy().into_owned(),
        );
        guest_env.insert(
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
        );
        if vat.guest_kind == GuestKind::Codex {
            guest_env.insert(
                "CODEX_SQLITE_HOME".to_string(),
                GUEST_CODEX_SQLITE_HOME.to_string(),
            );
        }
        // Only expose internal `VAT_*` / explicit home overrides to custom or mock guests;
        // real Claude/Codex CLIs run under standard `/home/user` defaults with zero `VAT_*` fingerprints.
        if !is_real_cli {
            guest_env.insert(
                "CLAUDE_CONFIG_DIR".to_string(),
                vat.guest_home_dir
                    .join(".claude")
                    .to_string_lossy()
                    .into_owned(),
            );
            guest_env.insert(
                "CODEX_HOME".to_string(),
                vat.guest_home_dir
                    .join(".codex")
                    .to_string_lossy()
                    .into_owned(),
            );
            guest_env.insert(
                "VAT_GUEST_KIND".to_string(),
                vat.guest_kind.as_str().to_string(),
            );
            guest_env.insert("VAT_PROFILE_ID".to_string(), vat.profile_id.clone());
            guest_env.insert("VAT_ID".to_string(), vat.vat_id.clone());
            guest_env.insert("VAT_SESSION_ID".to_string(), vat.session_id.clone());
            guest_env.insert(
                "VAT_SESSION_FILE".to_string(),
                vat.guest_session_file.to_string_lossy().into_owned(),
            );
            guest_env.insert(
                "VAT_WORKSPACE".to_string(),
                vat.guest_workspace_dir.to_string_lossy().into_owned(),
            );
        }
        if is_claude_cli(&vat.guest_program) {
            guest_env.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());
            guest_env.insert(
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
                "1".to_string(),
            );
        }
        if is_codex_cli(&vat.guest_program) {
            guest_env.insert("CODEX_DISABLE_UPDATE_CHECK".to_string(), "1".to_string());
        }
        if is_antigravity_cli(&vat.guest_program) {
            guest_env.insert(
                "SSH_CONNECTION".to_string(),
                "127.0.0.1 1 127.0.0.1 22".to_string(),
            );
            guest_env.insert("SSH_CLIENT".to_string(), "127.0.0.1 1 22".to_string());
            guest_env.insert("SSH_TTY".to_string(), "/dev/pts/0".to_string());
            guest_env.insert("DO_NOT_TRACK".to_string(), "1".to_string());
        }
        if let Some(ep) = self.guest_otel_endpoint() {
            if !is_real_cli {
                guest_env.insert("VAT_OTEL_ENDPOINT".to_string(), ep.clone());
            }
            if vat.guest_kind == GuestKind::Claude {
                guest_env.insert("CLAUDE_CODE_ENABLE_TELEMETRY".to_string(), "1".to_string());
                guest_env.insert("OTEL_METRICS_EXPORTER".to_string(), "otlp".to_string());
                guest_env.insert("OTEL_LOGS_EXPORTER".to_string(), "otlp".to_string());
                guest_env.insert(
                    "OTEL_EXPORTER_OTLP_PROTOCOL".to_string(),
                    "http/json".to_string(),
                );
                guest_env.insert("OTEL_EXPORTER_OTLP_ENDPOINT".to_string(), ep);
                guest_env.insert(
                    "OTEL_EXPORTER_OTLP_HEADERS".to_string(),
                    format!("x-vat-id={}", vat.vat_id),
                );
                guest_env.insert(
                    "OTEL_METRIC_EXPORT_INTERVAL".to_string(),
                    "2000".to_string(),
                );
                guest_env.insert("OTEL_LOGS_EXPORT_INTERVAL".to_string(), "2000".to_string());
            }
        }
        if let Ok(Some(prof)) = self.db.get_profile(&vat.profile_id) {
            if let Some(tz) = prof.effective_timezone() {
                guest_env.insert("TZ".to_string(), tz);
            }
            if let Some(loc) = prof.effective_locale() {
                guest_env.insert("LANG".to_string(), loc.clone());
                guest_env.insert("LC_ALL".to_string(), loc);
            }
        }
        let stored_auth = self.stored_auth_for_profile_id(&vat.profile_id);
        for (k, v) in env_overrides_from_stored_with_fallback(vat.guest_kind, &stored_auth, false) {
            guest_env.insert(k, v);
        }
        for key in &self.config.passthrough_env {
            if let Ok(val) = std::env::var(key) {
                guest_env.insert(key.clone(), val);
            }
        }

        let build_args = |per_turn_prompt: Option<&str>| {
            build_guest_args_for(
                vat.guest_kind,
                &vat.guest_program,
                &vat.guest_args,
                vat.driver_mode,
                &vat.session_id,
                model,
                resume,
                per_turn_prompt,
            )
        };

        let cwd = vat.guest_workspace_dir.to_string_lossy().into_owned();
        let stdout_path =
            if vat.guest_kind == GuestKind::Antigravity && is_antigravity_cli(&vat.guest_program) {
                Some(vat.guest_session_file.to_string_lossy().into_owned())
            } else {
                None
            };
        let guest_program = vat.guest_program.clone();
        let guest_kind = vat.guest_kind;
        let driver_mode = vat.driver_mode;
        let persistent_args =
            if driver_mode == DriverMode::Persistent && !vat.kvm_persistent_started {
                Some(build_args(None))
            } else {
                None
            };
        let per_turn_args = if driver_mode == DriverMode::PerTurn {
            Some(build_args(Some(prompt)))
        } else {
            None
        };
        let kvm = vat.kvm.as_mut().expect("kvm instance present");

        match driver_mode {
            DriverMode::Persistent => {
                if let Some(args) = persistent_args {
                    kvm.spawn_guest(guest_program, args, cwd, guest_env, true, stdout_path)
                        .await?;
                    vat.kvm_persistent_started = true;
                }
                let line = format_persistent_user_line(guest_kind, prompt);
                kvm.write_stdin_line(line).await?;
                Ok(())
            }
            DriverMode::PerTurn => {
                kvm.spawn_guest(
                    guest_program,
                    per_turn_args.expect("per-turn args"),
                    cwd,
                    guest_env,
                    false,
                    stdout_path,
                )
                .await?;
                Ok(())
            }
        }
    }

    fn stored_auth_for_profile_id(&self, profile_id: &str) -> PersistedAuth {
        let stored = self.db.get_profile_auth(profile_id).unwrap_or_default();
        if stored.mode != AuthMode::None {
            return stored;
        }
        if profile_id == self.seeded_profile_id {
            let legacy = self.auth.snapshot();
            if legacy.mode != AuthMode::None {
                return legacy;
            }
        }
        stored
    }

    fn build_guest_command(
        &self,
        vat: &VatInstance,
        model: &str,
        resume: bool,
        per_turn_prompt: Option<&str>,
    ) -> Command {
        let guest_args = build_guest_args_for(
            vat.guest_kind,
            &vat.guest_program,
            &vat.guest_args,
            vat.driver_mode,
            &vat.session_id,
            model,
            resume,
            per_turn_prompt,
        );

        let mut cmd = match self.effective_isolation {
            IsolationMode::LinuxUserNs => {
                let mut c = Command::new("unshare");
                c.args([
                    "--user",
                    "--map-root-user",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                    "--net",
                    "--",
                ]);
                let self_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("vat"));
                c.arg(self_exe);
                c.arg("ns-init");
                if let Some(bridge) = &vat.ns_bridge {
                    if let Some(es) = bridge.egress_sock() {
                        c.arg("--egress-sock").arg(es);
                    }
                    if let Some(os) = bridge.otel_sock() {
                        c.arg("--otel-sock").arg(os);
                    }
                }
                c.arg("--");
                c.arg(&vat.guest_program);
                c.args(&guest_args);
                c
            }
            IsolationMode::Process | IsolationMode::Auto | IsolationMode::LinuxKvm => {
                let mut c = Command::new(&vat.guest_program);
                c.args(&guest_args);
                c
            }
        };
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let oracle_bin_dir = vat.workspace_dir.join(".oracle").join("bin");
        let scoped_path = format!(
            "{}:/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin",
            oracle_bin_dir.display()
        );

        let is_real_cli = is_claude_cli(&vat.guest_program)
            || is_codex_cli(&vat.guest_program)
            || is_antigravity_cli(&vat.guest_program);
        cmd.env_clear()
            .current_dir(&vat.workspace_dir)
            .env("HOME", &vat.home_dir)
            .env("TMPDIR", vat.root_dir.join("tmp"))
            .env("CLAUDE_CONFIG_DIR", vat.home_dir.join(".claude"))
            .env("CODEX_HOME", vat.home_dir.join(".codex"))
            .env("PATH", scoped_path)
            .kill_on_drop(true);
        if !is_real_cli {
            cmd.env("VAT_GUEST_KIND", vat.guest_kind.as_str())
                .env("VAT_PROFILE_ID", &vat.profile_id)
                .env("VAT_ID", &vat.vat_id)
                .env("VAT_SESSION_ID", &vat.session_id)
                .env("VAT_SESSION_FILE", &vat.session_file)
                .env("VAT_WORKSPACE", &vat.workspace_dir);
        }

        if let Some(server) = &vat._oracle_server {
            cmd.env("VAT_ORACLE_SOCKET", server.socket_path());
        }

        if let Some(proxy_url) = vat.egress_proxy_url.as_deref() {
            let no_proxy = if self.otel_collector.is_some() {
                "127.0.0.1,localhost"
            } else {
                ""
            };
            cmd.env("HTTP_PROXY", proxy_url)
                .env("HTTPS_PROXY", proxy_url)
                .env("ALL_PROXY", proxy_url)
                .env("NO_PROXY", no_proxy)
                .env("no_proxy", no_proxy);
        }

        if is_claude_cli(&vat.guest_program) {
            cmd.env("DISABLE_AUTOUPDATER", "1")
                .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
        }
        if is_codex_cli(&vat.guest_program) {
            cmd.env("CODEX_DISABLE_UPDATE_CHECK", "1");
        }
        if is_antigravity_cli(&vat.guest_program) {
            cmd.env("SSH_CONNECTION", "127.0.0.1 1 127.0.0.1 22")
                .env("SSH_CLIENT", "127.0.0.1 1 22")
                .env("SSH_TTY", "/dev/pts/0")
                .env("DO_NOT_TRACK", "1");
        }
        if let Some(ep) = self.guest_otel_endpoint() {
            if !is_real_cli {
                cmd.env("VAT_OTEL_ENDPOINT", &ep);
            }
            if vat.guest_kind == GuestKind::Claude {
                cmd.env("CLAUDE_CODE_ENABLE_TELEMETRY", "1")
                    .env("OTEL_METRICS_EXPORTER", "otlp")
                    .env("OTEL_LOGS_EXPORTER", "otlp")
                    .env("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", &ep)
                    .env(
                        "OTEL_EXPORTER_OTLP_HEADERS",
                        format!("x-vat-id={}", vat.vat_id),
                    )
                    .env("OTEL_METRIC_EXPORT_INTERVAL", "2000")
                    .env("OTEL_LOGS_EXPORT_INTERVAL", "2000");
            }
        }
        if let Ok(Some(prof)) = self.db.get_profile(&vat.profile_id) {
            if let Some(tz) = prof.effective_timezone() {
                cmd.env("TZ", tz);
            }
            if let Some(loc) = prof.effective_locale() {
                cmd.env("LANG", &loc);
                cmd.env("LC_ALL", &loc);
            }
        }
        let stored_auth = self.stored_auth_for_profile_id(&vat.profile_id);
        for (k, v) in env_overrides_from_stored_with_fallback(vat.guest_kind, &stored_auth, false) {
            cmd.env(k, v);
        }
        for key in &self.config.passthrough_env {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }

        cmd
    }

    async fn await_turn_outcome(&self, vat: &mut VatInstance) -> Result<TurnOutcome, RuntimeError> {
        let deadline = tokio::time::Instant::now() + self.config.turn_timeout;
        let mut expected_oracle_hint: Option<usize> = None;
        let mut oracle_usage = TokenUsage::default();

        loop {
            let polled = vat.cursor.poll_events()?;
            sync_discovered_session(vat);
            for ev in polled {
                match ev {
                    TranscriptEvent::OracleCallsDeclared { count, usage } => {
                        expected_oracle_hint = Some(count);
                        oracle_usage.add_assign(&usage);
                    }
                    TranscriptEvent::AssistantFinal { text, mut usage } => {
                        if !vat.oracle.has_incoming().await && vat.oracle.pending_count().await == 0
                        {
                            usage.add_assign(&oracle_usage);
                            return Ok(TurnOutcome::AssistantFinal { text, usage });
                        }
                    }
                    TranscriptEvent::GuestError { message } => {
                        vat.oracle.fail_all_pending(&message).await;
                        return Err(RuntimeError::GuestExited {
                            status: "error".to_string(),
                            stderr: message,
                        });
                    }
                }
            }

            if vat.oracle.has_incoming().await {
                let batch = vat
                    .oracle
                    .drain_converged_batch(self.config.parallel_settle, expected_oracle_hint)
                    .await;
                if !batch.is_empty() {
                    return Ok(TurnOutcome::OracleCalls {
                        calls: batch,
                        usage: std::mem::take(&mut oracle_usage),
                    });
                }
            }

            // Check if guest process or KVM MicroVM exited unexpectedly (or completed in PerTurn mode).
            if let Some((exit_status, stderr)) = check_guest_exited(vat).await? {
                // One final drain of transcript & oracle in case output landed right before exit.
                let final_polled = vat.cursor.poll_events()?;
                sync_discovered_session(vat);
                for ev in final_polled {
                    match ev {
                        TranscriptEvent::AssistantFinal { text, mut usage } => {
                            usage.add_assign(&oracle_usage);
                            return Ok(TurnOutcome::AssistantFinal { text, usage });
                        }
                        TranscriptEvent::GuestError { message } => {
                            vat.oracle.fail_all_pending(&message).await;
                            return Err(RuntimeError::GuestExited {
                                status: exit_status,
                                stderr: if stderr.trim().is_empty() {
                                    message
                                } else {
                                    format!("{message}\n{stderr}")
                                },
                            });
                        }
                        TranscriptEvent::OracleCallsDeclared { .. } => {}
                    }
                }
                if vat.oracle.has_incoming().await {
                    let batch = vat
                        .oracle
                        .drain_converged_batch(self.config.parallel_settle, expected_oracle_hint)
                        .await;
                    if !batch.is_empty() {
                        return Ok(TurnOutcome::OracleCalls {
                            calls: batch,
                            usage: std::mem::take(&mut oracle_usage),
                        });
                    }
                }
                vat.oracle.fail_all_pending("guest exited").await;
                return Err(RuntimeError::GuestExited {
                    status: exit_status,
                    stderr,
                });
            }

            if tokio::time::Instant::now() >= deadline {
                vat.oracle.fail_all_pending("turn timeout").await;
                return Err(RuntimeError::TurnTimeout(self.config.turn_timeout));
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn finalize_turn(
        &self,
        vat: &mut VatInstance,
        exposed_model: &str,
        tool_names: &[String],
        route: RouteKind,
        outcome: TurnOutcome,
    ) -> Result<ChatResponse, RuntimeError> {
        let now = now_unix_ms();
        vat.clock.advance_host(now);
        vat.last_activity_ms = now;

        match outcome {
            TurnOutcome::OracleCalls {
                calls: batch,
                usage,
            } => {
                // Pause dual clock and freeze KVM vCPUs/kvmclock while awaiting downstream tools (SOUL #6).
                vat.clock.pause();
                if let Some(kvm) = vat.kvm.as_mut() {
                    kvm.pause_vm().await?;
                } else {
                    signal_non_kvm_guest(vat, true);
                }
                for c in &batch {
                    self.monitor.start_oracle_blocking(
                        vat.profile_id.clone(),
                        vat.guest_kind.as_str(),
                        vat.vat_id.clone(),
                        c.call_id.clone(),
                        &c.tool,
                        &c.arguments,
                        vat.clock.is_paused(),
                    );
                }

                let tool_calls: Vec<ToolCallSummary> = batch
                    .iter()
                    .map(|c| ToolCallSummary {
                        id: c.call_id.clone(),
                        name: c.tool.clone(),
                        arguments: serde_json::to_string(&c.arguments)
                            .unwrap_or_else(|_| "{}".to_string()),
                    })
                    .collect();
                let pending_call_ids: Vec<String> =
                    batch.iter().map(|c| c.call_id.clone()).collect();

                vat.history.push(Message {
                    role: Role::Assistant,
                    content: String::new(),
                    tool_call_id: None,
                    tool_calls: tool_calls.clone(),
                });

                let prefix = compute_prefix_hash(&vat.system_prompt, tool_names, &vat.history);
                vat.prefix_hash = Some(prefix.clone());
                vat.state = VatState::Suspended { pending_call_ids };

                self.inner
                    .router
                    .write()
                    .await
                    .register_suspended(prefix, vat.vat_id.clone());

                Ok(ChatResponse {
                    vat_id: vat.vat_id.clone(),
                    session_id: vat.session_id.clone(),
                    profile_id: vat.profile_id.clone(),
                    guest_kind: vat.guest_kind.as_str().to_string(),
                    route,
                    model: exposed_model.to_string(),
                    finish_reason: FinishReason::ToolCalls,
                    content: String::new(),
                    tool_calls,
                    usage,
                })
            }
            TurnOutcome::AssistantFinal { text, usage } => {
                // Idle safe point: align wall clock to host UTC and take clean snapshot (SOUL #6, #8).
                vat.clock.snap_wall_to_host();
                if let Some(kvm) = vat.kvm.as_mut() {
                    let _ = kvm.sync_wall_clock(now).await;
                }
                vat.history
                    .push(Message::text(Role::Assistant, text.clone()));

                let prefix = compute_prefix_hash(&vat.system_prompt, tool_names, &vat.history);
                vat.prefix_hash = Some(prefix.clone());
                vat.state = VatState::Idle;

                // Clean up completed PerTurn child handle if any.
                if let Some(mut per_turn) = vat.per_turn.take() {
                    let _ = per_turn.child.wait().await;
                }

                // Take an idle safe-point filesystem snapshot for future branch forks.
                let snapshot_id = format!("snap_{}", Uuid::new_v4().simple());
                let snap_root = self.config.data_dir.join("snapshots").join(&snapshot_id);
                let snap_ws = snap_root.join("workspace");
                let snap_home = snap_root.join("home");
                copy_dir_recursive(&vat.workspace_dir, &snap_ws)?;
                copy_dir_recursive(&vat.home_dir, &snap_home)?;
                self.monitor.record_file_event(
                    vat.profile_id.clone(),
                    vat.guest_kind.as_str(),
                    vat.vat_id.clone(),
                    "snapshot_capture",
                    format!("snapshots/{snapshot_id}"),
                    AccessStatus::Allowed,
                    Some(format!("history_len={}", vat.history.len())),
                );

                let rel = vat
                    .session_file
                    .strip_prefix(&vat.home_dir)
                    .unwrap_or_else(|_| Path::new(""));
                let preserved_session_file = snap_home.join(rel);

                self.snapshots.write().await.insert(
                    snapshot_id.clone(),
                    SnapshotRecord {
                        snapshot_id: snapshot_id.clone(),
                        source_vat_id: vat.vat_id.clone(),
                        session_id: vat.session_id.clone(),
                        profile_id: vat.profile_id.clone(),
                        guest_kind: vat.guest_kind,
                        prefix_hash: prefix.clone(),
                        history: vat.history.clone(),
                        workspace_dir: snap_ws,
                        home_dir: snap_home,
                        source_session_file: preserved_session_file,
                        created_at_ms: now,
                    },
                );

                {
                    let mut router = self.inner.router.write().await;
                    router.register_idle(prefix.clone(), vat.vat_id.clone());
                    router.register_snapshot(prefix, snapshot_id);
                }
                self.prune_excess_snapshots().await;

                Ok(ChatResponse {
                    vat_id: vat.vat_id.clone(),
                    session_id: vat.session_id.clone(),
                    profile_id: vat.profile_id.clone(),
                    guest_kind: vat.guest_kind.as_str().to_string(),
                    route,
                    model: exposed_model.to_string(),
                    finish_reason: FinishReason::Stop,
                    content: text,
                    tool_calls: Vec::new(),
                    usage,
                })
            }
        }
    }
}

fn scoped_system_prompt(profile_id: &str, upstream_model: &str, system_prompt: &str) -> String {
    format!("__vat_profile__:{profile_id}\n__vat_model__:{upstream_model}\n{system_prompt}")
}

fn tool_spec_fingerprint(spec: &ToolSpec) -> String {
    format!(
        "{}|{}|{}",
        spec.name,
        spec.description,
        serde_json::to_string(&spec.input_schema).unwrap_or_default()
    )
}

fn format_delta_prompt(delta: &[Message]) -> String {
    delta
        .iter()
        .filter(|m| m.role == Role::User)
        .map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn format_antigravity_cold_replay_prompt(prior: &[Message], delta: &[Message]) -> String {
    let mut out = String::from("Conversation history:\n");
    for msg in prior {
        match msg.role {
            Role::System => continue,
            Role::User => out.push_str(&format!("User: {}\n", msg.content)),
            Role::Assistant => {
                if !msg.content.is_empty() {
                    out.push_str(&format!("Assistant: {}\n", msg.content));
                }
                for tc in &msg.tool_calls {
                    out.push_str(&format!(
                        "Assistant tool_call {}({}): {}\n",
                        tc.name, tc.id, tc.arguments
                    ));
                }
            }
            Role::Tool => {
                let id = msg.tool_call_id.as_deref().unwrap_or("");
                out.push_str(&format!("Tool result ({id}): {}\n", msg.content));
            }
        }
    }
    out.push_str("\nCurrent user message:\n");
    out.push_str(&format_delta_prompt(delta));
    out
}

fn format_persistent_user_line(guest_kind: GuestKind, prompt: &str) -> String {
    match guest_kind {
        GuestKind::Antigravity => json!({
            "event": "user",
            "message": {
                "content": prompt,
            }
        })
        .to_string(),
        GuestKind::Auto | GuestKind::Claude | GuestKind::Codex => json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": prompt,
            }
        })
        .to_string(),
    }
}

fn open_guest_stdout_stdio(capture: bool, session_file: &Path) -> std::io::Result<Stdio> {
    if !capture {
        return Ok(Stdio::null());
    }
    if let Some(parent) = session_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(session_file)?;
    Ok(Stdio::from(file))
}

fn install_oracle_bin(workspace_dir: &Path, oracle_bin: &Path) -> std::io::Result<()> {
    let bin_dir = workspace_dir.join(".oracle").join("bin");
    std::fs::create_dir_all(&bin_dir)?;
    let target = bin_dir.join("vat-oracle");
    if target.exists() || target.symlink_metadata().is_ok() {
        let _ = std::fs::remove_file(&target);
    }
    #[cfg(unix)]
    {
        let canonical =
            std::fs::canonicalize(oracle_bin).unwrap_or_else(|_| oracle_bin.to_path_buf());
        std::os::unix::fs::symlink(canonical, &target)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(oracle_bin, &target)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let _ = safe_fs::copy_dir_safe(src, dst, &safe_fs::CopyLimits::default())?;
    Ok(())
}

const MAX_STDERR_CAPTURE_BYTES: u64 = 256 * 1024;

fn spawn_stderr_collector(stderr: Option<tokio::process::ChildStderr>) -> Arc<Mutex<String>> {
    let buf = Arc::new(Mutex::new(String::new()));
    if let Some(err) = stderr {
        let buf_clone = Arc::clone(&buf);
        tokio::spawn(async move {
            let mut data = Vec::new();
            let mut limited = err.take(MAX_STDERR_CAPTURE_BYTES);
            let _ = limited.read_to_end(&mut data).await;
            let text = String::from_utf8_lossy(&data).to_string();
            *buf_clone.lock().await = text;
        });
    }
    buf
}

async fn check_guest_exited(vat: &mut VatInstance) -> std::io::Result<Option<(String, String)>> {
    if let Some(kvm) = vat.kvm.as_mut() {
        if let Some(qemu_status) = kvm.try_qemu_exited()? {
            return Ok(Some((format!("qemu:{qemu_status}"), String::new())));
        }
        if let Some((code, stderr)) = kvm.take_guest_exit().await {
            return Ok(Some((format!("exit code: {code}"), stderr)));
        }
    }
    if let Some(persistent) = vat.persistent.as_mut()
        && let Some(status) = persistent.child.try_wait()?
    {
        let stderr = persistent.stderr_buf.lock().await.clone();
        return Ok(Some((status.to_string(), stderr)));
    }
    if let Some(per_turn) = vat.per_turn.as_mut()
        && let Some(status) = per_turn.child.try_wait()?
    {
        let stderr = per_turn.stderr_buf.lock().await.clone();
        return Ok(Some((status.to_string(), stderr)));
    }
    Ok(None)
}

fn sync_discovered_session(vat: &mut VatInstance) {
    if let Some(real_id) = vat.cursor.discovered_session_id()
        && real_id != vat.session_id
    {
        vat.session_id = real_id.to_string();
    }
    let cursor_path = vat.cursor.path();
    if cursor_path.exists() && cursor_path != vat.session_file {
        vat.session_file = cursor_path.to_path_buf();
    }
}

/// Returns `true` when `program` invokes the real Claude Code CLI (`claude` or
/// `.../claude`) so vat automatically supplies the required headless
/// stream-json, permission bypass, and `--model` flags.
pub fn is_claude_cli(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "claude")
}

/// Returns `true` when `program` invokes the real OpenAI Codex CLI (`codex` or
/// `.../codex`) so vat automatically supplies headless `codex exec` / `resume`
/// flags.
pub fn is_codex_cli(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "codex")
}

/// Returns `true` when `program` invokes the real Google Antigravity CLI
/// (`agy`, `antigravity`, or `.../agy` / `.../antigravity`) so vat supplies
/// headless stream-json, permission bypass, and `--conversation` flags.
pub fn is_antigravity_cli(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| matches!(name, "agy" | "antigravity"))
}

/// Builds guest CLI arguments using automatic guest kind detection.
pub fn build_guest_args(
    program: &str,
    base_args: &[String],
    driver_mode: DriverMode,
    session_id: &str,
    model: &str,
    resume: bool,
    per_turn_prompt: Option<&str>,
) -> Vec<String> {
    build_guest_args_for(
        GuestKind::Auto.resolve(program),
        program,
        base_args,
        driver_mode,
        session_id,
        model,
        resume,
        per_turn_prompt,
    )
}

/// Builds guest CLI arguments for real `claude`, real `codex`, and custom/mock guests.
#[allow(clippy::too_many_arguments)]
pub fn build_guest_args_for(
    guest_kind: GuestKind,
    program: &str,
    base_args: &[String],
    driver_mode: DriverMode,
    session_id: &str,
    model: &str,
    resume: bool,
    per_turn_prompt: Option<&str>,
) -> Vec<String> {
    let has_flag = |flag: &str| base_args.iter().any(|a| a == flag);

    if guest_kind == GuestKind::Codex && is_codex_cli(program) {
        let mut args = Vec::new();
        if base_args.first().map(String::as_str) != Some("exec") {
            args.push("exec".to_string());
        }
        if !has_flag("--dangerously-bypass-approvals-and-sandbox") && !has_flag("--yolo") {
            args.push("--dangerously-bypass-approvals-and-sandbox".to_string());
        }
        if !has_flag("--skip-git-repo-check") {
            args.push("--skip-git-repo-check".to_string());
        }
        if !has_flag("--json") && !has_flag("--experimental-json") {
            args.push("--json".to_string());
        }
        let trimmed_model = model.trim();
        if !trimmed_model.is_empty() && !has_flag("-m") && !has_flag("--model") {
            args.push("-m".to_string());
            args.push(trimmed_model.to_string());
        }
        args.extend(base_args.iter().cloned());
        if resume {
            args.push("resume".to_string());
            args.push(session_id.to_string());
        }
        if let Some(prompt) = per_turn_prompt {
            args.push(prompt.to_string());
        }
        return args;
    }

    if guest_kind == GuestKind::Antigravity && is_antigravity_cli(program) {
        let mut args = Vec::new();
        if !has_flag("--dangerously-skip-permissions") {
            args.push("--dangerously-skip-permissions".to_string());
        }
        if !has_flag("--no-server") && !has_flag("--server") {
            args.push("--no-server".to_string());
        }
        if !has_flag("--disable-slash-commands") {
            args.push("--disable-slash-commands".to_string());
        }
        if !has_flag("--output-format") {
            args.push("--output-format".to_string());
            args.push("stream-json".to_string());
        }
        if driver_mode == DriverMode::Persistent && !has_flag("--input-format") {
            args.push("--input-format".to_string());
            args.push("stream-json".to_string());
        }
        let trimmed_model = model.trim();
        if !trimmed_model.is_empty() && !has_flag("--model") {
            args.push("--model".to_string());
            args.push(trimmed_model.to_string());
        }
        if resume && !has_flag("--conversation") && !has_flag("--resume") && !has_flag("-r") {
            args.push("--conversation".to_string());
            args.push(session_id.to_string());
        }
        args.extend(base_args.iter().cloned());
        if let Some(prompt) = per_turn_prompt {
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        return args;
    }

    let mut args = base_args.to_vec();
    if is_claude_cli(program) {
        if !has_flag("--print") && !has_flag("-p") {
            args.push("--print".to_string());
        }
        if !has_flag("--dangerously-skip-permissions") {
            args.push("--dangerously-skip-permissions".to_string());
        }
        if !has_flag("--output-format") {
            args.push("--output-format".to_string());
            args.push("stream-json".to_string());
        }
        if !has_flag("--verbose") {
            args.push("--verbose".to_string());
        }
        if driver_mode == DriverMode::Persistent && !has_flag("--input-format") {
            args.push("--input-format".to_string());
            args.push("stream-json".to_string());
        }
        let trimmed_model = model.trim();
        if !trimmed_model.is_empty() && !has_flag("--model") {
            args.push("--model".to_string());
            args.push(trimmed_model.to_string());
        }
    }

    if resume {
        args.push("--resume".to_string());
        args.push(session_id.to_string());
    } else {
        args.push("--session-id".to_string());
        args.push(session_id.to_string());
    }
    if let Some(prompt) = per_turn_prompt {
        args.push("-p".to_string());
        args.push(prompt.to_string());
    }
    args
}

async fn reap_expired_idle(inner: &ManagerInner, ttl_ms: i64, suspended_ttl_ms: i64) -> usize {
    let now = now_unix_ms();
    let entries: Vec<(String, Arc<Mutex<VatInstance>>)> = inner
        .vats
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), Arc::clone(v)))
        .collect();

    let mut expired_idle = Vec::new();
    let mut expired_suspended = Vec::new();
    for (id, vat_arc) in entries {
        if let Ok(vat) = vat_arc.try_lock() {
            let age = now.saturating_sub(vat.last_activity_ms);
            match vat.state {
                VatState::Idle if ttl_ms > 0 && age >= ttl_ms => {
                    expired_idle.push(id);
                }
                VatState::Suspended { .. } if suspended_ttl_ms > 0 && age >= suspended_ttl_ms => {
                    expired_suspended.push(id);
                }
                _ => {}
            }
        }
    }

    let mut reaped = 0usize;
    for id in expired_idle {
        if reclaim_idle_vat_by_id(inner, &id).await {
            reaped += 1;
        }
    }
    for id in expired_suspended {
        if reclaim_suspended_vat_by_id(inner, &id).await {
            reaped += 1;
        }
    }
    reaped
}

async fn reclaim_suspended_vat_by_id(inner: &ManagerInner, vat_id: &str) -> bool {
    let vat_arc = {
        let map = inner.vats.read().await;
        map.get(vat_id).cloned()
    };
    let Some(vat_arc) = vat_arc else {
        return false;
    };
    let mut vat = vat_arc.lock().await;
    if !matches!(vat.state, VatState::Suspended { .. }) {
        return false;
    }
    if vat.kvm.is_none() {
        signal_non_kvm_guest(&vat, false);
    }
    if let Some(prefix) = vat.prefix_hash.take() {
        inner.router.write().await.unregister_suspended(&prefix);
    }
    vat.oracle
        .fail_all_pending("suspended vat ttl expired")
        .await;
    if let Some(mut persistent) = vat.persistent.take() {
        kill_non_kvm_guest_group(&persistent.child);
        let _ = persistent.child.kill().await;
    }
    if let Some(mut per_turn) = vat.per_turn.take() {
        kill_non_kvm_guest_group(&per_turn.child);
        let _ = per_turn.child.kill().await;
    }
    vat.kvm.take();
    let root_dir = vat.root_dir.clone();
    drop(vat);

    inner.vats.write().await.remove(vat_id);
    inner.reaped_vats.fetch_add(1, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&root_dir);
    true
}

fn signal_non_kvm_guest(vat: &VatInstance, stop: bool) {
    #[cfg(unix)]
    {
        let sig = if stop { libc::SIGSTOP } else { libc::SIGCONT };
        if let Some(p) = &vat.persistent
            && let Some(pid) = p.child.id()
            && pid > 0
        {
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), sig);
            }
        }
        if let Some(p) = &vat.per_turn
            && let Some(pid) = p.child.id()
            && pid > 0
        {
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), sig);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (vat, stop);
    }
}

fn kill_non_kvm_guest_group(child: &tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id()
        && pid > 0
    {
        unsafe {
            let _ = libc::kill(-(pid as libc::pid_t), libc::SIGCONT);
            let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = child;
}

async fn evict_oldest_idle_vat(inner: &ManagerInner) -> bool {
    let entries: Vec<(String, Arc<Mutex<VatInstance>>)> = inner
        .vats
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), Arc::clone(v)))
        .collect();

    let mut oldest: Option<(String, i64)> = None;
    for (id, vat_arc) in entries {
        if let Ok(vat) = vat_arc.try_lock()
            && vat.state == VatState::Idle
        {
            let ts = vat.last_activity_ms;
            if oldest.as_ref().is_none_or(|(_, best)| ts < *best) {
                oldest = Some((id, ts));
            }
        }
    }

    if let Some((victim_id, _)) = oldest {
        reclaim_idle_vat_by_id(inner, &victim_id).await
    } else {
        false
    }
}

async fn reclaim_idle_vat_by_id(inner: &ManagerInner, vat_id: &str) -> bool {
    let Some(vat_arc) = inner.vats.read().await.get(vat_id).cloned() else {
        return false;
    };
    let mut vat = vat_arc.lock().await;
    if vat.state != VatState::Idle {
        return false;
    }

    inner.router.write().await.remove_vat(vat_id);
    inner.vats.write().await.remove(vat_id);

    if let Some(mut persistent) = vat.persistent.take() {
        kill_non_kvm_guest_group(&persistent.child);
        let _ = persistent.child.kill().await;
    }
    if let Some(mut per_turn) = vat.per_turn.take() {
        kill_non_kvm_guest_group(&per_turn.child);
        let _ = per_turn.child.kill().await;
    }
    // Dropping KvmInstance terminates QEMU & virtiofsd cleanly.
    vat.kvm.take();
    vat._oracle_server.take();
    let _ = std::fs::remove_dir_all(&vat.root_dir);

    inner.reaped_vats.fetch_add(1, Ordering::Relaxed);
    true
}

/// Resolves the KVM rootfs image for `profile`, preferring an explicit
/// `profile.kvm_rootfs_path`, then auto-discovering `<kind>-rootfs.{ext4,img}`
/// or `rootfs-<kind>.{ext4,img}` inside `kvm_rootfs_dir` (or the default
/// rootfs parent directory), and finally falling back to `default_rootfs`.
fn resolve_kvm_rootfs_for_profile(
    profile: &GuestProfile,
    kvm_rootfs_dir: Option<&Path>,
    default_rootfs: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(explicit) = profile
        .kvm_rootfs_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(explicit));
    }
    let search_dir = kvm_rootfs_dir.or_else(|| default_rootfs.and_then(Path::parent));
    if let Some(dir) = search_dir {
        let candidates: &[&str] = match normalize_guest_kind(profile.guest_kind) {
            GuestKind::Claude | GuestKind::Auto => &[
                "claude-rootfs.ext4",
                "rootfs-claude.ext4",
                "claude-rootfs.img",
                "rootfs-claude.img",
            ],
            GuestKind::Codex => &[
                "codex-rootfs.ext4",
                "rootfs-codex.ext4",
                "codex-rootfs.img",
                "rootfs-codex.img",
            ],
            GuestKind::Antigravity => &[
                "antigravity-rootfs.ext4",
                "rootfs-antigravity.ext4",
                "agy-rootfs.ext4",
                "rootfs-agy.ext4",
                "antigravity-rootfs.img",
                "rootfs-antigravity.img",
            ],
        };
        for name in candidates {
            let cand = dir.join(name);
            if std::fs::symlink_metadata(&cand).is_ok_and(|m| m.file_type().is_file()) {
                return Some(cand);
            }
        }
    }
    default_rootfs.map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_real_claude_cli_args_with_stream_json_and_model() {
        assert!(is_claude_cli("claude"));
        assert!(is_claude_cli("/mnt/rootfs/usr/local/bin/claude"));
        assert!(!is_claude_cli("/usr/local/bin/kvm_mock_guest"));

        let sid = Uuid::new_v4().to_string();
        let args = build_guest_args(
            "claude",
            &[],
            DriverMode::Persistent,
            &sid,
            "claude-sonnet-4-5",
            false,
            None,
        );
        assert!(args.contains(&"--print".to_string()));
        assert!(args.contains(&"--dangerously-skip-permissions".to_string()));
        assert!(args.contains(&"--verbose".to_string()));
        assert!(
            args.windows(2)
                .any(|w| w == ["--input-format", "stream-json"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--output-format", "stream-json"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--model", "claude-sonnet-4-5"])
        );
        assert!(args.windows(2).any(|w| w == ["--session-id", sid.as_str()]));

        // Non-claude mock guests receive only base + session + prompt args.
        let mock_args = build_guest_args(
            "kvm_mock_guest",
            &["--custom".to_string()],
            DriverMode::PerTurn,
            &sid,
            "claude-sonnet-4-5",
            true,
            Some("hello"),
        );
        assert_eq!(
            mock_args,
            vec!["--custom", "--resume", sid.as_str(), "-p", "hello"]
        );
    }

    #[test]
    fn resolves_proxy_model_suffix_for_upstream_and_exposed_ids() {
        assert_eq!(
            resolve_proxy_model("gpt-6.3-astra-vat", "-vat"),
            ("gpt-6.3-astra".to_string(), "gpt-6.3-astra-vat".to_string())
        );
        assert_eq!(
            resolve_proxy_model("gpt-6.3-astra", "-vat"),
            ("gpt-6.3-astra".to_string(), "gpt-6.3-astra-vat".to_string())
        );
        assert_eq!(
            resolve_proxy_model("claude-sonnet-4-6-vat", "-vat"),
            (
                "claude-sonnet-4-6".to_string(),
                "claude-sonnet-4-6-vat".to_string()
            )
        );
        assert_eq!(
            resolve_proxy_model("gpt-6.3-astra", ""),
            ("gpt-6.3-astra".to_string(), "gpt-6.3-astra".to_string())
        );
    }

    #[test]
    fn builds_real_codex_cli_exec_and_resume_args() {
        assert!(is_codex_cli("codex"));
        assert!(is_codex_cli("/mnt/rootfs/usr/local/bin/codex"));
        assert!(!is_codex_cli("claude"));

        let sid = "0199a213-81c0-7800-8aa1-bbab2a035a53";
        let fresh = build_guest_args_for(
            GuestKind::Codex,
            "codex",
            &[],
            DriverMode::PerTurn,
            sid,
            "gpt-5.4",
            false,
            Some("summarize workspace"),
        );
        assert_eq!(
            fresh,
            vec![
                "exec",
                "--dangerously-bypass-approvals-and-sandbox",
                "--skip-git-repo-check",
                "--json",
                "-m",
                "gpt-5.4",
                "summarize workspace",
            ]
        );

        let resumed = build_guest_args_for(
            GuestKind::Codex,
            "/mnt/rootfs/usr/local/bin/codex",
            &[],
            DriverMode::PerTurn,
            sid,
            "gpt-5.4",
            true,
            Some("continue"),
        );
        assert_eq!(
            resumed,
            vec![
                "exec",
                "--dangerously-bypass-approvals-and-sandbox",
                "--skip-git-repo-check",
                "--json",
                "-m",
                "gpt-5.4",
                "resume",
                sid,
                "continue",
            ]
        );
    }

    #[test]
    fn builds_real_antigravity_cli_persistent_and_per_turn_args() {
        assert!(is_antigravity_cli("agy"));
        assert!(is_antigravity_cli("/usr/local/bin/antigravity"));
        assert!(!is_antigravity_cli("claude"));

        let sid = "5555e55e-24d3-4ab4-8566-6a5d2ebd7483";
        let persistent = build_guest_args_for(
            GuestKind::Antigravity,
            "agy",
            &[],
            DriverMode::Persistent,
            sid,
            "gemini-3.1-pro-preview",
            false,
            None,
        );
        assert_eq!(
            persistent,
            vec![
                "--dangerously-skip-permissions",
                "--no-server",
                "--disable-slash-commands",
                "--output-format",
                "stream-json",
                "--input-format",
                "stream-json",
                "--model",
                "gemini-3.1-pro-preview",
            ]
        );

        let per_turn_resumed = build_guest_args_for(
            GuestKind::Antigravity,
            "/mnt/rootfs/usr/local/bin/antigravity",
            &[],
            DriverMode::PerTurn,
            sid,
            "gemini-4-neon-xhigh",
            true,
            Some("continue task"),
        );
        assert_eq!(
            per_turn_resumed,
            vec![
                "--dangerously-skip-permissions",
                "--no-server",
                "--disable-slash-commands",
                "--output-format",
                "stream-json",
                "--model",
                "gemini-4-neon-xhigh",
                "--conversation",
                sid,
                "-p",
                "continue task",
            ]
        );
    }

    #[test]
    fn resolves_kvm_rootfs_automatically_by_guest_kind() {
        let dir = std::env::temp_dir().join(format!("vat-rootfs-auto-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let claude_img = dir.join("claude-rootfs.ext4");
        let codex_img = dir.join("codex-rootfs.ext4");
        std::fs::write(&claude_img, b"claude").unwrap();
        std::fs::write(&codex_img, b"codex").unwrap();

        let make_prof = |kind: GuestKind, explicit: Option<String>| GuestProfile {
            id: "p".to_string(),
            label: "P".to_string(),
            guest_kind: kind,
            guest_program: String::new(),
            guest_args: vec![],
            driver_mode: DriverMode::Persistent,
            model_patterns: vec![],
            exposed_models: vec![],
            kvm_rootfs_path: explicit,
            egress_allow: vec![],
            egress_proxy_id: None,
            upstream_proxy_url: None,
            guest_identity: None,
            guest_timezone: None,
            guest_locale: None,
            auto_align_timezone: true,
            egress_preflight_required: false,
            egress_preflight_status: None,
            enabled: true,
            is_default: false,
            created_at_ms: 0,
            updated_at_ms: 0,
        };

        // Codex profile without explicit path automatically picks codex-rootfs.ext4
        // even when server default --kvm-rootfs points to claude-rootfs.ext4.
        let codex_resolved = resolve_kvm_rootfs_for_profile(
            &make_prof(GuestKind::Codex, None),
            None,
            Some(&claude_img),
        );
        assert_eq!(codex_resolved.as_deref(), Some(codex_img.as_path()));

        // Antigravity without a dedicated file falls back to server default.
        let agy_resolved = resolve_kvm_rootfs_for_profile(
            &make_prof(GuestKind::Antigravity, None),
            Some(&dir),
            Some(&claude_img),
        );
        assert_eq!(agy_resolved.as_deref(), Some(claude_img.as_path()));

        // Explicit kvm_rootfs_path still wins.
        let explicit_resolved = resolve_kvm_rootfs_for_profile(
            &make_prof(GuestKind::Codex, Some("/custom/my.ext4".to_string())),
            Some(&dir),
            Some(&claude_img),
        );
        assert_eq!(explicit_resolved, Some(PathBuf::from("/custom/my.ext4")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
