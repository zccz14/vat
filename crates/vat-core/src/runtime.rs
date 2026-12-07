use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::clock::{ClockSnapshot, DualClock, now_unix_ms};
use crate::egress::{EgressPolicy, EgressProxy, EgressStats};
use crate::fs_layout::{
    ToolSpec, materialize_workspace, session_jsonl_path, write_workspace_files,
};
use crate::kvm::{
    GUEST_HOME_DIR, GUEST_TMP_DIR, GUEST_WORKSPACE_DIR, KvmConfig, KvmInstance, VmInfo,
    linux_kvm_supported,
};
use crate::oracle::{OracleBroker, ToolCallRequest, ToolCallResult};
use crate::oracle_server::OracleSocketServer;
use crate::prefix::{
    Message, PrefixHash, PrefixRouter, Role, RouteDecision, ToolCallSummary, compute_prefix_hash,
};
use crate::transcript::{TranscriptCursor, TranscriptEvent, materialize_session_jsonl};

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

#[derive(Debug, Clone)]
pub struct VatConfig {
    pub data_dir: PathBuf,
    pub oracle_bin: PathBuf,
    pub guest_program: String,
    pub guest_args: Vec<String>,
    pub driver_mode: DriverMode,
    pub isolation: IsolationMode,
    pub kvm: KvmConfig,
    pub egress_policy: EgressPolicy,
    pub enable_egress_proxy: bool,
    pub parallel_settle: Duration,
    pub turn_timeout: Duration,
    pub passthrough_env: Vec<String>,
}

impl VatConfig {
    pub fn new(data_dir: PathBuf, oracle_bin: PathBuf, guest_program: impl Into<String>) -> Self {
        Self {
            data_dir,
            oracle_bin,
            guest_program: guest_program.into(),
            guest_args: Vec::new(),
            driver_mode: DriverMode::Persistent,
            isolation: IsolationMode::Auto,
            kvm: KvmConfig::default(),
            egress_policy: EgressPolicy::default(),
            enable_egress_proxy: true,
            parallel_settle: Duration::from_millis(80),
            turn_timeout: Duration::from_secs(120),
            passthrough_env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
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
    pub route: RouteKind,
    pub model: String,
    pub finish_reason: FinishReason,
    pub content: String,
    pub tool_calls: Vec<ToolCallSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VatSummary {
    pub vat_id: String,
    pub session_id: String,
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
    pub prefix_hash: String,
    pub history_len: usize,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeOverview {
    pub isolation_mode: String,
    pub driver_mode: DriverMode,
    pub active_vats: usize,
    pub suspended_vats: usize,
    pub idle_vats: usize,
    pub snapshots_count: usize,
    pub pending_oracle_calls: usize,
    pub egress: Option<EgressStats>,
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
    #[error("oracle error: {0}")]
    Oracle(#[from] crate::oracle::OracleError),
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
    kvm: Option<KvmInstance>,
    kvm_persistent_started: bool,
    cursor: TranscriptCursor,
    state: VatState,
    system_prompt: String,
    history: Vec<Message>,
    prefix_hash: Option<PrefixHash>,
    persistent: Option<PersistentGuest>,
    per_turn: Option<PerTurnGuest>,
}

struct SnapshotRecord {
    snapshot_id: String,
    source_vat_id: String,
    session_id: String,
    prefix_hash: PrefixHash,
    history: Vec<Message>,
    workspace_dir: PathBuf,
    home_dir: PathBuf,
    source_session_file: PathBuf,
    created_at_ms: i64,
}

enum TurnOutcome {
    AssistantFinal(String),
    OracleCalls(Vec<ToolCallRequest>),
}

/// Core Brain-in-a-Vat orchestration engine.
///
/// Manages isolated vat instances (Linux KVM MicroVM, Linux userns, or portable
/// process), prefix-tree routing, per-vat Oracle channels, local `.jsonl`
/// transcript observation, dual-clock pause/relax accounting (backed by QMP
/// `stop`/`cont` under KVM), idle safe-point snapshots, and fail-closed L3/L4
/// egress with optional dedicated upstream HTTP/HTTPS proxy chaining.
pub struct VatManager {
    config: VatConfig,
    effective_isolation: IsolationMode,
    egress_proxy: Option<EgressProxy>,
    router: RwLock<PrefixRouter>,
    vats: RwLock<HashMap<String, Arc<Mutex<VatInstance>>>>,
    snapshots: RwLock<HashMap<String, SnapshotRecord>>,
}

impl VatManager {
    pub async fn new(config: VatConfig) -> Result<Self, RuntimeError> {
        std::fs::create_dir_all(config.data_dir.join("vats"))?;
        std::fs::create_dir_all(config.data_dir.join("snapshots"))?;

        let effective_isolation = config.isolation.resolve(&config.kvm);
        if effective_isolation == IsolationMode::LinuxKvm && !linux_kvm_supported() {
            return Err(RuntimeError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "linux-kvm isolation requested, but /dev/kvm or /dev/vhost-vsock is not accessible rw",
            )));
        }

        let egress_proxy = if config.enable_egress_proxy {
            let proxy = EgressProxy::bind(
                "127.0.0.1:0".parse().expect("valid loopback"),
                config.egress_policy.clone(),
            )
            .await?;
            Some(proxy)
        } else {
            None
        };

        Ok(Self {
            config,
            effective_isolation,
            egress_proxy,
            router: RwLock::new(PrefixRouter::new()),
            vats: RwLock::new(HashMap::new()),
            snapshots: RwLock::new(HashMap::new()),
        })
    }

    pub fn effective_isolation(&self) -> IsolationMode {
        self.effective_isolation
    }

    pub fn egress_proxy_url(&self) -> Option<String> {
        self.egress_proxy.as_ref().map(EgressProxy::proxy_url)
    }

    pub fn egress_stats(&self) -> Option<EgressStats> {
        self.egress_proxy.as_ref().map(EgressProxy::stats)
    }

    pub async fn pending_oracle_calls(&self) -> usize {
        let vats: Vec<Arc<Mutex<VatInstance>>> = self.vats.read().await.values().cloned().collect();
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
            self.vats.read().await.values().cloned().collect();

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
                prefix_hash: s.prefix_hash.as_str().to_string(),
                history_len: s.history.len(),
                created_at_ms: s.created_at_ms,
            })
            .collect();
        snapshots.sort_by_key(|s| s.created_at_ms);

        RuntimeOverview {
            isolation_mode: self.effective_isolation.as_str().to_string(),
            driver_mode: self.config.driver_mode,
            active_vats: vats.len(),
            suspended_vats,
            idle_vats,
            snapshots_count: snapshots.len(),
            pending_oracle_calls,
            egress: self.egress_stats(),
            vats,
            snapshots,
        }
    }

    /// Executes a stateless Anthropic Messages request through the Brain-in-a-Vat runtime.
    pub async fn execute(&self, req: ChatRequest) -> Result<ChatResponse, RuntimeError> {
        if req.messages.is_empty() {
            return Err(RuntimeError::InvalidRequest(
                "messages must not be empty".to_string(),
            ));
        }

        let tool_names: Vec<String> = req.tools.iter().map(|t| t.name.clone()).collect();
        let decision = {
            let router = self.router.read().await;
            router.route(&req.system_prompt, &tool_names, &req.messages)
        };

        match decision {
            RouteDecision::WakeSuspended {
                vat_id,
                delta_start,
            } => {
                self.handle_wake_suspended(&vat_id, &req, &tool_names, delta_start)
                    .await
            }
            RouteDecision::ResumeIdle {
                vat_id,
                delta_start,
            } => {
                self.handle_resume_idle(&vat_id, &req, &tool_names, delta_start)
                    .await
            }
            RouteDecision::ForkSnapshot {
                snapshot_id,
                delta_start,
            } => {
                self.handle_fork_snapshot(&snapshot_id, &req, &tool_names, delta_start)
                    .await
            }
            RouteDecision::ColdReplay => self.handle_cold_replay(&req, &tool_names).await,
        }
    }

    async fn handle_wake_suspended(
        &self,
        vat_id: &str,
        req: &ChatRequest,
        tool_names: &[String],
        delta_start: usize,
    ) -> Result<ChatResponse, RuntimeError> {
        let vat_arc = self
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

        // Unfreeze KVM vCPUs first (QMP `cont`) so guest processes can immediately receive oracle responses.
        if let Some(kvm) = vat.kvm.as_mut() {
            kvm.resume_vm().await?;
        }

        // Resume dual clock and deduct elapsed wait duration from guest monotonic time.
        let now = now_unix_ms();
        vat.clock.advance_host(now);
        let _paused = vat.clock.resume();
        vat.state = VatState::Running;
        vat.history = req.messages.clone();

        // Wake every blocked `vat-oracle` process inside the live guest.
        for id in expected_ids {
            let output = results_by_id.remove(&id).unwrap_or_default();
            vat.oracle
                .complete_call(ToolCallResult {
                    call_id: id,
                    output,
                    is_error: false,
                })
                .await?;
        }

        let outcome = self.await_turn_outcome(&mut vat).await?;
        self.finalize_turn(&mut vat, req, tool_names, RouteKind::WakeSuspended, outcome)
            .await
    }

    async fn handle_resume_idle(
        &self,
        vat_id: &str,
        req: &ChatRequest,
        tool_names: &[String],
        delta_start: usize,
    ) -> Result<ChatResponse, RuntimeError> {
        let vat_arc = self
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
        }
        vat.state = VatState::Running;
        vat.history = req.messages.clone();

        let prompt = format_delta_prompt(&req.messages[delta_start..]);
        self.dispatch_prompt(&mut vat, &prompt, true).await?;

        let outcome = self.await_turn_outcome(&mut vat).await?;
        self.finalize_turn(&mut vat, req, tool_names, RouteKind::ResumeIdle, outcome)
            .await
    }

    async fn handle_fork_snapshot(
        &self,
        snapshot_id: &str,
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

        let vat_id = format!("vat_{}", Uuid::new_v4().simple());
        let root_dir = self.config.data_dir.join("vats").join(&vat_id);
        let (workspace_dir, home_dir, tmp_dir, guest_ws, guest_home, guest_tmp) =
            self.compute_vat_paths(&root_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        copy_dir_recursive(&snap_ws, &workspace_dir)?;
        copy_dir_recursive(&snap_home, &home_dir)?;

        // Map native Claude Code session transcript path using the guest-visible workspace slug.
        let new_session_file = session_jsonl_path(&home_dir, &guest_ws, &snap_session_id);
        let guest_session_file = session_jsonl_path(&guest_home, &guest_ws, &snap_session_id);
        if snap_session_file.exists() && snap_session_file != new_session_file {
            if let Some(parent) = new_session_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&snap_session_file, &new_session_file)?;
        }

        let mut vat = self
            .create_vat_instance(
                vat_id.clone(),
                snap_session_id,
                root_dir,
                workspace_dir,
                home_dir,
                new_session_file,
                guest_ws,
                guest_home,
                guest_tmp,
                guest_session_file,
                &req.system_prompt,
                req.messages.clone(),
            )
            .await?;
        // Seek past snapshotted transcript lines so we observe only the branched delta.
        vat.cursor.seek_to_end();

        let vat_arc = Arc::new(Mutex::new(vat));
        self.vats
            .write()
            .await
            .insert(vat_id.clone(), Arc::clone(&vat_arc));

        let mut locked = vat_arc.lock().await;
        let prompt = format_delta_prompt(&req.messages[delta_start..]);
        self.dispatch_prompt(&mut locked, &prompt, true).await?;

        let outcome = self.await_turn_outcome(&mut locked).await?;
        self.finalize_turn(
            &mut locked,
            req,
            tool_names,
            RouteKind::ForkSnapshot,
            outcome,
        )
        .await
    }

    async fn handle_cold_replay(
        &self,
        req: &ChatRequest,
        tool_names: &[String],
    ) -> Result<ChatResponse, RuntimeError> {
        let vat_id = format!("vat_{}", Uuid::new_v4().simple());
        let session_id = format!("sess_{}", Uuid::new_v4().simple());
        let root_dir = self.config.data_dir.join("vats").join(&vat_id);
        let (workspace_dir, home_dir, tmp_dir, guest_ws, guest_home, guest_tmp) =
            self.compute_vat_paths(&root_dir);
        std::fs::create_dir_all(&workspace_dir)?;
        std::fs::create_dir_all(&home_dir)?;
        std::fs::create_dir_all(&tmp_dir)?;

        // Materialize downstream system prompt and tools over the workspace filesystem (SOUL #4).
        let files = materialize_workspace(&req.system_prompt, &req.tools, "vat-oracle");
        write_workspace_files(&workspace_dir, &files)?;

        let session_file = session_jsonl_path(&home_dir, &guest_ws, &session_id);
        let guest_session_file = session_jsonl_path(&guest_home, &guest_ws, &session_id);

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
            materialize_session_jsonl(&session_file, &session_id, &guest_ws, prior_history)?;
        }

        let mut vat = self
            .create_vat_instance(
                vat_id.clone(),
                session_id,
                root_dir,
                workspace_dir,
                home_dir,
                session_file,
                guest_ws,
                guest_home,
                guest_tmp,
                guest_session_file,
                &req.system_prompt,
                req.messages.clone(),
            )
            .await?;
        vat.cursor.seek_to_end();

        let vat_arc = Arc::new(Mutex::new(vat));
        self.vats
            .write()
            .await
            .insert(vat_id.clone(), Arc::clone(&vat_arc));

        let mut locked = vat_arc.lock().await;
        let prompt = format_delta_prompt(delta_slice);
        self.dispatch_prompt(&mut locked, &prompt, has_prior_history)
            .await?;

        let outcome = self.await_turn_outcome(&mut locked).await?;
        self.finalize_turn(&mut locked, req, tool_names, RouteKind::ColdReplay, outcome)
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
        let oracle = OracleBroker::new();

        let (oracle_server, kvm) = if self.effective_isolation == IsolationMode::LinuxKvm {
            let run_dir = root_dir.join("run");
            let share_dir = root_dir.join("share");
            let egress_handler = self.egress_proxy.as_ref().map(EgressProxy::handler);
            let vm = KvmInstance::boot(
                &vat_id,
                &run_dir,
                &share_dir,
                &self.config.kvm,
                oracle.clone(),
                egress_handler,
            )
            .await?;
            (None, Some(vm))
        } else {
            // Expose `vat-oracle` inside `<workspace>/.oracle/bin/vat-oracle`.
            install_oracle_bin(&workspace_dir, &self.config.oracle_bin)?;
            let sock_path = root_dir.join("run").join("oracle.sock");
            let server = OracleSocketServer::bind(sock_path, oracle.clone())?;
            (Some(server), None)
        };

        Ok(VatInstance {
            vat_id,
            session_id,
            root_dir,
            workspace_dir,
            home_dir,
            session_file: session_file.clone(),
            guest_workspace_dir,
            guest_home_dir,
            guest_tmp_dir,
            guest_session_file,
            clock: DualClock::new(now_unix_ms()),
            oracle,
            _oracle_server: oracle_server,
            kvm,
            kvm_persistent_started: false,
            cursor: TranscriptCursor::new(session_file),
            state: VatState::Running,
            system_prompt: system_prompt.to_string(),
            history,
            prefix_hash: None,
            persistent: None,
            per_turn: None,
        })
    }

    async fn dispatch_prompt(
        &self,
        vat: &mut VatInstance,
        prompt: &str,
        resume: bool,
    ) -> Result<(), RuntimeError> {
        if vat.kvm.is_some() {
            return self.dispatch_prompt_kvm(vat, prompt, resume).await;
        }

        match self.config.driver_mode {
            DriverMode::Persistent => {
                if vat.persistent.is_none() {
                    let mut cmd = self.build_guest_command(vat, resume, None);
                    cmd.stdin(Stdio::piped())
                        .stdout(Stdio::null())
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
                let line = json!({
                    "type": "user",
                    "message": {
                        "role": "user",
                        "content": prompt,
                    }
                })
                .to_string();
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
                let mut cmd = self.build_guest_command(vat, resume, Some(prompt));
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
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
        prompt: &str,
        resume: bool,
    ) -> Result<(), RuntimeError> {
        let mut guest_env = BTreeMap::new();
        guest_env.insert(
            "HOME".to_string(),
            vat.guest_home_dir.to_string_lossy().into_owned(),
        );
        guest_env.insert(
            "TMPDIR".to_string(),
            vat.guest_tmp_dir.to_string_lossy().into_owned(),
        );
        guest_env.insert(
            "CLAUDE_CONFIG_DIR".to_string(),
            vat.guest_home_dir
                .join(".claude")
                .to_string_lossy()
                .into_owned(),
        );
        guest_env.insert(
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
        );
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
        for key in &self.config.passthrough_env {
            if let Ok(val) = std::env::var(key) {
                guest_env.insert(key.clone(), val);
            }
        }

        let build_args = |per_turn_prompt: Option<&str>| {
            let mut args = self.config.guest_args.clone();
            if resume {
                args.push("--resume".to_string());
                args.push(vat.session_id.clone());
            } else {
                args.push("--session-id".to_string());
                args.push(vat.session_id.clone());
            }
            if let Some(p) = per_turn_prompt {
                args.push("-p".to_string());
                args.push(p.to_string());
            }
            args
        };

        let cwd = vat.guest_workspace_dir.to_string_lossy().into_owned();
        let kvm = vat.kvm.as_mut().expect("kvm instance present");

        match self.config.driver_mode {
            DriverMode::Persistent => {
                if !vat.kvm_persistent_started {
                    kvm.spawn_guest(
                        self.config.guest_program.clone(),
                        build_args(None),
                        cwd,
                        guest_env,
                        true,
                    )
                    .await?;
                    vat.kvm_persistent_started = true;
                }
                let line = json!({
                    "type": "user",
                    "message": {
                        "role": "user",
                        "content": prompt,
                    }
                })
                .to_string();
                kvm.write_stdin_line(line).await?;
                Ok(())
            }
            DriverMode::PerTurn => {
                kvm.spawn_guest(
                    self.config.guest_program.clone(),
                    build_args(Some(prompt)),
                    cwd,
                    guest_env,
                    false,
                )
                .await?;
                Ok(())
            }
        }
    }

    fn build_guest_command(
        &self,
        vat: &VatInstance,
        resume: bool,
        per_turn_prompt: Option<&str>,
    ) -> Command {
        let mut guest_args = self.config.guest_args.clone();
        if resume {
            guest_args.push("--resume".to_string());
            guest_args.push(vat.session_id.clone());
        } else {
            guest_args.push("--session-id".to_string());
            guest_args.push(vat.session_id.clone());
        }
        if let Some(prompt) = per_turn_prompt {
            guest_args.push("-p".to_string());
            guest_args.push(prompt.to_string());
        }

        let mut cmd = match self.effective_isolation {
            IsolationMode::LinuxUserNs => {
                let mut c = Command::new("unshare");
                c.args([
                    "--user",
                    "--map-root-user",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                    "--",
                ]);
                c.arg(&self.config.guest_program);
                c.args(&guest_args);
                c
            }
            IsolationMode::Process | IsolationMode::Auto | IsolationMode::LinuxKvm => {
                let mut c = Command::new(&self.config.guest_program);
                c.args(&guest_args);
                c
            }
        };

        let oracle_bin_dir = vat.workspace_dir.join(".oracle").join("bin");
        let scoped_path = format!(
            "{}:/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin",
            oracle_bin_dir.display()
        );

        cmd.env_clear()
            .current_dir(&vat.workspace_dir)
            .env("HOME", &vat.home_dir)
            .env("TMPDIR", vat.root_dir.join("tmp"))
            .env("CLAUDE_CONFIG_DIR", vat.home_dir.join(".claude"))
            .env("PATH", scoped_path)
            .env("VAT_ID", &vat.vat_id)
            .env("VAT_SESSION_ID", &vat.session_id)
            .env("VAT_SESSION_FILE", &vat.session_file)
            .env("VAT_WORKSPACE", &vat.workspace_dir)
            .kill_on_drop(true);

        if let Some(server) = &vat._oracle_server {
            cmd.env("VAT_ORACLE_SOCKET", server.socket_path());
        }

        if let Some(proxy_url) = self.egress_proxy_url() {
            cmd.env("HTTP_PROXY", &proxy_url)
                .env("HTTPS_PROXY", &proxy_url)
                .env("ALL_PROXY", &proxy_url)
                .env("NO_PROXY", "");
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

        loop {
            for ev in vat.cursor.poll_events()? {
                match ev {
                    TranscriptEvent::OracleCallsDeclared { count } => {
                        expected_oracle_hint = Some(count);
                    }
                    TranscriptEvent::AssistantFinal { text } => {
                        if !vat.oracle.has_incoming().await && vat.oracle.pending_count().await == 0
                        {
                            return Ok(TurnOutcome::AssistantFinal(text));
                        }
                    }
                }
            }

            if vat.oracle.has_incoming().await {
                let batch = vat
                    .oracle
                    .drain_converged_batch(self.config.parallel_settle, expected_oracle_hint)
                    .await;
                if !batch.is_empty() {
                    return Ok(TurnOutcome::OracleCalls(batch));
                }
            }

            // Check if guest process or KVM MicroVM exited unexpectedly (or completed in PerTurn mode).
            if let Some((exit_status, stderr)) = check_guest_exited(vat).await? {
                // One final drain of transcript & oracle in case output landed right before exit.
                for ev in vat.cursor.poll_events()? {
                    if let TranscriptEvent::AssistantFinal { text } = ev {
                        return Ok(TurnOutcome::AssistantFinal(text));
                    }
                }
                if vat.oracle.has_incoming().await {
                    let batch = vat
                        .oracle
                        .drain_converged_batch(self.config.parallel_settle, expected_oracle_hint)
                        .await;
                    if !batch.is_empty() {
                        return Ok(TurnOutcome::OracleCalls(batch));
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
        req: &ChatRequest,
        tool_names: &[String],
        route: RouteKind,
        outcome: TurnOutcome,
    ) -> Result<ChatResponse, RuntimeError> {
        let now = now_unix_ms();
        vat.clock.advance_host(now);

        match outcome {
            TurnOutcome::OracleCalls(batch) => {
                // Pause dual clock and freeze KVM vCPUs/kvmclock while awaiting downstream tools (SOUL #6).
                vat.clock.pause();
                if let Some(kvm) = vat.kvm.as_mut() {
                    kvm.pause_vm().await?;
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

                self.router
                    .write()
                    .await
                    .register_suspended(prefix, vat.vat_id.clone());

                Ok(ChatResponse {
                    vat_id: vat.vat_id.clone(),
                    session_id: vat.session_id.clone(),
                    route,
                    model: req.model.clone(),
                    finish_reason: FinishReason::ToolCalls,
                    content: String::new(),
                    tool_calls,
                })
            }
            TurnOutcome::AssistantFinal(text) => {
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
                        prefix_hash: prefix.clone(),
                        history: vat.history.clone(),
                        workspace_dir: snap_ws,
                        home_dir: snap_home,
                        source_session_file: preserved_session_file,
                        created_at_ms: now,
                    },
                );

                {
                    let mut router = self.router.write().await;
                    router.register_idle(prefix.clone(), vat.vat_id.clone());
                    router.register_snapshot(prefix, snapshot_id);
                }

                Ok(ChatResponse {
                    vat_id: vat.vat_id.clone(),
                    session_id: vat.session_id.clone(),
                    route,
                    model: req.model.clone(),
                    finish_reason: FinishReason::Stop,
                    content: text,
                    tool_calls: Vec::new(),
                })
            }
        }
    }
}

fn format_delta_prompt(delta: &[Message]) -> String {
    delta
        .iter()
        .filter(|m| m.role == Role::User)
        .map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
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
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let link_target = std::fs::read_link(&src_path)?;
                if dst_path.symlink_metadata().is_ok() {
                    let _ = std::fs::remove_file(&dst_path);
                }
                std::os::unix::fs::symlink(link_target, &dst_path)?;
            }
        } else {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn spawn_stderr_collector(stderr: Option<tokio::process::ChildStderr>) -> Arc<Mutex<String>> {
    let buf = Arc::new(Mutex::new(String::new()));
    if let Some(mut err) = stderr {
        let buf_clone = Arc::clone(&buf);
        tokio::spawn(async move {
            let mut data = Vec::new();
            let _ = err.read_to_end(&mut data).await;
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
