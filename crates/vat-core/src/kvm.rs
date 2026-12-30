//! Linux KVM MicroVM backend and in-guest `vat vm-init` supervisor.
//!
//! Architecture:
//! - Hardware isolation: QEMU with `-enable-kvm` and `-nic none` so the guest
//!   kernel has zero physical/virtual NICs (only loopback `lo`) and cannot
//!   bypass the host proxy or reach host/LAN/Internet directly (`ENETUNREACH`).
//! - Shared workspace: per-vat `virtiofsd --sandbox none --cache never` mounted
//!   at `/vat` inside the guest (`CLAUDE.md`, `.oracle/schemas/`, `.jsonl`
//!   transcripts are observed zero-copy by the host).
//! - VirtIO-vsock transport: three host-bound `AF_VSOCK` listeners gated by
//!   `peer_cid == guest_cid`:
//!     1. Control channel (spawn/stdin/clock-sync/exit notifications)
//!     2. Egress channel (guest `127.0.0.1:18080` -> vsock -> host `EgressHandler`
//!        -> optional dedicated upstream HTTPS proxy)
//!     3. Oracle channel (guest `/run/vat/oracle.sock` -> vsock -> host `OracleBroker`)
//! - Hardware-level time freeze: QMP `stop` freezes all vCPUs & kvmclock during
//!   `Suspended` tool waits; QMP `cont` resumes instantaneously on `WakeSuspended`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::egress::EgressHandler;
use crate::oracle::OracleBroker;
use crate::oracle_server::handle_oracle_stream;
use crate::otel::OtelHandler;
use crate::vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

/// Internal guest mount point for host virtiofs before bind-mounting into standard Linux paths.
pub const GUEST_VAT_ROOT: &str = "/.hostfs";
/// Standard guest workspace and home directory (`cwd == $HOME == /home/user`, zero `/vat` fingerprint).
pub const GUEST_WORKSPACE_DIR: &str = "/home/user";
pub const GUEST_HOME_DIR: &str = "/home/user";
pub const GUEST_TMP_DIR: &str = "/tmp";
pub const GUEST_EGRESS_PROXY_ADDR: &str = "127.0.0.1:18080";
pub const GUEST_OTEL_ADDR: &str = "127.0.0.1:18082";
pub const GUEST_ORACLE_SOCKET: &str = "/run/agent-bridge.sock";
/// Guest-local tmpfs directory for Codex SQLite WAL/SHM state (avoids virtiofs --cache never mmap issues).
pub const GUEST_CODEX_SQLITE_HOME: &str = "/tmp/.codex-state";

/// `VMADDR_PORT_ANY` lets the Linux kernel pick an unused host vsock port.
const VMADDR_PORT_ANY: u32 = u32::MAX;

static NEXT_CID_SEQ: AtomicU32 = AtomicU32::new(0);

fn allocate_guest_cid() -> u32 {
    let pid_band = (std::process::id() % 4096) * 32;
    let seq = NEXT_CID_SEQ.fetch_add(1, Ordering::Relaxed) % 32;
    100 + pid_band + seq
}

#[derive(Debug, Clone)]
pub struct KvmConfig {
    pub qemu_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
    pub kernel_path: Option<PathBuf>,
    pub initrd_path: Option<PathBuf>,
    pub rootfs_path: Option<PathBuf>,
    pub memory_mb: u32,
    pub vcpus: u32,
    pub boot_timeout: Duration,
    pub virtual_fs: bool,
    pub extra_qemu_args: Vec<String>,
}

impl Default for KvmConfig {
    fn default() -> Self {
        Self {
            qemu_bin: PathBuf::from("qemu-system-x86_64"),
            virtiofsd_bin: detect_virtiofsd_bin(),
            kernel_path: detect_host_kernel(),
            initrd_path: None,
            rootfs_path: None,
            memory_mb: 512,
            vcpus: 1,
            boot_timeout: Duration::from_secs(30),
            virtual_fs: false,
            extra_qemu_args: Vec::new(),
        }
    }
}

pub fn detect_virtiofsd_bin() -> PathBuf {
    for candidate in [
        "/usr/libexec/virtiofsd",
        "/usr/lib/qemu/virtiofsd",
        "/usr/bin/virtiofsd",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    PathBuf::from("virtiofsd")
}

pub fn detect_host_kernel() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            let p = PathBuf::from(format!("/boot/vmlinuz-{}", rel.trim()));
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Checks whether `/dev/kvm` and `/dev/vhost-vsock` are accessible rw by this process.
pub fn linux_kvm_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/vhost-vsock")
                .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInfo {
    pub guest_cid: u32,
    pub status: String,
    pub kernel: String,
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub virtual_fs: bool,
}

// ---------------------------------------------------------------------------
// Host <-> Guest Control Protocol (JSON lines over AF_VSOCK)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostControlCmd {
    Spawn {
        cmd: String,
        args: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        persistent: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdout_path: Option<String>,
    },
    Stdin {
        line: String,
    },
    SyncClock {
        unix_ms: i64,
    },
    ClearVfsCache,
    Kill,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum GuestControlEvent {
    Ready {
        kernel: String,
        interfaces: Vec<String>,
    },
    Exited {
        code: i32,
        stderr: String,
    },
    Error {
        message: String,
    },
}

// ---------------------------------------------------------------------------
// QMP Client (Hardware vCPU pause / resume via QEMU Monitor Protocol)
// ---------------------------------------------------------------------------

pub struct QmpClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl QmpClient {
    pub async fn connect(socket_path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(socket_path).await?;
        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        };
        // Read initial QMP greeting banner.
        let mut greeting = String::new();
        let n = client.reader.read_line(&mut greeting).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "QMP socket closed before greeting",
            ));
        }
        // Enter command mode.
        client
            .execute(json!({ "execute": "qmp_capabilities" }))
            .await?;
        Ok(client)
    }

    async fn execute(&mut self, payload: Value) -> std::io::Result<Value> {
        let mut line = serde_json::to_string(&payload).map_err(std::io::Error::other)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;

        loop {
            let mut resp = String::new();
            let n = self.reader.read_line(&mut resp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "QMP socket closed while awaiting reply",
                ));
            }
            let val: Value = serde_json::from_str(&resp).map_err(std::io::Error::other)?;
            if val.get("event").is_some() {
                // Skip asynchronous QMP events such as STOP / RESUME.
                continue;
            }
            if let Some(err) = val.get("error") {
                return Err(std::io::Error::other(format!("QMP error: {err}")));
            }
            return Ok(val);
        }
    }

    pub async fn pause(&mut self) -> std::io::Result<()> {
        self.execute(json!({ "execute": "stop" })).await?;
        Ok(())
    }

    pub async fn resume(&mut self) -> std::io::Result<()> {
        self.execute(json!({ "execute": "cont" })).await?;
        Ok(())
    }

    pub async fn query_status(&mut self) -> std::io::Result<String> {
        let val = self.execute(json!({ "execute": "query-status" })).await?;
        Ok(val
            .get("return")
            .and_then(|r| r.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string())
    }

    pub async fn quit(&mut self) -> std::io::Result<()> {
        let _ = self.execute(json!({ "execute": "quit" })).await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Host-side per-Vat KVM MicroVM Instance
// ---------------------------------------------------------------------------

pub struct KvmInstance {
    guest_cid: u32,
    kernel_release: String,
    interfaces: Vec<String>,
    virtual_fs: bool,
    paused: bool,
    qemu_child: Child,
    virtiofsd_child: Child,
    qmp: QmpClient,
    control_writer: tokio::io::WriteHalf<VsockStream>,
    guest_exit: Arc<Mutex<Option<(i32, String)>>>,
    bg_tasks: Vec<JoinHandle<()>>,
}

impl KvmInstance {
    pub async fn boot(
        vat_id: &str,
        run_dir: &Path,
        share_dir: &Path,
        cfg: &KvmConfig,
        broker: OracleBroker,
        egress: Option<EgressHandler>,
        otel: Option<OtelHandler>,
    ) -> std::io::Result<Self> {
        let kernel_path = cfg.kernel_path.clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "KVM kernel not configured (pass --kvm-kernel or ensure /boot/vmlinuz-$(uname -r) exists)",
            )
        })?;
        let initrd_path = cfg.initrd_path.clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "KVM initrd not configured (pass --kvm-initrd <path>)",
            )
        })?;
        if !kernel_path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("KVM kernel does not exist: {}", kernel_path.display()),
            ));
        }
        if !initrd_path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("KVM initrd does not exist: {}", initrd_path.display()),
            ));
        }

        std::fs::create_dir_all(run_dir)?;
        std::fs::create_dir_all(share_dir)?;

        let guest_cid = allocate_guest_cid();
        let virtiofs_sock = run_dir.join("virtiofs.sock");
        let qmp_sock = run_dir.join("qmp.sock");
        let console_log = run_dir.join("console.log");
        let _ = std::fs::remove_file(&virtiofs_sock);
        let _ = std::fs::remove_file(&qmp_sock);

        // 1. Bind host AF_VSOCK listeners (control, egress, oracle, otel) on kernel-chosen free ports.
        let control_listener = VsockListener::bind(VMADDR_CID_ANY, VMADDR_PORT_ANY)?;
        let egress_listener = VsockListener::bind(VMADDR_CID_ANY, VMADDR_PORT_ANY)?;
        let oracle_listener = VsockListener::bind(VMADDR_CID_ANY, VMADDR_PORT_ANY)?;
        let otel_listener = VsockListener::bind(VMADDR_CID_ANY, VMADDR_PORT_ANY)?;
        let control_port = control_listener.local_port();
        let egress_port = egress_listener.local_port();
        let oracle_port = oracle_listener.local_port();
        let otel_port = otel_listener.local_port();

        // 2. Spawn per-vat virtiofsd exposing `share_dir` with `--cache never` for instant host observation.
        let mut virtiofsd_child = Command::new(&cfg.virtiofsd_bin)
            .args([
                "--socket-path",
                &virtiofs_sock.to_string_lossy(),
                "--shared-dir",
                &share_dir.to_string_lossy(),
                "--sandbox",
                "none",
                "--cache",
                "never",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("spawn virtiofsd ({}): {e}", cfg.virtiofsd_bin.display()),
                )
            })?;

        wait_for_socket(
            &virtiofs_sock,
            &mut virtiofsd_child,
            Duration::from_secs(5),
            "virtiofsd",
        )
        .await?;

        // 3. Spawn background vsock accept loops for Egress & Oracle, strictly gated by `peer_cid == guest_cid`.
        let mut bg_tasks = Vec::new();
        let egress_task = tokio::spawn(async move {
            while let Ok((mut stream, peer_cid)) = egress_listener.accept().await {
                if peer_cid != guest_cid {
                    continue;
                }
                let handler = egress.clone();
                tokio::spawn(async move {
                    if let Some(h) = handler {
                        h.handle_stream(stream).await;
                    } else {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });
        bg_tasks.push(egress_task);

        let oracle_task = tokio::spawn(async move {
            while let Ok((stream, peer_cid)) = oracle_listener.accept().await {
                if peer_cid != guest_cid {
                    continue;
                }
                let b = broker.clone();
                tokio::spawn(async move {
                    handle_oracle_stream(stream, b).await;
                });
            }
        });
        bg_tasks.push(oracle_task);

        let otel_vat_id = vat_id.to_string();
        let otel_task = tokio::spawn(async move {
            while let Ok((mut stream, peer_cid)) = otel_listener.accept().await {
                if peer_cid != guest_cid {
                    continue;
                }
                let handler = otel.clone();
                let bound_vat = otel_vat_id.clone();
                tokio::spawn(async move {
                    if let Some(h) = handler {
                        h.handle_stream(stream, Some(bound_vat)).await;
                    } else {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                            )
                            .await;
                    }
                });
            }
        });
        bg_tasks.push(otel_task);

        // 4. Spawn QEMU KVM with `-nic none` (zero NICs), `vhost-user-fs-pci`, `vhost-vsock-pci`, and QMP.
        let vfs_flag = if cfg.virtual_fs { " vat.vfs=1" } else { "" };
        let append = format!(
            "console=ttyS0 quiet panic=-1 vat.egress_port={egress_port} vat.oracle_port={oracle_port} vat.control_port={control_port} vat.otel_port={otel_port} vat.id={vat_id}{vfs_flag}"
        );
        let mem_arg = format!("{}M", cfg.memory_mb);
        let memfd_obj = format!(
            "memory-backend-memfd,id=mem,size={}M,share=on",
            cfg.memory_mb
        );
        let chardev_arg = format!("socket,id=char0,path={}", virtiofs_sock.display());
        let vsock_arg = format!("vhost-vsock-pci,id=vsock0,guest-cid={guest_cid}");
        let qmp_arg = format!("unix:{},server=on,wait=off", qmp_sock.display());
        let serial_arg = format!("file:{}", console_log.display());

        let mut qemu_cmd = Command::new(&cfg.qemu_bin);
        qemu_cmd
            .args([
                "-enable-kvm",
                "-cpu",
                "host",
                "-m",
                &mem_arg,
                "-smp",
                &cfg.vcpus.to_string(),
                "-nic",
                "none",
                "-nodefaults",
                "-nographic",
                "-no-reboot",
                "-serial",
                &serial_arg,
                "-qmp",
                &qmp_arg,
                "-object",
                &memfd_obj,
                "-numa",
                "node,memdev=mem",
                "-chardev",
                &chardev_arg,
                "-device",
                "vhost-user-fs-pci,queue-size=1024,chardev=char0,tag=vatfs",
                "-device",
                &vsock_arg,
                "-kernel",
                &kernel_path.to_string_lossy(),
                "-initrd",
                &initrd_path.to_string_lossy(),
                "-append",
                &append,
            ])
            .args(&cfg.extra_qemu_args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if let Some(rootfs) = &cfg.rootfs_path {
            qemu_cmd.args([
                "-drive",
                &format!("if=virtio,file={},format=raw,readonly=on", rootfs.display()),
            ]);
        }

        let mut qemu_child = qemu_cmd.spawn().map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("spawn qemu ({}): {e}", cfg.qemu_bin.display()),
            )
        })?;

        wait_for_socket(
            &qmp_sock,
            &mut qemu_child,
            Duration::from_secs(10),
            "qemu-qmp",
        )
        .await?;
        let qmp = QmpClient::connect(&qmp_sock).await?;

        // 5. Wait for guest `vat vm-init` to connect on the control vsock port and report ready.
        let control_stream = tokio::time::timeout(cfg.boot_timeout, async {
            loop {
                let (stream, peer_cid) = control_listener.accept().await?;
                if peer_cid == guest_cid {
                    return Ok::<VsockStream, std::io::Error>(stream);
                }
            }
        })
        .await
        .map_err(|_| {
            let console = std::fs::read_to_string(&console_log).unwrap_or_default();
            let hint = if console.contains("connect host control vsock") {
                " (hint: verify --kvm-kernel matches the kernel release whose vsock modules were packed into --kvm-initrd)"
            } else {
                ""
            };
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "KVM guest (cid={guest_cid}) did not connect within {:?}{hint}; console tail: {}",
                    cfg.boot_timeout,
                    tail_str(&console, 1200)
                ),
            )
        })??;

        let (ctrl_read, ctrl_write) = tokio::io::split(control_stream);
        let mut ctrl_lines = BufReader::new(ctrl_read);
        let mut ready_line = String::new();
        tokio::time::timeout(cfg.boot_timeout, ctrl_lines.read_line(&mut ready_line))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for guest ready event",
                )
            })??;

        let ready_ev: GuestControlEvent = serde_json::from_str(&ready_line).map_err(|e| {
            std::io::Error::other(format!(
                "invalid guest ready frame `{}`: {e}",
                ready_line.trim()
            ))
        })?;

        let (kernel_release, interfaces) = match ready_ev {
            GuestControlEvent::Ready { kernel, interfaces } => (kernel, interfaces),
            other => {
                return Err(std::io::Error::other(format!(
                    "unexpected first guest event: {other:?}"
                )));
            }
        };

        // Spawn reader loop for asynchronous guest exit / error events.
        let guest_exit: Arc<Mutex<Option<(i32, String)>>> = Arc::new(Mutex::new(None));
        let exit_slot = Arc::clone(&guest_exit);
        let ctrl_reader_task = tokio::spawn(async move {
            loop {
                let mut line = String::new();
                match ctrl_lines.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(ev) = serde_json::from_str::<GuestControlEvent>(&line) {
                            match ev {
                                GuestControlEvent::Exited { code, stderr } => {
                                    *exit_slot.lock().await = Some((code, stderr));
                                }
                                GuestControlEvent::Error { message } => {
                                    *exit_slot.lock().await = Some((-1, message));
                                }
                                GuestControlEvent::Ready { .. } => {}
                            }
                        }
                    }
                }
            }
        });
        bg_tasks.push(ctrl_reader_task);

        Ok(Self {
            guest_cid,
            kernel_release,
            interfaces,
            virtual_fs: cfg.virtual_fs,
            paused: false,
            qemu_child,
            virtiofsd_child,
            qmp,
            control_writer: ctrl_write,
            guest_exit,
            bg_tasks,
        })
    }

    pub fn info(&self) -> VmInfo {
        VmInfo {
            guest_cid: self.guest_cid,
            status: if self.paused {
                "paused".to_string()
            } else {
                "running".to_string()
            },
            kernel: self.kernel_release.clone(),
            interfaces: self.interfaces.clone(),
            virtual_fs: self.virtual_fs,
        }
    }

    pub async fn send_cmd(&mut self, cmd: &HostControlCmd) -> std::io::Result<()> {
        let mut line = serde_json::to_string(cmd).map_err(std::io::Error::other)?;
        line.push('\n');
        self.control_writer.write_all(line.as_bytes()).await?;
        self.control_writer.flush().await
    }

    pub async fn spawn_guest(
        &mut self,
        cmd: String,
        args: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        persistent: bool,
        stdout_path: Option<String>,
    ) -> std::io::Result<()> {
        *self.guest_exit.lock().await = None;
        self.send_cmd(&HostControlCmd::Spawn {
            cmd,
            args,
            cwd,
            env,
            persistent,
            stdout_path,
        })
        .await
    }

    pub async fn write_stdin_line(&mut self, line: String) -> std::io::Result<()> {
        self.send_cmd(&HostControlCmd::Stdin { line }).await
    }

    pub async fn sync_wall_clock(&mut self, unix_ms: i64) -> std::io::Result<()> {
        self.send_cmd(&HostControlCmd::SyncClock { unix_ms }).await
    }

    pub async fn clear_vfs_cache(&mut self) -> std::io::Result<()> {
        if self.virtual_fs {
            self.send_cmd(&HostControlCmd::ClearVfsCache).await?;
        }
        Ok(())
    }

    pub async fn kill_guest(&mut self) -> std::io::Result<()> {
        self.send_cmd(&HostControlCmd::Kill).await
    }

    /// Freezes all guest vCPUs and kvmclock via QMP `stop`.
    pub async fn pause_vm(&mut self) -> std::io::Result<()> {
        if !self.paused {
            self.qmp.pause().await?;
            self.paused = true;
        }
        Ok(())
    }

    /// Resumes all guest vCPUs via QMP `cont`.
    pub async fn resume_vm(&mut self) -> std::io::Result<()> {
        if self.paused {
            self.qmp.resume().await?;
            self.paused = false;
        }
        Ok(())
    }

    pub async fn query_qmp_status(&mut self) -> std::io::Result<String> {
        self.qmp.query_status().await
    }

    pub async fn take_guest_exit(&self) -> Option<(i32, String)> {
        self.guest_exit.lock().await.clone()
    }

    pub fn try_qemu_exited(&mut self) -> std::io::Result<Option<String>> {
        if let Some(status) = self.qemu_child.try_wait()? {
            return Ok(Some(status.to_string()));
        }
        Ok(None)
    }
}

impl Drop for KvmInstance {
    fn drop(&mut self) {
        for task in self.bg_tasks.drain(..) {
            task.abort();
        }
        let _ = self.qemu_child.start_kill();
        let _ = self.virtiofsd_child.start_kill();
    }
}

async fn wait_for_socket(
    sock_path: &Path,
    child: &mut Child,
    timeout: Duration,
    label: &str,
) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if sock_path.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let mut stderr = String::new();
            if let Some(mut err) = child.stderr.take() {
                let mut buf = Vec::new();
                let _ = err.read_to_end(&mut buf).await;
                stderr = String::from_utf8_lossy(&buf).into_owned();
            }
            return Err(std::io::Error::other(format!(
                "{label} exited prematurely ({status}): {stderr}"
            )));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for {label} socket {}",
                    sock_path.display()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn tail_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = s.len() - max_bytes;
    while !s.is_char_boundary(idx) {
        idx += 1;
    }
    &s[idx..]
}

// ---------------------------------------------------------------------------
// Guest-side `vat vm-init` daemon (runs inside the Linux KVM MicroVM)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct GuestCmdlineParams {
    egress_port: u32,
    oracle_port: u32,
    control_port: u32,
    otel_port: Option<u32>,
    virtual_fs: bool,
}

fn parse_guest_cmdline(raw: &str) -> Result<GuestCmdlineParams, String> {
    let mut egress_port = None;
    let mut oracle_port = None;
    let mut control_port = None;
    let mut otel_port = None;
    let mut virtual_fs = false;

    for token in raw.split_whitespace() {
        if let Some(v) = token.strip_prefix("vat.egress_port=") {
            egress_port = Some(
                v.parse::<u32>()
                    .map_err(|e| format!("vat.egress_port: {e}"))?,
            );
        } else if let Some(v) = token.strip_prefix("vat.oracle_port=") {
            oracle_port = Some(
                v.parse::<u32>()
                    .map_err(|e| format!("vat.oracle_port: {e}"))?,
            );
        } else if let Some(v) = token.strip_prefix("vat.control_port=") {
            control_port = Some(
                v.parse::<u32>()
                    .map_err(|e| format!("vat.control_port: {e}"))?,
            );
        } else if let Some(v) = token.strip_prefix("vat.otel_port=") {
            otel_port = Some(
                v.parse::<u32>()
                    .map_err(|e| format!("vat.otel_port: {e}"))?,
            );
        } else if token == "vat.vfs=1" {
            virtual_fs = true;
        }
    }

    Ok(GuestCmdlineParams {
        egress_port: egress_port.ok_or("missing vat.egress_port in /proc/cmdline")?,
        oracle_port: oracle_port.ok_or("missing vat.oracle_port in /proc/cmdline")?,
        control_port: control_port.ok_or("missing vat.control_port in /proc/cmdline")?,
        otel_port,
        virtual_fs,
    })
}

fn read_guest_interfaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for entry in rd.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                ifaces.push(name.to_string());
            }
        }
    }
    ifaces.sort();
    ifaces
}

/// Augments guest process environment with paths & system root CA bundle from
/// an optional read-only `--kvm-rootfs` mounted at `/mnt/rootfs` (zero custom CA
/// injection; uses standard OS root certificates only).
fn augment_guest_rootfs_env(env: &mut BTreeMap<String, String>) {
    let rootfs = Path::new("/mnt/rootfs");
    if rootfs.join("usr").exists() || rootfs.join("bin").exists() {
        let standard_linked = Path::new("/usr/local/bin/codex").exists()
            || Path::new("/usr/local/bin/claude").exists()
            || Path::new("/usr/local/bin/agy").exists()
            || Path::new("/usr/local/bin/antigravity").exists();
        if !standard_linked {
            let base_path = env
                .get("PATH")
                .cloned()
                .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());
            let rootfs_bins = [
                "/mnt/rootfs/usr/local/bin",
                "/mnt/rootfs/usr/local/lib/codex/codex-path",
                "/mnt/rootfs/usr/bin",
                "/mnt/rootfs/bin",
            ];
            let mut parts: Vec<&str> = rootfs_bins
                .into_iter()
                .filter(|d| Path::new(d).exists())
                .collect();
            parts.push(&base_path);
            env.insert("PATH".to_string(), parts.join(":"));
        }

        if !env.contains_key("LD_LIBRARY_PATH") {
            let lib_dirs = [
                "/mnt/rootfs/lib",
                "/mnt/rootfs/lib64",
                "/mnt/rootfs/usr/lib",
                "/mnt/rootfs/usr/lib/x86_64-linux-gnu",
                "/mnt/rootfs/usr/lib/aarch64-linux-gnu",
                "/lib",
                "/lib64",
                "/usr/lib",
            ];
            let existing: Vec<&str> = lib_dirs
                .into_iter()
                .filter(|d| Path::new(d).exists())
                .collect();
            if !existing.is_empty() {
                env.insert("LD_LIBRARY_PATH".to_string(), existing.join(":"));
            }
        }
    }

    let ca_candidates = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/mnt/rootfs/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/mnt/rootfs/etc/pki/tls/certs/ca-bundle.crt",
    ];
    if let Some(ca) = ca_candidates.into_iter().find(|p| Path::new(p).exists()) {
        env.entry("SSL_CERT_FILE".to_string())
            .or_insert_with(|| ca.to_string());
        env.entry("NODE_EXTRA_CA_CERTS".to_string())
            .or_insert_with(|| ca.to_string());
    }
}

fn read_guest_kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(target_os = "linux")]
fn apply_guest_wall_clock(unix_ms: i64) {
    let secs = unix_ms.div_euclid(1000);
    let nanos = unix_ms.rem_euclid(1000) * 1_000_000;
    let ts = libc::timespec {
        tv_sec: secs as libc::time_t,
        tv_nsec: nanos as libc::c_long,
    };
    unsafe {
        let _ = libc::clock_settime(libc::CLOCK_REALTIME, &ts);
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_guest_wall_clock(_unix_ms: i64) {}

/// Runs the in-guest `vat vm-init` supervisor inside the KVM MicroVM.
///
/// Exposes:
/// - `127.0.0.1:18080` -> `AF_VSOCK(CID=2, egress_port)` (fail-closed proxy bridge)
/// - `/run/vat/oracle.sock` -> `AF_VSOCK(CID=2, oracle_port)` (blocking Oracle bridge)
/// - Control loop connected to `AF_VSOCK(CID=2, control_port)`
pub async fn run_vm_init() -> Result<(), String> {
    let cmdline =
        std::fs::read_to_string("/proc/cmdline").map_err(|e| format!("read /proc/cmdline: {e}"))?;
    let params = parse_guest_cmdline(&cmdline)?;

    // 1. Local TCP proxy forwarder: 127.0.0.1:18080 -> host vsock egress_port.
    let tcp_listener = tokio::net::TcpListener::bind(GUEST_EGRESS_PROXY_ADDR)
        .await
        .map_err(|e| format!("bind {GUEST_EGRESS_PROXY_ADDR}: {e}"))?;
    let egress_port = params.egress_port;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut vsock) = VsockStream::connect(VMADDR_CID_HOST, egress_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut vsock).await;
                }
            });
        }
    });

    // 2. Local Unix socket oracle forwarder: /run/vat/oracle.sock -> host vsock oracle_port.
    if let Some(parent) = Path::new(GUEST_ORACLE_SOCKET).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::create_dir_all(GUEST_CODEX_SQLITE_HOME);
    let _ = std::fs::remove_file(GUEST_ORACLE_SOCKET);
    let unix_listener = tokio::net::UnixListener::bind(GUEST_ORACLE_SOCKET)
        .map_err(|e| format!("bind {GUEST_ORACLE_SOCKET}: {e}"))?;
    let oracle_port = params.oracle_port;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = unix_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut vsock) = VsockStream::connect(VMADDR_CID_HOST, oracle_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut vsock).await;
                }
            });
        }
    });

    // 2b. Optional loopback OTLP forwarder: 127.0.0.1:18082 -> host vsock otel_port.
    if let Some(otel_port) = params.otel_port {
        let otel_tcp = tokio::net::TcpListener::bind(GUEST_OTEL_ADDR)
            .await
            .map_err(|e| format!("bind {GUEST_OTEL_ADDR}: {e}"))?;
        tokio::spawn(async move {
            while let Ok((mut client, _)) = otel_tcp.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut vsock) = VsockStream::connect(VMADDR_CID_HOST, otel_port).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut vsock).await;
                    }
                });
            }
        });
    }

    // 2c. Optional OS-level transparent virtual filesystem (`/dev/fuse` on `/home/user`)
    // with `.codex` / `.claude` / `.claude.json` bind-mounted directly onto `virtiofs`.
    let vfs_handle = if params.virtual_fs {
        let vfs = crate::vfs::mount_and_serve_vfs(
            Path::new(GUEST_WORKSPACE_DIR),
            &Path::new(GUEST_VAT_ROOT).join("workspace"),
            &Path::new(GUEST_VAT_ROOT).join("home"),
            params.oracle_port,
            tokio::runtime::Handle::current(),
        )?;
        Some(vfs)
    } else {
        None
    };

    // 3. Connect control stream to host (retry briefly while virtio-vsock finishes init).
    let mut ctrl_stream = None;
    for _ in 0..100 {
        match VsockStream::connect(VMADDR_CID_HOST, params.control_port).await {
            Ok(s) => {
                ctrl_stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    let ctrl_stream = ctrl_stream
        .ok_or_else(|| format!("connect host control vsock port {}", params.control_port))?;

    let (read_half, mut write_half) = tokio::io::split(ctrl_stream);
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<GuestControlEvent>();

    // Dedicated writer task so exit notifications can be emitted concurrently.
    let writer_task = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let Ok(mut line) = serde_json::to_string(&ev) {
                line.push('\n');
                if write_half.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        }
    });

    let _ = ev_tx.send(GuestControlEvent::Ready {
        kernel: read_guest_kernel(),
        interfaces: read_guest_interfaces(),
    });

    let mut active_stdin: Option<tokio::process::ChildStdin> = None;
    let mut active_kill: Option<tokio::sync::oneshot::Sender<()>> = None;

    let mut lines = BufReader::new(read_half);
    loop {
        let mut raw = String::new();
        match lines.read_line(&mut raw).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let cmd: HostControlCmd = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(err) => {
                let _ = ev_tx.send(GuestControlEvent::Error {
                    message: format!("invalid control command: {err}"),
                });
                continue;
            }
        };

        match cmd {
            HostControlCmd::Spawn {
                cmd: prog,
                args,
                cwd,
                env,
                persistent,
                stdout_path,
            } => {
                if let Some(tx) = active_kill.take() {
                    let _ = tx.send(());
                }
                active_stdin = None;

                let mut env = env;
                augment_guest_rootfs_env(&mut env);

                let stdout_stdio = if let Some(path) = stdout_path.as_deref() {
                    let p = Path::new(path);
                    if let Some(parent) = p.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                    {
                        Ok(file) => Stdio::from(file),
                        Err(err) => {
                            let _ = ev_tx.send(GuestControlEvent::Error {
                                message: format!("open guest stdout `{path}` failed: {err}"),
                            });
                            continue;
                        }
                    }
                } else {
                    Stdio::null()
                };

                let mut c = Command::new(&prog);
                c.args(&args)
                    .current_dir(&cwd)
                    .env_clear()
                    .envs(env)
                    .env("SHELL", "/bin/sh")
                    .env("HTTP_PROXY", format!("http://{GUEST_EGRESS_PROXY_ADDR}"))
                    .env("HTTPS_PROXY", format!("http://{GUEST_EGRESS_PROXY_ADDR}"))
                    .env("ALL_PROXY", format!("http://{GUEST_EGRESS_PROXY_ADDR}"))
                    .env("NO_PROXY", "127.0.0.1,localhost")
                    .env("no_proxy", "127.0.0.1,localhost")
                    .stdout(stdout_stdio)
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);

                if persistent {
                    c.stdin(Stdio::piped());
                } else {
                    c.stdin(Stdio::null());
                }

                match c.spawn() {
                    Ok(mut child) => {
                        if persistent {
                            active_stdin = child.stdin.take();
                        }
                        let mut stderr = child.stderr.take();
                        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();
                        active_kill = Some(kill_tx);
                        let ev_tx_clone = ev_tx.clone();

                        tokio::spawn(async move {
                            let stderr_task = tokio::spawn(async move {
                                let mut buf = Vec::new();
                                if let Some(ref mut e) = stderr {
                                    let _ = e.read_to_end(&mut buf).await;
                                }
                                String::from_utf8_lossy(&buf).into_owned()
                            });

                            let code = tokio::select! {
                                status = child.wait() => {
                                    status.ok().and_then(|s| s.code()).unwrap_or(-1)
                                }
                                _ = &mut kill_rx => {
                                    let _ = child.kill().await;
                                    let _ = child.wait().await;
                                    // Do not emit Exited for a host-superseded/killed child;
                                    // otherwise a late -9 event races with the newly spawned turn.
                                    return;
                                }
                            };
                            let err_text = stderr_task.await.unwrap_or_default();
                            let _ = ev_tx_clone.send(GuestControlEvent::Exited {
                                code,
                                stderr: err_text,
                            });
                        });
                    }
                    Err(err) => {
                        let _ = ev_tx.send(GuestControlEvent::Error {
                            message: format!("spawn `{prog}` failed: {err}"),
                        });
                    }
                }
            }
            HostControlCmd::Stdin { line } => {
                if let Some(stdin) = active_stdin.as_mut() {
                    let mut bytes = line.into_bytes();
                    bytes.push(b'\n');
                    if let Err(err) = stdin.write_all(&bytes).await {
                        let _ = ev_tx.send(GuestControlEvent::Error {
                            message: format!("write guest stdin failed: {err}"),
                        });
                    } else {
                        let _ = stdin.flush().await;
                    }
                }
            }
            HostControlCmd::SyncClock { unix_ms } => {
                apply_guest_wall_clock(unix_ms);
            }
            HostControlCmd::ClearVfsCache => {
                if let Some(vfs) = vfs_handle.as_ref() {
                    vfs.clear_cache();
                }
            }
            HostControlCmd::Kill => {
                if let Some(tx) = active_kill.take() {
                    let _ = tx.send(());
                }
                active_stdin = None;
            }
            HostControlCmd::Shutdown => {
                if let Some(tx) = active_kill.take() {
                    let _ = tx.send(());
                }
                break;
            }
        }
    }

    drop(ev_tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_guest_kernel_cmdline_ports() {
        let raw = "console=ttyS0 quiet panic=-1 vat.egress_port=10042 vat.oracle_port=20042 vat.control_port=30042 vat.otel_port=40042 vat.id=vat_abc vat.vfs=1";
        let p = parse_guest_cmdline(raw).unwrap();
        assert_eq!(p.egress_port, 10042);
        assert_eq!(p.oracle_port, 20042);
        assert_eq!(p.control_port, 30042);
        assert_eq!(p.otel_port, Some(40042));
        assert!(p.virtual_fs);
    }
}
