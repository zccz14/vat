use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};

const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_TOTAL_HEADER_BYTES: usize = 32 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
use tokio::task::JoinHandle;

use crate::fs_layout::GuestKind;
use crate::monitor::{AccessStatus, BoundaryMonitor};

/// Transport scheme used to talk to the dedicated upstream corporate/egress proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProxyScheme {
    Http,
    Https,
    Socks5,
}

/// Configuration for a dedicated upstream HTTP/HTTPS CONNECT proxy that carries
/// all allowlisted Anthropic traffic out of the host.
///
/// The guest's end-to-end TLS connection to `api.anthropic.com:443` is still
/// tunneled byte-for-byte inside the upstream CONNECT tunnel without any TLS
/// interception or custom CA installation inside the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    pub scheme: UpstreamProxyScheme,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Skip TLS certificate verification for the hop to the upstream HTTPS proxy
    /// itself (never affects guest-to-Anthropic TLS). Disabled by default.
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl UpstreamProxyConfig {
    /// Parses `http://`, `https://`, `socks5://`, or `socks5h://` proxy URLs.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (UpstreamProxyScheme::Https, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (UpstreamProxyScheme::Http, r)
        } else if let Some(r) = trimmed.strip_prefix("socks5h://") {
            (UpstreamProxyScheme::Socks5, r)
        } else if let Some(r) = trimmed.strip_prefix("socks5://") {
            (UpstreamProxyScheme::Socks5, r)
        } else {
            return Err(format!(
                "upstream proxy URL `{trimmed}` must start with http://, https://, socks5://, or socks5h://"
            ));
        };

        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(format!("upstream proxy URL `{trimmed}` is missing host"));
        }

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };

        let (username, password) = match userinfo {
            Some(u) if !u.is_empty() => match u.split_once(':') {
                Some((user, pass)) => (Some(percent_decode(user)), Some(percent_decode(pass))),
                None => (Some(percent_decode(u)), Some(String::new())),
            },
            _ => (None, None),
        };

        let default_port = match scheme {
            UpstreamProxyScheme::Http => 80,
            UpstreamProxyScheme::Https => 443,
            UpstreamProxyScheme::Socks5 => 1080,
        };

        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("unterminated IPv6 host in `{trimmed}`"))?;
            let p = if let Some(port_str) = after.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port `{port_str}` in `{trimmed}`"))?
            } else if after.is_empty() {
                default_port
            } else {
                return Err(format!("invalid authority in `{trimmed}`"));
            };
            (h.to_string(), p)
        } else if let Some((h, port_str)) = hostport.rsplit_once(':') {
            if h.is_empty() {
                return Err(format!("missing host in `{trimmed}`"));
            }
            let p = port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port `{port_str}` in `{trimmed}`"))?;
            (h.to_string(), p)
        } else {
            (hostport.to_string(), default_port)
        };

        if host.is_empty() {
            return Err(format!("missing host in `{trimmed}`"));
        }

        Ok(Self {
            scheme,
            host,
            port,
            username,
            password,
            insecure_skip_verify: false,
        })
    }

    pub fn redacted_url(&self) -> String {
        let scheme = match self.scheme {
            UpstreamProxyScheme::Http => "http",
            UpstreamProxyScheme::Https => "https",
            UpstreamProxyScheme::Socks5 => "socks5",
        };
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.username {
            Some(user) => format!("{scheme}://{user}:***@{host_disp}:{}", self.port),
            None => format!("{scheme}://{host_disp}:{}", self.port),
        }
    }

    pub(crate) fn proxy_auth_header(&self) -> Option<String> {
        let user = self.username.as_deref()?;
        let pass = self.password.as_deref().unwrap_or("");
        let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        Some(format!("Basic {encoded}"))
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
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

/// Ordered multi-hop proxy route computed by the topology mesh.
#[derive(Debug, Clone)]
pub struct ResolvedProxyRoute {
    /// Node IDs along the chain (`[hop_0, ..., exit_proxy_id]`). Empty for ad-hoc routes.
    pub hop_ids: Vec<String>,
    /// Human-readable hop labels matching `hops` for monitoring and UI display.
    pub hop_labels: Vec<String>,
    /// Ordered proxy hops (`hops.last()` is always the target exit proxy).
    pub hops: Vec<UpstreamProxyConfig>,
    /// Estimated cumulative RTT across the chain in milliseconds, if known.
    pub estimated_rtt_ms: Option<u64>,
}

/// Dynamic multi-hop route provider implemented by `ProxyMesh`.
pub trait ProxyRouteResolver: Send + Sync + std::fmt::Debug {
    fn candidate_routes(&self, exit_proxy_id: &str) -> Vec<ResolvedProxyRoute>;
    fn record_route_success(&self, hop_ids: &[String], total_rtt_ms: u64);
    fn record_edge_failure(&self, from_id: &str, to_id: &str, error: &str);
}

/// Fail-closed L3/L4 egress policy enforced by the host proxy without TLS MITM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Allowed `host:port` destinations (lowercase host, exact port).
    pub allow_hosts: HashSet<String>,
    /// When false (default), loopback, link-local, unspecified, and RFC1918
    /// private IPs are blocked even after DNS resolution (direct mode).
    pub allow_private_ips: bool,
    /// Optional dedicated upstream HTTP/HTTPS/SOCKS5 proxy. When configured,
    /// all allowlisted traffic is chained through this upstream proxy strictly
    /// fail-closed with zero direct fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxyConfig>,
    /// Optional managed exit proxy ID routed dynamically through `route_resolver`.
    #[serde(skip)]
    pub mesh_exit_proxy_id: Option<String>,
    /// Runtime mesh router resolving optimal multi-hop paths to `mesh_exit_proxy_id`.
    #[serde(skip)]
    pub route_resolver: Option<Arc<dyn ProxyRouteResolver>>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::for_claude()
    }
}

impl EgressPolicy {
    /// Default fail-closed egress allowlist for Anthropic Claude Code CLI.
    pub fn for_claude() -> Self {
        let mut allow_hosts = HashSet::new();
        allow_hosts.insert("api.anthropic.com:443".to_string());
        allow_hosts.insert("claude.ai:443".to_string());
        allow_hosts.insert("console.anthropic.com:443".to_string());
        allow_hosts.insert("platform.claude.com:443".to_string());
        Self {
            allow_hosts,
            allow_private_ips: false,
            upstream_proxy: None,
            mesh_exit_proxy_id: None,
            route_resolver: None,
        }
    }

    /// Default fail-closed egress allowlist for OpenAI Codex CLI (API key and
    /// ChatGPT OAuth endpoints).
    pub fn for_codex() -> Self {
        let mut allow_hosts = HashSet::new();
        allow_hosts.insert("api.openai.com:443".to_string());
        allow_hosts.insert("chatgpt.com:443".to_string());
        allow_hosts.insert("auth.openai.com:443".to_string());
        allow_hosts.insert("ab.chatgpt.com:443".to_string());
        Self {
            allow_hosts,
            allow_private_ips: false,
            upstream_proxy: None,
            mesh_exit_proxy_id: None,
            route_resolver: None,
        }
    }

    /// Default fail-closed egress allowlist for Google Antigravity CLI (`agy`).
    /// Includes consumer/business orchestration, Gemini API key, and Google OAuth
    /// endpoints while excluding telemetry (`play.googleapis.com`) and avatars.
    pub fn for_antigravity() -> Self {
        let mut allow_hosts = HashSet::new();
        for host in [
            "daily-cloudcode-pa.googleapis.com:443",
            "cloudcode-pa.googleapis.com:443",
            "aicode.googleapis.com:443",
            "businessaicode.googleapis.com:443",
            "generativelanguage.googleapis.com:443",
            "aiplatform.googleapis.com:443",
            "oauth2.googleapis.com:443",
            "www.googleapis.com:443",
            "cloudresourcemanager.googleapis.com:443",
            "accounts.google.com:443",
        ] {
            allow_hosts.insert(host.to_string());
        }
        Self {
            allow_hosts,
            allow_private_ips: false,
            upstream_proxy: None,
            mesh_exit_proxy_id: None,
            route_resolver: None,
        }
    }

    /// Selects the default allowlist matching the resolved guest CLI family.
    pub fn for_guest(guest_kind: GuestKind) -> Self {
        match guest_kind {
            GuestKind::Codex => Self::for_codex(),
            GuestKind::Antigravity => Self::for_antigravity(),
            GuestKind::Auto | GuestKind::Claude => Self::for_claude(),
        }
    }
    pub fn with_allowed(hosts: impl IntoIterator<Item = String>, allow_private_ips: bool) -> Self {
        let allow_hosts = hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Self {
            allow_hosts,
            allow_private_ips,
            upstream_proxy: None,
            mesh_exit_proxy_id: None,
            route_resolver: None,
        }
    }

    pub fn with_upstream_proxy(mut self, upstream: Option<UpstreamProxyConfig>) -> Self {
        self.upstream_proxy = upstream;
        self
    }

    pub fn with_mesh_exit(
        mut self,
        exit_proxy_id: impl Into<String>,
        resolver: Arc<dyn ProxyRouteResolver>,
    ) -> Self {
        self.mesh_exit_proxy_id = Some(exit_proxy_id.into());
        self.route_resolver = Some(resolver);
        self
    }

    pub fn is_target_allowed(&self, host: &str, port: u16) -> bool {
        let key = format!("{}:{port}", host.to_ascii_lowercase());
        self.allow_hosts.contains(&key)
    }
}

fn default_gate_open() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub listen_addr: String,
    pub allowed_connections: u64,
    pub denied_connections: u64,
    pub upstream_forwarded_connections: u64,
    pub upstream_proxy: Option<String>,
    pub allow_hosts: Vec<String>,
    pub allow_private_ips: bool,
    #[serde(default = "default_gate_open")]
    pub gate_open: bool,
}

#[derive(Default)]
struct EgressCounters {
    allowed: AtomicU64,
    denied: AtomicU64,
    upstream_forwarded: AtomicU64,
}

#[derive(Clone)]
struct EgressObserver {
    profile_id: Option<String>,
    monitor: Arc<BoundaryMonitor>,
}

/// Shared handle allowing both the TCP listener and per-VM vsock listeners to
/// enforce the exact same fail-closed egress policy and counters.
#[derive(Clone)]
pub struct EgressHandler {
    policy: Arc<EgressPolicy>,
    counters: Arc<EgressCounters>,
    observer: Option<Arc<EgressObserver>>,
    conn_limit: Arc<Semaphore>,
    gate_open: Arc<AtomicBool>,
}

impl EgressHandler {
    pub async fn handle_stream<S>(&self, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(_permit) = Arc::clone(&self.conn_limit).try_acquire_owned() else {
            self.counters.denied.fetch_add(1, Ordering::Relaxed);
            record_denied(
                &self.observer,
                "CONNECT",
                "egress_pool",
                AccessStatus::Denied,
                "concurrency_limit_exceeded",
            );
            let _ = stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        };
        handle_client(
            stream,
            Arc::clone(&self.policy),
            Arc::clone(&self.counters),
            self.observer.clone(),
            Arc::clone(&self.gate_open),
        )
        .await;
    }
}

/// Fail-closed L3/L4 HTTP CONNECT TCP tunnel proxy.
///
/// Never performs TLS termination or injects CA certificates: allowed CONNECT
/// targets are bridged byte-for-byte with `tokio::io::copy_bidirectional`,
/// either directly or chained through a dedicated upstream HTTP/HTTPS proxy.
/// Non-CONNECT traffic, unlisted hosts, and host/LAN private IPs are rejected
/// fail-closed with `403 Forbidden`.
pub struct EgressProxy {
    local_addr: SocketAddr,
    policy: Arc<EgressPolicy>,
    counters: Arc<EgressCounters>,
    observer: Option<Arc<EgressObserver>>,
    conn_limit: Arc<Semaphore>,
    gate_open: Arc<AtomicBool>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl EgressProxy {
    pub async fn bind(addr: SocketAddr, policy: EgressPolicy) -> std::io::Result<Self> {
        Self::bind_with_monitor(addr, policy, None, None).await
    }

    pub async fn bind_with_monitor(
        addr: SocketAddr,
        policy: EgressPolicy,
        profile_id: Option<String>,
        monitor: Option<Arc<BoundaryMonitor>>,
    ) -> std::io::Result<Self> {
        Self::bind_with_gate(addr, policy, profile_id, monitor, true).await
    }

    pub async fn bind_with_gate(
        addr: SocketAddr,
        policy: EgressPolicy,
        profile_id: Option<String>,
        monitor: Option<Arc<BoundaryMonitor>>,
        initial_gate_open: bool,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let policy = Arc::new(policy);
        let counters = Arc::new(EgressCounters::default());
        let observer = monitor.map(|m| {
            Arc::new(EgressObserver {
                profile_id,
                monitor: m,
            })
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let gate_open = Arc::new(AtomicBool::new(initial_gate_open));
        let task_policy = Arc::clone(&policy);
        let task_counters = Arc::clone(&counters);
        let task_observer = observer.clone();
        let task_limit = Arc::clone(&conn_limit);
        let task_gate = Arc::clone(&gate_open);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut stream, _)) => {
                                let Ok(permit) = Arc::clone(&task_limit).try_acquire_owned() else {
                                    task_counters.denied.fetch_add(1, Ordering::Relaxed);
                                    record_denied(
                                        &task_observer,
                                        "CONNECT",
                                        "egress_pool",
                                        AccessStatus::Denied,
                                        "concurrency_limit_exceeded",
                                    );
                                    tokio::spawn(async move {
                                        let _ = stream
                                            .write_all(
                                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            )
                                            .await;
                                    });
                                    continue;
                                };
                                let policy = Arc::clone(&task_policy);
                                let counters = Arc::clone(&task_counters);
                                let observer = task_observer.clone();
                                let gate = Arc::clone(&task_gate);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    handle_client(stream, policy, counters, observer, gate).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            policy,
            counters,
            observer,
            conn_limit,
            gate_open,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn set_gate_open(&self, open: bool) {
        self.gate_open.store(open, Ordering::Release);
    }

    pub fn is_gate_open(&self) -> bool {
        self.gate_open.load(Ordering::Acquire)
    }

    pub fn handler(&self) -> EgressHandler {
        EgressHandler {
            policy: Arc::clone(&self.policy),
            counters: Arc::clone(&self.counters),
            observer: self.observer.clone(),
            conn_limit: Arc::clone(&self.conn_limit),
            gate_open: Arc::clone(&self.gate_open),
        }
    }

    pub fn stats(&self) -> EgressStats {
        let mut allow_hosts: Vec<String> = self.policy.allow_hosts.iter().cloned().collect();
        allow_hosts.sort();
        EgressStats {
            listen_addr: self.local_addr.to_string(),
            allowed_connections: self.counters.allowed.load(Ordering::Relaxed),
            denied_connections: self.counters.denied.load(Ordering::Relaxed),
            upstream_forwarded_connections: self
                .counters
                .upstream_forwarded
                .load(Ordering::Relaxed),
            upstream_proxy: self
                .policy
                .upstream_proxy
                .as_ref()
                .map(UpstreamProxyConfig::redacted_url),
            allow_hosts,
            allow_private_ips: self.policy.allow_private_ips,
            gate_open: self.is_gate_open(),
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[syntropy::guardrail(reason = "fail-closed L3/L4 egress deny audit and enforcement path")]
fn record_denied(
    observer: &Option<Arc<EgressObserver>>,
    action: &str,
    target: &str,
    status: AccessStatus,
    reason: &str,
) {
    if let Some(obs) = observer {
        obs.monitor
            .record_network_denied(obs.profile_id.clone(), action, target, status, reason);
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<Option<String>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "http header line too long",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let avail = buf.len();
        if out.len() + avail > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http header line too long",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(avail);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

async fn read_http_head_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<String>> {
    let Some(first_line) = read_line_bounded(reader, MAX_HEADER_LINE_BYTES).await? else {
        return Ok(None);
    };
    let mut total_bytes = first_line.len();
    let mut header_count = 0usize;
    loop {
        let Some(header) = read_line_bounded(reader, MAX_HEADER_LINE_BYTES).await? else {
            return Ok(None);
        };
        total_bytes += header.len();
        if total_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http headers exceed max total bytes",
            ));
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http header count exceeds limit",
            ));
        }
    }
    Ok(Some(first_line))
}

async fn handle_client<S>(
    stream: S,
    policy: Arc<EgressPolicy>,
    counters: Arc<EgressCounters>,
    observer: Option<Arc<EgressObserver>>,
    gate_open: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client = BufReader::new(stream);
    let request_line = match tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_http_head_bounded(&mut client),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return,
        Ok(Err(_)) => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            record_denied(
                &observer,
                "CONNECT",
                "malformed_headers",
                AccessStatus::Denied,
                "header_limit_exceeded",
            );
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
        Err(_) => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            record_denied(
                &observer,
                "CONNECT",
                "timeout",
                AccessStatus::Denied,
                "header_read_timeout",
            );
            let _ = client
                .write_all(
                    b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        let method = parts.first().copied().unwrap_or("UNKNOWN");
        let target = parts.get(1).copied().unwrap_or("");
        record_denied(
            &observer,
            method,
            target,
            AccessStatus::Denied,
            "non_connect_method",
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let Some((host, port)) = parse_authority(parts[1]) else {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        record_denied(
            &observer,
            "CONNECT",
            parts[1],
            AccessStatus::Denied,
            "invalid_authority",
        );
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    };

    let target_display = format!("{host}:{port}");
    if !gate_open.load(Ordering::Acquire) {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        record_denied(
            &observer,
            "CONNECT",
            &target_display,
            AccessStatus::Denied,
            "preflight_gate_closed",
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }
    if !policy.is_target_allowed(&host, port) {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        record_denied(
            &observer,
            "CONNECT",
            &target_display,
            AccessStatus::Denied,
            "not_allowlisted",
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    if let (Some(exit_id), Some(resolver)) = (&policy.mesh_exit_proxy_id, &policy.route_resolver) {
        let candidates = resolver.candidate_routes(exit_id);
        let dialed = match crate::proxy_dial::dial_with_failover(
            &candidates,
            Some(resolver.as_ref()),
            &host,
            port,
            CONNECT_TIMEOUT,
        )
        .await
        {
            Ok(d) => d,
            Err(err) => {
                counters.denied.fetch_add(1, Ordering::Relaxed);
                record_denied(
                    &observer,
                    "CONNECT_UPSTREAM",
                    &target_display,
                    AccessStatus::Error,
                    &format!("mesh_route_failed: {}", err.message),
                );
                let _ = client
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
        };
        let route_desc = if dialed.route.hop_labels.is_empty() {
            exit_id.clone()
        } else {
            dialed.route.hop_labels.join(" -> ")
        };
        bridge_established_upstream(
            client,
            dialed.stream,
            &target_display,
            &route_desc,
            &counters,
            &observer,
        )
        .await;
        return;
    }

    if let Some(upstream_cfg) = &policy.upstream_proxy {
        // Strict fail-closed chaining through the dedicated upstream HTTP/HTTPS/SOCKS5
        // proxy: never fall back to a direct connection on any error.
        let dialed = match crate::proxy_dial::dial_through_proxy_chain(
            std::slice::from_ref(upstream_cfg),
            &host,
            port,
            CONNECT_TIMEOUT,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                counters.denied.fetch_add(1, Ordering::Relaxed);
                let reason = match err.kind {
                    crate::proxy_dial::ProxyDialErrorKind::TlsFailed => "upstream_tls_failed",
                    crate::proxy_dial::ProxyDialErrorKind::ConnectRejected
                    | crate::proxy_dial::ProxyDialErrorKind::AuthFailed => {
                        "upstream_rejected_connect"
                    }
                    _ => "upstream_connect_failed",
                };
                record_denied(
                    &observer,
                    "CONNECT_UPSTREAM",
                    &target_display,
                    AccessStatus::Error,
                    reason,
                );
                let _ = client
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
        };
        bridge_established_upstream(
            client,
            dialed,
            &target_display,
            &upstream_cfg.redacted_url(),
            &counters,
            &observer,
        )
        .await;
        return;
    }

    let resolved: Vec<SocketAddr> = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect(),
        _ => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            record_denied(
                &observer,
                "CONNECT",
                &target_display,
                AccessStatus::Error,
                "dns_lookup_failed",
            );
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
    };

    let all_allowed = !resolved.is_empty()
        && (policy.allow_private_ips || resolved.iter().all(|addr| !is_blocked_ip(addr.ip())));

    let target_addr = if all_allowed {
        resolved.into_iter().next()
    } else {
        None
    };

    let Some(target_addr) = target_addr else {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        record_denied(
            &observer,
            "CONNECT",
            &target_display,
            AccessStatus::Denied,
            "private_ip_blocked",
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(())
    {
        Ok(s) => s,
        Err(_) => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            record_denied(
                &observer,
                "CONNECT",
                &target_display,
                AccessStatus::Error,
                "target_connect_failed",
            );
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
    };

    counters.allowed.fetch_add(1, Ordering::Relaxed);
    let event_id = observer.as_ref().map(|obs| {
        obs.monitor.start_network(
            obs.profile_id.clone(),
            "CONNECT",
            &target_display,
            Some(format!("direct -> {target_addr}")),
        )
    });
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        if let (Some(obs), Some(id)) = (observer.as_ref(), event_id) {
            obs.monitor.finish_network(
                id,
                AccessStatus::Error,
                None,
                None,
                Some("client_write_failed".into()),
            );
        }
        return;
    }

    let res = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    if let (Some(obs), Some(id)) = (observer.as_ref(), event_id) {
        let (tx, rx) = match res {
            Ok((a, b)) => (Some(a), Some(b)),
            Err(_) => (None, None),
        };
        obs.monitor
            .finish_network(id, AccessStatus::Allowed, tx, rx, None);
    }
}

async fn bridge_established_upstream<C, U>(
    mut client: C,
    mut upstream: U,
    authority: &str,
    route_desc: &str,
    counters: &EgressCounters,
    observer: &Option<Arc<EgressObserver>>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    counters.allowed.fetch_add(1, Ordering::Relaxed);
    counters.upstream_forwarded.fetch_add(1, Ordering::Relaxed);
    let event_id = observer.as_ref().map(|obs| {
        obs.monitor.start_network(
            obs.profile_id.clone(),
            "CONNECT_UPSTREAM",
            authority,
            Some(format!("via {route_desc}")),
        )
    });

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        if let (Some(obs), Some(id)) = (observer.as_ref(), event_id) {
            obs.monitor.finish_network(
                id,
                AccessStatus::Error,
                None,
                None,
                Some("client_write_failed".into()),
            );
        }
        return;
    }

    let res = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    if let (Some(obs), Some(id)) = (observer.as_ref(), event_id) {
        let (tx, rx) = match res {
            Ok((a, b)) => (Some(a), Some(b)),
            Err(_) => (None, None),
        };
        obs.monitor
            .finish_network(id, AccessStatus::Allowed, tx, rx, None);
    }
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn build_upstream_proxy_tls_config(
    insecure_skip_verify: bool,
) -> Result<ClientConfig, String> {
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    if insecure_skip_verify {
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth())
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(builder
            .with_root_certificates(root_store)
            .with_no_client_auth())
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn is_valid_connect_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host.bytes().all(|b| {
            b > 0x20
                && b < 0x7f
                && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b'"' | b'<' | b'>')
        })
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        if !is_valid_connect_host(host) {
            return None;
        }
        let port = port_part.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port_part) = authority.rsplit_once(':')?;
    if !is_valid_connect_host(host) || host.contains(':') {
        return None;
    }
    let port = port_part.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

pub(crate) fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(v4);
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return v6.is_unspecified() || v6.is_loopback() || is_blocked_ipv4(v4);
            }
            // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_blocked_ipv4(v4);
            }
            // NAT64 local-use prefix 64:ff9b:1::/48
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
                return true;
            }
            // 6to4 2002::/16 -> inspect embedded IPv4
            if seg[0] == 0x2002 {
                let v4 = Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xff) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                );
                return is_blocked_ipv4(v4);
            }
            // Teredo 2001:0000::/32
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            // Documentation 2001:db8::/32
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return true;
            }
            // Discard-only 0100::/64
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return true;
            }
            // Deprecated site-local fec0::/10
            if (seg[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 240
}

#[cfg(test)]
mod tests {
    #[test]
    fn guest_egress_allowlists_isolate_claude_and_codex_endpoints() {
        let claude = EgressPolicy::for_guest(GuestKind::Claude);
        assert!(claude.is_target_allowed("api.anthropic.com", 443));
        assert!(!claude.is_target_allowed("api.openai.com", 443));

        let codex = EgressPolicy::for_guest(GuestKind::Codex);
        assert!(codex.is_target_allowed("api.openai.com", 443));
        assert!(codex.is_target_allowed("chatgpt.com", 443));
        assert!(codex.is_target_allowed("auth.openai.com", 443));
        assert!(!codex.is_target_allowed("api.anthropic.com", 443));
        assert!(!codex.is_target_allowed("example.com", 443));

        let agy = EgressPolicy::for_guest(GuestKind::Antigravity);
        assert!(agy.is_target_allowed("daily-cloudcode-pa.googleapis.com", 443));
        assert!(agy.is_target_allowed("cloudcode-pa.googleapis.com", 443));
        assert!(agy.is_target_allowed("aicode.googleapis.com", 443));
        assert!(agy.is_target_allowed("businessaicode.googleapis.com", 443));
        assert!(agy.is_target_allowed("generativelanguage.googleapis.com", 443));
        assert!(agy.is_target_allowed("oauth2.googleapis.com", 443));
        assert!(agy.is_target_allowed("www.googleapis.com", 443));
        assert!(!agy.is_target_allowed("play.googleapis.com", 443));
        assert!(!agy.is_target_allowed("api.anthropic.com", 443));
        assert!(!agy.is_target_allowed("api.openai.com", 443));
    }

    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::AsyncReadExt as _;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    #[test]
    fn parses_and_redacts_upstream_proxy_urls() {
        let http = UpstreamProxyConfig::parse("http://alice:s3cr3t@proxy.corp.local:3128").unwrap();
        assert_eq!(http.scheme, UpstreamProxyScheme::Http);
        assert_eq!(http.host, "proxy.corp.local");
        assert_eq!(http.port, 3128);
        assert_eq!(http.username.as_deref(), Some("alice"));
        assert_eq!(http.password.as_deref(), Some("s3cr3t"));
        assert_eq!(
            http.redacted_url(),
            "http://alice:***@proxy.corp.local:3128"
        );

        let https = UpstreamProxyConfig::parse("https://egress.corp.local").unwrap();
        assert_eq!(https.scheme, UpstreamProxyScheme::Https);
        assert_eq!(https.port, 443);
        assert_eq!(https.redacted_url(), "https://egress.corp.local:443");

        let socks5 = UpstreamProxyConfig::parse("socks5://bob:pw@127.0.0.1:1080").unwrap();
        assert_eq!(socks5.scheme, UpstreamProxyScheme::Socks5);
        assert_eq!(socks5.port, 1080);
        assert_eq!(socks5.redacted_url(), "socks5://bob:***@127.0.0.1:1080");

        let socks5h = UpstreamProxyConfig::parse("socks5h://relay.example").unwrap();
        assert_eq!(socks5h.scheme, UpstreamProxyScheme::Socks5);
        assert_eq!(socks5h.port, 1080);

        assert!(UpstreamProxyConfig::parse("ftp://127.0.0.1:21").is_err());
    }

    #[tokio::test]
    async fn blocks_unlisted_and_private_targets_fail_closed() {
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), EgressPolicy::default())
            .await
            .unwrap();

        // 1. Disallowed host -> 403
        let mut s1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s1.write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf1 = [0u8; 64];
        let n1 = s1.read(&mut buf1).await.unwrap();
        assert!(String::from_utf8_lossy(&buf1[..n1]).starts_with("HTTP/1.1 403"));

        // 2. Non-CONNECT HTTP request -> 403
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s2.write_all(b"GET http://api.anthropic.com/ HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
            .await
            .unwrap();
        let mut buf2 = [0u8; 64];
        let n2 = s2.read(&mut buf2).await.unwrap();
        assert!(String::from_utf8_lossy(&buf2[..n2]).starts_with("HTTP/1.1 403"));

        let stats = proxy.stats();
        assert_eq!(stats.allowed_connections, 0);
        assert_eq!(stats.denied_connections, 2);
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn tunnels_allowlisted_target_without_mitm() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let policy = EgressPolicy::with_allowed([format!("127.0.0.1:{}", echo_addr.port())], true);
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut hdr = [0u8; 64];
        let n = client.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));

        let opaque = b"\x16\x03\x01opaque-tls-bytes";
        client.write_all(opaque).await.unwrap();
        let mut echoed = vec![0u8; opaque.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, opaque);

        echo_task.await.unwrap();
        assert_eq!(proxy.stats().allowed_connections, 1);
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn blocks_loopback_even_if_allowlisted_when_private_ips_disallowed() {
        let policy = EgressPolicy::with_allowed(["127.0.0.1:8080".to_string()], false);
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 64];
        let n = client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 403"));
        assert_eq!(proxy.stats().denied_connections, 1);
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_https_proxy_tunnels_anthropic_with_basic_auth_and_no_mitm() {
        // Build a real TLS-enabled mock upstream HTTPS proxy using a self-signed cert.
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let server_cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let expected_auth = format!(
            "basic {}",
            BASE64_STANDARD
                .encode("vat-user:vat-secret")
                .to_ascii_lowercase()
        );

        let upstream_task = tokio::spawn(async move {
            let (tcp, _) = upstream_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut reader = BufReader::new(tls);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            assert!(
                req_line.starts_with("CONNECT api.anthropic.com:443 HTTP/1.1"),
                "unexpected request line: {req_line}"
            );

            let mut saw_auth = false;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).await.unwrap();
                if h == "\r\n" || h == "\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.eq_ignore_ascii_case("proxy-authorization")
                    && v.trim().to_ascii_lowercase() == expected_auth
                {
                    saw_auth = true;
                }
            }
            assert!(saw_auth, "missing or wrong Proxy-Authorization header");

            let mut stream = reader.into_inner();
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            let _ = stream.shutdown().await;
        });

        let mut upstream_cfg = UpstreamProxyConfig::parse(&format!(
            "https://vat-user:vat-secret@127.0.0.1:{}",
            upstream_addr.port()
        ))
        .unwrap();
        upstream_cfg.insecure_skip_verify = true;

        let policy = EgressPolicy::default().with_upstream_proxy(Some(upstream_cfg));
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        // 1. Disallowed host is still blocked locally before ever touching upstream proxy.
        let mut denied = TcpStream::connect(proxy.local_addr()).await.unwrap();
        denied
            .write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut denied_buf = [0u8; 64];
        let dn = denied.read(&mut denied_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&denied_buf[..dn]).starts_with("HTTP/1.1 403"));

        // 2. Allowlisted Anthropic host is tunneled through the HTTPS upstream proxy with opaque bytes intact.
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(
                b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut hdr = [0u8; 64];
        let n = client.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));

        let opaque_tls = b"\x16\x03\x03anthropic-client-hello-opaque";
        client.write_all(opaque_tls).await.unwrap();
        let mut echoed = vec![0u8; opaque_tls.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, opaque_tls);

        upstream_task.await.unwrap();
        let stats = proxy.stats();
        assert_eq!(stats.allowed_connections, 1);
        assert_eq!(stats.upstream_forwarded_connections, 1);
        assert_eq!(stats.denied_connections, 1);
        assert_eq!(
            stats.upstream_proxy.as_deref(),
            Some(format!("https://vat-user:***@127.0.0.1:{}", upstream_addr.port()).as_str())
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_proxy_failure_is_strictly_fail_closed_no_direct_fallback() {
        // Start a reachable direct echo server so we can prove the proxy does NOT fall back to it.
        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();

        // Pick a closed port for the unreachable upstream proxy.
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let upstream_cfg =
            UpstreamProxyConfig::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();

        let policy =
            EgressPolicy::with_allowed([format!("127.0.0.1:{}", direct_addr.port())], true)
                .with_upstream_proxy(Some(upstream_cfg));
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            direct_addr.port(),
            direct_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = client.read(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 502"),
            "expected 502 fail-closed, got: {}",
            String::from_utf8_lossy(&resp[..n])
        );
        assert_eq!(proxy.stats().allowed_connections, 0);
        assert_eq!(proxy.stats().denied_connections, 1);
        proxy.shutdown().await;
    }

    #[test]
    fn blocks_ipv4_mapped_ipv6_nat64_and_reserved_ranges() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "2001:db8::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {raw} to be blocked");
        }
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
            "2606:4700:4700::1111",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[test]
    fn parse_authority_rejects_control_chars_and_port_zero() {
        assert!(parse_authority("api.anthropic.com:443").is_some());
        assert!(parse_authority("[::1]:443").is_some());
        assert!(parse_authority("api.anthropic.com:0").is_none());
        assert!(parse_authority("api.anthropic.com\r\nX-Inject:443").is_none());
        assert!(parse_authority("evil.com/path:443").is_none());
        assert!(parse_authority("user@evil.com:443").is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_header_and_preserves_pipelined_bytes() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let policy = EgressPolicy::with_allowed([format!("127.0.0.1:{}", echo_addr.port())], true);
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        // 1. Oversized header line must be rejected with 431.
        let mut s1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let huge = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            echo_addr.port(),
            "A".repeat(MAX_HEADER_LINE_BYTES + 128)
        );
        let _ = s1.write_all(huge.as_bytes()).await;
        let mut resp1 = String::new();
        let _ = tokio::io::AsyncReadExt::read_to_string(&mut s1, &mut resp1).await;
        assert!(resp1.starts_with("HTTP/1.1 431"), "resp1={resp1}");

        // 2. Pipelined payload sent in same write after CONNECT headers must NOT be lost.
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let pipelined = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPIPELINED_HELLO",
            echo_addr.port()
        );
        s2.write_all(pipelined.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(s2);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "line={line}");
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let mut echoed = [0u8; 15];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut echoed)
            .await
            .unwrap();
        assert_eq!(&echoed, b"PIPELINED_HELLO");

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn preflight_gate_closed_returns_403_until_opened() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 32];
                if let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let policy = EgressPolicy::with_allowed([format!("127.0.0.1:{}", echo_addr.port())], true);
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        proxy.set_gate_open(false);
        assert!(!proxy.stats().gate_open);

        let mut s_blocked = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            echo_addr.port()
        );
        s_blocked.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s_blocked, &mut resp)
            .await
            .unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 while gate closed, got: {resp}"
        );
        assert_eq!(proxy.stats().denied_connections, 1);

        proxy.set_gate_open(true);
        assert!(proxy.stats().gate_open);

        let mut s_ok = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_ok.write_all(req.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(s_ok);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("HTTP/1.1 200"),
            "expected 200 after gate opened, got: {line}"
        );
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        reader.get_mut().write_all(b"GATE_OK").await.unwrap();
        let mut buf = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"GATE_OK");

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn egress_proxy_mesh_routes_via_relay_and_fails_over_automatically() {
        use crate::clock::now_unix_ms;
        use crate::proxy_dial::HOST_NODE_ID;
        use crate::proxy_mesh::{EdgeQuality, MeshNode, ProxyMesh};

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        async fn spawn_counting_connect_proxy()
        -> (SocketAddr, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicU64::new(0));
            let hits_bg = Arc::clone(&hits);
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let h = Arc::clone(&hits_bg);
                    tokio::spawn(async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        let mut reader = BufReader::new(stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                                || hdr == "\r\n"
                                || hdr == "\n"
                            {
                                break;
                            }
                        }
                        if let Ok(mut upstream) = TcpStream::connect(&target).await {
                            let _ = reader
                                .get_mut()
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut reader, &mut upstream).await;
                        }
                    });
                }
            });
            (addr, hits, task)
        }

        let (relay_addr, relay_hits, relay_task) = spawn_counting_connect_proxy().await;
        let (exit_addr, exit_hits, exit_task) = spawn_counting_connect_proxy().await;

        let now = now_unix_ms();
        let mesh = Arc::new(ProxyMesh::in_memory(vec![
            MeshNode {
                id: "relay".to_string(),
                label: "HK Relay".to_string(),
                config: UpstreamProxyConfig::parse(&format!("http://{relay_addr}")).unwrap(),
                relay_enabled: true,
            },
            MeshNode {
                id: "exit".to_string(),
                label: "US Exit".to_string(),
                config: UpstreamProxyConfig::parse(&format!("http://{exit_addr}")).unwrap(),
                relay_enabled: false,
            },
        ]));

        // Host -> exit is slow (5000ms), while Host -> relay (20ms) -> exit (80ms) is fast.
        let mut e_slow = EdgeQuality::new(HOST_NODE_ID, "exit");
        e_slow.record_success(5000, now);
        let mut e_r1 = EdgeQuality::new(HOST_NODE_ID, "relay");
        e_r1.record_success(20, now);
        let mut e_r2 = EdgeQuality::new("relay", "exit");
        e_r2.record_success(80, now);
        mesh.seed_edge(e_slow);
        mesh.seed_edge(e_r1);
        mesh.seed_edge(e_r2);

        let resolver: Arc<dyn ProxyRouteResolver> = mesh.clone();
        let policy = EgressPolicy::with_allowed([format!("127.0.0.1:{}", echo_addr.port())], true)
            .with_mesh_exit("exit", resolver);
        let proxy = EgressProxy::bind("127.0.0.1:0".parse().unwrap(), policy)
            .await
            .unwrap();

        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );

        // 1. Traffic automatically routes through Host -> relay -> exit -> echo.
        let mut c1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        c1.write_all(connect_req.as_bytes()).await.unwrap();
        let mut r1 = BufReader::new(c1);
        let mut line = String::new();
        r1.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "line={line}");
        line.clear();
        r1.read_line(&mut line).await.unwrap();
        r1.get_mut().write_all(b"MESH_OK").await.unwrap();
        let mut echoed = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(&mut r1, &mut echoed)
            .await
            .unwrap();
        assert_eq!(&echoed, b"MESH_OK");
        assert_eq!(relay_hits.load(Ordering::SeqCst), 1);
        assert_eq!(exit_hits.load(Ordering::SeqCst), 1);

        // 2. Kill relay mid-flight -> next connection automatically fails over to direct exit!
        relay_task.abort();
        // Wait briefly for relay listener socket to close.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut c2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        c2.write_all(connect_req.as_bytes()).await.unwrap();
        let mut r2 = BufReader::new(c2);
        let mut line2 = String::new();
        r2.read_line(&mut line2).await.unwrap();
        assert!(line2.starts_with("HTTP/1.1 200"), "failover line={line2}");
        line2.clear();
        r2.read_line(&mut line2).await.unwrap();
        r2.get_mut().write_all(b"FAILOVR").await.unwrap();
        let mut echoed2 = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(&mut r2, &mut echoed2)
            .await
            .unwrap();
        assert_eq!(&echoed2, b"FAILOVR");
        assert_eq!(exit_hits.load(Ordering::SeqCst), 2);

        proxy.shutdown().await;
        exit_task.abort();
        echo_task.abort();
    }
}
