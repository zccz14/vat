//! Unified multi-hop proxy chain dialer supporting HTTP CONNECT, HTTPS CONNECT,
//! and SOCKS5 (`socks5://` / `socks5h://`, RFC 1928 + RFC 1929) hops.
//!
//! All guest egress tunneling, egress preflight probes, OAuth token exchanges,
//! and topology edge measurements share this single dialer so every hop is
//! strictly fail-closed, zero-MITM, and timeout-bounded.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::egress::{
    ProxyRouteResolver, ResolvedProxyRoute, UpstreamProxyConfig, UpstreamProxyScheme,
    build_upstream_proxy_tls_config,
};

pub const HOST_NODE_ID: &str = "__host__";
const MAX_CONNECT_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_CONNECT_HEADERS: usize = 128;
const MAX_CONNECT_HEADER_BYTES: usize = 32 * 1024;

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

pub type BoxedProxyStream = Box<dyn ProxyStream>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDialErrorKind {
    EmptyChain,
    ConnectFailed,
    TlsFailed,
    AuthFailed,
    ConnectRejected,
    ProtocolError,
    Timeout,
}

#[derive(Debug, Clone)]
pub struct ProxyDialError {
    /// Zero-based hop index that failed when establishing the proxy chain itself:
    /// - `Some(0)` -> `Host -> hops[0]` failed
    /// - `Some(k)` (`k > 0`) -> `hops[k - 1] -> hops[k]` failed
    /// - `None` -> the final exit hop was reached, but it rejected/failed the
    ///   final target destination (e.g. target unreachable or denied).
    pub failed_hop_index: Option<usize>,
    pub kind: ProxyDialErrorKind,
    pub message: String,
}

impl ProxyDialError {
    pub fn hop(index: usize, kind: ProxyDialErrorKind, message: impl Into<String>) -> Self {
        Self {
            failed_hop_index: Some(index),
            kind,
            message: message.into(),
        }
    }

    pub fn target(kind: ProxyDialErrorKind, message: impl Into<String>) -> Self {
        Self {
            failed_hop_index: None,
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for ProxyDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.failed_hop_index {
            Some(idx) => write!(f, "hop #{idx} failed ({:?}): {}", self.kind, self.message),
            None => write!(f, "target dial failed ({:?}): {}", self.kind, self.message),
        }
    }
}

impl std::error::Error for ProxyDialError {}

pub struct DialedRouteStream {
    pub stream: BoxedProxyStream,
    pub route: ResolvedProxyRoute,
    pub elapsed_ms: u64,
}

/// Dials through an ordered list of proxy hops `[hop_0, hop_1, ..., exit_hop]`
/// to reach `(target_host, target_port)` as an opaque bidirectional byte stream.
pub async fn dial_through_proxy_chain(
    hops: &[UpstreamProxyConfig],
    target_host: &str,
    target_port: u16,
    hop_timeout: Duration,
) -> Result<BoxedProxyStream, ProxyDialError> {
    if hops.is_empty() {
        return Err(ProxyDialError::target(
            ProxyDialErrorKind::EmptyChain,
            "proxy chain is empty",
        ));
    }

    let mut stream = connect_first_hop_and_handshake(&hops[0], hop_timeout).await?;

    for idx in 0..hops.len() - 1 {
        let next_hop = &hops[idx + 1];
        stream = tunnel_via_hop(
            stream,
            &hops[idx],
            &next_hop.host,
            next_hop.port,
            hop_timeout,
            Some(idx + 1),
        )
        .await?;
        stream = handshake_hop_over_stream(stream, next_hop, hop_timeout, idx + 1).await?;
    }

    let exit_hop = hops.last().expect("non-empty hops");
    tunnel_via_hop(
        stream,
        exit_hop,
        target_host,
        target_port,
        hop_timeout,
        None,
    )
    .await
}

/// Tries candidate routes in priority order, reporting edge failures and route
/// successes back to `resolver` when present. Strictly fail-closed: never falls
/// back to direct host egress.
pub async fn dial_with_failover(
    routes: &[ResolvedProxyRoute],
    resolver: Option<&dyn ProxyRouteResolver>,
    target_host: &str,
    target_port: u16,
    hop_timeout: Duration,
) -> Result<DialedRouteStream, ProxyDialError> {
    if routes.is_empty() {
        return Err(ProxyDialError::target(
            ProxyDialErrorKind::EmptyChain,
            "no candidate proxy routes available",
        ));
    }

    let mut last_err: Option<ProxyDialError> = None;
    for route in routes {
        let started = Instant::now();
        match dial_through_proxy_chain(&route.hops, target_host, target_port, hop_timeout).await {
            Ok(stream) => {
                let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                if let Some(res) = resolver
                    && !route.hop_ids.is_empty()
                {
                    res.record_route_success(&route.hop_ids, elapsed_ms);
                }
                return Ok(DialedRouteStream {
                    stream,
                    route: route.clone(),
                    elapsed_ms,
                });
            }
            Err(err) => {
                if let Some(res) = resolver
                    && let Some(failed_idx) = err.failed_hop_index
                    && failed_idx < route.hop_ids.len()
                {
                    let from_id = if failed_idx == 0 {
                        HOST_NODE_ID
                    } else {
                        route.hop_ids[failed_idx - 1].as_str()
                    };
                    let to_id = route.hop_ids[failed_idx].as_str();
                    res.record_edge_failure(from_id, to_id, &err.message);
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        ProxyDialError::target(ProxyDialErrorKind::ConnectFailed, "all proxy routes failed")
    }))
}

/// Measures the directed edge quality from `prefix_hops.last()` (or Host when
/// `prefix_hops` is empty) to `target_hop`.
///
/// For multi-hop measurements (`!prefix_hops.is_empty()`), the prefix path to
/// `prefix_hops.last()` is established first and excluded from the timer, so
/// the returned RTT isolates the `from -> target_hop` hop (tunnel establishment
/// + target hop inbound TLS/SOCKS5 handshake).
pub async fn probe_edge_rtt(
    prefix_hops: &[UpstreamProxyConfig],
    target_hop: &UpstreamProxyConfig,
    timeout: Duration,
) -> Result<u64, String> {
    if prefix_hops.is_empty() {
        let started = Instant::now();
        let _stream = connect_first_hop_and_handshake(target_hop, timeout)
            .await
            .map_err(|e| e.message)?;
        let ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        return Ok(ms.max(1));
    }

    let mut stream = connect_first_hop_and_handshake(&prefix_hops[0], timeout)
        .await
        .map_err(|e| format!("prefix hop #0 failed: {}", e.message))?;
    for idx in 0..prefix_hops.len() - 1 {
        let next = &prefix_hops[idx + 1];
        stream = tunnel_via_hop(
            stream,
            &prefix_hops[idx],
            &next.host,
            next.port,
            timeout,
            Some(idx + 1),
        )
        .await
        .map_err(|e| format!("prefix hop #{} tunnel failed: {}", idx + 1, e.message))?;
        stream = handshake_hop_over_stream(stream, next, timeout, idx + 1)
            .await
            .map_err(|e| format!("prefix hop #{} handshake failed: {}", idx + 1, e.message))?;
    }

    let from_hop = prefix_hops.last().expect("non-empty prefix");
    let started = Instant::now();
    let stream = tunnel_via_hop(
        stream,
        from_hop,
        &target_hop.host,
        target_hop.port,
        timeout,
        Some(prefix_hops.len()),
    )
    .await
    .map_err(|e| e.message)?;
    let _ready = handshake_hop_over_stream(stream, target_hop, timeout, prefix_hops.len())
        .await
        .map_err(|e| e.message)?;
    let ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok(ms.max(1))
}

async fn connect_first_hop_and_handshake(
    hop: &UpstreamProxyConfig,
    timeout: Duration,
) -> Result<BoxedProxyStream, ProxyDialError> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((hop.host.as_str(), hop.port)))
        .await
        .map_err(|_| {
            ProxyDialError::hop(
                0,
                ProxyDialErrorKind::Timeout,
                format!("connect {}:{} timed out", hop.host, hop.port),
            )
        })?
        .map_err(|e| {
            ProxyDialError::hop(
                0,
                ProxyDialErrorKind::ConnectFailed,
                format!("connect {}:{}: {e}", hop.host, hop.port),
            )
        })?;
    let _ = tcp.set_nodelay(true);
    handshake_hop_over_stream(Box::new(tcp), hop, timeout, 0).await
}

async fn handshake_hop_over_stream(
    stream: BoxedProxyStream,
    hop: &UpstreamProxyConfig,
    timeout: Duration,
    hop_index: usize,
) -> Result<BoxedProxyStream, ProxyDialError> {
    match hop.scheme {
        UpstreamProxyScheme::Http => Ok(stream),
        UpstreamProxyScheme::Https => {
            let tls_cfg = build_upstream_proxy_tls_config(hop.insecure_skip_verify)
                .map_err(|e| ProxyDialError::hop(hop_index, ProxyDialErrorKind::TlsFailed, e))?;
            let server_name = ServerName::try_from(hop.host.clone()).map_err(|e| {
                ProxyDialError::hop(
                    hop_index,
                    ProxyDialErrorKind::TlsFailed,
                    format!("invalid SNI `{}`: {e}", hop.host),
                )
            })?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let tls = tokio::time::timeout(timeout, connector.connect(server_name, stream))
                .await
                .map_err(|_| {
                    ProxyDialError::hop(
                        hop_index,
                        ProxyDialErrorKind::Timeout,
                        format!("TLS handshake to {}:{} timed out", hop.host, hop.port),
                    )
                })?
                .map_err(|e| {
                    ProxyDialError::hop(
                        hop_index,
                        ProxyDialErrorKind::TlsFailed,
                        format!("TLS handshake to {}:{}: {e}", hop.host, hop.port),
                    )
                })?;
            Ok(Box::new(tls))
        }
        UpstreamProxyScheme::Socks5 => socks5_handshake(stream, hop, timeout, hop_index).await,
    }
}

async fn tunnel_via_hop(
    stream: BoxedProxyStream,
    hop: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    failed_hop_index: Option<usize>,
) -> Result<BoxedProxyStream, ProxyDialError> {
    match hop.scheme {
        UpstreamProxyScheme::Http | UpstreamProxyScheme::Https => {
            http_connect_tunnel(
                stream,
                hop,
                target_host,
                target_port,
                timeout,
                failed_hop_index,
            )
            .await
        }
        UpstreamProxyScheme::Socks5 => {
            socks5_connect_tunnel(stream, target_host, target_port, timeout, failed_hop_index).await
        }
    }
}

fn make_err(
    failed_hop_index: Option<usize>,
    kind: ProxyDialErrorKind,
    msg: impl Into<String>,
) -> ProxyDialError {
    match failed_hop_index {
        Some(idx) => ProxyDialError::hop(idx, kind, msg),
        None => ProxyDialError::target(kind, msg),
    }
}

async fn http_connect_tunnel(
    stream: BoxedProxyStream,
    hop: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    failed_hop_index: Option<usize>,
) -> Result<BoxedProxyStream, ProxyDialError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = hop.proxy_auth_header() {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");

    let mut buffered = BufReader::new(stream);
    tokio::time::timeout(timeout, async {
        buffered.write_all(req.as_bytes()).await?;
        buffered.flush().await
    })
    .await
    .map_err(|_| {
        make_err(
            failed_hop_index,
            ProxyDialErrorKind::Timeout,
            format!("CONNECT write to {authority} timed out"),
        )
    })?
    .map_err(|e| {
        make_err(
            failed_hop_index,
            ProxyDialErrorKind::ConnectFailed,
            format!("CONNECT write to {authority}: {e}"),
        )
    })?;

    let status_line = tokio::time::timeout(timeout, read_http_head_bounded(&mut buffered))
        .await
        .map_err(|_| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::Timeout,
                format!("CONNECT response for {authority} timed out"),
            )
        })?
        .map_err(|e| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("CONNECT response read for {authority}: {e}"),
            )
        })?
        .ok_or_else(|| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::ConnectFailed,
                format!("proxy closed connection before CONNECT response for {authority}"),
            )
        })?;

    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        let kind = if code == 407 {
            ProxyDialErrorKind::AuthFailed
        } else {
            ProxyDialErrorKind::ConnectRejected
        };
        return Err(make_err(
            failed_hop_index,
            kind,
            format!("CONNECT {authority} rejected with `{}`", status_line.trim()),
        ));
    }

    Ok(Box::new(buffered))
}

async fn socks5_handshake(
    mut stream: BoxedProxyStream,
    hop: &UpstreamProxyConfig,
    timeout: Duration,
    hop_index: usize,
) -> Result<BoxedProxyStream, ProxyDialError> {
    let has_auth = hop.username.is_some();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    tokio::time::timeout(timeout, async {
        stream.write_all(greeting).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        ProxyDialError::hop(
            hop_index,
            ProxyDialErrorKind::Timeout,
            "SOCKS5 greeting write timed out",
        )
    })?
    .map_err(|e| {
        ProxyDialError::hop(
            hop_index,
            ProxyDialErrorKind::ConnectFailed,
            format!("SOCKS5 greeting write: {e}"),
        )
    })?;

    let mut method_resp = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut method_resp))
        .await
        .map_err(|_| {
            ProxyDialError::hop(
                hop_index,
                ProxyDialErrorKind::Timeout,
                "SOCKS5 method selection timed out",
            )
        })?
        .map_err(|e| {
            ProxyDialError::hop(
                hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("SOCKS5 method selection read: {e}"),
            )
        })?;

    if method_resp[0] != 0x05 {
        return Err(ProxyDialError::hop(
            hop_index,
            ProxyDialErrorKind::ProtocolError,
            format!("unexpected SOCKS version 0x{:02x}", method_resp[0]),
        ));
    }

    match method_resp[1] {
        0x00 => Ok(stream),
        0x02 => {
            let user = hop.username.as_deref().unwrap_or("");
            let pass = hop.password.as_deref().unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err(ProxyDialError::hop(
                    hop_index,
                    ProxyDialErrorKind::AuthFailed,
                    "SOCKS5 username/password exceeds 255 bytes",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01); // RFC 1929 subnegotiation version
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());

            tokio::time::timeout(timeout, async {
                stream.write_all(&auth_req).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| {
                ProxyDialError::hop(
                    hop_index,
                    ProxyDialErrorKind::Timeout,
                    "SOCKS5 auth write timed out",
                )
            })?
            .map_err(|e| {
                ProxyDialError::hop(
                    hop_index,
                    ProxyDialErrorKind::AuthFailed,
                    format!("SOCKS5 auth write: {e}"),
                )
            })?;

            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(timeout, stream.read_exact(&mut auth_resp))
                .await
                .map_err(|_| {
                    ProxyDialError::hop(
                        hop_index,
                        ProxyDialErrorKind::Timeout,
                        "SOCKS5 auth response timed out",
                    )
                })?
                .map_err(|e| {
                    ProxyDialError::hop(
                        hop_index,
                        ProxyDialErrorKind::AuthFailed,
                        format!("SOCKS5 auth response read: {e}"),
                    )
                })?;

            if auth_resp[1] != 0x00 {
                return Err(ProxyDialError::hop(
                    hop_index,
                    ProxyDialErrorKind::AuthFailed,
                    format!(
                        "SOCKS5 authentication rejected (status 0x{:02x})",
                        auth_resp[1]
                    ),
                ));
            }
            Ok(stream)
        }
        0xFF => Err(ProxyDialError::hop(
            hop_index,
            ProxyDialErrorKind::AuthFailed,
            "SOCKS5 server reported no acceptable auth methods",
        )),
        other => Err(ProxyDialError::hop(
            hop_index,
            ProxyDialErrorKind::ProtocolError,
            format!("unsupported SOCKS5 auth method 0x{other:02x}"),
        )),
    }
}

async fn socks5_connect_tunnel(
    mut stream: BoxedProxyStream,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    failed_hop_index: Option<usize>,
) -> Result<BoxedProxyStream, ProxyDialError> {
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0

    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(make_err(
                failed_hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("invalid SOCKS5 target host `{target_host}`"),
            ));
        }
        req.push(0x03); // Remote DNS resolution (socks5h semantics)
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    tokio::time::timeout(timeout, async {
        stream.write_all(&req).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        make_err(
            failed_hop_index,
            ProxyDialErrorKind::Timeout,
            format!("SOCKS5 CONNECT write for {target_host}:{target_port} timed out"),
        )
    })?
    .map_err(|e| {
        make_err(
            failed_hop_index,
            ProxyDialErrorKind::ConnectFailed,
            format!("SOCKS5 CONNECT write for {target_host}:{target_port}: {e}"),
        )
    })?;

    let mut head = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut head))
        .await
        .map_err(|_| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::Timeout,
                format!("SOCKS5 CONNECT reply for {target_host}:{target_port} timed out"),
            )
        })?
        .map_err(|e| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("SOCKS5 CONNECT reply read: {e}"),
            )
        })?;

    if head[0] != 0x05 {
        return Err(make_err(
            failed_hop_index,
            ProxyDialErrorKind::ProtocolError,
            format!("invalid SOCKS5 reply version 0x{:02x}", head[0]),
        ));
    }
    if head[1] != 0x00 {
        return Err(make_err(
            failed_hop_index,
            ProxyDialErrorKind::ConnectRejected,
            format!(
                "SOCKS5 CONNECT {target_host}:{target_port} failed: {} (0x{:02x})",
                socks5_reply_reason(head[1]),
                head[1]
            ),
        ));
    }

    // Consume variable-length BND.ADDR + BND.PORT cleanly.
    let addr_len = match head[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len_buf = [0u8; 1];
            tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
                .await
                .map_err(|_| {
                    make_err(
                        failed_hop_index,
                        ProxyDialErrorKind::Timeout,
                        "SOCKS5 BND.ADDR length read timed out",
                    )
                })?
                .map_err(|e| {
                    make_err(
                        failed_hop_index,
                        ProxyDialErrorKind::ProtocolError,
                        format!("SOCKS5 BND.ADDR length read: {e}"),
                    )
                })?;
            len_buf[0] as usize
        }
        other => {
            return Err(make_err(
                failed_hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("unknown SOCKS5 ATYP 0x{other:02x}"),
            ));
        }
    };
    let mut discard = vec![0u8; addr_len + 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut discard))
        .await
        .map_err(|_| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::Timeout,
                "SOCKS5 BND.ADDR payload read timed out",
            )
        })?
        .map_err(|e| {
            make_err(
                failed_hop_index,
                ProxyDialErrorKind::ProtocolError,
                format!("SOCKS5 BND.ADDR payload read: {e}"),
            )
        })?;

    Ok(stream)
}

fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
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
    let Some(first_line) = read_line_bounded(reader, MAX_CONNECT_HEADER_LINE_BYTES).await? else {
        return Ok(None);
    };
    let mut total_bytes = first_line.len();
    let mut header_count = 0usize;
    loop {
        let Some(header) = read_line_bounded(reader, MAX_CONNECT_HEADER_LINE_BYTES).await? else {
            return Ok(None);
        };
        total_bytes += header.len();
        if total_bytes > MAX_CONNECT_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http headers exceed max total bytes",
            ));
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_CONNECT_HEADERS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http header count exceeds limit",
            ));
        }
    }
    Ok(Some(first_line))
}

#[cfg(test)]
mod tests {
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    async fn spawn_http_connect_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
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
                    match TcpStream::connect(&target).await {
                        Ok(mut upstream) => {
                            let _ = reader
                                .get_mut()
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut reader, &mut upstream).await;
                        }
                        Err(_) => {
                            let _ = reader
                                .get_mut()
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    async fn spawn_https_connect_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls);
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
        (addr, handle)
    }

    async fn spawn_socks5_proxy(
        require_auth: Option<(&'static str, &'static str)>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if s.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if s.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if let Some((expected_user, expected_pass)) = require_auth {
                        if !methods.contains(&0x02) {
                            let _ = s.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x02]).await;
                        let mut ver_ulen = [0u8; 2];
                        if s.read_exact(&mut ver_ulen).await.is_err() {
                            return;
                        }
                        let mut ubuf = vec![0u8; ver_ulen[1] as usize];
                        if s.read_exact(&mut ubuf).await.is_err() {
                            return;
                        }
                        let mut plen = [0u8; 1];
                        if s.read_exact(&mut plen).await.is_err() {
                            return;
                        }
                        let mut pbuf = vec![0u8; plen[0] as usize];
                        if s.read_exact(&mut pbuf).await.is_err() {
                            return;
                        }
                        if ubuf == expected_user.as_bytes() && pbuf == expected_pass.as_bytes() {
                            let _ = s.write_all(&[0x01, 0x00]).await;
                        } else {
                            let _ = s.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                    } else {
                        let _ = s.write_all(&[0x05, 0x00]).await;
                    }

                    let mut req = [0u8; 4];
                    if s.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                        return;
                    }
                    let target_host = match req[3] {
                        0x01 => {
                            let mut b = [0u8; 4];
                            if s.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            std::net::Ipv4Addr::from(b).to_string()
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if s.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut d = vec![0u8; len[0] as usize];
                            if s.read_exact(&mut d).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&d).into_owned()
                        }
                        _ => return,
                    };
                    let mut port_buf = [0u8; 2];
                    if s.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }
                    let port = u16::from_be_bytes(port_buf);
                    match TcpStream::connect((target_host.as_str(), port)).await {
                        Ok(mut upstream) => {
                            let _ = s
                                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                        }
                        Err(_) => {
                            let _ = s
                                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn dials_three_hop_mixed_socks5_http_https_chain() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let (socks_addr, h1) = spawn_socks5_proxy(Some(("relay", "pw123"))).await;
        let (http_addr, h2) = spawn_http_connect_proxy().await;
        let (https_addr, h3) = spawn_https_connect_proxy().await;

        let hop1 =
            UpstreamProxyConfig::parse(&format!("socks5h://relay:pw123@{socks_addr}")).unwrap();
        let hop2 = UpstreamProxyConfig::parse(&format!("http://{http_addr}")).unwrap();
        let mut hop3 = UpstreamProxyConfig::parse(&format!("https://{https_addr}")).unwrap();
        hop3.insecure_skip_verify = true;

        // Also test edge RTT probing along the chain.
        let rtt_host_h1 = probe_edge_rtt(&[], &hop1, Duration::from_secs(3))
            .await
            .expect("probe host->socks5");
        assert!(rtt_host_h1 >= 1);
        let rtt_h1_h2 = probe_edge_rtt(std::slice::from_ref(&hop1), &hop2, Duration::from_secs(3))
            .await
            .expect("probe socks5->http");
        assert!(rtt_h1_h2 >= 1);
        let rtt_h2_h3 =
            probe_edge_rtt(&[hop1.clone(), hop2.clone()], &hop3, Duration::from_secs(3))
                .await
                .expect("probe http->https");
        assert!(rtt_h2_h3 >= 1);

        let mut stream = dial_through_proxy_chain(
            &[hop1, hop2, hop3],
            "127.0.0.1",
            echo_addr.port(),
            Duration::from_secs(5),
        )
        .await
        .expect("dial 3-hop chain");

        stream.write_all(b"MULTI_HOP_OK").await.unwrap();
        let mut buf = [0u8; 12];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"MULTI_HOP_OK");

        echo_task.await.unwrap();
        h1.abort();
        h2.abort();
        h3.abort();
    }

    #[tokio::test]
    async fn middle_hop_failure_reports_exact_hop_index() {
        let (http_addr, h1) = spawn_http_connect_proxy().await;
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let hop1 = UpstreamProxyConfig::parse(&format!("http://{http_addr}")).unwrap();
        let hop2 = UpstreamProxyConfig::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();

        let err =
            dial_through_proxy_chain(&[hop1, hop2], "example.com", 443, Duration::from_secs(3))
                .await
                .err()
                .expect("must fail when hop 1 is dead");
        assert_eq!(err.failed_hop_index, Some(1));
        h1.abort();
    }
}
