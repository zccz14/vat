use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Fail-closed L3/L4 egress policy enforced by the host proxy without TLS MITM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Allowed `host:port` destinations (lowercase host, exact port).
    pub allow_hosts: HashSet<String>,
    /// When false (default), loopback, link-local, unspecified, and RFC1918
    /// private IPs are blocked even after DNS resolution.
    pub allow_private_ips: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        let mut allow_hosts = HashSet::new();
        allow_hosts.insert("api.anthropic.com:443".to_string());
        allow_hosts.insert("claude.ai:443".to_string());
        allow_hosts.insert("console.anthropic.com:443".to_string());
        Self {
            allow_hosts,
            allow_private_ips: false,
        }
    }
}

impl EgressPolicy {
    pub fn with_allowed(hosts: impl IntoIterator<Item = String>, allow_private_ips: bool) -> Self {
        let allow_hosts = hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Self {
            allow_hosts,
            allow_private_ips,
        }
    }

    pub fn is_target_allowed(&self, host: &str, port: u16) -> bool {
        let key = format!("{}:{port}", host.to_ascii_lowercase());
        self.allow_hosts.contains(&key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub listen_addr: String,
    pub allowed_connections: u64,
    pub denied_connections: u64,
    pub allow_hosts: Vec<String>,
    pub allow_private_ips: bool,
}

#[derive(Default)]
struct EgressCounters {
    allowed: AtomicU64,
    denied: AtomicU64,
}

/// Fail-closed L3/L4 HTTP CONNECT TCP tunnel proxy.
///
/// Never performs TLS termination or injects CA certificates: allowed CONNECT
/// targets are bridged byte-for-byte with `tokio::io::copy_bidirectional`.
/// Non-CONNECT traffic, unlisted hosts, and host/LAN private IPs are rejected
/// fail-closed with `403 Forbidden`.
pub struct EgressProxy {
    local_addr: SocketAddr,
    policy: Arc<EgressPolicy>,
    counters: Arc<EgressCounters>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl EgressProxy {
    pub async fn bind(addr: SocketAddr, policy: EgressPolicy) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let policy = Arc::new(policy);
        let counters = Arc::new(EgressCounters::default());
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task_policy = Arc::clone(&policy);
        let task_counters = Arc::clone(&counters);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let policy = Arc::clone(&task_policy);
                                let counters = Arc::clone(&task_counters);
                                tokio::spawn(async move {
                                    handle_client(stream, policy, counters).await;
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

    pub fn stats(&self) -> EgressStats {
        let mut allow_hosts: Vec<String> = self.policy.allow_hosts.iter().cloned().collect();
        allow_hosts.sort();
        EgressStats {
            listen_addr: self.local_addr.to_string(),
            allowed_connections: self.counters.allowed.load(Ordering::Relaxed),
            denied_connections: self.counters.denied.load(Ordering::Relaxed),
            allow_hosts,
            allow_private_ips: self.policy.allow_private_ips,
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

async fn handle_client(
    stream: TcpStream,
    policy: Arc<EgressPolicy>,
    counters: Arc<EgressCounters>,
) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    match reader.read_line(&mut request_line).await {
        Ok(n) if n > 0 => {}
        _ => return,
    }

    // Drain remaining HTTP headers up to the blank line.
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if header == "\r\n" || header == "\n" {
                    break;
                }
            }
        }
    }

    let mut client = reader.into_inner();
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let Some((host, port)) = parse_authority(parts[1]) else {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    };

    if !policy.is_target_allowed(&host, port) {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let resolved: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => addrs.collect(),
        Err(_) => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
    };

    let target_addr = resolved
        .into_iter()
        .find(|addr| policy.allow_private_ips || !is_blocked_ip(addr.ip()));

    let Some(target_addr) = target_addr else {
        counters.denied.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let mut upstream = match TcpStream::connect(target_addr).await {
        Ok(s) => s,
        Err(_) => {
            counters.denied.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
    };

    counters.allowed.fetch_add(1, Ordering::Relaxed);
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_part) = authority.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port = port_part.parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 0b0100_0000)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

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

        // Send opaque bytes (simulating end-to-end TLS payload untouched by proxy).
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
}
