//! Fail-closed egress preflight probe & exit-timezone/locale alignment.
//!
//! Samples the actual exit IP, country code, and IANA timezone strictly through
//! the profile's configured upstream HTTP/HTTPS CONNECT proxy (never falling
//! back to direct host egress when an upstream proxy is configured). When
//! enabled on a profile, the L3/L4 egress gate remains closed until preflight
//! succeeds, and the detected timezone/locale can be injected as guest `TZ` and
//! `LANG` to match the network exit.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::clock::now_unix_ms;
use crate::egress::{
    ProxyRouteResolver, ResolvedProxyRoute, UpstreamProxyConfig, build_upstream_proxy_tls_config,
};
use crate::proxy_dial::dial_with_failover;

pub const DEFAULT_PREFLIGHT_ENDPOINTS: &[&str] = &["https://ipwho.is/", "https://ipapi.co/json/"];
const MAX_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightState {
    #[default]
    Unverified,
    Passed,
    Failed,
}

/// Persisted result of the most recent egress preflight probe for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPreflightStatus {
    pub state: PreflightState,
    pub checked_at_ms: i64,
    pub via_upstream_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Ordered hop labels used during the probe (populated when routed through a proxy chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_hops: Option<Vec<String>>,
}

impl EgressPreflightStatus {
    pub fn unverified(proxy: Option<&UpstreamProxyConfig>) -> Self {
        Self {
            state: PreflightState::Unverified,
            checked_at_ms: 0,
            via_upstream_proxy: proxy.is_some(),
            proxy_redacted: proxy.map(UpstreamProxyConfig::redacted_url),
            exit_ip: None,
            country_code: None,
            timezone: None,
            locale: None,
            probe_endpoint: None,
            latency_ms: None,
            error: None,
            route_hops: None,
        }
    }

    pub fn is_passed(&self) -> bool {
        self.state == PreflightState::Passed
    }
}

/// Validates and normalizes an IANA timezone name (e.g. `America/Los_Angeles`, `Asia/Tokyo`, `UTC`).
pub fn sanitize_timezone(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains("..") {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validates and normalizes a POSIX UTF-8 locale identifier (e.g. `en_US.UTF-8`, `ja_JP.UTF-8`).
pub fn sanitize_locale(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Maps an ISO 3166-1 alpha-2 country code to a realistic UTF-8 guest locale.
pub fn locale_for_country_code(code: &str) -> String {
    match code.trim().to_ascii_uppercase().as_str() {
        "US" => "en_US.UTF-8",
        "GB" | "UK" => "en_GB.UTF-8",
        "CA" => "en_CA.UTF-8",
        "AU" => "en_AU.UTF-8",
        "NZ" => "en_NZ.UTF-8",
        "IE" => "en_IE.UTF-8",
        "SG" => "en_SG.UTF-8",
        "JP" => "ja_JP.UTF-8",
        "KR" => "ko_KR.UTF-8",
        "TW" => "zh_TW.UTF-8",
        "HK" => "zh_HK.UTF-8",
        "DE" | "AT" => "de_DE.UTF-8",
        "CH" => "de_CH.UTF-8",
        "FR" => "fr_FR.UTF-8",
        "NL" => "nl_NL.UTF-8",
        "ES" => "es_ES.UTF-8",
        "IT" => "it_IT.UTF-8",
        "BR" => "pt_BR.UTF-8",
        "SE" => "sv_SE.UTF-8",
        _ => "en_US.UTF-8",
    }
    .to_string()
}

/// Executes an egress preflight check over `upstream_proxy` (strictly fail-closed,
/// never falling back to direct egress when an upstream proxy is configured).
pub async fn run_egress_preflight(
    upstream_proxy: Option<&UpstreamProxyConfig>,
    probe_urls: Option<&[String]>,
    timeout: Duration,
) -> EgressPreflightStatus {
    match upstream_proxy {
        Some(cfg) => {
            let route = ResolvedProxyRoute {
                hop_ids: Vec::new(),
                hop_labels: vec![cfg.redacted_url()],
                hops: vec![cfg.clone()],
                estimated_rtt_ms: None,
            };
            run_egress_preflight_with_routes(&[route], None, probe_urls, timeout).await
        }
        None => run_egress_preflight_direct(probe_urls, timeout).await,
    }
}

/// Executes an egress preflight check across ordered multi-hop candidate routes
/// (strictly fail-closed; reports edge failures/successes back to `resolver`).
pub async fn run_egress_preflight_with_routes(
    routes: &[ResolvedProxyRoute],
    resolver: Option<&dyn ProxyRouteResolver>,
    probe_urls: Option<&[String]>,
    timeout: Duration,
) -> EgressPreflightStatus {
    let urls: Vec<String> = match probe_urls {
        Some(custom) if !custom.is_empty() => custom.to_vec(),
        _ => DEFAULT_PREFLIGHT_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let proxy_redacted = routes
        .first()
        .and_then(|r| r.hops.last())
        .map(UpstreamProxyConfig::redacted_url);
    if routes.is_empty() {
        return EgressPreflightStatus {
            state: PreflightState::Failed,
            checked_at_ms: now_unix_ms(),
            via_upstream_proxy: true,
            proxy_redacted,
            exit_ip: None,
            country_code: None,
            timezone: None,
            locale: None,
            probe_endpoint: urls.first().cloned(),
            latency_ms: None,
            error: Some("no candidate proxy routes available".to_string()),
            route_hops: None,
        };
    }

    let mut last_error = "no probe endpoints configured".to_string();
    for url in &urls {
        let start = Instant::now();
        match tokio::time::timeout(
            timeout,
            probe_single_url_via_routes(url, routes, resolver, timeout),
        )
        .await
        {
            Ok(Ok((sample, hop_labels))) => {
                let latency_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let locale = sample
                    .country_code
                    .as_deref()
                    .map(locale_for_country_code)
                    .or_else(|| Some("en_US.UTF-8".to_string()));
                return EgressPreflightStatus {
                    state: PreflightState::Passed,
                    checked_at_ms: now_unix_ms(),
                    via_upstream_proxy: true,
                    proxy_redacted,
                    exit_ip: sample.exit_ip,
                    country_code: sample.country_code,
                    timezone: sample.timezone,
                    locale,
                    probe_endpoint: Some(url.clone()),
                    latency_ms: Some(latency_ms),
                    error: None,
                    route_hops: if hop_labels.is_empty() {
                        None
                    } else {
                        Some(hop_labels)
                    },
                };
            }
            Ok(Err(err)) => {
                last_error = format!("{url}: {err}");
            }
            Err(_) => {
                last_error = format!("{url}: timed out after {}ms", timeout.as_millis());
            }
        }
    }

    EgressPreflightStatus {
        state: PreflightState::Failed,
        checked_at_ms: now_unix_ms(),
        via_upstream_proxy: true,
        proxy_redacted,
        exit_ip: None,
        country_code: None,
        timezone: None,
        locale: None,
        probe_endpoint: urls.first().cloned(),
        latency_ms: None,
        error: Some(last_error),
        route_hops: None,
    }
}

async fn run_egress_preflight_direct(
    probe_urls: Option<&[String]>,
    timeout: Duration,
) -> EgressPreflightStatus {
    let urls: Vec<String> = match probe_urls {
        Some(custom) if !custom.is_empty() => custom.to_vec(),
        _ => DEFAULT_PREFLIGHT_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let mut last_error = "no probe endpoints configured".to_string();

    for url in &urls {
        let start = Instant::now();
        match tokio::time::timeout(timeout, probe_single_url_direct(url)).await {
            Ok(Ok(sample)) => {
                let latency_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let locale = sample
                    .country_code
                    .as_deref()
                    .map(locale_for_country_code)
                    .or_else(|| Some("en_US.UTF-8".to_string()));
                return EgressPreflightStatus {
                    state: PreflightState::Passed,
                    checked_at_ms: now_unix_ms(),
                    via_upstream_proxy: false,
                    proxy_redacted: None,
                    exit_ip: sample.exit_ip,
                    country_code: sample.country_code,
                    timezone: sample.timezone,
                    locale,
                    probe_endpoint: Some(url.clone()),
                    latency_ms: Some(latency_ms),
                    error: None,
                    route_hops: None,
                };
            }
            Ok(Err(err)) => {
                last_error = format!("{url}: {err}");
            }
            Err(_) => {
                last_error = format!("{url}: timed out after {}ms", timeout.as_millis());
            }
        }
    }

    EgressPreflightStatus {
        state: PreflightState::Failed,
        checked_at_ms: now_unix_ms(),
        via_upstream_proxy: false,
        proxy_redacted: None,
        exit_ip: None,
        country_code: None,
        timezone: None,
        locale: None,
        probe_endpoint: urls.first().cloned(),
        latency_ms: None,
        error: Some(last_error),
        route_hops: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeSample {
    exit_ip: Option<String>,
    country_code: Option<String>,
    timezone: Option<String>,
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_probe_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme `{trimmed}`"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, after) = bracketed
            .split_once(']')
            .ok_or_else(|| format!("unterminated IPv6 host in `{trimmed}`"))?;
        let p = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port `{port_str}`"))?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port `{port_str}`"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(format!("missing host in `{trimmed}`"));
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        path,
    })
}

async fn probe_single_url_direct(url: &str) -> Result<ProbeSample, String> {
    let parsed = parse_probe_url(url)?;
    let body = fetch_direct(&parsed).await?;
    parse_geo_json(&body)
}

async fn probe_single_url_via_routes(
    url: &str,
    routes: &[ResolvedProxyRoute],
    resolver: Option<&dyn ProxyRouteResolver>,
    timeout: Duration,
) -> Result<(ProbeSample, Vec<String>), String> {
    let parsed = parse_probe_url(url)?;
    let dialed = dial_with_failover(routes, resolver, &parsed.host, parsed.port, timeout)
        .await
        .map_err(|e| e.message)?;
    let hop_labels = dialed.route.hop_labels;
    let body = if parsed.https {
        let tls = wrap_target_tls(dialed.stream, &parsed.host).await?;
        send_http_get(tls, &parsed).await?
    } else {
        send_http_get(dialed.stream, &parsed).await?
    };
    let sample = parse_geo_json(&body)?;
    Ok((sample, hop_labels))
}

async fn fetch_direct(parsed: &ParsedUrl) -> Result<String, String> {
    let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    if parsed.https {
        let tls = wrap_target_tls(tcp, &parsed.host).await?;
        send_http_get(tls, parsed).await
    } else {
        send_http_get(tcp, parsed).await
    }
}

async fn wrap_target_tls<S>(
    stream: S,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tls_cfg = build_upstream_proxy_tls_config(false)?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid probe TLS SNI `{host}`: {e}"))?;
    TlsConnector::from(Arc::new(tls_cfg))
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("probe TLS handshake failed: {e}"))
}

async fn send_http_get<S>(mut stream: S, parsed: &ParsedUrl) -> Result<String, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.7.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        parsed.path
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTP GET write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut limited = stream.take(MAX_PROBE_RESPONSE_BYTES as u64);
    limited
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("HTTP GET read failed: {e}"))?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from probe endpoint".to_string())?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(format!(
            "probe endpoint returned HTTP {code} ({})",
            status_line.trim()
        ));
    }
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body_bytes = &raw[sep + 4..];
    if is_chunked {
        decode_chunked(body_bytes)
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..pos])
            .map_err(|e| format!("invalid chunk header: {e}"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("invalid chunk size `{size_str}`: {e}"))?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if let Some(rest) = data.strip_prefix(b"\r\n") {
            data = rest;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn parse_geo_json(body: &str) -> Result<ProbeSample, String> {
    let val: Value =
        serde_json::from_str(body.trim()).map_err(|e| format!("invalid geo JSON: {e}"))?;
    if val.get("success").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("probe reported failure");
        return Err(msg.to_string());
    }
    let exit_ip = val
        .get("ip")
        .or_else(|| val.get("query"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let country_code = val
        .get("country_code")
        .or_else(|| val.get("countryCode"))
        .or_else(|| val.get("country"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_uppercase());
    let timezone = val
        .get("timezone")
        .and_then(|tz| tz.as_str().or_else(|| tz.get("id").and_then(Value::as_str)))
        .and_then(sanitize_timezone);

    if exit_ip.is_none() && timezone.is_none() {
        return Err("probe JSON contained neither exit IP nor timezone".to_string());
    }
    Ok(ProbeSample {
        exit_ip,
        country_code,
        timezone,
    })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn parses_ipwhois_and_ipapi_payloads() {
        let s1 = parse_geo_json(
            r#"{"success":true,"ip":"198.51.100.42","country_code":"JP","timezone":{"id":"Asia/Tokyo"}}"#,
        )
        .expect("parse ipwho.is");
        assert_eq!(s1.exit_ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(s1.country_code.as_deref(), Some("JP"));
        assert_eq!(s1.timezone.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(locale_for_country_code("JP"), "ja_JP.UTF-8");

        let s2 = parse_geo_json(
            r#"{"ip":"203.0.113.7","country":"US","timezone":"America/Los_Angeles"}"#,
        )
        .expect("parse ipapi.co");
        assert_eq!(s2.exit_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(s2.country_code.as_deref(), Some("US"));
        assert_eq!(s2.timezone.as_deref(), Some("America/Los_Angeles"));
        assert_eq!(locale_for_country_code("US"), "en_US.UTF-8");
    }

    #[test]
    fn sanitizes_timezone_and_locale_strictly() {
        assert_eq!(
            sanitize_timezone("America/New_York").as_deref(),
            Some("America/New_York")
        );
        assert!(sanitize_timezone("../etc/passwd").is_none());
        assert!(sanitize_timezone("Asia/Tokyo;id").is_none());
        assert_eq!(
            sanitize_locale("ja_JP.UTF-8").as_deref(),
            Some("ja_JP.UTF-8")
        );
        assert!(sanitize_locale("en_US;whoami").is_none());
    }

    #[tokio::test]
    async fn preflight_tunnels_through_upstream_proxy_and_fails_closed_when_proxy_down() {
        // Local mock geo JSON HTTP server.
        let geo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let geo_addr = geo_listener.local_addr().unwrap();
        let geo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = geo_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"success":true,"ip":"198.51.100.88","country_code":"GB","timezone":{"id":"Europe/London"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // Local mock HTTP CONNECT proxy verifying Basic auth.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            if let Ok((stream, _)) = proxy_listener.accept().await {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).await.unwrap();
                let target = req_line.split_whitespace().nth(1).unwrap().to_string();
                let mut saw_auth = false;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).await.unwrap();
                    if hdr
                        .to_ascii_lowercase()
                        .starts_with("proxy-authorization: basic ")
                    {
                        saw_auth = true;
                    }
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }
                assert!(saw_auth, "expected Proxy-Authorization header");
                let mut upstream = TcpStream::connect(&target).await.unwrap();
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut client = reader.into_inner();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let proxy_cfg =
            UpstreamProxyConfig::parse(&format!("http://alice:secret@{proxy_addr}")).unwrap();
        let probe_urls = vec![format!("http://{geo_addr}/geo")];
        let res =
            run_egress_preflight(Some(&proxy_cfg), Some(&probe_urls), Duration::from_secs(5)).await;
        assert_eq!(res.state, PreflightState::Passed, "err={:?}", res.error);
        assert!(res.via_upstream_proxy);
        assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.88"));
        assert_eq!(res.country_code.as_deref(), Some("GB"));
        assert_eq!(res.timezone.as_deref(), Some("Europe/London"));
        assert_eq!(res.locale.as_deref(), Some("en_GB.UTF-8"));

        geo_task.abort();
        proxy_task.abort();

        // Fail-closed test: closed proxy port MUST fail, never fall back to direct geo server.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_proxy = UpstreamProxyConfig::parse(&format!("http://{dead_addr}")).unwrap();
        let failed =
            run_egress_preflight(Some(&dead_proxy), Some(&probe_urls), Duration::from_secs(3))
                .await;
        assert_eq!(failed.state, PreflightState::Failed);
        assert!(failed.exit_ip.is_none());
        assert!(failed.error.is_some());
    }
}
