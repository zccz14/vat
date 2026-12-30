//! Host-side native OpenTelemetry (OTLP/HTTP JSON) telemetry collector.
//!
//! Collects official side-channel metrics and log events pushed natively by
//! unmodified Claude Code (`CLAUDE_CODE_ENABLE_TELEMETRY=1`, `http/json`) and
//! OpenAI Codex CLI (`[otel]` `otlp-http` `protocol = "json"`), without any
//! TLS MITM, custom CA injection, or `BASE_URL` endpoint modification.
//!
//! Supports both loopback TCP (host process/userns) and per-VM `AF_VSOCK`
//! streams (Linux KVM MicroVM, where the host attributes batches directly by
//! hardware `peer_cid` -> `vat_id`).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::transcript::TokenUsage;

const MAX_OTEL_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_OTEL_HEADERS: usize = 64;
const MAX_OTEL_VAT_BUCKETS: usize = 256;
const MAX_OTEL_CONCURRENT: usize = 64;
const MAX_OTEL_CHUNKS: usize = 4096;
const OTEL_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OTEL_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Per-Vat aggregated OTLP telemetry snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VatOtelMetrics {
    pub api_requests: u64,
    pub api_errors: u64,
    pub token_usage: TokenUsage,
    pub estimated_cost_usd: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_model: BTreeMap<String, TokenUsage>,
}

/// Host-wide aggregated OTLP telemetry summary exposed via `/v1/vats` and `/v1/telemetry`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OtelSummary {
    pub listen_addr: String,
    pub ingested_batches: u64,
    pub api_requests: u64,
    pub api_errors: u64,
    pub token_usage: TokenUsage,
    pub estimated_cost_usd: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_model: BTreeMap<String, TokenUsage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_vat: BTreeMap<String, VatOtelMetrics>,
}

#[derive(Default)]
struct VatBucket {
    log_api_requests: u64,
    log_api_errors: u64,
    metric_api_requests: u64,
    metric_api_errors: u64,
    log_usage: TokenUsage,
    metric_usage: TokenUsage,
    log_by_model: BTreeMap<String, TokenUsage>,
    metric_by_model: BTreeMap<String, TokenUsage>,
    log_cost_usd: f64,
    metric_cost_usd: f64,
    /// Tracks high-water marks for cumulative OTLP counters keyed by `(metric, model, kind)`.
    cumulative_u64: HashMap<(String, String, String), u64>,
    cumulative_f64: HashMap<(String, String, String), f64>,
}

impl VatBucket {
    fn snapshot(&self) -> VatOtelMetrics {
        let use_logs = !self.log_usage.is_empty();
        let token_usage = if use_logs {
            self.log_usage.clone()
        } else {
            self.metric_usage.clone()
        };
        let by_model = if !self.log_by_model.is_empty() {
            self.log_by_model.clone()
        } else {
            self.metric_by_model.clone()
        };
        let estimated_cost_usd = if self.log_cost_usd > 0.0 {
            self.log_cost_usd
        } else {
            self.metric_cost_usd
        };
        VatOtelMetrics {
            api_requests: self.log_api_requests.max(self.metric_api_requests),
            api_errors: self.log_api_errors.max(self.metric_api_errors),
            token_usage,
            estimated_cost_usd,
            by_model,
        }
    }
}

#[derive(Default)]
struct CollectorState {
    ingested_batches: u64,
    vats: BTreeMap<String, VatBucket>,
}

/// Shared handle allowing both the loopback TCP collector and KVM `AF_VSOCK`
/// accept loops to ingest OTLP/HTTP JSON requests into the same telemetry ledger.
#[derive(Clone)]
pub struct OtelHandler {
    state: Arc<RwLock<CollectorState>>,
    conn_limit: Arc<Semaphore>,
}

impl OtelHandler {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(CollectorState::default())),
            conn_limit: Arc::new(Semaphore::new(MAX_OTEL_CONCURRENT)),
        }
    }

    pub fn summary(&self, listen_addr: String) -> OtelSummary {
        let guard = self.state.read().expect("otel state lock");
        let mut out = OtelSummary {
            listen_addr,
            ingested_batches: guard.ingested_batches,
            ..OtelSummary::default()
        };
        for (vat_id, bucket) in &guard.vats {
            let snap = bucket.snapshot();
            out.api_requests = out.api_requests.saturating_add(snap.api_requests);
            out.api_errors = out.api_errors.saturating_add(snap.api_errors);
            out.token_usage.add_assign(&snap.token_usage);
            out.estimated_cost_usd += snap.estimated_cost_usd;
            for (model, usage) in &snap.by_model {
                out.by_model
                    .entry(model.clone())
                    .or_default()
                    .add_assign(usage);
            }
            out.by_vat.insert(vat_id.clone(), snap);
        }
        out
    }

    /// Serves one HTTP/1.1 OTLP/JSON request over any bidirectional stream
    /// (loopback TCP or KVM `AF_VSOCK`).
    pub async fn handle_stream<S>(&self, mut stream: S, bound_vat_id: Option<String>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(_permit) = Arc::clone(&self.conn_limit).try_acquire_owned() else {
            let _ =
                write_http_response(&mut stream, 503, r#"{"error":"too many connections"}"#).await;
            return;
        };
        let mut reader = BufReader::new(stream);
        let req_line = match tokio::time::timeout(
            OTEL_READ_TIMEOUT,
            read_otel_line_bounded(&mut reader, MAX_OTEL_HEADER_LINE_BYTES),
        )
        .await
        {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => return,
            Ok(Err(_)) => {
                let mut client = reader.into_inner();
                let _ = write_http_response(&mut client, 431, "{}").await;
                return;
            }
            Err(_) => {
                let mut client = reader.into_inner();
                let _ = write_http_response(&mut client, 408, "{}").await;
                return;
            }
        };

        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            let mut client = reader.into_inner();
            let _ = write_http_response(&mut client, 400, "{}").await;
            return;
        }
        let method = parts[0];
        let raw_path = parts[1].split('?').next().unwrap_or(parts[1]);

        let mut content_length: usize = 0;
        let mut chunked = false;
        let mut header_vat_id: Option<String> = None;
        let mut header_count = 0usize;

        loop {
            let line = match tokio::time::timeout(
                OTEL_READ_TIMEOUT,
                read_otel_line_bounded(&mut reader, MAX_OTEL_HEADER_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => return,
                Ok(Err(_)) => {
                    let mut client = reader.into_inner();
                    let _ = write_http_response(&mut client, 431, "{}").await;
                    return;
                }
                Err(_) => return,
            };
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_OTEL_HEADERS {
                let mut client = reader.into_inner();
                let _ = write_http_response(&mut client, 431, "{}").await;
                return;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if key == "content-length" {
                    content_length = val.parse().unwrap_or(0);
                } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if key == "x-vat-id" && !val.is_empty() && val.len() <= 128 {
                    header_vat_id = Some(val.to_string());
                }
            }
        }

        if !method.eq_ignore_ascii_case("POST") {
            let mut client = reader.into_inner();
            let _ = write_http_response(&mut client, 405, "{}").await;
            return;
        }

        let body = if chunked {
            match read_chunked_body(&mut reader, MAX_OTEL_BODY_BYTES).await {
                Ok(b) => b,
                Err(_) => {
                    let mut client = reader.into_inner();
                    let _ = write_http_response(&mut client, 400, "{}").await;
                    return;
                }
            }
        } else {
            if content_length > MAX_OTEL_BODY_BYTES {
                let mut client = reader.into_inner();
                let _ = write_http_response(&mut client, 413, "{}").await;
                return;
            }
            let mut buf = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut buf).await.is_err() {
                return;
            }
            buf
        };

        let mut client = reader.into_inner();
        let vat_id_hint = bound_vat_id.or(header_vat_id);

        if raw_path.ends_with("/v1/metrics") {
            match serde_json::from_slice::<Value>(&body) {
                Ok(val) => {
                    self.ingest_metrics_json(&val, vat_id_hint.as_deref());
                    let _ = write_http_response(&mut client, 200, r#"{"partialSuccess":{}}"#).await;
                }
                Err(_) => {
                    let _ =
                        write_http_response(&mut client, 400, r#"{"error":"invalid json"}"#).await;
                }
            }
        } else if raw_path.ends_with("/v1/logs") {
            match serde_json::from_slice::<Value>(&body) {
                Ok(val) => {
                    self.ingest_logs_json(&val, vat_id_hint.as_deref());
                    let _ = write_http_response(&mut client, 200, r#"{"partialSuccess":{}}"#).await;
                }
                Err(_) => {
                    let _ =
                        write_http_response(&mut client, 400, r#"{"error":"invalid json"}"#).await;
                }
            }
        } else if raw_path.ends_with("/v1/traces") {
            // Accept trace spans gracefully even when only logs/metrics are tracked.
            let _ = write_http_response(&mut client, 200, r#"{"partialSuccess":{}}"#).await;
        } else {
            let _ = write_http_response(&mut client, 404, "{}").await;
        }
    }

    /// Ingests an OTLP/HTTP JSON `ExportMetricsServiceRequest` payload.
    pub fn ingest_metrics_json(&self, payload: &Value, vat_id_hint: Option<&str>) {
        let mut state = self.state.write().expect("otel state lock");
        state.ingested_batches = state.ingested_batches.saturating_add(1);

        let Some(resource_metrics) = payload.get("resourceMetrics").and_then(Value::as_array)
        else {
            return;
        };
        for rm in resource_metrics {
            let res_attrs =
                extract_otel_attrs(rm.get("resource").and_then(|r| r.get("attributes")));
            let vat_id = resolve_vat_id(vat_id_hint, &res_attrs);
            let bucket_key =
                if state.vats.contains_key(&vat_id) || state.vats.len() < MAX_OTEL_VAT_BUCKETS {
                    vat_id
                } else {
                    "_overflow".to_string()
                };
            let bucket = state.vats.entry(bucket_key).or_default();

            let Some(scope_metrics) = rm.get("scopeMetrics").and_then(Value::as_array) else {
                continue;
            };
            for sm in scope_metrics {
                let Some(metrics) = sm.get("metrics").and_then(Value::as_array) else {
                    continue;
                };
                for metric in metrics {
                    let name = metric.get("name").and_then(Value::as_str).unwrap_or("");
                    ingest_single_metric(bucket, name, metric);
                }
            }
        }
    }

    /// Ingests an OTLP/HTTP JSON `ExportLogsServiceRequest` payload.
    pub fn ingest_logs_json(&self, payload: &Value, vat_id_hint: Option<&str>) {
        let mut state = self.state.write().expect("otel state lock");
        state.ingested_batches = state.ingested_batches.saturating_add(1);

        let Some(resource_logs) = payload.get("resourceLogs").and_then(Value::as_array) else {
            return;
        };
        for rl in resource_logs {
            let res_attrs =
                extract_otel_attrs(rl.get("resource").and_then(|r| r.get("attributes")));
            let vat_id = resolve_vat_id(vat_id_hint, &res_attrs);
            let bucket_key =
                if state.vats.contains_key(&vat_id) || state.vats.len() < MAX_OTEL_VAT_BUCKETS {
                    vat_id
                } else {
                    "_overflow".to_string()
                };
            let bucket = state.vats.entry(bucket_key).or_default();

            let Some(scope_logs) = rl.get("scopeLogs").and_then(Value::as_array) else {
                continue;
            };
            for sl in scope_logs {
                let Some(records) = sl.get("logRecords").and_then(Value::as_array) else {
                    continue;
                };
                for rec in records {
                    ingest_single_log_record(bucket, rec);
                }
            }
        }
    }
}

impl Default for OtelHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Loopback OTLP/HTTP JSON collector bound on host `127.0.0.1:0`.
pub struct OtelCollector {
    local_addr: SocketAddr,
    handler: OtelHandler,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl OtelCollector {
    pub async fn bind(addr: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let handler = OtelHandler::new();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task_handler = handler.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let h = task_handler.clone();
                                tokio::spawn(async move {
                                    h.handle_stream(stream, None).await;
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
            handler,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn handler(&self) -> OtelHandler {
        self.handler.clone()
    }

    pub fn summary(&self) -> OtelSummary {
        self.handler.summary(self.local_addr.to_string())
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

impl Drop for OtelCollector {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn ingest_single_metric(bucket: &mut VatBucket, name: &str, metric: &Value) {
    let (points, is_cumulative) = if let Some(sum) = metric.get("sum") {
        let cumulative = sum
            .get("aggregationTemporality")
            .and_then(Value::as_u64)
            .unwrap_or(2)
            == 2;
        (sum.get("dataPoints").and_then(Value::as_array), cumulative)
    } else if let Some(gauge) = metric.get("gauge") {
        (gauge.get("dataPoints").and_then(Value::as_array), false)
    } else if let Some(hist) = metric.get("histogram") {
        let cumulative = hist
            .get("aggregationTemporality")
            .and_then(Value::as_u64)
            .unwrap_or(2)
            == 2;
        (hist.get("dataPoints").and_then(Value::as_array), cumulative)
    } else {
        (None, false)
    };

    let Some(points) = points else {
        return;
    };

    for dp in points {
        let attrs = extract_otel_attrs(dp.get("attributes"));
        let model = attrs
            .get("model")
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        match name {
            "claude_code.token.usage" | "codex.turn.token_usage" | "turn.token_usage" => {
                let kind = attrs
                    .get("type")
                    .or_else(|| attrs.get("token_type"))
                    .map(String::as_str)
                    .unwrap_or("");
                let raw = datapoint_u64(dp);
                let delta = if is_cumulative {
                    let key = (name.to_string(), model.clone(), kind.to_string());
                    let prev = bucket.cumulative_u64.get(&key).copied().unwrap_or(0);
                    if raw >= prev {
                        bucket.cumulative_u64.insert(key, raw);
                        raw - prev
                    } else {
                        bucket.cumulative_u64.insert(key, raw);
                        raw
                    }
                } else {
                    raw
                };
                if delta == 0 {
                    continue;
                }
                let mut u = TokenUsage::default();
                match kind {
                    "input" => u.input_tokens = delta,
                    "output" => u.output_tokens = delta,
                    "cacheRead" | "cache_read" | "cached_input" => {
                        u.cache_read_input_tokens = delta
                    }
                    "cacheCreation" | "cache_creation" | "cache_write_input" => {
                        u.cache_creation_input_tokens = delta
                    }
                    "reasoning_output" | "reasoning" => u.reasoning_output_tokens = delta,
                    _ => continue,
                }
                bucket.metric_usage.add_assign(&u);
                if model != "unknown" {
                    bucket
                        .metric_by_model
                        .entry(model)
                        .or_default()
                        .add_assign(&u);
                }
            }
            "claude_code.cost.usage" => {
                let raw = datapoint_f64(dp);
                let delta = if is_cumulative {
                    let key = (name.to_string(), model, "cost".to_string());
                    let prev = bucket.cumulative_f64.get(&key).copied().unwrap_or(0.0);
                    if raw >= prev {
                        bucket.cumulative_f64.insert(key, raw);
                        raw - prev
                    } else {
                        bucket.cumulative_f64.insert(key, raw);
                        raw
                    }
                } else {
                    raw
                };
                if delta > 0.0 {
                    bucket.metric_cost_usd += delta;
                }
            }
            "codex.api_request" | "api_request" => {
                let status = attrs.get("status").cloned().unwrap_or_default();
                let success = attrs.get("success").cloned().unwrap_or_default();
                let raw = datapoint_u64(dp);
                let delta = if is_cumulative {
                    let key = (name.to_string(), model, format!("{status}:{success}"));
                    let prev = bucket.cumulative_u64.get(&key).copied().unwrap_or(0);
                    let d = raw.saturating_sub(prev);
                    bucket.cumulative_u64.insert(key, raw);
                    d
                } else {
                    raw
                };
                bucket.metric_api_requests = bucket.metric_api_requests.saturating_add(delta);
                let is_err = success.eq_ignore_ascii_case("false")
                    || status.parse::<u16>().is_ok_and(|c| c >= 400);
                if is_err {
                    bucket.metric_api_errors = bucket.metric_api_errors.saturating_add(delta);
                }
            }
            _ => {}
        }
    }
}

fn ingest_single_log_record(bucket: &mut VatBucket, rec: &Value) {
    let attrs = extract_otel_attrs(rec.get("attributes"));
    let event_name = attrs
        .get("event.name")
        .map(String::as_str)
        .or_else(|| {
            rec.get("body")
                .and_then(|b| b.get("stringValue"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");

    let model = attrs
        .get("model")
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());

    match event_name {
        "claude_code.api_request" => {
            bucket.log_api_requests = bucket.log_api_requests.saturating_add(1);
            let status_code = attr_u64(&attrs, &["http.response.status_code", "status_code"]);
            if status_code >= 400 || attrs.get("error").is_some_and(|e| !e.is_empty()) {
                bucket.log_api_errors = bucket.log_api_errors.saturating_add(1);
            }
            let usage = TokenUsage {
                input_tokens: attr_u64(&attrs, &["input_tokens"]),
                output_tokens: attr_u64(&attrs, &["output_tokens"]),
                cache_creation_input_tokens: attr_u64(
                    &attrs,
                    &["cache_creation_tokens", "cache_creation_input_tokens"],
                ),
                cache_read_input_tokens: attr_u64(
                    &attrs,
                    &["cache_read_tokens", "cache_read_input_tokens"],
                ),
                reasoning_output_tokens: attr_u64(&attrs, &["reasoning_output_tokens"]),
            };
            if !usage.is_empty() {
                bucket.log_usage.add_assign(&usage);
                if model != "unknown" {
                    bucket
                        .log_by_model
                        .entry(model)
                        .or_default()
                        .add_assign(&usage);
                }
            }
            let cost = attr_f64(&attrs, &["cost_usd"]);
            if cost > 0.0 {
                bucket.log_cost_usd += cost;
            }
        }
        "codex.api_request" => {
            bucket.log_api_requests = bucket.log_api_requests.saturating_add(1);
            let status_code = attr_u64(&attrs, &["http.response.status_code", "status_code"]);
            if status_code >= 400 || attrs.get("error.message").is_some_and(|e| !e.is_empty()) {
                bucket.log_api_errors = bucket.log_api_errors.saturating_add(1);
            }
        }
        "codex.sse_event" => {
            let kind = attrs.get("event.kind").map(String::as_str).unwrap_or("");
            let usage = TokenUsage {
                input_tokens: attr_u64(&attrs, &["input_token_count", "input_tokens"]),
                output_tokens: attr_u64(&attrs, &["output_token_count", "output_tokens"]),
                cache_creation_input_tokens: attr_u64(&attrs, &["cache_write_token_count"]),
                cache_read_input_tokens: attr_u64(&attrs, &["cached_token_count"]),
                reasoning_output_tokens: attr_u64(&attrs, &["reasoning_token_count"]),
            };
            if (kind == "response.completed" || !usage.is_empty()) && !usage.is_empty() {
                bucket.log_usage.add_assign(&usage);
                if model != "unknown" {
                    bucket
                        .log_by_model
                        .entry(model)
                        .or_default()
                        .add_assign(&usage);
                }
            }
        }
        _ => {}
    }
}

fn resolve_vat_id(hint: Option<&str>, res_attrs: &BTreeMap<String, String>) -> String {
    if let Some(h) = hint
        && !h.is_empty()
    {
        return h.to_string();
    }
    res_attrs
        .get("vat.id")
        .or_else(|| res_attrs.get("session.id"))
        .cloned()
        .unwrap_or_else(|| "unknown".to_string())
}

fn extract_otel_attrs(arr: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(items) = arr.and_then(Value::as_array) else {
        return map;
    };
    for item in items {
        let Some(key) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        let Some(val) = item.get("value") else {
            continue;
        };
        let extracted = val
            .get("stringValue")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                val.get("intValue").and_then(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                })
            })
            .or_else(|| {
                val.get("doubleValue")
                    .and_then(Value::as_f64)
                    .map(|f| f.to_string())
            })
            .or_else(|| {
                val.get("boolValue")
                    .and_then(Value::as_bool)
                    .map(|b| b.to_string())
            });
        if let Some(s) = extracted {
            map.insert(key.to_string(), s);
        }
    }
    map
}

fn attr_u64(attrs: &BTreeMap<String, String>, keys: &[&str]) -> u64 {
    for k in keys {
        if let Some(v) = attrs.get(*k)
            && let Ok(n) = v.parse::<u64>()
        {
            return n;
        }
    }
    0
}

fn attr_f64(attrs: &BTreeMap<String, String>, keys: &[&str]) -> f64 {
    for k in keys {
        if let Some(v) = attrs.get(*k)
            && let Ok(f) = v.parse::<f64>()
        {
            return f;
        }
    }
    0.0
}

fn datapoint_u64(dp: &Value) -> u64 {
    if let Some(v) = dp.get("asInt") {
        if let Some(n) = v.as_u64() {
            return n;
        }
        if let Some(s) = v.as_str()
            && let Ok(n) = s.parse::<u64>()
        {
            return n;
        }
    }
    if let Some(f) = dp.get("asDouble").and_then(Value::as_f64) {
        return f.max(0.0) as u64;
    }
    if let Some(f) = dp.get("sum").and_then(Value::as_f64) {
        return f.max(0.0) as u64;
    }
    0
}

fn datapoint_f64(dp: &Value) -> f64 {
    if let Some(f) = dp.get("asDouble").and_then(Value::as_f64) {
        return f;
    }
    if let Some(v) = dp.get("asInt") {
        if let Some(n) = v.as_i64() {
            return n as f64;
        }
        if let Some(s) = v.as_str()
            && let Ok(n) = s.parse::<f64>()
        {
            return n;
        }
    }
    0.0
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunks = 0usize;
    loop {
        chunks += 1;
        if chunks > MAX_OTEL_CHUNKS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many chunks",
            ));
        }
        let Some(size_line) = read_otel_line_bounded(reader, MAX_OTEL_HEADER_LINE_BYTES).await?
        else {
            break;
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
        if chunk_len == 0 {
            let _ = read_otel_line_bounded(reader, MAX_OTEL_HEADER_LINE_BYTES).await;
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunked body exceeds limit",
            ));
        }
        let mut buf = vec![0u8; chunk_len];
        reader.read_exact(&mut buf).await?;
        out.extend_from_slice(&buf);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf).await;
    }
    Ok(out)
}

async fn write_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    body: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await
}

async fn read_otel_line_bounded<R: AsyncBufRead + Unpin>(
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
                    "otel header line exceeds limit",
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
                "otel header line exceeds limit",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(avail);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn collector_ingests_claude_metrics_and_codex_logs_over_http_without_double_counting() {
        let collector = OtelCollector::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // 1. Claude Code cumulative OTLP metrics over HTTP POST /v1/metrics.
        let claude_metrics_1 = json!({
            "resourceMetrics": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "claude-code" } }] },
                "scopeMetrics": [{
                    "metrics": [
                        {
                            "name": "claude_code.token.usage",
                            "sum": {
                                "aggregationTemporality": 2,
                                "dataPoints": [
                                    { "asInt": "1000", "attributes": [
                                        { "key": "type", "value": { "stringValue": "input" } },
                                        { "key": "model", "value": { "stringValue": "claude-sonnet-4-5" } }
                                    ]},
                                    { "asInt": "600", "attributes": [
                                        { "key": "type", "value": { "stringValue": "cacheRead" } },
                                        { "key": "model", "value": { "stringValue": "claude-sonnet-4-5" } }
                                    ]},
                                    { "asInt": "120", "attributes": [
                                        { "key": "type", "value": { "stringValue": "output" } },
                                        { "key": "model", "value": { "stringValue": "claude-sonnet-4-5" } }
                                    ]}
                                ]
                            }
                        },
                        {
                            "name": "claude_code.cost.usage",
                            "sum": {
                                "aggregationTemporality": 2,
                                "dataPoints": [{ "asDouble": 0.042, "attributes": [
                                    { "key": "model", "value": { "stringValue": "claude-sonnet-4-5" } }
                                ]}]
                            }
                        }
                    ]
                }]
            }]
        })
        .to_string();

        let status = post_json(
            collector.local_addr(),
            "/v1/metrics",
            "vat_claude_1",
            &claude_metrics_1,
        )
        .await;
        assert_eq!(status, 200);
        // Re-sending the exact same cumulative flush must NOT double-count.
        let status2 = post_json(
            collector.local_addr(),
            "/v1/metrics",
            "vat_claude_1",
            &claude_metrics_1,
        )
        .await;
        assert_eq!(status2, 200);

        // 2. Codex CLI OTLP logs over HTTP POST /v1/logs (`codex.api_request` + `codex.sse_event`).
        let codex_logs = json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "codex_exec" } }] },
                "scopeLogs": [{
                    "logRecords": [
                        {
                            "attributes": [
                                { "key": "event.name", "value": { "stringValue": "codex.api_request" } },
                                { "key": "http.response.status_code", "value": { "intValue": "200" } },
                                { "key": "model", "value": { "stringValue": "gpt-5.4" } }
                            ]
                        },
                        {
                            "attributes": [
                                { "key": "event.name", "value": { "stringValue": "codex.sse_event" } },
                                { "key": "event.kind", "value": { "stringValue": "response.completed" } },
                                { "key": "model", "value": { "stringValue": "gpt-5.4" } },
                                { "key": "input_token_count", "value": { "intValue": "2500" } },
                                { "key": "cached_token_count", "value": { "intValue": "1500" } },
                                { "key": "output_token_count", "value": { "intValue": "210" } },
                                { "key": "reasoning_token_count", "value": { "intValue": "45" } }
                            ]
                        }
                    ]
                }]
            }]
        })
        .to_string();

        let status3 = post_json(
            collector.local_addr(),
            "/v1/logs",
            "vat_codex_1",
            &codex_logs,
        )
        .await;
        assert_eq!(status3, 200);

        let sum = collector.summary();
        assert_eq!(sum.ingested_batches, 3);
        assert_eq!(sum.api_requests, 1);
        assert_eq!(sum.token_usage.input_tokens, 3500);
        assert_eq!(sum.token_usage.cache_read_input_tokens, 2100);
        assert_eq!(sum.token_usage.output_tokens, 330);
        assert_eq!(sum.token_usage.reasoning_output_tokens, 45);
        assert!((sum.estimated_cost_usd - 0.042).abs() < 1e-6);
        assert_eq!(sum.by_model["gpt-5.4"].reasoning_output_tokens, 45);
        assert_eq!(sum.by_vat["vat_claude_1"].token_usage.input_tokens, 1000);
        assert_eq!(sum.by_vat["vat_codex_1"].token_usage.input_tokens, 2500);

        collector.shutdown().await;
    }

    async fn post_json(addr: SocketAddr, path: &str, vat_id: &str, body: &str) -> u16 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nx-vat-id: {vat_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        resp.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0)
    }
}
