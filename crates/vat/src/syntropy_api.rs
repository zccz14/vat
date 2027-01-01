use std::fs;
use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use syntropy::core::{Manifest, Report, ReportOptions, Snapshot, build_report};

use crate::api::{AppState, check_admin_auth};

const DEFAULT_WINDOW_DAYS: u64 = 30;
const MIN_WINDOW_DAYS: u64 = 1;
const MAX_WINDOW_DAYS: u64 = 365;
const DEFAULT_MIN_OBSERVATION_HOURS: u64 = 168;
const MAX_MIN_OBSERVATION_HOURS: u64 = 8_760;

#[derive(Debug, Default, Deserialize)]
pub struct SyntropyQuery {
    pub window_days: Option<u64>,
    pub min_observation_hours: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct SyntropyApiResponse {
    pub available: bool,
    pub manifest_path: Option<String>,
    pub manifest_build_sha: Option<String>,
    pub manifest_generated_at_unix: Option<u64>,
    pub snapshots_dir: String,
    pub disk_snapshot_files: usize,
    pub skipped_snapshot_files: usize,
    pub live_peek_included: bool,
    pub live_peek_active_probes: usize,
    pub error: Option<String>,
    pub report: Option<Report>,
}

fn current_build_sha() -> &'static str {
    option_env!("VAT_BUILD_SHA").unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn resolve_manifest_path(data_dir: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("VAT_SYNTROPY_MANIFEST") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let mut candidates = Vec::with_capacity(3);
    if let Some(parent) = data_dir.parent() {
        candidates.push(parent.join("syntropy-manifest.json"));
    }
    candidates.push(data_dir.join("syntropy-manifest.json"));
    candidates.push(PathBuf::from("syntropy-manifest.json"));

    candidates.into_iter().find(|p| p.is_file())
}

fn load_disk_snapshots(snapshots_dir: &Path) -> (Vec<Snapshot>, usize, usize) {
    let mut snapshots = Vec::new();
    let mut disk_files = 0usize;
    let mut skipped = 0usize;

    let Ok(entries) = fs::read_dir(snapshots_dir) else {
        return (snapshots, disk_files, skipped);
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name.starts_with('.') || !file_name.ends_with(".json") {
            continue;
        }
        disk_files += 1;
        match fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Snapshot>(&bytes).ok())
        {
            Some(snap) => snapshots.push(snap),
            None => skipped += 1,
        }
    }

    (snapshots, disk_files, skipped)
}

pub(crate) fn collect_syntropy_response(
    data_dir: &Path,
    window_days: u64,
    min_observation_hours: u64,
) -> SyntropyApiResponse {
    let snapshots_dir = data_dir.join("syntropy");
    let snapshots_dir_str = snapshots_dir.display().to_string();
    let live_snap = syntropy::rt::snapshot_peek(current_build_sha());
    let live_peek_active_probes = live_snap.active_probe_ids.len();

    let Some(manifest_path) = resolve_manifest_path(data_dir) else {
        return SyntropyApiResponse {
            available: false,
            manifest_path: None,
            manifest_build_sha: None,
            manifest_generated_at_unix: None,
            snapshots_dir: snapshots_dir_str,
            disk_snapshot_files: 0,
            skipped_snapshot_files: 0,
            live_peek_included: false,
            live_peek_active_probes,
            error: Some(format!(
                "syntropy-manifest.json not found near `{}` (checked parent dir, data dir, and cwd)",
                data_dir.display()
            )),
            report: None,
        };
    };

    let manifest_path_str = manifest_path.display().to_string();
    let manifest: Manifest = match fs::read(&manifest_path)
        .map_err(|e| format!("failed to read `{manifest_path_str}`: {e}"))
        .and_then(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("failed to parse `{manifest_path_str}`: {e}"))
        }) {
        Ok(m) => m,
        Err(err) => {
            return SyntropyApiResponse {
                available: false,
                manifest_path: Some(manifest_path_str),
                manifest_build_sha: None,
                manifest_generated_at_unix: None,
                snapshots_dir: snapshots_dir_str,
                disk_snapshot_files: 0,
                skipped_snapshot_files: 0,
                live_peek_included: false,
                live_peek_active_probes,
                error: Some(err),
                report: None,
            };
        }
    };

    let (mut snapshots, disk_snapshot_files, skipped_snapshot_files) =
        load_disk_snapshots(&snapshots_dir);
    snapshots.push(live_snap);

    let opts = ReportOptions {
        now_unix: syntropy::rt::now_unix(),
        window_days,
        min_observation_hours,
    };

    match build_report(&manifest, &snapshots, opts) {
        Ok(report) => SyntropyApiResponse {
            available: true,
            manifest_path: Some(manifest_path_str),
            manifest_build_sha: Some(manifest.build_sha),
            manifest_generated_at_unix: Some(manifest.generated_at_unix),
            snapshots_dir: snapshots_dir_str,
            disk_snapshot_files,
            skipped_snapshot_files,
            live_peek_included: true,
            live_peek_active_probes,
            error: None,
            report: Some(report),
        },
        Err(err) => SyntropyApiResponse {
            available: false,
            manifest_path: Some(manifest_path_str),
            manifest_build_sha: Some(manifest.build_sha),
            manifest_generated_at_unix: Some(manifest.generated_at_unix),
            snapshots_dir: snapshots_dir_str,
            disk_snapshot_files,
            skipped_snapshot_files,
            live_peek_included: true,
            live_peek_active_probes,
            error: Some(format!("failed to build syntropy report: {err}")),
            report: None,
        },
    }
}

pub(crate) async fn get_syntropy_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SyntropyQuery>,
) -> Response {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }

    let window_days = query
        .window_days
        .unwrap_or(DEFAULT_WINDOW_DAYS)
        .clamp(MIN_WINDOW_DAYS, MAX_WINDOW_DAYS);
    let min_observation_hours = query
        .min_observation_hours
        .unwrap_or(DEFAULT_MIN_OBSERVATION_HOURS)
        .clamp(0, MAX_MIN_OBSERVATION_HOURS);
    let data_dir = state.manager.data_dir().to_path_buf();

    match tokio::task::spawn_blocking(move || {
        collect_syntropy_response(&data_dir, window_days, min_observation_hours)
    })
    .await
    {
        Ok(payload) => Json(payload).into_response(),
        Err(err) => Json(SyntropyApiResponse {
            available: false,
            manifest_path: None,
            manifest_build_sha: None,
            manifest_generated_at_unix: None,
            snapshots_dir: String::new(),
            disk_snapshot_files: 0,
            skipped_snapshot_files: 0,
            live_peek_included: false,
            live_peek_active_probes: 0,
            error: Some(format!("syntropy report worker failed: {err}")),
            report: None,
        })
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use syntropy::core::{ProbeKind, ProbeSpec, SCHEMA_VERSION, compute_probe_id, format_probe_id};
    use tower::ServiceExt as _;
    use vat_core::runtime::{VatConfig, VatManager};

    use super::*;
    use crate::api::{GatewayAuthConfig, build_app_with_auth};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("vat-syntropy-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn missing_manifest_returns_unavailable_without_panicking() {
        let root = unique_tmp_dir("missing");
        let runtime_dir = root.join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let resp = collect_syntropy_response(&runtime_dir, 30, 168);
        assert!(!resp.available);
        assert!(resp.report.is_none());
        assert!(resp.error.is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn syntropy_endpoint_enforces_admin_auth_and_aggregates_manifest_and_snapshots() {
        let root = unique_tmp_dir("endpoint");
        let runtime_dir = root.join("runtime");
        let snap_dir = runtime_dir.join("syntropy");
        fs::create_dir_all(&snap_dir).unwrap();

        let live_id = compute_probe_id("crates/vat/src/api.rs", "healthz", "fn_entry", 1);
        let dead_id = compute_probe_id("crates/vat/src/api.rs", "healthz", "if:0001:else", 2);
        let guard_id = compute_probe_id("crates/vat/src/api.rs", "check_admin", "guardrail", 3);

        let now = syntropy::rt::now_unix();
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            build_sha: "abc1234".to_string(),
            generated_at_unix: now,
            probes: vec![
                ProbeSpec {
                    probe_id: live_id,
                    probe_hex: format_probe_id(live_id),
                    kind: ProbeKind::FnEntry,
                    file: "crates/vat/src/api.rs".to_string(),
                    fn_name: "healthz".to_string(),
                    branch_path: "fn_entry".to_string(),
                    explicit_id: None,
                    label: None,
                    ast_hash: 1,
                    line: Some(10),
                    reason: None,
                    since: None,
                    ttl: None,
                    owner: None,
                },
                ProbeSpec {
                    probe_id: dead_id,
                    probe_hex: format_probe_id(dead_id),
                    kind: ProbeKind::Branch,
                    file: "crates/vat/src/api.rs".to_string(),
                    fn_name: "healthz".to_string(),
                    branch_path: "if:0001:else".to_string(),
                    explicit_id: None,
                    label: Some("else".to_string()),
                    ast_hash: 2,
                    line: Some(15),
                    reason: None,
                    since: None,
                    ttl: None,
                    owner: None,
                },
                ProbeSpec {
                    probe_id: guard_id,
                    probe_hex: format_probe_id(guard_id),
                    kind: ProbeKind::Guardrail,
                    file: "crates/vat/src/api.rs".to_string(),
                    fn_name: "check_admin".to_string(),
                    branch_path: "guardrail".to_string(),
                    explicit_id: None,
                    label: None,
                    ast_hash: 3,
                    line: Some(40),
                    reason: Some("admin gate".to_string()),
                    since: None,
                    ttl: None,
                    owner: None,
                },
            ],
        };
        fs::write(
            root.join("syntropy-manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let disk_snap = Snapshot {
            schema_version: SCHEMA_VERSION,
            build_sha: "abc1234".to_string(),
            epoch: 1,
            window_start_unix: now.saturating_sub(7_200),
            window_end_unix: now.saturating_sub(60),
            active_probe_ids: vec![live_id],
        };
        fs::write(
            snap_dir.join("snapshot-1.json"),
            serde_json::to_vec_pretty(&disk_snap).unwrap(),
        )
        .unwrap();

        let mut cfg = VatConfig::new(runtime_dir.clone(), PathBuf::from("vat-oracle"), "true");
        cfg.enable_egress_proxy = false;
        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app_with_auth(
            manager,
            GatewayAuthConfig {
                api_key: Some("api_secret".to_string()),
                admin_key: Some("admin_secret".to_string()),
                enforce_loopback_host: true,
            },
        );

        // Unauthorized without key
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/syntropy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Forbidden with regular API key
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/syntropy")
                    .header("x-api-key", "api_secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Authorized with admin key
        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/v1/syntropy?window_days=7&min_observation_hours=1")
                    .header("x-admin-key", "admin_secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let bytes = ok.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["available"], true);
        assert_eq!(body["disk_snapshot_files"], 1);
        assert_eq!(body["live_peek_included"], true);
        assert_eq!(body["report"]["summary"]["total_probes"], 3);
        assert_eq!(body["report"]["summary"]["live_probes"], 1);
        assert_eq!(body["report"]["summary"]["dead_candidates"], 1);
        assert_eq!(body["report"]["summary"]["silent_guardrails"], 1);
        assert_eq!(body["report"]["files"][0]["file"], "crates/vat/src/api.rs");
        assert_eq!(body["report"]["probes"].as_array().unwrap().len(), 3);

        let _ = fs::remove_dir_all(&root);
    }
}
