use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vat::api::{GatewayAuthConfig, build_app_with_auth};
use vat_core::config_db::ConfigDb;
use vat_core::egress::{EgressPolicy, UpstreamProxyConfig};
use vat_core::fs_layout::GuestKind;
use vat_core::kvm::KvmConfig;
use vat_core::runtime::{DEFAULT_MODEL_SUFFIX, DriverMode, IsolationMode, VatConfig, VatManager};

struct GatewayCli {
    listen: SocketAddr,
    api_key: Option<String>,
    admin_key: Option<String>,
    allow_unauthenticated_remote: bool,
    config: VatConfig,
}

fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".vat").join("runtime");
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("vat").join("runtime");
    }
    std::env::temp_dir().join(format!("vat-runtime-{}", std::process::id()))
}

fn parse_cli<I: IntoIterator<Item = String>>(iter: I) -> Result<GatewayCli, String> {
    let mut listen: SocketAddr = "127.0.0.1:8787".parse().expect("valid default addr");
    let mut api_key: Option<String> = None;
    let mut admin_key: Option<String> = None;
    let mut allow_unauthenticated_remote = false;
    let mut allow_custom_guest_programs = false;
    let mut kvm_rootfs_dir: Option<PathBuf> = None;
    let mut data_dir = default_data_dir();
    let mut db_path: Option<PathBuf> = None;
    let mut oracle_bin = default_oracle_bin();
    let mut guest_kind = GuestKind::Auto;
    let mut guest_program: Option<String> = None;
    let mut guest_args: Vec<String> = Vec::new();
    let mut driver_mode: Option<DriverMode> = None;
    let mut isolation = IsolationMode::Auto;
    let mut egress_allow: Vec<String> = Vec::new();
    let mut egress_allow_private = false;
    let mut enable_egress_proxy = true;
    let mut enable_otel = true;
    let mut upstream_proxy_raw: Option<String> = None;
    let mut upstream_proxy_insecure = false;
    let mut parallel_settle_ms: u64 = 80;
    let mut turn_timeout_ms: u64 = 120_000;
    let mut idle_ttl_secs: u64 = 600;
    let mut max_vats: usize = 16;
    let mut model_suffix_opt: Option<String> = None;
    let mut passthrough_env: Vec<String> = Vec::new();
    let mut kvm = KvmConfig::default();

    let mut it = iter.into_iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--listen" => {
                let raw = it.next().ok_or("--listen requires host:port")?;
                listen = raw
                    .parse()
                    .map_err(|e| format!("invalid --listen address `{raw}`: {e}"))?;
            }
            "--api-key" => {
                api_key = Some(it.next().ok_or("--api-key requires a key string")?);
            }
            "--admin-key" => {
                admin_key = Some(it.next().ok_or("--admin-key requires a key string")?);
            }
            "--allow-unauthenticated-remote" => {
                allow_unauthenticated_remote = true;
            }
            "--allow-custom-guest-programs" => {
                allow_custom_guest_programs = true;
            }
            "--kvm-rootfs-dir" => {
                kvm_rootfs_dir = Some(PathBuf::from(
                    it.next()
                        .ok_or("--kvm-rootfs-dir requires a directory path")?,
                ));
            }
            "--data-dir" => {
                data_dir = PathBuf::from(it.next().ok_or("--data-dir requires a path")?);
            }
            "--db" => {
                db_path = Some(PathBuf::from(it.next().ok_or("--db requires a path")?));
            }
            "--oracle-bin" => {
                oracle_bin = PathBuf::from(it.next().ok_or("--oracle-bin requires a path")?);
            }
            "--guest-kind" => {
                let raw = it
                    .next()
                    .ok_or("--guest-kind requires auto|claude|codex|antigravity")?;
                guest_kind = match raw.as_str() {
                    "auto" => GuestKind::Auto,
                    "claude" => GuestKind::Claude,
                    "codex" => GuestKind::Codex,
                    "antigravity" => GuestKind::Antigravity,
                    other => return Err(format!("invalid --guest-kind value: {other}")),
                };
            }
            "--guest-cmd" => {
                guest_program = Some(it.next().ok_or("--guest-cmd requires a program")?);
            }
            "--guest-arg" => {
                guest_args.push(it.next().ok_or("--guest-arg requires a value")?);
            }
            "--driver" => {
                let raw = it.next().ok_or("--driver requires persistent|per-turn")?;
                driver_mode = Some(match raw.as_str() {
                    "persistent" => DriverMode::Persistent,
                    "per-turn" => DriverMode::PerTurn,
                    other => return Err(format!("invalid --driver value: {other}")),
                });
            }
            "--isolation" => {
                let raw = it
                    .next()
                    .ok_or("--isolation requires auto|linux-kvm|linux-userns|process")?;
                isolation = match raw.as_str() {
                    "auto" => IsolationMode::Auto,
                    "linux-kvm" => IsolationMode::LinuxKvm,
                    "linux-userns" => IsolationMode::LinuxUserNs,
                    "process" => IsolationMode::Process,
                    other => return Err(format!("invalid --isolation value: {other}")),
                };
            }
            "--egress-allow" => {
                egress_allow.push(it.next().ok_or("--egress-allow requires host:port")?);
            }
            "--egress-allow-private" => {
                egress_allow_private = true;
            }
            "--no-egress" => {
                enable_egress_proxy = false;
            }
            "--no-otel" => {
                enable_otel = false;
            }
            "--upstream-proxy" => {
                upstream_proxy_raw = Some(
                    it.next()
                        .ok_or("--upstream-proxy requires an http(s) URL")?,
                );
            }
            "--upstream-proxy-insecure" => {
                upstream_proxy_insecure = true;
            }
            "--kvm-kernel" => {
                kvm.kernel_path = Some(PathBuf::from(
                    it.next().ok_or("--kvm-kernel requires a path")?,
                ));
            }
            "--kvm-initrd" => {
                kvm.initrd_path = Some(PathBuf::from(
                    it.next().ok_or("--kvm-initrd requires a path")?,
                ));
            }
            "--kvm-rootfs" => {
                kvm.rootfs_path = Some(PathBuf::from(
                    it.next().ok_or("--kvm-rootfs requires a path")?,
                ));
            }
            "--kvm-qemu" => {
                kvm.qemu_bin = PathBuf::from(it.next().ok_or("--kvm-qemu requires a path")?);
            }
            "--kvm-virtiofsd" => {
                kvm.virtiofsd_bin =
                    PathBuf::from(it.next().ok_or("--kvm-virtiofsd requires a path")?);
            }
            "--kvm-mem-mb" => {
                let raw = it.next().ok_or("--kvm-mem-mb requires an integer")?;
                kvm.memory_mb = raw
                    .parse()
                    .map_err(|e| format!("invalid --kvm-mem-mb `{raw}`: {e}"))?;
            }
            "--kvm-vcpus" => {
                let raw = it.next().ok_or("--kvm-vcpus requires an integer")?;
                kvm.vcpus = raw
                    .parse()
                    .map_err(|e| format!("invalid --kvm-vcpus `{raw}`: {e}"))?;
            }
            "--virtual-fs" => {
                kvm.virtual_fs = true;
            }
            "--kvm-boot-timeout-ms" => {
                let raw = it
                    .next()
                    .ok_or("--kvm-boot-timeout-ms requires an integer")?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|e| format!("invalid --kvm-boot-timeout-ms `{raw}`: {e}"))?;
                kvm.boot_timeout = Duration::from_millis(ms);
            }
            "--parallel-settle-ms" => {
                let raw = it
                    .next()
                    .ok_or("--parallel-settle-ms requires an integer")?;
                parallel_settle_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --parallel-settle-ms `{raw}`: {e}"))?;
            }
            "--turn-timeout-ms" => {
                let raw = it.next().ok_or("--turn-timeout-ms requires an integer")?;
                turn_timeout_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --turn-timeout-ms `{raw}`: {e}"))?;
            }
            "--idle-ttl-secs" => {
                let raw = it.next().ok_or("--idle-ttl-secs requires an integer")?;
                idle_ttl_secs = raw
                    .parse()
                    .map_err(|e| format!("invalid --idle-ttl-secs `{raw}`: {e}"))?;
            }
            "--max-vats" => {
                let raw = it.next().ok_or("--max-vats requires an integer")?;
                max_vats = raw
                    .parse()
                    .map_err(|e| format!("invalid --max-vats `{raw}`: {e}"))?;
            }
            "--model-suffix" => {
                model_suffix_opt = Some(it.next().ok_or(
                    "--model-suffix requires a suffix string (or empty string to disable)",
                )?);
            }
            "--passthrough-env" => {
                passthrough_env.push(it.next().ok_or("--passthrough-env requires a var name")?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let upstream_proxy = match upstream_proxy_raw {
        Some(raw) => {
            let mut cfg = UpstreamProxyConfig::parse(&raw)?;
            cfg.insecure_skip_verify = upstream_proxy_insecure;
            Some(cfg)
        }
        None => None,
    };

    let guest_program = guest_program.unwrap_or_else(|| match guest_kind {
        GuestKind::Codex => "codex".to_string(),
        GuestKind::Antigravity => "agy".to_string(),
        GuestKind::Auto | GuestKind::Claude => "claude".to_string(),
    });
    let resolved_guest_kind = guest_kind.resolve(&guest_program);
    let driver_mode = driver_mode.unwrap_or(match resolved_guest_kind {
        GuestKind::Codex => DriverMode::PerTurn,
        GuestKind::Auto | GuestKind::Claude | GuestKind::Antigravity => DriverMode::Persistent,
    });

    let egress_policy = if egress_allow.is_empty() {
        EgressPolicy {
            allow_private_ips: egress_allow_private,
            upstream_proxy,
            ..EgressPolicy::for_guest(resolved_guest_kind)
        }
    } else {
        EgressPolicy::with_allowed(egress_allow, egress_allow_private)
            .with_upstream_proxy(upstream_proxy)
    };

    let mut config = VatConfig::new(data_dir, oracle_bin, guest_program);
    config.db_path = db_path;
    config.guest_kind = guest_kind;
    config.guest_args = guest_args;
    config.driver_mode = driver_mode;
    config.isolation = isolation;
    config.kvm = kvm;
    config.egress_policy = egress_policy;
    config.enable_egress_proxy = enable_egress_proxy;
    config.enable_otel = enable_otel;
    config.parallel_settle = Duration::from_millis(parallel_settle_ms);
    config.turn_timeout = Duration::from_millis(turn_timeout_ms);
    config.idle_ttl = Duration::from_secs(idle_ttl_secs);
    config.max_vats = max_vats;
    config.model_suffix = model_suffix_opt.unwrap_or_else(|| DEFAULT_MODEL_SUFFIX.to_string());
    config.passthrough_env = passthrough_env;
    config.allow_custom_guest_programs = allow_custom_guest_programs;
    config.kvm_rootfs_dir = kvm_rootfs_dir;

    Ok(GatewayCli {
        listen,
        api_key,
        admin_key,
        allow_unauthenticated_remote,
        config,
    })
}

fn default_oracle_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("vat-oracle");
        if sibling.exists() {
            return sibling;
        }
        return exe;
    }
    PathBuf::from("vat-oracle")
}

fn invoked_as_oracle(argv0: Option<&str>) -> bool {
    argv0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "vat-oracle")
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();

    if invoked_as_oracle(raw_args.first().map(String::as_str)) {
        return vat_core::oracle_client::run_oracle_cli(raw_args.into_iter().skip(1)).await;
    }
    if raw_args.get(1).map(String::as_str) == Some("oracle") {
        return vat_core::oracle_client::run_oracle_cli(raw_args.into_iter().skip(2)).await;
    }
    if raw_args.get(1).map(String::as_str) == Some("ns-init") {
        return vat_core::ns_init::run_ns_init(raw_args.into_iter().skip(2)).await;
    }
    if raw_args.get(1).map(String::as_str) == Some("vm-init") {
        return match vat_core::kvm::run_vm_init().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("vat vm-init error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut cli = match parse_cli(raw_args.into_iter().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    // Hydrate unified host-server configuration from SQLite `app_meta` whenever
    // not explicitly overridden on the command line (zero env-var config mode).
    hydrate_cli_from_sqlite(&mut cli);

    if !cli.listen.ip().is_loopback()
        && cli.api_key.is_none()
        && cli.admin_key.is_none()
        && !cli.allow_unauthenticated_remote
    {
        eprintln!(
            "error: refusing to listen on non-loopback address {} without --api-key or --admin-key (pass --allow-unauthenticated-remote only on a private trusted network)",
            cli.listen
        );
        return ExitCode::from(2);
    }

    let syntropy_dir = cli.config.data_dir.join("syntropy");
    let manager = match VatManager::new(cli.config).await {
        Ok(m) => Arc::new(m),
        Err(err) => {
            eprintln!("failed to initialize vat runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(warn_msg) = manager.effective_isolation().strength().warning() {
        tracing::warn!(
            isolation = manager.effective_isolation().as_str(),
            strength = manager.effective_isolation().strength().as_str(),
            "{warn_msg}"
        );
    }

    let app = build_app_with_auth(
        Arc::clone(&manager),
        GatewayAuthConfig {
            api_key: cli.api_key.clone(),
            admin_key: cli.admin_key.clone(),
            enforce_loopback_host: cli.listen.ip().is_loopback(),
        },
    );
    let listener = match tokio::net::TcpListener::bind(cli.listen).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {}: {err}", cli.listen);
            return ExitCode::FAILURE;
        }
    };

    let overview = manager.overview().await;
    let _syntropy_guard = syntropy::rt::FlushGuard::start(syntropy::rt::FlusherConfig {
        output_dir: syntropy_dir.clone(),
        build_sha: option_env!("VAT_BUILD_SHA")
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string(),
        interval: Duration::from_secs(300),
    });

    tracing::info!(
        listen = %cli.listen,
        db_path = %overview.db_path,
        syntropy_dir = %syntropy_dir.display(),
        profiles = overview.profiles.len(),
        guest_kind = %overview.guest_kind,
        driver = ?manager.effective_driver_mode(),
        isolation = manager.effective_isolation().as_str(),
        virtual_fs = overview.virtual_fs,
        model_suffix = manager.model_suffix(),
        egress_proxy = ?manager.egress_proxy_url(),
        otel_endpoint = ?manager.otel_endpoint_url(),
        upstream_proxy = ?manager.egress_stats().and_then(|s| s.upstream_proxy),
        gateway_auth = cli.api_key.is_some(),
        guest_auth = overview.auth.configured,
        "vat gateway ready — Control Panel at http://{}/",
        cli.listen
    );

    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    drop(_syntropy_guard);
    if let Err(err) = serve_res {
        eprintln!("server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn hydrate_cli_from_sqlite(cli: &mut GatewayCli) {
    let resolved_db_path = cli
        .config
        .db_path
        .clone()
        .unwrap_or_else(|| cli.config.data_dir.join("default.sqlite3"));
    if let Ok(db) = ConfigDb::open(&resolved_db_path) {
        if cli.api_key.is_none() {
            cli.api_key = db
                .get_meta("gateway.api_key")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if cli.admin_key.is_none() {
            cli.admin_key = db
                .get_meta("gateway.admin_key")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if cli.config.egress_policy.upstream_proxy.is_none()
            && let Some(raw_proxy) = db
                .get_meta("egress.upstream_proxy")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        {
            match UpstreamProxyConfig::parse(&raw_proxy) {
                Ok(mut cfg) => {
                    cfg.insecure_skip_verify = db
                        .get_meta("egress.upstream_proxy_insecure")
                        .ok()
                        .flatten()
                        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
                    cli.config.egress_policy.upstream_proxy = Some(cfg);
                }
                Err(err) => {
                    tracing::warn!("ignoring invalid SQLite egress.upstream_proxy: {err}");
                }
            }
        }
        if cli.config.kvm_rootfs_dir.is_none()
            && let Some(dir) = db
                .get_meta("kvm.rootfs_dir")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        {
            cli.config.kvm_rootfs_dir = Some(PathBuf::from(dir));
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;
    use vat::api::build_app;

    use super::*;

    #[tokio::test]
    async fn healthz_and_ui_serve_ok() {
        let dir = std::env::temp_dir().join(format!("vat-main-test-{}", std::process::id()));
        let mut cfg = VatConfig::new(dir.clone(), PathBuf::from("vat-oracle"), "true");
        cfg.enable_egress_proxy = false;
        let manager = Arc::new(VatManager::new(cfg).await.unwrap());
        let app = build_app(manager);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let ui = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ui.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_multicall_oracle_argv0() {
        assert!(invoked_as_oracle(Some(
            "/tmp/vat/workspace/.oracle/bin/vat-oracle"
        )));
        assert!(invoked_as_oracle(Some("vat-oracle")));
        assert!(!invoked_as_oracle(Some("/usr/local/bin/vat")));
    }

    #[test]
    fn parses_upstream_proxy_kvm_and_ops_flags() {
        let cli = parse_cli(
            [
                "--listen",
                "127.0.0.1:9999",
                "--db",
                "/tmp/custom-vat.sqlite3",
                "--api-key",
                "vat_sk_test_123",
                "--idle-ttl-secs",
                "120",
                "--max-vats",
                "8",
                "--isolation",
                "linux-kvm",
                "--upstream-proxy",
                "https://alice:secret@proxy.example.com:8443",
                "--upstream-proxy-insecure",
                "--kvm-kernel",
                "/boot/vmlinuz",
                "--kvm-initrd",
                "/tmp/initrd.cpio.gz",
                "--kvm-rootfs",
                "/tmp/claude-rootfs.ext4",
                "--kvm-mem-mb",
                "256",
                "--kvm-vcpus",
                "2",
                "--virtual-fs",
                "--model-suffix",
                "-truman",
            ]
            .into_iter()
            .map(String::from),
        )
        .expect("parse flags");

        assert_eq!(cli.listen.to_string(), "127.0.0.1:9999");
        assert_eq!(
            cli.config.db_path,
            Some(PathBuf::from("/tmp/custom-vat.sqlite3"))
        );
        assert_eq!(cli.api_key.as_deref(), Some("vat_sk_test_123"));
        assert_eq!(cli.config.idle_ttl, Duration::from_secs(120));
        assert_eq!(cli.config.max_vats, 8);
        assert_eq!(cli.config.isolation, IsolationMode::LinuxKvm);
        assert_eq!(cli.config.kvm.memory_mb, 256);
        assert_eq!(cli.config.kvm.vcpus, 2);
        assert!(cli.config.kvm.virtual_fs);
        assert_eq!(cli.config.model_suffix, "-truman");
        assert_eq!(
            cli.config.kvm.rootfs_path,
            Some(PathBuf::from("/tmp/claude-rootfs.ext4"))
        );
        assert_eq!(
            cli.config
                .egress_policy
                .upstream_proxy
                .as_ref()
                .map(UpstreamProxyConfig::redacted_url),
            Some("https://alice:***@proxy.example.com:8443".to_string())
        );
        assert!(
            cli.config
                .egress_policy
                .upstream_proxy
                .as_ref()
                .unwrap()
                .insecure_skip_verify
        );
    }

    #[test]
    fn guest_kind_codex_sets_codex_defaults_and_openai_egress() {
        let cli = parse_cli(["--guest-kind", "codex"].into_iter().map(String::from))
            .expect("parse codex flags");
        assert_eq!(cli.config.guest_kind, GuestKind::Codex);
        assert_eq!(cli.config.guest_program, "codex");
        assert_eq!(cli.config.driver_mode, DriverMode::PerTurn);
        assert_eq!(cli.config.model_suffix, "-vat");
        assert!(
            cli.config
                .egress_policy
                .is_target_allowed("api.openai.com", 443)
        );
        assert!(
            cli.config
                .egress_policy
                .is_target_allowed("chatgpt.com", 443)
        );
        assert!(
            !cli.config
                .egress_policy
                .is_target_allowed("api.anthropic.com", 443)
        );
    }

    #[test]
    fn guest_kind_antigravity_sets_agy_defaults_and_google_egress() {
        let cli = parse_cli(
            ["--guest-kind", "antigravity"]
                .into_iter()
                .map(String::from),
        )
        .expect("parse antigravity flags");
        assert_eq!(cli.config.guest_kind, GuestKind::Antigravity);
        assert_eq!(cli.config.guest_program, "agy");
        assert_eq!(cli.config.driver_mode, DriverMode::Persistent);
        assert_eq!(cli.config.model_suffix, "-vat");
        assert!(
            cli.config
                .egress_policy
                .is_target_allowed("daily-cloudcode-pa.googleapis.com", 443)
        );
        assert!(
            cli.config
                .egress_policy
                .is_target_allowed("generativelanguage.googleapis.com", 443)
        );
        assert!(
            !cli.config
                .egress_policy
                .is_target_allowed("play.googleapis.com", 443)
        );
        assert!(
            !cli.config
                .egress_policy
                .is_target_allowed("api.openai.com", 443)
        );
    }

    #[test]
    fn hydrates_server_defaults_from_sqlite_and_never_reads_env_vars() {
        let dir = std::env::temp_dir().join(format!(
            "vat-main-sqlite-hydrate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_path = dir.join("default.sqlite3");
        let db = ConfigDb::open(&db_path).unwrap();
        db.set_meta("gateway.api_key", "sql-api-key").unwrap();
        db.set_meta("gateway.admin_key", "sql-admin-key").unwrap();
        db.set_meta("egress.upstream_proxy", "http://127.0.0.1:7890")
            .unwrap();
        db.set_meta("egress.upstream_proxy_insecure", "true")
            .unwrap();
        db.set_meta("kvm.rootfs_dir", "/srv/vat/roots").unwrap();
        drop(db);

        let mut cli = parse_cli(
            ["--data-dir", &dir.to_string_lossy()]
                .into_iter()
                .map(String::from),
        )
        .expect("parse data-dir");
        assert!(cli.api_key.is_none());
        assert!(cli.admin_key.is_none());

        hydrate_cli_from_sqlite(&mut cli);
        assert_eq!(cli.api_key.as_deref(), Some("sql-api-key"));
        assert_eq!(cli.admin_key.as_deref(), Some("sql-admin-key"));
        let proxy = cli
            .config
            .egress_policy
            .upstream_proxy
            .as_ref()
            .expect("proxy hydrated from sqlite");
        assert_eq!(proxy.host, "127.0.0.1");
        assert_eq!(proxy.port, 7890);
        assert!(proxy.insecure_skip_verify);
        assert_eq!(
            cli.config.kvm_rootfs_dir.as_deref(),
            Some(std::path::Path::new("/srv/vat/roots"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
