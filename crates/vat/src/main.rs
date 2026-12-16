use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vat::api::build_app_with_api_key;
use vat_core::egress::{EgressPolicy, UpstreamProxyConfig};
use vat_core::kvm::KvmConfig;
use vat_core::runtime::{DriverMode, IsolationMode, VatConfig, VatManager};

struct GatewayCli {
    listen: SocketAddr,
    api_key: Option<String>,
    config: VatConfig,
}

fn parse_cli<I: IntoIterator<Item = String>>(iter: I) -> Result<GatewayCli, String> {
    let mut listen: SocketAddr = "127.0.0.1:8787".parse().expect("valid default addr");
    let mut api_key: Option<String> = std::env::var("VAT_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut data_dir = std::env::temp_dir().join("vat-runtime");
    let mut oracle_bin = default_oracle_bin();
    let mut guest_program = "claude".to_string();
    let mut guest_args: Vec<String> = Vec::new();
    let mut driver_mode = DriverMode::Persistent;
    let mut isolation = IsolationMode::Auto;
    let mut egress_allow: Vec<String> = Vec::new();
    let mut egress_allow_private = false;
    let mut enable_egress_proxy = true;
    let mut upstream_proxy_raw: Option<String> = std::env::var("VAT_UPSTREAM_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut upstream_proxy_insecure = false;
    let mut parallel_settle_ms: u64 = 80;
    let mut turn_timeout_ms: u64 = 120_000;
    let mut idle_ttl_secs: u64 = 600;
    let mut max_vats: usize = 16;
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
            "--data-dir" => {
                data_dir = PathBuf::from(it.next().ok_or("--data-dir requires a path")?);
            }
            "--oracle-bin" => {
                oracle_bin = PathBuf::from(it.next().ok_or("--oracle-bin requires a path")?);
            }
            "--guest-cmd" => {
                guest_program = it.next().ok_or("--guest-cmd requires a program")?;
            }
            "--guest-arg" => {
                guest_args.push(it.next().ok_or("--guest-arg requires a value")?);
            }
            "--driver" => {
                let raw = it.next().ok_or("--driver requires persistent|per-turn")?;
                driver_mode = match raw.as_str() {
                    "persistent" => DriverMode::Persistent,
                    "per-turn" => DriverMode::PerTurn,
                    other => return Err(format!("invalid --driver value: {other}")),
                };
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

    let egress_policy = if egress_allow.is_empty() {
        EgressPolicy {
            allow_private_ips: egress_allow_private,
            upstream_proxy,
            ..EgressPolicy::default()
        }
    } else {
        EgressPolicy::with_allowed(egress_allow, egress_allow_private)
            .with_upstream_proxy(upstream_proxy)
    };

    let mut config = VatConfig::new(data_dir, oracle_bin, guest_program);
    config.guest_args = guest_args;
    config.driver_mode = driver_mode;
    config.isolation = isolation;
    config.kvm = kvm;
    config.egress_policy = egress_policy;
    config.enable_egress_proxy = enable_egress_proxy;
    config.parallel_settle = Duration::from_millis(parallel_settle_ms);
    config.turn_timeout = Duration::from_millis(turn_timeout_ms);
    config.idle_ttl = Duration::from_secs(idle_ttl_secs);
    config.max_vats = max_vats;
    config.passthrough_env = passthrough_env;

    Ok(GatewayCli {
        listen,
        api_key,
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

    let cli = match parse_cli(raw_args.into_iter().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let manager = match VatManager::new(cli.config).await {
        Ok(m) => Arc::new(m),
        Err(err) => {
            eprintln!("failed to initialize vat runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let app = build_app_with_api_key(Arc::clone(&manager), cli.api_key.clone());
    let listener = match tokio::net::TcpListener::bind(cli.listen).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {}: {err}", cli.listen);
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        listen = %cli.listen,
        isolation = manager.effective_isolation().as_str(),
        egress_proxy = ?manager.egress_proxy_url(),
        upstream_proxy = ?manager.egress_stats().and_then(|s| s.upstream_proxy),
        gateway_auth = cli.api_key.is_some(),
        claude_auth = manager.auth().status().configured,
        "vat gateway ready — Observatory UI at http://{}/",
        cli.listen
    );

    if let Err(err) = axum::serve(listener, app).await {
        eprintln!("server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
            ]
            .into_iter()
            .map(String::from),
        )
        .expect("parse flags");

        assert_eq!(cli.listen.to_string(), "127.0.0.1:9999");
        assert_eq!(cli.api_key.as_deref(), Some("vat_sk_test_123"));
        assert_eq!(cli.config.idle_ttl, Duration::from_secs(120));
        assert_eq!(cli.config.max_vats, 8);
        assert_eq!(cli.config.isolation, IsolationMode::LinuxKvm);
        assert_eq!(cli.config.kvm.memory_mb, 256);
        assert_eq!(cli.config.kvm.vcpus, 2);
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
}
