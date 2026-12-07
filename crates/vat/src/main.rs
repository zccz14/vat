use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vat::api::build_app;
use vat_core::egress::{EgressPolicy, UpstreamProxyConfig};
use vat_core::kvm::KvmConfig;
use vat_core::runtime::{DriverMode, IsolationMode, VatConfig, VatManager};

struct GatewayCli {
    listen: SocketAddr,
    config: VatConfig,
}

fn parse_cli<I: IntoIterator<Item = String>>(iter: I) -> Result<GatewayCli, String> {
    let mut listen: SocketAddr = "127.0.0.1:8787".parse().expect("valid default addr");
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
    config.passthrough_env = passthrough_env;

    Ok(GatewayCli { listen, config })
}

fn default_oracle_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("vat-oracle");
            if sibling.exists() {
                return sibling;
            }
        }
        return exe;
    }
    PathBuf::from("vat-oracle")
}

fn invoked_as_oracle(argv0: Option<&str>) -> bool {
    argv0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "vat-oracle" || name == "vat-oracle.exe")
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let argv0 = raw_args.next();
    let rest: Vec<String> = raw_args.collect();

    if invoked_as_oracle(argv0.as_deref()) {
        return vat_core::oracle_client::run_oracle_cli(rest).await;
    }
    if rest.first().is_some_and(|s| s == "oracle") {
        return vat_core::oracle_client::run_oracle_cli(rest.into_iter().skip(1)).await;
    }
    if rest.first().is_some_and(|s| s == "vm-init") {
        return match vat_core::kvm::run_vm_init().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("vat vm-init: {msg}");
                ExitCode::from(1)
            }
        };
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = match parse_cli(rest) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("vat: {msg}");
            return ExitCode::from(2);
        }
    };

    let manager = Arc::new(
        VatManager::new(cli.config)
            .await
            .expect("initialize vat runtime"),
    );
    let app = build_app(Arc::clone(&manager));
    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .expect("bind vat gateway listener");
    let bound_addr = listener.local_addr().expect("local addr");
    tracing::info!(
        %bound_addr,
        isolation = manager.effective_isolation().as_str(),
        egress = ?manager.egress_proxy_url(),
        upstream_proxy = ?manager.egress_stats().and_then(|s| s.upstream_proxy),
        "vat gateway listening"
    );
    axum::serve(listener, app).await.expect("serve vat gateway");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn healthz_and_ui_serve_ok() {
        let dir = std::env::temp_dir().join(format!("vat-gw-unit-{}", std::process::id()));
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
    fn multicall_oracle_detection_works() {
        assert!(invoked_as_oracle(Some(
            "/tmp/workspace/.oracle/bin/vat-oracle"
        )));
        assert!(invoked_as_oracle(Some("vat-oracle")));
        assert!(!invoked_as_oracle(Some("/usr/local/bin/vat")));
    }

    #[test]
    fn parses_upstream_proxy_and_kvm_flags() {
        let cli = parse_cli(
            [
                "--isolation",
                "linux-kvm",
                "--upstream-proxy",
                "https://u:p@proxy.example:8443",
                "--kvm-kernel",
                "/boot/vmlinuz",
                "--kvm-initrd",
                "/tmp/initrd.img",
                "--kvm-mem-mb",
                "256",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cli.config.isolation, IsolationMode::LinuxKvm);
        assert_eq!(cli.config.kvm.memory_mb, 256);
        assert_eq!(
            cli.config
                .egress_policy
                .upstream_proxy
                .as_ref()
                .map(UpstreamProxyConfig::redacted_url)
                .as_deref(),
            Some("https://u:***@proxy.example:8443")
        );
    }
}
