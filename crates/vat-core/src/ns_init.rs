//! Isolated network-namespace supervisor (`vat ns-init`) and host-side Unix
//! socket bridge for `IsolationMode::LinuxUserNs`.
//!
//! When running under `unshare --user --map-root-user --pid --fork --mount-proc --net`,
//! the guest has ZERO external NICs and cannot reach the host loopback, LAN, or
//! Internet directly even if it clears `HTTP_PROXY`. All allowlisted outbound
//! traffic and OTLP telemetry traverse host-side `0600` Unix domain sockets
//! bridged into the guest netns at `127.0.0.1:18080` and `127.0.0.1:18082`.

use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::egress::EgressHandler;
use crate::kvm::{GUEST_EGRESS_PROXY_ADDR, GUEST_OTEL_ADDR};
use crate::otel::OtelHandler;
use crate::safe_fs;

/// Host-side Unix socket bridges serving a single `LinuxUserNs` Vat's isolated
/// network namespace. Automatically aborts listeners and unlinks sockets on drop.
pub struct NsBridge {
    egress_sock: Option<PathBuf>,
    otel_sock: Option<PathBuf>,
    tasks: Vec<JoinHandle<()>>,
}

impl NsBridge {
    pub fn start(
        root_dir: &Path,
        vat_id: &str,
        egress: Option<EgressHandler>,
        otel: Option<OtelHandler>,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(root_dir)?;
        safe_fs::set_mode_0700(root_dir);

        let mut tasks = Vec::new();
        let egress_sock = if let Some(handler) = egress {
            let sock = root_dir.join("egress.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock)?;
            safe_fs::set_mode_0600(&sock);
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let h = handler.clone();
                    tokio::spawn(async move {
                        h.handle_stream(stream).await;
                    });
                }
            });
            tasks.push(task);
            Some(sock)
        } else {
            None
        };

        let otel_sock = if let Some(handler) = otel {
            let sock = root_dir.join("otel.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock)?;
            safe_fs::set_mode_0600(&sock);
            let bound_vat = vat_id.to_string();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let h = handler.clone();
                    let vid = bound_vat.clone();
                    tokio::spawn(async move {
                        h.handle_stream(stream, Some(vid)).await;
                    });
                }
            });
            tasks.push(task);
            Some(sock)
        } else {
            None
        };

        Ok(Self {
            egress_sock,
            otel_sock,
            tasks,
        })
    }

    pub fn egress_sock(&self) -> Option<&Path> {
        self.egress_sock.as_deref()
    }

    pub fn otel_sock(&self) -> Option<&Path> {
        self.otel_sock.as_deref()
    }
}

impl Drop for NsBridge {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(p) = &self.egress_sock {
            let _ = std::fs::remove_file(p);
        }
        if let Some(p) = &self.otel_sock {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct NsInitArgs {
    egress_sock: Option<PathBuf>,
    otel_sock: Option<PathBuf>,
    program: String,
    args: Vec<String>,
}

fn parse_ns_init_args<I: IntoIterator<Item = String>>(iter: I) -> Result<NsInitArgs, String> {
    let mut egress_sock = None;
    let mut otel_sock = None;
    let mut it = iter.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--egress-sock" => {
                egress_sock = Some(PathBuf::from(
                    it.next().ok_or("--egress-sock requires a path")?,
                ));
            }
            "--otel-sock" => {
                otel_sock = Some(PathBuf::from(
                    it.next().ok_or("--otel-sock requires a path")?,
                ));
            }
            "--" => break,
            other => return Err(format!("unexpected ns-init flag: {other}")),
        }
    }
    let program = it
        .next()
        .ok_or("ns-init requires a target program after `--`")?;
    let args: Vec<String> = it.collect();
    Ok(NsInitArgs {
        egress_sock,
        otel_sock,
        program,
        args,
    })
}

/// Runs inside the isolated `--net` namespace created by `unshare`:
/// brings up `lo`, starts loopback->Unix socket bridges for egress & OTLP,
/// and executes the guest CLI while preserving stdin/stdout/stderr.
pub async fn run_ns_init<I: IntoIterator<Item = String>>(iter: I) -> ExitCode {
    let parsed = match parse_ns_init_args(iter) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("vat ns-init error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = bring_up_loopback() {
        eprintln!("vat ns-init loopback setup error: {err}");
        return ExitCode::FAILURE;
    }

    let mut tasks = Vec::new();
    if let Some(sock) = parsed.egress_sock {
        match TcpListener::bind(GUEST_EGRESS_PROXY_ADDR).await {
            Ok(listener) => {
                tasks.push(tokio::spawn(async move {
                    while let Ok((mut client, _)) = listener.accept().await {
                        let target = sock.clone();
                        tokio::spawn(async move {
                            match UnixStream::connect(&target).await {
                                Ok(mut upstream) => {
                                    let _ = tokio::io::copy_bidirectional(
                                        &mut client,
                                        &mut upstream,
                                    )
                                    .await;
                                }
                                Err(_) => {
                                    let _ = client
                                        .write_all(
                                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                        )
                                        .await;
                                }
                            }
                        });
                    }
                }));
            }
            Err(err) => {
                eprintln!("vat ns-init bind {GUEST_EGRESS_PROXY_ADDR}: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(sock) = parsed.otel_sock {
        match TcpListener::bind(GUEST_OTEL_ADDR).await {
            Ok(listener) => {
                tasks.push(tokio::spawn(async move {
                    while let Ok((mut client, _)) = listener.accept().await {
                        let target = sock.clone();
                        tokio::spawn(async move {
                            if let Ok(mut upstream) = UnixStream::connect(&target).await {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            }
                        });
                    }
                }));
            }
            Err(err) => {
                eprintln!("vat ns-init bind {GUEST_OTEL_ADDR}: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let status = Command::new(&parsed.program)
        .args(&parsed.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await;

    for task in tasks {
        task.abort();
    }

    match status {
        Ok(s) => {
            let code = s.code().unwrap_or(1).clamp(0, 255) as u8;
            ExitCode::from(code)
        }
        Err(err) => {
            eprintln!("vat ns-init spawn `{}` failed: {err}", parsed.program);
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() -> std::io::Result<()> {
    // Configure `lo` UP inside the fresh network namespace via SIOCSIFFLAGS
    // without requiring external `ip` or `ifconfig` binaries.
    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut req = IfReqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    req.ifr_name[0] = b'l' as libc::c_char;
    req.ifr_name[1] = b'o' as libc::c_char;

    let res = unsafe {
        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut req) < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            req.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req) < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    };
    unsafe {
        libc::close(fd);
    }
    res
}

#[cfg(not(target_os = "linux"))]
fn bring_up_loopback() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ns_init_cli_arguments() {
        let parsed = parse_ns_init_args([
            "--egress-sock".to_string(),
            "/tmp/e.sock".to_string(),
            "--otel-sock".to_string(),
            "/tmp/o.sock".to_string(),
            "--".to_string(),
            "claude".to_string(),
            "--print".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.egress_sock, Some(PathBuf::from("/tmp/e.sock")));
        assert_eq!(parsed.otel_sock, Some(PathBuf::from("/tmp/o.sock")));
        assert_eq!(parsed.program, "claude");
        assert_eq!(parsed.args, vec!["--print"]);
    }
}
