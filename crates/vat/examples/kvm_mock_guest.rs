use std::fs::{self, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

fn append_jsonl(path: &Path, record: &Value) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open session jsonl");
    writeln!(f, "{record}").expect("write jsonl");
    let _ = f.flush();
}

fn load_history(path: &Path) -> Vec<String> {
    let mut items = Vec::new();
    let Ok(f) = fs::File::open(path) else {
        return items;
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(msg) = obj.get("message") else {
            continue;
        };
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        match msg.get("content") {
            Some(Value::String(s)) => items.push(format!("{role}:{s}")),
            Some(Value::Array(arr)) => {
                let texts: Vec<&str> = arr
                    .iter()
                    .filter_map(|b| {
                        if b.get("type").and_then(Value::as_str) == Some("text") {
                            b.get("text").and_then(Value::as_str)
                        } else {
                            None
                        }
                    })
                    .collect();
                if !texts.is_empty() {
                    items.push(format!("{role}:{}", texts.join(" ")));
                }
            }
            _ => {}
        }
    }
    items
}

fn write_user(path: &Path, session_id: &str, text: &str) {
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    append_jsonl(
        path,
        &json!({
            "type": "user",
            "uuid": format!("u-{}", rand_seq()),
            "parentUuid": Value::Null,
            "sessionId": session_id,
            "timestamp": "2026-12-07T00:00:00.000Z",
            "cwd": cwd,
            "message": {"role": "user", "content": text},
        }),
    );
}

fn write_assistant_text(path: &Path, session_id: &str, text: &str) {
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    append_jsonl(
        path,
        &json!({
            "type": "assistant",
            "uuid": format!("a-{}", rand_seq()),
            "parentUuid": Value::Null,
            "sessionId": session_id,
            "timestamp": "2026-12-07T00:00:00.000Z",
            "cwd": cwd,
            "message": {
                "role": "assistant",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": text}],
            },
        }),
    );
}

fn write_assistant_oracle_decl(path: &Path, session_id: &str, commands: &[String]) {
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let blocks: Vec<Value> = commands
        .iter()
        .enumerate()
        .map(|(i, cmd)| {
            json!({
                "type": "tool_use",
                "id": format!("tu_{i}"),
                "name": "Bash",
                "input": {"command": cmd},
            })
        })
        .collect();
    append_jsonl(
        path,
        &json!({
            "type": "assistant",
            "uuid": format!("t-{}", rand_seq()),
            "parentUuid": Value::Null,
            "sessionId": session_id,
            "timestamp": "2026-12-07T00:00:00.000Z",
            "cwd": cwd,
            "message": {
                "role": "assistant",
                "stop_reason": "tool_use",
                "content": blocks,
            },
        }),
    );
}

fn rand_seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn try_proxy_connect(proxy_addr: &str, target: &str, payload: Option<&[u8]>) -> (String, String) {
    let mut s = TcpStream::connect(proxy_addr).expect("connect guest local proxy");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write CONNECT");
    let _ = s.flush();

    let mut hdr = [0u8; 512];
    let n = s.read(&mut hdr).unwrap_or(0);
    let text = String::from_utf8_lossy(&hdr[..n]);
    let status = text.lines().next().unwrap_or("").to_string();
    let mut echoed = String::new();
    if let Some(p) = payload
        && status.contains("200")
    {
        let _ = s.write_all(p);
        let _ = s.flush();
        let mut buf = vec![0u8; p.len()];
        if s.read_exact(&mut buf).is_ok() {
            echoed = String::from_utf8_lossy(&buf).into_owned();
        }
    }
    (status, echoed)
}

fn handle_prompt(prompt: &str, session_file: &Path, session_id: &str) {
    write_user(session_file, session_id, prompt);

    if prompt == "KVM_FULL_PROBE" {
        // 1. Check workspace materialization via virtiofs
        let md = fs::read_to_string("CLAUDE.md").unwrap_or_default();
        let md_ok = md.contains("get_weather") && md.contains("get_time");
        let schema_ok = Path::new(".oracle/schemas/get_weather.json").exists()
            && Path::new(".oracle/schemas/get_time.json").exists();

        // 2. Check zero external NICs & direct Internet escape fails with ENETUNREACH
        let mut ifaces = Vec::new();
        if let Ok(rd) = fs::read_dir("/sys/class/net") {
            for e in rd.flatten() {
                ifaces.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        ifaces.sort();
        let direct_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let direct_err = match TcpStream::connect_timeout(&direct_addr, Duration::from_secs(2)) {
            Ok(_) => "UNEXPECTED_CONNECT".to_string(),
            Err(e) => format!("BLOCKED:{}", e.kind()),
        };

        // 3. Fire two parallel `vat-oracle` calls across AF_VSOCK and measure guest monotonic clock freeze!
        let c1 = vec![
            "--tool".to_string(),
            "get_weather".to_string(),
            "--args".to_string(),
            r#"{"city":"Tokyo"}"#.to_string(),
        ];
        let c2 = vec![
            "--tool".to_string(),
            "get_time".to_string(),
            "--args".to_string(),
            r#"{"tz":"UTC"}"#.to_string(),
        ];
        write_assistant_oracle_decl(
            session_file,
            session_id,
            &[
                format!("vat-oracle {}", c1.join(" ")),
                format!("vat-oracle {}", c2.join(" ")),
            ],
        );

        let mono_before = Instant::now();
        let p1 = Command::new("vat-oracle")
            .args(&c1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vat-oracle 1");
        let p2 = Command::new("vat-oracle")
            .args(&c2)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vat-oracle 2");
        let o1 = p1.wait_with_output().expect("wait oracle 1");
        let o2 = p2.wait_with_output().expect("wait oracle 2");
        let mono_elapsed_ms = mono_before.elapsed().as_millis();

        assert!(o1.status.success(), "oracle 1 failed: {:?}", o1);
        assert!(o2.status.success(), "oracle 2 failed: {:?}", o2);
        let s1 = String::from_utf8_lossy(&o1.stdout);
        let s2 = String::from_utf8_lossy(&o2.stdout);

        let reply = format!(
            "COMBINED[{s1}|{s2}] MD={md_ok} SCHEMA={schema_ok} IFACES={} DIRECT={direct_err} MONO_MS={mono_elapsed_ms}",
            ifaces.join(",")
        );
        write_assistant_text(session_file, session_id, &reply);
        return;
    }

    if prompt == "KVM_EGRESS_UPSTREAM_PROBE" {
        let proxy_url = std::env::var("HTTPS_PROXY").unwrap_or_default();
        let proxy_addr = proxy_url.trim_start_matches("http://");
        let (allow_st, echo) =
            try_proxy_connect(proxy_addr, "api.anthropic.com:443", Some(b"kvm-opaque-tls"));
        let (deny_st, _) = try_proxy_connect(proxy_addr, "evil.example:443", None);
        let reply = format!("ALLOW={allow_st}|ECHO={echo}|DENY={deny_st}");
        write_assistant_text(session_file, session_id, &reply);
        return;
    }

    if let Some(tok) = prompt.strip_prefix("REMEMBER:") {
        write_assistant_text(session_file, session_id, &format!("stored:{tok}"));
        return;
    }

    if prompt == "ECHO_HISTORY" {
        let hist = load_history(session_file);
        write_assistant_text(
            session_file,
            session_id,
            &format!("HIST={}", hist.join(" || ")),
        );
        return;
    }

    write_assistant_text(session_file, session_id, &format!("ECHO:{prompt}"));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut session_id = std::env::var("VAT_SESSION_ID").unwrap_or_else(|_| "unknown".to_string());
    let session_file =
        std::path::PathBuf::from(std::env::var("VAT_SESSION_FILE").expect("VAT_SESSION_FILE set"));
    let mut per_turn_prompt: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        if (args[i] == "--session-id" || args[i] == "--resume") && i + 1 < args.len() {
            session_id = args[i + 1].clone();
            i += 2;
        } else if args[i] == "-p" && i + 1 < args.len() {
            per_turn_prompt = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    if let Some(prompt) = per_turn_prompt {
        handle_prompt(&prompt, &session_file, &session_id);
        return;
    }

    let stdin = std::io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let prompt = obj
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("");
        handle_prompt(prompt, &session_file, &session_id);
    }
}
