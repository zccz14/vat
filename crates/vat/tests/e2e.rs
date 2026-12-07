use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use vat_core::runtime::linux_userns_supported;

/// Protocol-faithful unmodified guest Agent CLI script used to verify every
/// Brain-in-a-Vat boundary end-to-end with real `vat` + `vat-oracle` binaries.
const MOCK_GUEST_PY: &str = r#"#!/usr/bin/env python3
import json
import os
import socket
import subprocess
import sys
import uuid

def append_jsonl(path, record):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
        f.flush()

def load_history(path):
    items = []
    if not os.path.exists(path):
        return items
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            msg = obj.get("message") or {}
            role = msg.get("role")
            content = msg.get("content")
            if isinstance(content, str):
                items.append(f"{role}:{content}")
            elif isinstance(content, list):
                texts = [b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"]
                if texts:
                    items.append(f"{role}:{' '.join(texts)}")
    return items

def write_user(path, session_id, text):
    append_jsonl(path, {
        "type": "user",
        "uuid": str(uuid.uuid4()),
        "parentUuid": None,
        "sessionId": session_id,
        "timestamp": "2026-12-07T00:00:00.000Z",
        "cwd": os.getcwd(),
        "message": {"role": "user", "content": text},
    })

def write_assistant_text(path, session_id, text):
    append_jsonl(path, {
        "type": "assistant",
        "uuid": str(uuid.uuid4()),
        "parentUuid": None,
        "sessionId": session_id,
        "timestamp": "2026-12-07T00:00:00.000Z",
        "cwd": os.getcwd(),
        "message": {
            "role": "assistant",
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": text}],
        },
    })

def write_assistant_oracle_decl(path, session_id, commands):
    blocks = []
    for i, cmd in enumerate(commands):
        blocks.append({
            "type": "tool_use",
            "id": f"tu_{i}",
            "name": "Bash",
            "input": {"command": cmd},
        })
    append_jsonl(path, {
        "type": "assistant",
        "uuid": str(uuid.uuid4()),
        "parentUuid": None,
        "sessionId": session_id,
        "timestamp": "2026-12-07T00:00:00.000Z",
        "cwd": os.getcwd(),
        "message": {
            "role": "assistant",
            "stop_reason": "tool_use",
            "content": blocks,
        },
    })

def check_workspace():
    md_ok = os.path.exists("CLAUDE.md")
    md_text = open("CLAUDE.md", encoding="utf-8").read() if md_ok else ""
    schemas = sorted(os.listdir(".oracle/schemas")) if os.path.isdir(".oracle/schemas") else []
    return md_ok, md_text, schemas

def run_egress_probe(allow_target):
    proxy_url = os.environ.get("HTTPS_PROXY", "")
    host_port = proxy_url.replace("http://", "").split(":")
    p_host, p_port = host_port[0], int(host_port[1])

    def try_connect(target, payload=None):
        s = socket.create_connection((p_host, p_port), timeout=5)
        req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        s.sendall(req)
        hdr = s.recv(1024).decode("utf-8", errors="replace")
        status_line = hdr.splitlines()[0] if hdr else ""
        echoed = ""
        if payload and "200" in status_line:
            s.sendall(payload)
            echoed = s.recv(len(payload)).decode("utf-8", errors="replace")
        s.close()
        return status_line, echoed

    ok_status, ok_echo = try_connect(allow_target, b"opaque-tls-frame")
    deny_status, _ = try_connect("evil.example:443")
    return f"ALLOW={ok_status}|ECHO={ok_echo}|DENY={deny_status}"

def handle_prompt(prompt, session_file, session_id, memory):
    write_user(session_file, session_id, prompt)
    md_ok, md_text, schemas = check_workspace()

    if prompt == "PARALLEL_TOOLS":
        c1 = ["vat-oracle", "--tool", "get_weather", "--args", json.dumps({"city": "Tokyo"})]
        c2 = ["vat-oracle", "--tool", "get_time", "--args", json.dumps({"tz": "UTC"})]
        write_assistant_oracle_decl(session_file, session_id, [" ".join(c1), " ".join(c2)])
        p1 = subprocess.Popen(c1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(c2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        o1, e1 = p1.communicate(timeout=30)
        o2, e2 = p2.communicate(timeout=30)
        if p1.returncode != 0 or p2.returncode != 0:
            raise RuntimeError(f"oracle failed: {p1.returncode} {e1} / {p2.returncode} {e2}")
        tag_md = "CLAUDE_MD_OK" if (md_ok and "get_weather" in md_text) else "CLAUDE_MD_BAD"
        tag_sc = "SCHEMA_OK" if ("get_weather.json" in schemas and "get_time.json" in schemas) else "SCHEMA_BAD"
        reply = f"COMBINED[{o1}|{o2}] {tag_md} {tag_sc}"
        memory.append(reply)
        write_assistant_text(session_file, session_id, reply)
        return

    if prompt.startswith("SINGLE_TOOL:"):
        arg = prompt.split(":", 1)[1]
        c = ["vat-oracle", "--tool", "lookup", "--args", json.dumps({"q": arg})]
        write_assistant_oracle_decl(session_file, session_id, [" ".join(c)])
        res = subprocess.run(c, capture_output=True, text=True, timeout=30, check=True)
        reply = f"LOOKUP_RESULT={res.stdout}"
        memory.append(reply)
        write_assistant_text(session_file, session_id, reply)
        return

    if prompt.startswith("REMEMBER:"):
        token = prompt.split(":", 1)[1]
        memory.append(token)
        write_assistant_text(session_file, session_id, f"stored:{token}")
        return

    if prompt == "ECHO_HISTORY":
        hist = load_history(session_file)
        write_assistant_text(session_file, session_id, "HIST=" + " || ".join(hist))
        return

    if prompt.startswith("EGRESS_PROBE:"):
        target = prompt.split(":", 1)[1]
        out = run_egress_probe(target)
        write_assistant_text(session_file, session_id, out)
        return

    if prompt == "ISOLATION_PROBE":
        c = ["vat-oracle", "--tool", "ping", "--args", json.dumps({"n": 1})]
        write_assistant_oracle_decl(session_file, session_id, [" ".join(c)])
        res = subprocess.run(c, capture_output=True, text=True, timeout=30, check=True)
        leaked = "LEAKED" if "VAT_HOST_SECRET_SHOULD_NOT_LEAK" in os.environ else "CLEAN"
        reply = f"EUID={os.geteuid()}|PID={os.getpid()}|ENV={leaked}|ORACLE={res.stdout}"
        write_assistant_text(session_file, session_id, reply)
        return

    write_assistant_text(session_file, session_id, f"ECHO:{prompt}")

def main():
    args = sys.argv[1:]
    session_id = os.environ.get("VAT_SESSION_ID", "unknown")
    session_file = os.environ["VAT_SESSION_FILE"]
    per_turn_prompt = None
    i = 0
    while i < len(args):
        if args[i] in ("--session-id", "--resume") and i + 1 < len(args):
            session_id = args[i + 1]
            i += 2
        elif args[i] == "-p" and i + 1 < len(args):
            per_turn_prompt = args[i + 1]
            i += 2
        else:
            i += 1

    memory = load_history(session_file)
    if per_turn_prompt is not None:
        handle_prompt(per_turn_prompt, session_file, session_id, memory)
        return

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        msg = obj.get("message") or {}
        prompt = msg.get("content", "")
        handle_prompt(prompt, session_file, session_id, memory)

if __name__ == "__main__":
    main()
"#;

struct VatServerGuard {
    addr: SocketAddr,
    child: Child,
    data_dir: PathBuf,
}

impl Drop for VatServerGuard {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect vat gateway");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).expect("valid utf8 http response");
    let (head, body_part) = text.split_once("\r\n\r\n").expect("http header separator");
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    HttpResponse {
        status,
        headers,
        body: body_part.to_string(),
    }
}

async fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

fn write_mock_guest(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let script_path = dir.join("mock_guest.py");
    std::fs::write(&script_path, MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).unwrap();
    }
    script_path
}

async fn spawn_vat_server(extra_args: &[String], extra_env: &[(&str, &str)]) -> VatServerGuard {
    let port = pick_free_port().await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let data_dir = std::env::temp_dir().join(format!("vat-e2e-{}-{}", std::process::id(), port));
    let _ = std::fs::remove_dir_all(&data_dir);
    let script_path = write_mock_guest(&data_dir);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let mut cmd = Command::new(vat_bin);
    cmd.args([
        "--listen",
        &addr.to_string(),
        "--data-dir",
        &data_dir.to_string_lossy(),
        "--oracle-bin",
        vat_bin,
        "--guest-cmd",
        "python3",
        "--guest-arg",
        &script_path.to_string_lossy(),
        "--parallel-settle-ms",
        "120",
        "--turn-timeout-ms",
        "20000",
    ])
    .args(extra_args)
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let child = cmd.spawn().expect("spawn real vat binary");

    // Wait until /healthz responds 200 OK.
    for _ in 0..100 {
        if let Ok(mut s) = TcpStream::connect(addr).await {
            let _ = s.shutdown().await;
            let resp = http_request(addr, "GET", "/healthz", None).await;
            if resp.status == 200 {
                return VatServerGuard {
                    addr,
                    child,
                    data_dir,
                };
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("vat gateway failed to become healthy on {addr}");
}

#[tokio::test]
async fn e2e_openai_full_lifecycle_parallel_tools_dual_clock_resume_and_fork() {
    let srv = spawn_vat_server(&["--isolation".into(), "process".into()], &[]).await;

    let tools = json!([
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Fetch weather for a city",
                "parameters": {
                    "type": "object",
                    "properties": { "city": { "type": "string" } },
                    "required": ["city"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "get_time",
                "description": "Fetch current time for a timezone",
                "parameters": {
                    "type": "object",
                    "properties": { "tz": { "type": "string" } },
                    "required": ["tz"]
                }
            }
        }
    ]);

    // 1. ColdReplay -> guest discovers CLAUDE.md & schemas, fires 2 parallel `vat-oracle` calls
    let req1 = json!({
        "model": "claude-sonnet-4-5",
        "tools": tools,
        "messages": [
            {"role": "system", "content": "You are a strict test agent."},
            {"role": "user", "content": "PARALLEL_TOOLS"}
        ]
    });
    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(&req1.to_string()),
    )
    .await;
    assert_eq!(r1.status, 200, "r1 body: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    let vat_id_1 = r1.headers.get("x-vat-id").expect("x-vat-id").clone();

    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["choices"][0]["finish_reason"], "tool_calls");
    let tool_calls = b1["choices"][0]["message"]["tool_calls"]
        .as_array()
        .unwrap();
    assert_eq!(
        tool_calls.len(),
        2,
        "parallel barrier should converge both tool calls"
    );

    let mut id_by_name = HashMap::new();
    for tc in tool_calls {
        id_by_name.insert(
            tc["function"]["name"].as_str().unwrap().to_string(),
            tc["id"].as_str().unwrap().to_string(),
        );
    }
    assert!(id_by_name.contains_key("get_weather"));
    assert!(id_by_name.contains_key("get_time"));

    // 2. Wait while suspended to prove DualClock freezes monotonic time & accumulates pause
    tokio::time::sleep(Duration::from_millis(220)).await;
    let vats_susp = http_request(srv.addr, "GET", "/v1/vats", None).await;
    assert_eq!(vats_susp.status, 200);
    let susp_json: Value = serde_json::from_str(&vats_susp.body).unwrap();
    assert_eq!(susp_json["suspended_vats"], 1);
    assert_eq!(susp_json["pending_oracle_calls"], 2);
    assert_eq!(susp_json["vats"][0]["state"], "suspended");
    assert_eq!(susp_json["vats"][0]["clock"]["is_paused"], true);
    let paused_ms = susp_json["vats"][0]["clock"]["accumulated_pause_ms"]
        .as_u64()
        .unwrap();
    assert!(
        paused_ms >= 180,
        "expected pause >= 180ms while suspended, got {paused_ms}ms"
    );

    // 3. WakeSuspended -> deliver both tool results and wake live blocked `vat-oracle` processes
    let req2 = json!({
        "model": "claude-sonnet-4-5",
        "tools": tools,
        "messages": [
            {"role": "system", "content": "You are a strict test agent."},
            {"role": "user", "content": "PARALLEL_TOOLS"},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            },
            {
                "role": "tool",
                "tool_call_id": id_by_name["get_weather"],
                "content": "22C sunny"
            },
            {
                "role": "tool",
                "tool_call_id": id_by_name["get_time"],
                "content": "14:00Z"
            }
        ]
    });
    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(&req2.to_string()),
    )
    .await;
    assert_eq!(r2.status, 200, "r2 body: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    assert_eq!(
        r2.headers.get("x-vat-id").map(String::as_str),
        Some(vat_id_1.as_str())
    );

    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    assert_eq!(b2["choices"][0]["finish_reason"], "stop");
    let reply2 = b2["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(reply2.contains("22C sunny"), "reply2={reply2}");
    assert!(reply2.contains("14:00Z"), "reply2={reply2}");
    assert!(reply2.contains("CLAUDE_MD_OK"), "reply2={reply2}");
    assert!(reply2.contains("SCHEMA_OK"), "reply2={reply2}");

    // Verify idle safe-point snapshot & wall clock snap-to-host UTC
    let vats_idle = http_request(srv.addr, "GET", "/v1/vats", None).await;
    let idle_json: Value = serde_json::from_str(&vats_idle.body).unwrap();
    assert_eq!(idle_json["idle_vats"], 1);
    assert_eq!(idle_json["pending_oracle_calls"], 0);
    assert_eq!(idle_json["snapshots_count"], 1);
    assert_eq!(idle_json["vats"][0]["clock"]["is_paused"], false);
    assert_eq!(idle_json["vats"][0]["clock"]["wall_drift_ms"], 0);
    assert!(
        idle_json["vats"][0]["clock"]["accumulated_pause_ms"]
            .as_u64()
            .unwrap()
            >= 180
    );

    // 4. ResumeIdle -> linear continuation on the SAME live vat
    let mut base_after_turn2 = req2["messages"].as_array().unwrap().clone();
    base_after_turn2.push(json!({"role": "assistant", "content": reply2}));

    let mut msgs_turn3 = base_after_turn2.clone();
    msgs_turn3.push(json!({"role": "user", "content": "REMEMBER:alpha-secret"}));
    let req3 = json!({
        "model": "claude-sonnet-4-5",
        "tools": tools,
        "messages": msgs_turn3
    });
    let r3 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(&req3.to_string()),
    )
    .await;
    assert_eq!(r3.status, 200, "r3 body: {}", r3.body);
    assert_eq!(
        r3.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    assert_eq!(
        r3.headers.get("x-vat-id").map(String::as_str),
        Some(vat_id_1.as_str())
    );
    let b3: Value = serde_json::from_str(&r3.body).unwrap();
    assert_eq!(
        b3["choices"][0]["message"]["content"],
        "stored:alpha-secret"
    );

    // 5. ForkSnapshot -> branch from turn 2's idle snapshot (must NOT see alpha-secret!)
    let mut msgs_branch = base_after_turn2;
    msgs_branch.push(json!({"role": "user", "content": "ECHO_HISTORY"}));
    let req4 = json!({
        "model": "claude-sonnet-4-5",
        "tools": tools,
        "messages": msgs_branch
    });
    let r4 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(&req4.to_string()),
    )
    .await;
    assert_eq!(r4.status, 200, "r4 body: {}", r4.body);
    assert_eq!(
        r4.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let vat_id_4 = r4.headers.get("x-vat-id").unwrap();
    assert_ne!(
        vat_id_4, &vat_id_1,
        "fork must create a fresh vat from snapshot"
    );
    let b4: Value = serde_json::from_str(&r4.body).unwrap();
    let reply4 = b4["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(
        reply4.contains("22C sunny"),
        "fork should retain turn 1-2 history: {reply4}"
    );
    assert!(
        !reply4.contains("alpha-secret"),
        "fork must not be contaminated by turn 3: {reply4}"
    );

    // 6. Verify Observatory Web GUI serves cleanly
    let ui = http_request(srv.addr, "GET", "/", None).await;
    assert_eq!(ui.status, 200);
    assert!(ui.body.contains("Brain-in-a-Vat Observatory"));
}

#[tokio::test]
async fn e2e_anthropic_messages_cold_replay_and_tool_roundtrip() {
    let srv = spawn_vat_server(&["--isolation".into(), "process".into()], &[]).await;

    // Multi-turn cold history: vat must materialize prior turns into native `.jsonl`
    let req_cold = json!({
        "model": "claude-sonnet-4-5",
        "system": "Be exact.",
        "messages": [
            {"role": "user", "content": "prior-question-42"},
            {"role": "assistant", "content": [{"type": "text", "text": "prior-answer-42"}]},
            {"role": "user", "content": "ECHO_HISTORY"}
        ]
    });
    let r_cold = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
        Some(&req_cold.to_string()),
    )
    .await;
    assert_eq!(r_cold.status, 200, "body: {}", r_cold.body);
    assert_eq!(
        r_cold.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    let b_cold: Value = serde_json::from_str(&r_cold.body).unwrap();
    assert_eq!(b_cold["stop_reason"], "end_turn");
    let text = b_cold["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("prior-question-42"),
        "cold replay history missing user turn: {text}"
    );
    assert!(
        text.contains("prior-answer-42"),
        "cold replay history missing assistant turn: {text}"
    );

    // Anthropic tool_use -> tool_result suspension & wake
    let tools = json!([{
        "name": "lookup",
        "description": "Lookup key",
        "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}
    }]);
    let req_t1 = json!({
        "model": "claude-sonnet-4-5",
        "system": "Use lookup tool.",
        "tools": tools,
        "messages": [{"role": "user", "content": "SINGLE_TOOL:vat-spec"}]
    });
    let r_t1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req_t1.to_string())).await;
    assert_eq!(r_t1.status, 200, "body: {}", r_t1.body);
    let b_t1: Value = serde_json::from_str(&r_t1.body).unwrap();
    assert_eq!(b_t1["stop_reason"], "tool_use");
    let tool_use_block = &b_t1["content"][0];
    assert_eq!(tool_use_block["type"], "tool_use");
    assert_eq!(tool_use_block["name"], "lookup");
    let tu_id = tool_use_block["id"].as_str().unwrap();

    let req_t2 = json!({
        "model": "claude-sonnet-4-5",
        "system": "Use lookup tool.",
        "tools": tools,
        "messages": [
            {"role": "user", "content": "SINGLE_TOOL:vat-spec"},
            {"role": "assistant", "content": [tool_use_block]},
            {"role": "user", "content": [{
                "type": "tool_result",
                "tool_use_id": tu_id,
                "content": "SPEC-OK-99"
            }]}
        ]
    });
    let r_t2 = http_request(srv.addr, "POST", "/v1/messages", Some(&req_t2.to_string())).await;
    assert_eq!(r_t2.status, 200, "body: {}", r_t2.body);
    assert_eq!(
        r_t2.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    let b_t2: Value = serde_json::from_str(&r_t2.body).unwrap();
    assert_eq!(b_t2["stop_reason"], "end_turn");
    assert_eq!(b_t2["content"][0]["text"], "LOOKUP_RESULT=SPEC-OK-99");
}

#[tokio::test]
async fn e2e_per_turn_driver_and_volatile_billing_header_stripping() {
    let srv = spawn_vat_server(
        &[
            "--driver".into(),
            "per-turn".into(),
            "--isolation".into(),
            "process".into(),
        ],
        &[],
    )
    .await;

    let tools = json!([{
        "type": "function",
        "function": {
            "name": "lookup",
            "description": "Lookup",
            "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}
        }
    }]);

    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "tools": tools,
                "messages": [
                    {"role": "system", "content": "x-anthropic-billing-header: cc_prompt_id=aaa\nPer-turn test."},
                    {"role": "user", "content": "SINGLE_TOOL:ping"}
                ]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r1.status, 200, "r1: {}", r1.body);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let tc = &b1["choices"][0]["message"]["tool_calls"][0];
    let tc_id = tc["id"].as_str().unwrap();

    // Change volatile billing header between turns — must still hit WakeSuspended!
    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "tools": tools,
                "messages": [
                    {"role": "system", "content": "x-anthropic-billing-header: cc_prompt_id=bbb\nPer-turn test."},
                    {"role": "user", "content": "SINGLE_TOOL:ping"},
                    {"role": "assistant", "content": null, "tool_calls": [tc]},
                    {"role": "tool", "tool_call_id": tc_id, "content": "PONG"}
                ]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r2.status, 200, "r2: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    assert_eq!(b2["choices"][0]["message"]["content"], "LOOKUP_RESULT=PONG");
}

#[tokio::test]
async fn e2e_fail_closed_egress_proxy_enforced_inside_guest() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let allow_target = format!("127.0.0.1:{}", echo_addr.port());
    let srv = spawn_vat_server(
        &[
            "--isolation".into(),
            "process".into(),
            "--egress-allow".into(),
            allow_target.clone(),
            "--egress-allow-private".into(),
        ],
        &[],
    )
    .await;

    let req = json!({
        "model": "claude-sonnet-4-5",
        "messages": [
            {"role": "user", "content": format!("EGRESS_PROBE:{allow_target}")}
        ]
    });
    let resp = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(&req.to_string()),
    )
    .await;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    let body: Value = serde_json::from_str(&resp.body).unwrap();
    let text = body["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(text.contains("ALLOW=HTTP/1.1 200"), "text={text}");
    assert!(text.contains("ECHO=opaque-tls-frame"), "text={text}");
    assert!(text.contains("DENY=HTTP/1.1 403"), "text={text}");

    let health = http_request(srv.addr, "GET", "/healthz", None).await;
    let hjson: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(hjson["egress"]["allowed_connections"], 1);
    assert_eq!(hjson["egress"]["denied_connections"], 1);

    let _ = echo_task.await;
}

#[tokio::test]
async fn e2e_linux_userns_isolation() {
    if !linux_userns_supported() {
        return;
    }

    let srv = spawn_vat_server(
        &["--isolation".into(), "linux-userns".into()],
        &[("VAT_HOST_SECRET_SHOULD_NOT_LEAK", "top-secret-value")],
    )
    .await;

    let tools = json!([{
        "type": "function",
        "function": {
            "name": "ping",
            "description": "Ping inside userns",
            "parameters": {"type": "object", "properties": {"n": {"type": "integer"}}}
        }
    }]);

    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "tools": tools,
                "messages": [{"role": "user", "content": "ISOLATION_PROBE"}]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r1.status, 200, "r1: {}", r1.body);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let tc = &b1["choices"][0]["message"]["tool_calls"][0];
    let tc_id = tc["id"].as_str().unwrap();

    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/chat/completions",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "tools": tools,
                "messages": [
                    {"role": "user", "content": "ISOLATION_PROBE"},
                    {"role": "assistant", "content": null, "tool_calls": [tc]},
                    {"role": "tool", "tool_call_id": tc_id, "content": "NS-PONG"}
                ]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r2.status, 200, "r2: {}", r2.body);
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    let text = b2["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(
        text.contains("EUID=0"),
        "guest should run mapped as uid 0 in userns: {text}"
    );
    assert!(
        text.contains("ENV=CLEAN"),
        "host env leaked into guest: {text}"
    );
    assert!(
        text.contains("ORACLE=NS-PONG"),
        "oracle socket failed across userns: {text}"
    );
}
