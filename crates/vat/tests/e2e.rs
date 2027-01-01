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
            "usage": {"input_tokens": 12, "output_tokens": 7},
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

    if prompt == "TZ_PROBE":
        tz = os.environ.get("TZ", "")
        lang = os.environ.get("LANG", "")
        lc_all = os.environ.get("LC_ALL", "")
        write_assistant_text(session_file, session_id, f"TZ={tz}|LANG={lang}|LC_ALL={lc_all}")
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
async fn e2e_anthropic_full_lifecycle_parallel_tools_dual_clock_resume_and_fork() {
    let srv = spawn_vat_server(&["--isolation".into(), "process".into()], &[]).await;

    // Verify removed OpenAI route is not exposed.
    let removed = http_request(srv.addr, "POST", "/v1/chat/completions", Some("{}")).await;
    assert_eq!(removed.status, 404);

    let tools = json!([
        {
            "name": "get_weather",
            "description": "Fetch weather for a city",
            "input_schema": {
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"]
            }
        },
        {
            "name": "get_time",
            "description": "Fetch current time for a timezone",
            "input_schema": {
                "type": "object",
                "properties": { "tz": { "type": "string" } },
                "required": ["tz"]
            }
        }
    ]);

    // 1. ColdReplay -> guest discovers CLAUDE.md & schemas, fires 2 parallel `vat-oracle` calls
    let req1 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are a strict test agent.",
        "tools": tools,
        "messages": [
            {"role": "user", "content": "PARALLEL_TOOLS"}
        ]
    });
    let r1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req1.to_string())).await;
    assert_eq!(r1.status, 200, "r1 body: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    let vat_id_1 = r1.headers.get("x-vat-id").expect("x-vat-id").clone();

    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["stop_reason"], "tool_use");
    let tool_blocks = b1["content"].as_array().unwrap();
    assert_eq!(
        tool_blocks.len(),
        2,
        "parallel barrier should converge both tool_use blocks"
    );

    let mut id_by_name = HashMap::new();
    for tb in tool_blocks {
        assert_eq!(tb["type"], "tool_use");
        id_by_name.insert(
            tb["name"].as_str().unwrap().to_string(),
            tb["id"].as_str().unwrap().to_string(),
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

    // 3. WakeSuspended -> deliver both tool_result blocks and wake live blocked `vat-oracle` processes
    let req2 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are a strict test agent.",
        "tools": tools,
        "messages": [
            {"role": "user", "content": "PARALLEL_TOOLS"},
            {"role": "assistant", "content": tool_blocks},
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": id_by_name["get_weather"],
                        "content": "22C sunny"
                    },
                    {
                        "type": "tool_result",
                        "tool_use_id": id_by_name["get_time"],
                        "content": "14:00Z"
                    }
                ]
            }
        ]
    });
    let r2 = http_request(srv.addr, "POST", "/v1/messages", Some(&req2.to_string())).await;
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
    assert_eq!(b2["stop_reason"], "end_turn");
    let reply2 = b2["content"][0]["text"].as_str().unwrap().to_string();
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
    base_after_turn2.push(json!({
        "role": "assistant",
        "content": [{"type": "text", "text": reply2}]
    }));

    let mut msgs_turn3 = base_after_turn2.clone();
    msgs_turn3.push(json!({"role": "user", "content": "REMEMBER:alpha-secret"}));
    let req3 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are a strict test agent.",
        "tools": tools,
        "messages": msgs_turn3
    });
    let r3 = http_request(srv.addr, "POST", "/v1/messages", Some(&req3.to_string())).await;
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
    assert_eq!(b3["content"][0]["text"], "stored:alpha-secret");

    // 5. ForkSnapshot -> branch from turn 2's idle snapshot (must NOT see alpha-secret!)
    let mut msgs_branch = base_after_turn2;
    msgs_branch.push(json!({"role": "user", "content": "ECHO_HISTORY"}));
    let req4 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are a strict test agent.",
        "tools": tools,
        "messages": msgs_branch
    });
    let r4 = http_request(srv.addr, "POST", "/v1/messages", Some(&req4.to_string())).await;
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
    let reply4 = b4["content"][0]["text"].as_str().unwrap();
    assert!(
        reply4.contains("22C sunny"),
        "fork should retain turn 1-2 history: {reply4}"
    );
    assert!(
        !reply4.contains("alpha-secret"),
        "fork must not be contaminated by turn 3: {reply4}"
    );

    // 6. Verify Observatory Web GUI serves cleanly and targets /v1/messages
    let ui = http_request(srv.addr, "GET", "/", None).await;
    assert_eq!(ui.status, 200);
    assert!(ui.body.contains("vat · Control Panel") || ui.body.contains("vat control panel"));
    assert!(ui.body.contains("/v1/messages"));
}

#[tokio::test]
async fn e2e_anthropic_cold_replay_and_tool_roundtrip() {
    let srv = spawn_vat_server(&["--isolation".into(), "process".into()], &[]).await;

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
        "name": "lookup",
        "description": "Lookup",
        "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}
    }]);

    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "system": "x-anthropic-billing-header: cc_prompt_id=aaa\nPer-turn test.",
                "tools": tools,
                "messages": [{"role": "user", "content": "SINGLE_TOOL:ping"}]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r1.status, 200, "r1: {}", r1.body);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let tu = &b1["content"][0];
    let tu_id = tu["id"].as_str().unwrap();

    // Change volatile billing header between turns — must still hit WakeSuspended!
    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "system": "x-anthropic-billing-header: cc_prompt_id=bbb\nPer-turn test.",
                "tools": tools,
                "messages": [
                    {"role": "user", "content": "SINGLE_TOOL:ping"},
                    {"role": "assistant", "content": [tu]},
                    {"role": "user", "content": [{
                        "type": "tool_result",
                        "tool_use_id": tu_id,
                        "content": "PONG"
                    }]}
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
    assert_eq!(b2["content"][0]["text"], "LOOKUP_RESULT=PONG");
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
    let resp = http_request(srv.addr, "POST", "/v1/messages", Some(&req.to_string())).await;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    let body: Value = serde_json::from_str(&resp.body).unwrap();
    let text = body["content"][0]["text"].as_str().unwrap();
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
        "name": "ping",
        "description": "Ping inside userns",
        "input_schema": {"type": "object", "properties": {"n": {"type": "integer"}}}
    }]);

    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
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
    let tu = &b1["content"][0];
    let tu_id = tu["id"].as_str().unwrap();

    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
        Some(
            &json!({
                "model": "claude-sonnet-4-5",
                "tools": tools,
                "messages": [
                    {"role": "user", "content": "ISOLATION_PROBE"},
                    {"role": "assistant", "content": [tu]},
                    {"role": "user", "content": [{
                        "type": "tool_result",
                        "tool_use_id": tu_id,
                        "content": "NS-PONG"
                    }]}
                ]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r2.status, 200, "r2: {}", r2.body);
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    let text = b2["content"][0]["text"].as_str().unwrap();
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

async fn start_mock_upstream_https_proxy(
    expected_user: &str,
    expected_pass: &str,
    expected_target: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio_rustls::TlsAcceptor;

    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_auth = format!(
        "basic {}",
        BASE64_STANDARD
            .encode(format!("{expected_user}:{expected_pass}"))
            .to_ascii_lowercase()
    );
    let target = expected_target.to_string();

    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut reader = BufReader::new(tls);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        assert!(
            req_line.starts_with(&format!("CONNECT {target} HTTP/1.1")),
            "unexpected upstream CONNECT line: {req_line}"
        );

        let mut saw_auth = false;
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).await.unwrap();
            if h == "\r\n" || h == "\n" {
                break;
            }
            if let Some((k, v)) = h.split_once(':')
                && k.eq_ignore_ascii_case("proxy-authorization")
                && v.trim().to_ascii_lowercase() == expected_auth
            {
                saw_auth = true;
            }
        }
        assert!(
            saw_auth,
            "upstream HTTPS proxy did not receive valid Basic Auth"
        );

        let mut stream = reader.into_inner();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
        let _ = stream.shutdown().await;
    });

    (addr, handle)
}

#[tokio::test]
async fn e2e_dedicated_upstream_https_proxy_exit() {
    let (upstream_addr, upstream_task) =
        start_mock_upstream_https_proxy("vat-user", "vat-pass", "api.anthropic.com:443").await;
    let upstream_url = format!(
        "https://vat-user:vat-pass@127.0.0.1:{}",
        upstream_addr.port()
    );

    let srv = spawn_vat_server(
        &[
            "--isolation".into(),
            "process".into(),
            "--upstream-proxy".into(),
            upstream_url,
            "--upstream-proxy-insecure".into(),
        ],
        &[],
    )
    .await;

    let req = json!({
        "model": "claude-sonnet-4-5",
        "messages": [
            {"role": "user", "content": "EGRESS_PROBE:api.anthropic.com:443"}
        ]
    });
    let resp = http_request(srv.addr, "POST", "/v1/messages", Some(&req.to_string())).await;
    assert_eq!(resp.status, 200, "body: {}", resp.body);
    let body: Value = serde_json::from_str(&resp.body).unwrap();
    let text = body["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("ALLOW=HTTP/1.1 200"), "text={text}");
    assert!(text.contains("ECHO=opaque-tls-frame"), "text={text}");
    assert!(text.contains("DENY=HTTP/1.1 403"), "text={text}");

    let health = http_request(srv.addr, "GET", "/healthz", None).await;
    let hjson: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(hjson["egress"]["allowed_connections"], 1);
    assert_eq!(hjson["egress"]["denied_connections"], 1);
    assert_eq!(hjson["egress"]["upstream_forwarded_connections"], 1);
    assert_eq!(
        hjson["egress"]["upstream_proxy"],
        format!("https://vat-user:***@127.0.0.1:{}", upstream_addr.port())
    );

    upstream_task.await.unwrap();
}

#[tokio::test]
async fn e2e_linux_kvm_microvm_full_lifecycle_and_upstream_https_proxy() {
    let Ok(initrd_path) = std::env::var("VAT_TEST_KVM_INITRD") else {
        return;
    };
    if !vat_core::kvm::linux_kvm_supported() {
        return;
    }

    let (upstream_addr, upstream_task) =
        start_mock_upstream_https_proxy("kvm-user", "kvm-pass", "api.anthropic.com:443").await;
    let upstream_url = format!(
        "https://kvm-user:kvm-pass@127.0.0.1:{}",
        upstream_addr.port()
    );

    let port = pick_free_port().await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let data_dir =
        std::env::temp_dir().join(format!("vat-kvm-e2e-{}-{}", std::process::id(), port));
    let _ = std::fs::remove_dir_all(&data_dir);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let rootfs_opt = std::env::var("VAT_TEST_KVM_ROOTFS")
        .ok()
        .filter(|s| !s.is_empty());
    let guest_cmd_str = if rootfs_opt.is_some() {
        "kvm_mock_guest"
    } else {
        "/usr/local/bin/kvm_mock_guest"
    };
    let mut kvm_cmd = Command::new(vat_bin);
    kvm_cmd.args([
        "--listen",
        &addr.to_string(),
        "--data-dir",
        &data_dir.to_string_lossy(),
        "--isolation",
        "linux-kvm",
        "--kvm-initrd",
        &initrd_path,
        "--kvm-mem-mb",
        "256",
        "--guest-cmd",
        guest_cmd_str,
        "--upstream-proxy",
        &upstream_url,
        "--upstream-proxy-insecure",
        "--parallel-settle-ms",
        "180",
        "--turn-timeout-ms",
        "45000",
    ]);
    if let Some(ref rootfs_path) = rootfs_opt {
        kvm_cmd.args(["--kvm-rootfs", rootfs_path]);
    }
    let child = kvm_cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn vat in linux-kvm mode");

    let srv = VatServerGuard {
        addr,
        child,
        data_dir,
    };

    for _ in 0..100 {
        if let Ok(mut s) = TcpStream::connect(srv.addr).await {
            let _ = s.shutdown().await;
            let resp = http_request(srv.addr, "GET", "/healthz", None).await;
            if resp.status == 200 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let tools = json!([
        {
            "name": "get_weather",
            "description": "Fetch weather",
            "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}}
        },
        {
            "name": "get_time",
            "description": "Fetch time",
            "input_schema": {"type": "object", "properties": {"tz": {"type": "string"}}}
        }
    ]);

    // 1. ColdReplay inside real Linux KVM MicroVM -> 2 parallel `vat-oracle` calls across AF_VSOCK
    let req1 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are inside a real KVM MicroVM.",
        "tools": tools,
        "messages": [{"role": "user", "content": "KVM_FULL_PROBE"}]
    });
    let r1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req1.to_string())).await;
    assert_eq!(r1.status, 200, "KVM r1 failed: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    let vat_id_1 = r1.headers.get("x-vat-id").unwrap().clone();
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["stop_reason"], "tool_use");
    let tool_blocks = b1["content"].as_array().unwrap();
    assert_eq!(
        tool_blocks.len(),
        2,
        "expected 2 parallel tool_use blocks: {b1}"
    );

    let mut id_by_name = HashMap::new();
    for tb in tool_blocks {
        id_by_name.insert(
            tb["name"].as_str().unwrap().to_string(),
            tb["id"].as_str().unwrap().to_string(),
        );
    }

    // 2. Verify QMP `stop` paused the VM, zero external NICs (`["lo"]`), and wait 600ms host wall time
    let vats_susp = http_request(srv.addr, "GET", "/v1/vats", None).await;
    let susp_json: Value = serde_json::from_str(&vats_susp.body).unwrap();
    assert_eq!(susp_json["isolation_mode"], "linux-kvm");
    assert_eq!(susp_json["vats"][0]["state"], "suspended");
    assert_eq!(susp_json["vats"][0]["vm"]["status"], "paused");
    assert_eq!(susp_json["vats"][0]["vm"]["interfaces"], json!(["lo"]));
    let cid_1 = susp_json["vats"][0]["vm"]["guest_cid"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;

    // 3. WakeSuspended -> QMP `cont` resumes VM and wakes both blocked `vat-oracle` calls
    let req2 = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": "You are inside a real KVM MicroVM.",
        "tools": tools,
        "messages": [
            {"role": "user", "content": "KVM_FULL_PROBE"},
            {"role": "assistant", "content": tool_blocks},
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": id_by_name["get_weather"], "content": "22C sunny"},
                    {"type": "tool_result", "tool_use_id": id_by_name["get_time"], "content": "14:00Z"}
                ]
            }
        ]
    });
    let r2 = http_request(srv.addr, "POST", "/v1/messages", Some(&req2.to_string())).await;
    assert_eq!(r2.status, 200, "KVM r2 failed: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    let reply2 = b2["content"][0]["text"].as_str().unwrap().to_string();
    assert!(
        reply2.contains("COMBINED[22C sunny|14:00Z]"),
        "reply2={reply2}"
    );
    assert!(reply2.contains("MD=true SCHEMA=true"), "reply2={reply2}");
    assert!(reply2.contains("IFACES=lo"), "reply2={reply2}");
    assert!(reply2.contains("DIRECT=BLOCKED:"), "reply2={reply2}");

    // Extract guest monotonic elapsed ms across the 600ms host pause — must prove hardware freeze!
    let mono_ms: u64 = reply2
        .split("MONO_MS=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        mono_ms < 450,
        "expected guest CLOCK_MONOTONIC frozen by QMP stop during 600ms host pause, got {mono_ms}ms ({reply2})"
    );

    // 4. ResumeIdle -> prove guest -> AF_VSOCK -> Host EgressProxy -> Dedicated Upstream HTTPS Proxy
    let mut base_after_turn2 = req2["messages"].as_array().unwrap().clone();
    base_after_turn2.push(json!({
        "role": "assistant",
        "content": [{"type": "text", "text": reply2}]
    }));

    let mut msgs_egress = base_after_turn2.clone();
    msgs_egress.push(json!({"role": "user", "content": "KVM_EGRESS_UPSTREAM_PROBE"}));
    let req3 = json!({
        "model": "claude-sonnet-4-5",
        "system": "You are inside a real KVM MicroVM.",
        "tools": tools,
        "messages": msgs_egress
    });
    let r3 = http_request(srv.addr, "POST", "/v1/messages", Some(&req3.to_string())).await;
    assert_eq!(r3.status, 200, "KVM r3 failed: {}", r3.body);
    assert_eq!(
        r3.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    let b3: Value = serde_json::from_str(&r3.body).unwrap();
    let reply3 = b3["content"][0]["text"].as_str().unwrap();
    assert!(reply3.contains("ALLOW=HTTP/1.1 200"), "reply3={reply3}");
    assert!(reply3.contains("ECHO=kvm-opaque-tls"), "reply3={reply3}");
    assert!(reply3.contains("DENY=HTTP/1.1 403"), "reply3={reply3}");

    // 5. ForkSnapshot -> branch from Turn 2 snapshot into a second independent KVM MicroVM!
    let mut msgs_branch = base_after_turn2;
    msgs_branch.push(json!({"role": "user", "content": "ECHO_HISTORY"}));
    let req4 = json!({
        "model": "claude-sonnet-4-5",
        "system": "You are inside a real KVM MicroVM.",
        "tools": tools,
        "messages": msgs_branch
    });
    let r4 = http_request(srv.addr, "POST", "/v1/messages", Some(&req4.to_string())).await;
    assert_eq!(r4.status, 200, "KVM r4 failed: {}", r4.body);
    assert_eq!(
        r4.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let vat_id_4 = r4.headers.get("x-vat-id").unwrap();
    assert_ne!(vat_id_4, &vat_id_1);
    let b4: Value = serde_json::from_str(&r4.body).unwrap();
    let reply4 = b4["content"][0]["text"].as_str().unwrap();
    assert!(reply4.contains("22C sunny"), "fork reply4={reply4}");
    assert!(
        !reply4.contains("kvm-opaque-tls"),
        "fork contaminated: {reply4}"
    );

    let vats_final = http_request(srv.addr, "GET", "/v1/vats", None).await;
    let final_json: Value = serde_json::from_str(&vats_final.body).unwrap();
    assert_eq!(final_json["active_vats"], 2);
    let cids: Vec<u64> = final_json["vats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["vm"]["guest_cid"].as_u64().unwrap())
        .collect();
    assert_ne!(cids[0], cids[1], "forked VM must get its own guest_cid");
    assert!(cids.contains(&cid_1));

    let health = http_request(srv.addr, "GET", "/healthz", None).await;
    let hjson: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(hjson["egress"]["allowed_connections"], 1);
    assert_eq!(hjson["egress"]["denied_connections"], 1);
    assert_eq!(hjson["egress"]["upstream_forwarded_connections"], 1);

    upstream_task.await.unwrap();
}

async fn http_request_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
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
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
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

#[tokio::test]
async fn e2e_sse_streaming_usage_auth_and_gateway_api_key() {
    let srv = spawn_vat_server(
        &[
            "--isolation".into(),
            "process".into(),
            "--no-egress".into(),
            "--api-key".into(),
            "vat_gw_secret_99".into(),
        ],
        &[],
    )
    .await;

    // 1. Unauthorized requests return Anthropic 401.
    let unauth = http_request(srv.addr, "GET", "/v1/vats", None).await;
    assert_eq!(unauth.status, 401);
    let unauth_json: Value = serde_json::from_str(&unauth.body).unwrap();
    assert_eq!(unauth_json["error"]["type"], "authentication_error");

    let wrong =
        http_request_with_headers(srv.addr, "GET", "/v1/auth", &[("x-api-key", "wrong")], None)
            .await;
    assert_eq!(wrong.status, 401);

    // 2. PUT /v1/auth persists host Claude OAuth token and masks GET output.
    let auth_hdr = [("x-api-key", "vat_gw_secret_99")];
    let put_body = json!({
        "mode": "oauth_token",
        "label": "e2e-pro",
        "secret": "sk-ant-oat01-mysecretvalue5678"
    })
    .to_string();
    let put_res =
        http_request_with_headers(srv.addr, "PUT", "/v1/auth", &auth_hdr, Some(&put_body)).await;
    assert_eq!(put_res.status, 200, "put auth failed: {}", put_res.body);
    let put_json: Value = serde_json::from_str(&put_res.body).unwrap();
    assert_eq!(put_json["configured"], true);
    assert_eq!(put_json["mode"], "oauth_token");
    assert!(!put_res.body.contains("mysecretvalue"));

    // 3. Non-streaming POST /v1/messages via Authorization: Bearer returns usage + UUID session id.
    let bearer_hdr = [("Authorization", "Bearer vat_gw_secret_99")];
    let req_json = json!({
        "model": "claude-sonnet-4-5",
        "system": "Be brief.",
        "messages": [{"role": "user", "content": "hello usage"}]
    })
    .to_string();
    let r1 = http_request_with_headers(
        srv.addr,
        "POST",
        "/v1/messages",
        &bearer_hdr,
        Some(&req_json),
    )
    .await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    let sid = r1.headers.get("x-vat-session-id").unwrap();
    assert_eq!(sid.len(), 36, "session_id must be hyphenated UUID: {sid}");
    assert_eq!(sid.chars().filter(|&c| c == '-').count(), 4);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["usage"]["input_tokens"], 12);
    assert_eq!(b1["usage"]["output_tokens"], 7);

    // Verify onboarding .claude.json was seeded into the Vat home directory.
    let vat_id_1 = r1.headers.get("x-vat-id").unwrap();
    let seeded_claude_json = srv
        .data_dir
        .join("vats")
        .join(vat_id_1)
        .join("home/.claude.json");
    assert!(seeded_claude_json.exists(), "expected seeded .claude.json");

    // 4. Streaming SSE POST /v1/messages (`stream: true`) for both tool_use and end_turn.
    let stream_req = json!({
        "model": "claude-sonnet-4-5",
        "stream": true,
        "system": "SSE test.",
        "tools": [{"name": "lookup", "description": "weather", "input_schema": {"type": "object"}}],
        "messages": [{"role": "user", "content": "SINGLE_TOOL:weather"}]
    })
    .to_string();
    let s1 = http_request_with_headers(
        srv.addr,
        "POST",
        "/v1/messages",
        &auth_hdr,
        Some(&stream_req),
    )
    .await;
    assert_eq!(s1.status, 200, "s1 failed: {}", s1.body);
    assert!(
        s1.headers
            .get("content-type")
            .is_some_and(|ct| ct.contains("text/event-stream")),
        "expected text/event-stream, got {:?}",
        s1.headers.get("content-type")
    );
    assert!(s1.body.contains("event: message_start\n"));
    assert!(s1.body.contains("event: content_block_start\n"));
    assert!(s1.body.contains("\"type\":\"input_json_delta\""));
    assert!(s1.body.contains("\"stop_reason\":\"tool_use\""));
    assert!(s1.body.contains("event: message_stop\n"));

    let stream_text_req = json!({
        "model": "claude-sonnet-4-5",
        "stream": true,
        "system": "SSE text test.",
        "messages": [{"role": "user", "content": "hello sse text"}]
    })
    .to_string();
    let s2 = http_request_with_headers(
        srv.addr,
        "POST",
        "/v1/messages",
        &auth_hdr,
        Some(&stream_text_req),
    )
    .await;
    assert_eq!(s2.status, 200, "s2 failed: {}", s2.body);
    assert!(s2.body.contains("\"type\":\"text_delta\""));
    assert!(s2.body.contains("ECHO:hello sse text"));
    assert!(s2.body.contains("\"stop_reason\":\"end_turn\""));
    assert!(s2.body.contains("\"output_tokens\":7"));

    // 5. DELETE /v1/auth clears stored secret.
    let del = http_request_with_headers(srv.addr, "DELETE", "/v1/auth", &auth_hdr, None).await;
    assert_eq!(del.status, 200);
}

#[tokio::test]
async fn e2e_idle_ttl_and_max_vats_eviction_preserves_fork_snapshot() {
    let srv = spawn_vat_server(
        &[
            "--isolation".into(),
            "process".into(),
            "--no-egress".into(),
            "--max-vats".into(),
            "1".into(),
            "--idle-ttl-secs".into(),
            "600".into(),
        ],
        &[],
    )
    .await;

    // Session A runs and enters Idle (snapshot preserved).
    let req_a1 = json!({
        "model": "claude-sonnet-4-5",
        "system": "sys-a",
        "messages": [{"role": "user", "content": "REMEMBER:alpha"}]
    });
    let r_a1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req_a1.to_string())).await;
    assert_eq!(r_a1.status, 200, "r_a1 failed: {}", r_a1.body);
    let vat_a = r_a1.headers.get("x-vat-id").unwrap().clone();
    let b_a1: Value = serde_json::from_str(&r_a1.body).unwrap();
    let reply_a1 = b_a1["content"][0]["text"].as_str().unwrap().to_string();

    // Session B triggers LRU eviction of idle Session A because max_vats=1.
    let req_b1 = json!({
        "model": "claude-sonnet-4-5",
        "system": "sys-b",
        "messages": [{"role": "user", "content": "REMEMBER:beta"}]
    });
    let r_b1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req_b1.to_string())).await;
    assert_eq!(r_b1.status, 200, "r_b1 failed: {}", r_b1.body);

    let ov = http_request(srv.addr, "GET", "/v1/vats", None).await;
    let ov_json: Value = serde_json::from_str(&ov.body).unwrap();
    assert_eq!(ov_json["active_vats"], 1);
    assert_eq!(ov_json["reaped_vats"], 1);

    // Returning Session A seamlessly hits ForkSnapshot using its preserved snapshot!
    let req_a2 = json!({
        "model": "claude-sonnet-4-5",
        "system": "sys-a",
        "messages": [
            {"role": "user", "content": "REMEMBER:alpha"},
            {"role": "assistant", "content": [{"type": "text", "text": reply_a1}]},
            {"role": "user", "content": "ECHO_HISTORY"}
        ]
    });
    let r_a2 = http_request(srv.addr, "POST", "/v1/messages", Some(&req_a2.to_string())).await;
    assert_eq!(r_a2.status, 200, "r_a2 failed: {}", r_a2.body);
    assert_eq!(
        r_a2.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let vat_a2 = r_a2.headers.get("x-vat-id").unwrap();
    assert_ne!(vat_a2, &vat_a);
    let b_a2: Value = serde_json::from_str(&r_a2.body).unwrap();
    let reply_a2 = b_a2["content"][0]["text"].as_str().unwrap();
    assert!(reply_a2.contains("stored:alpha"), "reply_a2={reply_a2}");
}

/// Protocol-faithful Codex CLI mock guest verifying `AGENTS.md`, `CODEX_HOME`,
/// `config.toml`, sanitized `auth.json`, dynamic `rollout-*.jsonl` thread ID
/// discovery, cumulative `token_count` delta accounting, blocking `vat-oracle`
/// suspension/wakeup, idle resume, and snapshot fork.
const CODEX_MOCK_GUEST_PY: &str = r#"#!/usr/bin/env python3
import glob
import json
import os
import subprocess
import sys

def append_jsonl(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()

def find_rollout(codex_home, sid):
    pattern = os.path.join(codex_home, "sessions", "*", "*", "*", "rollout-*.jsonl")
    files = sorted(glob.glob(pattern))
    for p in files:
        if p.endswith(f"-{sid}.jsonl"):
            return p
    return files[-1] if files else None

def main():
    args = sys.argv[1:]
    prompt = ""
    session_id = ""
    is_resume = False
    i = 0
    while i < len(args):
        if args[i] == "-p" and i + 1 < len(args):
            prompt = args[i + 1]
            i += 2
        elif args[i] == "--resume" and i + 1 < len(args):
            is_resume = True
            session_id = args[i + 1]
            i += 2
        elif args[i] == "--session-id" and i + 1 < len(args):
            session_id = args[i + 1]
            i += 2
        else:
            i += 1

    codex_home = os.environ["CODEX_HOME"]
    real_tid = session_id if is_resume and session_id else "0199codex-thread-live"
    rollout = find_rollout(codex_home, session_id) if is_resume else None
    if not rollout:
        rollout = os.path.join(
            codex_home,
            "sessions",
            "2026",
            "12",
            "16",
            f"rollout-2026-12-16T22-15-00-{real_tid}.jsonl",
        )
        append_jsonl(rollout, {
            "timestamp": "2026-12-16T22:15:00.000Z",
            "type": "session_meta",
            "payload": {"id": real_tid, "cwd": os.getcwd()},
        })

    # Verify workspace & CODEX_HOME invariants.
    if prompt == "CHECK_CODEX_ENV":
        agents_ok = os.path.exists("AGENTS.md") and not os.path.exists("CLAUDE.md")
        cfg_text = open(os.path.join(codex_home, "config.toml"), encoding="utf-8").read()
        auth_obj = json.load(open(os.path.join(codex_home, "auth.json"), encoding="utf-8"))
        has_refresh = bool(auth_obj.get("tokens", {}).get("refresh_token"))
        store_file_ok = ('cli_auth_credentials_store = "file"' in cfg_text)
        reply = f"AGENTS={agents_ok};STORE_FILE={store_file_ok};NO_REFRESH={not has_refresh};TID={real_tid}"
        append_jsonl(rollout, {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {
                    "total_token_usage": {
                        "input_tokens": 500,
                        "cached_input_tokens": 300,
                        "output_tokens": 40,
                        "reasoning_output_tokens": 12,
                    }
                },
            },
        })
        append_jsonl(rollout, {
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": reply}],
            },
        })
        append_jsonl(rollout, {
            "type": "event_msg",
            "payload": {"type": "task_complete", "last_agent_message": reply},
        })
        return

    if prompt == "USE_ORACLE":
        append_jsonl(rollout, {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {
                    "total_token_usage": {
                        "input_tokens": 800,
                        "cached_input_tokens": 500,
                        "output_tokens": 60,
                        "reasoning_output_tokens": 18,
                    }
                },
            },
        })
        cmd = "vat-oracle --tool lookup --args '{\"k\":\"codex\"}'"
        append_jsonl(rollout, {
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "name": "exec_command",
                "input": cmd,
            },
        })
        res = subprocess.run(
            ["vat-oracle", "--tool", "lookup", "--args", "{\"k\":\"codex\"}"],
            capture_output=True,
            text=True,
            check=True,
        )
        reply = f"CODEX_ORACLE={res.stdout.strip()}|TID={real_tid}"
        append_jsonl(rollout, {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {
                    "total_token_usage": {
                        "input_tokens": 1050,
                        "cached_input_tokens": 700,
                        "output_tokens": 95,
                        "reasoning_output_tokens": 25,
                    }
                },
            },
        })
        append_jsonl(rollout, {
            "type": "event_msg",
            "payload": {"type": "task_complete", "last_agent_message": reply},
        })
        return

    reply = f"CODEX_ECHO={prompt}|RESUME={is_resume}|TID={real_tid}"
    append_jsonl(rollout, {
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "info": {
                "total_token_usage": {
                    "input_tokens": 1200,
                    "cached_input_tokens": 800,
                    "output_tokens": 115,
                    "reasoning_output_tokens": 30,
                }
            },
        },
    })
    append_jsonl(rollout, {
        "type": "event_msg",
        "payload": {"type": "task_complete", "last_agent_message": reply},
    })

if __name__ == "__main__":
    main()
"#;

#[tokio::test]
async fn e2e_codex_guest_lifecycle_agents_md_oracle_usage_and_fork() {
    let dir = std::env::temp_dir().join(format!(
        "vat-e2e-codex-{}-{}",
        std::process::id(),
        vat_core::clock::now_unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mock_path = dir.join("codex_mock_guest.py");
    std::fs::write(&mock_path, CODEX_MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mock_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let oracle_bin = PathBuf::from(vat_bin);

    let mut child = Command::new(vat_bin)
        .args([
            "--listen",
            &addr.to_string(),
            "--data-dir",
            &dir.join("data").to_string_lossy(),
            "--oracle-bin",
            &oracle_bin.to_string_lossy(),
            "--guest-kind",
            "codex",
            "--guest-cmd",
            &mock_path.to_string_lossy(),
            "--isolation",
            "process",
            "--no-egress",
            "--parallel-settle-ms",
            "40",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // Wait for /healthz and verify guest_kind == "codex".
    let mut ready = false;
    for _ in 0..80 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            drop(stream);
            let h = http_request(addr, "GET", "/healthz", None).await;
            if h.status == 200 {
                let hj: Value = serde_json::from_str(&h.body).unwrap();
                assert_eq!(hj["guest_kind"], "codex");
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "codex vat server failed to start");

    // Seed Codex auth.json via PUT /v1/auth and confirm refresh_token gets stripped in guest home.
    let auth_put = json!({
        "mode": "credentials_json",
        "label": "codex-e2e",
        "secret": json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": "tok_codex_live",
                "refresh_token": "tok_codex_refresh_secret"
            }
        }).to_string()
    })
    .to_string();
    let put_res = http_request(addr, "PUT", "/v1/auth", Some(&auth_put)).await;
    assert_eq!(put_res.status, 200, "PUT /v1/auth failed: {}", put_res.body);
    let put_json: Value = serde_json::from_str(&put_res.body).unwrap();
    assert_eq!(put_json["masked_preview"], "auth.json (chatgpt)");

    // 1. ColdReplay: verify AGENTS.md, config.toml, stripped refresh_token, dynamic thread_id & usage.
    // Cross-protocol call on /v1/messages MUST be rejected for Codex guest.
    let bad_proto = http_request(
        addr,
        "POST",
        "/v1/messages",
        Some(
            &json!({"model": "gpt-5.4", "messages": [{"role": "user", "content": "hi"}]})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(
        bad_proto.status, 400,
        "expected 400 on /v1/messages for codex: {}",
        bad_proto.body
    );

    let tools = json!([{
        "type": "function",
        "name": "lookup",
        "description": "Lookup key",
        "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
    }]);
    let req1 = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": "CHECK_CODEX_ENV"
    });
    let r1 = http_request(addr, "POST", "/v1/responses", Some(&req1.to_string())).await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-session-id").map(String::as_str),
        Some("0199codex-thread-live")
    );
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let t1 = b1["output_text"].as_str().unwrap().to_string();
    assert!(t1.contains("AGENTS=True"), "t1={t1}");
    assert!(t1.contains("STORE_FILE=True"), "t1={t1}");
    assert!(t1.contains("NO_REFRESH=True"), "t1={t1}");
    assert_eq!(b1["usage"]["input_tokens"], 500);
    assert_eq!(b1["usage"]["input_tokens_details"]["cached_tokens"], 300);
    assert_eq!(b1["usage"]["output_tokens"], 40);
    assert_eq!(b1["usage"]["output_tokens_details"]["reasoning_tokens"], 12);

    // 2. ResumeIdle -> Oracle suspend -> WakeSuspended -> verify incremental usage deltas.
    let req2 = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": t1},
            {"type": "message", "role": "user", "content": "USE_ORACLE"}
        ]
    });
    let r2 = http_request(addr, "POST", "/v1/responses", Some(&req2.to_string())).await;
    assert_eq!(r2.status, 200, "r2 failed: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    assert_eq!(b2["output"][0]["type"], "function_call");
    let call_id = b2["output"][0]["call_id"].as_str().unwrap().to_string();
    let call_name = b2["output"][0]["name"].as_str().unwrap().to_string();
    let call_args = b2["output"][0]["arguments"].as_str().unwrap().to_string();
    assert_eq!(b2["usage"]["input_tokens"], 300); // 800 - 500
    assert_eq!(b2["usage"]["input_tokens_details"]["cached_tokens"], 200); // 500 - 300
    assert_eq!(b2["usage"]["output_tokens"], 20); // 60 - 40
    assert_eq!(b2["usage"]["output_tokens_details"]["reasoning_tokens"], 6); // 18 - 12

    let req3 = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": t1},
            {"type": "message", "role": "user", "content": "USE_ORACLE"},
            {"type": "function_call", "call_id": call_id, "name": call_name, "arguments": call_args},
            {"type": "function_call_output", "call_id": call_id, "output": "42"}
        ]
    });
    let r3 = http_request(addr, "POST", "/v1/responses", Some(&req3.to_string())).await;
    assert_eq!(r3.status, 200, "r3 failed: {}", r3.body);
    assert_eq!(
        r3.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    let b3: Value = serde_json::from_str(&r3.body).unwrap();
    let t3 = b3["output_text"].as_str().unwrap();
    assert!(t3.contains("CODEX_ORACLE=42"), "t3={t3}");
    assert_eq!(b3["usage"]["input_tokens"], 250); // 1050 - 800
    assert_eq!(b3["usage"]["input_tokens_details"]["cached_tokens"], 200); // 700 - 500
    assert_eq!(b3["usage"]["output_tokens"], 35); // 95 - 60
    assert_eq!(b3["usage"]["output_tokens_details"]["reasoning_tokens"], 7); // 25 - 18

    // 3. ForkSnapshot from Turn 1 preserves rollout & cumulative token baseline.
    let req_fork = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": t1},
            {"type": "message", "role": "user", "content": "BRANCH_B"}
        ]
    });
    let r_fork = http_request(addr, "POST", "/v1/responses", Some(&req_fork.to_string())).await;
    assert_eq!(r_fork.status, 200, "r_fork failed: {}", r_fork.body);
    assert_eq!(
        r_fork.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let b_fork: Value = serde_json::from_str(&r_fork.body).unwrap();
    let t_fork = b_fork["output_text"].as_str().unwrap();
    assert!(
        t_fork.contains("CODEX_ECHO=BRANCH_B|RESUME=True"),
        "t_fork={t_fork}"
    );
    assert_eq!(b_fork["usage"]["input_tokens"], 700); // 1200 - 500 baseline from Turn 1 snapshot!

    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_native_otlp_telemetry_collector_for_claude_and_codex() {
    let dir = std::env::temp_dir().join(format!("vo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Mock guest that verifies native OTLP env vars & Codex `[otel]` config.toml
    // and pushes real OTLP/HTTP JSON batches over loopback while EgressProxy is active.
    let otel_guest = dir.join("otel_mock_guest.py");
    std::fs::write(
        &otel_guest,
        r#"#!/usr/bin/env python3
import json
import os
import sys
import urllib.request

def append_jsonl(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()

def post_json(url, payload, headers):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status

def main():
    args = sys.argv[1:]
    prompt = ""
    i = 0
    while i < len(args):
        if args[i] == "-p" and i + 1 < len(args):
            prompt = args[i + 1]
            i += 2
        else:
            i += 1

    kind = os.environ.get("VAT_GUEST_KIND", "claude")
    vat_id = os.environ["VAT_ID"]
    sess_file = os.environ["VAT_SESSION_FILE"]

    if kind == "codex":
        codex_home = os.environ["CODEX_HOME"]
        cfg = open(os.path.join(codex_home, "config.toml"), encoding="utf-8").read()
        assert "[otel]" in cfg and 'protocol = "json"' in cfg, f"missing otel config: {cfg}"
        ep = os.environ["VAT_OTEL_ENDPOINT"].rstrip("/")
        st = post_json(
            f"{ep}/v1/logs",
            {
                "resourceLogs": [{
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "codex_exec"}}]},
                    "scopeLogs": [{
                        "logRecords": [
                            {"attributes": [
                                {"key": "event.name", "value": {"stringValue": "codex.api_request"}},
                                {"key": "http.response.status_code", "value": {"intValue": "200"}},
                                {"key": "model", "value": {"stringValue": "gpt-5.4"}},
                            ]},
                            {"attributes": [
                                {"key": "event.name", "value": {"stringValue": "codex.sse_event"}},
                                {"key": "event.kind", "value": {"stringValue": "response.completed"}},
                                {"key": "model", "value": {"stringValue": "gpt-5.4"}},
                                {"key": "input_token_count", "value": {"intValue": "900"}},
                                {"key": "cached_token_count", "value": {"intValue": "400"}},
                                {"key": "output_token_count", "value": {"intValue": "75"}},
                                {"key": "reasoning_token_count", "value": {"intValue": "15"}},
                            ]},
                        ]
                    }]
                }]
            },
            {"Content-Type": "application/json", "x-vat-id": vat_id},
        )
        assert st == 200
        append_jsonl(sess_file, {
            "type": "event_msg",
            "payload": {"type": "task_complete", "last_agent_message": f"CODEX_OTEL_OK:{prompt}"},
        })
        return

    # Claude guest checks official env vars and posts both /v1/logs and /v1/metrics.
    assert os.environ.get("CLAUDE_CODE_ENABLE_TELEMETRY") == "1"
    assert os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL") == "http/json"
    ep = os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"].rstrip("/")
    hdr_raw = os.environ.get("OTEL_EXPORTER_OTLP_HEADERS", "")
    headers = {"Content-Type": "application/json"}
    if "=" in hdr_raw:
        k, v = hdr_raw.split("=", 1)
        headers[k] = v

    st1 = post_json(
        f"{ep}/v1/logs",
        {
            "resourceLogs": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]},
                "scopeLogs": [{
                    "logRecords": [{
                        "attributes": [
                            {"key": "event.name", "value": {"stringValue": "claude_code.api_request"}},
                            {"key": "model", "value": {"stringValue": "claude-sonnet-4-5"}},
                            {"key": "input_tokens", "value": {"intValue": "640"}},
                            {"key": "output_tokens", "value": {"intValue": "88"}},
                            {"key": "cache_read_tokens", "value": {"intValue": "320"}},
                            {"key": "cost_usd", "value": {"doubleValue": 0.015}},
                        ]
                    }]
                }]
            }]
        },
        headers,
    )
    assert st1 == 200
    append_jsonl(sess_file, {
        "type": "assistant",
        "message": {
            "role": "assistant",
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 640, "output_tokens": 88, "cache_read_input_tokens": 320},
            "content": [{"type": "text", "text": f"CLAUDE_OTEL_OK:{prompt}"}],
        },
    })

if __name__ == "__main__":
    main()
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&otel_guest, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let vat_bin = env!("CARGO_BIN_EXE_vat");

    // Verify both Claude and Codex OTLP pipelines with EgressProxy ENABLED (proves NO_PROXY works).
    for (guest_kind, expected_model, expected_in, expected_out, expected_reason) in [
        ("claude", "claude-sonnet-4-5", 640u64, 88u64, 0u64),
        ("codex", "gpt-5.4", 900u64, 75u64, 15u64),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let mut child = Command::new(vat_bin)
            .args([
                "--listen",
                &addr.to_string(),
                "--data-dir",
                &dir.join(&guest_kind[..2]).to_string_lossy(),
                "--oracle-bin",
                vat_bin,
                "--guest-kind",
                guest_kind,
                "--guest-cmd",
                &otel_guest.to_string_lossy(),
                "--driver",
                "per-turn",
                "--isolation",
                "process",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(addr).await.is_ok() {
                let h = http_request(addr, "GET", "/healthz", None).await;
                if h.status == 200 {
                    let hj: Value = serde_json::from_str(&h.body).unwrap();
                    assert_eq!(hj["otel_enabled"], true);
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "{guest_kind} otel server failed to start");

        let (endpoint, req) = if guest_kind == "codex" {
            (
                "/v1/responses",
                json!({
                    "model": expected_model,
                    "instructions": "otel test",
                    "input": "ping"
                }),
            )
        } else {
            (
                "/v1/messages",
                json!({
                    "model": expected_model,
                    "system": "otel test",
                    "messages": [{"role": "user", "content": "ping"}]
                }),
            )
        };
        let r = http_request(addr, "POST", endpoint, Some(&req.to_string())).await;
        assert_eq!(r.status, 200, "{guest_kind} request failed: {}", r.body);

        let tel = http_request(addr, "GET", "/v1/telemetry", None).await;
        assert_eq!(tel.status, 200, "GET /v1/telemetry failed: {}", tel.body);
        let tj: Value = serde_json::from_str(&tel.body).unwrap();
        assert_eq!(tj["api_requests"], 1);
        assert_eq!(tj["token_usage"]["input_tokens"], expected_in);
        assert_eq!(tj["token_usage"]["output_tokens"], expected_out);
        if expected_reason > 0 {
            assert_eq!(
                tj["token_usage"]["reasoning_output_tokens"],
                expected_reason
            );
        }
        assert_eq!(tj["by_model"][expected_model]["input_tokens"], expected_in);

        let _ = child.kill().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dual_mode_oauth_callback_and_device_code_http_api() {
    use base64::Engine as _;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use vat_core::fs_layout::GuestKind;
    use vat_core::oauth::{CODEX_OAUTH_CLIENT_ID, CODEX_OAUTH_REDIRECT_URI, OAuthConfig};
    use vat_core::runtime::{IsolationMode, VatConfig, VatManager};

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();

    let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
    let p_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        json!({"https://api.openai.com/auth": {"chatgpt_account_id": "acct_http_e2e"}}).to_string(),
    );
    let p_acc = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(json!({"exp": 4_102_444_800_i64}).to_string());
    let id_tok = format!("{h}.{p_id}.sig");
    let acc_tok = format!("{h}.{p_acc}.sig");

    tokio::spawn(async move {
        let mut dev_polls = 0usize;
        for _ in 0..5 {
            let Ok((mut sock, _)) = mock_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            let (status, body) = match path {
                "/oauth/token" => (
                    "200 OK",
                    json!({
                        "id_token": id_tok,
                        "access_token": acc_tok,
                        "refresh_token": "ref_http_e2e"
                    })
                    .to_string(),
                ),
                "/api/accounts/deviceauth/usercode" => (
                    "200 OK",
                    json!({
                        "device_auth_id": "dev_http_1",
                        "user_code": "LIVE-99887",
                        "interval": "1"
                    })
                    .to_string(),
                ),
                "/api/accounts/deviceauth/token" => {
                    dev_polls += 1;
                    if dev_polls == 1 {
                        (
                            "403 Forbidden",
                            json!({"error": {"code": "deviceauth_authorization_pending"}})
                                .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            json!({
                                "authorization_code": "ac.dev.http",
                                "code_verifier": "ver_dev_http"
                            })
                            .to_string(),
                        )
                    }
                }
                _ => ("404 Not Found", "{}".to_string()),
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });

    let dir = std::env::temp_dir().join(format!("vat-oauth-api-{}", std::process::id()));
    let mut cfg = VatConfig::new(dir.clone(), std::path::PathBuf::from("vat-oracle"), "codex");
    cfg.guest_kind = GuestKind::Codex;
    cfg.isolation = IsolationMode::Process;
    cfg.enable_egress_proxy = false;
    cfg.enable_otel = false;
    cfg.oauth = Some(OAuthConfig {
        issuer_base: format!("http://{mock_addr}"),
        client_id: CODEX_OAUTH_CLIENT_ID.to_string(),
        redirect_uri: CODEX_OAUTH_REDIRECT_URI.to_string(),
        upstream_proxy: None,
        session_ttl_ms: 60_000,
    });
    let manager = Arc::new(VatManager::new(cfg).await.unwrap());
    let app = vat::api::build_app(Arc::clone(&manager));
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(api_listener, app).await.unwrap();
    });

    // 1. OAuth PKCE callback URL parsing flow
    let start = http_request(
        api_addr,
        "POST",
        "/v1/auth/oauth/start",
        Some(r#"{"label":"codex-oauth"}"#),
    )
    .await;
    assert_eq!(start.status, 200, "{}", start.body);
    let sj: Value = serde_json::from_str(&start.body).unwrap();
    let auth_url = sj["authorize_url"].as_str().unwrap();
    let state = auth_url
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let cb = http_request(
        api_addr,
        "POST",
        "/v1/auth/oauth/callback",
        Some(
            &json!({
                "callback_url": format!("http://127.0.0.1:1455/auth/callback?code=ac.e2e.1&state={state}")
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(cb.status, 200, "{}", cb.body);
    let cbj: Value = serde_json::from_str(&cb.body).unwrap();
    assert_eq!(cbj["configured"], true);
    assert_eq!(cbj["masked_preview"], "auth.json (chatgpt)");
    assert_eq!(cbj["label"], "codex-oauth");

    // 2. Device Code flow
    let dev = http_request(
        api_addr,
        "POST",
        "/v1/auth/device/start",
        Some(r#"{"label":"codex-device"}"#),
    )
    .await;
    assert_eq!(dev.status, 200, "{}", dev.body);
    let dj: Value = serde_json::from_str(&dev.body).unwrap();
    assert_eq!(dj["user_code"], "LIVE-99887");
    let dev_sid = dj["session_id"].as_str().unwrap();

    let mut completed = false;
    for _ in 0..40 {
        let poll = http_request(api_addr, "GET", &format!("/v1/auth/device/{dev_sid}"), None).await;
        assert_eq!(poll.status, 200, "{}", poll.body);
        let pj: Value = serde_json::from_str(&poll.body).unwrap();
        if pj["status"] == "completed" {
            assert_eq!(pj["auth"]["label"], "codex-device");
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(completed, "device code HTTP flow did not complete");

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_openai_responses_api_codex_streaming_tools_resume_and_auth() {
    let dir = std::env::temp_dir().join(format!(
        "vr-{}-{}",
        std::process::id(),
        vat_core::clock::now_unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mock_path = dir.join("codex_mock_guest.py");
    std::fs::write(&mock_path, CODEX_MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mock_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let oracle_bin = PathBuf::from(vat_bin);
    let gw_key = "sk-vat-responses-secret";

    let mut child = Command::new(vat_bin)
        .args([
            "--listen",
            &addr.to_string(),
            "--api-key",
            gw_key,
            "--data-dir",
            &dir.join("data").to_string_lossy(),
            "--oracle-bin",
            &oracle_bin.to_string_lossy(),
            "--guest-kind",
            "codex",
            "--guest-cmd",
            &mock_path.to_string_lossy(),
            "--isolation",
            "process",
            "--no-egress",
            "--parallel-settle-ms",
            "40",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            drop(stream);
            let h = http_request(addr, "GET", "/healthz", None).await;
            if h.status == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "responses vat server failed to start");

    // 1. Missing Bearer token returns OpenAI-shaped 401 authentication_error.
    let unauth = http_request(
        addr,
        "POST",
        "/v1/responses",
        Some(&json!({"model": "gpt-5.4", "input": "hello"}).to_string()),
    )
    .await;
    assert_eq!(unauth.status, 401);
    let unauth_json: Value = serde_json::from_str(&unauth.body).unwrap();
    assert_eq!(unauth_json["error"]["type"], "authentication_error");
    assert_eq!(unauth_json["error"]["code"], "invalid_api_key");

    let bearer = format!("Bearer {gw_key}");
    let auth_hdrs = [("Authorization", bearer.as_str())];

    // Seed Codex auth.json via PUT /v1/auth using Bearer auth.
    let auth_put = json!({
        "mode": "credentials_json",
        "label": "codex-responses-e2e",
        "secret": json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": "tok_codex_live",
                "refresh_token": "tok_codex_refresh_secret"
            }
        }).to_string()
    })
    .to_string();
    let put_res =
        http_request_with_headers(addr, "PUT", "/v1/auth", &auth_hdrs, Some(&auth_put)).await;
    assert_eq!(put_res.status, 200, "PUT /v1/auth failed: {}", put_res.body);

    let tools = json!([{
        "type": "function",
        "name": "lookup",
        "description": "Lookup key",
        "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
    }]);

    // 2. Non-streaming ColdReplay via POST /v1/responses with string input + instructions.
    let req1 = json!({
        "model": "gpt-5.4-vat",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": "CHECK_CODEX_ENV"
    });
    let r1 = http_request_with_headers(
        addr,
        "POST",
        "/v1/responses",
        &auth_hdrs,
        Some(&req1.to_string()),
    )
    .await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["object"], "response");
    assert_eq!(b1["status"], "completed");
    assert_eq!(b1["model"], "gpt-5.4-vat");

    let models_r = http_request_with_headers(addr, "GET", "/v1/models", &auth_hdrs, None).await;
    assert_eq!(models_r.status, 200, "models failed: {}", models_r.body);
    let models_b: Value = serde_json::from_str(&models_r.body).unwrap();
    assert_eq!(models_b["object"], "list");
    assert_eq!(models_b["model_suffix"], "-vat");
    assert!(
        models_b["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "gpt-6.3-astra-vat" && m["upstream_model"] == "gpt-6.3-astra")
    );
    assert_eq!(b1["output"][0]["type"], "message");
    assert_eq!(b1["output"][0]["role"], "assistant");
    let t1 = b1["output_text"].as_str().unwrap().to_string();
    assert!(t1.contains("AGENTS=True"), "t1={t1}");
    assert_eq!(b1["usage"]["input_tokens"], 500);
    assert_eq!(b1["usage"]["input_tokens_details"]["cached_tokens"], 300);
    assert_eq!(b1["usage"]["output_tokens"], 40);
    assert_eq!(b1["usage"]["output_tokens_details"]["reasoning_tokens"], 12);
    assert_eq!(b1["usage"]["total_tokens"], 540);

    // 3. ResumeIdle -> Oracle suspend -> function_call SSE stream.
    let req2 = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "stream": true,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": t1}]},
            {"type": "message", "role": "user", "content": "USE_ORACLE"}
        ]
    });
    let r2 = http_request_with_headers(
        addr,
        "POST",
        "/v1/responses",
        &auth_hdrs,
        Some(&req2.to_string()),
    )
    .await;
    assert_eq!(r2.status, 200, "r2 failed: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    assert!(
        r2.headers
            .get("content-type")
            .is_some_and(|v| v.contains("text/event-stream")),
        "expected SSE content-type, got {:?}",
        r2.headers
    );
    assert!(r2.body.contains("event: response.created\n"));
    assert!(
        r2.body
            .contains("event: response.function_call_arguments.delta\n")
    );
    assert!(r2.body.contains("event: response.completed\n"));

    // Extract completed response payload from SSE stream to get call_id & arguments.
    let completed_line = r2
        .body
        .lines()
        .rev()
        .find(|l| l.starts_with("data: "))
        .expect("missing final SSE data line");
    let completed_ev: Value =
        serde_json::from_str(completed_line.strip_prefix("data: ").unwrap()).unwrap();
    assert_eq!(completed_ev["type"], "response.completed");
    let fc = &completed_ev["response"]["output"][0];
    assert_eq!(fc["type"], "function_call");
    let call_id = fc["call_id"].as_str().unwrap().to_string();
    let call_name = fc["name"].as_str().unwrap().to_string();
    let call_args = fc["arguments"].as_str().unwrap().to_string();

    // 4. WakeSuspended with function_call + function_call_output -> SSE text stream.
    let req3 = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "stream": true,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": t1},
            {"type": "message", "role": "user", "content": "USE_ORACLE"},
            {"type": "function_call", "call_id": call_id, "name": call_name, "arguments": call_args},
            {"type": "function_call_output", "call_id": call_id, "output": "99"}
        ]
    });
    let r3 = http_request_with_headers(
        addr,
        "POST",
        "/v1/responses",
        &auth_hdrs,
        Some(&req3.to_string()),
    )
    .await;
    assert_eq!(r3.status, 200, "r3 failed: {}", r3.body);
    assert_eq!(
        r3.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    assert!(r3.body.contains("event: response.output_text.delta\n"));
    assert!(r3.body.contains("CODEX_ORACLE=99"), "r3 body={}", r3.body);

    // 5. ForkSnapshot from Turn 1 via POST /v1/responses non-streaming.
    let req_fork = json!({
        "model": "gpt-5.4",
        "instructions": "You are a Codex guest.",
        "tools": tools,
        "input": [
            {"type": "message", "role": "user", "content": "CHECK_CODEX_ENV"},
            {"type": "message", "role": "assistant", "content": t1},
            {"type": "message", "role": "user", "content": "BRANCH_Z"}
        ]
    });
    let r_fork = http_request_with_headers(
        addr,
        "POST",
        "/v1/responses",
        &auth_hdrs,
        Some(&req_fork.to_string()),
    )
    .await;
    assert_eq!(r_fork.status, 200, "r_fork failed: {}", r_fork.body);
    assert_eq!(
        r_fork.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let b_fork: Value = serde_json::from_str(&r_fork.body).unwrap();
    assert!(
        b_fork["output_text"]
            .as_str()
            .unwrap()
            .contains("CODEX_ECHO=BRANCH_Z|RESUME=True"),
        "b_fork={b_fork}"
    );
    assert_eq!(b_fork["usage"]["input_tokens"], 700);

    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}

const ANTIGRAVITY_MOCK_GUEST_PY: &str = r#"#!/usr/bin/env python3
import json
import os
import subprocess
import sys

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def handle_prompt(prompt, conv_id, resumed, model_arg, turn_idx, cum_usage):
    home = os.environ["HOME"]
    agy_dir = os.path.join(home, ".gemini", "antigravity-cli")
    agents_ok = os.path.exists("AGENTS.md")
    settings_path = os.path.join(agy_dir, "settings.json")
    settings = json.load(open(settings_path, encoding="utf-8")) if os.path.exists(settings_path) else {}
    token_path = os.path.join(agy_dir, "antigravity-oauth-token")
    has_refresh = False
    if os.path.exists(token_path):
        tok = json.load(open(token_path, encoding="utf-8"))
        has_refresh = bool((tok.get("token") or tok).get("refresh_token"))
    ssh_ok = bool(os.environ.get("SSH_CONNECTION"))
    api_key = os.environ.get("GEMINI_API_KEY", "")

    if "TRIGGER_ERROR" in prompt:
        emit({
            "event": "result",
            "result": {
                "conversation_id": conv_id,
                "status": "ERROR",
                "error": "antigravity upstream token expired",
            },
        })
        return

    if "USE_ORACLE" in prompt:
        emit({
            "event": "step_update",
            "step_update": {
                "conversation_id": conv_id,
                "step_type": "tool",
                "state": "ACTIVE",
                "tool_name": "run_command",
                "tool_info": {"command": "vat-oracle --tool lookup --args '{\"k\":\"agy_key\"}'"},
            },
        })
        out = subprocess.check_output(
            [
                "vat-oracle",
                "--tool",
                "lookup",
                "--args",
                json.dumps({"k": "agy_key"}),
            ],
            text=True,
        ).strip()
        reply = f"AGY_ORACLE={out}|MODEL={model_arg}"
    elif "CHECK_AGY_ENV" in prompt:
        provider = settings.get("modelProvider", "")
        reply = (
            f"AGENTS={agents_ok}|SSH={ssh_ok}|REFRESH={has_refresh}"
            f"|PROVIDER={provider}|APIKEY={bool(api_key)}|MODEL={model_arg}"
            f"|RESUMED={resumed}|TURN={turn_idx}"
        )
    else:
        reply = f"AGY_ECHO={prompt}|RESUMED={resumed}|TURN={turn_idx}"

    cum_usage["input_tokens"] += 120 + turn_idx * 10
    cum_usage["output_tokens"] += 30 + turn_idx * 5
    cum_usage["cache_read_input_tokens"] += 40

    emit({
        "event": "step_update",
        "step_update": {
            "conversation_id": conv_id,
            "step_type": "agent_response",
            "state": "ACTIVE",
            "text_delta": reply,
        },
    })
    emit({
        "event": "result",
        "result": {
            "conversation_id": conv_id,
            "status": "SUCCESS",
            "response": reply,
            "usage": dict(cum_usage),
        },
    })

def main():
    args = sys.argv[1:]
    assert "--dangerously-skip-permissions" in args, f"missing permission flag: {args}"
    assert "--no-server" in args, f"missing --no-server: {args}"
    assert "--disable-slash-commands" in args, f"missing --disable-slash-commands: {args}"
    assert "--output-format" in args and "stream-json" in args, f"missing stream-json: {args}"

    model_arg = ""
    conv_arg = None
    prompt_arg = None
    persistent = "--input-format" in args

    i = 0
    while i < len(args):
        if args[i] == "--model" and i + 1 < len(args):
            model_arg = args[i + 1]
            i += 2
        elif args[i] == "--conversation" and i + 1 < len(args):
            conv_arg = args[i + 1]
            i += 2
        elif args[i] == "-p" and i + 1 < len(args):
            prompt_arg = args[i + 1]
            i += 2
        else:
            i += 1

    resumed = conv_arg is not None
    conv_id = conv_arg or "agy-session-live-0001"
    cum_usage = {
        "input_tokens": 130 if resumed else 0,
        "output_tokens": 35 if resumed else 0,
        "cache_read_input_tokens": 40 if resumed else 0,
    }
    emit({
        "event": "init",
        "conversation_id": conv_id,
        "model": model_arg,
    })

    if persistent:
        turn_idx = 0
        for raw in sys.stdin:
            raw = raw.strip()
            if not raw:
                continue
            msg = json.loads(raw)
            assert msg.get("event") == "user", f"unexpected stdin envelope: {msg}"
            prompt = msg["message"]["content"]
            turn_idx += 1
            handle_prompt(prompt, conv_id, resumed, model_arg, turn_idx, cum_usage)
    else:
        assert prompt_arg is not None, f"missing -p prompt in per-turn mode: {args}"
        handle_prompt(prompt_arg, conv_id, resumed, model_arg, 1, cum_usage)

if __name__ == "__main__":
    main()
"#;

#[tokio::test]
async fn e2e_antigravity_persistent_stdout_stream_json_oracle_fork_and_error() {
    let dir = std::env::temp_dir().join(format!(
        "va-p-{}-{}",
        std::process::id(),
        vat_core::clock::now_unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Name the executable `agy` so `GuestKind::Auto` and `is_antigravity_cli` both engage
    // real Antigravity CLI flags + stdout NDJSON capture.
    let mock_path = dir.join("agy");
    std::fs::write(&mock_path, ANTIGRAVITY_MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mock_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let oracle_bin = PathBuf::from(vat_bin);

    let mut child = Command::new(vat_bin)
        .args([
            "--listen",
            &addr.to_string(),
            "--data-dir",
            &dir.join("data").to_string_lossy(),
            "--oracle-bin",
            &oracle_bin.to_string_lossy(),
            "--guest-cmd",
            &mock_path.to_string_lossy(),
            "--isolation",
            "process",
            "--no-egress",
            "--parallel-settle-ms",
            "40",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            drop(stream);
            let h = http_request(addr, "GET", "/healthz", None).await;
            if h.status == 200 {
                let hj: Value = serde_json::from_str(&h.body).unwrap();
                assert_eq!(hj["guest_kind"], "antigravity");
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "antigravity vat server failed to start");

    // Verify GET /v1/models lists Antigravity Gemini models with -vat suffix.
    let models_r = http_request(addr, "GET", "/v1/models", None).await;
    assert_eq!(models_r.status, 200, "models failed: {}", models_r.body);
    let models_b: Value = serde_json::from_str(&models_r.body).unwrap();
    assert!(
        models_b["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "gemini-3.1-pro-preview-vat"
                && m["upstream_model"] == "gemini-3.1-pro-preview")
    );

    // Seed Antigravity OAuth token JSON via PUT /v1/auth and confirm refresh_token is preserved.
    let auth_put = json!({
        "mode": "credentials_json",
        "label": "agy-oauth-e2e",
        "secret": json!({
            "token": {
                "access_token": "ya29.test_access_token",
                "refresh_token": "1//0g_test_refresh_token",
                "token_type": "Bearer",
                "expiry": "2099-01-01T00:00:00Z"
            },
            "auth_method": "consumer"
        }).to_string()
    })
    .to_string();
    let put_res = http_request(addr, "PUT", "/v1/auth", Some(&auth_put)).await;
    assert_eq!(put_res.status, 200, "PUT /v1/auth failed: {}", put_res.body);
    let put_json: Value = serde_json::from_str(&put_res.body).unwrap();
    assert_eq!(
        put_json["masked_preview"],
        "antigravity-oauth-token (consumer)"
    );

    // Cross-protocol calls on /v1/messages and /v1/responses MUST be rejected for Antigravity.
    let bad_msg = http_request(
        addr,
        "POST",
        "/v1/messages",
        Some(&json!({"model": "gemini-3.1-pro-preview-vat", "messages": [{"role": "user", "content": "hi"}]}).to_string()),
    )
    .await;
    assert_eq!(
        bad_msg.status, 400,
        "expected 400 on /v1/messages: {}",
        bad_msg.body
    );
    let bad_resp = http_request(
        addr,
        "POST",
        "/v1/responses",
        Some(&json!({"model": "gemini-3.1-pro-preview-vat", "input": "hi"}).to_string()),
    )
    .await;
    assert_eq!(
        bad_resp.status, 400,
        "expected 400 on /v1/responses: {}",
        bad_resp.body
    );

    let gemini_endpoint = "/v1beta/models/gemini-3.1-pro-preview-vat:generateContent";
    let tools = json!([{
        "functionDeclarations": [{
            "name": "lookup",
            "description": "Lookup key",
            "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
        }]
    }]);
    let sys = json!({"parts": [{"text": "You are an Antigravity guest."}]});

    // 1. ColdReplay: verify AGENTS.md, SSH headless env, preserved refresh_token, stdout capture,
    // dynamic conversation_id discovery, and Gemini native usageMetadata extraction.
    let req1 = json!({
        "systemInstruction": sys,
        "tools": tools,
        "contents": [{"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]}]
    });
    let r1 = http_request(addr, "POST", gemini_endpoint, Some(&req1.to_string())).await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-vat-route").map(String::as_str),
        Some("cold_replay")
    );
    assert_eq!(
        r1.headers.get("x-vat-session-id").map(String::as_str),
        Some("agy-session-live-0001")
    );
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let t1 = b1["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(t1.contains("AGENTS=True"), "t1={t1}");
    assert!(t1.contains("SSH=True"), "t1={t1}");
    assert!(t1.contains("REFRESH=True"), "t1={t1}");
    assert!(t1.contains("MODEL=gemini-3.1-pro-preview"), "t1={t1}");
    assert!(t1.contains("TURN=1"), "t1={t1}");
    assert_eq!(b1["usageMetadata"]["promptTokenCount"], 130);
    assert_eq!(b1["usageMetadata"]["candidatesTokenCount"], 35);
    assert_eq!(b1["usageMetadata"]["cachedContentTokenCount"], 40);

    // 2. ResumeIdle (same persistent process, turn 2) -> Oracle suspend -> WakeSuspended.
    let req2 = json!({
        "systemInstruction": sys,
        "tools": tools,
        "contents": [
            {"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]},
            {"role": "model", "parts": [{"text": t1}]},
            {"role": "user", "parts": [{"text": "USE_ORACLE"}]}
        ]
    });
    let r2 = http_request(addr, "POST", gemini_endpoint, Some(&req2.to_string())).await;
    assert_eq!(r2.status, 200, "r2 failed: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    let b2: Value = serde_json::from_str(&r2.body).unwrap();
    let fc_part = &b2["candidates"][0]["content"]["parts"][0];
    let fc_name = fc_part["functionCall"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fc_name, "lookup");

    // Verify Gemini native functionResponse matching by function name (even without echoing id).
    let req3 = json!({
        "systemInstruction": sys,
        "tools": tools,
        "contents": [
            {"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]},
            {"role": "model", "parts": [{"text": t1}]},
            {"role": "user", "parts": [{"text": "USE_ORACLE"}]},
            {"role": "model", "parts": b2["candidates"][0]["content"]["parts"]},
            {"role": "user", "parts": [{"functionResponse": {"name": fc_name, "response": "777"}}]}
        ]
    });
    let r3 = http_request(addr, "POST", gemini_endpoint, Some(&req3.to_string())).await;
    assert_eq!(r3.status, 200, "r3 failed: {}", r3.body);
    assert_eq!(
        r3.headers.get("x-vat-route").map(String::as_str),
        Some("wake_suspended")
    );
    let b3: Value = serde_json::from_str(&r3.body).unwrap();
    let t3 = b3["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap();
    assert!(t3.contains("AGY_ORACLE=777"), "t3={t3}");
    assert_eq!(b3["usageMetadata"]["promptTokenCount"], 140);
    assert_eq!(b3["usageMetadata"]["candidatesTokenCount"], 40);

    // 3. ForkSnapshot from Turn 1 resumes via `--conversation agy-session-live-0001`
    // and preserves cumulative usage baseline from Turn 1.
    let req_fork = json!({
        "systemInstruction": sys,
        "tools": tools,
        "contents": [
            {"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]},
            {"role": "model", "parts": [{"text": t1}]},
            {"role": "user", "parts": [{"text": "BRANCH_AGY"}]}
        ]
    });
    let r_fork = http_request(addr, "POST", gemini_endpoint, Some(&req_fork.to_string())).await;
    assert_eq!(r_fork.status, 200, "r_fork failed: {}", r_fork.body);
    assert_eq!(
        r_fork.headers.get("x-vat-route").map(String::as_str),
        Some("fork_snapshot")
    );
    let b_fork: Value = serde_json::from_str(&r_fork.body).unwrap();
    let t_fork = b_fork["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        t_fork.contains("AGY_ECHO=BRANCH_AGY|RESUMED=True|TURN=1"),
        "t_fork={t_fork}"
    );
    assert_eq!(b_fork["usageMetadata"]["promptTokenCount"], 130);
    assert_eq!(b_fork["usageMetadata"]["candidatesTokenCount"], 35);

    // 4. Guest result status == ERROR surfaces immediately as HTTP 500 Google error instead of hanging.
    let req_err = json!({
        "systemInstruction": sys,
        "tools": tools,
        "contents": [
            {"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]},
            {"role": "model", "parts": [{"text": t1}]},
            {"role": "user", "parts": [{"text": "BRANCH_AGY"}]},
            {"role": "model", "parts": [{"text": t_fork}]},
            {"role": "user", "parts": [{"text": "TRIGGER_ERROR"}]}
        ]
    });
    let r_err = http_request(addr, "POST", gemini_endpoint, Some(&req_err.to_string())).await;
    assert_eq!(
        r_err.status, 502,
        "expected 502 for guest ERROR, got {}: {}",
        r_err.status, r_err.body
    );
    assert!(
        r_err.body.contains("antigravity upstream token expired"),
        "r_err.body={}",
        r_err.body
    );

    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_antigravity_per_turn_gemini_api_and_gemini_api_key() {
    let dir = std::env::temp_dir().join(format!(
        "va-r-{}-{}",
        std::process::id(),
        vat_core::clock::now_unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Name the executable `antigravity` to verify the alternate binary basename too.
    let mock_path = dir.join("antigravity");
    std::fs::write(&mock_path, ANTIGRAVITY_MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mock_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let oracle_bin = PathBuf::from(vat_bin);

    let mut child = Command::new(vat_bin)
        .args([
            "--listen",
            &addr.to_string(),
            "--data-dir",
            &dir.join("data").to_string_lossy(),
            "--oracle-bin",
            &oracle_bin.to_string_lossy(),
            "--guest-kind",
            "antigravity",
            "--guest-cmd",
            &mock_path.to_string_lossy(),
            "--driver",
            "per-turn",
            "--isolation",
            "process",
            "--no-egress",
            "--parallel-settle-ms",
            "40",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            drop(stream);
            let h = http_request(addr, "GET", "/healthz", None).await;
            if h.status == 200 {
                let hj: Value = serde_json::from_str(&h.body).unwrap();
                assert_eq!(hj["guest_kind"], "antigravity");
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "antigravity per-turn vat server failed to start");

    // Seed Gemini API key via PUT /v1/auth -> sets GEMINI_API_KEY + settings.json modelProvider=gemini.
    let auth_put = json!({
        "mode": "api_key",
        "label": "gemini-dev-key",
        "secret": "AIzaSyTestAntigravityKey123456"
    })
    .to_string();
    let put_res = http_request(addr, "PUT", "/v1/auth", Some(&auth_put)).await;
    assert_eq!(put_res.status, 200, "PUT /v1/auth failed: {}", put_res.body);

    // 1. Non-streaming POST /v1beta/models/{model}:generateContent verifies GEMINI_API_KEY + modelProvider=gemini.
    let req1 = json!({
        "systemInstruction": {"parts": [{"text": "You are Antigravity."}]},
        "contents": [{"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]}]
    });
    let r1 = http_request(
        addr,
        "POST",
        "/v1beta/models/gemini-3.8-flash-high-vat:generateContent",
        Some(&req1.to_string()),
    )
    .await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    let t1 = b1["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(t1.contains("PROVIDER=gemini"), "t1={t1}");
    assert!(t1.contains("APIKEY=True"), "t1={t1}");
    assert!(t1.contains("MODEL=gemini-3.8-flash-high"), "t1={t1}");
    assert!(t1.contains("RESUMED=False"), "t1={t1}");

    // 2. Streaming POST /v1beta/models/{model}:streamGenerateContent?alt=sse resumes via `--conversation <session_id>`.
    let req2 = json!({
        "systemInstruction": {"parts": [{"text": "You are Antigravity."}]},
        "contents": [
            {"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]},
            {"role": "model", "parts": [{"text": t1}]},
            {"role": "user", "parts": [{"text": "SECOND_TURN"}]}
        ]
    });
    let r2 = http_request(
        addr,
        "POST",
        "/v1beta/models/gemini-3.8-flash-high-vat:streamGenerateContent?alt=sse",
        Some(&req2.to_string()),
    )
    .await;
    assert_eq!(r2.status, 200, "r2 failed: {}", r2.body);
    assert_eq!(
        r2.headers.get("x-vat-route").map(String::as_str),
        Some("resume_idle")
    );
    assert!(r2.body.starts_with("data: "), "r2.body={}", r2.body);
    assert!(
        r2.body.contains("AGY_ECHO=SECOND_TURN|RESUMED=True|TURN=1"),
        "r2.body={}",
        r2.body
    );

    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_single_instance_multi_guest_sqlite_routing_egress_and_restart() {
    let dir = std::env::temp_dir().join(format!(
        "vm-mg-{}-{}",
        std::process::id(),
        vat_core::clock::now_unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let claude_mock = dir.join("mock_claude.py");
    let codex_mock = dir.join("codex");
    let agy_mock = dir.join("agy");
    std::fs::write(&claude_mock, MOCK_GUEST_PY).unwrap();
    std::fs::write(&codex_mock, CODEX_MOCK_GUEST_PY).unwrap();
    std::fs::write(&agy_mock, ANTIGRAVITY_MOCK_GUEST_PY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [&claude_mock, &codex_mock, &agy_mock] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let db_path = dir.join("host-config.sqlite3");
    let data_dir = dir.join("data");
    let vat_bin = env!("CARGO_BIN_EXE_vat");
    let oracle_bin = PathBuf::from(vat_bin);

    let spawn_gateway = |addr: SocketAddr| {
        Command::new(vat_bin)
            .args([
                "--listen",
                &addr.to_string(),
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--db",
                &db_path.to_string_lossy(),
                "--oracle-bin",
                &oracle_bin.to_string_lossy(),
                "--guest-kind",
                "claude",
                "--guest-cmd",
                &claude_mock.to_string_lossy(),
                "--allow-custom-guest-programs",
                "--isolation",
                "process",
                "--no-otel",
                "--parallel-settle-ms",
                "40",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };

    let wait_ready = |addr: SocketAddr| async move {
        for _ in 0..80 {
            if let Ok(stream) = TcpStream::connect(addr).await {
                drop(stream);
                let h = http_request(addr, "GET", "/healthz", None).await;
                if h.status == 200 {
                    return serde_json::from_str::<Value>(&h.body).unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("multi-guest vat server failed to start");
    };

    // --- Boot #1: seed default claude profile and add codex + antigravity hot via API ---
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    drop(listener1);
    let mut child1 = spawn_gateway(addr1);
    let h1 = wait_ready(addr1).await;
    assert_eq!(h1["profiles_count"], 1);
    assert_eq!(h1["db_path"], db_path.display().to_string());

    // Control panel HTML is embedded and served on GET /
    let ui_res = http_request(addr1, "GET", "/", None).await;
    assert_eq!(ui_res.status, 200);
    assert!(ui_res.body.contains("<!doctype html>") || ui_res.body.contains("<!DOCTYPE html>"));

    // Add Codex profile
    let codex_create = json!({
        "id": "codex-team",
        "label": "Codex Team",
        "guest_kind": "codex",
        "enabled": true,
        "is_default": false,
        "guest_program": codex_mock.to_string_lossy(),
        "driver_mode": "per-turn",
        "model_patterns": ["gpt-*"],
        "exposed_models": ["gpt-6.3-astra"]
    })
    .to_string();
    let res_codex = http_request(addr1, "POST", "/v1/profiles", Some(&codex_create)).await;
    assert_eq!(res_codex.status, 201, "create codex: {}", res_codex.body);

    // Add Antigravity profile
    let agy_create = json!({
        "id": "agy-flash",
        "label": "Antigravity Flash",
        "guest_kind": "antigravity",
        "enabled": true,
        "is_default": false,
        "guest_program": agy_mock.to_string_lossy(),
        "driver_mode": "per-turn",
        "model_patterns": ["gemini-*"],
        "exposed_models": ["gemini-3.8-flash-high"]
    })
    .to_string();
    let res_agy = http_request(addr1, "POST", "/v1/profiles", Some(&agy_create)).await;
    assert_eq!(res_agy.status, 201, "create agy: {}", res_agy.body);

    // Configure per-profile isolated credentials and app_meta in SQLite
    let agy_auth = json!({
        "mode": "api_key",
        "label": "gemini-team-key",
        "secret": "AIzaSyMultiGuestTestKey987654"
    })
    .to_string();
    let res_agy_auth =
        http_request(addr1, "PUT", "/v1/profiles/agy-flash/auth", Some(&agy_auth)).await;
    assert_eq!(res_agy_auth.status, 200, "agy auth: {}", res_agy_auth.body);

    let meta_put = http_request(
        addr1,
        "PUT",
        "/v1/meta/deployment.cluster",
        Some(&json!({"value": "multi-guest-e2e"}).to_string()),
    )
    .await;
    assert_eq!(meta_put.status, 200);

    // 1. Auto-route Claude via /v1/messages
    let r_claude = http_request(
        addr1,
        "POST",
        "/v1/messages",
        Some(
            &json!({
                "model": "claude-sonnet-4-6-vat",
                "messages": [{"role": "user", "content": "HELLO_CLAUDE"}]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_claude.status, 200, "claude failed: {}", r_claude.body);
    assert_eq!(
        r_claude.headers.get("x-vat-profile-id").map(String::as_str),
        Some("claude")
    );
    assert_eq!(
        r_claude.headers.get("x-vat-guest-kind").map(String::as_str),
        Some("claude")
    );

    // 2. Auto-route Codex via /v1/responses
    let r_codex = http_request(
        addr1,
        "POST",
        "/v1/responses",
        Some(
            &json!({
                "model": "gpt-6.3-astra-vat",
                "input": "HELLO_CODEX"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_codex.status, 200, "codex failed: {}", r_codex.body);
    assert_eq!(
        r_codex.headers.get("x-vat-profile-id").map(String::as_str),
        Some("codex-team")
    );
    assert_eq!(
        r_codex.headers.get("x-vat-guest-kind").map(String::as_str),
        Some("codex")
    );

    // 3. Explicit `<profile_id>/<model>` route to Antigravity via native Gemini endpoint + verify isolated Gemini credential
    let r_agy = http_request(
        addr1,
        "POST",
        "/v1beta/models/agy-flash/gemini-3.8-flash-high-vat:generateContent",
        Some(
            &json!({
                "contents": [{"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]}]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_agy.status, 200, "agy failed: {}", r_agy.body);
    assert_eq!(
        r_agy.headers.get("x-vat-profile-id").map(String::as_str),
        Some("agy-flash")
    );
    assert_eq!(
        r_agy.headers.get("x-vat-guest-kind").map(String::as_str),
        Some("antigravity")
    );
    let agy_json: Value = serde_json::from_str(&r_agy.body).unwrap();
    let agy_text = agy_json["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap();
    assert!(agy_text.contains("PROVIDER=gemini"), "agy_text={agy_text}");
    assert!(agy_text.contains("APIKEY=True"), "agy_text={agy_text}");

    // 4. Cross-protocol routing across the 3 heterogeneous guests MUST be rejected with 400.
    let cross_codex_on_msg = http_request(
        addr1,
        "POST",
        "/v1/messages",
        Some(
            &json!({"model": "gpt-6.3-astra-vat", "messages": [{"role": "user", "content": "hi"}]})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(
        cross_codex_on_msg.status, 400,
        "codex on /v1/messages should be rejected"
    );
    let cross_agy_on_resp = http_request(
        addr1,
        "POST",
        "/v1/responses",
        Some(&json!({"model": "agy-flash/gemini-3.8-flash-high-vat", "input": "hi"}).to_string()),
    )
    .await;
    assert_eq!(
        cross_agy_on_resp.status, 400,
        "agy on /v1/responses should be rejected"
    );
    let cross_claude_on_gem = http_request(
        addr1,
        "POST",
        "/v1beta/models/claude-sonnet-4-6-vat:generateContent",
        Some(&json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}).to_string()),
    )
    .await;
    assert_eq!(
        cross_claude_on_gem.status, 400,
        "claude on Gemini endpoint should be rejected"
    );

    // Verify per-profile isolated egress proxies are all active on distinct ports with isolated allowlists
    let vats_res = http_request(addr1, "GET", "/v1/vats", None).await;
    assert_eq!(vats_res.status, 200);
    let overview: Value = serde_json::from_str(&vats_res.body).unwrap();
    let egress_map = overview["egress_by_profile"].as_object().unwrap();
    assert!(egress_map.contains_key("claude"), "missing claude egress");
    assert!(
        egress_map.contains_key("codex-team"),
        "missing codex egress"
    );
    assert!(egress_map.contains_key("agy-flash"), "missing agy egress");
    let claude_hosts = egress_map["claude"]["allow_hosts"].to_string();
    let codex_hosts = egress_map["codex-team"]["allow_hosts"].to_string();
    let agy_hosts = egress_map["agy-flash"]["allow_hosts"].to_string();
    assert!(
        claude_hosts.contains("api.anthropic.com:443")
            && !claude_hosts.contains("api.openai.com:443")
    );
    assert!(
        codex_hosts.contains("api.openai.com:443")
            && !codex_hosts.contains("api.anthropic.com:443")
    );
    assert!(
        agy_hosts.contains("generativelanguage.googleapis.com:443")
            && !agy_hosts.contains("api.openai.com:443")
    );

    let _ = child1.kill().await;
    let _ = child1.wait().await;

    // --- Boot #2: restart against same SQLite DB and verify persistence ---
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    drop(listener2);
    let mut child2 = spawn_gateway(addr2);
    let h2 = wait_ready(addr2).await;
    assert_eq!(
        h2["profiles_count"], 3,
        "SQLite profiles must survive restart"
    );

    let meta_res = http_request(addr2, "GET", "/v1/meta", None).await;
    let meta_json: Value = serde_json::from_str(&meta_res.body).unwrap();
    assert_eq!(
        meta_json["entries"]["deployment.cluster"],
        "multi-guest-e2e"
    );

    let models_res = http_request(addr2, "GET", "/v1/models", None).await;
    let models_json: Value = serde_json::from_str(&models_res.body).unwrap();
    let models = models_json["data"].as_array().unwrap();
    assert!(models.iter().any(|m| m["profile_id"] == "claude"));
    assert!(models.iter().any(|m| m["profile_id"] == "codex-team"));
    assert!(models.iter().any(|m| m["profile_id"] == "agy-flash"));

    // Verify Antigravity credential persisted in SQLite after restart (via Gemini native endpoint)
    let r_agy_after = http_request(
        addr2,
        "POST",
        "/v1beta/models/gemini-3.8-flash-high-vat:generateContent",
        Some(
            &json!({
                "contents": [{"role": "user", "parts": [{"text": "CHECK_AGY_ENV"}]}]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_agy_after.status, 200,
        "agy after restart failed: {}",
        r_agy_after.body
    );
    assert_eq!(
        r_agy_after
            .headers
            .get("x-vat-profile-id")
            .map(String::as_str),
        Some("agy-flash")
    );
    let agy_after_json: Value = serde_json::from_str(&r_agy_after.body).unwrap();
    assert!(
        agy_after_json["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .unwrap()
            .contains("APIKEY=True")
    );

    let _ = child2.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_boundary_monitor_tracks_blocking_time_pause_network_and_files() {
    // 1. Start a local TCP echo server allowed via --egress-allow so we observe
    //    both allowed network tunnels (with real byte counts) and denied egress.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut buf = [0u8; 256];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let srv = spawn_vat_server(
        &[
            "--isolation".into(),
            "process".into(),
            "--egress-allow".into(),
            echo_addr.to_string(),
            "--egress-allow-private".into(),
            "--no-otel".into(),
        ],
        &[],
    )
    .await;

    // 2. Trigger parallel external vat-oracle tool calls -> guest blocks & dual clock pauses.
    let req1 = json!({
        "model": "claude-sonnet-4-6-vat",
        "system": "monitor test",
        "tools": [
            {"name": "get_weather", "description": "weather", "input_schema": {"type": "object"}},
            {"name": "get_time", "description": "time", "input_schema": {"type": "object"}}
        ],
        "messages": [{"role": "user", "content": "PARALLEL_TOOLS"}]
    });
    let r1 = http_request(srv.addr, "POST", "/v1/messages", Some(&req1.to_string())).await;
    assert_eq!(r1.status, 200, "r1 failed: {}", r1.body);
    let b1: Value = serde_json::from_str(&r1.body).unwrap();
    assert_eq!(b1["stop_reason"], "tool_use");
    let tool_blocks = b1["content"].as_array().unwrap().clone();
    assert_eq!(tool_blocks.len(), 2);

    // Wait briefly so paused_elapsed_ms ticks > 0 while frozen.
    tokio::time::sleep(Duration::from_millis(45)).await;

    // 3. Query GET /v1/monitor while Vat is actively blocked and time-paused.
    let m1 = http_request(srv.addr, "GET", "/v1/monitor", None).await;
    assert_eq!(m1.status, 200, "GET /v1/monitor failed: {}", m1.body);
    let mj1: Value = serde_json::from_str(&m1.body).unwrap();
    assert_eq!(mj1["paused_vats_count"], 1, "mj1={mj1}");
    assert_eq!(mj1["active_blocking_count"], 2, "mj1={mj1}");
    assert_eq!(mj1["tool_blocking"], 2, "mj1={mj1}");
    assert!(
        mj1["file_events"].as_u64().unwrap_or(0) >= 1,
        "workspace materialization file event expected: {mj1}"
    );
    let blocked_vats = mj1["blocked_vats"].as_array().unwrap();
    assert_eq!(blocked_vats.len(), 1);
    assert_eq!(blocked_vats[0]["is_blocked"], true);
    assert_eq!(blocked_vats[0]["time_paused"], true);
    assert!(
        blocked_vats[0]["paused_elapsed_ms"].as_u64().unwrap_or(0) >= 20,
        "paused_elapsed_ms should grow while time-paused: {}",
        blocked_vats[0]
    );
    assert_eq!(
        blocked_vats[0]["pending_calls"].as_array().unwrap().len(),
        2
    );

    // 4. Wake the blocked Vat with tool_results -> time resumes & blocking calls finish.
    let tool_results: Vec<Value> = tool_blocks
        .iter()
        .map(|b| {
            json!({
                "type": "tool_result",
                "tool_use_id": b["id"].as_str().unwrap(),
                "content": "24C"
            })
        })
        .collect();
    let req2 = json!({
        "model": "claude-sonnet-4-6-vat",
        "system": "monitor test",
        "tools": [
            {"name": "get_weather", "description": "weather", "input_schema": {"type": "object"}},
            {"name": "get_time", "description": "time", "input_schema": {"type": "object"}}
        ],
        "messages": [
            {"role": "user", "content": "PARALLEL_TOOLS"},
            {"role": "assistant", "content": tool_blocks},
            {"role": "user", "content": tool_results}
        ]
    });
    let r2 = http_request(srv.addr, "POST", "/v1/messages", Some(&req2.to_string())).await;
    assert_eq!(r2.status, 200, "r2 failed: {}", r2.body);

    let m2 = http_request(srv.addr, "GET", "/v1/monitor", None).await;
    let mj2: Value = serde_json::from_str(&m2.body).unwrap();
    assert_eq!(mj2["paused_vats_count"], 0, "mj2={mj2}");
    assert_eq!(mj2["active_blocking_count"], 0, "mj2={mj2}");
    assert!(mj2["blocked_vats"].as_array().unwrap().is_empty());

    // 5. Probe network egress (one allowed tunnel + one fail-closed denied host).
    let req_net = json!({
        "model": "claude-sonnet-4-6-vat",
        "messages": [{"role": "user", "content": format!("EGRESS_PROBE:{echo_addr}")}]
    });
    let r_net = http_request(srv.addr, "POST", "/v1/messages", Some(&req_net.to_string())).await;
    assert_eq!(r_net.status, 200, "r_net failed: {}", r_net.body);

    let m3 = http_request(srv.addr, "GET", "/v1/monitor", None).await;
    let mj3: Value = serde_json::from_str(&m3.body).unwrap();
    assert!(
        mj3["network_allowed"].as_u64().unwrap_or(0) >= 1,
        "expected allowed network event: {mj3}"
    );
    assert!(
        mj3["network_denied"].as_u64().unwrap_or(0) >= 1,
        "expected denied network event: {mj3}"
    );
    let events = mj3["events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| {
            e["kind"] == "network"
                && e["status"] == "denied"
                && e["target"] == "evil.example:443"
                && e["reason"] == "not_allowlisted"
        }),
        "missing denied evil.example:443 event in {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e["kind"] == "network"
                && e["status"] == "allowed"
                && e["target"] == echo_addr.to_string()
                && e["bytes_sent"].as_u64().unwrap_or(0) > 0
        }),
        "missing allowed tunnel event with byte counts in {events:?}"
    );

    // 6. Clear completed monitor events via DELETE /v1/monitor/events.
    let del = http_request(srv.addr, "DELETE", "/v1/monitor/events", None).await;
    assert_eq!(del.status, 200);
    let del_json: Value = serde_json::from_str(&del.body).unwrap();
    assert!(del_json["cleared"].as_u64().unwrap_or(0) >= 4);

    let m4 = http_request(srv.addr, "GET", "/v1/monitor", None).await;
    let mj4: Value = serde_json::from_str(&m4.body).unwrap();
    assert!(mj4["events"].as_array().unwrap().is_empty());

    echo_task.abort();
}

#[tokio::test]
async fn e2e_non_loopback_without_auth_refuses_to_start() {
    let bin = env!("CARGO_BIN_EXE_vat");
    let output = tokio::process::Command::new(bin)
        .args(["--listen", "0.0.0.0:19999"])
        .env_remove("VAT_API_KEY")
        .env_remove("VAT_ADMIN_KEY")
        .output()
        .await
        .expect("spawn vat binary");
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 for unauthenticated non-loopback bind; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("refusing to listen on non-loopback"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn e2e_identity_rotation_egress_preflight_gate_and_timezone_alignment() {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    // 1. Start mock GeoIP probe server returning JP / Asia/Tokyo.
    let geo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let geo_addr = geo_listener.local_addr().unwrap();
    let geo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = geo_listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut s);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let body = r#"{"ip":"203.0.113.77","success":true,"country_code":"JP","timezone":{"id":"Asia/Tokyo"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Start mock HTTP CONNECT upstream proxy and verify preflight strictly routes through it.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let proxy_hits_bg = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            let hits = proxy_hits_bg.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut client);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut h = String::new();
                while reader.read_line(&mut h).await.unwrap_or(0) > 0 {
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                    h.clear();
                }
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut upstream = match TcpStream::connect(&target).await {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    }
                };
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    // 3. Spawn vat with dummy host env vars to prove they are completely ignored (SQLite-only).
    let srv = spawn_vat_server(
        &["--allow-custom-guest-programs".to_string()],
        &[
            ("VAT_API_KEY", "ignored-host-env-api-key"),
            ("ANTHROPIC_API_KEY", "sk-ant-ignored-host-env"),
        ],
    )
    .await;

    // Without SQLite gateway.api_key or --api-key, control plane is accessible despite VAT_API_KEY env.
    let list_resp = http_request(srv.addr, "GET", "/v1/profiles", None).await;
    assert_eq!(list_resp.status, 200, "body={}", list_resp.body);
    let list_json: Value = serde_json::from_str(&list_resp.body).unwrap();
    let profiles = list_json["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    let prof = &profiles[0];
    let prof_id = prof["id"].as_str().unwrap().to_string();
    assert_eq!(prof["auth"]["configured"], json!(false));

    // Hardware identity must be auto-generated and persisted.
    let id_before = prof["guest_identity"].clone();
    assert!(id_before["hostname"].as_str().unwrap().len() >= 5);
    assert_eq!(id_before["machine_id"].as_str().unwrap().len(), 32);

    // 4. Rotate hardware identity via control-plane API.
    let rot_resp = http_request(
        srv.addr,
        "POST",
        &format!("/v1/profiles/{prof_id}/identity/rotate"),
        None,
    )
    .await;
    assert_eq!(rot_resp.status, 200, "body={}", rot_resp.body);
    let rot_json: Value = serde_json::from_str(&rot_resp.body).unwrap();
    assert_ne!(rot_json["guest_identity"]["vm_uuid"], id_before["vm_uuid"]);
    assert_ne!(
        rot_json["guest_identity"]["machine_id"],
        id_before["machine_id"]
    );

    // 5. Enable fail-closed egress preflight gate + auto_align_timezone + upstream proxy.
    let mut updated_input = serde_json::json!({
        "id": prof_id,
        "label": prof["label"],
        "guest_kind": prof["guest_kind"],
        "enabled": true,
        "is_default": true,
        "guest_program": prof["guest_program"],
        "guest_args": prof["guest_args"],
        "driver_mode": prof["driver_mode"],
        "model_patterns": prof["model_patterns"],
        "exposed_models": prof["exposed_models"],
        "kvm_rootfs_path": prof["kvm_rootfs_path"],
        "egress_allow": prof["egress_allow"],
        "upstream_proxy_url": format!("http://{proxy_addr}"),
        "egress_preflight_required": true,
        "auto_align_timezone": true
    });
    let put_resp = http_request(
        srv.addr,
        "PUT",
        &format!("/v1/profiles/{prof_id}"),
        Some(&updated_input.to_string()),
    )
    .await;
    assert_eq!(put_resp.status, 200, "body={}", put_resp.body);
    let put_json: Value = serde_json::from_str(&put_resp.body).unwrap();
    assert_eq!(put_json["egress_gate_open"], json!(false));

    // 6. Trigger egress preflight through our local upstream proxy.
    let pf_body = serde_json::json!({
        "probe_urls": [format!("http://{geo_addr}/")]
    });
    let pf_resp = http_request(
        srv.addr,
        "POST",
        &format!("/v1/profiles/{prof_id}/egress/preflight"),
        Some(&pf_body.to_string()),
    )
    .await;
    assert_eq!(pf_resp.status, 200, "body={}", pf_resp.body);
    let pf_json: Value = serde_json::from_str(&pf_resp.body).unwrap();
    assert_eq!(pf_json["egress_gate_open"], json!(true));
    assert_eq!(pf_json["egress_preflight_status"]["state"], json!("passed"));
    assert_eq!(
        pf_json["egress_preflight_status"]["exit_ip"],
        json!("203.0.113.77")
    );
    assert_eq!(
        pf_json["egress_preflight_status"]["country_code"],
        json!("JP")
    );
    assert_eq!(pf_json["effective_timezone"], json!("Asia/Tokyo"));
    assert_eq!(pf_json["effective_locale"], json!("ja_JP.UTF-8"));
    assert!(
        proxy_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "preflight must strictly traverse upstream proxy"
    );

    // 7. Run a real guest turn and verify TZ/LANG/LC_ALL injected into the guest match preflight.
    let msg_body = serde_json::json!({
        "model": "claude-sonnet-4-6-vat",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "TZ_PROBE"}]
    });
    let msg_resp = http_request(
        srv.addr,
        "POST",
        "/v1/messages",
        Some(&msg_body.to_string()),
    )
    .await;
    assert_eq!(msg_resp.status, 200, "body={}", msg_resp.body);
    let msg_json: Value = serde_json::from_str(&msg_resp.body).unwrap();
    let reply_text = msg_json["content"][0]["text"].as_str().unwrap_or("");
    assert_eq!(
        reply_text,
        "TZ=Asia/Tokyo|LANG=ja_JP.UTF-8|LC_ALL=ja_JP.UTF-8"
    );

    // Suppress unused_mut warning on updated_input by reusing it for a clean check if needed.
    let _ = &mut updated_input;
    geo_task.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn e2e_proxy_mesh_topology_api_and_multi_hop_probe() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

    // 1. Start a local mock geo server.
    let geo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let geo_addr = geo_listener.local_addr().unwrap();
    let geo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = geo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"success":true,"ip":"198.51.100.200","country_code":"US","timezone":{"id":"America/Los_Angeles"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Start two local CONNECT proxies: `relay` and `exit`.
    async fn spawn_proxy() -> (
        std::net::SocketAddr,
        Arc<AtomicU64>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let hits_bg = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(&target).await {
                        let _ = reader
                            .get_mut()
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut reader, &mut upstream).await;
                    }
                });
            }
        });
        (addr, hits, task)
    }

    let (relay_addr, relay_hits, relay_task) = spawn_proxy().await;
    let (exit_addr, exit_hits, exit_task) = spawn_proxy().await;

    let srv = spawn_vat_server(&["--allow-custom-guest-programs".to_string()], &[]).await;

    // 3. Create both proxies via API (`relay` allows transit; `exit` is exit-only).
    let r1 = http_request(
        srv.addr,
        "POST",
        "/v1/egress-proxies",
        Some(
            &json!({
                "id": "hk-relay",
                "label": "HK Relay",
                "proxy_url": format!("http://{relay_addr}"),
                "relay_enabled": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r1.status, 201, "body={}", r1.body);

    let r2 = http_request(
        srv.addr,
        "POST",
        "/v1/egress-proxies",
        Some(
            &json!({
                "id": "us-home",
                "label": "US Home",
                "proxy_url": format!("http://{exit_addr}"),
                "relay_enabled": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r2.status, 201, "body={}", r2.body);

    // 4. Trigger full topology refresh and inspect discovered directed edges & routes.
    let topo_resp = http_request(
        srv.addr,
        "POST",
        "/v1/egress-proxies/topology/refresh",
        Some("{}"),
    )
    .await;
    assert_eq!(topo_resp.status, 200, "body={}", topo_resp.body);
    let topo: Value = serde_json::from_str(&topo_resp.body).unwrap();
    assert_eq!(topo["nodes"].as_array().unwrap().len(), 2);
    // Edges: Host->hk-relay, Host->us-home, hk-relay->us-home (us-home has relay_enabled=false so no us-home->hk-relay)
    let edges = topo["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3, "edges={edges:?}");
    assert!(edges.iter().all(|e| e["reachable"] == json!(true)));
    assert!(
        edges
            .iter()
            .any(|e| e["from_id"] == json!("hk-relay") && e["to_id"] == json!("us-home")),
        "missing hk-relay -> us-home edge"
    );

    // 5. Probe us-home via the API and verify active_route and exit IP.
    let probe_resp = http_request(
        srv.addr,
        "POST",
        "/v1/egress-proxies/us-home/probe",
        Some(&json!({ "probe_urls": [format!("http://{geo_addr}/")] }).to_string()),
    )
    .await;
    assert_eq!(probe_resp.status, 200, "body={}", probe_resp.body);
    let probed: Value = serde_json::from_str(&probe_resp.body).unwrap();
    assert_eq!(probed["probe_status"]["state"], json!("passed"));
    assert_eq!(probed["probe_status"]["exit_ip"], json!("198.51.100.200"));
    assert_eq!(probed["active_route"]["reachable"], json!(true));
    assert!(relay_hits.load(Ordering::SeqCst) >= 1);
    assert!(exit_hits.load(Ordering::SeqCst) >= 1);

    geo_task.abort();
    relay_task.abort();
    exit_task.abort();
}
