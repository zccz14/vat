use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::fs_layout::{GuestKind, find_codex_rollout_file};
use crate::prefix::{Message, Role};
use crate::safe_fs;

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Token usage observed from native guest session transcripts
/// (Claude Code `.jsonl` or Codex CLI `rollout-*.jsonl` / `--json` events).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_creation_input_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_read_input_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reasoning_output_tokens: u64,
}

impl TokenUsage {
    pub fn add_assign(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_creation_input_tokens = self
            .cache_creation_input_tokens
            .saturating_add(other.cache_creation_input_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .saturating_add(other.cache_read_input_tokens);
        self.reasoning_output_tokens = self
            .reasoning_output_tokens
            .saturating_add(other.reasoning_output_tokens);
    }

    pub fn saturating_sub(&self, earlier: &Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_sub(earlier.input_tokens),
            output_tokens: self.output_tokens.saturating_sub(earlier.output_tokens),
            cache_creation_input_tokens: self
                .cache_creation_input_tokens
                .saturating_sub(earlier.cache_creation_input_tokens),
            cache_read_input_tokens: self
                .cache_read_input_tokens
                .saturating_sub(earlier.cache_read_input_tokens),
            reasoning_output_tokens: self
                .reasoning_output_tokens
                .saturating_sub(earlier.reasoning_output_tokens),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_creation_input_tokens == 0
            && self.cache_read_input_tokens == 0
            && self.reasoning_output_tokens == 0
    }
}

/// Events observed by tailing the guest's local `.jsonl` session transcript
/// (SOUL #5: observe local state, never intercepted network streams).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEvent {
    /// Assistant declared one or more `vat-oracle` invocations in this turn,
    /// giving the host an exact barrier count hint for parallel tool calls.
    OracleCallsDeclared { count: usize, usage: TokenUsage },
    /// Assistant produced a completed response turn (`stop_reason` end_turn/stop/max_tokens,
    /// Claude `result`, Codex `task_complete`/`turn.completed`, or Antigravity `result`).
    AssistantFinal { text: String, usage: TokenUsage },
    /// Guest reported an explicit turn failure in its structured event stream
    /// (e.g. Antigravity `result.status == "ERROR"`).
    GuestError { message: String },
}

/// Incremental byte-offset cursor over a local `.jsonl` session file for
/// Claude Code, Codex CLI, or Antigravity CLI.
#[derive(Debug, Clone)]
pub struct TranscriptCursor {
    path: PathBuf,
    guest_kind: GuestKind,
    codex_home_dir: Option<PathBuf>,
    confined_root: Option<PathBuf>,
    expected_session_id: Option<String>,
    discovered_session_id: Option<String>,
    offset: u64,
    pending_bytes: Vec<u8>,
    last_assistant_text: Option<String>,
    antigravity_text_buf: String,
    turn_usage: TokenUsage,
    codex_cumulative_usage: TokenUsage,
    antigravity_cumulative_usage: TokenUsage,
}

impl TranscriptCursor {
    pub fn new(path: PathBuf) -> Self {
        Self::new_for_guest(path, GuestKind::Claude, None, None)
    }

    pub fn new_for_guest(
        path: PathBuf,
        guest_kind: GuestKind,
        codex_home_dir: Option<PathBuf>,
        expected_session_id: Option<String>,
    ) -> Self {
        let confined_root = codex_home_dir.clone();
        Self {
            path,
            guest_kind,
            codex_home_dir,
            confined_root,
            expected_session_id,
            discovered_session_id: None,
            offset: 0,
            pending_bytes: Vec::new(),
            last_assistant_text: None,
            antigravity_text_buf: String::new(),
            turn_usage: TokenUsage::default(),
            codex_cumulative_usage: TokenUsage::default(),
            antigravity_cumulative_usage: TokenUsage::default(),
        }
    }

    /// Advances the cursor to the current end of the file so prior history
    /// (e.g. cold-replayed or snapshotted turns) is not re-emitted as new events.
    /// For Codex rollouts, also primes `codex_cumulative_usage` from any prior
    /// `token_count` record so resumed turns compute exact incremental deltas.
    pub fn seek_to_end(&mut self) {
        if self.guest_kind == GuestKind::Codex
            && !self.path.exists()
            && let Some(home) = &self.codex_home_dir
        {
            let sid = self.expected_session_id.as_deref().unwrap_or("");
            if let Some(found) = find_codex_rollout_file(home, sid) {
                self.path = found;
            }
        }
        if matches!(self.guest_kind, GuestKind::Codex | GuestKind::Antigravity)
            && let Ok(content) =
                self.read_transcript_bounded(safe_fs::MAX_SESSION_FILE_BYTES as usize)
        {
            for line in content.lines() {
                if let Ok(val) = serde_json::from_str::<Value>(line) {
                    match self.guest_kind {
                        GuestKind::Codex => self.inspect_codex_baseline(&val),
                        GuestKind::Antigravity => self.inspect_antigravity_baseline(&val),
                        _ => {}
                    }
                }
            }
        }
        if let Ok(file) = self.open_transcript_file()
            && let Ok(meta) = file.metadata()
        {
            self.offset = meta.len();
        }
        self.pending_bytes.clear();
        self.last_assistant_text = None;
        self.antigravity_text_buf.clear();
        self.turn_usage = TokenUsage::default();
    }

    pub fn with_confined_root(mut self, root: PathBuf) -> Self {
        self.confined_root = Some(root);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open_transcript_file(&self) -> std::io::Result<std::fs::File> {
        if let Some(root) = &self.confined_root
            && self.path.starts_with(root)
        {
            safe_fs::open_regular_nofollow_under(root, &self.path)
        } else {
            safe_fs::open_regular_nofollow(&self.path)
        }
    }

    fn read_transcript_bounded(&self, max_bytes: usize) -> std::io::Result<String> {
        if let Some(root) = &self.confined_root
            && self.path.starts_with(root)
        {
            safe_fs::read_to_string_bounded_under(root, &self.path, max_bytes)
        } else {
            safe_fs::read_to_string_bounded(&self.path, max_bytes)
        }
    }

    /// Returns the real Codex thread ID discovered from `session_meta` or
    /// `thread.started`, if any.
    pub fn discovered_session_id(&self) -> Option<&str> {
        self.discovered_session_id.as_deref()
    }

    /// Polls newly appended complete JSONL lines and translates them into
    /// semantic `TranscriptEvent`s.
    pub fn poll_events(&mut self) -> std::io::Result<Vec<TranscriptEvent>> {
        if self.guest_kind == GuestKind::Codex
            && !self.path.exists()
            && let Some(home) = &self.codex_home_dir
        {
            let sid = self.expected_session_id.as_deref().unwrap_or("");
            if let Some(found) = find_codex_rollout_file(home, sid) {
                self.path = found;
                self.offset = 0;
                self.pending_bytes.clear();
            }
        }

        let mut file = match self.open_transcript_file() {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let len = file.metadata()?.len();
        if len < self.offset {
            self.offset = 0;
            self.pending_bytes.clear();
        }
        if len == self.offset {
            return Ok(Vec::new());
        }

        file.seek(SeekFrom::Start(self.offset))?;
        let to_read = (len - self.offset).min(safe_fs::MAX_TRANSCRIPT_POLL_BYTES as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let mut total_read = 0usize;
        while total_read < to_read {
            let n = file.read(&mut buf[total_read..])?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        self.offset += total_read as u64;
        self.pending_bytes.extend_from_slice(&buf[..total_read]);

        let mut events = Vec::new();
        while let Some(pos) = self.pending_bytes.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = self.pending_bytes.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&raw_line[..raw_line.len() - 1])
                .trim()
                .to_string();
            if line.is_empty() {
                continue;
            }
            if let Some(ev) = match self.guest_kind {
                GuestKind::Codex => self.parse_codex_record(&line),
                GuestKind::Antigravity => self.parse_antigravity_record(&line),
                GuestKind::Auto | GuestKind::Claude => self.parse_claude_record(&line),
            } {
                events.push(ev);
            }
        }
        if self.pending_bytes.len() > safe_fs::MAX_TRANSCRIPT_LINE_BYTES {
            self.pending_bytes.clear();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "transcript line exceeds maximum allowed size",
            ));
        }
        Ok(events)
    }

    fn inspect_codex_baseline(&mut self, value: &Value) {
        let rec_type = value.get("type").and_then(Value::as_str).unwrap_or("");
        match rec_type {
            "session_meta" => {
                if let Some(id) = value
                    .get("payload")
                    .and_then(|p| p.get("id"))
                    .and_then(Value::as_str)
                {
                    self.discovered_session_id = Some(id.to_string());
                }
            }
            "event_msg" => {
                if let Some(payload) = value.get("payload")
                    && payload.get("type").and_then(Value::as_str) == Some("token_count")
                    && let Some(total) =
                        extract_usage(payload.get("info").and_then(|i| i.get("total_token_usage")))
                {
                    self.codex_cumulative_usage = total;
                }
            }
            _ => {}
        }
    }

    fn inspect_antigravity_baseline(&mut self, value: &Value) {
        let ev = value.get("event").and_then(Value::as_str).unwrap_or("");
        match ev {
            "init" => {
                if let Some(id) = value
                    .get("conversation_id")
                    .or_else(|| value.get("init").and_then(|i| i.get("conversation_id")))
                    .and_then(Value::as_str)
                    && !id.is_empty()
                {
                    self.discovered_session_id = Some(id.to_string());
                }
            }
            "result" => {
                let res = value.get("result").unwrap_or(value);
                if let Some(id) = res
                    .get("conversation_id")
                    .or_else(|| value.get("conversation_id"))
                    .and_then(Value::as_str)
                    && !id.is_empty()
                {
                    self.discovered_session_id = Some(id.to_string());
                }
                if let Some(total) = extract_usage(res.get("usage")) {
                    self.antigravity_cumulative_usage = total;
                }
            }
            _ => {}
        }
    }

    fn parse_antigravity_record(&mut self, line: &str) -> Option<TranscriptEvent> {
        let value: Value = serde_json::from_str(line).ok()?;
        let ev = value.get("event").and_then(Value::as_str).unwrap_or("");
        match ev {
            "init" => {
                if let Some(id) = value
                    .get("conversation_id")
                    .or_else(|| value.get("init").and_then(|i| i.get("conversation_id")))
                    .and_then(Value::as_str)
                    && !id.is_empty()
                {
                    self.discovered_session_id = Some(id.to_string());
                }
                None
            }
            "step_update" => {
                let step = value.get("step_update")?;
                if self.discovered_session_id.is_none()
                    && let Some(id) = step
                        .get("conversation_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                {
                    self.discovered_session_id = Some(id.to_string());
                }
                let step_type = step.get("step_type").and_then(Value::as_str).unwrap_or("");
                let state = step.get("state").and_then(Value::as_str).unwrap_or("");
                match step_type {
                    "agent_response" => {
                        if let Some(delta) = step.get("text_delta").and_then(Value::as_str)
                            && !delta.is_empty()
                        {
                            self.antigravity_text_buf.push_str(delta);
                        }
                        None
                    }
                    "tool" if state == "ACTIVE" => {
                        if antigravity_step_invokes_oracle(step) {
                            let usage = std::mem::take(&mut self.turn_usage);
                            return Some(TranscriptEvent::OracleCallsDeclared { count: 1, usage });
                        }
                        None
                    }
                    _ => None,
                }
            }
            "result" => {
                let res = value.get("result").unwrap_or(&value);
                if let Some(id) = res
                    .get("conversation_id")
                    .or_else(|| value.get("conversation_id"))
                    .and_then(Value::as_str)
                    && !id.is_empty()
                {
                    self.discovered_session_id = Some(id.to_string());
                }
                if let Some(total) = extract_usage(res.get("usage")) {
                    let delta = total.saturating_sub(&self.antigravity_cumulative_usage);
                    if !delta.is_empty() {
                        self.turn_usage.add_assign(&delta);
                    }
                    self.antigravity_cumulative_usage = total;
                }
                let usage = std::mem::take(&mut self.turn_usage);
                let streamed_text = std::mem::take(&mut self.antigravity_text_buf);

                let status = res
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("SUCCESS");
                if status.eq_ignore_ascii_case("ERROR") {
                    let message = res
                        .get("error")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("antigravity returned status ERROR")
                        .to_string();
                    return Some(TranscriptEvent::GuestError { message });
                }

                let text = res
                    .get("response")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or(streamed_text);
                Some(TranscriptEvent::AssistantFinal { text, usage })
            }
            _ => None,
        }
    }

    fn parse_claude_record(&mut self, line: &str) -> Option<TranscriptEvent> {
        let value: Value = serde_json::from_str(line).ok()?;
        let rec_type = value.get("type").and_then(Value::as_str).unwrap_or("");

        match rec_type {
            "assistant" => {
                let message = value.get("message")?;
                if let Some(u) = extract_usage(message.get("usage")) {
                    self.turn_usage.add_assign(&u);
                }

                // Real Claude Code writes streaming partial assistant records with
                // `"stop_reason": null` (explicit JSON null) before the final
                // frame; do not treat explicit null as turn completion.
                let stop_reason_val = message.get("stop_reason");
                let explicit_null_stop = matches!(stop_reason_val, Some(Value::Null));
                let stop_reason = stop_reason_val.and_then(Value::as_str).unwrap_or("");
                let content = message.get("content");

                let oracle_count = count_oracle_tool_uses(content);
                if oracle_count > 0 {
                    let usage = std::mem::take(&mut self.turn_usage);
                    return Some(TranscriptEvent::OracleCallsDeclared {
                        count: oracle_count,
                        usage,
                    });
                }

                let text = extract_text_content(content);
                if !text.is_empty() {
                    self.last_assistant_text = Some(text.clone());
                }

                if explicit_null_stop {
                    return None;
                }

                let has_tool_use = has_any_tool_use(content);
                if matches!(stop_reason, "end_turn" | "stop" | "max_tokens")
                    || (stop_reason.is_empty() && !has_tool_use && !text.is_empty())
                {
                    let final_text = if text.is_empty() {
                        self.last_assistant_text.take().unwrap_or_default()
                    } else {
                        self.last_assistant_text = None;
                        text
                    };
                    let usage = std::mem::take(&mut self.turn_usage);
                    return Some(TranscriptEvent::AssistantFinal {
                        text: final_text,
                        usage,
                    });
                }
                None
            }
            "result" => {
                let mut usage = std::mem::take(&mut self.turn_usage);
                if let Some(res_usage) = extract_usage(value.get("usage"))
                    && usage.is_empty()
                {
                    usage = res_usage;
                }
                let text = value
                    .get("result")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| self.last_assistant_text.take())
                    .unwrap_or_default();
                Some(TranscriptEvent::AssistantFinal { text, usage })
            }
            _ => None,
        }
    }

    fn parse_codex_record(&mut self, line: &str) -> Option<TranscriptEvent> {
        let value: Value = serde_json::from_str(line).ok()?;
        let rec_type = value.get("type").and_then(Value::as_str).unwrap_or("");

        match rec_type {
            "session_meta" => {
                if let Some(id) = value
                    .get("payload")
                    .and_then(|p| p.get("id"))
                    .and_then(Value::as_str)
                {
                    self.discovered_session_id = Some(id.to_string());
                }
                None
            }
            "thread.started" => {
                if let Some(id) = value.get("thread_id").and_then(Value::as_str) {
                    self.discovered_session_id = Some(id.to_string());
                }
                None
            }
            "event_msg" => {
                let payload = value.get("payload")?;
                let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
                match ptype {
                    "token_count" => {
                        let info = payload.get("info")?;
                        if let Some(total) = extract_usage(info.get("total_token_usage")) {
                            let delta = total.saturating_sub(&self.codex_cumulative_usage);
                            if !delta.is_empty() {
                                self.turn_usage.add_assign(&delta);
                            }
                            self.codex_cumulative_usage = total;
                        } else if let Some(last) = extract_usage(info.get("last_token_usage")) {
                            self.turn_usage.add_assign(&last);
                        }
                        None
                    }
                    "agent_message" => {
                        if let Some(msg) = payload
                            .get("message")
                            .or_else(|| payload.get("text"))
                            .and_then(Value::as_str)
                            && !msg.is_empty()
                        {
                            self.last_assistant_text = Some(msg.to_string());
                        }
                        None
                    }
                    "task_complete" => {
                        let text = payload
                            .get("last_agent_message")
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                            .filter(|s| !s.is_empty())
                            .or_else(|| self.last_assistant_text.take())
                            .unwrap_or_default();
                        self.last_assistant_text = None;
                        let usage = std::mem::take(&mut self.turn_usage);
                        Some(TranscriptEvent::AssistantFinal { text, usage })
                    }
                    _ => None,
                }
            }
            "response_item" => {
                let payload = value.get("payload")?;
                let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
                match ptype {
                    "message" => {
                        if payload.get("role").and_then(Value::as_str) == Some("assistant") {
                            let text = extract_text_content(payload.get("content"));
                            if !text.is_empty() {
                                self.last_assistant_text = Some(text);
                            }
                        }
                        None
                    }
                    "function_call" | "custom_tool_call" | "local_shell_call" => {
                        if codex_payload_invokes_oracle(payload) {
                            let usage = std::mem::take(&mut self.turn_usage);
                            return Some(TranscriptEvent::OracleCallsDeclared { count: 1, usage });
                        }
                        None
                    }
                    _ => None,
                }
            }
            // Also support `codex exec --json` event records if written directly.
            "item.completed" => {
                let item = value.get("item")?;
                match item.get("type").and_then(Value::as_str).unwrap_or("") {
                    "agent_message" => {
                        if let Some(text) = item.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            self.last_assistant_text = Some(text.to_string());
                        }
                        None
                    }
                    "command_execution" => {
                        if item
                            .get("command")
                            .and_then(Value::as_str)
                            .is_some_and(|c| c.contains("vat-oracle"))
                        {
                            let usage = std::mem::take(&mut self.turn_usage);
                            return Some(TranscriptEvent::OracleCallsDeclared { count: 1, usage });
                        }
                        None
                    }
                    _ => None,
                }
            }
            "turn.completed" => {
                let mut usage = std::mem::take(&mut self.turn_usage);
                if let Some(u) = extract_usage(value.get("usage"))
                    && usage.is_empty()
                {
                    usage = u;
                }
                let text = self.last_assistant_text.take().unwrap_or_default();
                Some(TranscriptEvent::AssistantFinal { text, usage })
            }
            _ => None,
        }
    }
}

fn codex_payload_invokes_oracle(payload: &Value) -> bool {
    if payload
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|n| n.eq_ignore_ascii_case("vat-oracle"))
    {
        return true;
    }
    for key in ["arguments", "input"] {
        if let Some(v) = payload.get(key) {
            if let Some(s) = v.as_str()
                && s.contains("vat-oracle")
            {
                return true;
            }
            if v.to_string().contains("vat-oracle") {
                return true;
            }
        }
    }
    if let Some(cmd) = payload.get("action").and_then(|a| a.get("command"))
        && cmd.to_string().contains("vat-oracle")
    {
        return true;
    }
    false
}

fn antigravity_step_invokes_oracle(step: &Value) -> bool {
    if step
        .get("tool_name")
        .and_then(Value::as_str)
        .is_some_and(|n| n.contains("vat-oracle"))
    {
        return true;
    }
    if let Some(info) = step.get("tool_info")
        && info.to_string().contains("vat-oracle")
    {
        return true;
    }
    false
}

fn extract_usage(val: Option<&Value>) -> Option<TokenUsage> {
    let obj = val?.as_object()?;
    let usage = TokenUsage {
        input_tokens: obj.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),
        output_tokens: obj
            .get("output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_creation_input_tokens: obj
            .get("cache_creation_input_tokens")
            .or_else(|| obj.get("cache_write_input_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_read_input_tokens: obj
            .get("cache_read_input_tokens")
            .or_else(|| obj.get("cached_input_tokens"))
            .or_else(|| obj.get("cache_read_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        reasoning_output_tokens: obj
            .get("reasoning_output_tokens")
            .or_else(|| obj.get("thinking_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
    };
    if usage.is_empty() { None } else { Some(usage) }
}

fn has_any_tool_use(content: Option<&Value>) -> bool {
    let Some(Value::Array(blocks)) = content else {
        return false;
    };
    blocks
        .iter()
        .any(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
}

fn count_oracle_tool_uses(content: Option<&Value>) -> usize {
    let Some(Value::Array(blocks)) = content else {
        return 0;
    };
    blocks
        .iter()
        .filter(|b| {
            if b.get("type").and_then(Value::as_str) != Some("tool_use") {
                return false;
            }
            let name = b.get("name").and_then(Value::as_str).unwrap_or("");
            if name.eq_ignore_ascii_case("vat-oracle") {
                return true;
            }
            if name.eq_ignore_ascii_case("Bash")
                && let Some(cmd) = b
                    .get("input")
                    .and_then(|i| i.get("command"))
                    .and_then(Value::as_str)
            {
                return cmd.contains("vat-oracle");
            }
            false
        })
        .count()
}

fn extract_text_content(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| {
                let kind = b.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(kind, "text" | "output_text" | "input_text") {
                    b.get("text").and_then(Value::as_str)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct MaterializedRecord {
    #[serde(rename = "type")]
    record_type: String,
    uuid: String,
    #[serde(rename = "parentUuid")]
    parent_uuid: Option<String>,
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "isSidechain")]
    is_sidechain: bool,
    #[serde(rename = "userType")]
    user_type: String,
    timestamp: String,
    cwd: String,
    message: Value,
}

/// Materializes a conversation history into the native session format for the
/// selected guest family (`ColdReplay`).
pub fn materialize_session_for_guest(
    guest_kind: GuestKind,
    path: &Path,
    session_id: &str,
    workspace_dir: &Path,
    history: &[Message],
) -> std::io::Result<()> {
    match guest_kind {
        GuestKind::Codex => {
            materialize_codex_rollout_jsonl(path, session_id, workspace_dir, history)
        }
        GuestKind::Antigravity => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if !path.exists() {
                safe_fs::atomic_write_file(None, path, b"", 0o644)?;
            }
            Ok(())
        }
        GuestKind::Auto | GuestKind::Claude => {
            materialize_session_jsonl(path, session_id, workspace_dir, history)
        }
    }
}

/// Materializes a conversation history into a native Claude Code `.jsonl`
/// session file for `ColdReplay` so an unmodified guest Agent can resume prior
/// turns natively without re-sending them as a raw pasted blob.
pub fn materialize_session_jsonl(
    path: &Path,
    session_id: &str,
    workspace_dir: &Path,
    history: &[Message],
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut out = String::new();
    let mut parent_uuid: Option<String> = None;
    let cwd = workspace_dir.to_string_lossy().to_string();

    for msg in history {
        if msg.role == Role::System {
            continue;
        }
        let id = Uuid::new_v4().to_string();
        let (record_type, message_val) = match msg.role {
            Role::User => (
                "user".to_string(),
                json!({
                    "role": "user",
                    "content": msg.content,
                }),
            ),
            Role::Assistant => {
                let mut blocks: Vec<Value> = Vec::new();
                if !msg.content.is_empty() {
                    blocks.push(json!({"type": "text", "text": msg.content}));
                }
                for tc in &msg.tool_calls {
                    let input: Value =
                        serde_json::from_str(&tc.arguments).unwrap_or_else(|_| json!({}));
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": input,
                    }));
                }
                let stop_reason = if msg.tool_calls.is_empty() {
                    "end_turn"
                } else {
                    "tool_use"
                };
                (
                    "assistant".to_string(),
                    json!({
                        "role": "assistant",
                        "content": blocks,
                        "stop_reason": stop_reason,
                    }),
                )
            }
            Role::Tool => (
                "user".to_string(),
                json!({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": msg.tool_call_id.clone().unwrap_or_default(),
                        "content": msg.content,
                    }],
                }),
            ),
            Role::System => unreachable!(),
        };

        let rec = MaterializedRecord {
            record_type,
            uuid: id.clone(),
            parent_uuid: parent_uuid.clone(),
            session_id: session_id.to_string(),
            is_sidechain: false,
            user_type: "external".to_string(),
            timestamp: "2026-01-01T00:00:00.000Z".to_string(),
            cwd: cwd.clone(),
            message: message_val,
        };
        if let Ok(line) = serde_json::to_string(&rec) {
            out.push_str(&line);
            out.push('\n');
            parent_uuid = Some(id);
        }
    }

    safe_fs::atomic_write_file(None, path, out.as_bytes(), 0o644)
}

/// Materializes a conversation history into a native Codex CLI `rollout-*.jsonl`
/// file (`session_meta` + `response_item` entries) for `ColdReplay`.
pub fn materialize_codex_rollout_jsonl(
    path: &Path,
    session_id: &str,
    workspace_dir: &Path,
    history: &[Message],
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let ts = "2026-01-01T00:00:00.000Z";
    let cwd = workspace_dir.to_string_lossy().to_string();
    let mut out = String::new();

    let meta = json!({
        "timestamp": ts,
        "type": "session_meta",
        "payload": {
            "id": session_id,
            "timestamp": ts,
            "cwd": cwd,
            "originator": "codex_exec",
            "cli_version": "0.147.0",
            "source": "exec"
        }
    });
    out.push_str(&meta.to_string());
    out.push('\n');

    for msg in history {
        match msg.role {
            Role::System => continue,
            Role::User => {
                let rec = json!({
                    "timestamp": ts,
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": msg.content}]
                    }
                });
                out.push_str(&rec.to_string());
                out.push('\n');
            }
            Role::Assistant => {
                if !msg.content.is_empty() {
                    let rec = json!({
                        "timestamp": ts,
                        "type": "response_item",
                        "payload": {
                            "type": "message",
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": msg.content}]
                        }
                    });
                    out.push_str(&rec.to_string());
                    out.push('\n');
                }
                for tc in &msg.tool_calls {
                    let rec = json!({
                        "timestamp": ts,
                        "type": "response_item",
                        "payload": {
                            "type": "function_call",
                            "name": tc.name,
                            "arguments": tc.arguments,
                            "call_id": tc.id,
                        }
                    });
                    out.push_str(&rec.to_string());
                    out.push('\n');
                }
            }
            Role::Tool => {
                let rec = json!({
                    "timestamp": ts,
                    "type": "response_item",
                    "payload": {
                        "type": "function_call_output",
                        "call_id": msg.tool_call_id.clone().unwrap_or_default(),
                        "output": msg.content,
                    }
                });
                out.push_str(&rec.to_string());
                out.push('\n');
            }
        }
    }

    safe_fs::atomic_write_file(None, path, out.as_bytes(), 0o644)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn cursor_tails_incremental_events_and_detects_oracle_count() {
        let dir = std::env::temp_dir().join(format!("vat-transcript-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("sess.jsonl");

        let history = vec![
            Message::text(Role::User, "hi"),
            Message::text(Role::Assistant, "hello!"),
        ];
        materialize_session_jsonl(&file_path, "sess-1", &dir, &history).unwrap();

        let mut cursor = TranscriptCursor::new(file_path.clone());
        cursor.seek_to_end();
        assert!(cursor.poll_events().unwrap().is_empty());

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file_path)
            .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "stop_reason": "tool_use",
                    "usage": { "input_tokens": 120, "output_tokens": 35 },
                    "content": [
                        {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "vat-oracle --tool a --args '{}'"}},
                        {"type": "tool_use", "id": "tu_2", "name": "Bash", "input": {"command": "vat-oracle --tool b --args '{}'"}}
                    ]
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "stop_reason": "end_turn",
                    "usage": { "input_tokens": 200, "output_tokens": 42, "cache_read_input_tokens": 90 },
                    "content": [
                        {"type": "thinking", "thinking": "internal thoughts"},
                        {"type": "text", "text": "all done"}
                    ]
                }
            })
        )
        .unwrap();
        f.flush().unwrap();

        let events = cursor.poll_events().unwrap();
        assert_eq!(
            events,
            vec![
                TranscriptEvent::OracleCallsDeclared {
                    count: 2,
                    usage: TokenUsage {
                        input_tokens: 120,
                        output_tokens: 35,
                        ..TokenUsage::default()
                    },
                },
                TranscriptEvent::AssistantFinal {
                    text: "all done".to_string(),
                    usage: TokenUsage {
                        input_tokens: 200,
                        output_tokens: 42,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 90,
                        reasoning_output_tokens: 0,
                    },
                },
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_streaming_null_stop_reason_until_end_turn() {
        let dir =
            std::env::temp_dir().join(format!("vat-transcript-null-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("sess.jsonl");

        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "stop_reason": null,
                    "usage": { "input_tokens": 50, "output_tokens": 10 },
                    "content": [{"type": "thinking", "thinking": "planning..."}]
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "stop_reason": null,
                    "content": [{"type": "text", "text": "partial answer"}]
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "stop_reason": "end_turn",
                    "usage": { "input_tokens": 0, "output_tokens": 25 },
                    "content": [{"type": "text", "text": "final answer"}]
                }
            })
        )
        .unwrap();
        f.flush().unwrap();

        let mut cursor = TranscriptCursor::new(file_path);
        let events = cursor.poll_events().unwrap();
        assert_eq!(
            events,
            vec![TranscriptEvent::AssistantFinal {
                text: "final answer".to_string(),
                usage: TokenUsage {
                    input_tokens: 50,
                    output_tokens: 35,
                    ..TokenUsage::default()
                },
            }]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_cursor_discovers_rollout_deduplicates_token_counts_and_detects_oracle() {
        let home =
            std::env::temp_dir().join(format!("vat-codex-cursor-{}", Uuid::new_v4().simple()));
        let expected_path = home.join(".codex/sessions/2026/01/01/rollout-placeholder.jsonl");
        let mut cursor = TranscriptCursor::new_for_guest(
            expected_path,
            GuestKind::Codex,
            Some(home.clone()),
            Some("initial-id".to_string()),
        );
        assert!(cursor.poll_events().unwrap().is_empty());

        let actual_dir = home.join(".codex/sessions/2026/12/16");
        std::fs::create_dir_all(&actual_dir).unwrap();
        let actual_file = actual_dir.join("rollout-2026-12-16T22-10-00-real-thread-99.jsonl");
        let mut f = std::fs::File::create(&actual_file).unwrap();

        writeln!(
            f,
            "{}",
            json!({
                "type": "session_meta",
                "payload": { "id": "real-thread-99", "cwd": "/vat/workspace" }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "total_token_usage": {
                            "input_tokens": 1000,
                            "cached_input_tokens": 600,
                            "cache_write_input_tokens": 50,
                            "output_tokens": 80,
                            "reasoning_output_tokens": 20
                        }
                    }
                }
            })
        )
        .unwrap();
        // Duplicate cumulative snapshot should not double count.
        writeln!(
            f,
            "{}",
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "total_token_usage": {
                            "input_tokens": 1000,
                            "cached_input_tokens": 600,
                            "cache_write_input_tokens": 50,
                            "output_tokens": 80,
                            "reasoning_output_tokens": 20
                        }
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call",
                    "name": "exec_command",
                    "input": "vat-oracle --tool weather --args '{\"city\":\"Tokyo\"}'"
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "total_token_usage": {
                            "input_tokens": 1400,
                            "cached_input_tokens": 900,
                            "cache_write_input_tokens": 50,
                            "output_tokens": 130,
                            "reasoning_output_tokens": 35
                        }
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Tokyo is 22C."}]
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "last_agent_message": "Tokyo is 22C."
                }
            })
        )
        .unwrap();
        f.flush().unwrap();

        let events = cursor.poll_events().unwrap();
        assert_eq!(cursor.discovered_session_id(), Some("real-thread-99"));
        assert_eq!(
            events,
            vec![
                TranscriptEvent::OracleCallsDeclared {
                    count: 1,
                    usage: TokenUsage {
                        input_tokens: 1000,
                        output_tokens: 80,
                        cache_creation_input_tokens: 50,
                        cache_read_input_tokens: 600,
                        reasoning_output_tokens: 20,
                    },
                },
                TranscriptEvent::AssistantFinal {
                    text: "Tokyo is 22C.".to_string(),
                    usage: TokenUsage {
                        input_tokens: 400,
                        output_tokens: 50,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 300,
                        reasoning_output_tokens: 15,
                    },
                },
            ]
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn antigravity_cursor_tracks_conversation_id_cumulative_usage_oracle_and_errors() {
        let dir = std::env::temp_dir().join(format!("vat-agy-cursor-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("sess.jsonl");

        let mut cursor = TranscriptCursor::new_for_guest(
            file_path.clone(),
            GuestKind::Antigravity,
            None,
            Some("placeholder".to_string()),
        );
        assert!(cursor.poll_events().unwrap().is_empty());

        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "init",
                "conversation_id": "conv-agy-001",
                "init": { "cwd": "/home/user", "permission_mode": "always-proceed" }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-agy-001",
                    "step_index": 1,
                    "state": "ACTIVE",
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "tool_info": { "command": "vat-oracle --tool weather --args '{}'" }
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-agy-001",
                    "step_index": 2,
                    "state": "ACTIVE",
                    "step_type": "agent_response",
                    "text_delta": "Sunny "
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "result",
                "result": {
                    "conversation_id": "conv-agy-001",
                    "status": "SUCCESS",
                    "response": "Sunny 24C.",
                    "num_turns": 1,
                    "usage": {
                        "input_tokens": 500,
                        "output_tokens": 40,
                        "thinking_tokens": 15,
                        "cache_read_tokens": 200,
                        "total_tokens": 555
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "result",
                "result": {
                    "conversation_id": "conv-agy-001",
                    "status": "SUCCESS",
                    "response": "Second turn.",
                    "num_turns": 2,
                    "usage": {
                        "input_tokens": 800,
                        "output_tokens": 70,
                        "thinking_tokens": 25,
                        "cache_read_tokens": 450,
                        "total_tokens": 895
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "event": "result",
                "result": {
                    "conversation_id": "conv-agy-001",
                    "status": "ERROR",
                    "response": "",
                    "error": "API key not valid"
                }
            })
        )
        .unwrap();
        f.flush().unwrap();

        let events = cursor.poll_events().unwrap();
        assert_eq!(cursor.discovered_session_id(), Some("conv-agy-001"));
        assert_eq!(
            events,
            vec![
                TranscriptEvent::OracleCallsDeclared {
                    count: 1,
                    usage: TokenUsage::default(),
                },
                TranscriptEvent::AssistantFinal {
                    text: "Sunny 24C.".to_string(),
                    usage: TokenUsage {
                        input_tokens: 500,
                        output_tokens: 40,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 200,
                        reasoning_output_tokens: 15,
                    },
                },
                TranscriptEvent::AssistantFinal {
                    text: "Second turn.".to_string(),
                    usage: TokenUsage {
                        input_tokens: 300,
                        output_tokens: 30,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 250,
                        reasoning_output_tokens: 10,
                    },
                },
                TranscriptEvent::GuestError {
                    message: "API key not valid".to_string(),
                },
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn confined_cursor_rejects_ancestor_symlink_escape() {
        let root = std::env::temp_dir().join(format!("vat-tr-confined-{}", uuid::Uuid::new_v4()));
        let outside = std::env::temp_dir().join(format!("vat-tr-outside-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("home/.claude")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sess.jsonl"), r#"{"type":"assistant"}"#).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("home/.claude/projects")).unwrap();

        let target = root.join("home/.claude/projects/sess.jsonl");
        let mut cursor = TranscriptCursor::new(target).with_confined_root(root.clone());
        let err = cursor.poll_events().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
