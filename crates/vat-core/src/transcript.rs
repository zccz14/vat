use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::prefix::{Message, Role};

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Token usage observed from Claude Code's native `.jsonl` transcript records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_creation_input_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_read_input_tokens: u64,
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
    }

    pub fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_creation_input_tokens == 0
            && self.cache_read_input_tokens == 0
    }
}

/// Events observed by tailing the guest's local Claude Code `.jsonl` session
/// transcript (SOUL #5: observe local state, never intercepted network streams).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEvent {
    /// Assistant declared one or more `vat-oracle` invocations in this turn,
    /// giving the host an exact barrier count hint for parallel tool calls.
    OracleCallsDeclared { count: usize, usage: TokenUsage },
    /// Assistant produced a completed response turn (`stop_reason` end_turn/stop/max_tokens
    /// or explicit `result` record).
    AssistantFinal { text: String, usage: TokenUsage },
}

/// Incremental byte-offset cursor over a local `.jsonl` session file.
#[derive(Debug, Clone)]
pub struct TranscriptCursor {
    path: PathBuf,
    offset: u64,
    pending_line: String,
    last_assistant_text: Option<String>,
    turn_usage: TokenUsage,
}

impl TranscriptCursor {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending_line: String::new(),
            last_assistant_text: None,
            turn_usage: TokenUsage::default(),
        }
    }

    /// Advances the cursor to the current end of the file so prior history
    /// (e.g. cold-replayed or snapshotted turns) is not re-emitted as new events.
    pub fn seek_to_end(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.path) {
            self.offset = meta.len();
        }
        self.pending_line.clear();
        self.last_assistant_text = None;
        self.turn_usage = TokenUsage::default();
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Polls newly appended complete JSONL lines and translates them into
    /// semantic `TranscriptEvent`s.
    pub fn poll_events(&mut self) -> std::io::Result<Vec<TranscriptEvent>> {
        let mut file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let len = file.metadata()?.len();
        if len < self.offset {
            self.offset = 0;
            self.pending_line.clear();
        }
        if len == self.offset {
            return Ok(Vec::new());
        }

        file.seek(SeekFrom::Start(self.offset))?;
        let mut chunk = String::new();
        let read_bytes = file.read_to_string(&mut chunk)?;
        self.offset += read_bytes as u64;
        self.pending_line.push_str(&chunk);

        let mut events = Vec::new();
        while let Some(pos) = self.pending_line.find('\n') {
            let line = self.pending_line[..pos].trim().to_string();
            self.pending_line.drain(..=pos);
            if line.is_empty() {
                continue;
            }
            if let Some(ev) = self.parse_record(&line) {
                events.push(ev);
            }
        }
        Ok(events)
    }

    fn parse_record(&mut self, line: &str) -> Option<TranscriptEvent> {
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
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_read_input_tokens: obj
            .get("cache_read_input_tokens")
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
                if b.get("type").and_then(Value::as_str) == Some("text") {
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

    std::fs::write(path, out)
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
}
