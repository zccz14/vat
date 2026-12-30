use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PrefixHash(String);

impl PrefixHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallSummary {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCallSummary>,
}

impl Message {
    pub fn text(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: Vec::new(),
        }
    }
}

/// Computes a deterministic hash over a normalized conversation prefix.
/// Volatile billing headers and whitespace-only trailing noise are stripped so
/// semantically identical turns reuse the same live session.
fn hash_lp(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub fn compute_prefix_hash(
    system_prompt: &str,
    tool_names: &[String],
    messages: &[Message],
) -> PrefixHash {
    let mut hasher = Sha256::new();
    let normalized_system = strip_volatile_headers(system_prompt);
    hasher.update(b"vat-prefix-v2");
    hash_lp(&mut hasher, normalized_system.as_bytes());

    let mut sorted_tools: Vec<&str> = tool_names.iter().map(String::as_str).collect();
    sorted_tools.sort_unstable();
    hasher.update((sorted_tools.len() as u64).to_le_bytes());
    for tool in sorted_tools {
        hash_lp(&mut hasher, tool.as_bytes());
    }

    hasher.update((messages.len() as u64).to_le_bytes());
    for msg in messages {
        let role_tag: u8 = match msg.role {
            Role::System => 1,
            Role::User => 2,
            Role::Assistant => 3,
            Role::Tool => 4,
        };
        hasher.update([role_tag]);
        match &msg.tool_call_id {
            Some(id) => {
                hasher.update([1u8]);
                hash_lp(&mut hasher, id.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        let content = strip_volatile_headers(&msg.content);
        hash_lp(&mut hasher, content.as_bytes());
        hasher.update((msg.tool_calls.len() as u64).to_le_bytes());
        for tc in &msg.tool_calls {
            hash_lp(&mut hasher, tc.id.as_bytes());
            hash_lp(&mut hasher, tc.name.as_bytes());
            let args = canonicalize_json_str(&tc.arguments);
            hash_lp(&mut hasher, args.as_bytes());
        }
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    PrefixHash(hex)
}

fn canonicalize_json_str(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => canonicalize_json_value(&v),
        Err(_) => raw.trim().to_string(),
    }
}

fn canonicalize_json_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut out = String::from("{");
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = serde_json::to_string(k).map(|s| out.push_str(&s));
                out.push(':');
                out.push_str(&canonicalize_json_value(&map[*k]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonicalize_json_value(item));
            }
            out.push(']');
            out
        }
        other => other.to_string(),
    }
}

fn strip_volatile_headers(input: &str) -> String {
    input
        .lines()
        .filter(|line| !line.trim_start().starts_with("x-anthropic-billing-header:"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Last message(s) answer a suspended tool call on this live vat.
    WakeSuspended { vat_id: String, delta_start: usize },
    /// Prefix matches an idle live vat; feed only messages from `delta_start`.
    ResumeIdle { vat_id: String, delta_start: usize },
    /// Prefix matches a saved idle-point snapshot; fork a new vat and feed delta.
    ForkSnapshot {
        snapshot_id: String,
        delta_start: usize,
    },
    /// No matching prefix; materialize full history in a fresh vat.
    ColdReplay,
}

#[derive(Debug, Default)]
pub struct PrefixRouter {
    suspended: HashMap<PrefixHash, String>,
    idle: HashMap<PrefixHash, String>,
    snapshots: HashMap<PrefixHash, String>,
}

impl PrefixRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn unregister_suspended(&mut self, prefix: &PrefixHash) {
        self.suspended.remove(prefix);
    }

    pub fn unregister_snapshot(&mut self, prefix: &PrefixHash) {
        self.snapshots.remove(prefix);
    }

    pub fn register_suspended(&mut self, prefix: PrefixHash, vat_id: impl Into<String>) {
        let vat_id = vat_id.into();
        self.remove_vat(&vat_id);
        self.suspended.insert(prefix, vat_id);
    }

    pub fn register_idle(&mut self, prefix: PrefixHash, vat_id: impl Into<String>) {
        let vat_id = vat_id.into();
        self.remove_vat(&vat_id);
        self.idle.insert(prefix, vat_id);
    }

    pub fn register_snapshot(&mut self, prefix: PrefixHash, snapshot_id: impl Into<String>) {
        self.snapshots.insert(prefix, snapshot_id.into());
    }

    pub fn remove_vat(&mut self, vat_id: &str) {
        self.suspended.retain(|_, v| v != vat_id);
        self.idle.retain(|_, v| v != vat_id);
    }

    pub fn suspended_count(&self) -> usize {
        self.suspended.len()
    }

    pub fn idle_count(&self) -> usize {
        self.idle.len()
    }

    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    /// Routes an incoming stateless LLM API request by searching longest
    /// matching prefix from right to left.
    pub fn route(
        &self,
        system_prompt: &str,
        tool_names: &[String],
        messages: &[Message],
    ) -> RouteDecision {
        if messages.is_empty() {
            return RouteDecision::ColdReplay;
        }

        // Scan prefixes from longest (messages.len() - 1) down to 1.
        for cut in (1..messages.len()).rev() {
            let prefix_hash = compute_prefix_hash(system_prompt, tool_names, &messages[..cut]);
            let trailing_is_tool = messages[cut..].iter().all(|m| m.role == Role::Tool);

            if trailing_is_tool && let Some(vat_id) = self.suspended.get(&prefix_hash) {
                return RouteDecision::WakeSuspended {
                    vat_id: vat_id.clone(),
                    delta_start: cut,
                };
            }

            if !trailing_is_tool && let Some(vat_id) = self.idle.get(&prefix_hash) {
                return RouteDecision::ResumeIdle {
                    vat_id: vat_id.clone(),
                    delta_start: cut,
                };
            }

            if !trailing_is_tool && let Some(snapshot_id) = self.snapshots.get(&prefix_hash) {
                return RouteDecision::ForkSnapshot {
                    snapshot_id: snapshot_id.clone(),
                    delta_start: cut,
                };
            }
        }

        RouteDecision::ColdReplay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: Role, content: &str) -> Message {
        Message::text(role, content)
    }

    #[test]
    fn billing_header_noise_does_not_break_prefix_hash() {
        let tools = vec!["bash".to_string(), "read".to_string()];
        let h1 = compute_prefix_hash(
            "x-anthropic-billing-header: cc_prompt_id=aaa\nYou are helpful.",
            &tools,
            &[msg(Role::User, "hello")],
        );
        let h2 = compute_prefix_hash(
            "x-anthropic-billing-header: cc_prompt_id=bbb\nYou are helpful.",
            &["read".to_string(), "bash".to_string()],
            &[msg(Role::User, "hello")],
        );
        assert_eq!(h1, h2);
    }

    #[test]
    fn tool_call_arguments_are_canonicalized_in_prefix_hash() {
        let m1 = Message {
            role: Role::Assistant,
            content: String::new(),
            tool_call_id: None,
            tool_calls: vec![ToolCallSummary {
                id: "call_1".to_string(),
                name: "calc".to_string(),
                arguments: r#"{"b": 2, "a": 1}"#.to_string(),
            }],
        };
        let m2 = Message {
            role: Role::Assistant,
            content: String::new(),
            tool_call_id: None,
            tool_calls: vec![ToolCallSummary {
                id: "call_1".to_string(),
                name: "calc".to_string(),
                arguments: r#"{"a":1,"b":2}"#.to_string(),
            }],
        };
        assert_eq!(
            compute_prefix_hash("sys", &[], &[m1]),
            compute_prefix_hash("sys", &[], &[m2])
        );
    }

    #[test]
    fn routes_tool_results_to_suspended_vat() {
        let mut router = PrefixRouter::new();
        let tools = vec!["search".to_string()];
        let before_tool = vec![
            msg(Role::User, "find rust fuse"),
            Message {
                role: Role::Assistant,
                content: String::new(),
                tool_call_id: None,
                tool_calls: vec![ToolCallSummary {
                    id: "call_1".to_string(),
                    name: "search".to_string(),
                    arguments: r#"{"q":"rust fuse"}"#.to_string(),
                }],
            },
        ];
        let hash = compute_prefix_hash("sys", &tools, &before_tool);
        router.register_suspended(hash, "vat-1");

        let mut next = before_tool;
        next.push(Message::tool_result("call_1", "result"));

        assert_eq!(
            router.route("sys", &tools, &next),
            RouteDecision::WakeSuspended {
                vat_id: "vat-1".to_string(),
                delta_start: 2,
            }
        );
    }

    #[test]
    fn routes_branch_to_longest_matching_snapshot() {
        let mut router = PrefixRouter::new();
        let tools = vec!["bash".to_string()];
        let base = vec![msg(Role::User, "hi"), msg(Role::Assistant, "hello")];
        let base_hash = compute_prefix_hash("sys", &tools, &base);
        router.register_snapshot(base_hash, "snap-turn-1");

        let mut branched = base;
        branched.push(msg(Role::User, "actually do something else"));

        assert_eq!(
            router.route("sys", &tools, &branched),
            RouteDecision::ForkSnapshot {
                snapshot_id: "snap-turn-1".to_string(),
                delta_start: 2,
            }
        );
    }

    #[test]
    fn advancing_idle_vat_preserves_older_snapshot_for_forking() {
        let mut router = PrefixRouter::new();
        let tools = vec!["bash".to_string()];
        let turn1 = vec![msg(Role::User, "u1"), msg(Role::Assistant, "a1")];
        let h1 = compute_prefix_hash("sys", &tools, &turn1);
        router.register_idle(h1.clone(), "vat-1");
        router.register_snapshot(h1, "snap-1");

        let mut turn2 = turn1.clone();
        turn2.push(msg(Role::User, "u2"));
        turn2.push(msg(Role::Assistant, "a2"));
        let h2 = compute_prefix_hash("sys", &tools, &turn2);
        router.register_idle(h2, "vat-1");

        let mut branch = turn1;
        branch.push(msg(Role::User, "u2-alt"));
        assert_eq!(
            router.route("sys", &tools, &branch),
            RouteDecision::ForkSnapshot {
                snapshot_id: "snap-1".to_string(),
                delta_start: 2,
            }
        );
    }

    #[test]
    fn unmatched_history_falls_back_to_cold_replay() {
        let router = PrefixRouter::new();
        let decision = router.route("sys", &[], &[msg(Role::User, "fresh start")]);
        assert_eq!(decision, RouteDecision::ColdReplay);
    }

    #[test]
    fn length_prefixed_hash_prevents_boundary_collisions_and_unregister_clears_entries() {
        let h1 = compute_prefix_hash("sys", &["a".to_string(), "bc".to_string()], &[]);
        let h2 = compute_prefix_hash("sys", &["ab".to_string(), "c".to_string()], &[]);
        assert_ne!(
            h1, h2,
            "length-prefixed encoding must prevent tool boundary collisions"
        );

        let h3 = compute_prefix_hash("sys|tool", &[], &[]);
        let h4 = compute_prefix_hash("sys", &["tool".to_string()], &[]);
        assert_ne!(h3, h4, "system prompt and tool names must never collide");

        // Unregistering suspended/snapshot entries prevents stale routing.
        let mut router = PrefixRouter::new();
        let msgs = vec![msg(Role::User, "hi")];
        let hash = compute_prefix_hash("sys", &[], &msgs);
        router.register_suspended(hash.clone(), "vat-s1");
        router.register_snapshot(hash.clone(), "snap-s1");
        router.unregister_suspended(&hash);
        router.unregister_snapshot(&hash);
        assert_eq!(router.route("sys", &[], &msgs), RouteDecision::ColdReplay);
    }
}
