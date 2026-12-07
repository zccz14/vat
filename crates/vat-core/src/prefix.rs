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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

/// Computes a deterministic hash over a normalized conversation prefix.
/// Volatile billing headers and whitespace-only trailing noise are stripped so
/// semantically identical turns reuse the same live session.
pub fn compute_prefix_hash(
    system_prompt: &str,
    tool_names: &[String],
    messages: &[Message],
) -> PrefixHash {
    let mut hasher = Sha256::new();
    let normalized_system = strip_volatile_headers(system_prompt);
    hasher.update(b"sys:");
    hasher.update(normalized_system.as_bytes());
    hasher.update(b"\0tools:");

    let mut sorted_tools: Vec<&str> = tool_names.iter().map(String::as_str).collect();
    sorted_tools.sort_unstable();
    for tool in sorted_tools {
        hasher.update(tool.as_bytes());
        hasher.update(b",");
    }

    hasher.update(b"\0msgs:");
    for msg in messages {
        let role = match msg.role {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        };
        hasher.update(role.as_bytes());
        hasher.update(b":");
        if let Some(id) = &msg.tool_call_id {
            hasher.update(id.as_bytes());
        }
        hasher.update(b":");
        hasher.update(strip_volatile_headers(&msg.content).as_bytes());
        hasher.update(b"\0");
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    PrefixHash(hex)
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

    pub fn register_suspended(&mut self, prefix: PrefixHash, vat_id: impl Into<String>) {
        self.idle.remove(&prefix);
        self.suspended.insert(prefix, vat_id.into());
    }

    pub fn register_idle(&mut self, prefix: PrefixHash, vat_id: impl Into<String>) {
        self.suspended.remove(&prefix);
        self.idle.insert(prefix, vat_id.into());
    }

    pub fn register_snapshot(&mut self, prefix: PrefixHash, snapshot_id: impl Into<String>) {
        self.snapshots.insert(prefix, snapshot_id.into());
    }

    pub fn remove_vat(&mut self, vat_id: &str) {
        self.suspended.retain(|_, v| v != vat_id);
        self.idle.retain(|_, v| v != vat_id);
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

            if let Some(snapshot_id) = self.snapshots.get(&prefix_hash) {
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
        Message {
            role,
            content: content.to_string(),
            tool_call_id: None,
        }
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
    fn routes_tool_results_to_suspended_vat() {
        let mut router = PrefixRouter::new();
        let tools = vec!["search".to_string()];
        let before_tool = vec![
            msg(Role::User, "find rust fuse"),
            msg(Role::Assistant, "calling search"),
        ];
        let hash = compute_prefix_hash("sys", &tools, &before_tool);
        router.register_suspended(hash, "vat-1");

        let mut next = before_tool;
        next.push(Message {
            role: Role::Tool,
            content: "result".to_string(),
            tool_call_id: Some("call_1".to_string()),
        });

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
    fn unmatched_history_falls_back_to_cold_replay() {
        let router = PrefixRouter::new();
        let decision = router.route("sys", &[], &[msg(Role::User, "fresh start")]);
        assert_eq!(decision, RouteDecision::ColdReplay);
    }
}
