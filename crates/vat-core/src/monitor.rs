//! Unified boundary access monitor tracking every external interaction crossing
//! the Brain-in-a-Vat perimeter: L3/L4 network egress, file-boundary & virtual
//! filesystem access, and blocking external `vat-oracle` tool calls together
//! with live Vat suspension / dual-clock time-pause state.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clock::now_unix_ms;

/// Default maximum number of historical boundary events kept in memory.
pub const DEFAULT_MAX_MONITOR_EVENTS: usize = 500;

/// Category of an external access crossing the Vat boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Network,
    File,
    Tool,
}

/// Lifecycle state of an external boundary access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessStatus {
    /// Currently blocked waiting on external response / active tunnel.
    Blocking,
    /// Allowed or completed cleanly.
    Allowed,
    /// Rejected fail-closed by boundary policy (e.g. egress allowlist / private IP).
    Denied,
    /// Failed while talking to upstream or returned an external error.
    Error,
}

/// Single observed external access event crossing the Vat perimeter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvent {
    pub id: u64,
    pub kind: AccessKind,
    pub status: AccessStatus,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    pub time_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
}

/// Live view of a Vat that is currently blocked on an external boundary call
/// and/or frozen in the host-controlled dual time domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedVatView {
    pub vat_id: String,
    pub profile_id: String,
    pub guest_kind: String,
    pub session_id: String,
    pub state: String,
    pub is_blocked: bool,
    pub time_paused: bool,
    pub vcpu_frozen: bool,
    pub paused_elapsed_ms: u64,
    pub accumulated_pause_ms: u64,
    pub guest_wall_ms: i64,
    pub host_now_ms: i64,
    pub wall_drift_ms: i64,
    pub pending_calls: Vec<AccessEvent>,
}

/// Aggregate snapshot returned by `GET /v1/monitor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorSummary {
    pub host_now_ms: i64,
    pub total_events: u64,
    pub active_blocking_count: usize,
    pub paused_vats_count: usize,
    pub network_allowed: u64,
    pub network_denied: u64,
    pub network_blocking: usize,
    pub file_events: u64,
    pub file_blocking: usize,
    pub tool_events: u64,
    pub tool_blocking: usize,
    pub blocked_vats: Vec<BlockedVatView>,
    pub events: Vec<AccessEvent>,
}

#[derive(Default)]
struct MonitorCounters {
    total_events: u64,
    network_allowed: u64,
    network_denied: u64,
    file_events: u64,
    tool_events: u64,
}

struct MonitorInner {
    events: VecDeque<AccessEvent>,
    counters: MonitorCounters,
}

/// Thread-safe bounded ring buffer and live tracker for all external Vat
/// boundary accesses (network, file, and blocking oracle tool calls).
pub struct BoundaryMonitor {
    max_events: usize,
    seq: AtomicU64,
    inner: Mutex<MonitorInner>,
}

impl Default for BoundaryMonitor {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MONITOR_EVENTS)
    }
}

impl BoundaryMonitor {
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(16),
            seq: AtomicU64::new(1),
            inner: Mutex::new(MonitorInner {
                events: VecDeque::new(),
                counters: MonitorCounters::default(),
            }),
        }
    }

    fn push_event(&self, event: AccessEvent) -> u64 {
        let id = event.id;
        let mut guard = self.inner.lock().expect("monitor mutex poisoned");
        guard.counters.total_events = guard.counters.total_events.saturating_add(1);
        match (event.kind, event.status) {
            (AccessKind::Network, AccessStatus::Denied | AccessStatus::Error) => {
                guard.counters.network_denied = guard.counters.network_denied.saturating_add(1);
            }
            (AccessKind::Network, AccessStatus::Allowed) => {
                guard.counters.network_allowed = guard.counters.network_allowed.saturating_add(1);
            }
            (AccessKind::File, _) => {
                guard.counters.file_events = guard.counters.file_events.saturating_add(1);
            }
            (AccessKind::Tool, _) => {
                guard.counters.tool_events = guard.counters.tool_events.saturating_add(1);
            }
            _ => {}
        }
        guard.events.push_front(event);
        while guard.events.len() > self.max_events {
            // Prefer evicting completed tail entries before active blocking ones.
            if let Some(pos) = guard
                .events
                .iter()
                .rposition(|e| e.status != AccessStatus::Blocking)
            {
                guard.events.remove(pos);
            } else {
                guard.events.pop_back();
            }
        }
        id
    }

    /// Records an active allowed outbound network tunnel (starts in `Blocking`
    /// state until `finish_network` closes it).
    pub fn start_network(
        &self,
        profile_id: Option<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        reason: Option<String>,
    ) -> u64 {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_ms();
        self.push_event(AccessEvent {
            id,
            kind: AccessKind::Network,
            status: AccessStatus::Blocking,
            action: action.into(),
            target: target.into(),
            profile_id,
            guest_kind: None,
            vat_id: None,
            call_id: None,
            time_paused: false,
            reason,
            started_at_ms: now,
            ended_at_ms: None,
            duration_ms: None,
            bytes_sent: None,
            bytes_received: None,
        })
    }

    /// Completes an active network tunnel event with final status and byte counts.
    pub fn finish_network(
        &self,
        event_id: u64,
        status: AccessStatus,
        bytes_sent: Option<u64>,
        bytes_received: Option<u64>,
        reason: Option<String>,
    ) {
        let now = now_unix_ms();
        let mut guard = self.inner.lock().expect("monitor mutex poisoned");
        if status == AccessStatus::Allowed {
            guard.counters.network_allowed = guard.counters.network_allowed.saturating_add(1);
        } else if matches!(status, AccessStatus::Denied | AccessStatus::Error) {
            guard.counters.network_denied = guard.counters.network_denied.saturating_add(1);
        }
        if let Some(ev) = guard.events.iter_mut().find(|e| e.id == event_id) {
            ev.status = status;
            ev.ended_at_ms = Some(now);
            ev.duration_ms = Some((now - ev.started_at_ms).max(0) as u64);
            ev.bytes_sent = bytes_sent;
            ev.bytes_received = bytes_received;
            if reason.is_some() {
                ev.reason = reason;
            }
        }
    }

    /// Records a fail-closed rejected or failed outbound network attempt.
    pub fn record_network_denied(
        &self,
        profile_id: Option<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        status: AccessStatus,
        reason: impl Into<String>,
    ) -> u64 {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_ms();
        self.push_event(AccessEvent {
            id,
            kind: AccessKind::Network,
            status,
            action: action.into(),
            target: target.into(),
            profile_id,
            guest_kind: None,
            vat_id: None,
            call_id: None,
            time_paused: false,
            reason: Some(reason.into()),
            started_at_ms: now,
            ended_at_ms: Some(now),
            duration_ms: Some(0),
            bytes_sent: None,
            bytes_received: None,
        })
    }

    /// Records a host/guest file-boundary event (workspace materialization,
    /// home seeding, snapshot capture, or direct VFS file operation).
    #[allow(clippy::too_many_arguments)]
    pub fn record_file_event(
        &self,
        profile_id: impl Into<String>,
        guest_kind: impl Into<String>,
        vat_id: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        status: AccessStatus,
        reason: Option<String>,
    ) -> u64 {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_ms();
        self.push_event(AccessEvent {
            id,
            kind: AccessKind::File,
            status,
            action: action.into(),
            target: target.into(),
            profile_id: Some(profile_id.into()),
            guest_kind: Some(guest_kind.into()),
            vat_id: Some(vat_id.into()),
            call_id: None,
            time_paused: false,
            reason,
            started_at_ms: now,
            ended_at_ms: Some(now),
            duration_ms: Some(0),
            bytes_sent: None,
            bytes_received: None,
        })
    }

    /// Records a blocking external `vat-oracle` tool or virtual-file call that
    /// suspends the Vat and pauses its dual time domain until the caller answers.
    #[allow(clippy::too_many_arguments)]
    pub fn start_oracle_blocking(
        &self,
        profile_id: impl Into<String>,
        guest_kind: impl Into<String>,
        vat_id: impl Into<String>,
        call_id: impl Into<String>,
        tool: &str,
        arguments: &Value,
        time_paused: bool,
    ) -> u64 {
        let (kind, target) = classify_oracle_call(tool, arguments);
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_ms();
        self.push_event(AccessEvent {
            id,
            kind,
            status: AccessStatus::Blocking,
            action: tool.to_string(),
            target,
            profile_id: Some(profile_id.into()),
            guest_kind: Some(guest_kind.into()),
            vat_id: Some(vat_id.into()),
            call_id: Some(call_id.into()),
            time_paused,
            reason: Some("waiting for external tool_result".to_string()),
            started_at_ms: now,
            ended_at_ms: None,
            duration_ms: None,
            bytes_sent: None,
            bytes_received: None,
        })
    }

    /// Resolves a blocking `vat-oracle` call once the caller supplies its result
    /// and the Vat clock resumes.
    pub fn finish_oracle_call(&self, call_id: &str, is_error: bool, reason: Option<String>) {
        let now = now_unix_ms();
        let mut guard = self.inner.lock().expect("monitor mutex poisoned");
        if let Some(ev) = guard
            .events
            .iter_mut()
            .find(|e| e.call_id.as_deref() == Some(call_id) && e.status == AccessStatus::Blocking)
        {
            ev.status = if is_error {
                AccessStatus::Error
            } else {
                AccessStatus::Allowed
            };
            ev.time_paused = false;
            ev.ended_at_ms = Some(now);
            ev.duration_ms = Some((now - ev.started_at_ms).max(0) as u64);
            ev.reason = reason.or_else(|| {
                Some(if is_error {
                    "external tool returned error".to_string()
                } else {
                    "resumed with tool_result".to_string()
                })
            });
        }
    }

    /// Returns all currently active (`Blocking`) events belonging to `vat_id`.
    pub fn pending_events_for_vat(&self, vat_id: &str) -> Vec<AccessEvent> {
        let now = now_unix_ms();
        let guard = self.inner.lock().expect("monitor mutex poisoned");
        guard
            .events
            .iter()
            .filter(|e| e.vat_id.as_deref() == Some(vat_id) && e.status == AccessStatus::Blocking)
            .cloned()
            .map(|mut e| {
                e.duration_ms = Some((now - e.started_at_ms).max(0) as u64);
                e
            })
            .collect()
    }

    /// Builds a complete `MonitorSummary` combining buffered events with live
    /// blocked/time-paused Vat views computed by `VatManager`.
    pub fn snapshot(&self, blocked_vats: Vec<BlockedVatView>) -> MonitorSummary {
        let now = now_unix_ms();
        let guard = self.inner.lock().expect("monitor mutex poisoned");
        let events: Vec<AccessEvent> = guard
            .events
            .iter()
            .cloned()
            .map(|mut e| {
                if e.status == AccessStatus::Blocking {
                    e.duration_ms = Some((now - e.started_at_ms).max(0) as u64);
                }
                e
            })
            .collect();

        let network_blocking = events
            .iter()
            .filter(|e| e.kind == AccessKind::Network && e.status == AccessStatus::Blocking)
            .count();
        let file_blocking = events
            .iter()
            .filter(|e| e.kind == AccessKind::File && e.status == AccessStatus::Blocking)
            .count();
        let tool_blocking = events
            .iter()
            .filter(|e| e.kind == AccessKind::Tool && e.status == AccessStatus::Blocking)
            .count();
        let active_blocking_count = network_blocking + file_blocking + tool_blocking;
        let paused_vats_count = blocked_vats.iter().filter(|v| v.time_paused).count();

        MonitorSummary {
            host_now_ms: now,
            total_events: guard.counters.total_events,
            active_blocking_count,
            paused_vats_count,
            network_allowed: guard.counters.network_allowed,
            network_denied: guard.counters.network_denied,
            network_blocking,
            file_events: guard.counters.file_events,
            file_blocking,
            tool_events: guard.counters.tool_events,
            tool_blocking,
            blocked_vats,
            events,
        }
    }

    /// Clears completed historical events while preserving any currently
    /// blocking calls so live suspension visibility is never lost.
    pub fn clear_completed(&self) -> usize {
        let mut guard = self.inner.lock().expect("monitor mutex poisoned");
        let before = guard.events.len();
        guard.events.retain(|e| e.status == AccessStatus::Blocking);
        before.saturating_sub(guard.events.len())
    }
}

/// Classifies an external `vat-oracle` call into `File` (virtual filesystem or
/// file-path tool) vs generic `Tool` and formats a concise target summary.
pub fn classify_oracle_call(tool: &str, arguments: &Value) -> (AccessKind, String) {
    let lower = tool.trim().to_ascii_lowercase();
    let is_file_tool = matches!(
        lower.as_str(),
        "read_file"
            | "write_file"
            | "edit_file"
            | "delete_file"
            | "remove_file"
            | "rename_file"
            | "list_dir"
            | "stat_file"
            | "mkdir"
            | "read"
            | "write"
            | "edit"
            | "glob"
            | "grep"
            | "ls"
            | "cat"
    ) || lower.starts_with("vfs_")
        || lower.starts_with("fs_");

    let extract_path = |keys: &[&str]| -> Option<String> {
        let obj = arguments.as_object()?;
        for k in keys {
            if let Some(s) = obj.get(*k).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                return Some(s.trim().to_string());
            }
        }
        None
    };

    if is_file_tool {
        if let (Some(src), Some(dst)) = (
            extract_path(&["old_path", "from", "src"]),
            extract_path(&["new_path", "to", "dst"]),
        ) {
            return (AccessKind::File, format!("{src} -> {dst}"));
        }
        if let Some(p) = extract_path(&["path", "file_path", "dir", "directory", "target"]) {
            return (AccessKind::File, p);
        }
        return (AccessKind::File, truncate_json(arguments, 140));
    }

    if let Some(p) = extract_path(&["file_path", "path"]) {
        return (AccessKind::File, format!("{tool} ({p})"));
    }

    (AccessKind::Tool, truncate_json(arguments, 140))
}

fn truncate_json(v: &Value, max_chars: usize) -> String {
    let raw = v.to_string();
    if raw.chars().count() <= max_chars {
        return raw;
    }
    let mut out: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn classifies_file_and_tool_oracle_calls_and_tracks_blocking_lifecycle() {
        let monitor = BoundaryMonitor::new(32);

        let id1 = monitor.start_oracle_blocking(
            "claude",
            "claude",
            "vat-1",
            "call_file_1",
            "read_file",
            &json!({"path": "src/main.rs"}),
            true,
        );
        assert!(id1 > 0);

        let id2 = monitor.start_oracle_blocking(
            "codex",
            "codex",
            "vat-2",
            "call_tool_1",
            "get_weather",
            &json!({"city": "Tokyo"}),
            true,
        );
        assert!(id2 > id1);

        let snap = monitor.snapshot(Vec::new());
        assert_eq!(snap.active_blocking_count, 2);
        assert_eq!(snap.file_blocking, 1);
        assert_eq!(snap.tool_blocking, 1);
        assert_eq!(monitor.pending_events_for_vat("vat-1").len(), 1);
        assert_eq!(
            monitor.pending_events_for_vat("vat-1")[0].target,
            "src/main.rs"
        );

        monitor.finish_oracle_call("call_file_1", false, None);
        let snap2 = monitor.snapshot(Vec::new());
        assert_eq!(snap2.active_blocking_count, 1);
        assert_eq!(snap2.file_blocking, 0);
        assert_eq!(snap2.tool_blocking, 1);

        // Clearing completed preserves still-blocking events.
        let cleared = monitor.clear_completed();
        assert_eq!(cleared, 1);
        let snap3 = monitor.snapshot(Vec::new());
        assert_eq!(snap3.events.len(), 1);
        assert_eq!(snap3.events[0].call_id.as_deref(), Some("call_tool_1"));
    }

    #[test]
    fn tracks_network_tunnel_blocking_to_allowed_and_denied() {
        let monitor = BoundaryMonitor::new(16);
        let net_id = monitor.start_network(
            Some("claude".to_string()),
            "CONNECT",
            "api.anthropic.com:443",
            None,
        );
        let denied_id = monitor.record_network_denied(
            Some("claude".to_string()),
            "CONNECT",
            "evil.example.com:443",
            AccessStatus::Denied,
            "not_allowlisted",
        );
        assert!(denied_id > net_id);

        let mid = monitor.snapshot(Vec::new());
        assert_eq!(mid.network_blocking, 1);
        assert_eq!(mid.network_denied, 1);
        assert_eq!(mid.network_allowed, 0);

        monitor.finish_network(net_id, AccessStatus::Allowed, Some(512), Some(2048), None);
        let after = monitor.snapshot(Vec::new());
        assert_eq!(after.network_blocking, 0);
        assert_eq!(after.network_allowed, 1);
        assert_eq!(after.network_denied, 1);
        let finished = after.events.iter().find(|e| e.id == net_id).unwrap();
        assert_eq!(finished.bytes_sent, Some(512));
        assert_eq!(finished.bytes_received, Some(2048));
    }
}
