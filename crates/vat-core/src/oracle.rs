use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, oneshot};
use uuid::Uuid;

/// Wire request sent from the guest `vat-oracle` CLI to the host broker over
/// vsock / Unix domain socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallRequest {
    pub call_id: String,
    pub tool: String,
    pub arguments: serde_json::Value,
}

impl ToolCallRequest {
    pub fn new(tool: impl Into<String>, arguments: serde_json::Value) -> Self {
        Self {
            call_id: format!("call_{}", Uuid::new_v4().simple()),
            tool: tool.into(),
            arguments,
        }
    }
}

/// Wire response returned from the host broker to wake a blocked `vat-oracle`
/// process once the downstream consumer submits the tool result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallResult {
    pub call_id: String,
    pub output: String,
    #[serde(default)]
    pub is_error: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OracleError {
    #[error("unknown tool call id: {0}")]
    UnknownCall(String),
    #[error("blocked oracle caller disconnected before receiving result: {0}")]
    CallerGone(String),
    #[error("oracle broker closed while waiting for result: {0}")]
    BrokerClosed(String),
    #[error("tool `{0}` is not in the current turn allowlist")]
    ToolNotAllowed(String),
}

struct BrokerState {
    pending: HashMap<String, oneshot::Sender<ToolCallResult>>,
    used_call_ids: HashSet<String>,
    used_call_id_order: VecDeque<String>,
    allowed_tools: Option<HashSet<String>>,
    incoming: Vec<ToolCallRequest>,
    expected_turn_calls: usize,
    turn_waiter: Option<oneshot::Sender<Vec<ToolCallRequest>>>,
}

/// Host-side coroutine broker that blocks guest tool calls and converges
/// parallel calls in a single model turn before handing them to the downstream
/// LLM API caller.
#[derive(Clone)]
pub struct OracleBroker {
    inner: Arc<Mutex<BrokerState>>,
    arrived: Arc<Notify>,
}

impl Default for OracleBroker {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BrokerState::default())),
            arrived: Arc::new(Notify::new()),
        }
    }
}

impl Default for BrokerState {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            used_call_ids: HashSet::new(),
            used_call_id_order: VecDeque::new(),
            allowed_tools: None,
            incoming: Vec::new(),
            expected_turn_calls: 1,
            turn_waiter: None,
        }
    }
}

impl OracleBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prepares a barrier expecting `expected` parallel Oracle calls for the
    /// upcoming turn and returns a receiver that fires once all arrive.
    pub async fn expect_turn_calls(
        &self,
        expected: usize,
    ) -> oneshot::Receiver<Vec<ToolCallRequest>> {
        let count = expected.max(1);
        let (tx, rx) = oneshot::channel();
        let mut state = self.inner.lock().await;
        state.expected_turn_calls = count;
        if state.incoming.len() >= count {
            let batch: Vec<_> = state.incoming.drain(..count).collect();
            let _ = tx.send(batch);
        } else {
            state.turn_waiter = Some(tx);
        }
        rx
    }

    /// Waits until at least one Oracle tool call has arrived, then converges
    /// any additional parallel calls arriving within `settle_window` (or
    /// immediately once `expected_hint` calls are buffered).
    pub async fn wait_and_drain_batch(
        &self,
        settle_window: Duration,
        expected_hint: Option<usize>,
    ) -> Vec<ToolCallRequest> {
        loop {
            let notified = self.arrived.notified();
            {
                let state = self.inner.lock().await;
                if !state.incoming.is_empty() {
                    break;
                }
            }
            notified.await;
        }

        if let Some(expected) = expected_hint.filter(|&n| n > 1) {
            let deadline = tokio::time::Instant::now() + settle_window;
            loop {
                let notified = self.arrived.notified();
                {
                    let mut state = self.inner.lock().await;
                    if state.incoming.len() >= expected {
                        return std::mem::take(&mut state.incoming);
                    }
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let _ = tokio::time::timeout(deadline - now, notified).await;
            }
        } else if !settle_window.is_zero() {
            tokio::time::sleep(settle_window).await;
        }

        let mut state = self.inner.lock().await;
        std::mem::take(&mut state.incoming)
    }

    /// Non-blocking check for whether any unconsumed Oracle call is buffered.
    pub async fn has_incoming(&self) -> bool {
        !self.inner.lock().await.incoming.is_empty()
    }

    /// Drains any buffered incoming calls after waiting `settle_window` so
    /// sibling parallel calls launched in the same model turn converge.
    pub async fn drain_converged_batch(
        &self,
        settle_window: Duration,
        expected_hint: Option<usize>,
    ) -> Vec<ToolCallRequest> {
        if let Some(expected) = expected_hint.filter(|&n| n > 1) {
            let deadline = tokio::time::Instant::now() + settle_window;
            loop {
                let notified = self.arrived.notified();
                {
                    let mut state = self.inner.lock().await;
                    if state.incoming.len() >= expected {
                        return std::mem::take(&mut state.incoming);
                    }
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let _ = tokio::time::timeout(deadline - now, notified).await;
            }
        } else if !settle_window.is_zero() {
            tokio::time::sleep(settle_window).await;
        }

        let mut state = self.inner.lock().await;
        std::mem::take(&mut state.incoming)
    }

    /// Called when a guest `vat-oracle` process invokes a tool. Blocks until
    /// the host delivers the matching `ToolCallResult` via `complete_call`.
    /// Sets the allowed tool names for the current turn. Passing `None`
    /// disables filtering (used only in isolated unit tests).
    pub async fn set_allowed_tools(&self, tools: Option<HashSet<String>>) {
        let mut state = self.inner.lock().await;
        state.allowed_tools = tools;
    }

    pub async fn invoke(&self, mut req: ToolCallRequest) -> Result<ToolCallResult, OracleError> {
        let (tx, rx) = oneshot::channel();

        let call_id = {
            let mut state = self.inner.lock().await;
            if let Some(allowed) = &state.allowed_tools
                && !allowed.contains(&req.tool)
            {
                return Err(OracleError::ToolNotAllowed(req.tool));
            }
            let invalid_or_reused = req.call_id.trim().is_empty()
                || req.call_id.len() > 128
                || !req
                    .call_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                || state.pending.contains_key(&req.call_id)
                || state.used_call_ids.contains(&req.call_id);
            if invalid_or_reused {
                req.call_id = format!("call_{}", Uuid::new_v4().simple());
            }
            let cid = req.call_id.clone();
            if state.used_call_ids.insert(cid.clone()) {
                state.used_call_id_order.push_back(cid.clone());
                while state.used_call_id_order.len() > 8192 {
                    if let Some(oldest) = state.used_call_id_order.pop_front() {
                        state.used_call_ids.remove(&oldest);
                    }
                }
            }
            state.pending.insert(cid.clone(), tx);
            state.incoming.push(req);
            if state.incoming.len() >= state.expected_turn_calls
                && let Some(waiter) = state.turn_waiter.take()
            {
                let count = state.expected_turn_calls;
                let batch: Vec<_> = state.incoming.drain(..count).collect();
                let _ = waiter.send(batch);
            }
            cid
        };
        self.arrived.notify_waiters();

        rx.await.map_err(|_| OracleError::BrokerClosed(call_id))
    }

    /// Wakes a blocked guest Oracle invocation with the downstream consumer's
    /// tool execution result.
    pub async fn complete_call(&self, result: ToolCallResult) -> Result<(), OracleError> {
        let call_id = result.call_id.clone();
        let tx = {
            let mut state = self.inner.lock().await;
            state
                .pending
                .remove(&call_id)
                .ok_or_else(|| OracleError::UnknownCall(call_id.clone()))?
        };
        tx.send(result)
            .map_err(|_| OracleError::CallerGone(call_id))
    }

    /// Fails all currently blocked Oracle calls (used on vat teardown/error).
    pub async fn fail_all_pending(&self, reason: &str) {
        let mut state = self.inner.lock().await;
        for (call_id, tx) in state.pending.drain() {
            let _ = tx.send(ToolCallResult {
                call_id,
                output: reason.to_string(),
                is_error: true,
            });
        }
        state.incoming.clear();
        state.turn_waiter = None;
    }

    pub async fn pending_count(&self) -> usize {
        self.inner.lock().await.pending.len()
    }

    pub async fn pending_ids(&self) -> Vec<String> {
        let state = self.inner.lock().await;
        let mut ids: Vec<String> = state.pending.keys().cloned().collect();
        ids.sort();
        ids
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn converges_parallel_calls_and_wakes_each_independently() {
        let broker = OracleBroker::new();
        let batch_rx = broker.expect_turn_calls(2).await;

        let b1 = broker.clone();
        let h1 = tokio::spawn(async move {
            b1.invoke(ToolCallRequest {
                call_id: "call_a".to_string(),
                tool: "read_file".to_string(),
                arguments: json!({"path": "a.rs"}),
            })
            .await
        });

        let b2 = broker.clone();
        let h2 = tokio::spawn(async move {
            b2.invoke(ToolCallRequest {
                call_id: "call_b".to_string(),
                tool: "read_file".to_string(),
                arguments: json!({"path": "b.rs"}),
            })
            .await
        });

        let batch = batch_rx.await.expect("barrier should fire");
        assert_eq!(batch.len(), 2);
        assert_eq!(broker.pending_count().await, 2);

        broker
            .complete_call(ToolCallResult {
                call_id: "call_b".to_string(),
                output: "contents-b".to_string(),
                is_error: false,
            })
            .await
            .unwrap();
        broker
            .complete_call(ToolCallResult {
                call_id: "call_a".to_string(),
                output: "contents-a".to_string(),
                is_error: false,
            })
            .await
            .unwrap();

        let r1 = h1.await.unwrap().unwrap();
        let r2 = h2.await.unwrap().unwrap();
        assert_eq!(r1.output, "contents-a");
        assert_eq!(r2.output, "contents-b");
        assert_eq!(broker.pending_count().await, 0);
    }

    #[tokio::test]
    async fn wait_and_drain_batch_converges_concurrent_calls() {
        let broker = OracleBroker::new();
        let b1 = broker.clone();
        let b2 = broker.clone();
        let h1 =
            tokio::spawn(
                async move { b1.invoke(ToolCallRequest::new("t1", json!({"x": 1}))).await },
            );
        let h2 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            b2.invoke(ToolCallRequest::new("t2", json!({"x": 2}))).await
        });

        let batch = broker
            .wait_and_drain_batch(Duration::from_millis(150), Some(2))
            .await;
        assert_eq!(batch.len(), 2);
        for req in batch {
            broker
                .complete_call(ToolCallResult {
                    call_id: req.call_id,
                    output: format!("done:{}", req.tool),
                    is_error: false,
                })
                .await
                .unwrap();
        }
        assert_eq!(h1.await.unwrap().unwrap().output, "done:t1");
        assert_eq!(h2.await.unwrap().unwrap().output, "done:t2");
    }

    #[tokio::test]
    async fn enforces_tool_allowlist_and_sanitizes_duplicate_or_malformed_call_ids() {
        let broker = OracleBroker::new();
        let mut allowed = std::collections::HashSet::new();
        allowed.insert("lookup".to_string());
        broker.set_allowed_tools(Some(allowed)).await;

        // Disallowed tool must be rejected immediately without queueing.
        let denied = broker
            .invoke(ToolCallRequest::new("shell_exec", json!({"cmd": "id"})))
            .await;
        assert!(denied.is_err(), "undeclared tool must be rejected");
        assert_eq!(broker.pending_count().await, 0);

        // Two concurrent calls forging the same/malformed call_id must be re-signed to unique host UUIDs.
        let b1 = broker.clone();
        let b2 = broker.clone();
        let h1 = tokio::spawn(async move {
            b1.invoke(ToolCallRequest {
                call_id: "forged/../bad".to_string(),
                tool: "lookup".to_string(),
                arguments: json!({"q": "a"}),
            })
            .await
        });
        let h2 = tokio::spawn(async move {
            b2.invoke(ToolCallRequest {
                call_id: "forged/../bad".to_string(),
                tool: "lookup".to_string(),
                arguments: json!({"q": "b"}),
            })
            .await
        });

        let batch = broker
            .wait_and_drain_batch(Duration::from_millis(150), Some(2))
            .await;
        assert_eq!(batch.len(), 2);
        assert_ne!(batch[0].call_id, batch[1].call_id);
        assert_ne!(batch[0].call_id, "forged/../bad");
        assert!(batch[0].call_id.starts_with("call_"));
        assert!(batch[1].call_id.starts_with("call_"));

        for req in batch {
            broker
                .complete_call(ToolCallResult {
                    call_id: req.call_id,
                    output: format!("ok:{}", req.arguments["q"].as_str().unwrap_or("")),
                    is_error: false,
                })
                .await
                .unwrap();
        }
        let r1 = h1.await.unwrap().unwrap();
        let r2 = h2.await.unwrap().unwrap();
        assert_eq!(r1.output, "ok:a");
        assert_eq!(r2.output, "ok:b");
    }
}
