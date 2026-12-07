use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, oneshot};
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
}

struct BrokerState {
    pending: HashMap<String, oneshot::Sender<ToolCallResult>>,
    incoming: Vec<ToolCallRequest>,
    expected_turn_calls: usize,
    turn_waiter: Option<oneshot::Sender<Vec<ToolCallRequest>>>,
}

/// Host-side coroutine broker that blocks guest tool calls and converges
/// parallel calls in a single model turn before handing them to the downstream
/// LLM API caller.
#[derive(Clone, Default)]
pub struct OracleBroker {
    inner: Arc<Mutex<BrokerState>>,
}

impl Default for BrokerState {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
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

    /// Called when a guest `vat-oracle` process invokes a tool. Blocks until
    /// the host delivers the matching `ToolCallResult` via `complete_call`.
    pub async fn invoke(&self, req: ToolCallRequest) -> Result<ToolCallResult, OracleError> {
        let call_id = req.call_id.clone();
        let (tx, rx) = oneshot::channel();

        {
            let mut state = self.inner.lock().await;
            state.pending.insert(call_id.clone(), tx);
            state.incoming.push(req);
            if state.incoming.len() >= state.expected_turn_calls
                && let Some(waiter) = state.turn_waiter.take()
            {
                let count = state.expected_turn_calls;
                let batch: Vec<_> = state.incoming.drain(..count).collect();
                let _ = waiter.send(batch);
            }
        }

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

    pub async fn pending_count(&self) -> usize {
        self.inner.lock().await.pending.len()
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
}
