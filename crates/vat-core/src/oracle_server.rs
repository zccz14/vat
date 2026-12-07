use std::path::{Path, PathBuf};

use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::oracle::{OracleBroker, ToolCallRequest, ToolCallResult};

/// Host-side Unix domain socket server bound per vat (`<vat_dir>/run/oracle.sock`).
/// Each incoming `vat-oracle` connection stays open and blocked until the
/// downstream consumer supplies the matching tool result via `OracleBroker`.
pub struct OracleSocketServer {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl OracleSocketServer {
    pub fn bind(socket_path: PathBuf, broker: OracleBroker) -> std::io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let broker = broker.clone();
                                tokio::spawn(async move {
                                    handle_oracle_stream(stream, broker).await;
                                });
                            }
                            Err(_) => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for OracleSocketServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Handles one `vat-oracle` RPC connection over any bidirectional byte stream
/// (host Unix domain socket or KVM `AF_VSOCK` stream).
pub async fn handle_oracle_stream<S>(stream: S, broker: OracleBroker)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut line = String::new();
    let read_res = BufReader::new(reader).read_line(&mut line).await;
    let Ok(n) = read_res else {
        return;
    };
    if n == 0 {
        return;
    }

    let req: ToolCallRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(err) => {
            let err_res = ToolCallResult {
                call_id: "invalid".to_string(),
                output: format!("invalid oracle request: {err}"),
                is_error: true,
            };
            if let Ok(mut encoded) = serde_json::to_string(&err_res) {
                encoded.push('\n');
                let _ = writer.write_all(encoded.as_bytes()).await;
            }
            return;
        }
    };

    let call_id = req.call_id.clone();
    let result = match broker.invoke(req).await {
        Ok(res) => res,
        Err(err) => ToolCallResult {
            call_id,
            output: err.to_string(),
            is_error: true,
        },
    };

    if let Ok(mut encoded) = serde_json::to_string(&result) {
        encoded.push('\n');
        let _ = writer.write_all(encoded.as_bytes()).await;
        let _ = writer.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::net::UnixStream;
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn socket_server_blocks_client_until_broker_completes() {
        let dir = std::env::temp_dir().join(format!("vat-sock-test-{}", Uuid::new_v4().simple()));
        let sock_path = dir.join("oracle.sock");
        let broker = OracleBroker::new();
        let server = OracleSocketServer::bind(sock_path.clone(), broker.clone()).unwrap();

        let client = tokio::spawn(async move {
            let stream = UnixStream::connect(&sock_path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let req = ToolCallRequest {
                call_id: "call_sock_1".to_string(),
                tool: "lookup".to_string(),
                arguments: json!({"key": "abc"}),
            };
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            writer.write_all(line.as_bytes()).await.unwrap();
            writer.shutdown().await.unwrap();

            let mut resp = String::new();
            BufReader::new(reader).read_line(&mut resp).await.unwrap();
            serde_json::from_str::<ToolCallResult>(&resp).unwrap()
        });

        let batch = broker
            .wait_and_drain_batch(Duration::from_millis(20), Some(1))
            .await;
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].call_id, "call_sock_1");

        broker
            .complete_call(ToolCallResult {
                call_id: "call_sock_1".to_string(),
                output: "value-42".to_string(),
                is_error: false,
            })
            .await
            .unwrap();

        let res = client.await.unwrap();
        assert!(!res.is_error);
        assert_eq!(res.output, "value-42");

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
