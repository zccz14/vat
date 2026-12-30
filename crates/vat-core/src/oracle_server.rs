use std::path::{Path, PathBuf};

use crate::safe_fs;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader,
};

const MAX_ORACLE_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ORACLE_CONCURRENT_CONNS: usize = 64;
use std::sync::Arc;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, oneshot};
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

        if let Some(parent) = socket_path.parent() {
            safe_fs::set_mode_0700(parent);
        }
        let listener = UnixListener::bind(&socket_path)?;
        safe_fs::set_mode_0600(&socket_path);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let conn_limit = Arc::new(Semaphore::new(MAX_ORACLE_CONCURRENT_CONNS));
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let broker = broker.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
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
    let mut buf_reader = BufReader::new(reader);
    let line = match read_oracle_line_bounded(&mut buf_reader, MAX_ORACLE_LINE_BYTES).await {
        Ok(Some(l)) => l,
        Ok(None) => return,
        Err(err) => {
            let err_res = ToolCallResult {
                call_id: "invalid".to_string(),
                output: format!("oracle request rejected: {err}"),
                is_error: true,
            };
            if let Ok(mut encoded) = serde_json::to_string(&err_res) {
                encoded.push('\n');
                let _ = writer.write_all(encoded.as_bytes()).await;
            }
            return;
        }
    };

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

async fn read_oracle_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<Option<String>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "oracle request line exceeds maximum length",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let avail = buf.len();
        if out.len() + avail > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oracle request line exceeds maximum length",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(avail);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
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
