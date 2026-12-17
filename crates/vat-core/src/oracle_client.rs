use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

use crate::oracle::{ToolCallRequest, ToolCallResult};

#[derive(Debug, Clone, PartialEq)]
pub struct OracleCliArgs {
    pub socket: PathBuf,
    pub tool: String,
    pub arguments: serde_json::Value,
    pub call_id: Option<String>,
}

pub fn parse_oracle_args<I: IntoIterator<Item = String>>(
    iter: I,
    env_socket: Option<String>,
) -> Result<OracleCliArgs, String> {
    let mut socket = env_socket
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/agent-bridge.sock"));
    let mut tool: Option<String> = None;
    let mut args_raw = "{}".to_string();
    let mut call_id: Option<String> = None;

    let mut it = iter.into_iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--socket" => {
                let v = it.next().ok_or("--socket requires a path")?;
                socket = PathBuf::from(v);
            }
            "--tool" => {
                tool = Some(it.next().ok_or("--tool requires a tool name")?);
            }
            "--args" => {
                args_raw = it.next().ok_or("--args requires a JSON string")?;
            }
            "--call-id" => {
                call_id = Some(it.next().ok_or("--call-id requires an id")?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let tool = tool.ok_or("missing required --tool <name>")?;
    let arguments: serde_json::Value =
        serde_json::from_str(&args_raw).map_err(|e| format!("invalid JSON for --args: {e}"))?;
    Ok(OracleCliArgs {
        socket,
        tool,
        arguments,
        call_id,
    })
}

pub async fn call_oracle(socket: &Path, req: &ToolCallRequest) -> Result<ToolCallResult, String> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| format!("connect oracle socket {}: {e}", socket.display()))?;
    let (reader, mut writer) = stream.into_split();

    let mut line = serde_json::to_string(req).map_err(|e| format!("encode request: {e}"))?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write oracle request: {e}"))?;
    writer
        .shutdown()
        .await
        .map_err(|e| format!("shutdown oracle write half: {e}"))?;

    let mut buf = String::new();
    let mut lines = BufReader::new(reader);
    let n = lines
        .read_line(&mut buf)
        .await
        .map_err(|e| format!("read oracle result: {e}"))?;
    if n == 0 {
        return Err("host closed oracle socket before returning a result".to_string());
    }
    serde_json::from_str(&buf).map_err(|e| format!("decode oracle result: {e}"))
}

pub async fn run_oracle_cli<I: IntoIterator<Item = String>>(args: I) -> ExitCode {
    let env_socket = std::env::var("VAT_ORACLE_SOCKET").ok();
    let cli = match parse_oracle_args(args, env_socket) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "vat-oracle: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut req = ToolCallRequest::new(cli.tool, cli.arguments);
    if let Some(id) = cli.call_id {
        req.call_id = id;
    }

    match call_oracle(&cli.socket, &req).await {
        Ok(res) => {
            if res.is_error {
                let _ = writeln!(std::io::stderr(), "{}", res.output);
                ExitCode::from(1)
            } else {
                let _ = write!(std::io::stdout(), "{}", res.output);
                ExitCode::SUCCESS
            }
        }
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "vat-oracle: {msg}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::net::UnixListener;

    use super::*;

    #[test]
    fn parses_env_socket_and_cli_override() {
        let from_env = parse_oracle_args(
            ["--tool", "search", "--args", "{\"q\":\"vat\"}"]
                .into_iter()
                .map(String::from),
            Some("/tmp/env.sock".to_string()),
        )
        .unwrap();
        assert_eq!(from_env.socket, PathBuf::from("/tmp/env.sock"));

        let from_cli = parse_oracle_args(
            ["--socket", "/tmp/cli.sock", "--tool", "search"]
                .into_iter()
                .map(String::from),
            Some("/tmp/env.sock".to_string()),
        )
        .unwrap();
        assert_eq!(from_cli.socket, PathBuf::from("/tmp/cli.sock"));
        let default_args =
            parse_oracle_args(["--tool", "search"].into_iter().map(String::from), None).unwrap();
        assert_eq!(default_args.socket, PathBuf::from("/run/agent-bridge.sock"));
    }

    #[tokio::test]
    async fn blocks_on_unix_socket_until_host_replies() {
        let dir = std::env::temp_dir().join(format!(
            "vat-oracle-client-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("oracle.sock");
        let _ = std::fs::remove_file(&sock);

        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).await.unwrap();
            let req: ToolCallRequest = serde_json::from_str(&line).unwrap();
            let res = ToolCallResult {
                call_id: req.call_id,
                output: format!("echo:{}:{}", req.tool, req.arguments["q"]),
                is_error: false,
            };
            let mut out = serde_json::to_string(&res).unwrap();
            out.push('\n');
            writer.write_all(out.as_bytes()).await.unwrap();
        });

        let req = ToolCallRequest::new("search", json!({"q": "vat"}));
        let res = call_oracle(&sock, &req).await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(!res.is_error);
        assert_eq!(res.call_id, req.call_id);
        assert_eq!(res.output, "echo:search:\"vat\"");
    }
}
