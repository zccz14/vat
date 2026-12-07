use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use vat_core::oracle::{ToolCallRequest, ToolCallResult};

struct CliArgs {
    socket: PathBuf,
    tool: String,
    arguments: serde_json::Value,
}

fn parse_args<I: IntoIterator<Item = String>>(iter: I) -> Result<CliArgs, String> {
    let mut socket = PathBuf::from("/run/vat/oracle.sock");
    let mut tool: Option<String> = None;
    let mut args_raw = "{}".to_string();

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
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let tool = tool.ok_or("missing required --tool <name>")?;
    let arguments: serde_json::Value =
        serde_json::from_str(&args_raw).map_err(|e| format!("invalid JSON for --args: {e}"))?;
    Ok(CliArgs {
        socket,
        tool,
        arguments,
    })
}

async fn call_oracle(socket: &PathBuf, req: &ToolCallRequest) -> Result<ToolCallResult, String> {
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "vat-oracle: {msg}");
            return ExitCode::from(2);
        }
    };

    let req = ToolCallRequest::new(cli.tool, cli.arguments);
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

    #[tokio::test]
    async fn blocks_on_unix_socket_until_host_replies() {
        let dir = std::env::temp_dir().join(format!("vat-oracle-test-{}", std::process::id()));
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
