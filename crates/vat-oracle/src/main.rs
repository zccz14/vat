use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    vat_core::oracle_client::run_oracle_cli(std::env::args().skip(1)).await
}
