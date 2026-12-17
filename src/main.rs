//! Standalone ConnectRPC binary for `suyori-plugin-source-http`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;

use suyori_plugin_source_http::{HttpSourceConfig, HttpSourcePlugin, build_server_from_plugin};

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8081";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "suyori-plugin-source-http exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let raw_addr =
        std::env::var("SUYORI_LISTEN_ADDR").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_owned());
    let addr: SocketAddr = raw_addr
        .parse()
        .map_err(|err| format!("invalid SUYORI_LISTEN_ADDR `{raw_addr}`: {err}"))?;

    let config = HttpSourceConfig::from_env().map_err(|err| err.to_string())?;
    let plugin = HttpSourcePlugin::try_new(config).map_err(|err| err.to_string())?;

    build_server_from_plugin(plugin)
        .bind(addr)
        .await
        .map_err(|err| err.to_string())?
        .serve_until_signal()
        .await
        .map_err(|err| err.to_string())
}
