#![forbid(unsafe_code)]
//! Unified Tangled 1.0 Knot binary (`prusik`):
//! - `prusik serve`: full Knot HTTP/WebSocket (and optional embedded SSH)
//!   server
//! - `prusik compute`: stateless compute-offload node
//! - `prusik ssh-gateway`: stateless SSH gateway (and optional Topology B
//!   HTTP/WebSocket reverse proxy)
//! - `prusik admin`: remote Knot administration CLI

use clap::{Parser, Subcommand};
use prusik::admin::AdminArgs;
use prusik::cli::{ComputeArgs, ServeArgs, run_compute, run_serve};
use prusik::ssh_gateway::SshGatewayArgs;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "prusik", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Tangled 1.0 Knot HTTP/WebSocket (and optional SSH) server.
    Serve(Box<ServeArgs>),
    /// Run a stateless compute-offload node (`/xrpc/_health` and
    /// `/_internal/compute/*`).
    Compute(Box<ComputeArgs>),
    /// Run the stateless Tangled 1.0 SSH gateway (and optional HTTP/WebSocket
    /// reverse proxy).
    SshGateway(Box<SshGatewayArgs>),
    /// Administer a running Tangled 1.0 Knot remotely over XRPC.
    Admin(AdminArgs),
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("prusik=info,prusik_ssh=info,tower_http=info"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("received SIGINT, initiating graceful shutdown");
        }
        _ = terminate => {
            tracing::info!("received SIGTERM, initiating graceful shutdown");
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => {
            init_tracing(args.log_json);
            if let Err(err) = run_serve(*args, shutdown_signal()).await {
                tracing::error!(error = %err, "prusik serve startup failed");
                std::process::exit(1);
            }
        }
        Command::Compute(args) => {
            init_tracing(args.log_json);
            if let Err(err) = run_compute(*args, shutdown_signal()).await {
                tracing::error!(error = %err, "prusik compute startup failed");
                std::process::exit(1);
            }
        }
        Command::SshGateway(args) => {
            init_tracing(args.log_json);
            if let Err(err) = prusik::ssh_gateway::run(*args, shutdown_signal()).await {
                tracing::error!(error = %err, "prusik ssh-gateway startup failed");
                std::process::exit(1);
            }
        }
        Command::Admin(args) => match prusik::admin::run(&args).await {
            Ok(output) => {
                if !output.is_empty() {
                    println!("{output}");
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn cli_definition_and_custom_argument_constraints() {
        Cli::command().debug_assert();

        // Explicit subcommand required.
        assert!(Cli::try_parse_from(["prusik"]).is_err());

        // `compute` requires `--compute-secret` and does not accept
        // `serve`-only flags.
        assert!(Cli::try_parse_from(["prusik", "compute"]).is_err());
        assert!(
            Cli::try_parse_from([
                "prusik",
                "compute",
                "--compute-secret",
                "s",
                "--hostname",
                "knot.example.com",
            ])
            .is_err()
        );

        // Conflicting `--admin-secret` and `--token` are rejected.
        assert!(
            Cli::try_parse_from([
                "prusik",
                "admin",
                "--service-url",
                "https://knot.so1ve.dev",
                "--admin-secret",
                "s3cr3t",
                "--token",
                "jwt-token",
                "create-invite-code",
            ])
            .is_err()
        );

        // Zero `--max-uses` is rejected by custom range parser.
        assert!(
            Cli::try_parse_from([
                "prusik",
                "admin",
                "--service-url",
                "https://knot.so1ve.dev",
                "--admin-secret",
                "s3cr3t",
                "create-invite-code",
                "--max-uses",
                "0",
            ])
            .is_err()
        );
    }
}
