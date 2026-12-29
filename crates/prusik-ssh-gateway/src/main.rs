#![forbid(unsafe_code)]
//! Stateless Tangled 1.0 SSH gateway binary (`prusik-ssh-gateway`) with
//! optional Topology B HTTP/1.1 + HTTP/2 + WebSocket reverse proxy.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use prusik_ssh::{
    HostKeySource, HttpSshBackend, SshBackend, SshServerConfig, TrustedProxies,
    load_or_generate_host_key, serve as serve_ssh,
};
use prusik_ssh_gateway::http_proxy::serve_http_proxy;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use url::Url;

#[derive(Debug, Parser)]
#[command(
    name = "prusik-ssh-gateway",
    version,
    about = "Stateless Tangled 1.0 SSH gateway and optional HTTP/WebSocket reverse proxy"
)]
struct Cli {
    /// Address and port to bind the SSH listener on.
    #[arg(long, env = "PRUSIK_SSH_LISTEN", default_value = "0.0.0.0:2222")]
    ssh_listen: SocketAddr,

    /// OpenSSH/PEM-encoded SSH host private key string.
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_PEM", hide_env_values = true)]
    ssh_host_key_pem: Option<String>,

    /// Path to an SSH host private key file (auto-generates a `0600` Ed25519
    /// key if missing).
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_FILE")]
    ssh_host_key_file: Option<PathBuf>,

    /// Upstream Knot base URL (e.g.
    /// `https://prusik-edge-containers.<subdomain>.workers.dev` or
    /// `https://knot.example.com`).
    #[arg(long, env = "PRUSIK_UPSTREAM_URL")]
    upstream_url: Url,

    /// Shared HMAC-SHA256 secret signing `Authorization: PrusikSsh ...`
    /// internal requests to `--upstream-url`.
    #[arg(long, env = "PRUSIK_SSH_GATEWAY_SECRET", hide_env_values = true)]
    ssh_gateway_secret: String,

    /// PLC directory base URL used for ATProto DID/handle identity resolution.
    #[arg(long, env = "PRUSIK_PLC_URL", default_value = "https://plc.directory")]
    plc_url: Url,

    /// Comma-separated list of trusted proxy IPs/CIDRs permitted to send PROXY
    /// protocol v1 headers on SSH connections.
    #[arg(long, env = "PRUSIK_SSH_PROXY_PROTOCOL_FROM", value_delimiter = ',')]
    ssh_proxy_protocol_from: Vec<String>,

    /// Optional address and port for the Topology B HTTP+WebSocket reverse
    /// proxy (e.g. `0.0.0.0:8080`).
    #[arg(long, env = "PRUSIK_HTTP_PROXY_LISTEN")]
    http_proxy_listen: Option<SocketAddr>,

    /// Optional upstream base URL for the HTTP+WebSocket reverse proxy
    /// (defaults to `--upstream-url` when `--http-proxy-listen` is set).
    #[arg(long, env = "PRUSIK_HTTP_PROXY_UPSTREAM")]
    http_proxy_upstream: Option<Url>,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    log_json: bool,
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new("prusik_ssh_gateway=info,prusik_ssh=info,tower_http=info")
    });
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn resolve_host_key_source(cli: &Cli) -> HostKeySource {
    if let Some(pem) = cli
        .ssh_host_key_pem
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        return HostKeySource::Pem(pem.to_owned());
    }
    if let Some(path) = &cli.ssh_host_key_file {
        return HostKeySource::File(path.clone());
    }
    HostKeySource::Ephemeral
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

async fn run(cli: Cli) -> Result<(), String> {
    let proxies = TrustedProxies::parse_entries(&cli.ssh_proxy_protocol_from)?;
    let host_key_source = resolve_host_key_source(&cli);
    let (host_key, key_source) =
        load_or_generate_host_key(&host_key_source).map_err(|err| err.to_string())?;
    if key_source == "ephemeral" {
        tracing::warn!(
            "generated ephemeral SSH host key; configure PRUSIK_SSH_HOST_KEY_PEM or PRUSIK_SSH_HOST_KEY_FILE for stable host identity"
        );
    }

    let backend: Arc<dyn SshBackend> = Arc::new(
        HttpSshBackend::new(
            cli.upstream_url.clone(),
            cli.ssh_gateway_secret.clone(),
            cli.plc_url.clone(),
        )
        .map_err(|err| err.to_string())?,
    );

    let ssh_listener = TcpListener::bind(cli.ssh_listen)
        .await
        .map_err(|err| format!("failed to bind SSH listener {}: {err}", cli.ssh_listen))?;
    let ssh_addr = ssh_listener
        .local_addr()
        .map_err(|err| format!("failed to inspect SSH bind addr: {err}"))?;

    let http_proxy_target = match cli.http_proxy_listen {
        Some(listen_addr) => {
            let upstream = cli
                .http_proxy_upstream
                .clone()
                .unwrap_or_else(|| cli.upstream_url.clone());
            let listener = TcpListener::bind(listen_addr)
                .await
                .map_err(|err| format!("failed to bind HTTP proxy {listen_addr}: {err}"))?;
            let bound = listener
                .local_addr()
                .map_err(|err| format!("failed to inspect HTTP proxy bind addr: {err}"))?;
            Some((listener, bound, upstream))
        }
        None => None,
    };

    tracing::info!(
        ssh_listen = %ssh_addr,
        key_source = %key_source,
        upstream_url = %cli.upstream_url,
        plc_url = %cli.plc_url,
        proxy_protocol_enabled = !proxies.is_empty(),
        http_proxy_listen = ?http_proxy_target.as_ref().map(|(_, addr, _)| *addr),
        "prusik-ssh-gateway listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let ssh_cfg = SshServerConfig::new(host_key).with_proxy_protocol_from(proxies);

    let res = match http_proxy_target {
        Some((http_listener, _, http_upstream)) => {
            let ssh_shutdown = shutdown_rx.clone();
            let http_shutdown = shutdown_rx;
            let ssh_tx = shutdown_tx.clone();
            let http_tx = shutdown_tx;

            let ssh_fut = async move {
                let r = serve_ssh(ssh_listener, backend, ssh_cfg, ssh_shutdown)
                    .await
                    .map_err(|err| format!("SSH server exited with error: {err}"));
                let _ = ssh_tx.send(true);
                r
            };
            let http_fut = async move {
                let r = serve_http_proxy(http_listener, http_upstream, http_shutdown).await;
                let _ = http_tx.send(true);
                r
            };
            let (ssh_res, http_res) = tokio::join!(ssh_fut, http_fut);
            ssh_res.and(http_res)
        }
        None => serve_ssh(ssh_listener, backend, ssh_cfg, shutdown_rx)
            .await
            .map_err(|err| format!("SSH server exited with error: {err}")),
    };

    signal_task.abort();
    res?;
    tracing::info!("prusik-ssh-gateway stopped cleanly");
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing(cli.log_json);
    if let Err(err) = run(cli).await {
        tracing::error!(error = %err, "prusik-ssh-gateway startup failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_topology_a_and_topology_b_flags() {
        let topo_a = Cli::parse_from([
            "prusik-ssh-gateway",
            "--upstream-url",
            "https://knot.so1ve.dev",
            "--ssh-gateway-secret",
            "secret-hmac",
        ]);
        assert_eq!(topo_a.ssh_listen.to_string(), "0.0.0.0:2222");
        assert_eq!(topo_a.upstream_url.as_str(), "https://knot.so1ve.dev/");
        assert_eq!(topo_a.plc_url.as_str(), "https://plc.directory/");
        assert!(topo_a.http_proxy_listen.is_none());
        assert!(topo_a.http_proxy_upstream.is_none());
        assert!(!topo_a.log_json);
        assert!(matches!(
            resolve_host_key_source(&topo_a),
            HostKeySource::Ephemeral
        ));

        let topo_b = Cli::parse_from([
            "prusik-ssh-gateway",
            "--ssh-listen",
            "0.0.0.0:2200",
            "--ssh-host-key-file",
            "/data/host_ed25519",
            "--upstream-url",
            "https://prusik-edge.sub.workers.dev",
            "--ssh-gateway-secret",
            "secret-hmac",
            "--plc-url",
            "https://plc.example.com",
            "--ssh-proxy-protocol-from",
            "172.16.0.0/12,fdaa::/16",
            "--http-proxy-listen",
            "0.0.0.0:8080",
            "--http-proxy-upstream",
            "https://origin.knot.so1ve.dev",
            "--log-json",
        ]);
        assert_eq!(topo_b.ssh_listen.to_string(), "0.0.0.0:2200");
        assert_eq!(
            topo_b.http_proxy_listen.unwrap().to_string(),
            "0.0.0.0:8080"
        );
        assert_eq!(
            topo_b.http_proxy_upstream.as_ref().unwrap().as_str(),
            "https://origin.knot.so1ve.dev/"
        );
        assert_eq!(
            topo_b.ssh_proxy_protocol_from,
            vec!["172.16.0.0/12", "fdaa::/16"]
        );
        assert!(topo_b.log_json);
        assert!(matches!(
            resolve_host_key_source(&topo_b),
            HostKeySource::File(_)
        ));
    }
}
