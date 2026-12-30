#![forbid(unsafe_code)]
//! Stateless Tangled 1.0 SSH gateway runner (`prusik ssh-gateway`) with
//! optional Topology B HTTP/1.1 + HTTP/2 + WebSocket reverse proxy.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Args;
use prusik_ssh::{
    HostKeySource, HttpSshBackend, SshBackend, SshServerConfig, TrustedProxies,
    load_or_generate_host_key, serve as serve_ssh,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

use crate::http_proxy::serve_http_proxy;

/// Arguments for `prusik ssh-gateway`.
#[derive(Debug, Clone, Args)]
pub struct SshGatewayArgs {
    /// Address and port to bind the SSH listener on.
    #[arg(long, env = "PRUSIK_SSH_LISTEN", default_value = "0.0.0.0:2222")]
    pub ssh_listen: SocketAddr,

    /// OpenSSH/PEM-encoded SSH host private key string.
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_PEM", hide_env_values = true)]
    pub ssh_host_key_pem: Option<String>,

    /// Path to an SSH host private key file (auto-generates a `0600` Ed25519
    /// key if missing).
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_FILE")]
    pub ssh_host_key_file: Option<PathBuf>,

    /// Upstream Knot base URL (e.g.
    /// `https://prusik-knot.<subdomain>.workers.dev` or
    /// `https://knot.example.com`).
    #[arg(long, env = "PRUSIK_UPSTREAM_URL")]
    pub upstream_url: Url,

    /// Shared HMAC-SHA256 secret signing `Authorization: PrusikSsh ...`
    /// internal requests to `--upstream-url`.
    #[arg(long, env = "PRUSIK_SSH_GATEWAY_SECRET", hide_env_values = true)]
    pub ssh_gateway_secret: String,

    /// PLC directory base URL used for ATProto DID/handle identity resolution.
    #[arg(long, env = "PRUSIK_PLC_URL", default_value = "https://plc.directory")]
    pub plc_url: Url,

    /// Comma-separated list of trusted proxy IPs/CIDRs permitted to send PROXY
    /// protocol v1 headers on SSH connections.
    #[arg(long, env = "PRUSIK_SSH_PROXY_PROTOCOL_FROM", value_delimiter = ',')]
    pub ssh_proxy_protocol_from: Vec<String>,

    /// Optional address and port for the Topology B HTTP+WebSocket reverse
    /// proxy (e.g. `0.0.0.0:8080`).
    #[arg(long, env = "PRUSIK_HTTP_PROXY_LISTEN")]
    pub http_proxy_listen: Option<SocketAddr>,

    /// Optional upstream base URL for the HTTP+WebSocket reverse proxy
    /// (defaults to `--upstream-url` when `--http-proxy-listen` is set).
    #[arg(long, env = "PRUSIK_HTTP_PROXY_UPSTREAM")]
    pub http_proxy_upstream: Option<Url>,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    pub log_json: bool,
}

/// Resolves the SSH host key source for `prusik ssh-gateway` (`PEM` > `File` >
/// `Ephemeral`).
pub fn resolve_host_key_source(args: &SshGatewayArgs) -> HostKeySource {
    if let Some(pem) = args
        .ssh_host_key_pem
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        return HostKeySource::Pem(pem.to_owned());
    }
    if let Some(path) = &args.ssh_host_key_file {
        return HostKeySource::File(path.clone());
    }
    HostKeySource::Ephemeral
}

/// Runs the stateless SSH gateway (and optional Topology B HTTP+WebSocket
/// reverse proxy) until `shutdown` resolves.
pub async fn run<F>(args: SshGatewayArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let proxies = TrustedProxies::parse_entries(&args.ssh_proxy_protocol_from)?;
    let host_key_source = resolve_host_key_source(&args);
    let (host_key, key_source) =
        load_or_generate_host_key(&host_key_source).map_err(|err| err.to_string())?;
    if key_source == "ephemeral" {
        tracing::warn!(
            "generated ephemeral SSH host key; configure PRUSIK_SSH_HOST_KEY_PEM or PRUSIK_SSH_HOST_KEY_FILE for stable host identity"
        );
    }

    let backend: Arc<dyn SshBackend> = Arc::new(
        HttpSshBackend::new(
            args.upstream_url.clone(),
            args.ssh_gateway_secret.clone(),
            args.plc_url.clone(),
        )
        .map_err(|err| err.to_string())?,
    );

    let ssh_listener = TcpListener::bind(args.ssh_listen)
        .await
        .map_err(|err| format!("failed to bind SSH listener {}: {err}", args.ssh_listen))?;
    let ssh_addr = ssh_listener
        .local_addr()
        .map_err(|err| format!("failed to inspect SSH bind addr: {err}"))?;

    let http_proxy_target = match args.http_proxy_listen {
        Some(listen_addr) => {
            let upstream = args
                .http_proxy_upstream
                .clone()
                .unwrap_or_else(|| args.upstream_url.clone());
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
        upstream_url = %args.upstream_url,
        plc_url = %args.plc_url,
        proxy_protocol_enabled = !proxies.is_empty(),
        http_proxy_listen = ?http_proxy_target.as_ref().map(|(_, addr, _)| *addr),
        "prusik ssh-gateway listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        shutdown.await;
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
    tracing::info!("prusik ssh-gateway stopped cleanly");
    Ok(())
}
