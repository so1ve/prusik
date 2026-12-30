#![forbid(unsafe_code)]
//! Stateless Tangled 1.0 SSH gateway runner (`prusik ssh-gateway`) with
//! optional Topology B HTTP/1.1 + HTTP/2 + WebSocket reverse proxy.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use clap::Args;
use prusik_ports::{Clock, HttpClient};
use prusik_ssh::{
    HttpSshBackend, SshBackend, SshServerConfig, TrustedProxies, load_or_generate_host_key,
    serve as serve_ssh,
};
use tokio::net::TcpListener;
use url::Url;

use crate::bootstrap::{run_dual_listeners, run_until_shutdown};
use crate::cli::SshHostArgs;
use crate::http_proxy::serve_http_proxy;
use crate::{HttpLimits, ReqwestHttpClient, SystemClock};

/// Arguments for `prusik ssh-gateway`.
#[derive(Debug, Clone, Args)]
pub struct SshGatewayArgs {
    /// Address and port to bind the SSH listener on.
    #[arg(long, env = "PRUSIK_SSH_LISTEN", default_value = "0.0.0.0:2222")]
    pub ssh_listen: SocketAddr,

    #[command(flatten)]
    pub ssh_host: SshHostArgs,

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

/// Runs the stateless SSH gateway (and optional Topology B HTTP+WebSocket
/// reverse proxy) until `shutdown` resolves.
pub async fn run<F>(args: SshGatewayArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let proxies = TrustedProxies::parse_entries(&args.ssh_host.ssh_proxy_protocol_from)?;
    let host_key_source = args.ssh_host.resolve_host_key_source(None);
    let (host_key, key_source) =
        load_or_generate_host_key(&host_key_source).map_err(|err| err.to_string())?;
    if key_source == "ephemeral" {
        tracing::warn!(
            "generated ephemeral SSH host key; configure PRUSIK_SSH_HOST_KEY_PEM or PRUSIK_SSH_HOST_KEY_FILE for stable host identity"
        );
    }

    let identity_http: Arc<dyn HttpClient> =
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).map_err(|err| err.to_string())?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let backend: Arc<dyn SshBackend> = Arc::new(
        HttpSshBackend::new(
            args.upstream_url.clone(),
            args.ssh_gateway_secret.clone(),
            args.plc_url.clone(),
            identity_http,
            clock,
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

    let ssh_cfg = SshServerConfig::new(host_key).with_proxy_protocol_from(proxies);

    match http_proxy_target {
        Some((http_listener, _, http_upstream)) => {
            run_dual_listeners(
                shutdown,
                |token| async move {
                    serve_ssh(ssh_listener, backend, ssh_cfg, token)
                        .await
                        .map_err(|err| format!("SSH server exited with error: {err}"))
                },
                |token| serve_http_proxy(http_listener, http_upstream, token),
            )
            .await?;
        }
        None => {
            run_until_shutdown(shutdown, |token| async move {
                serve_ssh(ssh_listener, backend, ssh_cfg, token)
                    .await
                    .map_err(|err| format!("SSH server exited with error: {err}"))
            })
            .await?;
        }
    }

    tracing::info!("prusik ssh-gateway stopped cleanly");

    Ok(())
}
