#![forbid(unsafe_code)]
//! Stateless Tangled 1.0 SSH gateway runner (`prusik ssh-gateway`) with
//! optional HTTP/1.1 + HTTP/2 + WebSocket reverse proxy.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use clap::Args;
use prusik_atproto::DEFAULT_PLC_DIRECTORY;
use prusik_ports::{Clock, HttpClient};
use prusik_ssh::{HttpSshBackend, serve as serve_ssh};
use url::Url;

use crate::bootstrap::{bind_tcp, prepare_ssh_listener, run_dual_listeners, run_until_shutdown};
use crate::cli::SshHostArgs;
use crate::http_proxy::serve_http_proxy;
use crate::http_util::validate_http_base_url;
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

    /// PLC directory base URL used for ATProto DID/handle identity resolution
    /// (use "local" for offline / air-gapped testing).
    #[arg(long, env = "PRUSIK_PLC_URL", default_value = "https://plc.directory")]
    pub plc_url: String,

    /// Optional address and port for the HTTP+WebSocket reverse proxy (e.g.
    /// `0.0.0.0:8080`).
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

fn resolve_plc_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("offline") {
        return Url::parse(DEFAULT_PLC_DIRECTORY)
            .map_err(|err| format!("invalid default PLC directory URL: {err}"));
    }
    let url = Url::parse(trimmed).map_err(|err| format!("invalid --plc-url {raw:?}: {err}"))?;
    validate_http_base_url(&url, "--plc-url")?;

    Ok(url)
}

/// Runs the stateless SSH gateway (and optional HTTP+WebSocket reverse proxy)
/// until `shutdown` resolves.
pub async fn run<F>(args: SshGatewayArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let plc_url = resolve_plc_url(&args.plc_url)?;
    let (ssh_listener, ssh_addr, key_source, ssh_cfg) =
        prepare_ssh_listener(args.ssh_listen, &args.ssh_host, None).await?;
    let proxy_protocol_enabled = !ssh_cfg.proxy_protocol_from.is_empty();

    let identity_http: Arc<dyn HttpClient> =
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).map_err(|err| err.to_string())?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let backend = HttpSshBackend::new(
        args.upstream_url.clone(),
        args.ssh_gateway_secret.clone(),
        plc_url,
        identity_http,
        clock,
    )
    .map_err(|err| err.to_string())?;

    let http_proxy_target = match args.http_proxy_listen {
        Some(listen_addr) => {
            let upstream = args
                .http_proxy_upstream
                .clone()
                .unwrap_or_else(|| args.upstream_url.clone());
            let (listener, bound) = bind_tcp(listen_addr, "HTTP proxy").await?;
            Some((listener, bound, upstream))
        }
        None => None,
    };

    tracing::info!(
        ssh_listen = %ssh_addr,
        key_source = %key_source,
        upstream_url = %args.upstream_url,
        plc_url = %args.plc_url,
        proxy_protocol_enabled,
        http_proxy_listen = ?http_proxy_target.as_ref().map(|(_, addr, _)| *addr),
        "prusik ssh-gateway listening"
    );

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_plc_url_accepts_local_and_http_urls_and_rejects_invalid() {
        assert_eq!(
            resolve_plc_url("local").unwrap().as_str(),
            "https://plc.directory/"
        );
        assert_eq!(
            resolve_plc_url("OFFLINE").unwrap().as_str(),
            "https://plc.directory/"
        );
        assert_eq!(
            resolve_plc_url("https://plc.example.test")
                .unwrap()
                .as_str(),
            "https://plc.example.test/"
        );
        assert!(resolve_plc_url("ftp://plc.example.test").is_err());
        assert!(resolve_plc_url("not-a-url").is_err());
    }
}
