#![forbid(unsafe_code)]
//! Tangled 1.0 SSH transport, lazy ATProto PDS public-key authentication,
//! Git Smart HTTP wire bridge, and pure SSH `git-lfs-transfer` v1 server.
//!
//! Shared identically by both embedded `prusik serve --ssh-listen`
//! ([`InProcessSshBackend`]) and standalone stateless `prusik ssh-gateway`
//! ([`HttpSshBackend`]).
//!
//! This crate is native-only and is never referenced by `prusik-wasm` or the
//! 10 portable `wasm32-unknown-unknown` crates.

mod backend;
mod command;
mod exec;
mod git_wire;
mod host_key;
mod identity;
mod lfs_transfer;
mod proxy;
mod server;

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

pub use backend::{HttpSshBackend, InProcessSshBackend, SshBackend};
pub use host_key::{HostKeyOrigin, HostKeySource, load_or_generate_host_key, write_secret_file};
pub use proxy::TrustedProxies;
use prusik_types::PackLimits;
use russh::keys::PrivateKey;
use russh::server::{Config, Server};
use russh::{MethodKind, MethodSet, Preferred, SshId, compression, kex};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::proxy::MalformedProxyHeader;
use crate::server::PrusikSshServer;

const DEFAULT_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_AUTH_REJECTION_TIME: Duration = Duration::from_millis(250);
const DEFAULT_DRAIN_GRACE: Duration = Duration::from_secs(30);
const DEFAULT_MAX_CONNECTIONS: usize = 256;
const DEFAULT_MAX_CHANNELS: usize = 32;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);
const EVENT_BUFFER_SIZE: usize = 64;

const PQ_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::MLKEM768NISTP256_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
];

/// Errors returned while initializing or running the SSH server.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("SSH host key ({origin}): {message}")]
    HostKey {
        origin: HostKeyOrigin,
        message: String,
    },
    #[error("invalid SSH backend configuration: {0}")]
    InvalidConfig(String),
    #[error("SSH server I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Runtime settings for [`serve`].
pub struct SshServerConfig {
    pub host_key: PrivateKey,
    pub proxy_protocol_from: TrustedProxies,
    pub auth_rejection_time: Duration,
    pub drain_grace: Duration,
    pub pack_limits: PackLimits,
    pub max_connections: usize,
    pub max_channels: usize,
}

impl SshServerConfig {
    pub fn new(host_key: PrivateKey) -> Self {
        Self {
            host_key,
            proxy_protocol_from: TrustedProxies::default(),
            auth_rejection_time: DEFAULT_AUTH_REJECTION_TIME,
            drain_grace: DEFAULT_DRAIN_GRACE,
            pack_limits: PackLimits::native_default(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_channels: DEFAULT_MAX_CHANNELS,
        }
    }

    pub fn with_proxy_protocol_from(mut self, proxies: TrustedProxies) -> Self {
        self.proxy_protocol_from = proxies;
        self
    }
}

fn pq_first<T: Clone + PartialEq>(pq: &[T], defaults: &[T]) -> Vec<T> {
    pq.iter()
        .chain(defaults.iter().filter(|name| !pq.contains(name)))
        .cloned()
        .collect()
}

fn build_russh_config(cfg: &SshServerConfig) -> Arc<Config> {
    let mut russh_cfg = Config::default();
    russh_cfg.server_id = SshId::Standard(Cow::Borrowed("SSH-2.0-prusik"));
    russh_cfg.keys = vec![cfg.host_key.clone()];
    russh_cfg.methods = MethodSet::from(&[MethodKind::PublicKey][..]);
    russh_cfg.inactivity_timeout = Some(DEFAULT_INACTIVITY_TIMEOUT);
    russh_cfg.keepalive_interval = Some(DEFAULT_KEEPALIVE_INTERVAL);
    russh_cfg.auth_rejection_time = cfg.auth_rejection_time;
    russh_cfg.max_channels = cfg.max_channels.max(1);
    russh_cfg.event_buffer_size = EVENT_BUFFER_SIZE;
    russh_cfg.preferred = Preferred {
        kex: Cow::Owned(pq_first(PQ_KEX, &Preferred::DEFAULT.kex)),
        compression: Cow::Borrowed(&[compression::NONE]),
        ..Preferred::DEFAULT
    };

    Arc::new(russh_cfg)
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// Serves Tangled 1.0 SSH connections on `listener` using `backend` until
/// `shutdown` is cancelled, then drains in-flight sessions up to
/// `config.drain_grace`.
pub async fn serve(
    listener: TcpListener,
    backend: impl Into<SshBackend>,
    config: SshServerConfig,
    shutdown: CancellationToken,
) -> Result<(), SshError> {
    let backend = backend.into().into_ops();
    let russh_cfg = build_russh_config(&config);
    let trusted_proxies = Arc::new(config.proxy_protocol_from);
    let conn_limit = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let drain_grace = config.drain_grace;
    let pack_limits = config.pack_limits;
    let tracker = TaskTracker::new();

    loop {
        let permit = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            res = Arc::clone(&conn_limit).acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            res = listener.accept() => res,
        };
        let (mut stream, mut peer) = match accepted {
            Ok(pair) => pair,
            Err(err) if is_transient_accept_error(&err) => continue,
            Err(err) => {
                drop(permit);
                tracing::warn!(error = %err, "SSH accept failed; backing off");
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };

        let russh_cfg = Arc::clone(&russh_cfg);
        let backend = Arc::clone(&backend);
        let trusted_proxies = Arc::clone(&trusted_proxies);
        let session_tracker = tracker.clone();
        let session_shutdown = shutdown.child_token();

        tracker.spawn(async move {
            let _permit = permit;
            let _ = stream.set_nodelay(true);
            if trusted_proxies.contains(peer.ip()) {
                let proxy_res = tokio::select! {
                    biased;
                    () = session_shutdown.cancelled() => return,
                    res = proxy::read_v1(&mut stream) => res,
                };
                match proxy_res {
                    Ok(Some(client_ip)) => peer.set_ip(client_ip),
                    Ok(None) => {}
                    Err(MalformedProxyHeader) => {
                        tracing::warn!(%peer, "dropping SSH connection with malformed PROXY v1 header");
                        return;
                    }
                }
            }
            let mut server = PrusikSshServer {
                backend,
                tracker: session_tracker,
                pack_limits,
                shutdown: session_shutdown.clone(),
            };
            let handler = server.new_client(Some(peer));
            let started = tokio::select! {
                biased;
                () = session_shutdown.cancelled() => return,
                res = russh::server::start_stream(russh_cfg, stream, handler) => res,
            };
            if let Ok((_handle, session_fut)) = started {
                tokio::select! {
                    biased;
                    () = session_shutdown.cancelled() => {}
                    _ = session_fut => {}
                }
            }
            session_shutdown.cancel();
        });
    }

    drop(listener);
    tracker.close();
    let _ = tokio::time::timeout(drain_grace, tracker.wait()).await;

    Ok(())
}
