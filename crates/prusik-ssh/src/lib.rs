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

pub mod backend;
pub mod command;
pub mod exec;
pub mod git_wire;
pub mod host_key;
pub mod identity;
pub mod lfs_transfer;
pub mod proxy;
mod server;

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

pub use backend::{
    BackendHttpBody, BackendHttpRequest, BackendHttpResponse, ExternalHttpRequest, HttpSshBackend,
    InProcessSshBackend, SshBackend, SshBackendError,
};
pub use command::{RepoPathTarget, SshCommand, TransferOp, parse_exec_command, parse_repo_path};
pub use git_wire::{
    PackFeedStatus, PackStreamFramer, WireBridgeError, strip_http_service_preamble,
};
pub use host_key::{HostKeySource, generate_ed25519_key, load_or_generate_host_key};
pub use identity::{
    AtprotoHttpClient, Credential, DEFAULT_SSH_KEY_CACHE_TTL_SECS, IdentityKeyResolver, OwnerClaim,
    SystemClock, key_matches_any,
};
pub use proxy::{MalformedProxyHeader, TrustedProxies, parse_v1 as parse_proxy_v1};
use russh::keys::PrivateKey;
use russh::server::{Config, Server as _};
use russh::{MethodKind, MethodSet, Preferred, SshId, compression, kex};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::task::TaskTracker;

use crate::server::PrusikSshServer;

/// Default SSH inactivity timeout (120 seconds, matching `knot2`).
pub const DEFAULT_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(120);

/// Default SSH keepalive interval (30 seconds, matching `knot2`).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default constant-time SSH authentication rejection delay (250 ms, matching
/// `knot2`).
pub const DEFAULT_AUTH_REJECTION_TIME: Duration = Duration::from_millis(250);

/// Default graceful drain grace window on shutdown.
pub const DEFAULT_DRAIN_GRACE: Duration = Duration::from_secs(30);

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
    #[error("SSH host key {path}: {message}")]
    HostKey { path: String, message: String },
    #[error("SSH server I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Runtime settings for [`serve`].
pub struct SshServerConfig {
    pub host_key: PrivateKey,
    pub proxy_protocol_from: TrustedProxies,
    pub inactivity_timeout: Duration,
    pub keepalive_interval: Duration,
    pub auth_rejection_time: Duration,
    pub drain_grace: Duration,
}

impl SshServerConfig {
    pub fn new(host_key: PrivateKey) -> Self {
        Self {
            host_key,
            proxy_protocol_from: TrustedProxies::default(),
            inactivity_timeout: DEFAULT_INACTIVITY_TIMEOUT,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            auth_rejection_time: DEFAULT_AUTH_REJECTION_TIME,
            drain_grace: DEFAULT_DRAIN_GRACE,
        }
    }

    pub fn with_proxy_protocol_from(mut self, proxies: TrustedProxies) -> Self {
        self.proxy_protocol_from = proxies;
        self
    }

    pub fn with_auth_rejection_time(mut self, delay: Duration) -> Self {
        self.auth_rejection_time = delay;
        self
    }

    pub fn with_drain_grace(mut self, grace: Duration) -> Self {
        self.drain_grace = grace;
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
    russh_cfg.inactivity_timeout = Some(cfg.inactivity_timeout);
    russh_cfg.keepalive_interval = Some(cfg.keepalive_interval);
    russh_cfg.auth_rejection_time = cfg.auth_rejection_time;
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

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

/// Serves Tangled 1.0 SSH connections on `listener` using `backend` until
/// `shutdown_rx` transitions to `true`, then drains in-flight sessions up to
/// `config.drain_grace`.
pub async fn serve(
    listener: TcpListener,
    backend: Arc<dyn SshBackend>,
    config: SshServerConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), SshError> {
    let russh_cfg = build_russh_config(&config);
    let trusted_proxies = Arc::new(config.proxy_protocol_from);
    let drain_grace = config.drain_grace;
    let tracker = TaskTracker::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            res = listener.accept() => res,
        };
        let (mut stream, mut peer) = match accepted {
            Ok(pair) => pair,
            Err(err) if is_transient_accept_error(&err) => continue,
            Err(err) => {
                tracing::warn!(error = %err, "SSH accept failed; backing off");
                tokio::select! {
                    () = wait_for_shutdown(&mut shutdown_rx) => break,
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };

        let russh_cfg = Arc::clone(&russh_cfg);
        let backend = Arc::clone(&backend);
        let trusted_proxies = Arc::clone(&trusted_proxies);
        let session_tracker = tracker.clone();

        tracker.spawn(async move {
            let _ = stream.set_nodelay(true);
            if trusted_proxies.contains(peer.ip()) {
                match proxy::read_v1(&mut stream).await {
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
            };
            let handler = server.new_client(Some(peer));
            if let Ok(session) = russh::server::run_stream(russh_cfg, stream, handler).await {
                let _ = session.await;
            }
        });
    }

    drop(listener);
    tracker.close();
    let _ = tokio::time::timeout(drain_grace, tracker.wait()).await;
    Ok(())
}
