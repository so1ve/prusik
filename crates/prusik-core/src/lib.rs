#![forbid(unsafe_code)]
//! Cloud-agnostic Tangled 1.0 Knot service orchestrator.
//!
//! Wires `prusik-atproto`, `prusik-git`, `prusik-reads`, integrated social
//! record validation ([`social`]), and built-in Git LFS support behind a single
//! framework-agnostic HTTP entrypoint ([`KnotService::handle_http`]), shared
//! compute executors ([`domain::compute`]), unified per-repo maintenance
//! ([`domain::maintenance`]), firehose replay helpers ([`store::firehose`]),
//! and thin transport entrypoints ([`transport`]).
//!
//! Contains zero runtime/server dependencies (`axum`, `tokio`, `worker`) and
//! compiles cleanly on both native multi-threaded targets (`Send + Sync`) and
//! `wasm32-unknown-unknown`.

mod access;
mod config;
pub mod domain;
mod http_types;
pub mod social;
pub mod store;
pub mod transport;

use std::sync::Arc;

pub use config::{
    DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, KnotConfig, KnotSettings, RuntimeProfile,
    resolve_plc_directory_url,
};
pub use domain::maintenance::{
    MaintenanceTickOutcome, flush_repo_outbox, run_repo_maintenance_tick,
};
pub use http_types::{
    ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, CoreResult, GitPackStreamFraming,
    GitPackStreamSpec, apply_git_no_cache_headers, finalize_response,
};
use prusik_atproto::IdentityCache;
use prusik_git::PackObjectReader;
use prusik_ports::{
    Clock, Entropy, FirehoseHub, GitMetaReader, GitObjectReader, HostedRepo, HttpClient,
    ObjectStore, RegistryStore, RepoMetaStore, Signer,
};
use prusik_protocol::xrpc::{XrpcAuth, XrpcClient, XrpcError};
use prusik_reads::{GitReadEngine, SignatureVerifier};
use prusik_types::{AccountDid, KnotId, RepoDid, Tid, TidClock, UnixSeconds, WireError};
pub use transport::transfer::frame_git_pack_stream;
use url::Url;

/// Default maximum archive size in bytes for native server / compute
/// execution.
pub const NATIVE_MAX_ARCHIVE_BYTES: u64 =
    prusik_reads::ReadBudgets::native_default().max_archive_bytes;

/// Shared port handles wired into a [`KnotService`].
#[derive(Clone)]
pub struct KnotPorts {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub firehose: Arc<dyn FirehoseHub>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub signer: Arc<dyn Signer>,
}

/// Complete, cloud-agnostic Tangled 1.0 Knot service orchestrator.
pub struct KnotService {
    pub config: KnotConfig,
    pub knot_id: KnotId,
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub firehose: Arc<dyn FirehoseHub>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub signer: Arc<dyn Signer>,
    pub identities: Arc<IdentityCache>,
    pub(crate) signing_keys: Arc<domain::signature::SigningKeyCache>,
    pub(crate) tid_clock: TidClock,
}

impl KnotService {
    /// Constructs a new [`KnotService`] from configuration and shared port
    /// handles.
    pub fn new(config: KnotConfig, ports: KnotPorts) -> CoreResult<Self> {
        let knot_id = KnotId::from_hostname(&config.hostname)?;
        let plc_url = config.plc_directory_url();
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let identities = Arc::new(IdentityCache::new(plc_url, Arc::clone(&ports.clock)));

        let mut clock_seed = [0u8; 2];
        ports.entropy.fill_bytes(&mut clock_seed)?;
        let tid_clock = TidClock::new(u16::from_le_bytes(clock_seed));

        Ok(Self {
            config,
            knot_id,
            objects: ports.objects,
            meta: ports.meta,
            registry: ports.registry,
            firehose: ports.firehose,
            http: ports.http,
            clock: ports.clock,
            entropy: ports.entropy,
            signer: ports.signer,
            identities,
            signing_keys: Arc::new(domain::signature::SigningKeyCache::new()),
            tid_clock,
        })
    }

    /// Replaces the service's [`IdentityCache`] (e.g., to reuse a warm
    /// isolate-level DID/handle cache across requests in Cloudflare Workers).
    pub fn with_identity_cache(mut self, identities: Arc<IdentityCache>) -> Self {
        self.identities = identities;
        self
    }

    /// Main framework-agnostic HTTP router handling all Tangled 1.0 endpoints,
    /// global CORS headers, `OPTIONS /xrpc/*` preflight, and
    /// `Cache-Control: no-store` on authenticated responses.
    pub async fn handle_http(&self, req: CoreRequest) -> CoreResponse {
        transport::handle_http(self, req).await
    }

    /// Executes a Git Smart HTTP or Git LFS transfer request on behalf of an
    /// already-authenticated in-process SSH session (`prusik-ssh`).
    ///
    /// Strictly scopes dispatch to Git/LFS transfer routes (never XRPC) and
    /// applies the exact same member read / push ACLs, private 404 masking,
    /// storage quotas, and Firehose delivery as HTTP `PrusikSsh` requests
    /// without requiring `ssh_gateway_secret` to be configured.
    pub async fn handle_ssh_transfer(
        &self,
        actor: Option<&AccountDid>,
        req: CoreRequest,
    ) -> CoreResponse {
        transport::handle_ssh_transfer(self, actor, req).await
    }

    /// Notifies configured ATProto relay crawlers best-effort via
    /// `com.atproto.sync.requestCrawl`.
    pub async fn notify_crawlers(&self) {
        store::commit::notify_crawlers_best_effort(self).await;
    }

    /// Constructs a portable [`XrpcClient`] bound to this knot's [`HttpClient`]
    /// and targeting `base_url`.
    pub fn xrpc(&self, base_url: Url) -> Result<XrpcClient<'_>, XrpcError> {
        XrpcClient::new(self.http.as_ref(), base_url)
    }

    /// Parses `raw_url` and constructs an [`XrpcClient`], logging a warning and
    /// returning `None` on malformed URLs.
    pub(crate) fn xrpc_from_str(&self, raw_url: &str, context: &str) -> Option<XrpcClient<'_>> {
        let base_url = match Url::parse(raw_url) {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(
                    context,
                    url = %raw_url,
                    error = %err,
                    "ignoring invalid outbound XRPC URL"
                );
                return None;
            }
        };
        match self.xrpc(base_url) {
            Ok(client) => Some(client),
            Err(err) => {
                tracing::warn!(
                    context,
                    url = %raw_url,
                    error = %err,
                    "ignoring invalid outbound XRPC base URL"
                );
                None
            }
        }
    }

    /// Builds an [`XrpcAuth::KnotServiceJwt`] authenticator backed by this
    /// knot's signing key, identity, clock, and entropy for `audience`.
    pub fn knot_jwt_auth<'a>(&'a self, audience: &'a str) -> XrpcAuth<'a> {
        XrpcAuth::KnotServiceJwt {
            signer: self.signer.as_ref(),
            knot_id: &self.knot_id,
            clock: self.clock.as_ref(),
            entropy: self.entropy.as_ref(),
            audience,
        }
    }

    pub(crate) fn now_unix_seconds(&self) -> UnixSeconds {
        UnixSeconds::new(self.clock.now_unix_seconds())
    }

    pub(crate) fn now_rfc3339(&self) -> String {
        self.now_unix_seconds().to_rfc3339_utc()
    }

    pub(crate) fn next_tid(&self) -> Tid {
        self.tid_clock.next(self.clock.now_unix_micros())
    }

    pub(crate) fn next_tid_after(&self, prev: Option<Tid>) -> Tid {
        let now = self.clock.now_unix_micros();
        let floor = match prev {
            Some(p) => now.max(p.timestamp_micros().saturating_add(1)),
            None => now,
        };
        self.tid_clock.next(floor)
    }

    pub(crate) fn is_admin(&self, actor: &AccountDid) -> bool {
        self.config.admins.iter().any(|admin| admin == actor)
    }

    pub(crate) fn ssh_gateway_secret(&self) -> Option<&str> {
        self.config
            .ssh_gateway_secret
            .as_deref()
            .filter(|s| !s.is_empty())
    }

    /// Enforces configured per-repository and per-owner storage byte quotas
    /// before accepting incoming pack, LFS, or blob writes.
    pub(crate) async fn enforce_storage_quota(
        &self,
        repo: &HostedRepo,
        incoming_bytes: u64,
    ) -> CoreResult<()> {
        let quota = self.config.storage_quota;
        if quota.max_repo_bytes.is_none() && quota.max_owner_bytes.is_none() {
            return Ok(());
        }
        if quota.max_repo_bytes.is_some() {
            let current = self.meta.storage_usage(&repo.did).await?;
            let projected = current.total_bytes().saturating_add(incoming_bytes);
            if !quota.allows_repo_bytes(projected) {
                return Err(WireError::quota_exceeded(format!(
                    "repository storage quota exceeded ({projected} bytes)"
                )));
            }
        }
        if quota.max_owner_bytes.is_some() {
            let current_owner = self.registry.owner_storage_bytes(&repo.owner).await?;
            let projected = current_owner.saturating_add(incoming_bytes);
            if !quota.allows_owner_bytes(projected) {
                return Err(WireError::quota_exceeded(format!(
                    "owner storage quota exceeded ({projected} bytes)"
                )));
            }
        }

        Ok(())
    }

    /// Best-effort sync of a repository's exact `StorageUsage::total_bytes`
    /// into [`RegistryStore::update_repo_storage_bytes`].
    pub(crate) async fn sync_repo_storage_bytes(&self, repo: &RepoDid) {
        match self.meta.storage_usage(repo).await {
            Ok(usage) => {
                if let Err(err) = self
                    .registry
                    .update_repo_storage_bytes(repo, usage.total_bytes())
                    .await
                {
                    tracing::warn!(
                        repo = %repo,
                        error = %err,
                        "failed to sync repo storage bytes to registry"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "failed to read repo storage usage for registry sync"
                );
            }
        }
    }

    pub(crate) async fn list_all_hosted_repos(&self) -> CoreResult<Vec<HostedRepo>> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.registry.list_repos(cursor.as_deref(), 500).await?;
            let empty = page.repos.is_empty();
            all.extend(page.repos);
            match page.next_cursor {
                Some(next) if !empty && Some(&next) != cursor.as_ref() => cursor = Some(next),
                _ => break,
            }
        }

        Ok(all)
    }

    pub(crate) fn pack_reader(&self, repo: &HostedRepo) -> PackObjectReader {
        let dyn_meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;
        PackObjectReader::new(
            repo.did.clone(),
            repo.object_format,
            dyn_meta,
            Arc::clone(&self.objects),
            self.config.pack_limits,
        )
    }

    pub(crate) fn read_engine(&self, repo: &HostedRepo) -> GitReadEngine {
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let reader: Arc<dyn GitObjectReader> = Arc::new(self.pack_reader(repo));
        let meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let verifier: Arc<dyn SignatureVerifier> =
            Arc::new(domain::signature::KnotSignatureVerifier::new(
                repo,
                Arc::clone(&self.meta),
                Arc::clone(&self.http),
                Arc::clone(&self.clock),
                Arc::clone(&self.identities),
                Arc::clone(&self.signing_keys),
            ));
        GitReadEngine::new(repo.did.clone(), reader, meta)
            .with_clock(Arc::clone(&self.clock))
            .with_budgets(self.config.read_budgets)
            .with_signature_verifier(verifier)
    }
}

#[cfg(test)]
mod tests;
