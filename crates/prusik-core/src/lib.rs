#![forbid(unsafe_code)]
//! Cloud-agnostic Tangled 1.0 Knot service orchestrator.
//!
//! [`KnotService::handle_http`] serves Git, Git LFS, and social records.
//! Native and WASM hosts share compute executors, repository maintenance
//! ([`run_repo_maintenance_tick`]), firehose replay
//! ([`subscribe_replay_frames`]), and route classification
//! ([`classify_http_route`]).
//!
//! Contains zero runtime/server dependencies (`axum`, `tokio`, `worker`) and
//! compiles cleanly on both native multi-threaded targets (`Send + Sync`) and
//! `wasm32-unknown-unknown`.

mod access;
mod config;
mod domain;
mod http_types;
mod social;
mod store;
mod transport;

use std::sync::Arc;

pub use config::{
    DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, KnotConfig, KnotSettings, RuntimeProfile,
    resolve_plc_directory_url,
};
pub use domain::compute::{
    ComputeContext, execute_archive, execute_compact, execute_local_fork, execute_receive_pack,
    execute_remote_sync, execute_upload_pack,
};
pub use domain::identity::KNOT_VERSION;
pub use domain::maintenance::{
    MaintenanceTickOutcome, flush_repo_outbox, run_repo_maintenance_tick,
};
pub use http_types::{
    ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, CoreResult, GitPackStreamFraming,
    GitPackStreamSpec, ResolvedCoreBody, apply_git_no_cache_headers, finalize_response,
    resolve_core_body,
};
use prusik_atproto::IdentityCache;
use prusik_git::PackObjectReader;
use prusik_ports::{
    Clock, Entropy, FirehoseHub, GitMetaReader, GitObjectReader, HostedRepo, HttpClient,
    ObjectStore, RefUpdate, RegistryStore, RepoMetaStore, Signer,
};
use prusik_protocol::xrpc::{XrpcAuth, XrpcClient, XrpcError};
use prusik_reads::{GitReadEngine, SignatureVerifier};
use prusik_types::{AccountDid, KnotId, RepoDid, Tid, TidClock, UnixSeconds, WireError};
pub use store::firehose::{FirehoseReplayOutcome, parse_firehose_cursor, subscribe_replay_frames};
pub use transport::ssh_gateway::resolve_ssh_repo_access;
pub use transport::transfer::{
    MAX_UPLOAD_PACK_REQUEST_BYTES, RECEIVE_PACK_REQUEST_MIME, StreamingReceivePackPlan,
    UPLOAD_PACK_REQUEST_MIME, commit_streaming_receive_pack, format_git_upload_archive_response,
    frame_git_pack_stream, prepare_streaming_receive_pack,
};
pub use transport::{
    HttpRouteClass, HttpRouteKind, classify_http_route, format_xrpc_archive_response,
};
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
    signing_keys: Arc<domain::signature::SigningKeyCache>,
    tid_clock: TidClock,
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
            signing_keys: Arc::new(domain::signature::SigningKeyCache::default()),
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
    fn xrpc_from_str(&self, raw_url: &str, context: &str) -> Option<XrpcClient<'_>> {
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

    fn now_unix_seconds(&self) -> UnixSeconds {
        UnixSeconds::new(self.clock.now_unix_seconds())
    }

    fn now_rfc3339(&self) -> String {
        self.now_unix_seconds().to_rfc3339_utc()
    }

    fn next_tid(&self) -> Tid {
        self.tid_clock.next(self.clock.now_unix_micros())
    }

    fn next_tid_after(&self, prev: Option<Tid>) -> Tid {
        let now = self.clock.now_unix_micros();
        let floor = match prev {
            Some(p) => now.max(p.timestamp_micros().saturating_add(1)),
            None => now,
        };

        self.tid_clock.next(floor)
    }

    fn is_admin(&self, actor: &AccountDid) -> bool {
        self.config.admins.iter().any(|admin| admin == actor)
    }

    fn ssh_gateway_secret(&self) -> Option<&str> {
        self.config
            .ssh_gateway_secret
            .as_deref()
            .filter(|s| !s.is_empty())
    }

    /// Enforces configured per-repository and per-owner storage byte quotas
    /// before accepting incoming pack, LFS, or blob writes.
    async fn enforce_storage_quota(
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
    async fn sync_repo_storage_bytes(&self, repo: &RepoDid) {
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

    async fn hosted_repo(&self, repo: &RepoDid) -> CoreResult<HostedRepo> {
        self.registry
            .get_repo(repo)
            .await?
            .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))
    }

    async fn notify_git_ref_updates(
        &self,
        repo: &HostedRepo,
        pusher: &AccountDid,
        updates: &[RefUpdate],
        push_options: &[String],
    ) -> Vec<String> {
        store::commit::emit_push_event_best_effort(
            self,
            &repo.did,
            repo.visibility,
            pusher,
            updates,
            push_options,
        )
        .await;

        domain::spindle::notify_spindle_push_best_effort(self, repo, pusher, updates, push_options)
            .await
    }

    async fn list_all_hosted_repos(&self) -> CoreResult<Vec<HostedRepo>> {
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

    fn pack_reader(&self, repo: &HostedRepo) -> PackObjectReader {
        let dyn_meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;

        PackObjectReader::new(
            repo.did.clone(),
            repo.object_format,
            dyn_meta,
            Arc::clone(&self.objects),
            self.config.pack_limits,
        )
    }

    fn read_engine(&self, repo: &HostedRepo) -> GitReadEngine {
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
