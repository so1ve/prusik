#![forbid(unsafe_code)]
//! Cloud-agnostic Tangled 1.0 Knot service orchestrator.
//!
//! Wires `prusik-atrepo`, `prusik-atproto`, `prusik-git`, `prusik-reads`,
//! `prusik-social`, and `prusik-lfs` behind a single framework-agnostic HTTP
//! entrypoint (`KnotService::handle_http`), shared compute executors
//! ([`compute`]), and firehose replay helper
//! (`KnotService::subscribe_replay_frames`).
//!
//! Contains zero runtime/server dependencies (`axum`, `tokio`, `worker`) and
//! compiles cleanly on both native multi-threaded targets (`Send + Sync`) and
//! `wasm32-unknown-unknown`.

mod at_commit;
mod auth;
pub mod compute;
mod credentials;
mod firehose;
mod git_http;
mod git_reads;
mod governance;
mod handover;
mod http_types;
mod identity;
mod imports;
mod lfs;
mod lifecycle;
mod pds_repo;
mod pds_sync;
mod router;
mod space;

use std::fmt;
use std::sync::Arc;

pub use compute::{
    ComputeContext, SnapshotGitMetaReader, execute_compact, execute_heavy_read,
    execute_ingest_pack, execute_receive_pack, execute_remote_sync, paginate_commits,
    walk_commit_graph_from_tip,
};
pub use firehose::{FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq};
pub use git_http::StreamingReceivePackPlan;
pub use http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, finalize_response};
pub use identity::KNOT_VERSION;
use prusik_atproto::{DEFAULT_PLC_DIRECTORY, IdentityCache};
use prusik_git::{CompactionPolicy, PackObjectReader, pack_object_key};
use prusik_ports::{
    Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, FirehoseHub,
    GitMetaReader, HostedRepo, HttpClient, ObjectStore, PortError, RegistryStore, RepoMetaStore,
    Signer,
};
use prusik_reads::{GitReadEngine, ReadBudgets};
use prusik_types::{
    AccountDid, AdmissionPolicy, KnotId, ObjectFormat, PackLimits, RepoDid, ServiceDid,
    StorageQuota, TidClock, WireError,
};
use url::Url;

/// Default maximum packfile byte size stored inline in `RepoMetaStore`
/// (`PackMeta::inline_bytes`).
pub const DEFAULT_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;

/// Default incoming packfile byte threshold above which `git-receive-pack`
/// delegates ingestion to [`ComputeOffload`] when configured (8 MiB).
pub const DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

/// Configuration for a Tangled 1.0 [`KnotService`] instance.
#[derive(Clone)]
pub struct KnotConfig {
    pub hostname: String,
    pub service_url: Url,
    pub admins: Vec<AccountDid>,
    /// PLC directory base URL (e.g. `https://plc.directory`), or `"local"` /
    /// `"offline"` to skip external PLC HTTP submission in tests / air-gapped
    /// knots.
    pub plc_url: String,
    pub default_object_format: ObjectFormat,
    pub admission: AdmissionPolicy,
    pub crawlers: Vec<String>,
    pub contact_email: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_of_service_url: Option<String>,
    pub pack_limits: PackLimits,
    pub read_budgets: ReadBudgets,
    pub inline_pack_threshold_bytes: u64,
    /// Optional compute offload backend (Cloudflare Containers / Cloud Run /
    /// Lambda / split compute worker).
    pub compute_offload: Option<Arc<dyn ComputeOffload>>,
    /// Incoming packfile size threshold for delegating `git-receive-pack` to
    /// [`Self::compute_offload`] (default: 8 MiB).
    pub compute_offload_threshold_bytes: u64,
    /// Optional per-repository and per-owner storage byte quotas (default:
    /// unlimited).
    pub storage_quota: StorageQuota,
    /// Optional legacy HTTP Basic admin password (`admin:<secret>`) enabling
    /// legacy admin and foster endpoints.
    pub legacy_admin_secret: Option<String>,
    /// Knot-wide trusted indexer services permitted to hold private space read
    /// leases and register notify webhooks.
    pub trusted_indexers: Vec<ServiceDid>,
    /// Thresholds and retirement grace window for LSM packfile compaction.
    pub compaction_policy: CompactionPolicy,
}

impl fmt::Debug for KnotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnotConfig")
            .field("hostname", &self.hostname)
            .field("service_url", &self.service_url)
            .field("admins", &self.admins)
            .field("plc_url", &self.plc_url)
            .field("default_object_format", &self.default_object_format)
            .field("admission", &self.admission)
            .field("crawlers", &self.crawlers)
            .field("contact_email", &self.contact_email)
            .field("privacy_policy_url", &self.privacy_policy_url)
            .field("terms_of_service_url", &self.terms_of_service_url)
            .field("pack_limits", &self.pack_limits)
            .field("read_budgets", &self.read_budgets)
            .field(
                "inline_pack_threshold_bytes",
                &self.inline_pack_threshold_bytes,
            )
            .field("compute_offload_enabled", &self.compute_offload.is_some())
            .field(
                "compute_offload_threshold_bytes",
                &self.compute_offload_threshold_bytes,
            )
            .field("storage_quota", &self.storage_quota)
            .field(
                "legacy_admin_secret",
                &self.legacy_admin_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("trusted_indexers", &self.trusted_indexers)
            .field("compaction_policy", &self.compaction_policy)
            .finish()
    }
}

impl KnotConfig {
    /// Creates a config with sensible defaults for `hostname` and
    /// `service_url`.
    pub fn new(hostname: impl Into<String>, service_url: Url) -> Self {
        Self {
            hostname: hostname.into(),
            service_url,
            admins: Vec::new(),
            plc_url: DEFAULT_PLC_DIRECTORY.to_owned(),
            default_object_format: ObjectFormat::Sha1,
            admission: AdmissionPolicy::Closed,
            crawlers: Vec::new(),
            contact_email: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
            pack_limits: PackLimits::default(),
            read_budgets: ReadBudgets::default(),
            inline_pack_threshold_bytes: DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
            compute_offload: None,
            compute_offload_threshold_bytes: DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
            storage_quota: StorageQuota::unlimited(),
            legacy_admin_secret: None,
            trusted_indexers: Vec::new(),
            compaction_policy: CompactionPolicy::default(),
        }
    }

    pub fn with_compute_offload(
        mut self,
        offload: Arc<dyn ComputeOffload>,
        threshold_bytes: u64,
    ) -> Self {
        self.compute_offload = Some(offload);
        self.compute_offload_threshold_bytes = threshold_bytes;
        self
    }

    pub fn with_storage_quota(mut self, quota: StorageQuota) -> Self {
        self.storage_quota = quota;
        self
    }

    pub fn with_legacy_admin_secret(mut self, secret: impl Into<String>) -> Self {
        self.legacy_admin_secret = Some(secret.into());
        self
    }

    pub fn with_trusted_indexers(mut self, indexers: Vec<ServiceDid>) -> Self {
        self.trusted_indexers = indexers;
        self
    }

    pub fn with_compaction_policy(mut self, policy: CompactionPolicy) -> Self {
        self.compaction_policy = policy;
        self
    }

    /// Returns the PLC directory URL used for identity resolution.
    pub(crate) fn plc_directory_url(&self) -> Url {
        Url::parse(&self.plc_url).unwrap_or_else(|_| Url::parse(DEFAULT_PLC_DIRECTORY).unwrap())
    }

    /// Returns `Some(url)` when external PLC genesis submission is enabled, or
    /// `None` in `"local"` / `"offline"` mode.
    pub(crate) fn plc_submission_url(&self) -> Option<Url> {
        let trimmed = self.plc_url.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("local")
            || trimmed.eq_ignore_ascii_case("offline")
        {
            return None;
        }
        Url::parse(trimmed).ok()
    }
}

/// Convenience type alias for a dynamically-dispatched [`KnotService`].
pub type DynKnotService = KnotService<
    Arc<dyn ObjectStore>,
    Arc<dyn RepoMetaStore>,
    Arc<dyn RegistryStore>,
    Arc<dyn FirehoseHub>,
    Arc<dyn HttpClient>,
    Arc<dyn Clock>,
    Arc<dyn Entropy>,
    Arc<dyn Signer>,
>;

/// Complete, cloud-agnostic Tangled 1.0 Knot service orchestrator.
pub struct KnotService<O, M, R, F, H, C, E, S> {
    pub(crate) config: KnotConfig,
    pub(crate) knot_id: KnotId,
    pub(crate) objects: Arc<O>,
    pub(crate) meta: Arc<M>,
    pub(crate) registry: Arc<R>,
    pub(crate) firehose: Arc<F>,
    pub(crate) http: Arc<H>,
    pub(crate) clock: Arc<C>,
    pub(crate) entropy: Arc<E>,
    pub(crate) signer: Arc<S>,
    pub(crate) identities: IdentityCache,
    pub(crate) tid_clock: TidClock,
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    /// Constructs a new [`KnotService`] from shared port handles.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: KnotConfig,
        objects: Arc<O>,
        meta: Arc<M>,
        registry: Arc<R>,
        firehose: Arc<F>,
        http: Arc<H>,
        clock: Arc<C>,
        entropy: Arc<E>,
        signer: Arc<S>,
    ) -> CoreResult<Self> {
        let knot_id = KnotId::from_hostname(&config.hostname)?;
        let plc_url = config.plc_directory_url();
        let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let identities = IdentityCache::new(plc_url, dyn_clock);

        let mut clock_seed = [0u8; 2];
        let _ = entropy.fill_bytes(&mut clock_seed);
        let tid_clock = TidClock::new(u16::from_le_bytes(clock_seed));

        Ok(Self {
            config,
            knot_id,
            objects,
            meta,
            registry,
            firehose,
            http,
            clock,
            entropy,
            signer,
            identities,
            tid_clock,
        })
    }

    /// Convenience constructor wrapping owned port instances into `Arc`s.
    #[allow(clippy::too_many_arguments)]
    pub fn from_owned(
        config: KnotConfig,
        objects: O,
        meta: M,
        registry: R,
        firehose: F,
        http: H,
        clock: C,
        entropy: E,
        signer: S,
    ) -> CoreResult<Self> {
        Self::new(
            config,
            Arc::new(objects),
            Arc::new(meta),
            Arc::new(registry),
            Arc::new(firehose),
            Arc::new(http),
            Arc::new(clock),
            Arc::new(entropy),
            Arc::new(signer),
        )
    }

    pub fn config(&self) -> &KnotConfig {
        &self.config
    }

    pub fn knot_id(&self) -> &KnotId {
        &self.knot_id
    }

    pub fn identities(&self) -> &IdentityCache {
        &self.identities
    }

    pub fn firehose(&self) -> &Arc<F> {
        &self.firehose
    }

    /// Builds a [`ComputeContext`] backed by this service's port handles.
    pub fn compute_context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&self.meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&self.registry) as Arc<dyn RegistryStore>,
            http: Arc::clone(&self.http) as Arc<dyn HttpClient>,
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            entropy: Arc::clone(&self.entropy) as Arc<dyn Entropy>,
            compaction_policy: self.config.compaction_policy,
            inline_pack_threshold_bytes: self.config.inline_pack_threshold_bytes,
            pack_limits: self.config.pack_limits,
        }
    }

    /// Runs LSM packfile compaction and reachability GC for `repo`.
    ///
    /// Delegates to [`ComputeOffload::run_compaction`] when configured (falling
    /// back to [`compute::execute_compact`] if the offload port returns
    /// [`PortError::Unsupported`]). Preserves all refs including
    /// `refs/tngl/keep/*`, uploads consolidated L1 packs above the inline
    /// threshold to [`ObjectStore`], and commits the swap atomically via
    /// [`RepoMetaStore::apply_compaction`].
    pub async fn run_compaction(&self, repo: &RepoDid) -> CoreResult<CompactionSummary> {
        let hosted = self.registry.get_repo(repo).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        if let Some(offload) = &self.config.compute_offload {
            let git_snapshot = match self.meta.export_git_snapshot(repo).await {
                Ok(snapshot) => Some(snapshot),
                Err(PortError::Unsupported(_)) => None,
                Err(err) => return Err(CoreError::from(err)),
            };
            let req = CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(hosted.object_format),
                extra_roots: Vec::new(),
                inline_threshold_bytes: Some(self.config.inline_pack_threshold_bytes),
                retire_grace_secs: Some(self.config.compaction_policy.retire_grace_secs),
                git_snapshot,
                snapshot_key: None,
            };
            match offload.run_compaction(req).await {
                Ok(mut summary) => {
                    if let Some(swap_tx) = summary.swap_tx.take() {
                        let remote_key = swap_tx
                            .new_pack
                            .inline_bytes
                            .is_none()
                            .then(|| pack_object_key(repo, &swap_tx.new_pack.pack_id));
                        if let Err(err) = self.meta.apply_compaction(repo, swap_tx).await {
                            if let Some(key) = remote_key {
                                let _ = self.objects.delete_batch(&[key]).await;
                            }
                            return Err(CoreError::from(err));
                        }
                    }
                    self.sync_repo_storage_bytes(repo).await;
                    return Ok(summary);
                }
                Err(PortError::Unsupported(_)) => {}
                Err(err) => return Err(CoreError::from(err)),
            }
        }

        let ctx = self.compute_context();
        execute_compact(
            &ctx,
            CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(hosted.object_format),
                extra_roots: Vec::new(),
                inline_threshold_bytes: Some(self.config.inline_pack_threshold_bytes),
                retire_grace_secs: Some(self.config.compaction_policy.retire_grace_secs),
                git_snapshot: None,
                snapshot_key: None,
            },
        )
        .await
    }

    pub(crate) fn pack_reader(&self, repo: &HostedRepo) -> PackObjectReader {
        let dyn_meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;
        let dyn_objects: Arc<dyn ObjectStore> = Arc::clone(&self.objects) as Arc<dyn ObjectStore>;
        PackObjectReader::new(
            repo.did.clone(),
            repo.object_format,
            dyn_meta,
            dyn_objects,
            self.config.pack_limits,
        )
    }

    pub(crate) fn read_engine(&self, repo: &HostedRepo) -> GitReadEngine<PackObjectReader, Arc<M>> {
        let dyn_clock: Arc<dyn Clock> = Arc::clone(&self.clock) as Arc<dyn Clock>;
        GitReadEngine::new(
            repo.did.clone(),
            self.pack_reader(repo),
            Arc::clone(&self.meta),
        )
        .with_clock(dyn_clock)
        .with_budgets(self.config.read_budgets)
    }
}

#[cfg(test)]
mod tests;
