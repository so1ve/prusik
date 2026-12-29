#![forbid(unsafe_code)]
//! Cloud-agnostic Tangled 1.0 Knot service orchestrator.
//!
//! Wires `prusik-atrepo`, `prusik-atproto`, `prusik-git`, `prusik-reads`,
//! `prusik-social`, and `prusik-lfs` behind a single framework-agnostic HTTP
//! entrypoint (`KnotService::handle_http`) and firehose replay helper
//! (`KnotService::subscribe_replay_frames`).
//!
//! Contains zero runtime/server dependencies (`axum`, `tokio`, `worker`) and
//! compiles cleanly on both native multi-threaded targets (`Send + Sync`) and
//! `wasm32-unknown-unknown`.

pub mod auth;
pub mod firehose;
pub mod git_http;
pub mod git_reads;
pub mod governance;
pub mod handover;
pub mod http_types;
pub mod identity;
pub mod imports;
pub mod lfs;
pub mod lifecycle;
pub mod pds;
pub mod space;

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
pub use firehose::{FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq};
pub use git_http::StreamingReceivePackPlan;
use http::{Method, StatusCode};
pub use http_types::{CoreError, CoreRequest, CoreResponse, CoreResult};
pub use identity::KNOT_VERSION;
use prusik_atproto::{DEFAULT_PLC_DIRECTORY, IdentityCache};
use prusik_git::{CompactionPolicy, GitError, PackObjectReader, compact_packs, pack_object_key};
use prusik_ports::{
    BoxFuture, Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, FirehoseHub,
    HostedRepo, HttpClient, ObjectStore, PackState, PortError, PutOptions, RegistryStore,
    RepoMetaStore, Signer,
};
use prusik_reads::{GitObjectReader, GitReadEngine, ReadBudgets};
use prusik_social::{
    CREATE_RECORD_NSID, DELETE_RECORD_NSID, PUT_RECORD_NSID, SUBMIT_PATCH_NSID, UPLOAD_BLOB_NSID,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, KnotId, ObjectFormat, ObjectKind, Oid, PackLimitExceeded,
    PackLimits, RepoDid, ServiceDid, StorageQuota, TidClock, WireError,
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
    /// PLC directory base URL (e.g. `https://plc.directory`), or `"local"` / `"offline"` to
    /// skip external PLC HTTP submission in tests / air-gapped knots.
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
        Url::parse(&self.plc_url).unwrap_or_else(|_| {
            Url::parse(DEFAULT_PLC_DIRECTORY).expect("default PLC URL is valid")
        })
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

/// Adapter bridging `prusik-git`'s [`PackObjectReader`] to `prusik-reads`'s
/// [`GitObjectReader`].
pub struct PackReaderAdapter {
    inner: PackObjectReader,
}

impl PackReaderAdapter {
    pub fn new(inner: PackObjectReader) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &PackObjectReader {
        &self.inner
    }
}

fn map_git_read_error(err: GitError) -> PortError {
    match err {
        GitError::LimitExceeded(PackLimitExceeded::ObjectBytes { limit, .. }) => {
            PortError::TooLarge { limit }
        }
        GitError::LimitExceeded(other) => PortError::InvalidInput(other.to_string()),
        GitError::Port(port) => port,
        GitError::CorruptObject { message, .. }
        | GitError::Pack(message)
        | GitError::Protocol(message) => PortError::Corrupt(message),
        other => PortError::Internal(other.to_string()),
    }
}

impl GitObjectReader for PackReaderAdapter {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        Box::pin(async move { self.inner.header(oid).await.map_err(map_git_read_error) })
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        Box::pin(async move {
            self.inner
                .read(oid, max_bytes)
                .await
                .map_err(map_git_read_error)
        })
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

    /// Runs LSM packfile compaction and reachability GC for `repo`.
    ///
    /// Delegates to [`ComputeOffload::run_compaction`] when configured (falling
    /// back to inline execution if the offload port returns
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

        let packs = self.meta.list_packs(repo).await?;
        let active_packs: Vec<_> = packs
            .into_iter()
            .filter(|p| p.state == PackState::Active)
            .collect();
        if active_packs.is_empty() {
            return Ok(CompactionSummary::default());
        }
        let bytes_before: u64 = active_packs
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.byte_size));

        let new_pack_id = format!("l1-{}", self.next_tid());
        let reader = self.pack_reader(&hosted);
        let compacted = compact_packs(&reader, &new_pack_id, &[]).await?;

        let packs_retired = compacted.retire_pack_ids.len();
        let objects_kept = compacted.object_count;
        let objects_pruned = compacted.pruned_objects;
        let bytes_written = compacted.byte_size;
        let bytes_reclaimed = bytes_before.saturating_sub(bytes_written);

        if bytes_written > self.config.inline_pack_threshold_bytes {
            let key = pack_object_key(repo, &new_pack_id);
            self.objects
                .put(&key, compacted.pack_bytes.clone(), PutOptions::default())
                .await?;
        }

        let swap_tx = compacted.into_swap_tx(
            self.now_unix_seconds(),
            &self.config.compaction_policy,
            self.config.inline_pack_threshold_bytes,
        );
        self.meta.apply_compaction(repo, swap_tx).await?;
        self.sync_repo_storage_bytes(repo).await;

        Ok(CompactionSummary {
            new_pack_id: Some(new_pack_id),
            packs_merged: packs_retired,
            packs_retired,
            objects_kept,
            objects_pruned,
            bytes_written,
            bytes_reclaimed,
            swap_tx: None,
        })
    }

    pub(crate) fn pack_reader(&self, repo: &HostedRepo) -> PackObjectReader {
        let dyn_meta: Arc<dyn RepoMetaStore> = Arc::clone(&self.meta) as Arc<dyn RepoMetaStore>;
        let dyn_objects: Arc<dyn ObjectStore> = Arc::clone(&self.objects) as Arc<dyn ObjectStore>;
        PackObjectReader::new(
            repo.did.clone(),
            repo.object_format,
            dyn_meta,
            dyn_objects,
            self.config.pack_limits,
        )
    }

    pub(crate) fn read_engine(
        &self,
        repo: &HostedRepo,
    ) -> GitReadEngine<PackReaderAdapter, Arc<M>> {
        let adapter = PackReaderAdapter::new(self.pack_reader(repo));
        let dyn_clock: Arc<dyn Clock> = Arc::clone(&self.clock) as Arc<dyn Clock>;
        GitReadEngine::new(repo.did.clone(), adapter, Arc::clone(&self.meta))
            .with_clock(dyn_clock)
            .with_budgets(self.config.read_budgets)
    }

    /// Main framework-agnostic HTTP router handling all Tangled 1.0 Milestone 1
    /// endpoints, global CORS headers, `OPTIONS /xrpc/*` preflight, and
    /// `Cache-Control: no-store` on authenticated responses.
    pub async fn handle_http(&self, req: CoreRequest) -> CoreResponse {
        let had_auth = req.has_authorization();
        let resp = self.route_inner(&req).await;
        http_types::finalize_response(resp, had_auth)
    }

    async fn route_inner(&self, req: &CoreRequest) -> CoreResponse {
        let path = req.path.as_str();

        // CORS preflight for all XRPC endpoints.
        if req.method == Method::OPTIONS && path.starts_with("/xrpc/") {
            return CoreResponse::cors_preflight();
        }

        // Static / root / identity routes.
        match (&req.method, path) {
            (&Method::GET, "/") => return self.handle_homepage().await,
            (&Method::GET, "/.well-known/did.json") => return self.handle_did_json(),
            (&Method::GET, "/xrpc/_health") => return self.handle_health().await,
            (&Method::GET, "/xrpc/org.tangled.knot.describeKnot") => {
                return self.handle_describe_knot();
            }
            (&Method::GET, "/xrpc/com.atproto.server.describeServer") => {
                return self.handle_describe_server();
            }
            (&Method::GET, "/xrpc/com.atproto.identity.resolveHandle") => {
                return self.handle_resolve_handle(req);
            }
            _ => {}
        }

        // XRPC endpoints (`/xrpc/<nsid>`).
        if let Some(nsid) = path.strip_prefix("/xrpc/") {
            return self.route_xrpc(req, nsid).await;
        }

        // Git Smart HTTP and Git LFS routes (`/{did}/...` or
        // `/{owner}/{name}/...`).
        self.route_git_or_lfs(req).await
    }

    async fn route_xrpc(&self, req: &CoreRequest, nsid: &str) -> CoreResponse {
        match (&req.method, nsid) {
            // Repo lifecycle (POST)
            (&Method::POST, "org.tangled.repo.createRepo") => self.handle_create_repo(req).await,
            (&Method::POST, "org.tangled.repo.deleteRepo") => self.handle_delete_repo(req).await,
            (&Method::POST, "org.tangled.git.setDefaultBranch") => {
                self.handle_set_default_branch(req).await
            }
            (&Method::POST, "org.tangled.git.deleteBranch") => self.handle_delete_branch(req).await,
            (&Method::POST, "org.tangled.git.receivePack") => {
                self.handle_git_auth_probe(req, true).await
            }
            (&Method::POST, "org.tangled.git.uploadPack") => {
                self.handle_git_auth_probe(req, false).await
            }

            // All 13 Git Read XRPC queries (GET)
            (
                &Method::GET,
                "org.tangled.git.getTree"
                | "org.tangled.git.listCommits"
                | "org.tangled.git.listBranches"
                | "org.tangled.git.getBranch"
                | "org.tangled.git.listTags"
                | "org.tangled.git.getTag"
                | "org.tangled.git.getBlob"
                | "org.tangled.git.getEntry"
                | "org.tangled.git.getBlame"
                | "org.tangled.git.getDiff"
                | "org.tangled.git.getArchive"
                | "org.tangled.git.listLanguages"
                | "org.tangled.git.listRefs",
            ) => self.handle_git_read_xrpc(req, nsid).await,

            // ATProto Sync queries (GET)
            (&Method::GET, "com.atproto.sync.listRepos") => self.handle_sync_list_repos(req).await,
            (&Method::GET, "com.atproto.sync.getLatestCommit") => {
                self.handle_sync_get_latest_commit(req).await
            }
            (&Method::GET, "com.atproto.sync.getRepoStatus") => {
                self.handle_sync_get_repo_status(req).await
            }
            (&Method::GET, "com.atproto.sync.getRepo") => self.handle_sync_get_repo(req).await,
            (&Method::GET, "com.atproto.sync.getRecord") => self.handle_sync_get_record(req).await,
            (&Method::GET, "com.atproto.sync.getBlocks") => self.handle_sync_get_blocks(req).await,
            (&Method::GET, "com.atproto.sync.listBlobs") => self.handle_sync_list_blobs(req).await,
            (&Method::GET, "com.atproto.sync.getBlob") => self.handle_sync_get_blob(req).await,

            // ATProto Repo queries (GET)
            (&Method::GET, "com.atproto.repo.getRecord") => self.handle_repo_get_record(req).await,
            (&Method::GET, "com.atproto.repo.listRecords") => {
                self.handle_repo_list_records(req).await
            }
            (&Method::GET, "com.atproto.repo.describeRepo") => {
                self.handle_repo_describe_repo(req).await
            }

            // ATProto Repo & Tangled Social mutations (POST)
            (&Method::POST, CREATE_RECORD_NSID | PUT_RECORD_NSID | DELETE_RECORD_NSID) => {
                self.handle_social_record_write(req, nsid).await
            }
            (&Method::POST, UPLOAD_BLOB_NSID) => self.handle_repo_upload_blob(req).await,
            (&Method::POST, SUBMIT_PATCH_NSID) => self.handle_submit_patch(req).await,

            // Private Spaces, Leases & Notify (Milestone 3)
            (&Method::GET, space::LIST_SPACES_NSID) => self.handle_list_spaces(req).await,
            (&Method::GET, space::LIST_REPO_OPS_NSID) => self.handle_list_repo_ops(req).await,
            (&Method::POST, space::REFRESH_LEASE_NSID) => self.handle_refresh_lease(req).await,
            (&Method::POST, space::REGISTER_NOTIFY_NSID) => self.handle_register_notify(req).await,

            // Governance, ACL, Credentials & Invites (Milestone 3)
            (&Method::POST, governance::RESERVE_KEY_NSID) => self.handle_reserve_key(req).await,
            (&Method::POST, governance::MINT_TOKEN_NSID) => self.handle_mint_token(req).await,
            (&Method::POST, governance::MINT_LINK_NSID) => self.handle_mint_link(req).await,
            (&Method::POST, governance::CREATE_INVITE_CODE_NSID) => {
                self.handle_create_invite_code(req).await
            }
            (&Method::POST, governance::REDEEM_INVITE_CODE_NSID) => {
                self.handle_redeem_invite_code(req).await
            }

            // Fork & Import status (Milestone 3)
            (&Method::GET, imports::GET_IMPORT_STATUS_NSID) => {
                self.handle_get_import_status(req).await
            }

            // Handover & Foster (Milestone 3)
            (&Method::POST, handover::HANDOVER_REPO_NSID) => self.handle_handover_repo(req).await,
            (&Method::POST, handover::CANCEL_HANDOVER_NSID) => {
                self.handle_cancel_handover(req).await
            }
            (&Method::POST, handover::REPAIR_HANDOVER_NSID) => {
                self.handle_repair_handover(req).await
            }
            (&Method::POST, handover::ACK_HANDOVER_NSID) => self.handle_ack_handover(req).await,
            (&Method::POST, handover::SEED_REPO_NSID) => self.handle_foster_seed_repo(req).await,
            (&Method::POST, handover::FOSTER_UPLOAD_BLOB_NSID) => {
                self.handle_foster_upload_blob(req).await
            }
            (&Method::POST, handover::REMINT_SHADOW_NSID) => {
                self.handle_foster_remint_shadow(req).await
            }

            _ => CoreResponse::wire_error(&WireError::not_found(format!(
                "unknown XRPC method: {} /xrpc/{nsid}",
                req.method
            ))),
        }
    }

    async fn route_git_or_lfs(&self, req: &CoreRequest) -> CoreResponse {
        // Match suffix patterns for both `/{did}/...` and
        // `/{owner}/{name}/...`.
        enum GitLfsRoute<'a> {
            InfoRefs {
                seg1: &'a str,
                seg2: Option<&'a str>,
            },
            UploadPack {
                seg1: &'a str,
                seg2: Option<&'a str>,
            },
            ReceivePack {
                seg1: &'a str,
                seg2: Option<&'a str>,
            },
            UploadArchive {
                seg1: &'a str,
                seg2: Option<&'a str>,
            },
            LfsBatch {
                seg1: &'a str,
                seg2: Option<&'a str>,
            },
            LfsObject {
                seg1: &'a str,
                seg2: Option<&'a str>,
                oid: &'a str,
            },
        }

        let trimmed = req.path.trim_start_matches('/');
        let raw_segments: Vec<&str> = trimmed.split('/').collect();
        let mut segments = Vec::with_capacity(raw_segments.len());
        for seg in raw_segments {
            match http_types::decode_path_segment(seg) {
                Ok(decoded) => segments.push(decoded),
                Err(err) => return CoreResponse::core_error(err),
            }
        }
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();

        let matched = match segs.as_slice() {
            [s1, "info", "refs"] => Some(GitLfsRoute::InfoRefs {
                seg1: s1,
                seg2: None,
            }),
            [s1, s2, "info", "refs"] => Some(GitLfsRoute::InfoRefs {
                seg1: s1,
                seg2: Some(s2),
            }),
            [s1, "git-upload-pack"] => Some(GitLfsRoute::UploadPack {
                seg1: s1,
                seg2: None,
            }),
            [s1, s2, "git-upload-pack"] => Some(GitLfsRoute::UploadPack {
                seg1: s1,
                seg2: Some(s2),
            }),
            [s1, "git-receive-pack"] => Some(GitLfsRoute::ReceivePack {
                seg1: s1,
                seg2: None,
            }),
            [s1, s2, "git-receive-pack"] => Some(GitLfsRoute::ReceivePack {
                seg1: s1,
                seg2: Some(s2),
            }),
            [s1, "git-upload-archive"] => Some(GitLfsRoute::UploadArchive {
                seg1: s1,
                seg2: None,
            }),
            [s1, s2, "git-upload-archive"] => Some(GitLfsRoute::UploadArchive {
                seg1: s1,
                seg2: Some(s2),
            }),
            [s1, "info", "lfs", "objects", "batch"] => Some(GitLfsRoute::LfsBatch {
                seg1: s1,
                seg2: None,
            }),
            [s1, s2, "info", "lfs", "objects", "batch"] => Some(GitLfsRoute::LfsBatch {
                seg1: s1,
                seg2: Some(s2),
            }),
            [s1, "info", "lfs", "objects", oid] => Some(GitLfsRoute::LfsObject {
                seg1: s1,
                seg2: None,
                oid,
            }),
            [s1, s2, "info", "lfs", "objects", oid] => Some(GitLfsRoute::LfsObject {
                seg1: s1,
                seg2: Some(s2),
                oid,
            }),
            _ => None,
        };

        let Some(route) = matched else {
            return CoreResponse::wire_error(&WireError::not_found("route not found"));
        };

        let (seg1, seg2, is_lfs) = match &route {
            GitLfsRoute::InfoRefs { seg1, seg2 }
            | GitLfsRoute::UploadPack { seg1, seg2 }
            | GitLfsRoute::ReceivePack { seg1, seg2 }
            | GitLfsRoute::UploadArchive { seg1, seg2 } => (*seg1, *seg2, false),
            GitLfsRoute::LfsBatch { seg1, seg2 } | GitLfsRoute::LfsObject { seg1, seg2, .. } => {
                (*seg1, *seg2, true)
            }
        };

        let method_ok = match &route {
            GitLfsRoute::InfoRefs { .. } => req.method == Method::GET,
            GitLfsRoute::UploadPack { .. }
            | GitLfsRoute::ReceivePack { .. }
            | GitLfsRoute::UploadArchive { .. }
            | GitLfsRoute::LfsBatch { .. } => req.method == Method::POST,
            GitLfsRoute::LfsObject { .. } => {
                matches!(req.method, Method::GET | Method::HEAD | Method::PUT)
            }
        };
        if !method_ok {
            return CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED);
        }

        let target = match self.resolve_git_route_repo(seg1, seg2).await {
            Ok(t) => t,
            Err(err) => {
                // Anonymous requests to missing repos receive the same 401
                // Basic challenge as private repos so callers cannot probe
                // private-repo existence.
                if !req.has_authorization() {
                    return if is_lfs {
                        CoreResponse::lfs_unauthorized("authentication required")
                    } else {
                        CoreResponse::git_unauthorized("authentication required")
                    };
                }
                return if is_lfs {
                    CoreResponse::lfs_error(&prusik_lfs::LfsError::NotFound)
                } else {
                    CoreResponse::core_error(err)
                };
            }
        };

        match route {
            GitLfsRoute::InfoRefs { .. } => self.handle_git_info_refs(req, target).await,
            GitLfsRoute::UploadPack { .. } => self.handle_git_upload_pack(req, target).await,
            GitLfsRoute::ReceivePack { .. } => self.handle_git_receive_pack(req, target).await,
            GitLfsRoute::UploadArchive { .. } => self.handle_git_upload_archive(req, target).await,
            GitLfsRoute::LfsBatch { .. } => self.handle_lfs_batch(req, target).await,
            GitLfsRoute::LfsObject { oid, .. } => self.handle_lfs_object(req, target, oid).await,
        }
    }
}

#[cfg(test)]
mod tests;
