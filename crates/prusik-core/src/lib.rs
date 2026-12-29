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
pub mod ssh_auth;

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub use compute::{
    ComputeContext, SnapshotGitMetaReader, execute_compact, execute_heavy_read,
    execute_ingest_pack, execute_receive_pack, execute_remote_sync, paginate_commits,
    walk_commit_graph_from_tip,
};
pub use firehose::{FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq};
pub use git_http::StreamingReceivePackPlan;
pub use http_types::{
    CoreBody, CoreError, CoreRequest, CoreResponse, CoreResult, finalize_response,
};
pub use identity::KNOT_VERSION;
use prusik_atproto::{DEFAULT_PLC_DIRECTORY, IdentityCache};
use prusik_git::{CompactionPolicy, PackObjectReader, pack_object_key};
use prusik_ports::{
    Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, FirehoseHub,
    GitMetaReader, GitObjectReader, HostedRepo, HttpClient, ObjectStore, PortError, PutOptions,
    RegistryStore, RepoMetaStore, Signer,
};
use prusik_reads::{GitReadEngine, ReadBudgets};
use prusik_types::{
    AccountDid, AdmissionPolicy, KnotId, Nsid, ObjectFormat, PackLimits, RepoDid, ServiceDid,
    StorageQuota, TidClock, WireError,
};
use serde::{Deserialize, Deserializer, Serialize};
pub use space::sign_space_notify_jwt;
use url::Url;

/// Default maximum packfile byte size stored inline in `RepoMetaStore`
/// (`PackMeta::inline_bytes`).
pub const DEFAULT_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;

/// Default incoming packfile byte threshold above which `git-receive-pack`
/// delegates ingestion to [`ComputeOffload`] when configured (8 MiB).
pub const DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

/// Target runtime environment profile controlling default resource limits and
/// compute-offload decode ceilings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeProfile {
    #[default]
    Native,
    Wasm,
}

impl RuntimeProfile {
    /// Returns the default [`PackLimits`] for this runtime profile.
    pub const fn default_pack_limits(self) -> PackLimits {
        match self {
            Self::Native => PackLimits::native_default(),
            Self::Wasm => PackLimits::wasm_fast_path(),
        }
    }

    /// Returns the default [`ReadBudgets`] for this runtime profile.
    pub const fn default_read_budgets(self) -> ReadBudgets {
        match self {
            Self::Native => ReadBudgets::native_default(),
            Self::Wasm => ReadBudgets::wasm_fast_path(),
        }
    }
}

fn default_service_url() -> Url {
    Url::parse("http://localhost").expect("static localhost URL is valid")
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct PackLimitsPatch {
    max_object_bytes: Option<u64>,
    max_total_inflated_bytes: Option<u64>,
    max_objects: Option<usize>,
    max_pack_bytes: Option<u64>,
    max_delta_depth: Option<usize>,
}

impl PackLimitsPatch {
    fn apply_to(self, mut base: PackLimits) -> PackLimits {
        if let Some(v) = self.max_object_bytes {
            base.max_object_bytes = v;
        }
        if let Some(v) = self.max_total_inflated_bytes {
            base.max_total_inflated_bytes = v;
        }
        if let Some(v) = self.max_objects {
            base.max_objects = v;
        }
        if let Some(v) = self.max_pack_bytes {
            base.max_pack_bytes = v;
        }
        if let Some(v) = self.max_delta_depth {
            base.max_delta_depth = v;
        }
        base
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct CompactionPolicyPatch {
    min_l0_packs: Option<usize>,
    max_l0_bytes: Option<u64>,
    retire_grace_secs: Option<i64>,
}

impl CompactionPolicyPatch {
    fn apply_to(self, mut base: CompactionPolicy) -> CompactionPolicy {
        if let Some(v) = self.min_l0_packs {
            base.min_l0_packs = v;
        }
        if let Some(v) = self.max_l0_bytes {
            base.max_l0_bytes = v;
        }
        if let Some(v) = self.retire_grace_secs {
            base.retire_grace_secs = v;
        }
        base
    }
}

fn deserialize_nullable_u64<'de, D>(deserializer: D) -> Result<Option<Option<u64>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<u64>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ReadBudgetsPatch {
    max_blob_bytes: Option<u64>,
    max_diff_blob_bytes: Option<u64>,
    max_blame_bytes: Option<u64>,
    max_blame_runs: Option<usize>,
    max_blame_steps: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_nullable_u64")]
    blame_timeout_micros: Option<Option<u64>>,
    max_tree_last_commit_steps: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_nullable_u64")]
    tree_last_commit_timeout_micros: Option<Option<u64>>,
    max_path_log_steps: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_nullable_u64")]
    path_log_timeout_micros: Option<Option<u64>>,
    max_archive_bytes: Option<u64>,
    max_language_files: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_nullable_u64")]
    language_timeout_micros: Option<Option<u64>>,
    max_object_cache_entries: Option<usize>,
}

impl ReadBudgetsPatch {
    fn apply_to(self, mut base: ReadBudgets) -> ReadBudgets {
        if let Some(v) = self.max_blob_bytes {
            base.max_blob_bytes = v;
        }
        if let Some(v) = self.max_diff_blob_bytes {
            base.max_diff_blob_bytes = v;
        }
        if let Some(v) = self.max_blame_bytes {
            base.max_blame_bytes = v;
        }
        if let Some(v) = self.max_blame_runs {
            base.max_blame_runs = v;
        }
        if let Some(v) = self.max_blame_steps {
            base.max_blame_steps = v;
        }
        if let Some(v) = self.blame_timeout_micros {
            base.blame_timeout_micros = v;
        }
        if let Some(v) = self.max_tree_last_commit_steps {
            base.max_tree_last_commit_steps = v;
        }
        if let Some(v) = self.tree_last_commit_timeout_micros {
            base.tree_last_commit_timeout_micros = v;
        }
        if let Some(v) = self.max_path_log_steps {
            base.max_path_log_steps = v;
        }
        if let Some(v) = self.path_log_timeout_micros {
            base.path_log_timeout_micros = v;
        }
        if let Some(v) = self.max_archive_bytes {
            base.max_archive_bytes = v;
        }
        if let Some(v) = self.max_language_files {
            base.max_language_files = v;
        }
        if let Some(v) = self.language_timeout_micros {
            base.language_timeout_micros = v;
        }
        if let Some(v) = self.max_object_cache_entries {
            base.max_object_cache_entries = v;
        }
        base
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawKnotSettings {
    hostname: String,
    service_url: Option<Url>,
    admins: Vec<AccountDid>,
    plc_url: Option<String>,
    default_object_format: Option<ObjectFormat>,
    admission: Option<AdmissionPolicy>,
    crawlers: Vec<String>,
    contact_email: Option<String>,
    privacy_policy_url: Option<String>,
    terms_of_service_url: Option<String>,
    trusted_indexers: Vec<ServiceDid>,
    storage_quota: Option<StorageQuota>,
    pack_limits: Option<PackLimitsPatch>,
    read_budgets: Option<ReadBudgetsPatch>,
    inline_pack_threshold_bytes: Option<u64>,
    compaction_policy: Option<CompactionPolicyPatch>,
    compute_offload_enabled: bool,
    compute_offload_threshold_bytes: Option<u64>,
    runtime_profile: Option<RuntimeProfile>,
    legacy_admin_secret: Option<String>,
    ssh_gateway_secret: Option<String>,
}

impl RawKnotSettings {
    fn resolve(self, default_profile: RuntimeProfile) -> KnotSettings {
        let runtime_profile = self.runtime_profile.unwrap_or(default_profile);
        let base_limits = runtime_profile.default_pack_limits();
        let pack_limits = match self.pack_limits {
            Some(patch) => patch.apply_to(base_limits),
            None => base_limits,
        };
        let base_budgets = runtime_profile.default_read_budgets();
        let read_budgets = match self.read_budgets {
            Some(patch) => patch.apply_to(base_budgets),
            None => base_budgets,
        };
        let compaction_policy = match self.compaction_policy {
            Some(patch) => patch.apply_to(CompactionPolicy::default()),
            None => CompactionPolicy::default(),
        };

        KnotSettings {
            hostname: self.hostname,
            service_url: self.service_url.unwrap_or_else(default_service_url),
            admins: self.admins,
            plc_url: self
                .plc_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_PLC_DIRECTORY.to_owned()),
            default_object_format: self.default_object_format.unwrap_or(ObjectFormat::Sha256),
            admission: self.admission.unwrap_or_default(),
            crawlers: self.crawlers,
            contact_email: self.contact_email.filter(|s| !s.is_empty()),
            privacy_policy_url: self.privacy_policy_url.filter(|s| !s.is_empty()),
            terms_of_service_url: self.terms_of_service_url.filter(|s| !s.is_empty()),
            trusted_indexers: self.trusted_indexers,
            storage_quota: self.storage_quota.unwrap_or_else(StorageQuota::unlimited),
            pack_limits,
            read_budgets,
            inline_pack_threshold_bytes: self
                .inline_pack_threshold_bytes
                .unwrap_or(DEFAULT_INLINE_PACK_THRESHOLD_BYTES),
            compaction_policy,
            compute_offload_enabled: self.compute_offload_enabled,
            compute_offload_threshold_bytes: self
                .compute_offload_threshold_bytes
                .unwrap_or(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES),
            runtime_profile,
            legacy_admin_secret: self.legacy_admin_secret.filter(|s| !s.is_empty()),
            ssh_gateway_secret: self.ssh_gateway_secret.filter(|s| !s.is_empty()),
        }
    }
}

/// Canonical serializable configuration shared across native (`prusik-server`)
/// and Workers (`prusik-wasm`) deployments.
///
/// Defaults `default_object_format` to [`ObjectFormat::Sha256`]. When
/// `runtime_profile` is [`RuntimeProfile::Wasm`] and `pack_limits` fields are
/// omitted during deserialization, they default to
/// [`PackLimits::wasm_fast_path`].
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct KnotSettings {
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
    /// Knot-wide trusted indexer services permitted to hold private space read
    /// leases and register notify webhooks.
    pub trusted_indexers: Vec<ServiceDid>,
    /// Optional per-repository and per-owner storage byte quotas (default:
    /// unlimited).
    pub storage_quota: StorageQuota,
    pub pack_limits: PackLimits,
    pub read_budgets: ReadBudgets,
    pub inline_pack_threshold_bytes: u64,
    /// Thresholds and retirement grace window for LSM packfile compaction.
    pub compaction_policy: CompactionPolicy,
    /// Indicates whether compute offload should be wired when available in the
    /// host runtime (e.g., Cloudflare Containers / external HTTP offload).
    pub compute_offload_enabled: bool,
    /// Incoming packfile size threshold for delegating `git-receive-pack` to
    /// [`KnotConfig::compute_offload`] (default: 8 MiB).
    pub compute_offload_threshold_bytes: u64,
    pub runtime_profile: RuntimeProfile,
    /// Optional legacy HTTP Basic admin password (`admin:<secret>`) enabling
    /// legacy admin and foster endpoints.
    pub legacy_admin_secret: Option<String>,
    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik-ssh-gateway`.
    pub ssh_gateway_secret: Option<String>,
}

impl Default for KnotSettings {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            service_url: default_service_url(),
            admins: Vec::new(),
            plc_url: DEFAULT_PLC_DIRECTORY.to_owned(),
            default_object_format: ObjectFormat::Sha256,
            admission: AdmissionPolicy::Closed,
            crawlers: Vec::new(),
            contact_email: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
            trusted_indexers: Vec::new(),
            storage_quota: StorageQuota::unlimited(),
            pack_limits: PackLimits::native_default(),
            read_budgets: ReadBudgets::default(),
            inline_pack_threshold_bytes: DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
            compaction_policy: CompactionPolicy::default(),
            compute_offload_enabled: false,
            compute_offload_threshold_bytes: DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
            runtime_profile: RuntimeProfile::Native,
            legacy_admin_secret: None,
            ssh_gateway_secret: None,
        }
    }
}

impl<'de> Deserialize<'de> for KnotSettings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawKnotSettings::deserialize(deserializer)?;
        Ok(raw.resolve(RuntimeProfile::Native))
    }
}

impl fmt::Debug for KnotSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnotSettings")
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
            .field("trusted_indexers", &self.trusted_indexers)
            .field("storage_quota", &self.storage_quota)
            .field("pack_limits", &self.pack_limits)
            .field("read_budgets", &self.read_budgets)
            .field(
                "inline_pack_threshold_bytes",
                &self.inline_pack_threshold_bytes,
            )
            .field("compaction_policy", &self.compaction_policy)
            .field("compute_offload_enabled", &self.compute_offload_enabled)
            .field(
                "compute_offload_threshold_bytes",
                &self.compute_offload_threshold_bytes,
            )
            .field("runtime_profile", &self.runtime_profile)
            .field(
                "legacy_admin_secret",
                &self.legacy_admin_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "ssh_gateway_secret",
                &self.ssh_gateway_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl KnotSettings {
    /// Creates settings with sensible defaults for `hostname` and
    /// `service_url` under [`RuntimeProfile::Native`].
    pub fn new(hostname: impl Into<String>, service_url: Url) -> Self {
        Self::for_profile(hostname, service_url, RuntimeProfile::Native)
    }

    /// Creates settings with defaults tailored to `runtime_profile`.
    pub fn for_profile(
        hostname: impl Into<String>,
        service_url: Url,
        runtime_profile: RuntimeProfile,
    ) -> Self {
        Self {
            hostname: hostname.into(),
            service_url,
            pack_limits: runtime_profile.default_pack_limits(),
            read_budgets: runtime_profile.default_read_budgets(),
            runtime_profile,
            ..Self::default()
        }
    }

    /// Deserializes [`KnotSettings`] from JSON, falling back to
    /// `default_profile` (and its default `pack_limits`) when
    /// `runtime_profile` is omitted from the JSON payload.
    pub fn from_json_for_profile(
        json: &str,
        default_profile: RuntimeProfile,
    ) -> Result<Self, serde_json::Error> {
        let raw: RawKnotSettings = serde_json::from_str(json)?;
        Ok(raw.resolve(default_profile))
    }

    /// Returns the PLC directory URL used for identity resolution.
    pub fn plc_directory_url(&self) -> Url {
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

/// Runtime configuration for a Tangled 1.0 [`KnotService`] instance, pairing
/// serializable [`KnotSettings`] with an optional [`ComputeOffload`] backend.
#[derive(Clone)]
pub struct KnotConfig {
    pub settings: KnotSettings,
    /// Optional compute offload backend (Cloudflare Containers / Cloud Run /
    /// Lambda / split compute worker).
    pub compute_offload: Option<Arc<dyn ComputeOffload>>,
}

impl Deref for KnotConfig {
    type Target = KnotSettings;

    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

impl DerefMut for KnotConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}

impl fmt::Debug for KnotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnotConfig")
            .field("settings", &self.settings)
            .field("compute_offload_wired", &self.compute_offload.is_some())
            .finish()
    }
}

impl KnotConfig {
    /// Creates a config with sensible defaults for `hostname` and
    /// `service_url`.
    pub fn new(hostname: impl Into<String>, service_url: Url) -> Self {
        Self {
            settings: KnotSettings::new(hostname, service_url),
            compute_offload: None,
        }
    }

    /// Validates and wraps a deserialized [`KnotSettings`] into a
    /// [`KnotConfig`].
    pub fn from_settings(settings: KnotSettings) -> Result<Self, String> {
        if settings.hostname.trim().is_empty() {
            return Err("hostname must not be empty".to_owned());
        }
        Ok(Self {
            settings,
            compute_offload: None,
        })
    }

    pub fn with_compute_offload(
        mut self,
        offload: Arc<dyn ComputeOffload>,
        threshold_bytes: u64,
    ) -> Self {
        self.compute_offload = Some(offload);
        self.settings.compute_offload_enabled = true;
        self.settings.compute_offload_threshold_bytes = threshold_bytes;
        self
    }

    pub fn with_storage_quota(mut self, quota: StorageQuota) -> Self {
        self.settings.storage_quota = quota;
        self
    }

    pub fn with_legacy_admin_secret(mut self, secret: impl Into<String>) -> Self {
        self.settings.legacy_admin_secret = Some(secret.into());
        self
    }

    pub fn with_ssh_gateway_secret(mut self, secret: impl Into<String>) -> Self {
        let secret = secret.into();
        self.settings.ssh_gateway_secret = (!secret.is_empty()).then_some(secret);
        self
    }

    pub fn with_trusted_indexers(mut self, indexers: Vec<ServiceDid>) -> Self {
        self.settings.trusted_indexers = indexers;
        self
    }

    pub fn with_compaction_policy(mut self, policy: CompactionPolicy) -> Self {
        self.settings.compaction_policy = policy;
        self
    }

    pub fn with_runtime_profile(mut self, profile: RuntimeProfile) -> Self {
        self.settings.runtime_profile = profile;
        self
    }
}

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
    pub(crate) config: KnotConfig,
    pub(crate) knot_id: KnotId,
    pub(crate) objects: Arc<dyn ObjectStore>,
    pub(crate) meta: Arc<dyn RepoMetaStore>,
    pub(crate) registry: Arc<dyn RegistryStore>,
    pub(crate) firehose: Arc<dyn FirehoseHub>,
    pub(crate) http: Arc<dyn HttpClient>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) signer: Arc<dyn Signer>,
    pub(crate) identities: Arc<IdentityCache>,
    pub(crate) tid_clock: TidClock,
    pub(crate) last_lease_version: AtomicU64,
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
            tid_clock,
            last_lease_version: AtomicU64::new(0),
        })
    }

    /// Replaces the service's [`IdentityCache`] (e.g., to reuse a warm
    /// isolate-level DID/handle cache across requests in Cloudflare Workers).
    pub fn with_identity_cache(mut self, identities: Arc<IdentityCache>) -> Self {
        self.identities = identities;
        self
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

    pub fn identities_arc(&self) -> Arc<IdentityCache> {
        Arc::clone(&self.identities)
    }

    pub fn http(&self) -> &Arc<dyn HttpClient> {
        &self.http
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn firehose(&self) -> &Arc<dyn FirehoseHub> {
        &self.firehose
    }

    pub fn objects(&self) -> &Arc<dyn ObjectStore> {
        &self.objects
    }

    /// Mints a short-lived (60s) knot-signed ATProto Service JWT for outbound
    /// service-to-service XRPC calls (such as private-space notify webhooks
    /// and queue retries).
    pub fn sign_service_jwt(&self, audience: &str, lxm: &Nsid) -> CoreResult<String> {
        sign_space_notify_jwt(
            self.signer.as_ref(),
            &self.knot_id,
            self.clock.as_ref(),
            self.entropy.as_ref(),
            audience,
            lxm,
        )
    }

    /// Builds a [`ComputeContext`] backed by this service's port handles.
    pub fn compute_context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects),
            meta: Arc::clone(&self.meta),
            registry: Arc::clone(&self.registry),
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            compaction_policy: self.config.compaction_policy,
            inline_pack_threshold_bytes: self.config.inline_pack_threshold_bytes,
            pack_limits: self.config.pack_limits,
        }
    }

    /// Exports a repository's Git metadata snapshot and uploads it to
    /// [`ObjectStore`] at `staging/snapshots/<repo>/<tid>.json`.
    pub(crate) async fn stage_git_snapshot(&self, repo: &RepoDid) -> CoreResult<String> {
        let snapshot = self.meta.export_git_snapshot(repo).await?;
        self.upload_git_snapshot(repo, &snapshot).await
    }

    /// Exports and stages a repository's Git metadata snapshot to
    /// [`ObjectStore`] when supported by `self.meta`, returning `Ok(None)` if
    /// `export_git_snapshot` returns [`PortError::Unsupported`].
    pub(crate) async fn stage_git_snapshot_if_supported(
        &self,
        repo: &RepoDid,
    ) -> CoreResult<Option<String>> {
        let snapshot = match self.meta.export_git_snapshot(repo).await {
            Ok(snapshot) => snapshot,
            Err(PortError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(CoreError::from(err)),
        };
        self.upload_git_snapshot(repo, &snapshot).await.map(Some)
    }

    async fn upload_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot: &prusik_ports::RepoGitSnapshot,
    ) -> CoreResult<String> {
        let snapshot_bytes = serde_json::to_vec(snapshot).map_err(|err| {
            CoreError::new(WireError::internal(format!(
                "failed to serialize git snapshot: {err}"
            )))
        })?;
        let snapshot_key = format!("staging/snapshots/{repo}/{}.json", self.next_tid());
        self.objects
            .put(
                &snapshot_key,
                bytes::Bytes::from(snapshot_bytes),
                PutOptions {
                    content_type: Some("application/json".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await?;
        Ok(snapshot_key)
    }

    pub(crate) async fn delete_staged_objects_best_effort(&self, repo: &RepoDid, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        if let Err(err) = self.objects.delete_batch(keys).await {
            tracing::warn!(
                repo = %repo,
                keys = ?keys,
                error = %err,
                "failed to clean up staged object-store artifacts"
            );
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
            let snapshot_key = self.stage_git_snapshot_if_supported(repo).await?;
            let req = CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(hosted.object_format),
                extra_roots: Vec::new(),
                inline_threshold_bytes: Some(self.config.inline_pack_threshold_bytes),
                retire_grace_secs: Some(self.config.compaction_policy.retire_grace_secs),
                git_snapshot: None,
                snapshot_key: snapshot_key.clone(),
            };
            let offload_res = offload.run_compaction(req).await;
            if let Some(key) = snapshot_key {
                self.delete_staged_objects_best_effort(repo, &[key]).await;
            }
            match offload_res {
                Ok(mut summary) => {
                    if let Some(swap_tx) = summary.swap_tx.take() {
                        let remote_key = swap_tx
                            .new_pack
                            .inline_bytes
                            .is_none()
                            .then(|| pack_object_key(repo, &swap_tx.new_pack.pack_id));
                        if let Err(err) = self.meta.apply_compaction(repo, swap_tx).await {
                            if let Some(key) = remote_key {
                                self.delete_staged_objects_best_effort(repo, &[key]).await;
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
        GitReadEngine::new(repo.did.clone(), reader, meta)
            .with_clock(Arc::clone(&self.clock))
            .with_budgets(self.config.read_budgets)
    }
}

#[cfg(test)]
mod tests;
