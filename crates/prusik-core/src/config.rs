//! Runtime configuration and serializable settings shared across native
//! (`prusik`) and Cloudflare Workers (`prusik-wasm`) deployments.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use prusik_atproto::DEFAULT_PLC_DIRECTORY;
use prusik_git::CompactionPolicy;
use prusik_ports::{ComputeOffload, NotifyRetryQueue};
use prusik_reads::ReadBudgets;
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, PackLimits, ServiceDid, StorageQuota,
};
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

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

fn deserialize_compaction_policy<'de, D>(deserializer: D) -> Result<CompactionPolicy, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(patch) =
        Option::<serde_json::Map<String, serde_json::Value>>::deserialize(deserializer)?
    else {
        return Ok(CompactionPolicy::default());
    };
    let mut merged = serde_json::to_value(CompactionPolicy::default())
        .expect("CompactionPolicy serializes to JSON object");
    if let Some(obj) = merged.as_object_mut() {
        obj.extend(patch);
    }
    serde_json::from_value(merged).map_err(serde::de::Error::custom)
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
    #[serde(deserialize_with = "deserialize_compaction_policy")]
    compaction_policy: CompactionPolicy,
    compute_offload_enabled: bool,
    compute_offload_threshold_bytes: Option<u64>,
    runtime_profile: Option<RuntimeProfile>,
    admin_secret: Option<String>,
    ssh_gateway_secret: Option<String>,
}

impl RawKnotSettings {
    fn resolve(self, default_profile: RuntimeProfile) -> KnotSettings {
        let runtime_profile = self.runtime_profile.unwrap_or(default_profile);

        KnotSettings {
            hostname: self.hostname,
            service_url: self.service_url.unwrap_or_else(default_service_url),
            admins: self.admins,
            plc_url: self
                .plc_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_PLC_DIRECTORY.to_owned()),
            default_object_format: self.default_object_format.unwrap_or(ObjectFormat::Sha1),
            admission: self.admission.unwrap_or_default(),
            crawlers: self.crawlers,
            contact_email: self.contact_email.filter(|s| !s.is_empty()),
            privacy_policy_url: self.privacy_policy_url.filter(|s| !s.is_empty()),
            terms_of_service_url: self.terms_of_service_url.filter(|s| !s.is_empty()),
            trusted_indexers: self.trusted_indexers,
            storage_quota: self.storage_quota.unwrap_or_else(StorageQuota::unlimited),
            pack_limits: runtime_profile.default_pack_limits(),
            read_budgets: runtime_profile.default_read_budgets(),
            compaction_policy: self.compaction_policy,
            compute_offload_enabled: self.compute_offload_enabled,
            compute_offload_threshold_bytes: self
                .compute_offload_threshold_bytes
                .unwrap_or(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES),
            runtime_profile,
            admin_secret: self.admin_secret.filter(|s| !s.is_empty()),
            ssh_gateway_secret: self.ssh_gateway_secret.filter(|s| !s.is_empty()),
        }
    }
}

/// Canonical serializable configuration shared across native (`prusik`) and
/// Workers (`prusik-wasm`) deployments.
///
/// Defaults `default_object_format` to [`ObjectFormat::Sha1`], and derives
/// `pack_limits` and `read_budgets` from `runtime_profile`.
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
    /// Thresholds and retirement grace window for LSM packfile compaction.
    pub compaction_policy: CompactionPolicy,
    /// Indicates whether compute offload should be wired when available in the
    /// host runtime (e.g., Cloudflare Containers / external HTTP offload).
    pub compute_offload_enabled: bool,
    /// Incoming packfile size threshold for delegating `git-receive-pack` to
    /// [`KnotConfig::compute_offload`] (default: 8 MiB).
    pub compute_offload_threshold_bytes: u64,
    pub runtime_profile: RuntimeProfile,
    /// Optional HTTP Basic admin password (`admin:<secret>`) enabling admin and
    /// foster endpoints.
    pub admin_secret: Option<String>,
    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik ssh-gateway`.
    pub ssh_gateway_secret: Option<String>,
}

impl Default for KnotSettings {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            service_url: default_service_url(),
            admins: Vec::new(),
            plc_url: DEFAULT_PLC_DIRECTORY.to_owned(),
            default_object_format: ObjectFormat::Sha1,
            admission: AdmissionPolicy::Closed,
            crawlers: Vec::new(),
            contact_email: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
            trusted_indexers: Vec::new(),
            storage_quota: StorageQuota::unlimited(),
            pack_limits: PackLimits::native_default(),
            read_budgets: ReadBudgets::default(),
            compaction_policy: CompactionPolicy::default(),
            compute_offload_enabled: false,
            compute_offload_threshold_bytes: DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
            runtime_profile: RuntimeProfile::Native,
            admin_secret: None,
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
            .field("compaction_policy", &self.compaction_policy)
            .field("compute_offload_enabled", &self.compute_offload_enabled)
            .field(
                "compute_offload_threshold_bytes",
                &self.compute_offload_threshold_bytes,
            )
            .field("runtime_profile", &self.runtime_profile)
            .field(
                "admin_secret",
                &self.admin_secret.as_ref().map(|_| "<redacted>"),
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
        Self {
            hostname: hostname.into(),
            service_url,
            ..Self::default()
        }
    }

    /// Deserializes [`KnotSettings`] from JSON, falling back to
    /// `default_profile` (and its default `pack_limits` / `read_budgets`) when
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

/// Runtime configuration for a Tangled 1.0 [`crate::KnotService`] instance,
/// pairing serializable [`KnotSettings`] with optional [`ComputeOffload`] and
/// [`NotifyRetryQueue`] backends.
#[derive(Clone)]
pub struct KnotConfig {
    pub settings: KnotSettings,
    /// Optional compute offload backend (Cloudflare Containers / Cloud Run /
    /// Lambda / split compute worker).
    pub compute_offload: Option<Arc<dyn ComputeOffload>>,
    /// Optional asynchronous retry queue for failed private-space notify
    /// webhooks (Cloudflare Queues / native background worker).
    pub notify_retry: Option<Arc<dyn NotifyRetryQueue>>,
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
            .field("notify_retry_wired", &self.notify_retry.is_some())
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
            notify_retry: None,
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
            notify_retry: None,
        })
    }
}
