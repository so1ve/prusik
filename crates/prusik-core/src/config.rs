//! Runtime configuration and serializable settings shared across native
//! (`prusik`) and Cloudflare Workers (`prusik-wasm`) deployments.

use std::collections::BTreeMap;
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

/// Target runtime environment profile controlling default resource limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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
    Url::parse("http://localhost").unwrap()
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
    compaction_policy: Option<CompactionPolicy>,
    compute_offload_threshold_bytes: Option<u64>,
    admin_secret: Option<String>,
    ssh_gateway_secret: Option<String>,
}

fn trim_non_empty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

/// Resolves a PLC directory setting (`"local"` / `"offline"` or an explicit
/// `http://`/`https://` URL) into a validated base [`Url`].
pub fn resolve_plc_directory_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.eq_ignore_ascii_case("offline")
    {
        return Url::parse(DEFAULT_PLC_DIRECTORY)
            .map_err(|err| format!("invalid default PLC directory URL: {err}"));
    }
    let url = Url::parse(trimmed).map_err(|err| format!("invalid PLC URL {raw:?}: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(format!(
            "PLC URL must use http:// or https:// with a host, got {url}"
        ));
    }

    Ok(url)
}

impl RawKnotSettings {
    fn resolve(self, profile: RuntimeProfile) -> KnotSettings {
        KnotSettings {
            hostname: self.hostname,
            service_url: self.service_url.unwrap_or_else(default_service_url),
            admins: self.admins,
            plc_url: self.plc_url.unwrap_or_default(),
            default_object_format: self.default_object_format.unwrap_or(ObjectFormat::Sha1),
            admission: self.admission.unwrap_or_default(),
            crawlers: self.crawlers,
            contact_email: self.contact_email,
            privacy_policy_url: self.privacy_policy_url,
            terms_of_service_url: self.terms_of_service_url,
            trusted_indexers: self.trusted_indexers,
            storage_quota: self.storage_quota.unwrap_or_else(StorageQuota::unlimited),
            pack_limits: profile.default_pack_limits(),
            read_budgets: profile.default_read_budgets(),
            compaction_policy: self.compaction_policy.unwrap_or_default(),
            compute_offload_threshold_bytes: self
                .compute_offload_threshold_bytes
                .unwrap_or(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES),
            admin_secret: self.admin_secret,
            ssh_gateway_secret: self.ssh_gateway_secret,
        }
        .normalize()
    }
}

fn env_trimmed<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn env_csv(env: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    let Some(raw) = env.get(key) else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_env_non_negative_u64(
    env: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<u64>, String> {
    let Some(trimmed) = env_trimmed(env, key) else {
        return Ok(None);
    };
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid {key}: expected non-negative integer, got {trimmed:?}"
        ));
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|_| format!("invalid {key}: integer out of range, got {trimmed:?}"))
}

fn parse_env_object_format(env: &BTreeMap<String, String>) -> Result<ObjectFormat, String> {
    let Some(raw) = env_trimmed(env, "PRUSIK_OBJECT_FORMAT") else {
        return Ok(ObjectFormat::Sha1);
    };
    raw.to_ascii_lowercase()
        .parse::<ObjectFormat>()
        .map_err(|_| {
            format!("invalid PRUSIK_OBJECT_FORMAT: expected \"sha1\" or \"sha256\", got {raw:?}")
        })
}

fn parse_env_admission(env: &BTreeMap<String, String>) -> Result<AdmissionPolicy, String> {
    let Some(raw) = env_trimmed(env, "PRUSIK_OPEN_ADMISSION") else {
        return Ok(AdmissionPolicy::Closed);
    };
    if raw.eq_ignore_ascii_case("false") {
        Ok(AdmissionPolicy::Closed)
    } else if raw.eq_ignore_ascii_case("true") {
        Ok(AdmissionPolicy::Open)
    } else {
        Err(format!(
            "invalid PRUSIK_OPEN_ADMISSION: expected \"true\" or \"false\", got {raw:?}"
        ))
    }
}

/// Canonical serializable configuration shared across native (`prusik`) and
/// Workers (`prusik-wasm`) deployments.
///
/// Defaults `default_object_format` to [`ObjectFormat::Sha1`], and derives
/// `pack_limits` and `read_budgets` from the target [`RuntimeProfile`].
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
    /// Incoming packfile / active pack size threshold for offloading heavy Git
    /// reads, forks, and pushes to [`KnotConfig::compute_offload`] (default:
    /// 8 MiB).
    pub compute_offload_threshold_bytes: u64,
    /// Optional HTTP Basic admin password (`admin:<secret>`) enabling admin and
    /// foster endpoints.
    pub admin_secret: Option<String>,
    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik ssh-gateway`.
    pub ssh_gateway_secret: Option<String>,
}

impl Default for KnotSettings {
    fn default() -> Self {
        RawKnotSettings::default().resolve(RuntimeProfile::Native)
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
            .field(
                "compute_offload_threshold_bytes",
                &self.compute_offload_threshold_bytes,
            )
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

    /// Deserializes [`KnotSettings`] from JSON using `profile`'s default
    /// `pack_limits` and `read_budgets`.
    pub fn from_json_for_profile(
        json: &str,
        profile: RuntimeProfile,
    ) -> Result<Self, serde_json::Error> {
        let raw: RawKnotSettings = serde_json::from_str(json)?;
        Ok(raw.resolve(profile))
    }

    /// Parses all shared `PRUSIK_*` environment variables into a validated
    /// [`KnotSettings`] using `profile`'s default `pack_limits` and
    /// `read_budgets`.
    ///
    /// Fails fast with errors naming the offending `PRUSIK_*` variable when
    /// any configured value is malformed.
    pub fn from_env_map(
        env: &BTreeMap<String, String>,
        profile: RuntimeProfile,
    ) -> Result<Self, String> {
        let hostname = env_trimmed(env, "PRUSIK_HOSTNAME")
            .unwrap_or_default()
            .to_owned();
        let service_url = match env_trimmed(env, "PRUSIK_SERVICE_URL") {
            Some(raw) => {
                Some(Url::parse(raw).map_err(|err| format!("invalid PRUSIK_SERVICE_URL: {err}"))?)
            }
            None => None,
        };

        let admins = env_csv(env, "PRUSIK_ADMINS")
            .into_iter()
            .map(|raw| {
                AccountDid::new(&raw)
                    .map_err(|err| format!("invalid PRUSIK_ADMINS entry {raw:?}: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let trusted_indexers = env_csv(env, "PRUSIK_TRUSTED_INDEXERS")
            .into_iter()
            .map(|raw| {
                ServiceDid::new(&raw)
                    .map_err(|err| format!("invalid PRUSIK_TRUSTED_INDEXERS entry {raw:?}: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let default_object_format = parse_env_object_format(env)?;
        let admission = parse_env_admission(env)?;

        let max_repo_bytes = parse_env_non_negative_u64(env, "PRUSIK_QUOTA_REPO_BYTES")?;
        let max_owner_bytes = parse_env_non_negative_u64(env, "PRUSIK_QUOTA_OWNER_BYTES")?;
        let storage_quota =
            (max_repo_bytes.is_some() || max_owner_bytes.is_some()).then_some(StorageQuota {
                max_repo_bytes,
                max_owner_bytes,
            });

        let compute_offload_threshold_bytes =
            parse_env_non_negative_u64(env, "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES")?;

        let mut compaction_policy = CompactionPolicy::default();
        if let Some(min_l0_packs) =
            parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_MIN_L0_PACKS")?
        {
            compaction_policy.min_l0_packs = usize::try_from(min_l0_packs).map_err(|_| {
                format!("invalid PRUSIK_COMPACTION_MIN_L0_PACKS: out of range ({min_l0_packs})")
            })?;
        }
        if let Some(max_l0_bytes) =
            parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_MAX_L0_BYTES")?
        {
            compaction_policy.max_l0_bytes = max_l0_bytes;
        }
        if let Some(retire_grace_secs) =
            parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_RETIRE_GRACE_SECS")?
        {
            compaction_policy.retire_grace_secs =
                i64::try_from(retire_grace_secs).map_err(|_| {
                    format!(
                        "invalid PRUSIK_COMPACTION_RETIRE_GRACE_SECS: out of range ({retire_grace_secs})"
                    )
                })?;
        }

        Ok(RawKnotSettings {
            hostname,
            service_url,
            admins,
            plc_url: env_trimmed(env, "PRUSIK_PLC_URL").map(str::to_owned),
            default_object_format: Some(default_object_format),
            admission: Some(admission),
            crawlers: env_csv(env, "PRUSIK_CRAWLERS"),
            contact_email: env_trimmed(env, "PRUSIK_CONTACT_EMAIL").map(str::to_owned),
            privacy_policy_url: env_trimmed(env, "PRUSIK_PRIVACY_POLICY_URL").map(str::to_owned),
            terms_of_service_url: env_trimmed(env, "PRUSIK_TERMS_OF_SERVICE_URL")
                .map(str::to_owned),
            trusted_indexers,
            storage_quota,
            compaction_policy: Some(compaction_policy),
            compute_offload_threshold_bytes,
            admin_secret: env_trimmed(env, "PRUSIK_ADMIN_SECRET").map(str::to_owned),
            ssh_gateway_secret: env_trimmed(env, "PRUSIK_SSH_GATEWAY_SECRET").map(str::to_owned),
        }
        .resolve(profile))
    }

    /// Normalizes whitespace-only optional fields and defaults an empty
    /// `plc_url` to [`DEFAULT_PLC_DIRECTORY`].
    pub fn normalize(mut self) -> Self {
        self.hostname = self.hostname.trim().to_owned();
        if self.plc_url.trim().is_empty() {
            self.plc_url = DEFAULT_PLC_DIRECTORY.to_owned();
        } else {
            self.plc_url = self.plc_url.trim().to_owned();
        }
        self.contact_email = trim_non_empty(self.contact_email);
        self.privacy_policy_url = trim_non_empty(self.privacy_policy_url);
        self.terms_of_service_url = trim_non_empty(self.terms_of_service_url);
        self.admin_secret = trim_non_empty(self.admin_secret);
        self.ssh_gateway_secret = trim_non_empty(self.ssh_gateway_secret);
        self
    }

    /// Returns the PLC directory URL used for identity resolution.
    pub fn plc_directory_url(&self) -> Url {
        resolve_plc_directory_url(&self.plc_url)
            .unwrap_or_else(|_| Url::parse(DEFAULT_PLC_DIRECTORY).unwrap())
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
        let settings = settings.normalize();
        if settings.hostname.is_empty() {
            return Err("hostname must not be empty".to_owned());
        }
        Ok(Self {
            settings,
            compute_offload: None,
            notify_retry: None,
        })
    }
}
