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
    pub const fn default_pack_limits(self) -> PackLimits {
        match self {
            Self::Native => PackLimits::native_default(),
            Self::Wasm => PackLimits::wasm_fast_path(),
        }
    }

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

fn trim_non_empty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn is_local_plc(raw: &str) -> bool {
    let trimmed = raw.trim();

    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.eq_ignore_ascii_case("offline")
}

/// Resolves a PLC directory setting (`"local"` / `"offline"` or an explicit
/// `http://`/`https://` URL) into a validated base [`Url`].
pub fn resolve_plc_directory_url(raw: &str) -> Result<Url, String> {
    if is_local_plc(raw) {
        return Url::parse(DEFAULT_PLC_DIRECTORY)
            .map_err(|err| format!("invalid default PLC directory URL: {err}"));
    }

    let url = Url::parse(raw.trim()).map_err(|err| format!("invalid PLC URL {raw:?}: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(format!(
            "PLC URL must use http:// or https:// with a host, got {url}"
        ));
    }

    Ok(url)
}

fn de_trimmed<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(String::deserialize(d)?.trim().to_owned())
}

fn de_trimmed_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(trim_non_empty(Option::<String>::deserialize(d)?))
}

fn de_plc_url<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(trim_non_empty(Option::<String>::deserialize(d)?)
        .unwrap_or_else(|| DEFAULT_PLC_DIRECTORY.to_owned()))
}

fn de_service_url<'de, D: Deserializer<'de>>(d: D) -> Result<Url, D::Error> {
    Ok(Option::<Url>::deserialize(d)?.unwrap_or_else(default_service_url))
}

fn de_object_format<'de, D: Deserializer<'de>>(d: D) -> Result<ObjectFormat, D::Error> {
    Ok(Option::<ObjectFormat>::deserialize(d)?.unwrap_or(ObjectFormat::Sha1))
}

fn de_opt_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    d: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn de_storage_quota<'de, D: Deserializer<'de>>(d: D) -> Result<StorageQuota, D::Error> {
    Ok(Option::<StorageQuota>::deserialize(d)?.unwrap_or_else(StorageQuota::unlimited))
}

fn de_offload_threshold<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    Ok(Option::<u64>::deserialize(d)?.unwrap_or(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES))
}

fn env_trimmed<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn env_csv(env: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    env.get(key)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn env_parsed_csv<T, E: fmt::Display>(
    env: &BTreeMap<String, String>,
    key: &str,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<Vec<T>, String> {
    env_csv(env, key)
        .into_iter()
        .map(|raw| parse(&raw).map_err(|err| format!("invalid {key} entry {raw:?}: {err}")))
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

/// Canonical serializable configuration shared across native (`prusik`) and
/// Workers (`prusik-wasm`) deployments.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnotSettings {
    #[serde(deserialize_with = "de_trimmed")]
    pub hostname: String,
    #[serde(deserialize_with = "de_service_url")]
    pub service_url: Url,
    pub admins: Vec<AccountDid>,
    /// PLC directory base URL (e.g. `https://plc.directory`), or `"local"` /
    /// `"offline"` to skip external PLC HTTP submission in tests / air-gapped
    /// knots.
    #[serde(deserialize_with = "de_plc_url")]
    pub plc_url: String,
    #[serde(deserialize_with = "de_object_format")]
    pub default_object_format: ObjectFormat,
    #[serde(deserialize_with = "de_opt_default")]
    pub admission: AdmissionPolicy,
    pub crawlers: Vec<String>,
    #[serde(deserialize_with = "de_trimmed_opt")]
    pub contact_email: Option<String>,
    #[serde(deserialize_with = "de_trimmed_opt")]
    pub privacy_policy_url: Option<String>,
    #[serde(deserialize_with = "de_trimmed_opt")]
    pub terms_of_service_url: Option<String>,
    /// Knot-wide trusted indexer services permitted to hold private space read
    /// leases and register notify webhooks.
    pub trusted_indexers: Vec<ServiceDid>,
    /// Optional per-repository and per-owner storage byte quotas (default:
    /// unlimited).
    #[serde(deserialize_with = "de_storage_quota")]
    pub storage_quota: StorageQuota,
    #[serde(skip_deserializing, default = "PackLimits::native_default")]
    pub pack_limits: PackLimits,
    #[serde(skip_deserializing, default = "ReadBudgets::native_default")]
    pub read_budgets: ReadBudgets,
    /// Thresholds and retirement grace window for LSM packfile compaction.
    #[serde(deserialize_with = "de_opt_default")]
    pub compaction_policy: CompactionPolicy,
    /// Incoming packfile / active pack size threshold for offloading heavy Git
    /// reads, forks, and pushes to [`KnotConfig::compute_offload`] (default:
    /// 8 MiB).
    #[serde(deserialize_with = "de_offload_threshold")]
    pub compute_offload_threshold_bytes: u64,
    /// Optional HTTP Basic admin password (`admin:<secret>`) enabling admin and
    /// foster endpoints.
    #[serde(deserialize_with = "de_trimmed_opt")]
    pub admin_secret: Option<String>,
    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik ssh-gateway`.
    #[serde(deserialize_with = "de_trimmed_opt")]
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
            admission: AdmissionPolicy::default(),
            crawlers: Vec::new(),
            contact_email: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
            trusted_indexers: Vec::new(),
            storage_quota: StorageQuota::unlimited(),
            pack_limits: RuntimeProfile::Native.default_pack_limits(),
            read_budgets: RuntimeProfile::Native.default_read_budgets(),
            compaction_policy: CompactionPolicy::default(),
            compute_offload_threshold_bytes: DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
            admin_secret: None,
            ssh_gateway_secret: None,
        }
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

    fn with_profile(mut self, profile: RuntimeProfile) -> Self {
        self.pack_limits = profile.default_pack_limits();
        self.read_budgets = profile.default_read_budgets();

        self
    }

    /// Deserializes [`KnotSettings`] from JSON using `profile`'s default
    /// `pack_limits` and `read_budgets`.
    pub fn from_json_for_profile(
        json: &str,
        profile: RuntimeProfile,
    ) -> Result<Self, serde_json::Error> {
        Ok(serde_json::from_str::<Self>(json)?.with_profile(profile))
    }

    /// Parses all shared `PRUSIK_*` environment variables into a validated
    /// [`KnotSettings`] using `profile`'s default `pack_limits` and
    /// `read_budgets`.
    pub fn from_env_map(
        env: &BTreeMap<String, String>,
        profile: RuntimeProfile,
    ) -> Result<Self, String> {
        let mut s = Self::default().with_profile(profile);
        if let Some(raw) = env_trimmed(env, "PRUSIK_HOSTNAME") {
            s.hostname = raw.to_owned();
        }
        if let Some(raw) = env_trimmed(env, "PRUSIK_SERVICE_URL") {
            s.service_url =
                Url::parse(raw).map_err(|err| format!("invalid PRUSIK_SERVICE_URL: {err}"))?;
        }

        s.admins = env_parsed_csv(env, "PRUSIK_ADMINS", |raw| AccountDid::new(raw))?;
        s.trusted_indexers =
            env_parsed_csv(env, "PRUSIK_TRUSTED_INDEXERS", |raw| ServiceDid::new(raw))?;

        if let Some(raw) = env_trimmed(env, "PRUSIK_OBJECT_FORMAT") {
            s.default_object_format = raw.to_ascii_lowercase().parse().map_err(|_| {
                format!(
                    "invalid PRUSIK_OBJECT_FORMAT: expected \"sha1\" or \"sha256\", got {raw:?}"
                )
            })?;
        }

        if let Some(raw) = env_trimmed(env, "PRUSIK_OPEN_ADMISSION") {
            s.admission = if raw.eq_ignore_ascii_case("true") {
                AdmissionPolicy::Open
            } else if raw.eq_ignore_ascii_case("false") {
                AdmissionPolicy::Closed
            } else {
                return Err(format!(
                    "invalid PRUSIK_OPEN_ADMISSION: expected \"true\" or \"false\", got {raw:?}"
                ));
            };
        }

        s.storage_quota = StorageQuota {
            max_repo_bytes: parse_env_non_negative_u64(env, "PRUSIK_QUOTA_REPO_BYTES")?,
            max_owner_bytes: parse_env_non_negative_u64(env, "PRUSIK_QUOTA_OWNER_BYTES")?,
        };

        if let Some(v) = parse_env_non_negative_u64(env, "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES")?
        {
            s.compute_offload_threshold_bytes = v;
        }

        if let Some(v) = parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_MIN_L0_PACKS")? {
            s.compaction_policy.min_l0_packs = usize::try_from(v).map_err(|_| {
                format!("invalid PRUSIK_COMPACTION_MIN_L0_PACKS: out of range ({v})")
            })?;
        }

        if let Some(v) = parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_MAX_L0_BYTES")? {
            s.compaction_policy.max_l0_bytes = v;
        }
        if let Some(v) = parse_env_non_negative_u64(env, "PRUSIK_COMPACTION_RETIRE_GRACE_SECS")? {
            s.compaction_policy.retire_grace_secs = i64::try_from(v).map_err(|_| {
                format!("invalid PRUSIK_COMPACTION_RETIRE_GRACE_SECS: out of range ({v})")
            })?;
        }

        if let Some(raw) = env_trimmed(env, "PRUSIK_PLC_URL") {
            s.plc_url = raw.to_owned();
        }

        s.crawlers = env_csv(env, "PRUSIK_CRAWLERS");
        s.contact_email = env_trimmed(env, "PRUSIK_CONTACT_EMAIL").map(str::to_owned);
        s.privacy_policy_url = env_trimmed(env, "PRUSIK_PRIVACY_POLICY_URL").map(str::to_owned);
        s.terms_of_service_url = env_trimmed(env, "PRUSIK_TERMS_OF_SERVICE_URL").map(str::to_owned);
        s.admin_secret = env_trimmed(env, "PRUSIK_ADMIN_SECRET").map(str::to_owned);
        s.ssh_gateway_secret = env_trimmed(env, "PRUSIK_SSH_GATEWAY_SECRET").map(str::to_owned);

        Ok(s.normalize())
    }

    /// Normalizes whitespace-only optional fields and defaults an empty
    /// `plc_url` to [`DEFAULT_PLC_DIRECTORY`].
    pub fn normalize(mut self) -> Self {
        self.hostname = self.hostname.trim().to_owned();
        self.plc_url =
            trim_non_empty(Some(self.plc_url)).unwrap_or_else(|| DEFAULT_PLC_DIRECTORY.to_owned());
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
        (!is_local_plc(&self.plc_url))
            .then(|| Url::parse(self.plc_url.trim()).ok())
            .flatten()
    }
}

/// Runtime configuration for a Tangled 1.0 [`crate::KnotService`] instance,
/// pairing serializable [`KnotSettings`] with optional [`ComputeOffload`] and
/// [`NotifyRetryQueue`] backends.
#[derive(Clone)]
pub struct KnotConfig {
    pub settings: KnotSettings,
    pub compute_offload: Option<Arc<dyn ComputeOffload>>,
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
    pub fn new(hostname: impl Into<String>, service_url: Url) -> Self {
        Self {
            settings: KnotSettings::new(hostname, service_url),
            compute_offload: None,
            notify_retry: None,
        }
    }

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
