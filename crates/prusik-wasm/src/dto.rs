//! JSON data transfer objects exchanged between `prusik-wasm` and the
//! JavaScript/TypeScript `HostBridge`.
//!
//! Conventions enforced across every DTO:
//! - Raw binary payloads (`Bytes` / `Vec<u8>`) use standard padded Base64
//!   strings in fields suffixed with `_b64`.
//! - Git [`Oid`] values are lowercase hex strings (40 chars for SHA-1, 64 chars
//!   for SHA-256).
//! - ATProto [`RecordCid`] and [`BlobCid`] values are plain CID strings (never
//!   `{"$link": "..."}`).
//! - RPC responses use `{ "ok": T } | { "err": PortErrorDto }` envelopes.

use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use prusik_core::{
    CoreRequest, DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
    KnotConfig,
};
use prusik_git::CompactionPolicy;
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, CompactionSwapTx,
    FirehoseFrame, HostedRepo, ListRecordsQuery, OutboxEntry, PackLocation, PackMeta, PackState,
    PortError, PresignMethod, PresignRequest, PrivateOp, PrivateOpsPage, PushCommitResult,
    PushCommitTx, PutOptions, RecordCommitResult, RecordCommitTx, RecordWrite, RecordWriteKind,
    RefSnapshot, RefUpdate, RepoPatch, SignedAtCommit, SocialRecordMeta, StoredBlobMeta,
    StoredRecord, SwapCondition,
};
use prusik_reads::ReadBudgets;
use prusik_types::{
    AccountDid, AdmissionPolicy, BlobCid, BranchName, ContributionPolicy, ObjectFormat, Oid,
    PackLimits, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, RepoName,
    RepoRkey, ServiceDid, StorageQuota, Tid, UnixSeconds, Visibility,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

/// Encodes raw bytes as standard padded Base64.
pub fn encode_b64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

/// Decodes a standard padded Base64 string into [`Bytes`].
pub fn decode_b64(raw: &str) -> Result<Bytes, PortError> {
    BASE64_STANDARD
        .decode(raw)
        .map(Bytes::from)
        .map_err(|err| PortError::Corrupt(format!("invalid base64 payload: {err}")))
}

mod opt_nullable {
    use super::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T, S>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        match value {
            Some(Some(inner)) => serializer.serialize_some(inner),
            Some(None) | None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}

/// Typed [`PortError`] wire representation returned inside RPC error envelopes
/// or structured JS bridge errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum PortErrorDto {
    NotFound {
        message: String,
    },
    AlreadyExists {
        message: String,
    },
    CasConflict {
        message: String,
    },
    InvalidSwap {
        uri: String,
        current_cid: String,
        message: String,
    },
    InvalidInput {
        message: String,
    },
    QuotaExceeded {
        message: String,
    },
    Unauthorized {
        message: String,
    },
    Unavailable {
        message: String,
    },
    Timeout {
        message: String,
    },
    BlockedHost {
        message: String,
    },
    TooLarge {
        limit: u64,
    },
    Unsupported {
        message: String,
    },
    Corrupt {
        message: String,
    },
    Internal {
        message: String,
    },
}

impl PortErrorDto {
    /// Converts this wire error into a domain [`PortError`].
    pub fn into_port_error(self) -> PortError {
        match self {
            Self::NotFound { message } => PortError::NotFound(message),
            Self::AlreadyExists { message } => PortError::AlreadyExists(message),
            Self::CasConflict { message } => PortError::CasConflict(message),
            Self::InvalidSwap {
                uri,
                current_cid,
                message,
            } => match RecordCid::parse(&current_cid) {
                Some(cid) => PortError::InvalidSwap {
                    uri,
                    current_cid: cid,
                    message,
                },
                None => PortError::Corrupt(format!(
                    "invalid current_cid in invalid_swap error: {current_cid}"
                )),
            },
            Self::InvalidInput { message } => PortError::InvalidInput(message),
            Self::QuotaExceeded { message } => PortError::QuotaExceeded(message),
            Self::Unauthorized { message } => PortError::Unauthorized(message),
            Self::Unavailable { message } => PortError::Unavailable(message),
            Self::Timeout { message } => PortError::Timeout(message),
            Self::BlockedHost { message } => PortError::BlockedHost(message),
            Self::TooLarge { limit } => PortError::TooLarge { limit },
            Self::Unsupported { message } => PortError::Unsupported(message),
            Self::Corrupt { message } => PortError::Corrupt(message),
            Self::Internal { message } => PortError::Internal(message),
        }
    }

    /// Converts a domain [`PortError`] into its wire representation.
    pub fn from_port_error(err: &PortError) -> Self {
        match err {
            PortError::NotFound(message) => Self::NotFound {
                message: message.clone(),
            },
            PortError::AlreadyExists(message) => Self::AlreadyExists {
                message: message.clone(),
            },
            PortError::CasConflict(message) => Self::CasConflict {
                message: message.clone(),
            },
            PortError::InvalidSwap {
                uri,
                current_cid,
                message,
            } => Self::InvalidSwap {
                uri: uri.clone(),
                current_cid: current_cid.to_string(),
                message: message.clone(),
            },
            PortError::InvalidInput(message) => Self::InvalidInput {
                message: message.clone(),
            },
            PortError::QuotaExceeded(message) => Self::QuotaExceeded {
                message: message.clone(),
            },
            PortError::Unauthorized(message) => Self::Unauthorized {
                message: message.clone(),
            },
            PortError::Unavailable(message) => Self::Unavailable {
                message: message.clone(),
            },
            PortError::Timeout(message) => Self::Timeout {
                message: message.clone(),
            },
            PortError::BlockedHost(message) => Self::BlockedHost {
                message: message.clone(),
            },
            PortError::TooLarge { limit } => Self::TooLarge { limit: *limit },
            PortError::Unsupported(message) => Self::Unsupported {
                message: message.clone(),
            },
            PortError::Corrupt(message) => Self::Corrupt {
                message: message.clone(),
            },
            PortError::Internal(message) => Self::Internal {
                message: message.clone(),
            },
        }
    }
}

/// Standard JSON envelope returned by `repoRpc`, `registryRpc`, and
/// `firehoseRpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcEnvelope<T> {
    Ok(T),
    Err(PortErrorDto),
}

impl<T> RpcEnvelope<T> {
    pub fn into_result(self) -> Result<T, PortError> {
        match self {
            Self::Ok(val) => Ok(val),
            Self::Err(err) => Err(err.into_port_error()),
        }
    }
}

/// Inbound HTTP request descriptor passed to `handle_http`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmHttpRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

impl WasmHttpRequest {
    pub fn into_core_request(self, body: Vec<u8>) -> Result<CoreRequest, String> {
        let method = Method::from_str(&self.method)
            .map_err(|err| format!("invalid HTTP method {:?}: {err}", self.method))?;
        let mut headers = HeaderMap::with_capacity(self.headers.len());
        for (name, value) in self.headers {
            let Ok(hname) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            let Ok(hval) = HeaderValue::from_str(&value) else {
                continue;
            };
            headers.append(hname, hval);
        }
        Ok(CoreRequest {
            method,
            path: self.path,
            query: self.query,
            headers,
            body: Bytes::from(body),
        })
    }
}

/// Descriptor telling the Cloudflare Worker shell to stream the response body
/// directly from R2 (`env.OBJECTS.get(key, { range: { offset, length } })`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R2StreamSpec {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
}

/// Serializes an [`http::HeaderMap`] into JSON `[[name, value], ...]`.
pub fn serialize_headers_json(headers: &HeaderMap) -> Result<String, String> {
    let pairs: Vec<(&str, String)> = headers
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s.to_owned())))
        .collect();
    serde_json::to_string(&pairs).map_err(|err| format!("failed to serialize headers: {err}"))
}

/// Parses JSON `[[name, value], ...]` into an [`http::HeaderMap`].
pub fn deserialize_headers_json(raw: &str) -> Result<HeaderMap, PortError> {
    let pairs: Vec<(String, String)> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid headersJson: {err}")))?;
    let mut headers = HeaderMap::with_capacity(pairs.len());
    for (name, value) in pairs {
        let Ok(hname) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(hval) = HeaderValue::from_str(&value) else {
            continue;
        };
        headers.append(hname, hval);
    }
    Ok(headers)
}

/// Optional overrides for [`PackLimits`] (defaults to
/// [`PackLimits::wasm_fast_path`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackLimitsOverride {
    #[serde(default)]
    pub max_object_bytes: Option<u64>,
    #[serde(default)]
    pub max_total_inflated_bytes: Option<u64>,
    #[serde(default)]
    pub max_objects: Option<usize>,
    #[serde(default)]
    pub max_pack_bytes: Option<u64>,
    #[serde(default)]
    pub max_delta_depth: Option<usize>,
}

impl PackLimitsOverride {
    pub fn apply_to(self, mut base: PackLimits) -> PackLimits {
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

/// Optional overrides for [`ReadBudgets`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReadBudgetsOverride {
    #[serde(default)]
    pub max_blob_bytes: Option<u64>,
    #[serde(default)]
    pub max_diff_blob_bytes: Option<u64>,
    #[serde(default)]
    pub max_blame_bytes: Option<u64>,
    #[serde(default)]
    pub max_blame_runs: Option<usize>,
    #[serde(default)]
    pub max_blame_steps: Option<usize>,
    #[serde(default, with = "opt_nullable")]
    pub blame_timeout_micros: Option<Option<u64>>,
    #[serde(default)]
    pub max_tree_last_commit_steps: Option<usize>,
    #[serde(default, with = "opt_nullable")]
    pub tree_last_commit_timeout_micros: Option<Option<u64>>,
    #[serde(default)]
    pub max_path_log_steps: Option<usize>,
    #[serde(default, with = "opt_nullable")]
    pub path_log_timeout_micros: Option<Option<u64>>,
    #[serde(default)]
    pub max_archive_bytes: Option<u64>,
    #[serde(default)]
    pub max_language_files: Option<usize>,
    #[serde(default, with = "opt_nullable")]
    pub language_timeout_micros: Option<Option<u64>>,
    #[serde(default)]
    pub max_object_cache_entries: Option<usize>,
}

impl ReadBudgetsOverride {
    pub fn apply_to(self, mut base: ReadBudgets) -> ReadBudgets {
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

/// JSON configuration passed into `handle_http` and `flush_repo_outbox`.
///
/// Defaults `pack_limits` to [`PackLimits::wasm_fast_path`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmKnotConfig {
    pub hostname: String,
    pub service_url: String,
    #[serde(default)]
    pub admins: Vec<String>,
    #[serde(default)]
    pub plc_url: Option<String>,
    #[serde(default)]
    pub default_object_format: Option<ObjectFormat>,
    #[serde(default)]
    pub admission: Option<AdmissionPolicy>,
    #[serde(default)]
    pub crawlers: Vec<String>,
    #[serde(default)]
    pub contact_email: Option<String>,
    #[serde(default)]
    pub privacy_policy_url: Option<String>,
    #[serde(default)]
    pub terms_of_service_url: Option<String>,
    #[serde(default)]
    pub pack_limits: Option<PackLimitsOverride>,
    #[serde(default)]
    pub read_budgets: Option<ReadBudgetsOverride>,
    #[serde(default)]
    pub inline_pack_threshold_bytes: Option<u64>,
    #[serde(default)]
    pub storage_quota: Option<StorageQuota>,
    #[serde(default)]
    pub legacy_admin_secret: Option<String>,
    #[serde(default)]
    pub trusted_indexers: Vec<String>,
    #[serde(default)]
    pub compute_offload_threshold_bytes: Option<u64>,
    #[serde(default)]
    pub compute_offload_enabled: bool,
    #[serde(default)]
    pub compaction_policy: Option<CompactionPolicy>,
}

impl WasmKnotConfig {
    pub fn into_knot_config(self) -> Result<KnotConfig, String> {
        let service_url = Url::parse(&self.service_url)
            .map_err(|err| format!("invalid service_url {:?}: {err}", self.service_url))?;
        let mut admins = Vec::with_capacity(self.admins.len());
        for raw in self.admins {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            admins.push(
                AccountDid::new(trimmed)
                    .map_err(|err| format!("invalid admin DID {trimmed:?}: {err}"))?,
            );
        }

        let mut trusted_indexers = Vec::with_capacity(self.trusted_indexers.len());
        for raw in self.trusted_indexers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            trusted_indexers.push(
                ServiceDid::new(trimmed)
                    .map_err(|err| format!("invalid trusted indexer DID {trimmed:?}: {err}"))?,
            );
        }

        let mut cfg = KnotConfig::new(self.hostname, service_url);
        cfg.admins = admins;
        if let Some(plc_url) = self.plc_url {
            cfg.plc_url = plc_url;
        }
        if let Some(fmt) = self.default_object_format {
            cfg.default_object_format = fmt;
        }
        if let Some(admission) = self.admission {
            cfg.admission = admission;
        }
        cfg.crawlers = self.crawlers;
        cfg.contact_email = self.contact_email;
        cfg.privacy_policy_url = self.privacy_policy_url;
        cfg.terms_of_service_url = self.terms_of_service_url;

        let base_limits = PackLimits::wasm_fast_path();
        cfg.pack_limits = match self.pack_limits {
            Some(overrides) => overrides.apply_to(base_limits),
            None => base_limits,
        };
        if let Some(overrides) = self.read_budgets {
            cfg.read_budgets = overrides.apply_to(ReadBudgets::default());
        }
        cfg.inline_pack_threshold_bytes = self
            .inline_pack_threshold_bytes
            .unwrap_or(DEFAULT_INLINE_PACK_THRESHOLD_BYTES);
        if let Some(quota) = self.storage_quota {
            cfg.storage_quota = quota;
        }
        cfg.legacy_admin_secret = self.legacy_admin_secret.filter(|s| !s.is_empty());
        cfg.trusted_indexers = trusted_indexers;
        cfg.compute_offload_threshold_bytes = self
            .compute_offload_threshold_bytes
            .unwrap_or(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES);
        if let Some(policy) = self.compaction_policy {
            cfg.compaction_policy = policy;
        }

        Ok(cfg)
    }
}

// ---------------------------------------------------------------------------
// R2 ObjectStore & HttpClient bridge DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutOptionsDto {
    pub content_type: Option<String>,
    pub cache_control: Option<String>,
    pub if_not_exists: bool,
}

impl From<PutOptions> for PutOptionsDto {
    fn from(value: PutOptions) -> Self {
        Self {
            content_type: value.content_type,
            cache_control: value.cache_control,
            if_not_exists: value.if_not_exists,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignRequestDto {
    pub method: PresignMethod,
    pub key: String,
    pub expires_secs: u64,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
}

impl From<PresignRequest> for PresignRequestDto {
    fn from(value: PresignRequest) -> Self {
        Self {
            method: value.method,
            key: value.key,
            expires_secs: value.expires_secs,
            content_type: value.content_type,
            content_length: value.content_length,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFetchRequestDto {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}

// ---------------------------------------------------------------------------
// RepoMetaStore & RegistryStore & FirehoseHub RPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPatchDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<RepoName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rkey: Option<RepoRkey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribution_policy: Option<ContributionPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_nullable"
    )]
    pub description: Option<Option<String>>,
}

impl From<RepoPatch> for RepoPatchDto {
    fn from(patch: RepoPatch) -> Self {
        Self {
            name: patch.name,
            rkey: patch.rkey,
            default_branch: patch.default_branch,
            visibility: patch.visibility,
            contribution_policy: patch.contribution_policy,
            description: patch.description,
        }
    }
}

impl From<RepoPatchDto> for RepoPatch {
    fn from(dto: RepoPatchDto) -> Self {
        Self {
            name: dto.name,
            rkey: dto.rkey,
            default_branch: dto.default_branch,
            visibility: dto.visibility,
            contribution_policy: dto.contribution_policy,
            description: dto.description,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PackStateDto {
    Active,
    Retiring { retiring_at_secs: i64 },
}

impl From<PackState> for PackStateDto {
    fn from(value: PackState) -> Self {
        match value {
            PackState::Active => Self::Active,
            PackState::Retiring { retiring_at_secs } => Self::Retiring { retiring_at_secs },
        }
    }
}

impl From<PackStateDto> for PackState {
    fn from(value: PackStateDto) -> Self {
        match value {
            PackStateDto::Active => Self::Active,
            PackStateDto::Retiring { retiring_at_secs } => Self::Retiring { retiring_at_secs },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMetaDto {
    pub pack_id: String,
    pub level: u8,
    pub byte_size: u64,
    pub object_count: u64,
    pub inline_bytes_b64: Option<String>,
    pub state: PackStateDto,
    pub created_at_secs: i64,
}

impl From<PackMeta> for PackMetaDto {
    fn from(value: PackMeta) -> Self {
        Self {
            pack_id: value.pack_id,
            level: value.level,
            byte_size: value.byte_size,
            object_count: value.object_count,
            inline_bytes_b64: value.inline_bytes.as_deref().map(encode_b64),
            state: value.state.into(),
            created_at_secs: value.created_at_secs,
        }
    }
}

impl TryFrom<PackMetaDto> for PackMeta {
    type Error = PortError;

    fn try_from(dto: PackMetaDto) -> Result<Self, Self::Error> {
        let inline_bytes = dto
            .inline_bytes_b64
            .as_deref()
            .map(decode_b64)
            .transpose()?;
        Ok(Self {
            pack_id: dto.pack_id,
            level: dto.level,
            byte_size: dto.byte_size,
            object_count: dto.object_count,
            inline_bytes,
            state: dto.state.into(),
            created_at_secs: dto.created_at_secs,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphQueryDto {
    pub tip: Option<Oid>,
    pub cursor: Option<Oid>,
    pub limit: u32,
}

impl From<CommitGraphQuery> for CommitGraphQueryDto {
    fn from(value: CommitGraphQuery) -> Self {
        Self {
            tip: value.tip,
            cursor: value.cursor,
            limit: value.limit,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphPageDto {
    pub commits: Vec<CommitRow>,
    pub next_cursor: Option<Oid>,
}

impl From<CommitGraphPageDto> for CommitGraphPage {
    fn from(dto: CommitGraphPageDto) -> Self {
        Self {
            commits: dto.commits,
            next_cursor: dto.next_cursor,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefTransitionDto {
    Create { new: Oid },
    Advance { old: Oid, new: Oid },
    Delete { old: Oid },
}

impl From<RefTransition> for RefTransitionDto {
    fn from(value: RefTransition) -> Self {
        match value {
            RefTransition::Create { new } => Self::Create { new },
            RefTransition::Advance { old, new } => Self::Advance { old, new },
            RefTransition::Delete { old } => Self::Delete { old },
        }
    }
}

impl From<RefTransitionDto> for RefTransition {
    fn from(value: RefTransitionDto) -> Self {
        match value {
            RefTransitionDto::Create { new } => Self::Create { new },
            RefTransitionDto::Advance { old, new } => Self::Advance { old, new },
            RefTransitionDto::Delete { old } => Self::Delete { old },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdateDto {
    pub name: RefName,
    pub transition: RefTransitionDto,
}

impl From<RefUpdate> for RefUpdateDto {
    fn from(value: RefUpdate) -> Self {
        Self {
            name: value.name,
            transition: value.transition.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAtCommitDto {
    pub head: CommitHead,
    pub commit_bytes_b64: String,
}

impl From<SignedAtCommit> for SignedAtCommitDto {
    fn from(value: SignedAtCommit) -> Self {
        Self {
            head: value.head,
            commit_bytes_b64: encode_b64(&value.commit_bytes),
        }
    }
}

impl TryFrom<SignedAtCommitDto> for SignedAtCommit {
    type Error = PortError;

    fn try_from(dto: SignedAtCommitDto) -> Result<Self, Self::Error> {
        Ok(Self {
            head: dto.head,
            commit_bytes: decode_b64(&dto.commit_bytes_b64)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntryDto {
    pub repo_did: RepoDid,
    pub rev: Tid,
    pub visibility: Visibility,
    pub frame_b64: String,
    pub delivered: bool,
    pub attempts: u32,
    pub next_retry_at_secs: i64,
}

impl From<OutboxEntry> for OutboxEntryDto {
    fn from(value: OutboxEntry) -> Self {
        Self {
            repo_did: value.repo_did,
            rev: value.rev,
            visibility: value.visibility,
            frame_b64: encode_b64(&value.frame),
            delivered: value.delivered,
            attempts: value.attempts,
            next_retry_at_secs: value.next_retry_at_secs,
        }
    }
}

impl TryFrom<OutboxEntryDto> for OutboxEntry {
    type Error = PortError;

    fn try_from(dto: OutboxEntryDto) -> Result<Self, Self::Error> {
        Ok(Self {
            repo_did: dto.repo_did,
            rev: dto.rev,
            visibility: dto.visibility,
            frame: decode_b64(&dto.frame_b64)?,
            delivered: dto.delivered,
            attempts: dto.attempts,
            next_retry_at_secs: dto.next_retry_at_secs,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwapConditionDto {
    Any,
    MustNotExist,
    Matches { cid: RecordCid },
}

impl From<SwapCondition> for SwapConditionDto {
    fn from(value: SwapCondition) -> Self {
        match value {
            SwapCondition::Any => Self::Any,
            SwapCondition::MustNotExist => Self::MustNotExist,
            SwapCondition::Matches(cid) => Self::Matches { cid },
        }
    }
}

impl From<SwapConditionDto> for SwapCondition {
    fn from(value: SwapConditionDto) -> Self {
        match value {
            SwapConditionDto::Any => Self::Any,
            SwapConditionDto::MustNotExist => Self::MustNotExist,
            SwapConditionDto::Matches { cid } => Self::Matches(cid),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordWriteKindDto {
    Put { cid: RecordCid, body_b64: String },
    Delete,
}

impl From<RecordWriteKind> for RecordWriteKindDto {
    fn from(value: RecordWriteKind) -> Self {
        match value {
            RecordWriteKind::Put { cid, body } => Self::Put {
                cid,
                body_b64: encode_b64(&body),
            },
            RecordWriteKind::Delete => Self::Delete,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordWriteDto {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub swap: SwapConditionDto,
    pub write: RecordWriteKindDto,
    pub social: Option<SocialRecordMeta>,
}

impl From<RecordWrite> for RecordWriteDto {
    fn from(value: RecordWrite) -> Self {
        Self {
            collection: value.collection,
            rkey: value.rkey,
            swap: value.swap.into(),
            write: value.kind.into(),
            social: value.social,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCommitTxDto {
    pub ref_updates: Vec<RefUpdateDto>,
    pub new_default_branch: Option<BranchName>,
    pub pack: Option<PackMetaDto>,
    pub objects: Vec<PackLocation>,
    pub commits: Vec<CommitRow>,
    pub record_writes: Vec<RecordWriteDto>,
    pub at_commit: Option<SignedAtCommitDto>,
    pub outbox: Option<OutboxEntryDto>,
}

impl From<PushCommitTx> for PushCommitTxDto {
    fn from(value: PushCommitTx) -> Self {
        Self {
            ref_updates: value
                .ref_updates
                .into_iter()
                .map(RefUpdateDto::from)
                .collect(),
            new_default_branch: value.new_default_branch,
            pack: value.pack.map(PackMetaDto::from),
            objects: value.objects,
            commits: value.commits,
            record_writes: value
                .record_writes
                .into_iter()
                .map(RecordWriteDto::from)
                .collect(),
            at_commit: value.at_commit.map(SignedAtCommitDto::from),
            outbox: value.outbox.map(OutboxEntryDto::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCommitResultDto {
    pub refs: RefSnapshot,
    pub commit_head: Option<CommitHead>,
}

impl From<PushCommitResultDto> for PushCommitResult {
    fn from(dto: PushCommitResultDto) -> Self {
        Self {
            refs: dto.refs,
            commit_head: dto.commit_head,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommitTxDto {
    pub writes: Vec<RecordWriteDto>,
    pub at_commit: SignedAtCommitDto,
    pub outbox: Option<OutboxEntryDto>,
}

impl From<RecordCommitTx> for RecordCommitTxDto {
    fn from(value: RecordCommitTx) -> Self {
        Self {
            writes: value.writes.into_iter().map(RecordWriteDto::from).collect(),
            at_commit: value.at_commit.into(),
            outbox: value.outbox.map(OutboxEntryDto::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommitResultDto {
    pub head: CommitHead,
}

impl From<RecordCommitResultDto> for RecordCommitResult {
    fn from(dto: RecordCommitResultDto) -> Self {
        Self { head: dto.head }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecordDto {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub cid: RecordCid,
    pub body_b64: String,
}

impl From<StoredRecord> for StoredRecordDto {
    fn from(value: StoredRecord) -> Self {
        Self {
            collection: value.collection,
            rkey: value.rkey,
            cid: value.cid,
            body_b64: encode_b64(&value.body),
        }
    }
}

impl TryFrom<StoredRecordDto> for StoredRecord {
    type Error = PortError;

    fn try_from(dto: StoredRecordDto) -> Result<Self, Self::Error> {
        Ok(Self {
            collection: dto.collection,
            rkey: dto.rkey,
            cid: dto.cid,
            body: decode_b64(&dto.body_b64)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRecordsQueryDto {
    pub collection: RecordCollection,
    pub limit: u32,
    pub cursor: Option<String>,
    pub reverse: bool,
}

impl From<ListRecordsQuery> for ListRecordsQueryDto {
    fn from(value: ListRecordsQuery) -> Self {
        Self {
            collection: value.collection,
            limit: value.limit,
            cursor: value.cursor,
            reverse: value.reverse,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlobMetaDto {
    /// Plain raw-blob CIDv1 string (e.g. `"bafkrei..."`).
    pub cid: String,
    pub mime_type: String,
    pub size: u64,
    pub rev: Option<Tid>,
    pub created_at_secs: i64,
}

impl From<StoredBlobMeta> for StoredBlobMetaDto {
    fn from(value: StoredBlobMeta) -> Self {
        Self {
            cid: value.cid.to_string(),
            mime_type: value.mime_type,
            size: value.size,
            rev: value.rev,
            created_at_secs: value.created_at_secs,
        }
    }
}

impl TryFrom<StoredBlobMetaDto> for StoredBlobMeta {
    type Error = PortError;

    fn try_from(dto: StoredBlobMetaDto) -> Result<Self, Self::Error> {
        let cid = BlobCid::parse(&dto.cid)
            .ok_or_else(|| PortError::Corrupt(format!("invalid blob cid: {}", dto.cid)))?;
        Ok(Self {
            cid,
            mime_type: dto.mime_type,
            size: dto.size,
            rev: dto.rev,
            created_at_secs: dto.created_at_secs,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobListPageDto {
    /// Plain raw-blob CIDv1 strings.
    pub cids: Vec<String>,
    pub next_cursor: Option<String>,
}

impl TryFrom<BlobListPageDto> for BlobListPage {
    type Error = PortError;

    fn try_from(dto: BlobListPageDto) -> Result<Self, Self::Error> {
        let mut cids = Vec::with_capacity(dto.cids.len());
        for raw in dto.cids {
            let cid = BlobCid::parse(&raw)
                .ok_or_else(|| PortError::Corrupt(format!("invalid blob cid: {raw}")))?;
            cids.push(cid);
        }
        Ok(Self {
            cids,
            next_cursor: dto.next_cursor,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOpDto {
    pub rev: Tid,
    pub frame_b64: String,
    pub created_at_secs: i64,
}

impl TryFrom<PrivateOpDto> for PrivateOp {
    type Error = PortError;

    fn try_from(dto: PrivateOpDto) -> Result<Self, Self::Error> {
        Ok(Self {
            rev: dto.rev,
            frame: decode_b64(&dto.frame_b64)?,
            created_at_secs: dto.created_at_secs,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOpsPageDto {
    pub ops: Vec<PrivateOpDto>,
    pub next_cursor: Option<Tid>,
}

impl TryFrom<PrivateOpsPageDto> for PrivateOpsPage {
    type Error = PortError;

    fn try_from(dto: PrivateOpsPageDto) -> Result<Self, Self::Error> {
        let mut ops = Vec::with_capacity(dto.ops.len());
        for item in dto.ops {
            ops.push(item.try_into()?);
        }
        Ok(Self {
            ops,
            next_cursor: dto.next_cursor,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseFrameDto {
    pub seq: i64,
    pub repo_did: RepoDid,
    pub rev: Tid,
    pub bytes_b64: String,
}

impl From<FirehoseFrame> for FirehoseFrameDto {
    fn from(value: FirehoseFrame) -> Self {
        Self {
            seq: value.seq,
            repo_did: value.repo_did,
            rev: value.rev,
            bytes_b64: encode_b64(&value.bytes),
        }
    }
}

impl TryFrom<FirehoseFrameDto> for FirehoseFrame {
    type Error = PortError;

    fn try_from(dto: FirehoseFrameDto) -> Result<Self, Self::Error> {
        Ok(Self {
            seq: dto.seq,
            repo_did: dto.repo_did,
            rev: dto.rev,
            bytes: decode_b64(&dto.bytes_b64)?,
        })
    }
}

// ---------------------------------------------------------------------------
// RPC request payload DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct EmptyPayload {}

#[derive(Debug, Clone, Serialize)]
pub struct LookupObjectsReq<'a> {
    pub oids: &'a [Oid],
}

#[derive(Debug, Clone, Serialize)]
pub struct GetCommitReq {
    pub oid: Oid,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordKeyReq<'a> {
    pub collection: &'a RecordCollection,
    pub rkey: &'a RecordRkey,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportCarReq<'a> {
    pub path_filter: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetBlobMetaReq {
    pub cid: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListBlobsReq<'a> {
    pub since: Option<&'a Tid>,
    pub cursor: Option<&'a str>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdmitJtiReq<'a> {
    pub issuer: &'a AccountDid,
    pub jti: &'a str,
    pub expires_micros: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SocialStandingReq<'a> {
    pub actor: &'a AccountDid,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListSocialEntriesReq<'a> {
    pub collection: &'a RecordCollection,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListPrivateOpsReq<'a> {
    pub since: Option<&'a Tid>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduleCompactionReq {
    pub delay_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutboxPendingReq {
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarkOutboxDeliveredReq<'a> {
    pub rev: &'a Tid,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryDidReq<'a> {
    pub did: &'a RepoDid,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryGetByNameReq<'a> {
    pub owner: &'a AccountDid,
    pub name_or_rkey: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryListReposReq<'a> {
    pub cursor: Option<&'a str>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryUpdateRepoReq<'a> {
    pub did: &'a RepoDid,
    pub patch: RepoPatchDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirehoseDeliverReq<'a> {
    pub repo_did: &'a RepoDid,
    pub rev: &'a Tid,
    pub frame_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirehoseReplayReq {
    pub after_seq: i64,
    pub limit: u32,
}

// ---------------------------------------------------------------------------
// Milestone 3 RepoMetaStore, RegistryStore & ComputeOffload RPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSwapTxDto {
    pub new_pack: PackMetaDto,
    pub new_objects: Vec<PackLocation>,
    pub retire_pack_ids: Vec<String>,
    pub retiring_at: UnixSeconds,
}

impl From<CompactionSwapTx> for CompactionSwapTxDto {
    fn from(value: CompactionSwapTx) -> Self {
        Self {
            new_pack: value.new_pack.into(),
            new_objects: value.new_objects,
            retire_pack_ids: value.retire_pack_ids,
            retiring_at: value.retiring_at,
        }
    }
}

impl TryFrom<CompactionSwapTxDto> for CompactionSwapTx {
    type Error = PortError;

    fn try_from(dto: CompactionSwapTxDto) -> Result<Self, Self::Error> {
        Ok(Self {
            new_pack: dto.new_pack.try_into()?,
            new_objects: dto.new_objects,
            retire_pack_ids: dto.retire_pack_ids,
            retiring_at: dto.retiring_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeExpiredLeasesReq {
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordLfsObjectReq<'a> {
    pub oid: &'a str,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteLfsObjectReq<'a> {
    pub oid: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedeemInviteCodeReq<'a> {
    pub code: &'a str,
    pub redeemed_by: &'a AccountDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountDidReq<'a> {
    pub did: &'a AccountDid,
}

#[derive(Debug, Clone, Serialize)]
pub struct TakeReservationReq<'a> {
    pub repo_did: &'a RepoDid,
    pub owner: &'a AccountDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetReservationReq<'a> {
    pub repo_did: &'a RepoDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListNotifyTargetsReq<'a> {
    pub service: Option<&'a ServiceDid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerStorageBytesReq<'a> {
    pub owner: &'a AccountDid,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateRepoStorageBytesReq<'a> {
    pub repo: &'a RepoDid,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComputeCompactReq<'a> {
    pub repo_did: &'a RepoDid,
}

/// Base64-encoded binary payload returned by `computeRpc("runHeavyRead", ...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeReadResultDto {
    pub body_b64: String,
}

/// Record entry passed to `build_car` inside `records_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarRecordInput {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub body_b64: String,
}

/// Helper re-export ensuring `HostedRepo` shape matches `prusik_ports`.
pub type HostedRepoDto = HostedRepo;
