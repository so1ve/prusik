//! JSON data transfer objects exchanged between `prusik-wasm` and the
//! JavaScript/TypeScript `HostBridge`.
//!
//! Domain structs (`HostedRepo`, `PackMeta`, `PushCommitTx`, `StoredRecord`,
//! `PortError`, etc.) serialize directly via `prusik-ports`; this module only
//! holds WASM-boundary request/config/stream envelopes.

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
use prusik_ports::PortError;
use prusik_reads::ReadBudgets;
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, PackLimits, ServiceDid, StorageQuota,
};
use serde::{Deserialize, Serialize};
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

/// Standard JSON envelope returned by `repoRpc`, `registryRpc`, `firehoseRpc`,
/// and `computeRpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcEnvelope<T> {
    Ok(T),
    Err(PortError),
}

impl<T> RpcEnvelope<T> {
    pub fn into_result(self) -> Result<T, PortError> {
        match self {
            Self::Ok(val) => Ok(val),
            Self::Err(err) => Err(err),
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
#[serde(default)]
pub struct PackLimitsOverride {
    pub max_object_bytes: Option<u64>,
    pub max_total_inflated_bytes: Option<u64>,
    pub max_objects: Option<usize>,
    pub max_pack_bytes: Option<u64>,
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

/// JSON configuration passed into `handle_http` and `run_repo_compaction`.
///
/// Defaults `pack_limits` to [`PackLimits::wasm_fast_path`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WasmKnotConfig {
    pub hostname: String,
    pub service_url: String,
    pub admins: Vec<String>,
    pub plc_url: Option<String>,
    pub default_object_format: Option<ObjectFormat>,
    pub admission: Option<AdmissionPolicy>,
    pub crawlers: Vec<String>,
    pub contact_email: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_of_service_url: Option<String>,
    pub pack_limits: Option<PackLimitsOverride>,
    pub read_budgets: Option<ReadBudgets>,
    pub inline_pack_threshold_bytes: Option<u64>,
    pub storage_quota: Option<StorageQuota>,
    pub legacy_admin_secret: Option<String>,
    pub trusted_indexers: Vec<String>,
    pub compute_offload_threshold_bytes: Option<u64>,
    pub compute_offload_enabled: bool,
    pub compaction_policy: Option<CompactionPolicy>,
}

impl WasmKnotConfig {
    pub fn into_knot_config(self) -> Result<KnotConfig, String> {
        if self.hostname.trim().is_empty() {
            return Err("hostname must not be empty".to_owned());
        }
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
        if let Some(budgets) = self.read_budgets {
            cfg.read_budgets = budgets;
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

/// Outbound HTTP request descriptor passed to `HostBridge::http_fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFetchRequestDto {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}

/// Base64-encoded binary payload returned by `computeRpc("runHeavyRead", ...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeReadResultDto {
    pub body_b64: String,
}
