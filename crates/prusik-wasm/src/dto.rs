//! JSON data transfer objects exchanged between `prusik-wasm` and the
//! JavaScript/TypeScript `HostBridge`.
//!
//! Domain structs (`HostedRepo`, `PackMeta`, `PushCommitTx`, `StoredRecord`,
//! `KnotSettings`, `PortError`, etc.) serialize directly via `prusik-ports` and
//! `prusik-core`; this module only holds WASM-boundary request/stream
//! envelopes.

use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use prusik_core::CoreRequest;
use prusik_ports::PortError;
use serde::{Deserialize, Serialize};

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

/// Outbound HTTP request descriptor passed to `HostBridge::http_fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFetchRequestDto {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
}

/// Base64-encoded binary payload returned by `computeRpc("runHeavyRead", ...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeReadResultDto {
    pub body_b64: String,
}
