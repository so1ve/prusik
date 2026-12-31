//! JSON data transfer objects exchanged between `prusik-wasm` and the
//! JavaScript/TypeScript `HostBridge`.
//!
//! Domain structs (`HostedRepo`, `PackMeta`, `PushCommitTx`, `StoredRecord`,
//! `KnotSettings`, `PortError`, etc.) serialize directly via `prusik-ports` and
//! `prusik-core`; this module only holds WASM-boundary request/stream
//! envelopes.

use std::str::FromStr;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use prusik_core::CoreRequest;
use prusik_ports::PortError;
use serde::{Deserialize, Serialize};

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

        Ok(CoreRequest {
            method,
            path: self.path,
            query: self.query,
            headers: header_map_from_pairs(self.headers),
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

/// Converts `(name, value)` pairs into an [`http::HeaderMap`], skipping invalid
/// header names or values.
pub fn header_map_from_pairs(pairs: Vec<(String, String)>) -> HeaderMap {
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

    headers
}

/// Converts an [`http::HeaderMap`] into UTF-8 `(name, value)` pairs.
pub fn header_map_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_owned(), s.to_owned()))
        })
        .collect()
}

/// Serializes an [`http::HeaderMap`] into JSON `[[name, value], ...]`.
pub fn serialize_headers_json(headers: &HeaderMap) -> Result<String, String> {
    let pairs = header_map_to_pairs(headers);

    serde_json::to_string(&pairs).map_err(|err| format!("failed to serialize headers: {err}"))
}

/// Parses JSON `[[name, value], ...]` into an [`http::HeaderMap`].
pub fn deserialize_headers_json(raw: &str) -> Result<HeaderMap, PortError> {
    let pairs: Vec<(String, String)> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid headersJson: {err}")))?;

    Ok(header_map_from_pairs(pairs))
}

/// Outbound HTTP request descriptor passed to `HostBridge::http_fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFetchRequestDto {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
}
