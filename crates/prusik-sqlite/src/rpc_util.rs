//! Shared typed JSON RPC contract ([`RpcMethod`]), envelope encoding, request
//! deserialization, shared request DTOs, and Base64 helpers for `repo::rpc`,
//! `registry::rpc`, and `firehose::rpc`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use prusik_ports::PortError;
use prusik_types::AccountDid;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Compile-time contract pairing a JSON RPC request payload with its wire
/// method name and decoded response type.
pub trait RpcMethod: Serialize {
    const METHOD: &'static str;
    type Response: DeserializeOwned;
}

/// Shared request payload for single-use JWT `jti` replay admission (`admitJti`
/// on `RepoDO` and `admitKnotJti` on `RegistryDO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitJtiReq {
    pub issuer: AccountDid,
    pub jti: String,
    pub expires_micros: u64,
}

/// Transparent wrapper serializing `Option<Bytes>` identically to
/// `Option<String>` (`null` or a standard Base64 string) so RPC callers pass
/// typed bytes without manual Base64 encoding or decoding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OptB64Bytes(#[serde(with = "opt_b64_bytes")] pub Option<Bytes>);

/// Standard JSON RPC response envelope returned by `repoRpc`, `registryRpc`,
/// `firehoseRpc`, and `computeRpc`.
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

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum RpcEnvelopeRef<'a, T: ?Sized> {
    Ok(&'a T),
    Err(&'a PortError),
}

pub fn parse_payload<T: DeserializeOwned>(
    method: &str,
    payload_json: &str,
) -> Result<T, PortError> {
    let raw = if payload_json.trim().is_empty() {
        "{}"
    } else {
        payload_json
    };
    serde_json::from_str(raw)
        .map_err(|err| PortError::InvalidInput(format!("invalid {method} payload: {err}")))
}

pub fn encode_ok<T: Serialize>(value: &T) -> String {
    match serde_json::to_string(&RpcEnvelopeRef::Ok(value)) {
        Ok(json) => json,
        Err(err) => encode_err(&PortError::Internal(format!(
            "failed to serialize RPC response: {err}"
        ))),
    }
}

pub fn encode_err(err: &PortError) -> String {
    serde_json::to_string(&RpcEnvelopeRef::<()>::Err(err)).unwrap_or_else(|_| {
        "{\"err\":{\"code\":\"internal\",\"message\":\"failed to serialize PortError\"}}".to_owned()
    })
}

pub fn encode_result<T: Serialize>(res: &Result<T, PortError>) -> String {
    match res {
        Ok(val) => encode_ok(val),
        Err(err) => encode_err(err),
    }
}

/// Returns `Some(message)` when `err` represents an unexpected server/storage
/// failure that Durable Object hosts should log, or `None` for normal client
/// / domain errors (`NotFound`, `CasConflict`, `InvalidSwap`, `InvalidInput`,
/// `AlreadyExists`, `Unauthorized`).
pub fn unexpected_rpc_error(err: &PortError) -> Option<String> {
    if err.is_expected_rpc_error() {
        None
    } else {
        Some(err.to_string())
    }
}

pub fn encode_b64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

pub fn decode_b64(raw: &str) -> Result<Bytes, PortError> {
    BASE64_STANDARD
        .decode(raw)
        .map(Bytes::from)
        .map_err(|err| PortError::InvalidInput(format!("invalid base64 payload: {err}")))
}

pub mod b64_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{decode_b64, encode_b64};

    pub fn serialize<S: Serializer>(value: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_b64(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        let raw = String::deserialize(deserializer)?;
        decode_b64(&raw).map_err(serde::de::Error::custom)
    }
}

pub mod opt_b64_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{decode_b64, encode_b64};

    pub fn serialize<S: Serializer>(
        value: &Option<Bytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&encode_b64(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Bytes>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.as_deref()
            .map(decode_b64)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}
