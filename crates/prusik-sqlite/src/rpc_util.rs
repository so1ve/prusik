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
/// `Option<String>` (`null` or a standard Base64 string).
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

pub fn unexpected_rpc_error(err: &PortError) -> Option<String> {
    (!err.is_expected_rpc_error()).then(|| err.to_string())
}

pub fn encode_b64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

fn decode_b64_de<E: serde::de::Error>(s: &str) -> Result<Bytes, E> {
    BASE64_STANDARD
        .decode(s)
        .map(Bytes::from)
        .map_err(E::custom)
}

pub mod b64_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::encode_b64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let s = String::deserialize(d)?;
        super::decode_b64_de(&s)
    }
}

pub mod opt_b64_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<Bytes>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(bytes) => s.serialize_some(&super::encode_b64(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Bytes>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| super::decode_b64_de(&s))
            .transpose()
    }
}
