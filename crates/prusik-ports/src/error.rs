use prusik_types::{RecordCid, WireError};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};

/// Unified error type returned by all platform port implementations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("compare-and-swap conflict: {0}")]
    CasConflict(String),
    #[error("record swap mismatch at {uri}: {message}")]
    InvalidSwap {
        uri: String,
        current_cid: RecordCid,
        message: String,
    },
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("service unavailable: {0}")]
    Unavailable(String),
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("blocked non-public host: {0}")]
    BlockedHost(String),
    #[error("payload exceeds {limit} byte limit")]
    TooLarge { limit: u64 },
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("corrupt stored data: {0}")]
    Corrupt(String),
    #[error("internal port error: {0}")]
    Internal(String),
}

impl PortError {
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::Timeout(_))
    }

    /// Returns `true` for normal domain/client outcomes that should not be
    /// logged as unexpected DO RPC errors.
    pub const fn is_expected_rpc_error(&self) -> bool {
        matches!(
            self,
            Self::NotFound(_)
                | Self::CasConflict(_)
                | Self::InvalidSwap { .. }
                | Self::InvalidInput(_)
                | Self::AlreadyExists(_)
                | Self::Unauthorized(_)
        )
    }
}

impl Serialize for PortError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::InvalidSwap {
                uri,
                current_cid,
                message,
            } => {
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry("code", "invalid_swap")?;
                map.serialize_entry("uri", uri)?;
                map.serialize_entry("current_cid", current_cid)?;
                map.serialize_entry("message", message)?;

                map.end()
            }

            Self::TooLarge { limit } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("code", "too_large")?;
                map.serialize_entry("limit", limit)?;

                map.end()
            }

            _ => {
                let (code, message) = match self {
                    Self::NotFound(m) => ("not_found", m),
                    Self::AlreadyExists(m) => ("already_exists", m),
                    Self::CasConflict(m) => ("cas_conflict", m),
                    Self::InvalidInput(m) => ("invalid_input", m),
                    Self::QuotaExceeded(m) => ("quota_exceeded", m),
                    Self::Unauthorized(m) => ("unauthorized", m),
                    Self::Unavailable(m) => ("unavailable", m),
                    Self::Timeout(m) => ("timeout", m),
                    Self::BlockedHost(m) => ("blocked_host", m),
                    Self::Unsupported(m) => ("unsupported", m),
                    Self::Corrupt(m) => ("corrupt", m),
                    Self::Internal(m) => ("internal", m),
                    Self::InvalidSwap { .. } | Self::TooLarge { .. } => unreachable!(),
                };

                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("code", code)?;
                map.serialize_entry("message", message)?;

                map.end()
            }
        }
    }
}

#[derive(Deserialize)]
struct RawPortError {
    code: String,
    #[serde(default)]
    message: String,
    uri: Option<String>,
    current_cid: Option<RecordCid>,
    limit: Option<u64>,
}

impl<'de> Deserialize<'de> for PortError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPortError::deserialize(deserializer)?;

        Ok(match raw.code.as_str() {
            "not_found" => Self::NotFound(raw.message),
            "already_exists" => Self::AlreadyExists(raw.message),
            "cas_conflict" => Self::CasConflict(raw.message),
            "invalid_swap" => Self::InvalidSwap {
                uri: raw
                    .uri
                    .ok_or_else(|| serde::de::Error::missing_field("uri"))?,
                current_cid: raw
                    .current_cid
                    .ok_or_else(|| serde::de::Error::missing_field("current_cid"))?,
                message: raw.message,
            },
            "invalid_input" => Self::InvalidInput(raw.message),
            "quota_exceeded" => Self::QuotaExceeded(raw.message),
            "unauthorized" => Self::Unauthorized(raw.message),
            "unavailable" => Self::Unavailable(raw.message),
            "timeout" => Self::Timeout(raw.message),
            "blocked_host" => Self::BlockedHost(raw.message),
            "too_large" => Self::TooLarge {
                limit: raw
                    .limit
                    .ok_or_else(|| serde::de::Error::missing_field("limit"))?,
            },
            "unsupported" => Self::Unsupported(raw.message),
            "corrupt" => Self::Corrupt(raw.message),
            "internal" => Self::Internal(raw.message),
            other => {
                return Err(serde::de::Error::unknown_variant(
                    other,
                    &[
                        "not_found",
                        "already_exists",
                        "cas_conflict",
                        "invalid_swap",
                        "invalid_input",
                        "quota_exceeded",
                        "unauthorized",
                        "unavailable",
                        "timeout",
                        "blocked_host",
                        "too_large",
                        "unsupported",
                        "corrupt",
                        "internal",
                    ],
                ));
            }
        })
    }
}

impl From<PortError> for WireError {
    fn from(err: PortError) -> Self {
        let message = err.to_string();

        match err {
            PortError::NotFound(_) => Self::not_found(message),
            PortError::AlreadyExists(_) | PortError::CasConflict(_) => Self::conflict(message),
            PortError::InvalidSwap {
                uri,
                current_cid,
                message,
            } => Self::invalid_swap(uri, current_cid, message),
            PortError::InvalidInput(_) | PortError::BlockedHost(_) => {
                Self::invalid_request(message)
            }
            PortError::QuotaExceeded(_) => Self::quota_exceeded(message),
            PortError::TooLarge { .. } => Self::request_too_large(message),
            PortError::Unauthorized(_) => Self::forbidden(message),
            PortError::Unavailable(_) | PortError::Timeout(_) => {
                Self::upstream_unavailable(message)
            }
            PortError::Unsupported(_) | PortError::Corrupt(_) | PortError::Internal(_) => {
                Self::internal(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use prusik_types::RecordBody;

    use super::*;

    #[test]
    fn port_errors_map_wire_statuses_and_round_trip_tagged_json() {
        let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
        let cases = [
            (PortError::NotFound("m".into()), StatusCode::NOT_FOUND),
            (PortError::AlreadyExists("d".into()), StatusCode::CONFLICT),
            (PortError::CasConflict("c".into()), StatusCode::CONFLICT),
            (
                PortError::InvalidSwap {
                    uri: "at://did:plc:abc/org.tangled.track.ticket/1".into(),
                    current_cid: cid,
                    message: "stale".into(),
                },
                StatusCode::CONFLICT,
            ),
            (PortError::InvalidInput("b".into()), StatusCode::BAD_REQUEST),
            (
                PortError::QuotaExceeded("f".into()),
                StatusCode::INSUFFICIENT_STORAGE,
            ),
            (PortError::Unauthorized("u".into()), StatusCode::FORBIDDEN),
            (
                PortError::Unavailable("x".into()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                PortError::Timeout("t".into()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                PortError::BlockedHost("127.0.0.1".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                PortError::TooLarge { limit: 4096 },
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                PortError::Unsupported("n".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                PortError::Corrupt("k".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                PortError::Internal("i".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];

        for (err, expected_status) in cases {
            assert_eq!(WireError::from(err.clone()).status(), expected_status);

            let val = serde_json::to_value(&err).unwrap();
            assert_eq!(
                serde_json::from_value::<PortError>(val.clone()).unwrap(),
                err
            );

            if matches!(err, PortError::TooLarge { .. }) {
                assert_eq!(
                    val,
                    serde_json::json!({ "code": "too_large", "limit": 4096 })
                );
            } else if matches!(err, PortError::InvalidSwap { .. }) {
                assert_eq!(val["code"], "invalid_swap");
                assert_eq!(val["current_cid"], cid.to_string());
            }
        }
    }
}
