use prusik_types::{RecordCid, WireError};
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

    /// Returns `true` for normal domain/client outcomes (`NotFound`,
    /// `CasConflict`, `InvalidSwap`, `InvalidInput`, `AlreadyExists`,
    /// `Unauthorized`) that should not be logged as unexpected DO RPC errors.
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

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum PortErrorWireRef<'a> {
    NotFound {
        message: &'a str,
    },
    AlreadyExists {
        message: &'a str,
    },
    CasConflict {
        message: &'a str,
    },
    InvalidSwap {
        uri: &'a str,
        current_cid: &'a RecordCid,
        message: &'a str,
    },
    InvalidInput {
        message: &'a str,
    },
    QuotaExceeded {
        message: &'a str,
    },
    Unauthorized {
        message: &'a str,
    },
    Unavailable {
        message: &'a str,
    },
    Timeout {
        message: &'a str,
    },
    BlockedHost {
        message: &'a str,
    },
    TooLarge {
        limit: u64,
    },
    Unsupported {
        message: &'a str,
    },
    Corrupt {
        message: &'a str,
    },
    Internal {
        message: &'a str,
    },
}

#[derive(Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum PortErrorWire {
    NotFound {
        #[serde(default)]
        message: String,
    },
    AlreadyExists {
        #[serde(default)]
        message: String,
    },
    CasConflict {
        #[serde(default)]
        message: String,
    },
    InvalidSwap {
        uri: String,
        current_cid: RecordCid,
        #[serde(default)]
        message: String,
    },
    InvalidInput {
        #[serde(default)]
        message: String,
    },
    QuotaExceeded {
        #[serde(default)]
        message: String,
    },
    Unauthorized {
        #[serde(default)]
        message: String,
    },
    Unavailable {
        #[serde(default)]
        message: String,
    },
    Timeout {
        #[serde(default)]
        message: String,
    },
    BlockedHost {
        #[serde(default)]
        message: String,
    },
    TooLarge {
        limit: u64,
    },
    Unsupported {
        #[serde(default)]
        message: String,
    },
    Corrupt {
        #[serde(default)]
        message: String,
    },
    Internal {
        #[serde(default)]
        message: String,
    },
}

impl Serialize for PortError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::NotFound(m) => PortErrorWireRef::NotFound { message: m },
            Self::AlreadyExists(m) => PortErrorWireRef::AlreadyExists { message: m },
            Self::CasConflict(m) => PortErrorWireRef::CasConflict { message: m },
            Self::InvalidSwap {
                uri,
                current_cid,
                message,
            } => PortErrorWireRef::InvalidSwap {
                uri,
                current_cid,
                message,
            },
            Self::InvalidInput(m) => PortErrorWireRef::InvalidInput { message: m },
            Self::QuotaExceeded(m) => PortErrorWireRef::QuotaExceeded { message: m },
            Self::Unauthorized(m) => PortErrorWireRef::Unauthorized { message: m },
            Self::Unavailable(m) => PortErrorWireRef::Unavailable { message: m },
            Self::Timeout(m) => PortErrorWireRef::Timeout { message: m },
            Self::BlockedHost(m) => PortErrorWireRef::BlockedHost { message: m },
            Self::TooLarge { limit } => PortErrorWireRef::TooLarge { limit: *limit },
            Self::Unsupported(m) => PortErrorWireRef::Unsupported { message: m },
            Self::Corrupt(m) => PortErrorWireRef::Corrupt { message: m },
            Self::Internal(m) => PortErrorWireRef::Internal { message: m },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PortError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match PortErrorWire::deserialize(deserializer)? {
            PortErrorWire::NotFound { message } => Self::NotFound(message),
            PortErrorWire::AlreadyExists { message } => Self::AlreadyExists(message),
            PortErrorWire::CasConflict { message } => Self::CasConflict(message),
            PortErrorWire::InvalidSwap {
                uri,
                current_cid,
                message,
            } => Self::InvalidSwap {
                uri,
                current_cid,
                message,
            },
            PortErrorWire::InvalidInput { message } => Self::InvalidInput(message),
            PortErrorWire::QuotaExceeded { message } => Self::QuotaExceeded(message),
            PortErrorWire::Unauthorized { message } => Self::Unauthorized(message),
            PortErrorWire::Unavailable { message } => Self::Unavailable(message),
            PortErrorWire::Timeout { message } => Self::Timeout(message),
            PortErrorWire::BlockedHost { message } => Self::BlockedHost(message),
            PortErrorWire::TooLarge { limit } => Self::TooLarge { limit },
            PortErrorWire::Unsupported { message } => Self::Unsupported(message),
            PortErrorWire::Corrupt { message } => Self::Corrupt(message),
            PortErrorWire::Internal { message } => Self::Internal(message),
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
    fn port_errors_map_to_expected_wire_statuses() {
        assert_eq!(
            WireError::from(PortError::NotFound("x".into())).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            WireError::from(PortError::CasConflict("ref moved".into())).status(),
            StatusCode::CONFLICT
        );
        let quota = WireError::from(PortError::QuotaExceeded("full".into()));
        assert_eq!(quota.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(quota.code(), "QuotaExceeded");
        let too_large = WireError::from(PortError::TooLarge { limit: 1024 });
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large.code(), "RequestTooLarge");
        assert_eq!(
            WireError::from(PortError::Unavailable("down".into())).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
        let swap: WireError = PortError::InvalidSwap {
            uri: "at://did:plc:abc/org.tangled.track.ticket/3lubrptx57d22".into(),
            current_cid: cid,
            message: "stale".into(),
        }
        .into();
        assert_eq!(swap.status(), StatusCode::CONFLICT);
        assert_eq!(swap.code(), "InvalidSwap");
    }

    #[test]
    fn port_errors_round_trip_tagged_json_wire_shape() {
        let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
        let cases = [
            PortError::NotFound("missing".into()),
            PortError::AlreadyExists("dup".into()),
            PortError::CasConflict("moved".into()),
            PortError::InvalidSwap {
                uri: "at://did:plc:abc/org.tangled.track.ticket/1".into(),
                current_cid: cid,
                message: "stale".into(),
            },
            PortError::InvalidInput("bad".into()),
            PortError::QuotaExceeded("full".into()),
            PortError::Unauthorized("denied".into()),
            PortError::Unavailable("down".into()),
            PortError::Timeout("slow".into()),
            PortError::BlockedHost("127.0.0.1".into()),
            PortError::TooLarge { limit: 4096 },
            PortError::Unsupported("nope".into()),
            PortError::Corrupt("broken".into()),
            PortError::Internal("boom".into()),
        ];

        for err in cases {
            let val = serde_json::to_value(&err).unwrap();
            let decoded: PortError = serde_json::from_value(val.clone()).unwrap();
            assert_eq!(decoded, err);
            if matches!(err, PortError::TooLarge { .. }) {
                assert_eq!(val["code"], "too_large");
                assert_eq!(val["limit"], 4096);
            } else if matches!(err, PortError::InvalidSwap { .. }) {
                assert_eq!(val["code"], "invalid_swap");
                assert_eq!(val["current_cid"], cid.to_string());
                assert_eq!(val["uri"], "at://did:plc:abc/org.tangled.track.ticket/1");
            }
        }
    }
}
