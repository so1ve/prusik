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
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::Timeout(_))
    }
}

impl Serialize for PortError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (code, message) = match self {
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
                return map.end();
            }
            Self::TooLarge { limit } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("code", "too_large")?;
                map.serialize_entry("limit", limit)?;
                return map.end();
            }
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
        };
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("code", code)?;
        map.serialize_entry("message", message)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for PortError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            code: String,
            #[serde(default)]
            message: String,
            #[serde(default)]
            uri: Option<String>,
            #[serde(default)]
            current_cid: Option<RecordCid>,
            #[serde(default)]
            limit: Option<u64>,
        }

        let wire = Wire::deserialize(deserializer)?;
        match wire.code.as_str() {
            "not_found" => Ok(Self::NotFound(wire.message)),
            "already_exists" => Ok(Self::AlreadyExists(wire.message)),
            "cas_conflict" => Ok(Self::CasConflict(wire.message)),
            "invalid_swap" => {
                let uri = wire
                    .uri
                    .ok_or_else(|| serde::de::Error::missing_field("uri"))?;
                let current_cid = wire
                    .current_cid
                    .ok_or_else(|| serde::de::Error::missing_field("current_cid"))?;
                Ok(Self::InvalidSwap {
                    uri,
                    current_cid,
                    message: wire.message,
                })
            }
            "invalid_input" => Ok(Self::InvalidInput(wire.message)),
            "quota_exceeded" => Ok(Self::QuotaExceeded(wire.message)),
            "unauthorized" => Ok(Self::Unauthorized(wire.message)),
            "unavailable" => Ok(Self::Unavailable(wire.message)),
            "timeout" => Ok(Self::Timeout(wire.message)),
            "blocked_host" => Ok(Self::BlockedHost(wire.message)),
            "too_large" => {
                let limit = wire
                    .limit
                    .ok_or_else(|| serde::de::Error::missing_field("limit"))?;
                Ok(Self::TooLarge { limit })
            }
            "unsupported" => Ok(Self::Unsupported(wire.message)),
            "corrupt" => Ok(Self::Corrupt(wire.message)),
            "internal" => Ok(Self::Internal(wire.message)),
            other => Err(serde::de::Error::custom(format!(
                "unknown PortError code: {other}"
            ))),
        }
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
            WireError::from(PortError::NotFound("x".into())).status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            WireError::from(PortError::CasConflict("ref moved".into())).status,
            StatusCode::CONFLICT
        );
        let quota = WireError::from(PortError::QuotaExceeded("full".into()));
        assert_eq!(quota.status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(quota.error.as_ref(), "QuotaExceeded");
        let too_large = WireError::from(PortError::TooLarge { limit: 1024 });
        assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large.error.as_ref(), "RequestTooLarge");
        assert_eq!(
            WireError::from(PortError::Unavailable("down".into())).status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(PortError::Timeout("slow".into()).is_transient());
        assert!(!PortError::NotFound("x".into()).is_transient());

        let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
        let swap: WireError = PortError::InvalidSwap {
            uri: "at://did:plc:abc/org.tangled.track.ticket/3lubrptx57d22".into(),
            current_cid: cid,
            message: "stale".into(),
        }
        .into();
        assert_eq!(swap.status, StatusCode::CONFLICT);
        assert_eq!(swap.error.as_ref(), "InvalidSwap");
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
