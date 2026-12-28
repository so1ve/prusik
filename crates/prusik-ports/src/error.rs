use prusik_types::{RecordCid, WireError};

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
            PortError::QuotaExceeded(_) | PortError::TooLarge { .. } => {
                Self::request_too_large(message)
            }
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
        assert_eq!(
            WireError::from(PortError::QuotaExceeded("full".into())).status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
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
}
