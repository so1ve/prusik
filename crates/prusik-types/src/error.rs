use std::borrow::Cow;
use std::fmt;

use http::StatusCode;
use serde::Serialize;
use serde::ser::SerializeMap;

use crate::record::RecordCid;

/// Returned when a string or byte representation fails domain format
/// validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("invalid {kind}: {value:?}")]
    Invalid { kind: &'static str, value: String },
}

impl ParseError {
    pub fn invalid(kind: &'static str, value: impl Into<String>) -> Self {
        Self::Invalid {
            kind,
            value: value.into(),
        }
    }
}

/// Optional structured fields appended to an ATProto wire error body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireErrorDetail {
    /// Returned with 409 `InvalidSwap` so clients can rebase onto the current
    /// version.
    InvalidSwap { uri: String, cid: RecordCid },
}

/// Canonical ATProto / Tangled HTTP wire error (`status` + JSON `{"error",
/// "message", ...}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    pub status: StatusCode,
    pub error: Cow<'static, str>,
    pub message: String,
    pub retry_after_secs: Option<u64>,
    pub detail: Option<WireErrorDetail>,
}

impl WireError {
    pub fn named(
        status: StatusCode,
        error: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            error: error.into(),
            message: message.into(),
            retry_after_secs: None,
            detail: None,
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "InvalidRequest", message)
    }

    pub fn auth_required(message: impl Into<String>) -> Self {
        Self::named(StatusCode::UNAUTHORIZED, "AuthenticationRequired", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::named(StatusCode::FORBIDDEN, "Forbidden", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::named(StatusCode::NOT_FOUND, "NotFound", message)
    }

    pub fn repo_not_found(message: impl Into<String>) -> Self {
        Self::named(StatusCode::NOT_FOUND, "RepoNotFound", message)
    }

    pub fn space_not_found(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "SpaceNotFound", message)
    }

    pub fn since_too_old(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "SinceTooOld", message)
    }

    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::named(StatusCode::INSUFFICIENT_STORAGE, "QuotaExceeded", message)
    }

    pub fn reservation_not_found_bad_request(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "ReservationNotFound", message)
    }

    pub fn invite_not_found(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "InviteNotFound", message)
    }

    pub fn invalid_grant(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_REQUEST, "InvalidGrant", message)
    }

    pub fn blocked(message: impl Into<String>) -> Self {
        Self::named(StatusCode::FORBIDDEN, "Blocked", message)
    }

    pub fn handover_conflict(message: impl Into<String>) -> Self {
        Self::named(StatusCode::CONFLICT, "HandoverConflict", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::named(StatusCode::CONFLICT, "Conflict", message)
    }

    pub fn invalid_swap(
        uri: impl Into<String>,
        cid: RecordCid,
        message: impl Into<String>,
    ) -> Self {
        Self {
            detail: Some(WireErrorDetail::InvalidSwap {
                uri: uri.into(),
                cid,
            }),
            ..Self::named(StatusCode::CONFLICT, "InvalidSwap", message)
        }
    }

    pub fn request_too_large(message: impl Into<String>) -> Self {
        Self::named(StatusCode::PAYLOAD_TOO_LARGE, "RequestTooLarge", message)
    }

    pub fn archive_too_large(message: impl Into<String>) -> Self {
        Self::named(StatusCode::PAYLOAD_TOO_LARGE, "ArchiveTooLarge", message)
    }

    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self::named(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UnsupportedMediaType",
            message,
        )
    }

    pub fn upstream_unavailable(message: impl Into<String>) -> Self {
        Self::named(
            StatusCode::SERVICE_UNAVAILABLE,
            "UpstreamUnavailable",
            message,
        )
    }

    pub fn overloaded(message: impl Into<String>) -> Self {
        Self::named(StatusCode::SERVICE_UNAVAILABLE, "Overloaded", message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::named(StatusCode::BAD_GATEWAY, "UpstreamFailure", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::named(StatusCode::INTERNAL_SERVER_ERROR, "InternalError", message)
    }

    pub fn from_status(status: StatusCode, message: impl Into<String>) -> Self {
        let code = match status {
            StatusCode::BAD_REQUEST => "InvalidRequest",
            StatusCode::UNAUTHORIZED => "AuthenticationRequired",
            StatusCode::FORBIDDEN => "Forbidden",
            StatusCode::NOT_FOUND => "NotFound",
            StatusCode::CONFLICT => "Conflict",
            StatusCode::PAYLOAD_TOO_LARGE => "RequestTooLarge",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "UnsupportedMediaType",
            StatusCode::TOO_MANY_REQUESTS => "RateLimitExceeded",
            StatusCode::INSUFFICIENT_STORAGE => "QuotaExceeded",
            StatusCode::SERVICE_UNAVAILABLE => "Overloaded",
            StatusCode::BAD_GATEWAY => "UpstreamFailure",
            _ => return Self::internal(message),
        };
        Self::named(status, code, message)
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    /// Serializes the ATProto JSON error payload (`{"error": ..., "message":
    /// ...}`).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

impl Serialize for WireError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let extra = match &self.detail {
            Some(WireErrorDetail::InvalidSwap { .. }) => 2,
            None => 0,
        };
        let mut map = serializer.serialize_map(Some(2 + extra))?;
        map.serialize_entry("error", self.error.as_ref())?;
        map.serialize_entry("message", &self.message)?;
        if let Some(WireErrorDetail::InvalidSwap { uri, cid }) = &self.detail {
            map.serialize_entry("uri", uri)?;
            map.serialize_entry("cid", &cid.to_string())?;
        }
        map.end()
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error, self.message)
    }
}

impl std::error::Error for WireError {}

impl From<ParseError> for WireError {
    fn from(err: ParseError) -> Self {
        Self::invalid_request(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::RecordBody;

    #[test]
    fn wire_error_serializes_atproto_shape() {
        let err = WireError::not_found("repository not found");
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        let value: serde_json::Value = serde_json::from_slice(&err.to_json_bytes()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "error": "NotFound",
                "message": "repository not found",
            })
        );
        assert!(value.get("status").is_none());
    }

    #[test]
    fn invalid_swap_includes_uri_and_cid() {
        let body = RecordBody::from_cbor(&"hello").unwrap();
        let cid = body.cid();
        let uri = "at://did:plc:abc/org.tangled.track.ticket/3lubrptx57d22";
        let err = WireError::invalid_swap(uri, cid, "stale record");
        assert_eq!(err.status, StatusCode::CONFLICT);
        let value: serde_json::Value = serde_json::from_str(&err.to_json_string()).unwrap();
        assert_eq!(value["error"], "InvalidSwap");
        assert_eq!(value["message"], "stale record");
        assert_eq!(value["uri"], uri);
        assert_eq!(value["cid"], cid.to_string());
    }

    #[test]
    fn m3_wire_error_constructors_have_expected_codes_and_statuses() {
        let cases = [
            (
                WireError::space_not_found("no space"),
                StatusCode::BAD_REQUEST,
                "SpaceNotFound",
            ),
            (
                WireError::since_too_old("too old"),
                StatusCode::BAD_REQUEST,
                "SinceTooOld",
            ),
            (
                WireError::quota_exceeded("disk full"),
                StatusCode::INSUFFICIENT_STORAGE,
                "QuotaExceeded",
            ),
            (
                WireError::reservation_not_found_bad_request("expired"),
                StatusCode::BAD_REQUEST,
                "ReservationNotFound",
            ),
            (
                WireError::invite_not_found("bad code"),
                StatusCode::BAD_REQUEST,
                "InviteNotFound",
            ),
            (
                WireError::invalid_grant("cannot grant admin"),
                StatusCode::BAD_REQUEST,
                "InvalidGrant",
            ),
            (
                WireError::blocked("banned"),
                StatusCode::FORBIDDEN,
                "Blocked",
            ),
            (
                WireError::handover_conflict("in progress"),
                StatusCode::CONFLICT,
                "HandoverConflict",
            ),
        ];
        for (err, expected_status, expected_code) in cases {
            assert_eq!(err.status, expected_status);
            assert_eq!(err.error.as_ref(), expected_code);
            let json: serde_json::Value = serde_json::from_slice(&err.to_json_bytes()).unwrap();
            assert_eq!(json["error"], expected_code);
        }
    }
}
