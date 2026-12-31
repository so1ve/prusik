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

#[derive(Debug, Clone, PartialEq, Eq)]
struct WireErrorInner {
    status: StatusCode,
    error: Cow<'static, str>,
    message: String,
    retry_after_secs: Option<u64>,
    detail: Option<WireErrorDetail>,
}

/// Canonical ATProto / Tangled HTTP wire error (`status` + JSON `{"error",
/// "message", ...}`).
///
/// Internally heap-boxed so `Result<T, WireError>` stays pointer-sized on the
/// stack and inside async state machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(Box<WireErrorInner>);

impl WireError {
    pub fn named(
        status: StatusCode,
        error: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
    ) -> Self {
        Self(Box::new(WireErrorInner {
            status,
            error: error.into(),
            message: message.into(),
            retry_after_secs: None,
            detail: None,
        }))
    }

    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn code(&self) -> &str {
        self.0.error.as_ref()
    }

    pub fn message(&self) -> &str {
        &self.0.message
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        self.0.retry_after_secs
    }

    pub fn detail(&self) -> Option<&WireErrorDetail> {
        self.0.detail.as_ref()
    }

    pub fn is_invalid_swap(&self) -> bool {
        matches!(self.0.detail, Some(WireErrorDetail::InvalidSwap { .. }))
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

    pub fn reservation_not_found(message: impl Into<String>) -> Self {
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
        let mut err = Self::named(StatusCode::CONFLICT, "InvalidSwap", message);
        err.0.detail = Some(WireErrorDetail::InvalidSwap {
            uri: uri.into(),
            cid,
        });

        err
    }

    pub fn request_too_large(message: impl Into<String>) -> Self {
        Self::named(StatusCode::PAYLOAD_TOO_LARGE, "RequestTooLarge", message)
    }

    pub fn archive_too_large(message: impl Into<String>) -> Self {
        Self::named(StatusCode::PAYLOAD_TOO_LARGE, "ArchiveTooLarge", message)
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

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.0.retry_after_secs = Some(secs);
        self
    }

    /// Serializes the ATProto JSON error payload (`{"error": ..., "message":
    /// ...}`).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }
}

impl Serialize for WireError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let extra = match &self.0.detail {
            Some(WireErrorDetail::InvalidSwap { .. }) => 2,
            None => 0,
        };
        let mut map = serializer.serialize_map(Some(2 + extra))?;
        map.serialize_entry("error", self.0.error.as_ref())?;
        map.serialize_entry("message", &self.0.message)?;
        if let Some(WireErrorDetail::InvalidSwap { uri, cid }) = &self.0.detail {
            map.serialize_entry("uri", uri)?;
            map.serialize_entry("cid", &cid.to_string())?;
        }

        map.end()
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.error, self.0.message)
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
    fn wire_error_serializes_atproto_shape_and_invalid_swap_detail() {
        let err = WireError::not_found("repository not found").with_retry_after(30);
        assert_eq!(err.status(), StatusCode::NOT_FOUND);
        assert_eq!(err.code(), "NotFound");
        assert_eq!(err.message(), "repository not found");
        assert_eq!(err.retry_after_secs(), Some(30));
        assert_eq!(err.detail(), None);
        let value: serde_json::Value = serde_json::from_slice(&err.to_json_bytes()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "error": "NotFound",
                "message": "repository not found",
            })
        );

        let body = RecordBody::from_cbor(&"hello").unwrap();
        let cid = body.cid();
        let uri = "at://did:plc:abc/org.tangled.track.ticket/3lubrptx57d22";
        let swap = WireError::invalid_swap(uri, cid, "stale record");
        assert_eq!(swap.status(), StatusCode::CONFLICT);
        assert_eq!(
            swap.detail(),
            Some(&WireErrorDetail::InvalidSwap {
                uri: uri.to_owned(),
                cid,
            })
        );
        let swap_json: serde_json::Value = serde_json::from_slice(&swap.to_json_bytes()).unwrap();
        assert_eq!(
            swap_json,
            serde_json::json!({
                "error": "InvalidSwap",
                "message": "stale record",
                "uri": uri,
                "cid": cid.to_string(),
            })
        );
    }
}
