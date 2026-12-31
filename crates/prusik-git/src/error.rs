use prusik_ports::PortError;
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, WireError};

/// Errors produced by Git wire protocol parsing, packfile ingestion/building,
/// and object reads.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error(transparent)]
    LimitExceeded(#[from] PackLimitExceeded),

    #[error(transparent)]
    Port(#[from] PortError),

    #[error("git protocol error: {0}")]
    Protocol(String),

    #[error("malformed packfile: {0}")]
    Pack(String),

    #[error("pack checksum mismatch: expected {expected}, computed {actual}")]
    ChecksumMismatch { expected: Oid, actual: Oid },

    #[error("missing delta base object {0}")]
    MissingDeltaBase(Oid),

    #[error("missing required git object {0}")]
    MissingObject(Oid),

    #[error("git object {oid} has type {actual}, expected {expected}")]
    ObjectTypeMismatch {
        oid: Oid,
        expected: ObjectKind,
        actual: ObjectKind,
    },

    #[error("unsupported object format {actual}, repository uses {expected}")]
    UnsupportedObjectFormat {
        expected: ObjectFormat,
        actual: ObjectFormat,
    },

    #[error("corrupt git object{}: {message}", oid.map(|o| format!(" {o}")).unwrap_or_default())]
    CorruptObject { oid: Option<Oid>, message: String },

    #[error("fsck error in git object {oid}: {message}")]
    Fsck { oid: Oid, message: String },
}

impl From<GitError> for WireError {
    fn from(err: GitError) -> Self {
        match err {
            GitError::LimitExceeded(e) => Self::request_too_large(e.to_string()),
            GitError::Port(e) => e.into(),
            GitError::Protocol(msg) | GitError::Pack(msg) => Self::invalid_request(msg),
            e @ GitError::CorruptObject { .. } => Self::internal(e.to_string()),
            e @ (GitError::ChecksumMismatch { .. }
            | GitError::MissingDeltaBase(_)
            | GitError::MissingObject(_)
            | GitError::ObjectTypeMismatch { .. }
            | GitError::UnsupportedObjectFormat { .. }
            | GitError::Fsck { .. }) => Self::invalid_request(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::*;

    #[test]
    fn corrupt_object_maps_to_internal_preserving_oid_while_protocol_stays_bad_request() {
        let oid = Oid::from_hex("0123456789abcdef0123456789abcdef01234567").unwrap();
        let corrupt = WireError::from(GitError::CorruptObject {
            oid: Some(oid),
            message: "bad tree header".into(),
        });
        assert_eq!(corrupt.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(corrupt.code(), "InternalError");
        assert!(corrupt.message().contains("corrupt git object"));
        assert!(corrupt.message().contains(&oid.to_hex()));
        assert!(corrupt.message().contains("bad tree header"));

        let proto = WireError::from(GitError::Protocol("bad pkt".into()));
        assert_eq!(proto.status(), StatusCode::BAD_REQUEST);
        assert_eq!(proto.code(), "InvalidRequest");

        let pack = WireError::from(GitError::Pack("truncated".into()));
        assert_eq!(pack.status(), StatusCode::BAD_REQUEST);
        assert_eq!(pack.code(), "InvalidRequest");
    }
}
