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
}

impl From<GitError> for WireError {
    fn from(err: GitError) -> Self {
        match err {
            GitError::LimitExceeded(e) => Self::request_too_large(e.to_string()),
            GitError::Port(e) => e.into(),
            GitError::Protocol(msg)
            | GitError::Pack(msg)
            | GitError::CorruptObject { message: msg, .. } => Self::invalid_request(msg),
            e @ (GitError::ChecksumMismatch { .. }
            | GitError::MissingDeltaBase(_)
            | GitError::MissingObject(_)
            | GitError::ObjectTypeMismatch { .. }
            | GitError::UnsupportedObjectFormat { .. }) => Self::invalid_request(e.to_string()),
        }
    }
}
