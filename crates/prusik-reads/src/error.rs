use http::StatusCode;
use prusik_ports::PortError;
use prusik_types::{ObjectKind, Oid, WireError};

/// Errors produced by the Tangled 1.0 Git read engine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadsError {
    #[error("repository not found on this knot")]
    RepoNotFound,
    #[error("git reference not found")]
    RefNotFound,
    #[error("branch not found")]
    BranchNotFound,
    #[error("path not found in repository tree")]
    PathNotFound,
    #[error("file not found at specified path")]
    FileNotFound,
    #[error("entry not found at specified path")]
    EntryNotFound,
    #[error("file is too large to serve (limit {limit} bytes)")]
    BlobTooLarge { limit: u64 },
    #[error("blame exceeds resource limits: {0}")]
    BlameTooLarge(String),
    #[error("blame exceeded its computation budget")]
    BlameTimeout,
    #[error("archive exceeds maximum size of {limit} bytes")]
    ArchiveTooLarge { limit: u64 },
    #[error("failed to create archive: {0}")]
    ArchiveError(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("history traversal exceeded its computation budget")]
    HistoryTimeout,
    #[error("git object not found: {0}")]
    ObjectNotFound(Oid),
    #[error("git object {oid} is {actual}, expected {expected}")]
    ObjectType {
        oid: Oid,
        expected: ObjectKind,
        actual: ObjectKind,
    },
    #[error("failed to decode git object: {0}")]
    Decode(String),
    #[error("{0} exceeded maximum supported depth")]
    DepthExceeded(&'static str),
    #[error(transparent)]
    Port(#[from] PortError),
}

impl ReadsError {
    /// Returns `true` for genuine object/graph misses (`ObjectNotFound`,
    /// `ObjectType`, `DepthExceeded`) as opposed to infrastructure/storage
    /// errors (`Port(_)`) or object decode failures.
    pub(crate) const fn is_domain_miss(&self) -> bool {
        matches!(
            self,
            Self::ObjectNotFound(_) | Self::ObjectType { .. } | Self::DepthExceeded(_)
        )
    }

    /// Maps genuine object/graph misses to a caller-chosen domain error while
    /// preserving infrastructure/storage errors (`Port(_)`) and decode
    /// failures intact.
    pub(crate) fn map_domain_miss(self, fallback: impl FnOnce() -> Self) -> Self {
        if self.is_domain_miss() {
            fallback()
        } else {
            self
        }
    }
}

pub fn require_non_empty(val: &str, name: &str) -> Result<(), ReadsError> {
    if val.is_empty() {
        return Err(ReadsError::InvalidRequest(format!(
            "missing {name} parameter"
        )));
    }

    Ok(())
}

impl From<ReadsError> for WireError {
    fn from(err: ReadsError) -> Self {
        let message = err.to_string();

        match err {
            ReadsError::RepoNotFound => Self::named(StatusCode::NOT_FOUND, "RepoNotFound", message),
            ReadsError::RefNotFound => Self::named(StatusCode::NOT_FOUND, "RefNotFound", message),
            ReadsError::BranchNotFound => {
                Self::named(StatusCode::NOT_FOUND, "BranchNotFound", message)
            }
            ReadsError::PathNotFound => Self::named(StatusCode::NOT_FOUND, "PathNotFound", message),
            ReadsError::FileNotFound => Self::named(StatusCode::NOT_FOUND, "FileNotFound", message),
            ReadsError::EntryNotFound => {
                Self::named(StatusCode::NOT_FOUND, "EntryNotFound", message)
            }
            ReadsError::BlobTooLarge { .. } => {
                Self::named(StatusCode::PAYLOAD_TOO_LARGE, "BlobTooLarge", message)
            }
            ReadsError::BlameTooLarge(_) => {
                Self::named(StatusCode::PAYLOAD_TOO_LARGE, "BlameTooLarge", message)
            }
            ReadsError::BlameTimeout => {
                Self::named(StatusCode::SERVICE_UNAVAILABLE, "BlameTimeout", message)
            }
            ReadsError::ArchiveTooLarge { .. } => Self::archive_too_large(message),
            ReadsError::ArchiveError(_) => {
                Self::named(StatusCode::BAD_REQUEST, "ArchiveError", message)
            }
            ReadsError::InvalidRequest(msg) => Self::invalid_request(msg),
            ReadsError::HistoryTimeout => Self::overloaded(message),
            ReadsError::ObjectNotFound(_)
            | ReadsError::ObjectType { .. }
            | ReadsError::Decode(_)
            | ReadsError::DepthExceeded(_) => Self::internal(message),
            ReadsError::Port(port_err) => port_err.into(),
        }
    }
}
