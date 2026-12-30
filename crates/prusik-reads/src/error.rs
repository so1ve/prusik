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

    /// Converts this read error into the exact Tangled 1.0 HTTP/XRPC
    /// [`WireError`].
    pub fn into_wire_error(self) -> WireError {
        let message = self.to_string();
        match self {
            Self::RepoNotFound => WireError::named(StatusCode::NOT_FOUND, "RepoNotFound", message),
            Self::RefNotFound => WireError::named(StatusCode::NOT_FOUND, "RefNotFound", message),
            Self::BranchNotFound => {
                WireError::named(StatusCode::NOT_FOUND, "BranchNotFound", message)
            }
            Self::PathNotFound => WireError::named(StatusCode::NOT_FOUND, "PathNotFound", message),
            Self::FileNotFound => WireError::named(StatusCode::NOT_FOUND, "FileNotFound", message),
            Self::EntryNotFound => {
                WireError::named(StatusCode::NOT_FOUND, "EntryNotFound", message)
            }
            Self::BlobTooLarge { .. } => {
                WireError::named(StatusCode::PAYLOAD_TOO_LARGE, "BlobTooLarge", message)
            }
            Self::BlameTooLarge(_) => {
                WireError::named(StatusCode::PAYLOAD_TOO_LARGE, "BlameTooLarge", message)
            }
            Self::BlameTimeout => {
                WireError::named(StatusCode::SERVICE_UNAVAILABLE, "BlameTimeout", message)
            }
            Self::ArchiveTooLarge { .. } => WireError::archive_too_large(message),
            Self::ArchiveError(_) => {
                WireError::named(StatusCode::BAD_REQUEST, "ArchiveError", message)
            }
            Self::InvalidRequest(msg) => WireError::invalid_request(msg),
            Self::HistoryTimeout => WireError::overloaded(message),
            Self::ObjectNotFound(_)
            | Self::ObjectType { .. }
            | Self::Decode(_)
            | Self::DepthExceeded(_) => WireError::internal(message),
            Self::Port(err) => err.into(),
        }
    }
}

impl From<ReadsError> for WireError {
    fn from(err: ReadsError) -> Self {
        err.into_wire_error()
    }
}
