//! Pure Git LFS Batch API v1 protocol constants, wire DTOs, and error types.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use http::StatusCode;
use prusik_ports::PortError;
pub use prusik_ports::{
    DEFAULT_PRESIGN_EXPIRES_SECS, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS,
    UNVERIFIED_LFS_INITIAL_DELAY_SECS,
};
use prusik_types::{ParseError, RefName, Sha256Digest, UnixSeconds, decode_hex, lowercase_hex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

pub const BATCH_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
pub const HASH_ALGO_SHA256: &str = "sha256";
const BASIC_TRANSFER: &str = "basic";
pub const MAX_BATCH_OBJECTS: usize = 100;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Lifetime in seconds (30 minutes) of knot-signed `PrusikLfsVerify`
/// capability tokens embedded in presigned `actions.verify.header`, safely
/// outlasting the 15-minute presigned upload URL.
pub const VERIFY_TOKEN_EXPIRES_SECS: u64 = DEFAULT_PRESIGN_EXPIRES_SECS + 900;

/// Canonical Git LFS HTTP route segments shared between `prusik-core` and
/// `prusik-ssh`.
pub const LFS_OBJECTS_ROUTE_PREFIX: &str = "info/lfs/objects";
pub const LFS_BATCH_ROUTE_SUFFIX: &str = "info/lfs/objects/batch";
pub const LFS_VERIFY_ROUTE_SUFFIX: &str = "info/lfs/objects/verify";

const OID_HEX_LEN: usize = 64;

const fn is_valid_oid_hex(bytes: &[u8]) -> bool {
    let mut i = 0;
    if bytes.len() != OID_HEX_LEN {
        return false;
    }
    while i < bytes.len() {
        if !matches!(bytes[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    true
}

/// Strictly validated 64-character lowercase hexadecimal SHA-256 Git LFS object
/// identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LfsOid(String);

impl LfsOid {
    pub fn new(value: impl Into<String>) -> Result<Self, ParseError> {
        let value = value.into();
        if is_valid_oid_hex(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(ParseError::invalid("LFS oid", value))
        }
    }

    pub fn from_digest(digest: Sha256Digest) -> Self {
        Self(lowercase_hex(&digest.bytes()))
    }

    pub fn digest(&self) -> Sha256Digest {
        let bytes = decode_hex(&self.0).unwrap();
        let arr: [u8; 32] = bytes.try_into().unwrap();
        Sha256Digest::new(arr)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the strong quoted HTTP `ETag` for this object (`"<oid>"`).
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.0)
    }
}

impl fmt::Display for LfsOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for LfsOid {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for LfsOid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for LfsOid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for LfsOid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

macro_rules! string_enum {
    ($name:ident, $known:ident, $predicate:ident, $value:expr) => {
        #[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
        pub enum $name {
            #[default]
            $known,
            Other(String),
        }

        impl $name {
            pub fn $predicate(&self) -> bool {
                matches!(self, Self::$known)
            }

            pub fn as_str(&self) -> &str {
                match self {
                    Self::$known => $value,
                    Self::Other(value) => value,
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Ok(if raw == $value {
                    Self::$known
                } else {
                    Self::Other(raw)
                })
            }
        }
    };
}

string_enum!(TransferAdapter, Basic, is_basic, BASIC_TRANSFER);
string_enum!(HashAlgo, Sha256, is_sha256, HASH_ALGO_SHA256);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BatchOperation {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRef {
    pub name: RefName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchObject {
    pub oid: LfsOid,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRequest {
    pub operation: BatchOperation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfers: Vec<TransferAdapter>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<BatchRef>,
    pub objects: Vec<BatchObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_algo: Option<HashAlgo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchAction {
    pub href: Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchActions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<BatchAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<BatchAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<BatchAction>,
}

/// Request payload for the Git LFS Batch API post-upload verification callback
/// (`POST /{repo}/info/lfs/objects/verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsVerifyRequest {
    pub oid: LfsOid,
    pub size: u64,
}

/// Result of a Git LFS orphan-cleanup pass (`sweep_unverified_lfs` or
/// `sweep_unreferenced_lfs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LfsSweepOutcome {
    pub deleted: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_due_at: Option<UnixSeconds>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchObjectError {
    pub code: u16,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponseObject {
    pub oid: LfsOid,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<BatchActions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BatchObjectError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    #[serde(default)]
    pub transfer: TransferAdapter,
    pub objects: Vec<BatchResponseObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_algo: Option<HashAlgo>,
}

/// Wire JSON error payload returned by Git LFS Batch & Transfer endpoints
/// (`{"message": "..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsErrorBody {
    pub message: String,
}

impl LfsErrorBody {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Serializes the Git LFS JSON error payload (`{"message": "..."}`).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }
}

/// Errors produced by Git LFS Batch API and object transfer operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LfsError {
    #[error("batch request body of {len} bytes exceeds {limit} byte limit")]
    BatchTooLarge { len: usize, limit: usize },
    #[error("verify request body of {len} bytes exceeds {limit} byte limit")]
    VerifyTooLarge { len: usize, limit: usize },
    #[error("invalid batch request: {0}")]
    InvalidBatch(String),
    #[error("invalid verify request: {0}")]
    InvalidVerify(String),
    #[error("batch exceeds {limit} objects (got {count})")]
    TooManyObjects { count: usize, limit: usize },
    #[error("no mutually supported transfer adapter, this server serves basic")]
    UnsupportedTransfer,
    #[error("unsupported hash algorithm {algo:?}")]
    UnsupportedHashAlgo { algo: String },
    #[error("object not found")]
    NotFound,
    #[error("content-length is required for an lfs object upload")]
    LengthRequired,
    #[error("object size {declared} exceeds limit {limit}")]
    SizeLimitExceeded { declared: u64, limit: u64 },
    #[error("payload exceeds {limit} byte limit")]
    PayloadTooLarge { limit: u64 },
    #[error("size mismatch, declared {declared}, received {received}")]
    SizeMismatch { declared: u64, received: u64 },
    #[error("oid mismatch, declared {declared}, computed {computed}")]
    HashMismatch { declared: LfsOid, computed: LfsOid },
    #[error("insufficient storage: {0}")]
    InsufficientStorage(String),
    #[error("cannot derive object href: {0}")]
    InvalidUrl(String),
    #[error("object store error: {0}")]
    Storage(String),
    #[error("{0}")]
    Internal(String),
}

impl From<PortError> for LfsError {
    fn from(err: PortError) -> Self {
        match err {
            PortError::QuotaExceeded(msg) => Self::InsufficientStorage(msg),
            PortError::NotFound(_) => Self::NotFound,
            PortError::TooLarge { limit } => Self::PayloadTooLarge { limit },
            other => Self::Storage(other.to_string()),
        }
    }
}

impl LfsError {
    /// Canonical HTTP status code per Git LFS Batch & Transfer specifications.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::InvalidBatch(_)
            | Self::InvalidVerify(_)
            | Self::TooManyObjects { .. }
            | Self::UnsupportedTransfer
            | Self::SizeMismatch { .. }
            | Self::HashMismatch { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::UnsupportedHashAlgo { .. } => StatusCode::CONFLICT,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::BatchTooLarge { .. }
            | Self::VerifyTooLarge { .. }
            | Self::SizeLimitExceeded { .. }
            | Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InsufficientStorage(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::InvalidUrl(_) | Self::Storage(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub const fn content_type(&self) -> &'static str {
        BATCH_MEDIA_TYPE
    }

    pub fn body(&self) -> LfsErrorBody {
        LfsErrorBody::new(self.to_string())
    }

    /// Serializes the Git LFS JSON error payload (`{"message": "..."}`).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        self.body().to_json_bytes()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SAMPLE_OID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn lfs_oid_validates_hex_digest_and_etag() {
        let oid = LfsOid::new(SAMPLE_OID).unwrap();
        assert_eq!(oid.as_str(), SAMPLE_OID);
        assert_eq!(oid.etag(), format!("\"{SAMPLE_OID}\""));
        assert_eq!(LfsOid::from_digest(oid.digest()), oid);

        assert!(LfsOid::new(SAMPLE_OID.to_ascii_uppercase()).is_err());
        assert!(LfsOid::new("short").is_err());
        assert!(LfsOid::new("g".repeat(64)).is_err());
    }

    #[test]
    fn batch_request_response_and_error_body_serde_roundtrip() {
        let oid = LfsOid::new(SAMPLE_OID).unwrap();
        let req = BatchRequest {
            operation: BatchOperation::Upload,
            transfers: vec![TransferAdapter::Basic],
            reference: Some(BatchRef {
                name: RefName::new("refs/heads/main").unwrap(),
            }),
            objects: vec![BatchObject {
                oid: oid.clone(),
                size: 42,
            }],
            hash_algo: Some(HashAlgo::Sha256),
        };
        let req_val = serde_json::to_value(&req).unwrap();
        assert_eq!(req_val["operation"], "upload");
        assert_eq!(req_val["ref"]["name"], "refs/heads/main");
        assert_eq!(
            serde_json::from_value::<BatchRequest>(req_val).unwrap(),
            req
        );

        let resp = BatchResponse {
            transfer: TransferAdapter::Basic,
            objects: vec![BatchResponseObject {
                oid,
                size: 42,
                authenticated: Some(true),
                actions: Some(BatchActions {
                    download: None,
                    upload: Some(BatchAction {
                        href: Url::parse("https://knot.example.com/upload").unwrap(),
                        header: None,
                        expires_in: Some(DEFAULT_PRESIGN_EXPIRES_SECS),
                    }),
                    verify: None,
                }),
                error: None,
            }],
            hash_algo: Some(HashAlgo::Sha256),
        };
        let resp_val = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            serde_json::from_value::<BatchResponse>(resp_val).unwrap(),
            resp
        );

        let err = LfsError::NotFound;
        assert_eq!(err.status(), StatusCode::NOT_FOUND);
        assert_eq!(err.content_type(), BATCH_MEDIA_TYPE);
        let decoded: LfsErrorBody = serde_json::from_slice(&err.to_json_bytes()).unwrap();
        assert_eq!(decoded, LfsErrorBody::new("object not found"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&LfsErrorBody::new("nope").to_json_bytes())
                .unwrap(),
            json!({ "message": "nope" })
        );
    }

    #[test]
    fn port_error_converts_cleanly_to_lfs_error() {
        let quota = LfsError::from(PortError::QuotaExceeded("full".into()));
        assert_eq!(quota, LfsError::InsufficientStorage("full".into()));
        assert_eq!(quota.status(), StatusCode::INSUFFICIENT_STORAGE);

        let missing = LfsError::from(PortError::NotFound("gone".into()));
        assert_eq!(missing, LfsError::NotFound);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let large = LfsError::from(PortError::TooLarge { limit: 4096 });
        assert_eq!(large, LfsError::PayloadTooLarge { limit: 4096 });
        assert_eq!(large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(large.to_string(), "payload exceeds 4096 byte limit");

        let storage = LfsError::from(PortError::Unavailable("r2 down".into()));
        assert_eq!(
            storage,
            LfsError::Storage("service unavailable: r2 down".into())
        );
        assert_eq!(storage.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
