//! Git LFS Batch API v1 protocol types, strict SHA-256 OID validation, and
//! error mapping.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use http::StatusCode;
use prusik_types::{RefName, RepoDid, Sha256Digest, decode_hex, lowercase_hex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

pub const BATCH_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
pub const HASH_ALGO_SHA256: &str = "sha256";
pub const BASIC_TRANSFER: &str = "basic";
pub const MAX_BATCH_OBJECTS: usize = 1000;
pub const MAX_BATCH_BODY_BYTES: usize = 1024 * 1024;
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
pub const PRIVATE_CACHE_CONTROL: &str = "private, no-store";
pub const DEFAULT_PRESIGN_EXPIRES_SECS: u64 = 3600;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;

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

/// Canonical object-store key for a repository's LFS object:
/// `lfs/<repo_did>/<oid>`.
pub fn lfs_object_key(repo: &RepoDid, oid: &LfsOid) -> String {
    format!("lfs/{}/{oid}", repo.as_str())
}

/// Strictly validated 64-character lowercase hexadecimal SHA-256 Git LFS object
/// identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LfsOid(String);

impl LfsOid {
    pub fn new(value: impl Into<String>) -> Result<Self, LfsError> {
        let value = value.into();
        if is_valid_oid_hex(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(LfsError::InvalidOid { value })
        }
    }

    pub fn from_digest(digest: Sha256Digest) -> Self {
        Self(lowercase_hex(&digest.bytes()))
    }

    pub fn digest(&self) -> Sha256Digest {
        let bytes = decode_hex(&self.0).expect("validated LfsOid is lowercase hex");
        let arr: [u8; 32] = bytes.try_into().expect("validated LfsOid is 32 bytes");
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

impl fmt::Debug for LfsOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LfsOid").field(&self.0).finish()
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
    type Err = LfsError;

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
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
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

fn default_basic_transfer() -> TransferAdapter {
    TransferAdapter::Basic
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    #[serde(default = "default_basic_transfer")]
    pub transfer: TransferAdapter,
    pub objects: Vec<BatchResponseObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_algo: Option<HashAlgo>,
}

/// Errors produced by Git LFS Batch API and object transfer operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LfsError {
    #[error("invalid LFS oid {value:?}")]
    InvalidOid { value: String },
    #[error("batch request body of {len} bytes exceeds {limit} byte limit")]
    BatchTooLarge { len: usize, limit: usize },
    #[error("invalid batch request: {0}")]
    InvalidBatch(String),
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
    #[error("size mismatch, declared {declared}, received {received}")]
    SizeMismatch { declared: u64, received: u64 },
    #[error("oid mismatch, declared {declared}, computed {computed}")]
    HashMismatch { declared: LfsOid, computed: LfsOid },
    #[error("insufficient storage: {0}")]
    InsufficientStorage(String),
    #[error("object body read failed: {0}")]
    BodyRead(String),
    #[error("cannot derive object href: {0}")]
    InvalidUrl(String),
    #[error("object store error: {0}")]
    Storage(String),
}

impl LfsError {
    /// Canonical HTTP status code per Git LFS Batch & Transfer specifications.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::InvalidOid { .. }
            | Self::InvalidBatch(_)
            | Self::TooManyObjects { .. }
            | Self::UnsupportedTransfer
            | Self::SizeMismatch { .. }
            | Self::HashMismatch { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::UnsupportedHashAlgo { .. } => StatusCode::CONFLICT,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::BatchTooLarge { .. } | Self::SizeLimitExceeded { .. } => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            Self::InsufficientStorage(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::BodyRead(_) => StatusCode::BAD_REQUEST,
            Self::InvalidUrl(_) | Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub const fn content_type(&self) -> &'static str {
        BATCH_MEDIA_TYPE
    }

    /// Serializes the Git LFS JSON error payload (`{"message": "..."}`).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "message": self.to_string() }))
            .expect("LFS error message always serializes to JSON")
    }
}
