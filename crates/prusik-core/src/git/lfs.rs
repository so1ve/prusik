//! Git LFS Batch API v1 protocol DTOs, batch URL planning, direct streaming
//! object GET/HEAD (`CoreBody::ObjectRange`), and zero-copy SHA-256 verified
//! object PUT.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_atproto::verify_secp256k1;
use prusik_git::{GitError, extract_commit_row};
use prusik_ports::{CommitRow, ObjectStore, PortError, PresignMethod, PresignRequest, PutOptions};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, ParseError, RefName, RepoDid, Sha256Digest, UnixSeconds,
    Visibility, WireError, decode_hex, lowercase_hex,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::auth::{ResolvedGitTarget, TransferAuth, TransferSurface};
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreError, CoreRequest, CoreResponse, CoreResult,
    conditional_range_response,
};

pub const BATCH_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
pub const HASH_ALGO_SHA256: &str = "sha256";
const BASIC_TRANSFER: &str = "basic";
pub const MAX_BATCH_OBJECTS: usize = 100;
const MAX_BATCH_BODY_BYTES: usize = 1024 * 1024;
const MAX_VERIFY_BODY_BYTES: usize = 4 * 1024;
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const PRIVATE_CACHE_CONTROL: &str = "no-store";
pub const DEFAULT_PRESIGN_EXPIRES_SECS: u64 = 900;
/// Lifetime in seconds (30 minutes) of knot-signed `PrusikLfsVerify`
/// capability tokens embedded in presigned `actions.verify.header`, safely
/// outlasting the 15-minute presigned upload URL.
pub const VERIFY_TOKEN_EXPIRES_SECS: u64 = DEFAULT_PRESIGN_EXPIRES_SECS + 900;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Grace period (1 hour > 15m presign TTL) before unverified LFS blobs in
/// object storage are deleted as abandoned uploads.
pub const LFS_UNVERIFIED_GRACE_SECS: i64 = 3_600;
/// Grace period (24 hours) before verified LFS objects not referenced by any
/// live Git ref are garbage-collected.
pub const LFS_GC_GRACE_SECS: i64 = 24 * 3_600;

const LFS_VERIFY_AUTH_PREFIX: &str = "PrusikLfsVerify ";
const LFS_VERIFY_SIGNING_DOMAIN: &[u8] = b"prusik-lfs-verify-v1\0";
const LFS_UNVERIFIED_SWEEP_DELETE_CAP: usize = 512;
const LFS_SWEEP_TRUNCATED_RETRY_SECS: i64 = 60;

const MAX_LFS_POINTER_BYTES: u64 = 1024;
const LFS_POINTER_VERSION_LINE: &str = "version https://git-lfs.github.com/spec/v1";
const LFS_GC_LOOKUP_BATCH_SIZE: usize = 512;
const LFS_GC_COMMIT_PREFETCH_LIMIT: usize = 4096;
const LFS_GC_BLOB_READ_BATCH_SIZE: usize = 256;
const LFS_GC_DELETE_BATCH_SIZE: usize = 500;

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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LfsVerifyClaims {
    r: String,
    o: String,
    s: u64,
    e: i64,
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

/// Errors produced by Git LFS Batch API and object transfer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LfsError {
    BatchTooLarge { len: usize, limit: usize },
    VerifyTooLarge { len: usize, limit: usize },
    InvalidBatch(String),
    InvalidVerify(String),
    TooManyObjects { count: usize, limit: usize },
    UnsupportedTransfer,
    UnsupportedHashAlgo { algo: String },
    NotFound,
    LengthRequired,
    SizeLimitExceeded { declared: u64, limit: u64 },
    SizeMismatch { declared: u64, received: u64 },
    HashMismatch { declared: LfsOid, computed: LfsOid },
    InsufficientStorage(String),
    InvalidUrl(String),
    Storage(String),
    Internal(String),
}

impl fmt::Display for LfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchTooLarge { len, limit } => {
                write!(
                    f,
                    "batch request body of {len} bytes exceeds {limit} byte limit"
                )
            }
            Self::VerifyTooLarge { len, limit } => {
                write!(
                    f,
                    "verify request body of {len} bytes exceeds {limit} byte limit"
                )
            }
            Self::InvalidBatch(msg) => write!(f, "invalid batch request: {msg}"),
            Self::InvalidVerify(msg) => write!(f, "invalid verify request: {msg}"),
            Self::TooManyObjects { count, limit } => {
                write!(f, "batch exceeds {limit} objects (got {count})")
            }
            Self::UnsupportedTransfer => {
                f.write_str("no mutually supported transfer adapter, this server serves basic")
            }
            Self::UnsupportedHashAlgo { algo } => {
                write!(f, "unsupported hash algorithm {algo:?}")
            }
            Self::NotFound => f.write_str("object not found"),
            Self::LengthRequired => {
                f.write_str("content-length is required for an lfs object upload")
            }
            Self::SizeLimitExceeded { declared, limit } => {
                write!(f, "object size {declared} exceeds limit {limit}")
            }
            Self::SizeMismatch { declared, received } => {
                write!(f, "size mismatch, declared {declared}, received {received}")
            }
            Self::HashMismatch { declared, computed } => {
                write!(f, "oid mismatch, declared {declared}, computed {computed}")
            }
            Self::InsufficientStorage(msg) => write!(f, "insufficient storage: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "cannot derive object href: {msg}"),
            Self::Storage(msg) => write!(f, "object store error: {msg}"),
            Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl LfsError {
    /// Canonical HTTP status code per Git LFS Batch & Transfer specifications.
    pub(crate) fn status(&self) -> StatusCode {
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
            | Self::SizeLimitExceeded { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InsufficientStorage(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::InvalidUrl(_) | Self::Storage(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub(crate) const fn content_type(&self) -> &'static str {
        BATCH_MEDIA_TYPE
    }

    /// Serializes the Git LFS JSON error payload (`{"message": "..."}`).
    pub(crate) fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "message": self.to_string() })).unwrap()
    }
}

/// Parses and validates a raw `application/vnd.git-lfs+json` batch request
/// body.
fn parse_batch_request(body: &[u8]) -> Result<BatchRequest, LfsError> {
    if body.len() > MAX_BATCH_BODY_BYTES {
        return Err(LfsError::BatchTooLarge {
            len: body.len(),
            limit: MAX_BATCH_BODY_BYTES,
        });
    }
    let request: BatchRequest =
        serde_json::from_slice(body).map_err(|err| LfsError::InvalidBatch(err.to_string()))?;
    if request.objects.len() > MAX_BATCH_OBJECTS {
        return Err(LfsError::TooManyObjects {
            count: request.objects.len(),
            limit: MAX_BATCH_OBJECTS,
        });
    }
    if !request.transfers.is_empty() && !request.transfers.iter().any(TransferAdapter::is_basic) {
        return Err(LfsError::UnsupportedTransfer);
    }
    if let Some(algo) = &request.hash_algo
        && !algo.is_sha256()
    {
        return Err(LfsError::UnsupportedHashAlgo {
            algo: algo.as_str().to_owned(),
        });
    }
    Ok(request)
}

fn parse_verify_request(body: &[u8]) -> Result<LfsVerifyRequest, LfsError> {
    if body.len() > MAX_VERIFY_BODY_BYTES {
        return Err(LfsError::VerifyTooLarge {
            len: body.len(),
            limit: MAX_VERIFY_BODY_BYTES,
        });
    }
    let request: LfsVerifyRequest =
        serde_json::from_slice(body).map_err(|err| LfsError::InvalidVerify(err.to_string()))?;
    if request.size > DEFAULT_MAX_OBJECT_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared: request.size,
            limit: DEFAULT_MAX_OBJECT_BYTES,
        });
    }
    Ok(request)
}

fn object_href(base: &Url, repo_path: &str, oid: &LfsOid) -> Result<Url, LfsError> {
    let base_trimmed = base.as_str().trim_end_matches('/');
    let path_trimmed = repo_path.trim_matches('/');
    Url::parse(&format!(
        "{base_trimmed}/{path_trimmed}/info/lfs/objects/{oid}"
    ))
    .map_err(|err| LfsError::InvalidUrl(err.to_string()))
}

fn verify_href(base: &Url, repo_path: &str) -> Result<Url, LfsError> {
    let base_trimmed = base.as_str().trim_end_matches('/');
    let path_trimmed = repo_path.trim_matches('/');
    Url::parse(&format!(
        "{base_trimmed}/{path_trimmed}/info/lfs/objects/verify"
    ))
    .map_err(|err| LfsError::InvalidUrl(err.to_string()))
}

fn headers_to_map(headers: Vec<(String, String)>) -> Option<BTreeMap<String, String>> {
    if headers.is_empty() {
        None
    } else {
        Some(headers.into_iter().collect())
    }
}

async fn try_presign(
    store: &dyn ObjectStore,
    req: PresignRequest,
) -> Result<Option<BatchAction>, LfsError> {
    match store.presign(req).await {
        Ok(Some(presigned)) => Ok(Some(BatchAction {
            href: presigned.url,
            header: headers_to_map(presigned.headers),
            expires_in: Some(DEFAULT_PRESIGN_EXPIRES_SECS),
        })),
        Ok(None) | Err(PortError::Unsupported(_)) => Ok(None),
        Err(err) => Err(LfsError::Storage(err.to_string())),
    }
}

fn batch_object_error(oid: &LfsOid, size: u64, code: u16, message: String) -> BatchResponseObject {
    BatchResponseObject {
        oid: oid.clone(),
        size,
        authenticated: None,
        actions: None,
        error: Some(BatchObjectError { code, message }),
    }
}

fn unique_batch_digests(objects: &[BatchObject]) -> Vec<Sha256Digest> {
    let mut unique: Vec<Sha256Digest> = objects.iter().map(|obj| obj.oid.digest()).collect();
    unique.sort_unstable();
    unique.dedup();
    unique
}

/// Parses a Git LFS v1 pointer blob (`<= 1024` bytes) and returns its SHA-256
/// object digest if valid.
fn parse_lfs_pointer_oid(bytes: &[u8]) -> Option<Sha256Digest> {
    if bytes.len() > MAX_LFS_POINTER_BYTES as usize {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split('\n');
    let first = lines.next()?.trim_end_matches('\r');
    if first != LFS_POINTER_VERSION_LINE {
        return None;
    }
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if let Some(hex) = line.strip_prefix("oid sha256:") {
            return LfsOid::new(hex).ok().map(|oid| oid.digest());
        }
    }
    None
}

fn parse_tree_child_oids(
    tree_oid: Oid,
    bytes: &[u8],
    format: ObjectFormat,
) -> Result<Vec<Oid>, GitError> {
    let hash_len = format.hash_len();
    let mut pos = 0usize;
    let mut children = Vec::new();
    while pos < bytes.len() {
        let Some(space_rel) = bytes[pos..].iter().position(|&b| b == b' ') else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: missing mode separator".to_owned(),
            });
        };
        let mode = &bytes[pos..pos + space_rel];
        let name_start = pos + space_rel + 1;
        let Some(nul_rel) = bytes[name_start..].iter().position(|&b| b == 0) else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: missing NUL terminator".to_owned(),
            });
        };
        let oid_start = name_start + nul_rel + 1;
        let Some(oid_end) = oid_start.checked_add(hash_len) else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: hash range overflow".to_owned(),
            });
        };
        if oid_end > bytes.len() {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: truncated object ID".to_owned(),
            });
        }
        // Skip submodule gitlinks (`160000`), which reference commits in other
        // repositories.
        if mode != b"160000" {
            let child = Oid::from_bytes(&bytes[oid_start..oid_end]).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(tree_oid),
                    message: format!("invalid tree entry OID: {e}"),
                }
            })?;
            children.push(child);
        }
        pos = oid_end;
    }
    Ok(children)
}

fn parse_tag_target_oid(tag_oid: Oid, bytes: &[u8], format: ObjectFormat) -> Result<Oid, GitError> {
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex_bytes) = line.strip_prefix(b"object ") {
            let hex = std::str::from_utf8(hex_bytes).map_err(|e| GitError::CorruptObject {
                oid: Some(tag_oid),
                message: format!("invalid tag object header: {e}"),
            })?;
            let target = Oid::from_hex(hex).map_err(|e| GitError::CorruptObject {
                oid: Some(tag_oid),
                message: format!("invalid tag target OID: {e}"),
            })?;
            if target.format() != format {
                return Err(GitError::UnsupportedObjectFormat {
                    expected: format,
                    actual: target.format(),
                });
            }
            return Ok(target);
        }
    }
    Err(GitError::CorruptObject {
        oid: Some(tag_oid),
        message: "invalid tag object: missing object header".to_owned(),
    })
}

/// Parses a required `Content-Length` header value as a `u64`, rejecting
/// conflicting duplicates.
fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let n = value.to_str().ok()?.trim().parse::<u64>().ok()?;
        match parsed {
            None => parsed = Some(n),
            Some(prev) if prev == n => {}
            Some(_) => return None,
        }
    }
    parsed
}

const fn lfs_cache_control(visibility: Visibility) -> &'static str {
    match visibility {
        Visibility::Public => IMMUTABLE_CACHE_CONTROL,
        Visibility::Private => PRIVATE_CACHE_CONTROL,
    }
}

fn lfs_verify_signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LFS_VERIFY_SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(LFS_VERIFY_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}

fn is_lfs_verify_auth_header(header_value: &str) -> bool {
    header_value
        .trim_start()
        .starts_with(LFS_VERIFY_AUTH_PREFIX)
}

fn fold_earlier_due(current: Option<UnixSeconds>, candidate: UnixSeconds) -> Option<UnixSeconds> {
    Some(match current {
        Some(existing) => existing.min(candidate),
        None => candidate,
    })
}

impl KnotService {
    fn mint_lfs_verify_token(
        &self,
        repo_did: &RepoDid,
        oid: &LfsOid,
        size: u64,
    ) -> Result<String, LfsError> {
        let now = self.clock.now_unix_seconds();
        let exp = now.saturating_add(VERIFY_TOKEN_EXPIRES_SECS as i64);
        let claims = LfsVerifyClaims {
            r: repo_did.as_str().to_owned(),
            o: oid.as_str().to_owned(),
            s: size,
            e: exp,
        };
        let payload_bytes = serde_json::to_vec(&claims)
            .map_err(|err| LfsError::Internal(format!("failed to encode verify token: {err}")))?;
        let signing_input = lfs_verify_signing_input(&payload_bytes);
        let sig = self
            .signer
            .sign_secp256k1(&signing_input)
            .map_err(|err| LfsError::Internal(format!("failed to sign verify token: {err}")))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(format!("{LFS_VERIFY_AUTH_PREFIX}{payload_b64}.{sig_b64}"))
    }

    fn verify_lfs_verify_token(
        &self,
        header_value: &str,
        expected_repo: &RepoDid,
    ) -> Option<LfsVerifyClaims> {
        let token = header_value.trim().strip_prefix(LFS_VERIFY_AUTH_PREFIX)?;
        let (payload_b64, sig_b64) = token.split_once('.')?;
        if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
            return None;
        }
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        if sig_bytes.len() != 64 {
            return None;
        }
        let signing_input = lfs_verify_signing_input(&payload_bytes);
        let pubkey = self.signer.public_key_compressed();
        verify_secp256k1(&pubkey, &signing_input, &sig_bytes).ok()?;

        let claims: LfsVerifyClaims = serde_json::from_slice(&payload_bytes).ok()?;
        let now = self.clock.now_unix_seconds();
        if claims.e < now || claims.r != expected_repo.as_str() {
            return None;
        }
        Some(claims)
    }
    async fn delete_lfs_object_best_effort(&self, repo: &RepoDid, key: &str) {
        if let Err(err) = self
            .objects
            .delete_batch(std::slice::from_ref(&key.to_owned()))
            .await
        {
            tracing::warn!(
                repo = %repo,
                key = %key,
                error = %err,
                "failed to delete unverified LFS object"
            );
        }
    }

    async fn plan_download_batch(
        &self,
        target: &ResolvedGitTarget,
        request: &BatchRequest,
    ) -> Result<BatchResponse, LfsError> {
        let recorded = if request.objects.is_empty() {
            HashMap::new()
        } else {
            let unique_oids = unique_batch_digests(&request.objects);
            self.meta
                .lookup_lfs_objects(&target.repo.did, &unique_oids)
                .await
                .map_err(|err| LfsError::Storage(err.to_string()))?
        };

        let mut objects = Vec::with_capacity(request.objects.len());
        for object in &request.objects {
            let digest = object.oid.digest();
            let Some(&recorded_size) = recorded.get(&digest) else {
                objects.push(batch_object_error(
                    &object.oid,
                    object.size,
                    404,
                    "Object does not exist".to_owned(),
                ));
                continue;
            };
            if recorded_size != object.size {
                objects.push(batch_object_error(
                    &object.oid,
                    object.size,
                    422,
                    "Object size mismatch".to_owned(),
                ));
                continue;
            }

            let key = lfs_object_key(&target.repo.did, &object.oid);
            let presigned = try_presign(
                self.objects.as_ref(),
                PresignRequest {
                    method: PresignMethod::Get,
                    key,
                    expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
                    content_type: None,
                    content_length: None,
                    checksum_sha256_b64: None,
                    if_none_match_star: false,
                },
            )
            .await?;

            let planned = match presigned {
                Some(action) => BatchResponseObject {
                    oid: object.oid.clone(),
                    size: recorded_size,
                    authenticated: Some(true),
                    actions: Some(BatchActions {
                        download: Some(action),
                        upload: None,
                        verify: None,
                    }),
                    error: None,
                },
                None => {
                    let href =
                        object_href(&self.config.service_url, &target.route_prefix, &object.oid)?;
                    let authenticated = match target.repo.visibility {
                        Visibility::Public => Some(true),
                        // Private repos require `git-lfs` to send
                        // `Authorization` on knot-hosted GETs.
                        Visibility::Private => None,
                    };
                    BatchResponseObject {
                        oid: object.oid.clone(),
                        size: recorded_size,
                        authenticated,
                        actions: Some(BatchActions {
                            download: Some(BatchAction {
                                href,
                                header: None,
                                expires_in: None,
                            }),
                            upload: None,
                            verify: None,
                        }),
                        error: None,
                    }
                }
            };
            objects.push(planned);
        }

        Ok(BatchResponse {
            transfer: TransferAdapter::Basic,
            objects,
            hash_algo: Some(HashAlgo::Sha256),
        })
    }

    async fn plan_upload_batch(
        &self,
        target: &ResolvedGitTarget,
        request: &BatchRequest,
    ) -> Result<BatchResponse, LfsError> {
        let mut recorded = if request.objects.is_empty() {
            HashMap::new()
        } else {
            let unique_oids = unique_batch_digests(&request.objects);
            self.meta
                .lookup_lfs_objects(&target.repo.did, &unique_oids)
                .await
                .map_err(|err| LfsError::Storage(err.to_string()))?
        };

        let mut cumulative_bytes = 0u64;
        let mut pending_uploads: HashMap<Sha256Digest, BatchResponseObject> = HashMap::new();
        let mut objects = Vec::with_capacity(request.objects.len());

        for object in &request.objects {
            let digest = object.oid.digest();

            if let Some(&recorded_size) = recorded.get(&digest) {
                if recorded_size == object.size {
                    objects.push(BatchResponseObject {
                        oid: object.oid.clone(),
                        size: recorded_size,
                        authenticated: Some(true),
                        actions: None,
                        error: None,
                    });
                } else {
                    objects.push(batch_object_error(
                        &object.oid,
                        object.size,
                        422,
                        "Object size mismatch".to_owned(),
                    ));
                }
                continue;
            }

            if object.size > DEFAULT_MAX_OBJECT_BYTES {
                objects.push(batch_object_error(
                    &object.oid,
                    object.size,
                    413,
                    format!(
                        "object size {} exceeds limit {DEFAULT_MAX_OBJECT_BYTES}",
                        object.size
                    ),
                ));
                continue;
            }

            // Deduplicate pending quota accounting and upload planning if the
            // batch lists the same OID more than once.
            if let Some(prev) = pending_uploads.get(&digest) {
                if prev.size == object.size {
                    objects.push(prev.clone());
                } else {
                    objects.push(batch_object_error(
                        &object.oid,
                        object.size,
                        422,
                        "Object size mismatch".to_owned(),
                    ));
                }
                continue;
            }

            let key = lfs_object_key(&target.repo.did, &object.oid);

            // Reconcile an interrupted presigned upload that reached object
            // storage before the client called `verify`.
            let existing = self
                .objects
                .head(&key)
                .await
                .map_err(|err| LfsError::Storage(err.to_string()))?;
            if let Some(meta) = existing {
                if meta.size == object.size {
                    match self
                        .enforce_storage_quota(
                            &target.repo,
                            cumulative_bytes.saturating_add(meta.size),
                        )
                        .await
                    {
                        Ok(()) => {
                            self.meta
                                .record_lfs_object(&target.repo.did, &digest, meta.size)
                                .await
                                .map_err(|err| LfsError::Storage(err.to_string()))?;
                            self.sync_repo_storage_bytes(&target.repo.did).await;
                            recorded.insert(digest, meta.size);
                            objects.push(BatchResponseObject {
                                oid: object.oid.clone(),
                                size: meta.size,
                                authenticated: Some(true),
                                actions: None,
                                error: None,
                            });
                            continue;
                        }
                        Err(err) if err.status() == StatusCode::INSUFFICIENT_STORAGE => {
                            self.delete_lfs_object_best_effort(&target.repo.did, &key)
                                .await;
                            objects.push(batch_object_error(
                                &object.oid,
                                object.size,
                                507,
                                err.message().to_owned(),
                            ));
                            continue;
                        }
                        Err(err) => return Err(LfsError::Storage(err.message().to_owned())),
                    }
                } else {
                    // Remove stale mismatched unverified blob so fresh upload
                    // with `If-None-Match: *` can proceed cleanly.
                    self.delete_lfs_object_best_effort(&target.repo.did, &key)
                        .await;
                }
            }

            // Enforce cumulative storage quota BEFORE issuing upload URLs.
            let next_cumulative = cumulative_bytes.saturating_add(object.size);
            if let Err(err) = self
                .enforce_storage_quota(&target.repo, next_cumulative)
                .await
            {
                if err.status() == StatusCode::INSUFFICIENT_STORAGE {
                    objects.push(batch_object_error(
                        &object.oid,
                        object.size,
                        507,
                        err.message().to_owned(),
                    ));
                    continue;
                }
                return Err(LfsError::Storage(err.message().to_owned()));
            }

            let checksum_sha256_b64 =
                base64::engine::general_purpose::STANDARD.encode(digest.bytes());
            let presigned = try_presign(
                self.objects.as_ref(),
                PresignRequest {
                    method: PresignMethod::Put,
                    key,
                    expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
                    content_type: Some("application/octet-stream".to_owned()),
                    content_length: Some(object.size),
                    checksum_sha256_b64: Some(checksum_sha256_b64),
                    if_none_match_star: true,
                },
            )
            .await?;

            let planned = match presigned {
                Some(upload_action) => {
                    let verify_url = verify_href(&self.config.service_url, &target.route_prefix)?;
                    let verify_token =
                        self.mint_lfs_verify_token(&target.repo.did, &object.oid, object.size)?;
                    BatchResponseObject {
                        oid: object.oid.clone(),
                        size: object.size,
                        authenticated: Some(true),
                        actions: Some(BatchActions {
                            download: None,
                            upload: Some(upload_action),
                            // Real `git-lfs` skips its credential helper when
                            // `authenticated: true`, so embed a short-lived
                            // knot-signed verify capability token scoped to
                            // `(repo_did, oid, size, exp)`.
                            verify: Some(BatchAction {
                                href: verify_url,
                                header: Some(BTreeMap::from([(
                                    "Authorization".to_owned(),
                                    verify_token,
                                )])),
                                expires_in: Some(VERIFY_TOKEN_EXPIRES_SECS),
                            }),
                        }),
                        error: None,
                    }
                }
                None => {
                    let href =
                        object_href(&self.config.service_url, &target.route_prefix, &object.oid)?;
                    BatchResponseObject {
                        oid: object.oid.clone(),
                        size: object.size,
                        // Omit `authenticated` when returning a knot-hosted
                        // upload URL so `git-lfs` re-sends the batch request's
                        // `Authorization` header on the subsequent `PUT`.
                        authenticated: None,
                        actions: Some(BatchActions {
                            download: None,
                            upload: Some(BatchAction {
                                href,
                                header: None,
                                expires_in: None,
                            }),
                            verify: None,
                        }),
                        error: None,
                    }
                }
            };

            cumulative_bytes = next_cumulative;
            pending_uploads.insert(digest, planned.clone());
            objects.push(planned);
        }

        Ok(BatchResponse {
            transfer: TransferAdapter::Basic,
            objects,
            hash_algo: Some(HashAlgo::Sha256),
        })
    }

    /// `POST /{did}[/{name}]/info/lfs/objects/batch`
    pub(crate) async fn handle_lfs_batch(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        let batch_req = match parse_batch_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        };

        let planned = match batch_req.operation {
            BatchOperation::Upload => {
                if let Err(resp) = self
                    .authorize_transfer_write(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
                self.plan_upload_batch(&target, &batch_req).await
            }
            BatchOperation::Download => {
                if let Err(resp) = self
                    .authorize_transfer_read(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
                self.plan_download_batch(&target, &batch_req).await
            }
        };

        match planned {
            Ok(batch_resp) => match serde_json::to_vec(&batch_resp) {
                Ok(bytes) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, bytes),
                Err(err) => CoreResponse::wire_error(&WireError::internal(err.to_string())),
            },
            Err(err) => CoreResponse::lfs_error(&err),
        }
    }

    /// `POST /{did}[/{name}]/info/lfs/objects/verify`
    pub(crate) async fn handle_lfs_verify(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        let verify_req = if matches!(auth, TransferAuth::Http)
            && let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
            && is_lfs_verify_auth_header(auth_hdr)
        {
            let Some(claims) = self.verify_lfs_verify_token(auth_hdr, &target.repo.did) else {
                return CoreResponse::lfs_unauthorized("invalid LFS verify authorization token");
            };
            let verify_req = match parse_verify_request(&req.body) {
                Ok(r) => r,
                Err(err) => return CoreResponse::lfs_error(&err),
            };
            if claims.o != verify_req.oid.as_str() || claims.s != verify_req.size {
                return CoreResponse::lfs_unauthorized(
                    "LFS verify token does not match requested object",
                );
            }
            verify_req
        } else {
            if let Err(resp) = self
                .authorize_transfer_write(req, &target, TransferSurface::Lfs, auth)
                .await
            {
                return resp;
            }
            match parse_verify_request(&req.body) {
                Ok(r) => r,
                Err(err) => return CoreResponse::lfs_error(&err),
            }
        };

        match self.verify_lfs_object(verify_req, &target).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::lfs_error(&err),
        }
    }

    async fn verify_lfs_object(
        &self,
        verify_req: LfsVerifyRequest,
        target: &ResolvedGitTarget,
    ) -> Result<CoreResponse, LfsError> {
        let digest = verify_req.oid.digest();

        // Idempotent fast-path: already recorded in authoritative `lfs_objects`
        // (0 object-store calls).
        let recorded = self
            .meta
            .lookup_lfs_objects(&target.repo.did, &[digest])
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?;
        if let Some(&recorded_size) = recorded.get(&digest) {
            if recorded_size == verify_req.size {
                return Ok(CoreResponse::bytes(
                    StatusCode::OK,
                    BATCH_MEDIA_TYPE,
                    Bytes::from_static(b"{}"),
                ));
            }
            return Err(LfsError::SizeMismatch {
                declared: verify_req.size,
                received: recorded_size,
            });
        }

        let key = lfs_object_key(&target.repo.did, &verify_req.oid);
        let Some(meta) = self
            .objects
            .head(&key)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?
        else {
            return Err(LfsError::NotFound);
        };
        if meta.size != verify_req.size {
            return Err(LfsError::SizeMismatch {
                declared: verify_req.size,
                received: meta.size,
            });
        }

        if let Err(err) = self.enforce_storage_quota(&target.repo, meta.size).await {
            if err.status() == StatusCode::INSUFFICIENT_STORAGE {
                self.delete_lfs_object_best_effort(&target.repo.did, &key)
                    .await;
                return Err(LfsError::InsufficientStorage(err.message().to_owned()));
            }
            return Err(LfsError::Storage(err.message().to_owned()));
        }

        self.meta
            .record_lfs_object(&target.repo.did, &digest, meta.size)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?;
        self.sync_repo_storage_bytes(&target.repo.did).await;
        Ok(CoreResponse::bytes(
            StatusCode::OK,
            BATCH_MEDIA_TYPE,
            Bytes::from_static(b"{}"),
        ))
    }

    async fn handle_lfs_get_or_head(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
        oid_raw: &str,
    ) -> CoreResponse {
        let Ok(oid) = LfsOid::new(oid_raw) else {
            return CoreResponse::lfs_error(&LfsError::NotFound);
        };
        let digest = oid.digest();
        let recorded = match self
            .meta
            .lookup_lfs_objects(&target.repo.did, &[digest])
            .await
        {
            Ok(map) => map,
            Err(err) => return CoreResponse::lfs_error(&LfsError::Storage(err.to_string())),
        };
        if !recorded.contains_key(&digest) {
            return CoreResponse::lfs_error(&LfsError::NotFound);
        }

        let key = lfs_object_key(&target.repo.did, &oid);
        let meta = match self.objects.head(&key).await {
            Ok(Some(meta)) => meta,
            Ok(None) => return CoreResponse::lfs_error(&LfsError::NotFound),
            Err(err) => return CoreResponse::lfs_error(&LfsError::Storage(err.to_string())),
        };

        let etag = oid.etag();
        conditional_range_response(
            req,
            ConditionalRangeSpec {
                content_type: "application/octet-stream",
                etag: &etag,
                cache_control: lfs_cache_control(target.repo.visibility),
                total_size: meta.size,
                last_modified_secs: meta.last_modified_secs,
                emit_last_modified: false,
                content_disposition: None,
                link: None,
                is_head: req.method == Method::HEAD,
            },
            |range| match range {
                Some(r) => CoreBody::ObjectRange {
                    key,
                    offset: Some(r.start),
                    length: Some(r.end - r.start),
                },
                None => CoreBody::ObjectRange {
                    key,
                    offset: None,
                    length: None,
                },
            },
        )
    }

    async fn handle_lfs_put(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
        oid_raw: &str,
    ) -> Result<CoreResponse, LfsError> {
        let oid = LfsOid::new(oid_raw).map_err(|_| LfsError::NotFound)?;
        let declared = parse_content_length(&req.headers).ok_or(LfsError::LengthRequired)?;
        if declared > DEFAULT_MAX_OBJECT_BYTES {
            return Err(LfsError::SizeLimitExceeded {
                declared,
                limit: DEFAULT_MAX_OBJECT_BYTES,
            });
        }

        let received = req.body.len() as u64;
        if received > DEFAULT_MAX_OBJECT_BYTES {
            return Err(LfsError::SizeLimitExceeded {
                declared: received,
                limit: DEFAULT_MAX_OBJECT_BYTES,
            });
        }
        if received != declared {
            return Err(LfsError::SizeMismatch { declared, received });
        }

        let computed = LfsOid::from_digest(Sha256Digest::new(Sha256::digest(&req.body).into()));
        if computed != oid {
            return Err(LfsError::HashMismatch {
                declared: oid,
                computed,
            });
        }

        if let Err(err) = self.enforce_storage_quota(&target.repo, received).await {
            return Err(if err.status() == StatusCode::INSUFFICIENT_STORAGE {
                LfsError::InsufficientStorage(err.message().to_owned())
            } else {
                LfsError::Storage(err.message().to_owned())
            });
        }

        let key = lfs_object_key(&target.repo.did, &oid);
        let opts = PutOptions {
            content_type: Some("application/octet-stream".to_owned()),
            cache_control: Some(IMMUTABLE_CACHE_CONTROL.to_owned()),
            if_not_exists: true,
        };
        match self.objects.put(&key, req.body.clone(), opts).await {
            Ok(()) | Err(PortError::AlreadyExists(_)) => {}
            Err(PortError::QuotaExceeded(msg)) => return Err(LfsError::InsufficientStorage(msg)),
            Err(PortError::TooLarge { limit }) => {
                return Err(LfsError::SizeLimitExceeded {
                    declared: received,
                    limit,
                });
            }
            Err(err) => return Err(LfsError::Storage(err.to_string())),
        }

        let oid_digest = oid.digest();
        self.meta
            .record_lfs_object(&target.repo.did, &oid_digest, received)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?;
        self.sync_repo_storage_bytes(&target.repo.did).await;
        Ok(CoreResponse::empty(StatusCode::OK))
    }

    /// Deletes abandoned unverified LFS blobs under `lfs/<repo>/` that are not
    /// recorded in `lfs_objects` and are at least [`LFS_UNVERIFIED_GRACE_SECS`]
    /// old, returning the deletion count and the earliest timestamp when
    /// another sweep is due (if fresh unverified blobs remain under grace or
    /// the per-pass deletion cap was reached).
    pub async fn sweep_unverified_lfs(&self, repo: &RepoDid) -> CoreResult<LfsSweepOutcome> {
        let prefix = format!("lfs/{}/", repo.as_str());
        let first_page = self.objects.list(&prefix, None, 500).await?;
        if first_page.objects.is_empty() && first_page.next_cursor.is_none() {
            return Ok(LfsSweepOutcome::default());
        }

        let verified: HashSet<Sha256Digest> = self
            .meta
            .list_lfs_objects(repo)
            .await?
            .into_iter()
            .map(|entry| entry.oid)
            .collect();
        let now = self.clock.now_unix_seconds();

        let mut deleted = 0usize;
        let mut next_due_at: Option<UnixSeconds> = None;
        let mut truncated = false;
        let mut cursor: Option<String> = None;
        let mut page = first_page;
        loop {
            let remaining = LFS_UNVERIFIED_SWEEP_DELETE_CAP.saturating_sub(deleted);
            let mut stale_keys = Vec::new();
            for meta in page.objects {
                let Some(suffix) = meta.key.strip_prefix(&prefix) else {
                    continue;
                };
                let Ok(oid) = LfsOid::new(suffix) else {
                    continue;
                };
                let digest = oid.digest();
                if verified.contains(&digest) {
                    continue;
                }
                let Some(last_modified) = meta.last_modified_secs else {
                    continue;
                };
                if now.saturating_sub(last_modified) >= LFS_UNVERIFIED_GRACE_SECS {
                    if stale_keys.len() < remaining {
                        stale_keys.push(meta.key);
                    } else {
                        truncated = true;
                    }
                } else {
                    let due_at =
                        UnixSeconds::new(last_modified.saturating_add(LFS_UNVERIFIED_GRACE_SECS));
                    next_due_at = fold_earlier_due(next_due_at, due_at);
                }
            }

            if !stale_keys.is_empty() {
                self.objects.delete_batch(&stale_keys).await?;
                deleted = deleted.saturating_add(stale_keys.len());
            }

            if truncated {
                break;
            }

            match page.next_cursor {
                Some(next) if Some(&next) != cursor.as_ref() => {
                    if deleted >= LFS_UNVERIFIED_SWEEP_DELETE_CAP {
                        truncated = true;
                        break;
                    }
                    cursor = Some(next);
                    page = self.objects.list(&prefix, cursor.as_deref(), 500).await?;
                }
                _ => break,
            }
        }

        if truncated {
            let retry_at = UnixSeconds::new(now.saturating_add(LFS_SWEEP_TRUNCATED_RETRY_SECS));
            next_due_at = fold_earlier_due(next_due_at, retry_at);
        }

        Ok(LfsSweepOutcome {
            deleted: deleted as u64,
            next_due_at,
        })
    }

    /// Garbage-collects verified LFS objects older than [`LFS_GC_GRACE_SECS`]
    /// whose SHA-256 OID is no longer referenced by any Git LFS pointer blob
    /// reachable from any live ref (including `refs/tngl/keep/*`).
    ///
    /// Returns immediately with zero Git object reads when no LFS objects have
    /// aged past [`LFS_GC_GRACE_SECS`], while preserving the earliest
    /// `next_due_at` among remaining under-grace objects.
    pub async fn sweep_unreferenced_lfs(&self, repo: &RepoDid) -> CoreResult<LfsSweepOutcome> {
        let now = self.clock.now_unix_seconds();
        let mut candidates = HashSet::new();
        let mut next_due_at: Option<UnixSeconds> = None;
        for entry in self.meta.list_lfs_objects(repo).await? {
            if now.saturating_sub(entry.created_at.get()) >= LFS_GC_GRACE_SECS {
                candidates.insert(entry.oid);
            } else {
                let due_at = entry.created_at.saturating_add_secs(LFS_GC_GRACE_SECS);
                next_due_at = fold_earlier_due(next_due_at, due_at);
            }
        }
        if candidates.is_empty() {
            return Ok(LfsSweepOutcome {
                deleted: 0,
                next_due_at,
            });
        }

        let Some(hosted) = self.meta.get_repo(repo).await? else {
            return Err(CoreError::new(WireError::repo_not_found(
                "repository not found",
            )));
        };

        let format = hosted.object_format;
        let empty_tree = format.empty_tree();
        let reader = self.pack_reader(&hosted);
        reader.prefer_whole_pack_cache();

        let ref_snapshot = self.meta.list_refs(repo).await?;
        let mut visited: HashSet<Oid> = HashSet::new();
        visited.insert(empty_tree);
        let mut frontier: Vec<Oid> = Vec::new();
        for &oid in ref_snapshot.refs.values() {
            if oid.is_null() {
                continue;
            }
            if oid.format() != format {
                return Err(CoreError::from(GitError::UnsupportedObjectFormat {
                    expected: format,
                    actual: oid.format(),
                }));
            }
            if visited.insert(oid) {
                frontier.push(oid);
            }
        }

        let mut commit_cache: HashMap<Oid, CommitRow> = HashMap::new();
        let mut candidate_blobs: Vec<Oid> = Vec::new();

        while !frontier.is_empty() {
            let mut commits_to_expand = Vec::new();
            let mut tags_to_expand = Vec::new();
            let mut trees_to_expand = Vec::new();

            for chunk in frontier.chunks(LFS_GC_LOOKUP_BATCH_SIZE) {
                let found = reader.lookup_locations(chunk).await?;
                for (&oid, maybe_loc) in chunk.iter().zip(found) {
                    let Some(loc) = maybe_loc else {
                        return Err(CoreError::from(GitError::MissingObject(oid)));
                    };
                    match loc.kind {
                        ObjectKind::Commit => commits_to_expand.push(oid),
                        ObjectKind::Tag => tags_to_expand.push(oid),
                        ObjectKind::Tree => trees_to_expand.push(oid),
                        ObjectKind::Blob => {
                            if loc.uncompressed_len <= MAX_LFS_POINTER_BYTES {
                                candidate_blobs.push(oid);
                            }
                        }
                    }
                }
            }

            let mut next_frontier = Vec::new();

            if !commits_to_expand.is_empty() {
                let uncached: Vec<Oid> = commits_to_expand
                    .iter()
                    .copied()
                    .filter(|oid| !commit_cache.contains_key(oid))
                    .collect();
                if !uncached.is_empty() {
                    let limit = LFS_GC_COMMIT_PREFETCH_LIMIT.max(uncached.len());
                    let rows = self
                        .meta
                        .prefetch_commit_graph(repo, &uncached, &[], limit)
                        .await?;
                    for row in rows {
                        commit_cache.entry(row.oid).or_insert(row);
                    }
                }

                let mut unindexed_commits = Vec::new();
                for commit_oid in commits_to_expand {
                    if let Some(row) = commit_cache.get(&commit_oid) {
                        if visited.insert(row.tree_oid) {
                            next_frontier.push(row.tree_oid);
                        }
                        for &parent in &row.parents {
                            if visited.insert(parent) {
                                next_frontier.push(parent);
                            }
                        }
                    } else {
                        unindexed_commits.push(commit_oid);
                    }
                }

                if !unindexed_commits.is_empty() {
                    let fetched = reader.read_batch(&unindexed_commits).await?;
                    for commit_oid in unindexed_commits {
                        let Some((kind, bytes)) = fetched.get(&commit_oid) else {
                            return Err(CoreError::from(GitError::MissingObject(commit_oid)));
                        };
                        if *kind != ObjectKind::Commit {
                            return Err(CoreError::from(GitError::ObjectTypeMismatch {
                                oid: commit_oid,
                                expected: ObjectKind::Commit,
                                actual: *kind,
                            }));
                        }
                        let row = extract_commit_row(commit_oid, bytes, format)?;
                        if visited.insert(row.tree_oid) {
                            next_frontier.push(row.tree_oid);
                        }
                        for &parent in &row.parents {
                            if visited.insert(parent) {
                                next_frontier.push(parent);
                            }
                        }
                        commit_cache.insert(commit_oid, row);
                    }
                }
            }

            if !tags_to_expand.is_empty() {
                let fetched = reader.read_batch(&tags_to_expand).await?;
                for tag_oid in tags_to_expand {
                    let Some((kind, bytes)) = fetched.get(&tag_oid) else {
                        return Err(CoreError::from(GitError::MissingObject(tag_oid)));
                    };
                    if *kind != ObjectKind::Tag {
                        return Err(CoreError::from(GitError::ObjectTypeMismatch {
                            oid: tag_oid,
                            expected: ObjectKind::Tag,
                            actual: *kind,
                        }));
                    }
                    let target = parse_tag_target_oid(tag_oid, bytes, format)?;
                    if visited.insert(target) {
                        next_frontier.push(target);
                    }
                }
            }

            if !trees_to_expand.is_empty() {
                let fetched = reader.read_batch(&trees_to_expand).await?;
                for tree_oid in trees_to_expand {
                    let Some((kind, bytes)) = fetched.get(&tree_oid) else {
                        return Err(CoreError::from(GitError::MissingObject(tree_oid)));
                    };
                    if *kind != ObjectKind::Tree {
                        return Err(CoreError::from(GitError::ObjectTypeMismatch {
                            oid: tree_oid,
                            expected: ObjectKind::Tree,
                            actual: *kind,
                        }));
                    }
                    for child in parse_tree_child_oids(tree_oid, bytes, format)? {
                        if visited.insert(child) {
                            next_frontier.push(child);
                        }
                    }
                }
            }

            frontier = next_frontier;
        }

        for chunk in candidate_blobs.chunks(LFS_GC_BLOB_READ_BATCH_SIZE) {
            if candidates.is_empty() {
                break;
            }
            let fetched = reader.read_batch(chunk).await?;
            for blob_oid in chunk {
                let Some((kind, bytes)) = fetched.get(blob_oid) else {
                    return Err(CoreError::from(GitError::MissingObject(*blob_oid)));
                };
                if *kind == ObjectKind::Blob
                    && let Some(digest) = parse_lfs_pointer_oid(bytes)
                {
                    candidates.remove(&digest);
                }
            }
        }

        if candidates.is_empty() {
            return Ok(LfsSweepOutcome {
                deleted: 0,
                next_due_at,
            });
        }

        let mut unreferenced: Vec<Sha256Digest> = candidates.into_iter().collect();
        unreferenced.sort_unstable();

        let mut deleted = 0u64;
        for chunk in unreferenced.chunks(LFS_GC_DELETE_BATCH_SIZE) {
            let keys: Vec<String> = chunk
                .iter()
                .map(|digest| lfs_object_key(repo, &LfsOid::from_digest(*digest)))
                .collect();
            self.objects.delete_batch(&keys).await?;
            deleted = deleted.saturating_add(self.meta.delete_lfs_objects(repo, chunk).await?);
        }
        self.sync_repo_storage_bytes(repo).await;
        Ok(LfsSweepOutcome {
            deleted,
            next_due_at,
        })
    }

    /// `GET|HEAD|PUT /{did}[/{name}]/info/lfs/objects/{oid}`
    pub(crate) async fn handle_lfs_object(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        oid_raw: &str,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        match req.method {
            Method::GET | Method::HEAD => {
                if let Err(resp) = self
                    .authorize_transfer_read(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
                self.handle_lfs_get_or_head(req, &target, oid_raw).await
            }
            Method::PUT => {
                if let Err(resp) = self
                    .authorize_transfer_write(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
                match self.handle_lfs_put(req, &target, oid_raw).await {
                    Ok(resp) => resp,
                    Err(err) => CoreResponse::lfs_error(&err),
                }
            }
            _ => CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED),
        }
    }
}
