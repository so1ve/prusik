//! Git LFS Batch API v1 protocol DTOs, batch URL planning, direct streaming
//! object GET/HEAD (`CoreBody::ObjectRange`), and zero-copy SHA-256 verified
//! object PUT.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use http::{HeaderMap, Method, StatusCode, header};
use prusik_ports::{ObjectStore, PortError, PresignMethod, PresignRequest, PutOptions};
use prusik_types::{
    ParseError, RefName, RepoDid, Sha256Digest, Visibility, WireError, decode_hex, lowercase_hex,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::auth::{ResolvedGitTarget, TransferAuth, TransferSurface};
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, conditional_range_response,
};

pub const BATCH_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
pub const HASH_ALGO_SHA256: &str = "sha256";
const BASIC_TRANSFER: &str = "basic";
pub const MAX_BATCH_OBJECTS: usize = 1000;
const MAX_BATCH_BODY_BYTES: usize = 1024 * 1024;
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const PRIVATE_CACHE_CONTROL: &str = "no-store";
const DEFAULT_PRESIGN_EXPIRES_SECS: u64 = 3600;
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
    InvalidBatch(String),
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
            Self::InvalidBatch(msg) => write!(f, "invalid batch request: {msg}"),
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
        }
    }
}

impl LfsError {
    /// Canonical HTTP status code per Git LFS Batch & Transfer specifications.
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::InvalidBatch(_)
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
            Self::InvalidUrl(_) | Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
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

fn object_href(base: &Url, repo_path: &str, oid: &LfsOid) -> Result<Url, LfsError> {
    let base_trimmed = base.as_str().trim_end_matches('/');
    let path_trimmed = repo_path.trim_matches('/');
    Url::parse(&format!(
        "{base_trimmed}/{path_trimmed}/info/lfs/objects/{oid}"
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

async fn plan_upload_object(
    base_url: &Url,
    store: &dyn ObjectStore,
    repo: &RepoDid,
    repo_path: &str,
    object: &BatchObject,
) -> Result<BatchResponseObject, LfsError> {
    let key = lfs_object_key(repo, &object.oid);
    let existing = store
        .head(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;

    if let Some(meta) = existing {
        return Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: meta.size,
            authenticated: Some(true),
            actions: None,
            error: None,
        });
    }

    if object.size > DEFAULT_MAX_OBJECT_BYTES {
        return Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: object.size,
            authenticated: None,
            actions: None,
            error: Some(BatchObjectError {
                code: 413,
                message: format!(
                    "object size {} exceeds limit {DEFAULT_MAX_OBJECT_BYTES}",
                    object.size
                ),
            }),
        });
    }

    let presigned = try_presign(
        store,
        PresignRequest {
            method: PresignMethod::Put,
            key,
            expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
            content_type: Some("application/octet-stream".to_owned()),
        },
    )
    .await?;

    match presigned {
        Some(action) => Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: object.size,
            authenticated: Some(true),
            actions: Some(BatchActions {
                download: None,
                upload: Some(action),
            }),
            error: None,
        }),
        None => {
            let href = object_href(base_url, repo_path, &object.oid)?;
            Ok(BatchResponseObject {
                oid: object.oid.clone(),
                size: object.size,
                // Omit `authenticated` when returning a knot-hosted upload URL
                // so `git-lfs` re-sends the batch request's `Authorization`
                // header on the subsequent `PUT`.
                authenticated: None,
                actions: Some(BatchActions {
                    download: None,
                    upload: Some(BatchAction {
                        href,
                        header: None,
                        expires_in: None,
                    }),
                }),
                error: None,
            })
        }
    }
}

async fn plan_download_object(
    base_url: &Url,
    store: &dyn ObjectStore,
    repo: &RepoDid,
    repo_path: &str,
    visibility: Visibility,
    object: &BatchObject,
) -> Result<BatchResponseObject, LfsError> {
    let key = lfs_object_key(repo, &object.oid);
    let existing = store
        .head(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;

    let Some(meta) = existing else {
        return Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: object.size,
            authenticated: None,
            actions: None,
            error: Some(BatchObjectError {
                code: 404,
                message: "object not found".to_owned(),
            }),
        });
    };

    let presigned = try_presign(
        store,
        PresignRequest {
            method: PresignMethod::Get,
            key,
            expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
            content_type: None,
        },
    )
    .await?;

    match presigned {
        Some(action) => Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: meta.size,
            authenticated: Some(true),
            actions: Some(BatchActions {
                download: Some(action),
                upload: None,
            }),
            error: None,
        }),
        None => {
            let href = object_href(base_url, repo_path, &object.oid)?;
            let authenticated = match visibility {
                Visibility::Public => Some(true),
                // Private repos require `git-lfs` to send `Authorization` on
                // knot-hosted GETs.
                Visibility::Private => None,
            };
            Ok(BatchResponseObject {
                oid: object.oid.clone(),
                size: meta.size,
                authenticated,
                actions: Some(BatchActions {
                    download: Some(BatchAction {
                        href,
                        header: None,
                        expires_in: None,
                    }),
                    upload: None,
                }),
                error: None,
            })
        }
    }
}

async fn plan_batch(
    base_url: &Url,
    store: &dyn ObjectStore,
    repo: &RepoDid,
    repo_path: &str,
    visibility: Visibility,
    request: &BatchRequest,
) -> Result<BatchResponse, LfsError> {
    let mut objects = Vec::with_capacity(request.objects.len());
    for object in &request.objects {
        let planned = match request.operation {
            BatchOperation::Upload => {
                plan_upload_object(base_url, store, repo, repo_path, object).await?
            }
            BatchOperation::Download => {
                plan_download_object(base_url, store, repo, repo_path, visibility, object).await?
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

impl KnotService {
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

        match batch_req.operation {
            BatchOperation::Upload => {
                if let Err(resp) = self
                    .authorize_transfer_write(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
            }
            BatchOperation::Download => {
                if let Err(resp) = self
                    .authorize_transfer_read(req, &target, TransferSurface::Lfs, auth)
                    .await
                {
                    return resp;
                }
            }
        }

        match plan_batch(
            &self.config.service_url,
            self.objects.as_ref(),
            &target.repo.did,
            &target.route_prefix,
            target.repo.visibility,
            &batch_req,
        )
        .await
        {
            Ok(batch_resp) => match serde_json::to_vec(&batch_resp) {
                Ok(bytes) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, bytes),
                Err(err) => CoreResponse::wire_error(&WireError::internal(err.to_string())),
            },
            Err(err) => CoreResponse::lfs_error(&err),
        }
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
        if let Err(err) = self
            .meta
            .record_lfs_object(&target.repo.did, &oid_digest, received)
            .await
        {
            tracing::warn!(
                repo = %target.repo.did,
                oid = %oid,
                error = %err,
                "failed to record LFS object size for quota accounting"
            );
        }
        self.sync_repo_storage_bytes(&target.repo.did).await;
        Ok(CoreResponse::empty(StatusCode::OK))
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
