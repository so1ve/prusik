//! Direct Git LFS object GET (ETag / If-None-Match / Range / If-Range) and PUT
//! (Content-Length / max-size / streaming SHA-256 verification) handlers.

use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_ports::{ByteStream, ObjectStore, PortError, PutOptions};
use prusik_types::{RepoDid, Sha256Digest, Visibility};
use sha2::{Digest, Sha256};

use crate::types::{
    IMMUTABLE_CACHE_CONTROL, LfsError, LfsOid, PRIVATE_CACHE_CONTROL, lfs_object_key,
};

const INITIAL_UPLOAD_BUFFER_CAP: usize = 64 * 1024;

/// Error returned when a `Range` header cannot be satisfied for the stored
/// object length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    #[error("requested range is not satisfiable for object of {total_size} bytes")]
    Unsatisfiable { total_size: u64 },
}

/// Response body returned by [`get_object`].
pub enum LfsGetBody {
    Empty,
    Bytes(Bytes),
    Stream(ByteStream),
}

impl LfsGetBody {
    /// Collects the body into contiguous [`Bytes`].
    pub async fn collect(self) -> Result<Bytes, PortError> {
        match self {
            Self::Empty => Ok(Bytes::new()),
            Self::Bytes(bytes) => Ok(bytes),
            Self::Stream(mut stream) => {
                let mut out = Vec::new();
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk?;
                    out.extend_from_slice(&chunk);
                }
                Ok(Bytes::from(out))
            }
        }
    }
}

/// Complete HTTP-agnostic response for `GET
/// /{repo_path}/info/lfs/objects/{oid}`.
pub struct LfsGetResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: LfsGetBody,
}

/// Outcome of a verified `PUT /{repo_path}/info/lfs/objects/{oid}` upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsPutOutcome {
    pub oid: LfsOid,
    pub size: u64,
    pub already_existed: bool,
}

/// Evaluates HTTP `If-None-Match` weak comparison against a quoted strong
/// `etag`.
pub fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
        })
}

fn pinned_modified(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

/// Evaluates HTTP `If-Range` precondition (RFC 9110 §13.1.5).
///
/// Returns `true` when no `If-Range` header is present or when the precondition
/// matches strongly (exact strong ETag match or exact HTTP-date match). Weak
/// ETags never match `If-Range`.
pub fn if_range_allows(headers: &HeaderMap, etag: &str, last_modified_secs: Option<i64>) -> bool {
    let Some(value) = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return true;
    };
    if value.starts_with('"') || value.starts_with("W/") {
        value.starts_with('"') && value == etag
    } else if let Some(secs) = last_modified_secs {
        httpdate::parse_http_date(value).is_ok_and(|client| client == pinned_modified(secs))
    } else {
        false
    }
}

/// Parses a single HTTP `Range: bytes=...` byte range against `total_size`.
///
/// - Returns `Ok(Some(start..end_exclusive))` for a satisfiable single byte
///   range.
/// - Returns `Ok(None)` for non-`bytes` units or multi-range headers (serving
///   full `200 OK`).
/// - Returns `Err(RangeError::Unsatisfiable)` for invalid/out-of-bounds single
///   byte ranges (`416`).
pub fn parse_single_byte_range(
    header_val: &str,
    total_size: u64,
) -> Result<Option<Range<u64>>, RangeError> {
    let trimmed = header_val.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Ok(None);
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ok(None);
    }
    let spec = spec.trim();
    if spec.contains(',') {
        // Multi-range requests fall back to serving the complete representation
        // per RFC 9110.
        return Ok(None);
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return Err(RangeError::Unsatisfiable { total_size });
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if total_size == 0 {
        return Err(RangeError::Unsatisfiable { total_size });
    }

    if start_str.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_str
            .parse()
            .map_err(|_| RangeError::Unsatisfiable { total_size })?;
        if suffix == 0 {
            return Err(RangeError::Unsatisfiable { total_size });
        }
        let start = total_size.saturating_sub(suffix);
        return Ok(Some(start..total_size));
    }

    let start: u64 = start_str
        .parse()
        .map_err(|_| RangeError::Unsatisfiable { total_size })?;
    if start >= total_size {
        return Err(RangeError::Unsatisfiable { total_size });
    }

    let end_exclusive = if end_str.is_empty() {
        // Open-ended range: bytes=N-
        total_size
    } else {
        let end_inclusive: u64 = end_str
            .parse()
            .map_err(|_| RangeError::Unsatisfiable { total_size })?;
        if end_inclusive < start {
            return Err(RangeError::Unsatisfiable { total_size });
        }
        end_inclusive.min(total_size - 1) + 1
    };

    Ok(Some(start..end_exclusive))
}

fn cache_header(visibility: Visibility) -> HeaderValue {
    match visibility {
        Visibility::Public => HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
        Visibility::Private => HeaderValue::from_static(PRIVATE_CACHE_CONTROL),
    }
}

/// Handles `GET /{repo_path}/info/lfs/objects/{oid}` over [`ObjectStore`].
///
/// Supports:
/// - `ETag: "<oid>"`
/// - `If-None-Match` -> `304 Not Modified`
/// - `Range` + `If-Range` -> `206 Partial Content` (or `416 Range Not
///   Satisfiable` / full `200 OK`)
/// - `Cache-Control`: `public, max-age=31536000, immutable` for public repos,
///   `private, no-store` for private repos.
pub async fn get_object(
    store: &dyn ObjectStore,
    repo: &RepoDid,
    oid_raw: &str,
    visibility: Visibility,
    request_headers: &HeaderMap,
) -> Result<LfsGetResponse, LfsError> {
    let oid = LfsOid::new(oid_raw).map_err(|_| LfsError::NotFound)?;
    let key = lfs_object_key(repo, &oid);
    let meta = store
        .head(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?
        .ok_or(LfsError::NotFound)?;

    let etag = oid.etag();
    let etag_val = HeaderValue::from_str(&etag).expect("hex ETag is valid HTTP header");
    let cache = cache_header(visibility);

    if etag_matches(request_headers, &etag) {
        let mut headers = HeaderMap::new();
        headers.insert(header::ETAG, etag_val);
        headers.insert(header::CACHE_CONTROL, cache);
        return Ok(LfsGetResponse {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: LfsGetBody::Empty,
        });
    }

    if let Some(range_val) = request_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        && if_range_allows(request_headers, &etag, meta.last_modified_secs)
    {
        match parse_single_byte_range(range_val, meta.size) {
            Ok(Some(range)) => {
                let len = range.end - range.start;
                let content_range =
                    format!("bytes {}-{}/{}", range.start, range.end - 1, meta.size);
                let slice = store
                    .get_range(&key, range)
                    .await
                    .map_err(|err| match err {
                        PortError::NotFound(_) => LfsError::NotFound,
                        other => LfsError::Storage(other.to_string()),
                    })?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
                headers.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&content_range).expect("content-range is ASCII"),
                );
                headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                headers.insert(header::ETAG, etag_val);
                headers.insert(header::CACHE_CONTROL, cache);
                return Ok(LfsGetResponse {
                    status: StatusCode::PARTIAL_CONTENT,
                    headers,
                    body: LfsGetBody::Bytes(slice),
                });
            }
            Ok(None) => {}
            Err(RangeError::Unsatisfiable { total_size }) => {
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{total_size}"))
                        .expect("content-range is ASCII"),
                );
                headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                headers.insert(header::ETAG, etag_val);
                headers.insert(header::CACHE_CONTROL, cache);
                return Ok(LfsGetResponse {
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    headers,
                    body: LfsGetBody::Empty,
                });
            }
        }
    }

    let stream = store
        .get_stream(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?
        .ok_or(LfsError::NotFound)?;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(meta.size));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, etag_val);
    headers.insert(header::CACHE_CONTROL, cache);

    Ok(LfsGetResponse {
        status: StatusCode::OK,
        headers,
        body: LfsGetBody::Stream(stream),
    })
}

/// Parses a required `Content-Length` header value as a `u64`, rejecting
/// conflicting duplicates.
pub fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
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

/// Handles `PUT /{repo_path}/info/lfs/objects/{oid}` over [`ObjectStore`].
///
/// Enforces:
/// - strict OID format (`404 Not Found` if malformed)
/// - required `Content-Length` (`411 Length Required` if missing/invalid)
/// - `max_object_bytes` cap (`413 Payload Too Large`)
/// - streaming SHA-256 verification and exact `Content-Length` match (`422
///   Unprocessable Entity` on size or hash mismatch)
/// - atomic persistence only after full SHA-256 verification (idempotent on
///   `AlreadyExists`, maps `QuotaExceeded` to `507 Insufficient Storage`).
pub async fn put_object(
    store: &dyn ObjectStore,
    repo: &RepoDid,
    oid_raw: &str,
    request_headers: &HeaderMap,
    mut body: ByteStream,
    max_object_bytes: u64,
) -> Result<LfsPutOutcome, LfsError> {
    let oid = LfsOid::new(oid_raw).map_err(|_| LfsError::NotFound)?;
    let declared = parse_content_length(request_headers).ok_or(LfsError::LengthRequired)?;
    if declared > max_object_bytes {
        return Err(LfsError::SizeLimitExceeded {
            declared,
            limit: max_object_bytes,
        });
    }

    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let initial_cap = usize::try_from(declared.min(INITIAL_UPLOAD_BUFFER_CAP as u64)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk_res) = body.next().await {
        let chunk = chunk_res.map_err(|err| LfsError::BodyRead(err.to_string()))?;
        let chunk_len = chunk.len() as u64;
        received = received.saturating_add(chunk_len);
        if received > max_object_bytes {
            return Err(LfsError::SizeLimitExceeded {
                declared: received,
                limit: max_object_bytes,
            });
        }
        if received > declared {
            return Err(LfsError::SizeMismatch { declared, received });
        }
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
    }

    if received != declared {
        return Err(LfsError::SizeMismatch { declared, received });
    }

    let computed = LfsOid::from_digest(Sha256Digest::new(hasher.finalize().into()));
    if computed != oid {
        return Err(LfsError::HashMismatch {
            declared: oid,
            computed,
        });
    }

    let key = lfs_object_key(repo, &oid);
    let opts = PutOptions {
        content_type: Some("application/octet-stream".to_owned()),
        cache_control: Some(IMMUTABLE_CACHE_CONTROL.to_owned()),
        if_not_exists: true,
    };

    match store.put(&key, Bytes::from(buf), opts).await {
        Ok(()) => Ok(LfsPutOutcome {
            oid,
            size: received,
            already_existed: false,
        }),
        Err(PortError::AlreadyExists(_)) => Ok(LfsPutOutcome {
            oid,
            size: received,
            already_existed: true,
        }),
        Err(PortError::QuotaExceeded(msg)) => Err(LfsError::InsufficientStorage(msg)),
        Err(PortError::TooLarge { limit }) => Err(LfsError::SizeLimitExceeded {
            declared: received,
            limit,
        }),
        Err(err) => Err(LfsError::Storage(err.to_string())),
    }
}
