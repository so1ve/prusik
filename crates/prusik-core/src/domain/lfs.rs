//! Pure HTTP-free Git LFS Batch API v1 domain engine: batch URL planning,
//! knot-signed `PrusikLfsVerify` capability tokens, post-upload verification,
//! authoritative `lfs_objects` download resolution, SHA-256 verified object
//! ingestion, and unverified/unreferenced orphan LFS garbage collection.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::StatusCode;
use prusik_atproto::verify_secp256k1;
use prusik_git::{GitError, extract_commit_row};
use prusik_ports::{
    CommitRow, HostedRepo, ObjectStore, PortError, PresignMethod, PresignRequest, PutOptions,
};
use prusik_protocol::lfs::{
    BatchAction, BatchActions, BatchObject, BatchObjectError, BatchOperation, BatchRequest,
    BatchResponse, BatchResponseObject, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_PRESIGN_EXPIRES_SECS,
    HashAlgo, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, LfsError, LfsOid, LfsSweepOutcome,
    LfsVerifyRequest, MAX_BATCH_OBJECTS, TransferAdapter, VERIFY_TOKEN_EXPIRES_SECS,
};
use prusik_types::{
    AccountDid, ObjectFormat, ObjectKind, Oid, RepoDid, Sha256Digest, UnixSeconds, Visibility,
    WireError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::access::transfer::ResolvedGitTarget;
use crate::http_types::CoreResult;

const MAX_BATCH_BODY_BYTES: usize = 1024 * 1024;
const MAX_VERIFY_BODY_BYTES: usize = 4 * 1024;
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const PRIVATE_CACHE_CONTROL: &str = "no-store";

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

/// Verified LFS object metadata returned by [`resolve_object_download`] for
/// direct range/streaming object downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LfsObjectHead {
    pub(crate) key: String,
    pub(crate) size: u64,
    pub(crate) last_modified_secs: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LfsVerifyClaims {
    r: String,
    o: String,
    s: u64,
    e: i64,
}

/// Canonical object-store key for a repository's LFS object:
/// `lfs/<repo_did>/<oid>`.
fn lfs_object_key(repo: &RepoDid, oid: &LfsOid) -> String {
    format!("lfs/{}/{oid}", repo.as_str())
}

/// Returns the HTTP `Cache-Control` header policy for a direct LFS object
/// download based on repository visibility.
pub(crate) const fn lfs_cache_control(visibility: Visibility) -> &'static str {
    match visibility {
        Visibility::Public => IMMUTABLE_CACHE_CONTROL,
        Visibility::Private => PRIVATE_CACHE_CONTROL,
    }
}

/// Returns `true` when `header_value` uses the `PrusikLfsVerify`
/// capability-token authorization scheme.
pub(crate) fn is_lfs_verify_auth_header(header_value: &str) -> bool {
    header_value
        .trim_start()
        .starts_with(LFS_VERIFY_AUTH_PREFIX)
}

/// Parses and validates a raw `application/vnd.git-lfs+json` batch request
/// body.
pub(crate) fn parse_batch_request(body: &[u8]) -> Result<BatchRequest, LfsError> {
    if body.len() > MAX_BATCH_BODY_BYTES {
        return Err(LfsError::BatchTooLarge {
            len: body.len(),
            limit: MAX_BATCH_BODY_BYTES,
        });
    }
    let request: BatchRequest =
        serde_json::from_slice(body).map_err(|err| LfsError::InvalidBatch(err.to_string()))?;
    validate_batch_request(&request)?;
    Ok(request)
}

/// Parses and validates a raw `application/vnd.git-lfs+json` verify request
/// body.
pub(crate) fn parse_verify_request(body: &[u8]) -> Result<LfsVerifyRequest, LfsError> {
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

fn validate_batch_request(request: &BatchRequest) -> Result<(), LfsError> {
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
    Ok(())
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

fn batch_object_error(oid: LfsOid, size: u64, code: u16, message: String) -> BatchResponseObject {
    BatchResponseObject {
        oid,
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

fn lfs_verify_signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LFS_VERIFY_SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(LFS_VERIFY_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}

fn fold_earlier_due(current: Option<UnixSeconds>, candidate: UnixSeconds) -> Option<UnixSeconds> {
    Some(match current {
        Some(existing) => existing.min(candidate),
        None => candidate,
    })
}

fn mint_lfs_verify_token(
    svc: &KnotService,
    repo_did: &RepoDid,
    oid: &LfsOid,
    size: u64,
) -> Result<String, LfsError> {
    let now = svc.clock.now_unix_seconds();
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
    let sig = svc
        .signer
        .sign_secp256k1(&signing_input)
        .map_err(|err| LfsError::Internal(format!("failed to sign verify token: {err}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{LFS_VERIFY_AUTH_PREFIX}{payload_b64}.{sig_b64}"))
}

fn verify_lfs_verify_token(
    svc: &KnotService,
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
    let pubkey = svc.signer.public_key_compressed();
    verify_secp256k1(&pubkey, &signing_input, &sig_bytes).ok()?;

    let claims: LfsVerifyClaims = serde_json::from_slice(&payload_bytes).ok()?;
    let now = svc.clock.now_unix_seconds();
    if claims.e < now || claims.r != expected_repo.as_str() {
        return None;
    }
    Some(claims)
}

/// Verified `PrusikLfsVerify` capability token bound to a specific `(oid,
/// size)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedLfsToken {
    oid: String,
    size: u64,
}

impl VerifiedLfsToken {
    /// Returns `true` when this capability token authorizes `(oid, size)`.
    pub(crate) fn matches(&self, oid: &LfsOid, size: u64) -> bool {
        self.oid == oid.as_str() && self.size == size
    }
}

/// Verifies a knot-signed domain-separated secp256k1 `PrusikLfsVerify`
/// capability token against `repo` and the knot's current clock.
pub(crate) fn verify_lfs_capability_token(
    svc: &KnotService,
    auth_header: &str,
    repo: &RepoDid,
) -> Result<VerifiedLfsToken, &'static str> {
    let Some(claims) = verify_lfs_verify_token(svc, auth_header, repo) else {
        return Err("invalid LFS verify authorization token");
    };
    Ok(VerifiedLfsToken {
        oid: claims.o,
        size: claims.s,
    })
}

async fn delete_lfs_object_best_effort(svc: &KnotService, repo: &RepoDid, key: &str) {
    if let Err(err) = svc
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
    svc: &KnotService,
    target: &ResolvedGitTarget,
    objects_req: Vec<BatchObject>,
) -> Result<BatchResponse, LfsError> {
    let recorded = if objects_req.is_empty() {
        HashMap::new()
    } else {
        let unique_oids = unique_batch_digests(&objects_req);
        svc.meta
            .lookup_lfs_objects(&target.repo.did, &unique_oids)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?
    };

    let mut objects = Vec::with_capacity(objects_req.len());
    for object in objects_req {
        let digest = object.oid.digest();
        let Some(&recorded_size) = recorded.get(&digest) else {
            objects.push(batch_object_error(
                object.oid,
                object.size,
                404,
                "Object does not exist".to_owned(),
            ));
            continue;
        };
        if recorded_size != object.size {
            objects.push(batch_object_error(
                object.oid,
                object.size,
                422,
                "Object size mismatch".to_owned(),
            ));
            continue;
        }

        let key = lfs_object_key(&target.repo.did, &object.oid);
        let presigned = try_presign(
            svc.objects.as_ref(),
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
                oid: object.oid,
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
                let href = object_href(&svc.config.service_url, &target.route_prefix, &object.oid)?;
                let authenticated = match target.repo.visibility {
                    Visibility::Public => Some(true),
                    // Private repos require `git-lfs` to send
                    // `Authorization` on knot-hosted GETs.
                    Visibility::Private => None,
                };
                BatchResponseObject {
                    oid: object.oid,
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
    svc: &KnotService,
    target: &ResolvedGitTarget,
    objects_req: Vec<BatchObject>,
) -> Result<BatchResponse, LfsError> {
    let mut recorded = if objects_req.is_empty() {
        HashMap::new()
    } else {
        let unique_oids = unique_batch_digests(&objects_req);
        svc.meta
            .lookup_lfs_objects(&target.repo.did, &unique_oids)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?
    };

    let mut cumulative_bytes = 0u64;
    let mut pending_uploads: HashMap<Sha256Digest, BatchResponseObject> = HashMap::new();
    let mut objects = Vec::with_capacity(objects_req.len());

    for object in objects_req {
        let digest = object.oid.digest();

        if let Some(&recorded_size) = recorded.get(&digest) {
            if recorded_size == object.size {
                objects.push(BatchResponseObject {
                    oid: object.oid,
                    size: recorded_size,
                    authenticated: Some(true),
                    actions: None,
                    error: None,
                });
            } else {
                objects.push(batch_object_error(
                    object.oid,
                    object.size,
                    422,
                    "Object size mismatch".to_owned(),
                ));
            }
            continue;
        }

        if object.size > DEFAULT_MAX_OBJECT_BYTES {
            objects.push(batch_object_error(
                object.oid,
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
                    object.oid,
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
        let existing = svc
            .objects
            .head(&key)
            .await
            .map_err(|err| LfsError::Storage(err.to_string()))?;
        if let Some(meta) = existing {
            if meta.size == object.size {
                match svc
                    .enforce_storage_quota(&target.repo, cumulative_bytes.saturating_add(meta.size))
                    .await
                {
                    Ok(()) => {
                        svc.meta
                            .record_lfs_object(&target.repo.did, &digest, meta.size)
                            .await
                            .map_err(|err| LfsError::Storage(err.to_string()))?;
                        svc.sync_repo_storage_bytes(&target.repo.did).await;
                        recorded.insert(digest, meta.size);
                        objects.push(BatchResponseObject {
                            oid: object.oid,
                            size: meta.size,
                            authenticated: Some(true),
                            actions: None,
                            error: None,
                        });
                        continue;
                    }
                    Err(err) if err.status() == StatusCode::INSUFFICIENT_STORAGE => {
                        delete_lfs_object_best_effort(svc, &target.repo.did, &key).await;
                        objects.push(batch_object_error(
                            object.oid,
                            object.size,
                            507,
                            err.message().to_owned(),
                        ));
                        continue;
                    }
                    Err(err) => return Err(LfsError::Storage(err.message().to_owned())),
                }
            }
            // Remove stale mismatched unverified blob so fresh upload
            // with `If-None-Match: *` can proceed cleanly.
            delete_lfs_object_best_effort(svc, &target.repo.did, &key).await;
        }

        // Enforce cumulative storage quota BEFORE issuing upload URLs.
        let next_cumulative = cumulative_bytes.saturating_add(object.size);
        if let Err(err) = svc
            .enforce_storage_quota(&target.repo, next_cumulative)
            .await
        {
            if err.status() == StatusCode::INSUFFICIENT_STORAGE {
                objects.push(batch_object_error(
                    object.oid,
                    object.size,
                    507,
                    err.message().to_owned(),
                ));
                continue;
            }
            return Err(LfsError::Storage(err.message().to_owned()));
        }

        let checksum_sha256_b64 = BASE64_STANDARD.encode(digest.bytes());
        let presigned = try_presign(
            svc.objects.as_ref(),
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
                let verify_url = verify_href(&svc.config.service_url, &target.route_prefix)?;
                let verify_token =
                    mint_lfs_verify_token(svc, &target.repo.did, &object.oid, object.size)?;
                BatchResponseObject {
                    oid: object.oid,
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
                let href = object_href(&svc.config.service_url, &target.route_prefix, &object.oid)?;
                BatchResponseObject {
                    oid: object.oid,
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

/// Plans a Git LFS Batch API v1 upload or download response for an already
/// authorized request against `target`.
pub(crate) async fn process_batch(
    svc: &KnotService,
    target: &ResolvedGitTarget,
    _actor: Option<&AccountDid>,
    request: BatchRequest,
) -> Result<BatchResponse, LfsError> {
    validate_batch_request(&request)?;
    match request.operation {
        BatchOperation::Download => plan_download_batch(svc, target, request.objects).await,
        BatchOperation::Upload => plan_upload_batch(svc, target, request.objects).await,
    }
}

/// Completes a Git LFS Batch API post-upload verification callback: verifies
/// the staged object exists with the declared size, enforces repository/owner
/// storage quota (deleting the staged object on `507`), records the verified
/// object in `lfs_objects`, and syncs repository storage usage.
pub(crate) async fn complete_verify(
    svc: &KnotService,
    repo: &HostedRepo,
    request: LfsVerifyRequest,
) -> Result<(), LfsError> {
    if request.size > DEFAULT_MAX_OBJECT_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared: request.size,
            limit: DEFAULT_MAX_OBJECT_BYTES,
        });
    }

    let digest = request.oid.digest();

    // Idempotent fast-path: already recorded in authoritative `lfs_objects`
    // (0 object-store calls).
    let recorded = svc
        .meta
        .lookup_lfs_objects(&repo.did, &[digest])
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;
    if let Some(&recorded_size) = recorded.get(&digest) {
        if recorded_size == request.size {
            return Ok(());
        }
        return Err(LfsError::SizeMismatch {
            declared: request.size,
            received: recorded_size,
        });
    }

    let key = lfs_object_key(&repo.did, &request.oid);
    let Some(meta) = svc
        .objects
        .head(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?
    else {
        return Err(LfsError::NotFound);
    };
    if meta.size != request.size {
        return Err(LfsError::SizeMismatch {
            declared: request.size,
            received: meta.size,
        });
    }

    if let Err(err) = svc.enforce_storage_quota(repo, meta.size).await {
        if err.status() == StatusCode::INSUFFICIENT_STORAGE {
            delete_lfs_object_best_effort(svc, &repo.did, &key).await;
            return Err(LfsError::InsufficientStorage(err.message().to_owned()));
        }
        return Err(LfsError::Storage(err.message().to_owned()));
    }

    svc.meta
        .record_lfs_object(&repo.did, &digest, meta.size)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;
    svc.sync_repo_storage_bytes(&repo.did).await;
    Ok(())
}

/// Resolves a verified LFS object for direct GET/HEAD streaming, rejecting
/// unverified blobs not present in the authoritative `lfs_objects` index.
pub(crate) async fn resolve_object_download(
    svc: &KnotService,
    repo: &HostedRepo,
    oid: &LfsOid,
) -> Result<LfsObjectHead, LfsError> {
    let digest = oid.digest();
    let recorded = svc
        .meta
        .lookup_lfs_objects(&repo.did, &[digest])
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;
    if !recorded.contains_key(&digest) {
        return Err(LfsError::NotFound);
    }

    let key = lfs_object_key(&repo.did, oid);
    let Some(meta) = svc
        .objects
        .head(&key)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?
    else {
        return Err(LfsError::NotFound);
    };

    Ok(LfsObjectHead {
        key,
        size: meta.size,
        last_modified_secs: meta.last_modified_secs,
    })
}

/// Verifies SHA-256 content addressing and storage quota for a direct LFS
/// object upload, persists the object to object storage, records it in
/// `lfs_objects`, and syncs repository storage usage.
pub(crate) async fn put_object(
    svc: &KnotService,
    repo: &HostedRepo,
    oid: &LfsOid,
    body: Bytes,
) -> Result<(), LfsError> {
    let received = body.len() as u64;
    if received > DEFAULT_MAX_OBJECT_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared: received,
            limit: DEFAULT_MAX_OBJECT_BYTES,
        });
    }

    let computed = LfsOid::from_digest(Sha256Digest::new(Sha256::digest(&body).into()));
    if computed != *oid {
        return Err(LfsError::HashMismatch {
            declared: oid.clone(),
            computed,
        });
    }

    if let Err(err) = svc.enforce_storage_quota(repo, received).await {
        return Err(if err.status() == StatusCode::INSUFFICIENT_STORAGE {
            LfsError::InsufficientStorage(err.message().to_owned())
        } else {
            LfsError::Storage(err.message().to_owned())
        });
    }

    let key = lfs_object_key(&repo.did, oid);
    let opts = PutOptions {
        content_type: Some("application/octet-stream".to_owned()),
        cache_control: Some(IMMUTABLE_CACHE_CONTROL.to_owned()),
        if_not_exists: true,
    };
    match svc.objects.put(&key, body, opts).await {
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
    svc.meta
        .record_lfs_object(&repo.did, &oid_digest, received)
        .await
        .map_err(|err| LfsError::Storage(err.to_string()))?;
    svc.sync_repo_storage_bytes(&repo.did).await;
    Ok(())
}

/// Deletes abandoned unverified LFS blobs under `lfs/<repo>/` that are not
/// recorded in `lfs_objects` and are at least [`LFS_UNVERIFIED_GRACE_SECS`]
/// old, returning the deletion count and the earliest timestamp when another
/// sweep is due (if fresh unverified blobs remain under grace or the per-pass
/// deletion cap was reached).
pub async fn sweep_unverified_lfs(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<LfsSweepOutcome> {
    let prefix = format!("lfs/{}/", repo.as_str());
    let first_page = svc.objects.list(&prefix, None, 500).await?;
    if first_page.objects.is_empty() && first_page.next_cursor.is_none() {
        return Ok(LfsSweepOutcome::default());
    }

    let verified: HashSet<Sha256Digest> = svc
        .meta
        .list_lfs_objects(repo)
        .await?
        .into_iter()
        .map(|entry| entry.oid)
        .collect();
    let now = svc.clock.now_unix_seconds();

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
            svc.objects.delete_batch(&stale_keys).await?;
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
                page = svc.objects.list(&prefix, cursor.as_deref(), 500).await?;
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

/// Garbage-collects verified LFS objects older than [`LFS_GC_GRACE_SECS`] whose
/// SHA-256 OID is no longer referenced by any Git LFS pointer blob reachable
/// from any live ref (including `refs/tngl/keep/*`).
///
/// Returns immediately with zero Git object reads when no LFS objects have aged
/// past [`LFS_GC_GRACE_SECS`], while preserving the earliest `next_due_at`
/// among remaining under-grace objects.
pub async fn sweep_unreferenced_lfs(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<LfsSweepOutcome> {
    let now = svc.clock.now_unix_seconds();
    let mut candidates = HashSet::new();
    let mut next_due_at: Option<UnixSeconds> = None;
    for entry in svc.meta.list_lfs_objects(repo).await? {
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

    let Some(hosted) = svc.meta.get_repo(repo).await? else {
        return Err(WireError::repo_not_found("repository not found"));
    };

    let format = hosted.object_format;
    let empty_tree = format.empty_tree();
    let reader = svc.pack_reader(&hosted);
    reader.prefer_whole_pack_cache();

    let ref_snapshot = svc.meta.list_refs(repo).await?;
    let mut visited: HashSet<Oid> = HashSet::new();
    visited.insert(empty_tree);
    let mut frontier: Vec<Oid> = Vec::new();
    for &oid in ref_snapshot.refs.values() {
        if oid.is_null() {
            continue;
        }
        if oid.format() != format {
            return Err(WireError::from(GitError::UnsupportedObjectFormat {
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
                    return Err(WireError::from(GitError::MissingObject(oid)));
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
                let rows = svc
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
                        return Err(WireError::from(GitError::MissingObject(commit_oid)));
                    };
                    if *kind != ObjectKind::Commit {
                        return Err(WireError::from(GitError::ObjectTypeMismatch {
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
                    return Err(WireError::from(GitError::MissingObject(tag_oid)));
                };
                if *kind != ObjectKind::Tag {
                    return Err(WireError::from(GitError::ObjectTypeMismatch {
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
                    return Err(WireError::from(GitError::MissingObject(tree_oid)));
                };
                if *kind != ObjectKind::Tree {
                    return Err(WireError::from(GitError::ObjectTypeMismatch {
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
                return Err(WireError::from(GitError::MissingObject(*blob_oid)));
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
        svc.objects.delete_batch(&keys).await?;
        deleted = deleted.saturating_add(svc.meta.delete_lfs_objects(repo, chunk).await?);
    }
    svc.sync_repo_storage_bytes(repo).await;
    Ok(LfsSweepOutcome {
        deleted,
        next_due_at,
    })
}
