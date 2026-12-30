//! Pure HTTP-free Git LFS Batch API v1 domain engine: batch URL planning,
//! knot-signed `PrusikLfsVerify` capability tokens, post-upload verification,
//! authoritative `lfs_objects` download resolution, SHA-256 verified direct
//! object ingestion, and orphan LFS garbage collection ([`gc`]).

mod gc;

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
pub use gc::{sweep_unreferenced_lfs, sweep_unverified_lfs};
use http::StatusCode;
use prusik_atproto::verify_secp256k1;
use prusik_ports::{HostedRepo, ObjectStore, PortError, PresignMethod, PresignRequest, PutOptions};
use prusik_protocol::lfs::{
    BatchAction, BatchActions, BatchObject, BatchObjectError, BatchOperation, BatchRequest,
    BatchResponse, BatchResponseObject, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_PRESIGN_EXPIRES_SECS,
    HashAlgo, LfsError, LfsOid, LfsVerifyRequest, MAX_BATCH_OBJECTS, TransferAdapter,
    VERIFY_TOKEN_EXPIRES_SECS,
};
use prusik_types::{AccountDid, RepoDid, Sha256Digest, Visibility};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::access::transfer::ResolvedGitTarget;

/// Maximum single-object byte size accepted on the direct knot-hosted LFS
/// `PUT` fallback path (256 MiB). Presigned object-storage uploads continue to
/// support up to [`DEFAULT_MAX_OBJECT_BYTES`] (5 GiB).
pub const DIRECT_UPLOAD_MAX_BYTES: u64 = 256 * 1024 * 1024;

const MAX_BATCH_BODY_BYTES: usize = 1024 * 1024;
const MAX_VERIFY_BODY_BYTES: usize = 4 * 1024;
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const PRIVATE_CACHE_CONTROL: &str = "no-store";

const LFS_VERIFY_AUTH_PREFIX: &str = "PrusikLfsVerify ";
const LFS_VERIFY_SIGNING_DOMAIN: &[u8] = b"prusik-lfs-verify-v1\0";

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
pub(super) fn lfs_object_key(repo: &RepoDid, oid: &LfsOid) -> String {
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

fn lfs_verify_signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LFS_VERIFY_SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(LFS_VERIFY_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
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
                if object.size > DIRECT_UPLOAD_MAX_BYTES {
                    objects.push(batch_object_error(
                        object.oid,
                        object.size,
                        413,
                        format!(
                            "direct upload object size {} exceeds limit {DIRECT_UPLOAD_MAX_BYTES}",
                            object.size
                        ),
                    ));
                    continue;
                }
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
    if received > DIRECT_UPLOAD_MAX_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared: received,
            limit: DIRECT_UPLOAD_MAX_BYTES,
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
