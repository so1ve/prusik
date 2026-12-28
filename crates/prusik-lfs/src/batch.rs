//! Git LFS Batch API v1 validation and async planning over
//! [`prusik_ports::ObjectStore`].

use std::collections::BTreeMap;

use prusik_ports::{ObjectStore, PortError, PresignMethod, PresignRequest};
use prusik_types::{RepoDid, Visibility};
use url::Url;

use crate::types::{
    BatchAction, BatchActions, BatchObject, BatchObjectError, BatchOperation, BatchRequest,
    BatchResponse, BatchResponseObject, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_PRESIGN_EXPIRES_SECS,
    HashAlgo, LfsError, LfsOid, MAX_BATCH_BODY_BYTES, MAX_BATCH_OBJECTS, TransferAdapter,
    lfs_object_key,
};

/// Configuration for Git LFS Batch URL planning and size enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsConfig {
    /// Public base URL of the knot (e.g. `https://knot.example.com`).
    pub base_url: Url,
    /// Expiration window in seconds for direct presigned R2/S3 URLs.
    pub presign_expires_secs: u64,
    /// Maximum allowed single LFS object size in bytes.
    pub max_object_bytes: u64,
    /// When `true`, attempt [`ObjectStore::presign`] before falling back to
    /// knot-hosted URLs.
    pub use_presign: bool,
}

impl LfsConfig {
    pub fn new(base_url: Url) -> Self {
        Self {
            base_url,
            presign_expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            use_presign: true,
        }
    }
}

/// Parses and validates a raw `application/vnd.git-lfs+json` batch request
/// body.
///
/// Enforces:
/// - body size `<= 1 MiB` (`413 Payload Too Large`)
/// - valid JSON and strict 64-char lowercase hex SHA-256 OIDs (`422
///   Unprocessable Entity`)
/// - `<= 1000` objects (`422`)
/// - `transfers` absent/empty or includes `"basic"` (`422`)
/// - `hash_algo` absent or `"sha256"` (`409 Conflict`)
pub fn parse_batch_request(body: &[u8]) -> Result<BatchRequest, LfsError> {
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

/// Validates a parsed [`BatchRequest`] against Git LFS Batch API constraints.
pub fn validate_batch_request(request: &BatchRequest) -> Result<(), LfsError> {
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

/// Derives the knot-hosted fallback object transfer URL:
/// `{base}/{repo_path}/info/lfs/objects/{oid}`.
pub fn object_href(base: &Url, repo_path: &str, oid: &LfsOid) -> Result<Url, LfsError> {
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
    config: &LfsConfig,
    store: &dyn ObjectStore,
    req: PresignRequest,
) -> Result<Option<BatchAction>, LfsError> {
    if !config.use_presign {
        return Ok(None);
    }
    match store.presign(req).await {
        Ok(Some(presigned)) => Ok(Some(BatchAction {
            href: presigned.url,
            header: headers_to_map(presigned.headers),
            expires_in: Some(config.presign_expires_secs),
        })),
        Ok(None) | Err(PortError::Unsupported(_)) => Ok(None),
        Err(err) => Err(LfsError::Storage(err.to_string())),
    }
}

async fn plan_upload_object(
    config: &LfsConfig,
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

    if object.size > config.max_object_bytes {
        return Ok(BatchResponseObject {
            oid: object.oid.clone(),
            size: object.size,
            authenticated: None,
            actions: None,
            error: Some(BatchObjectError {
                code: 413,
                message: format!(
                    "object size {} exceeds limit {}",
                    object.size, config.max_object_bytes
                ),
            }),
        });
    }

    let presigned = try_presign(
        config,
        store,
        PresignRequest {
            method: PresignMethod::Put,
            key,
            expires_secs: config.presign_expires_secs,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(object.size),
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
            let href = object_href(&config.base_url, repo_path, &object.oid)?;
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
    config: &LfsConfig,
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
        config,
        store,
        PresignRequest {
            method: PresignMethod::Get,
            key,
            expires_secs: config.presign_expires_secs,
            content_type: None,
            content_length: None,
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
            let href = object_href(&config.base_url, repo_path, &object.oid)?;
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

/// Plans a Git LFS Batch API v1 response over [`ObjectStore`].
pub async fn plan_batch(
    config: &LfsConfig,
    store: &dyn ObjectStore,
    repo: &RepoDid,
    repo_path: &str,
    visibility: Visibility,
    request: &BatchRequest,
) -> Result<BatchResponse, LfsError> {
    validate_batch_request(request)?;
    let mut objects = Vec::with_capacity(request.objects.len());
    for object in &request.objects {
        let planned = match request.operation {
            BatchOperation::Upload => {
                plan_upload_object(config, store, repo, repo_path, object).await?
            }
            BatchOperation::Download => {
                plan_download_object(config, store, repo, repo_path, visibility, object).await?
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

/// Convenience entry point parsing raw JSON bytes and planning the batch
/// response.
pub async fn handle_batch(
    config: &LfsConfig,
    store: &dyn ObjectStore,
    repo: &RepoDid,
    repo_path: &str,
    visibility: Visibility,
    body: &[u8],
) -> Result<BatchResponse, LfsError> {
    let request = parse_batch_request(body)?;
    plan_batch(config, store, repo, repo_path, visibility, &request).await
}
