//! Git LFS Batch API v1 and direct object GET/PUT route wiring over
//! `prusik-lfs`.

use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik_lfs::{
    BATCH_MEDIA_TYPE, BatchOperation, IMMUTABLE_CACHE_CONTROL, LfsConfig, LfsError, LfsOid,
    PRIVATE_CACHE_CONTROL, RangeError, etag_matches, if_range_allows, lfs_object_key,
    parse_batch_request, parse_single_byte_range, plan_batch, put_object,
};
use prusik_ports::ByteStream;
use prusik_types::{Visibility, WireError};

use crate::KnotService;
use crate::auth::{ResolvedGitTarget, TransferAuth, TransferSurface};
use crate::http_types::{CoreBody, CoreRequest, CoreResponse};

fn lfs_cache_header(visibility: Visibility) -> HeaderValue {
    match visibility {
        Visibility::Public => HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
        Visibility::Private => HeaderValue::from_static(PRIVATE_CACHE_CONTROL),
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

        let config = LfsConfig::new(self.config.service_url.clone());
        match plan_batch(
            &config,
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
        let etag_val = HeaderValue::from_str(&etag).expect("hex ETag is valid HTTP header");
        let cache = lfs_cache_header(target.repo.visibility);

        if etag_matches(&req.headers, &etag) {
            let mut headers = HeaderMap::new();
            headers.insert(header::ETAG, etag_val);
            headers.insert(header::CACHE_CONTROL, cache);
            return CoreResponse {
                status: StatusCode::NOT_MODIFIED,
                headers,
                body: CoreBody::empty(),
            };
        }

        let is_head = req.method == Method::HEAD;

        if let Some(range_val) = req.header_str(&header::RANGE)
            && if_range_allows(&req.headers, &etag, meta.last_modified_secs)
        {
            match parse_single_byte_range(range_val, meta.size) {
                Ok(Some(range)) => {
                    let len = range.end - range.start;
                    let content_range =
                        format!("bytes {}-{}/{}", range.start, range.end - 1, meta.size);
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
                    let body = if is_head {
                        CoreBody::empty()
                    } else {
                        CoreBody::ObjectRange {
                            key,
                            offset: Some(range.start),
                            length: Some(len),
                        }
                    };
                    return CoreResponse {
                        status: StatusCode::PARTIAL_CONTENT,
                        headers,
                        body,
                    };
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
                    return CoreResponse {
                        status: StatusCode::RANGE_NOT_SATISFIABLE,
                        headers,
                        body: CoreBody::empty(),
                    };
                }
            }
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(meta.size));
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        headers.insert(header::ETAG, etag_val);
        headers.insert(header::CACHE_CONTROL, cache);
        let body = if is_head {
            CoreBody::empty()
        } else {
            CoreBody::ObjectRange {
                key,
                offset: None,
                length: None,
            }
        };

        CoreResponse {
            status: StatusCode::OK,
            headers,
            body,
        }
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
                let incoming_size = req.body.len() as u64;
                if let Err(err) = self
                    .enforce_storage_quota(&target.repo, incoming_size)
                    .await
                {
                    return CoreResponse::core_error(err);
                }
                let body = req.body.clone();
                let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(body) }));
                let config = LfsConfig::new(self.config.service_url.clone());
                match put_object(
                    self.objects.as_ref(),
                    &target.repo.did,
                    oid_raw,
                    &req.headers,
                    stream,
                    config.max_object_bytes,
                )
                .await
                {
                    Ok(outcome) => {
                        let oid_digest = outcome.oid.digest();
                        if let Err(err) = self
                            .meta
                            .record_lfs_object(&target.repo.did, &oid_digest, incoming_size)
                            .await
                            && !matches!(err, prusik_ports::PortError::Unsupported(_))
                        {
                            tracing::warn!(
                                repo = %target.repo.did,
                                oid = %oid_raw,
                                error = %err,
                                "failed to record LFS object size for quota accounting"
                            );
                        }
                        self.sync_repo_storage_bytes(&target.repo.did).await;
                        CoreResponse::empty(StatusCode::OK)
                    }
                    Err(err) => CoreResponse::lfs_error(&err),
                }
            }
            _ => CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED),
        }
    }
}
