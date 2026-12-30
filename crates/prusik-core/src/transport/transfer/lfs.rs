//! Git LFS Batch API v1 HTTP transport (`batch`, `verify`, object
//! `GET`/`HEAD`/`PUT`).

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_protocol::lfs::{BATCH_MEDIA_TYPE, BatchOperation, LfsError, LfsOid};
use prusik_types::WireError;

use super::{TransferSurface, authorize_read, authorize_write};
use crate::KnotService;
use crate::access::transfer::{ResolvedGitTarget, TransferAuth};
use crate::domain::lfs;
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, conditional_range_response,
};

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

/// `POST /{did}[/{name}]/info/lfs/objects/batch`
pub(super) async fn handle_lfs_batch(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let batch_req = match lfs::parse_batch_request(&req.body) {
        Ok(r) => r,
        Err(err) => return CoreResponse::lfs_error(&err),
    };

    let actor = match batch_req.operation {
        BatchOperation::Upload => {
            match authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await {
                Ok(actor) => Some(actor),
                Err(resp) => return resp,
            }
        }
        BatchOperation::Download => {
            match authorize_read(svc, req, &target, TransferSurface::Lfs, auth).await {
                Ok(actor) => actor,
                Err(resp) => return resp,
            }
        }
    };

    match lfs::process_batch(svc, &target, actor.as_ref(), batch_req).await {
        Ok(batch_resp) => match serde_json::to_vec(&batch_resp) {
            Ok(bytes) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, bytes),
            Err(err) => CoreResponse::wire_error(&WireError::internal(err.to_string())),
        },
        Err(err) => CoreResponse::lfs_error(&err),
    }
}

/// `POST /{did}[/{name}]/info/lfs/objects/verify`
pub(super) async fn handle_lfs_verify(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let verify_req = if matches!(auth, TransferAuth::Http)
        && let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
        && lfs::is_lfs_verify_auth_header(auth_hdr)
    {
        let token = match lfs::verify_lfs_capability_token(svc, auth_hdr, &target.repo.did) {
            Ok(token) => token,
            Err(msg) => return CoreResponse::lfs_unauthorized(msg),
        };
        let verify_req = match lfs::parse_verify_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        };
        if !token.matches(&verify_req.oid, verify_req.size) {
            return CoreResponse::lfs_unauthorized(
                "LFS verify token does not match requested object",
            );
        }
        verify_req
    } else {
        if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await {
            return resp;
        }
        match lfs::parse_verify_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        }
    };

    match lfs::complete_verify(svc, &target.repo, verify_req).await {
        Ok(()) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, Bytes::from_static(b"{}")),
        Err(err) => CoreResponse::lfs_error(&err),
    }
}

/// `GET` / `HEAD` / `PUT /{did}[/{name}]/info/lfs/objects/{oid}`
pub(super) async fn handle_lfs_object(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    oid_raw: &str,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    match req.method {
        Method::GET | Method::HEAD => {
            if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Lfs, auth).await {
                return resp;
            }
            handle_lfs_get_or_head(svc, req, &target, oid_raw).await
        }
        Method::PUT => {
            if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await
            {
                return resp;
            }
            handle_lfs_put(svc, req, &target, oid_raw)
                .await
                .unwrap_or_else(|err| CoreResponse::lfs_error(&err))
        }
        _ => CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn handle_lfs_get_or_head(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    oid_raw: &str,
) -> CoreResponse {
    let Ok(oid) = LfsOid::new(oid_raw) else {
        return CoreResponse::lfs_error(&LfsError::NotFound);
    };
    let head = match lfs::resolve_object_download(svc, &target.repo, &oid).await {
        Ok(head) => head,
        Err(err) => return CoreResponse::lfs_error(&err),
    };

    let etag = oid.etag();
    let key = head.key;
    conditional_range_response(
        req,
        ConditionalRangeSpec {
            content_type: "application/octet-stream",
            etag: &etag,
            cache_control: lfs::lfs_cache_control(target.repo.visibility),
            total_size: head.size,
            last_modified_secs: head.last_modified_secs,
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
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    oid_raw: &str,
) -> Result<CoreResponse, LfsError> {
    let oid = LfsOid::new(oid_raw).map_err(|_| LfsError::NotFound)?;
    let declared = parse_content_length(&req.headers).ok_or(LfsError::LengthRequired)?;
    if declared > lfs::DIRECT_UPLOAD_MAX_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared,
            limit: lfs::DIRECT_UPLOAD_MAX_BYTES,
        });
    }

    let received = req.body.len() as u64;
    if received != declared {
        return Err(LfsError::SizeMismatch { declared, received });
    }

    lfs::put_object(svc, &target.repo, &oid, req.body.clone()).await?;
    Ok(CoreResponse::empty(StatusCode::OK))
}
