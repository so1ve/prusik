//! `com.atproto.sync.*` XRPC HTTP handlers (8 endpoints).

use cid::Cid;
use http::{StatusCode, header};
use prusik_protocol::xrpc::{
    EndpointSpec, NotFoundStyle, SyncGetBlob, SyncGetBlocks, SyncGetLatestCommit, SyncGetRecord,
    SyncGetRepo, SyncGetRepoStatus, SyncListBlobs, SyncListRepos, XrpcEndpoint, XrpcQuery,
};
use prusik_types::{BlobCid, RecordCollection, RecordRkey, RepoDid, WireError};

use super::{PUBLIC_MUTABLE_CACHE_CONTROL, git_read_cache_control, unknown_xrpc_method};
use crate::KnotService;
use crate::access::links::VerifiedLink;
use crate::access::{jwt, policy};
use crate::domain::sync;
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, CoreResult,
    conditional_range_response,
};
use crate::social::blobs::BLOB_CSP;

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncListReposQuery {
    #[query(limit(default = sync::SYNC_LIST_DEFAULT, max = sync::SYNC_LIST_MAX))]
    limit: u32,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncGetRepoStatusQuery {
    did: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncGetRepoQuery {
    since: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncGetRecordQuery {
    collection: RecordCollection,
    rkey: RecordRkey,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncGetBlocksQuery {
    #[query(csv(non_empty, max = sync::MAX_GET_BLOCKS_CIDS))]
    cids: Vec<Cid>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncListBlobsQuery {
    since: Option<String>,
    cursor: Option<String>,
    #[query(limit(default = sync::SYNC_LIST_DEFAULT, max = sync::SYNC_LIST_MAX))]
    limit: u32,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct SyncGetBlobQuery {
    cid: BlobCid,
}

pub(super) async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        SyncListRepos::NSID => {
            let q: SyncListReposQuery = req.parse_query()?;
            let out = sync::list_repos(svc, q.limit, q.cursor).await?;
            Ok(CoreResponse::ok_json(&out)
                .with_static_header(header::CACHE_CONTROL, PUBLIC_MUTABLE_CACHE_CONTROL))
        }
        SyncGetRepoStatus::NSID => {
            let q: SyncGetRepoStatusQuery = req.parse_query()?;
            if sync::is_knot_subject(svc, &q.did) {
                return Ok(CoreResponse::ok_json(&sync::repo_status_knot(svc)));
            }
            let did = RepoDid::new(&q.did)
                .map_err(|_| WireError::invalid_request("invalid did parameter"))?;

            if let Some(hosted) = svc.registry.get_repo(&did).await? {
                let (actor, link) =
                    jwt::authenticate_reader_for_spec(svc, req, &hosted.did, spec).await?;
                policy::require_xrpc_read_for_spec(svc, &hosted, actor.as_ref(), spec).await?;
                *verified_link = link;
                let out = sync::repo_status_active(svc, &hosted).await?;
                return Ok(CoreResponse::ok_json(&out));
            }

            if svc.registry.is_deleted(&did).await? {
                return Ok(CoreResponse::ok_json(&sync::repo_status_deleted(&did)));
            }

            Err(jwt::masked_not_found(NotFoundStyle::AtprotoRepo400))
        }
        SyncGetLatestCommit::NSID
        | SyncGetRepo::NSID
        | SyncGetRecord::NSID
        | SyncGetBlocks::NSID
        | SyncListBlobs::NSID
        | SyncGetBlob::NSID => {
            let (repo, _, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
            *verified_link = link;
            match spec.nsid {
                SyncGetLatestCommit::NSID => {
                    let out = sync::get_latest_commit(svc, &repo).await?;
                    Ok(CoreResponse::ok_json(&out))
                }
                SyncGetRepo::NSID => {
                    let q: SyncGetRepoQuery = req.parse_query()?;
                    let car_bytes =
                        sync::export_repo_car(svc, &repo.did, q.since.as_deref()).await?;
                    Ok(CoreResponse::bytes(
                        StatusCode::OK,
                        "application/vnd.ipld.car",
                        car_bytes,
                    ))
                }
                SyncGetRecord::NSID => {
                    let q: SyncGetRecordQuery = req.parse_query()?;
                    let car_bytes =
                        sync::get_record_car(svc, &repo.did, &q.collection, &q.rkey).await?;
                    Ok(CoreResponse::bytes(
                        StatusCode::OK,
                        "application/vnd.ipld.car",
                        car_bytes,
                    ))
                }
                SyncGetBlocks::NSID => {
                    let q: SyncGetBlocksQuery = req.parse_query()?;
                    let car_bytes = sync::get_blocks_car(svc, &repo.did, &q.cids).await?;
                    Ok(CoreResponse::bytes(
                        StatusCode::OK,
                        "application/vnd.ipld.car",
                        car_bytes,
                    ))
                }
                SyncListBlobs::NSID => {
                    let q: SyncListBlobsQuery = req.parse_query()?;
                    let out = sync::list_blobs(
                        svc,
                        &repo.did,
                        q.since.as_deref(),
                        q.limit,
                        q.cursor.as_deref(),
                    )
                    .await?;
                    Ok(CoreResponse::ok_json(&out))
                }
                SyncGetBlob::NSID => {
                    let q: SyncGetBlobQuery = req.parse_query()?;
                    let blob = sync::resolve_blob_download(svc, &repo, &q.cid).await?;
                    let cache_control = git_read_cache_control(blob.visibility);
                    let key = blob.key;
                    let resp = conditional_range_response(
                        &req.method,
                        &req.headers,
                        ConditionalRangeSpec {
                            content_type: blob.mime_type,
                            etag: &blob.etag,
                            cache_control,
                            total_size: blob.size,
                            last_modified_secs: None,
                            emit_last_modified: false,
                            content_disposition: None,
                            link: None,
                        },
                        |range| CoreBody::object_range(key, range),
                    )
                    .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .with_static_header(header::CONTENT_SECURITY_POLICY, BLOB_CSP);
                    Ok(resp)
                }
                other => Err(unknown_xrpc_method(req, other)),
            }
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}
