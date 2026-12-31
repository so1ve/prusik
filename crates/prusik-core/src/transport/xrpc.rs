//! Data-driven Tangled 1.0 & ATProto XRPC HTTP dispatcher backed by
//! [`prusik_protocol::xrpc::lookup_inbound`].

use cid::Cid;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik_atproto::{VerifiedServiceJwt, extract_auth_jwt, parse_service_jwt};
use prusik_ports::{ArchiveComputeRequest, ArchiveWireMode, HostedRepo, ListRecordVersionsQuery};
use prusik_protocol::http_preconditions::etag_matches;
use prusik_protocol::xrpc::types::{
    AckHandoverInput, CreateInviteCodeInput, EmptyObject, RepairHandoverInput,
};
use prusik_protocol::xrpc::{
    AckHandover, AudiencePolicy, CancelHandover, CreateInviteCode, CreateRecord, CreateRepo,
    DeleteBranch, DeleteRecord, DeleteRepo, DescribeKnot, DescribeRepo, DescribeServer,
    EndpointAuth, EndpointSpec, FosterUploadBlob, GetImportStatus, GetRecord, GitGetArchive,
    GitGetBlame, GitGetBlob, GitGetBranch, GitGetDiff, GitGetEntry, GitGetTag, GitGetTree,
    GitListBranches, GitListCommits, GitListLanguages, GitListRefs, GitListTags, HandoverRepo,
    ListRecordVersions, ListRecords, ListRepoOps, ListSpaces, MintLink, MintToken, PutRecord,
    ReMintShadow, ReceivePackProbe, RedeemInviteCode, RefreshLease, RegisterNotify, RepairHandover,
    ReserveKey, ResolveHandle, SeedRepo, SetDefaultBranch, SubmitPatch, SyncGetBlob, SyncGetBlocks,
    SyncGetLatestCommit, SyncGetRecord, SyncGetRepo, SyncGetRepoStatus, SyncListBlobs,
    SyncListRepos, UploadBlob, UploadPackProbe, XrpcEndpoint, XrpcMethod, XrpcQuery,
    lookup_inbound,
};
use prusik_reads::{
    ArchiveData, ArchiveFormat, GetArchiveParams, GetBlameParams, GetBlobParams, GetBranchParams,
    GetDiffParams, GetEntryParams, GetTagParams, GitReadEngine, ListBranchesParams,
    ListCommitsParams, ListLanguagesParams, ListRefsParams, ListTagsParams, TreeParams,
};
use prusik_social::{SubmitPatchInput, WriteRecordInput, is_versioned_social_collection};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ObjectFormat, Oid, RecordCid, RecordCollection, RecordRkey,
    RepoDid, Tid, Visibility, WireError, lowercase_hex,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::KnotService;
use crate::access::jwt::{self, AuthScheme};
use crate::access::links::VerifiedLink;
use crate::access::policy;
use crate::domain::governance::{self, KnotGovernanceOp};
use crate::domain::social::{self, RecordWriteOp};
use crate::domain::{compute, handover, identity, repo, spaces, sync};
use crate::http_types::{
    ComputeStreamSpec, ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, CoreResult,
    apply_link_token_security_headers, conditional_range_response, if_match_fails, parse_json_body,
    parse_optional_json_body,
};

const RAW_BLOB_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

enum PreAuth {
    None,
    RepoRead {
        repo: HostedRepo,
        actor: Option<AccountDid>,
    },
    KnotJwt(VerifiedServiceJwt),
    Admin(AccountDid),
}

impl PreAuth {
    fn into_repo_read(self, nsid: &str) -> CoreResult<(HostedRepo, Option<AccountDid>)> {
        match self {
            Self::RepoRead { repo, actor } => Ok((repo, actor)),
            _ => Err(WireError::internal(format!(
                "missing RepoRead pre-auth for {nsid}"
            ))),
        }
    }

    fn into_knot_jwt(self, nsid: &str) -> CoreResult<VerifiedServiceJwt> {
        match self {
            Self::KnotJwt(jwt) => Ok(jwt),
            _ => Err(WireError::internal(format!(
                "missing KnotJwt pre-auth for {nsid}"
            ))),
        }
    }

    fn into_admin(self, nsid: &str) -> CoreResult<AccountDid> {
        match self {
            Self::Admin(admin) => Ok(admin),
            _ => Err(WireError::internal(format!(
                "missing Admin pre-auth for {nsid}"
            ))),
        }
    }
}

/// Authenticates a repo-scoped XRPC procedure (optionally rejecting blocked
/// callers up front) and resolves the target [`HostedRepo`] using
/// `spec.not_found`.
async fn auth_and_load_repo(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    repo_did: &RepoDid,
    check_blocked: bool,
) -> CoreResult<(VerifiedServiceJwt, HostedRepo)> {
    let auth = jwt::authenticate_for_spec(svc, req, spec, Some(repo_did)).await?;
    if check_blocked {
        policy::ensure_not_blocked(svc, &auth.issuer).await?;
    }
    let hosted = svc
        .registry
        .get_repo(repo_did)
        .await?
        .ok_or_else(|| jwt::masked_not_found(spec.not_found))?;

    Ok((auth, hosted))
}

fn unknown_xrpc_method(req: &CoreRequest, nsid: &str) -> WireError {
    WireError::not_found(format!("unknown XRPC method: {} /xrpc/{nsid}", req.method))
}

fn parse_archive_format(raw: Option<&str>) -> CoreResult<ArchiveFormat> {
    ArchiveFormat::parse_xrpc(raw.unwrap_or_default()).map_err(WireError::from)
}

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

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GetRecordQuery {
    collection: RecordCollection,
    rkey: RecordRkey,
    cid: Option<RecordCid>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct ListRecordsQuery {
    collection: RecordCollection,
    #[query(limit(default = sync::REPO_LIST_DEFAULT, max = sync::REPO_LIST_MAX))]
    limit: u32,
    cursor: Option<String>,
    #[query(default)]
    reverse: bool,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct DescribeRepoQuery {
    repo: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct UploadBlobQuery {
    repo: Option<RepoDid>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetTreeQuery {
    #[query(rename = "ref")]
    refspec: Option<String>,
    path: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListCommitsQuery {
    #[query(rename = "ref", default)]
    refspec: String,
    path: Option<String>,
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListBranchesQuery {
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetBranchQuery {
    #[query(default)]
    name: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListTagsQuery {
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetTagQuery {
    #[query(default)]
    tag: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetBlobQuery {
    #[query(rename = "ref")]
    refspec: Option<String>,
    #[query(default)]
    path: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetEntryQuery {
    #[query(rename = "ref")]
    refspec: Option<String>,
    #[query(default)]
    path: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetBlameQuery {
    #[query(rename = "ref", default)]
    refspec: String,
    #[query(default)]
    path: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetDiffQuery {
    #[query(default)]
    base: String,
    #[query(default)]
    head: String,
    #[query(csv)]
    paths: Vec<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetArchiveQuery {
    #[query(parse = "parse_archive_format")]
    format: ArchiveFormat,
    #[query(rename = "ref", default)]
    refspec: String,
    #[query(default)]
    prefix: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListLanguagesQuery {
    #[query(rename = "ref")]
    refspec: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListRefsQuery {
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct ListRepoOpsQuery {
    space: RepoDid,
    since: Option<Tid>,
    cursor: Option<Tid>,
    #[query(limit(default = spaces::OPS_DEFAULT, max = spaces::OPS_MAX, strict))]
    limit: usize,
}

#[derive(XrpcQuery)]
#[query(decode_only, rename_all = "camelCase")]
struct FosterUploadBlobQuery {
    repo_did: RepoDid,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct ResolveHandleQuery {
    handle: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct ListRecordVersionsQueryParams {
    uri: String,
    #[query(limit(
        default = social::RECORD_VERSIONS_DEFAULT,
        max = social::RECORD_VERSIONS_MAX
    ))]
    limit: u32,
    #[query(parse = "social::parse_versions_offset")]
    cursor: usize,
    #[query(parse = "social::parse_versions_order")]
    order: bool,
}

const fn git_read_cache_control(visibility: Visibility) -> &'static str {
    match visibility {
        Visibility::Public => "no-cache",
        Visibility::Private => "no-store",
    }
}

fn is_exact_commit_oid(refspec: Option<&str>, format: ObjectFormat) -> bool {
    refspec.is_some_and(|raw| {
        Oid::from_hex(raw)
            .ok()
            .is_some_and(|oid| oid.format() == format)
    })
}

const fn git_json_cache_control(visibility: Visibility, immutable_ref: bool) -> &'static str {
    match (visibility, immutable_ref) {
        (Visibility::Public, true) => "public, max-age=31536000, immutable",
        (Visibility::Public, false) => "public, max-age=15, stale-while-revalidate=60",
        (Visibility::Private, _) => "private, no-store",
    }
}

fn git_json_read_response<T: Serialize>(
    req: &CoreRequest,
    visibility: Visibility,
    immutable_ref: bool,
    value: &T,
) -> CoreResult<CoreResponse> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| WireError::internal(format!("failed to serialize response JSON: {err}")))?;
    let etag = format!("\"{}\"", lowercase_hex(&Sha256::digest(&bytes)));
    let cache = git_json_cache_control(visibility, immutable_ref);

    if if_match_fails(&req.headers, &etag) {
        return Ok(CoreResponse::empty(StatusCode::PRECONDITION_FAILED)
            .with_header(header::ETAG, &etag)
            .with_static_header(header::CACHE_CONTROL, cache));
    }
    if etag_matches(&req.headers, &etag) {
        return Ok(CoreResponse::empty(StatusCode::NOT_MODIFIED)
            .with_header(header::ETAG, &etag)
            .with_static_header(header::CACHE_CONTROL, cache));
    }

    let content_len = bytes.len();
    let mut resp = CoreResponse::bytes(StatusCode::OK, "application/json", bytes)
        .with_header(header::ETAG, &etag)
        .with_static_header(header::CACHE_CONTROL, cache);
    resp.headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(content_len));
    Ok(resp)
}

fn strip_body_for_head(resp: &mut CoreResponse) {
    match &resp.body {
        CoreBody::Bytes(bytes) => {
            if !resp.headers.contains_key(header::CONTENT_LENGTH)
                && (!bytes.is_empty() || resp.status == StatusCode::OK)
            {
                resp.headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
            }
            resp.body = CoreBody::empty();
        }
        CoreBody::ObjectRange { .. } | CoreBody::GitPackStream(_) => {
            resp.body = CoreBody::empty();
        }
        CoreBody::ComputeStream(_) => {}
    }
}

/// Server-side pre-authentication hoisting for inbound XRPC endpoints.
///
/// Endpoints with special validation/resolution order (the four custom-order
/// `OptionalReader` queries, query-first `ListSpaces`, and body-addressed
/// repo-scoped JWT procedures) authenticate locally inside their branch.
async fn pre_authenticate(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
) -> CoreResult<(PreAuth, Option<VerifiedLink>)> {
    match spec.auth {
        EndpointAuth::Public | EndpointAuth::BodySigned => Ok((PreAuth::None, None)),
        EndpointAuth::OptionalReader => {
            if matches!(
                spec.nsid,
                SyncGetRepoStatus::NSID
                    | DescribeRepo::NSID
                    | ListRecordVersions::NSID
                    | ListRepoOps::NSID
            ) {
                return Ok((PreAuth::None, None));
            }
            let (repo, actor, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;

            Ok((PreAuth::RepoRead { repo, actor }, link))
        }
        EndpointAuth::RequiredJwt => {
            if spec.audience != AudiencePolicy::KnotOnly || spec.nsid == ListSpaces::NSID {
                return Ok((PreAuth::None, None));
            }
            let verified = jwt::authenticate_for_spec(svc, req, spec, None).await?;

            Ok((PreAuth::KnotJwt(verified), None))
        }
        EndpointAuth::AdminJwtOrBasic => {
            let admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;

            Ok((PreAuth::Admin(admin), None))
        }
    }
}

/// Top-level HTTP entrypoint for `/xrpc/*` routes (handling CORS preflight,
/// `GET`/`HEAD /xrpc/_health`, and all 56 canonical inbound XRPC endpoints).
pub async fn handle_xrpc_http(svc: &KnotService, req: &CoreRequest, nsid: &str) -> CoreResponse {
    if req.method == Method::OPTIONS {
        return CoreResponse::cors_preflight();
    }
    let mut resp = if (req.method == Method::GET || req.method == Method::HEAD) && nsid == "_health"
    {
        match identity::health(svc).await {
            Ok(out) => CoreResponse::ok_json(&out),
            Err(msg) => CoreResponse::text(StatusCode::SERVICE_UNAVAILABLE, msg),
        }
    } else {
        dispatch_xrpc(svc, req, nsid)
            .await
            .unwrap_or_else(|err| CoreResponse::wire_error(&err))
    };

    if req.has_query_param("token") {
        resp = apply_link_token_security_headers(resp);
    }
    if req.method == Method::HEAD {
        strip_body_for_head(&mut resp);
    }

    resp
}

async fn dispatch_xrpc(
    svc: &KnotService,
    req: &CoreRequest,
    nsid: &str,
) -> CoreResult<CoreResponse> {
    let Some(spec) = lookup_inbound(&req.method, nsid) else {
        return Err(unknown_xrpc_method(req, nsid));
    };

    let (pre_auth, mut verified_link) = pre_authenticate(svc, req, spec).await?;

    let mut resp = if spec.nsid.starts_with("com.atproto.sync.") {
        dispatch_atproto_sync(svc, req, spec, pre_auth, &mut verified_link).await?
    } else if spec.nsid.starts_with("com.atproto.repo.") {
        dispatch_atproto_repo(svc, req, spec, pre_auth, &mut verified_link).await?
    } else if spec.nsid.starts_with("org.tangled.git.") && spec.method == XrpcMethod::Get {
        dispatch_tangled_git_reads(svc, req, spec, pre_auth).await?
    } else if spec.nsid.starts_with("org.tangled.space.") {
        dispatch_tangled_spaces(svc, req, spec, pre_auth, &mut verified_link).await?
    } else if spec.nsid.starts_with("org.tangled.temp.server.") {
        dispatch_tangled_temp_server(svc, req, spec, pre_auth).await?
    } else {
        dispatch_tangled_misc(svc, req, spec, pre_auth, &mut verified_link).await?
    };

    resp = resp.with_verified_link(verified_link.as_ref());
    if req.method == Method::HEAD {
        strip_body_for_head(&mut resp);
    }

    Ok(resp)
}

// 1. com.atproto.sync.* (8 endpoints).

async fn dispatch_atproto_sync(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        SyncListRepos::NSID => {
            let q: SyncListReposQuery = req.parse_query()?;
            let out = sync::list_repos(svc, q.limit, q.cursor).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        SyncGetLatestCommit::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let out = sync::get_latest_commit(svc, &repo).await?;

            Ok(CoreResponse::ok_json(&out))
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

            Err(sync::atproto_repo_not_found())
        }
        SyncGetRepo::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: SyncGetRepoQuery = req.parse_query()?;
            let car_bytes = sync::export_repo_car(svc, &repo.did, q.since.as_deref()).await?;

            Ok(CoreResponse::bytes(
                StatusCode::OK,
                "application/vnd.ipld.car",
                car_bytes,
            ))
        }
        SyncGetRecord::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: SyncGetRecordQuery = req.parse_query()?;
            let car_bytes = sync::get_record_car(svc, &repo.did, &q.collection, &q.rkey).await?;

            Ok(CoreResponse::bytes(
                StatusCode::OK,
                "application/vnd.ipld.car",
                car_bytes,
            ))
        }
        SyncGetBlocks::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: SyncGetBlocksQuery = req.parse_query()?;
            let car_bytes = sync::get_blocks_car(svc, &repo.did, &q.cids).await?;

            Ok(CoreResponse::bytes(
                StatusCode::OK,
                "application/vnd.ipld.car",
                car_bytes,
            ))
        }
        SyncListBlobs::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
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
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: SyncGetBlobQuery = req.parse_query()?;
            let blob = sync::resolve_blob_download(svc, &repo, &q.cid).await?;
            let cache_control = git_read_cache_control(blob.visibility);
            let key = blob.key;
            let resp = conditional_range_response(
                req,
                ConditionalRangeSpec {
                    content_type: blob.mime_type,
                    etag: &blob.etag,
                    cache_control,
                    total_size: blob.size,
                    last_modified_secs: None,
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
            .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .with_static_header(
                header::CONTENT_SECURITY_POLICY,
                prusik_social::blobs::BLOB_CSP,
            );

            Ok(resp)
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

// 2. com.atproto.repo.* (7 endpoints).

async fn dispatch_atproto_repo(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        GetRecord::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: GetRecordQuery = req.parse_query()?;
            let out = sync::get_record(svc, &repo, &q.collection, &q.rkey, q.cid.as_ref()).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ListRecords::NSID => {
            let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
            let q: ListRecordsQuery = req.parse_query()?;
            let out =
                sync::list_records(svc, &repo, &q.collection, q.limit, q.cursor, q.reverse).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        DescribeRepo::NSID => {
            let q: DescribeRepoQuery = req.parse_query()?;
            if sync::is_knot_subject(svc, &q.repo) {
                return Ok(CoreResponse::ok_json(&sync::describe_knot_repo(svc)));
            }
            let (repo, _, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
            *verified_link = link;
            let out = sync::describe_hosted_repo(svc, &repo).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        CreateRecord::NSID | PutRecord::NSID | DeleteRecord::NSID => {
            let input: WriteRecordInput = parse_json_body(&req.body)?;

            if input.repo.as_str() == svc.knot_id.as_str() {
                let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
                let gov_op = match spec.nsid {
                    CreateRecord::NSID => KnotGovernanceOp::Create,
                    DeleteRecord::NSID => KnotGovernanceOp::Delete,
                    _ => {
                        return Err(WireError::invalid_request(format!(
                            "unsupported knot governance operation {} on {}",
                            spec.nsid, input.collection
                        )));
                    }
                };
                let out = governance::apply_knot_governance_record(svc, gov_op, input).await?;

                return Ok(CoreResponse::ok_json(&out));
            }

            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let op = match spec.nsid {
                CreateRecord::NSID => RecordWriteOp::Create,
                PutRecord::NSID => RecordWriteOp::Put,
                _ => RecordWriteOp::Delete,
            };
            let out = social::write_repo_record(svc, &hosted, &auth.issuer, op, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        UploadBlob::NSID => {
            let auth_hdr = req
                .header_str(&header::AUTHORIZATION)
                .ok_or_else(|| WireError::auth_required("missing Authorization header"))?;
            let token = extract_auth_jwt(auth_hdr, false)
                .ok_or_else(|| WireError::auth_required("invalid Authorization header"))?;
            let parsed_jwt = parse_service_jwt(&token)
                .map_err(|err| WireError::auth_required(err.to_string()))?;
            let q: UploadBlobQuery = req.parse_query()?;
            let repo_did = match q.repo {
                Some(did) => did,
                None => parsed_jwt
                    .audience_repo()
                    .map_err(|err| WireError::auth_required(err.to_string()))?,
            };
            let auth =
                jwt::verify_parsed_jwt_for_spec(svc, parsed_jwt, spec, Some(&repo_did)).await?;
            policy::ensure_not_blocked(svc, &auth.issuer).await?;
            let hosted = svc
                .registry
                .get_repo(&repo_did)
                .await?
                .ok_or_else(sync::atproto_repo_not_found)?;
            let out = social::upload_blob(
                svc,
                &hosted,
                &auth.issuer,
                req.body.clone(),
                req.header_str(&header::CONTENT_TYPE),
            )
            .await?;

            Ok(CoreResponse::ok_json(&out))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

// 3. org.tangled.git.* reads (13 endpoints).

async fn dispatch_tangled_git_reads(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
) -> CoreResult<CoreResponse> {
    let (repo, _) = pre_auth.into_repo_read(spec.nsid)?;
    let engine = svc.read_engine(&repo);

    match spec.nsid {
        GitGetTree::NSID => {
            let q: GitGetTreeQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(q.refspec.as_deref(), repo.object_format);
            let out = engine
                .get_tree(TreeParams {
                    refspec: q.refspec,
                    path: q.path,
                })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitListCommits::NSID => {
            let q: GitListCommitsQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(Some(&q.refspec), repo.object_format);
            let out = engine
                .list_commits(ListCommitsParams {
                    refspec: q.refspec,
                    path: q.path,
                    limit: q.limit,
                    cursor: q.cursor,
                })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitListBranches::NSID => {
            let q: GitListBranchesQuery = req.parse_query()?;
            let out = engine
                .list_branches(ListBranchesParams {
                    limit: q.limit,
                    cursor: q.cursor,
                })
                .await?;
            git_json_read_response(req, repo.visibility, false, &out)
        }
        GitGetBranch::NSID => {
            let q: GitGetBranchQuery = req.parse_query()?;
            let out = engine.get_branch(GetBranchParams { name: q.name }).await?;
            git_json_read_response(req, repo.visibility, false, &out)
        }
        GitListTags::NSID => {
            let q: GitListTagsQuery = req.parse_query()?;
            let out = engine
                .list_tags(ListTagsParams {
                    limit: q.limit,
                    cursor: q.cursor,
                })
                .await?;
            git_json_read_response(req, repo.visibility, false, &out)
        }
        GitGetTag::NSID => {
            let q: GitGetTagQuery = req.parse_query()?;
            let out = engine.get_tag(GetTagParams { tag: q.tag }).await?;
            git_json_read_response(req, repo.visibility, false, &out)
        }
        GitGetBlob::NSID => {
            let q: GitGetBlobQuery = req.parse_query()?;
            let blob = engine
                .get_blob(GetBlobParams {
                    refspec: q.refspec,
                    path: q.path,
                })
                .await?;
            let cache = git_read_cache_control(repo.visibility);
            if if_match_fails(&req.headers, &blob.etag) {
                return Ok(CoreResponse::empty(StatusCode::PRECONDITION_FAILED)
                    .with_header(header::ETAG, &blob.etag)
                    .with_static_header(header::CACHE_CONTROL, cache));
            }
            if etag_matches(&req.headers, &blob.etag) {
                return Ok(CoreResponse::empty(StatusCode::NOT_MODIFIED)
                    .with_header(header::ETAG, &blob.etag)
                    .with_static_header(header::CACHE_CONTROL, cache));
            }
            let content_len = blob.bytes.len();
            let mut resp =
                CoreResponse::bytes(StatusCode::OK, "application/octet-stream", blob.bytes)
                    .with_header(header::ETAG, &blob.etag)
                    .with_static_header(header::CACHE_CONTROL, cache)
                    .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .with_static_header(header::CONTENT_SECURITY_POLICY, RAW_BLOB_CSP);
            resp.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(content_len));
            Ok(resp)
        }
        GitGetEntry::NSID => {
            let q: GitGetEntryQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(q.refspec.as_deref(), repo.object_format);
            let out = engine
                .get_entry(GetEntryParams {
                    refspec: q.refspec,
                    path: q.path,
                })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitGetBlame::NSID => {
            let q: GitGetBlameQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(Some(&q.refspec), repo.object_format);
            let out = engine
                .get_blame(GetBlameParams {
                    refspec: q.refspec,
                    path: q.path,
                })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitGetDiff::NSID => {
            let q: GitGetDiffQuery = req.parse_query()?;
            let immutable = (q.base.is_empty()
                || is_exact_commit_oid(Some(&q.base), repo.object_format))
                && is_exact_commit_oid(Some(&q.head), repo.object_format);
            let out = engine
                .get_diff(GetDiffParams {
                    base: q.base,
                    head: q.head,
                    paths: q.paths,
                })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitGetArchive::NSID => handle_git_get_archive(svc, req, &repo, &engine).await,
        GitListLanguages::NSID => {
            let q: GitListLanguagesQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(q.refspec.as_deref(), repo.object_format);
            let out = engine
                .list_languages(ListLanguagesParams { refspec: q.refspec })
                .await?;
            git_json_read_response(req, repo.visibility, immutable, &out)
        }
        GitListRefs::NSID => {
            let q: GitListRefsQuery = req.parse_query()?;
            let out = engine
                .list_refs(ListRefsParams {
                    limit: q.limit,
                    cursor: q.cursor,
                })
                .await?;
            git_json_read_response(req, repo.visibility, false, &out)
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

/// Formats an already-built repository archive into a conditional/range-aware
/// HTTP [`CoreResponse`] for `org.tangled.git.getArchive`.
pub fn format_xrpc_archive_response(
    req: &CoreRequest,
    repo_did: &RepoDid,
    visibility: Visibility,
    service_url: &str,
    archive: ArchiveData,
) -> CoreResponse {
    let cache = git_read_cache_control(visibility);
    let link_query = {
        let mut link_q = url::form_urlencoded::Serializer::new(String::new());
        link_q.append_pair("format", archive.format.as_str());
        link_q.append_pair("prefix", archive.prefix.as_str());
        link_q.append_pair("ref", &archive.commit.to_hex());
        link_q.append_pair("repo", repo_did.as_str());
        link_q.finish()
    };
    let base = service_url.trim_end_matches('/');
    let link = format!(
        "<{base}/xrpc/{}?{link_query}>; rel=\"immutable\"",
        GitGetArchive::NSID
    );

    let total_size = archive.bytes.len() as u64;
    let bytes = archive.bytes;
    conditional_range_response(
        req,
        ConditionalRangeSpec {
            content_type: archive.content_type,
            etag: &archive.etag,
            cache_control: cache,
            total_size,
            last_modified_secs: Some(archive.modified_secs),
            emit_last_modified: true,
            content_disposition: Some(&archive.content_disposition),
            link: Some(&link),
            is_head: req.method == Method::HEAD,
        },
        |range| match range {
            Some(r) => CoreBody::Bytes(bytes.slice(r.start as usize..r.end as usize)),
            None => CoreBody::Bytes(bytes),
        },
    )
}

async fn handle_git_get_archive(
    svc: &KnotService,
    req: &CoreRequest,
    repo: &HostedRepo,
    engine: &GitReadEngine,
) -> CoreResult<CoreResponse> {
    let q: GitGetArchiveQuery = req.parse_query()?;
    if svc.config.compute_offload.is_some()
        && compute::repo_exceeds_local_pack_budget(svc, &repo.did).await?
    {
        let snapshot_key = compute::stage_git_snapshot(svc, &repo.did, false).await?;
        return Ok(CoreResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: CoreBody::compute_stream(ComputeStreamSpec::Archive(ArchiveComputeRequest {
                repo_did: repo.did.clone(),
                object_format: repo.object_format,
                snapshot_key,
                refspec: q.refspec,
                prefix: q.prefix,
                format: q.format.as_str().to_owned(),
                wire: ArchiveWireMode::Xrpc {
                    visibility: repo.visibility,
                    service_url: svc.config.service_url.as_str().to_owned(),
                    if_none_match: req.header_str(&header::IF_NONE_MATCH).map(str::to_owned),
                    if_range: req.header_str(&header::IF_RANGE).map(str::to_owned),
                    range: req.header_str(&header::RANGE).map(str::to_owned),
                },
            })),
        });
    }

    let archive = engine
        .get_archive(GetArchiveParams {
            refspec: q.refspec,
            prefix: q.prefix,
            format: q.format,
            max_archive_bytes: None,
        })
        .await?;

    Ok(format_xrpc_archive_response(
        req,
        &repo.did,
        repo.visibility,
        svc.config.service_url.as_str(),
        archive,
    ))
}

// 4. org.tangled.space.* (4 endpoints).

async fn dispatch_tangled_spaces(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        ListSpaces::NSID => {
            let selection = spaces::parse_spaces_selection(&req.query_pairs())?;
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
            let out = spaces::list_spaces(svc, &auth.issuer, selection).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ListRepoOps::NSID => {
            let q: ListRepoOpsQuery = req.parse_query()?;

            // Authenticate BEFORE consulting the registry so an invalid Bearer
            // token returns the same 401 whether `space` exists or not.
            let (actor, link) = jwt::authenticate_reader_for_spec(svc, req, &q.space, spec).await?;
            let hosted = svc
                .registry
                .get_repo(&q.space)
                .await?
                .ok_or_else(|| jwt::masked_not_found(spec.not_found))?;
            policy::require_xrpc_read_for_spec(svc, &hosted, actor.as_ref(), spec).await?;
            *verified_link = link;

            let out =
                spaces::list_repo_ops(svc, &hosted, q.since.as_ref(), q.cursor.as_ref(), q.limit)
                    .await?;

            Ok(CoreResponse::ok_json(&out))
        }
        RefreshLease::NSID => {
            let input: spaces::RefreshLeaseInput = parse_json_body(&req.body)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out =
                spaces::refresh_lease(svc, &hosted, &auth.issuer, input.indexer.as_ref()).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        RegisterNotify::NSID => {
            let auth = pre_auth.into_knot_jwt(spec.nsid)?;
            let input: spaces::RegisterNotifyInput = parse_json_body(&req.body)?;
            let out = spaces::register_notify(svc, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

// 5. org.tangled.temp.server.* (9 endpoints).

async fn dispatch_tangled_temp_server(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        CreateInviteCode::NSID => {
            let admin = pre_auth.into_admin(spec.nsid)?;
            let input: CreateInviteCodeInput = parse_optional_json_body(&req.body)?;
            let out = governance::create_invite_code(svc, &admin, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        RedeemInviteCode::NSID => {
            let auth = pre_auth.into_knot_jwt(spec.nsid)?;
            let input: governance::RedeemInviteInput = parse_json_body(&req.body)?;
            let out = governance::redeem_invite_code(svc, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        HandoverRepo::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let input: handover::HandoverInput = parse_json_body(&req.body)?;
            let out = handover::handover_repo(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        CancelHandover::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let input: handover::CancelHandoverInput = parse_json_body(&req.body)?;
            let out = handover::cancel_handover(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        RepairHandover::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let input: RepairHandoverInput = parse_optional_json_body(&req.body)?;
            let out = handover::repair_handover(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        AckHandover::NSID => {
            let input: AckHandoverInput = parse_json_body(&req.body)?;
            let out = handover::ack_handover(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        SeedRepo::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let input: handover::SeedRepoInput = parse_json_body(&req.body)?;
            let out = handover::foster_seed_repo(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        FosterUploadBlob::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let q: FosterUploadBlobQuery = req.parse_query()?;
            let out = handover::foster_upload_blob(
                svc,
                &q.repo_did,
                req.body.clone(),
                req.header_str(&header::CONTENT_TYPE),
            )
            .await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ReMintShadow::NSID => {
            let _admin = pre_auth.into_admin(spec.nsid)?;
            let input: handover::ReMintShadowInput = parse_json_body(&req.body)?;
            let out = handover::foster_remint_shadow(svc, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

// 6. Discovery, repo lifecycle, Git probes, versions, patches, credentials (15
//    endpoints).

async fn dispatch_tangled_misc(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    pre_auth: PreAuth,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        DescribeKnot::NSID => Ok(CoreResponse::ok_json(&identity::describe_knot(svc))),
        DescribeServer::NSID => Ok(CoreResponse::ok_json(&identity::describe_server(svc))),
        ResolveHandle::NSID => {
            let q: ResolveHandleQuery = req.parse_query()?;
            let out = identity::resolve_handle(svc, &q.handle)?;

            Ok(CoreResponse::ok_json(&out))
        }
        CreateRepo::NSID => {
            let auth = pre_auth.into_knot_jwt(spec.nsid)?;
            let input: repo::CreateRepoInput = parse_json_body(&req.body)?;
            let out = repo::create_repo(svc, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        DeleteRepo::NSID => {
            let input: repo::DeleteRepoInput = parse_json_body(&req.body)?;
            let auth = jwt::authenticate_for_spec(svc, req, spec, Some(&input.repo)).await?;
            let Some(hosted) = svc.registry.get_repo(&input.repo).await? else {
                // Idempotent delete: already absent -> 200 {} after JWT verify.
                return Ok(CoreResponse::ok_json(&EmptyObject {}));
            };
            let out =
                repo::delete_repo(svc, &auth.issuer, &hosted, input.force.unwrap_or(false)).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        SetDefaultBranch::NSID => {
            let input: repo::SetDefaultBranchInput = parse_json_body(&req.body)?;
            let _ = BranchName::new(&input.branch)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, false).await?;
            let out = repo::set_default_branch(svc, &auth.issuer, &hosted, &input.branch).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        DeleteBranch::NSID => {
            let input: repo::DeleteBranchInput = parse_json_body(&req.body)?;
            let _ = BranchName::new(&input.branch)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, false).await?;
            let out = repo::delete_branch(svc, &auth.issuer, &hosted, &input.branch).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ReceivePackProbe::NSID => {
            let input: repo::GitAuthProbeInput = parse_json_body(&req.body)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, false).await?;
            let out = repo::authorize_receive_pack_probe(svc, &hosted, &auth.issuer).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        UploadPackProbe::NSID => {
            let input: repo::GitAuthProbeInput = parse_json_body(&req.body)?;
            let auth = jwt::authenticate_required(
                svc,
                req,
                AuthScheme::BearerOnly,
                jwt::audience_for_spec(spec, Some(&input.repo))?,
                &[UploadPackProbe::NSID, ReceivePackProbe::NSID],
                spec.replay,
            )
            .await?;
            let hosted = svc
                .registry
                .get_repo(&input.repo)
                .await?
                .ok_or_else(|| jwt::masked_not_found(spec.not_found))?;
            let out = repo::authorize_upload_pack_probe(svc, &hosted, &auth.issuer).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        GetImportStatus::NSID => {
            let (repo, actor) = pre_auth.into_repo_read(spec.nsid)?;
            let out = repo::imports::get_import_status(svc, &repo, actor.as_ref()).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ListRecordVersions::NSID => {
            let q: ListRecordVersionsQueryParams = req.parse_query()?;
            let (repo_did, collection, rkey) = social::parse_record_at_uri(&q.uri)?;
            if !is_versioned_social_collection(collection.as_str()) {
                return Err(WireError::invalid_request(format!(
                    "{collection} isn't a collection this knot keeps version chains for"
                )));
            }

            let hosted = jwt::lookup_repo_xrpc(svc, repo_did.as_str(), spec.not_found).await?;
            let (actor, link) =
                jwt::authenticate_reader_for_spec(svc, req, &hosted.did, spec).await?;
            policy::require_xrpc_read_for_spec(svc, &hosted, actor.as_ref(), spec).await?;
            *verified_link = link;

            let out = social::list_record_versions(
                svc,
                &hosted,
                &q.uri,
                ListRecordVersionsQuery {
                    collection,
                    rkey,
                    limit: q.limit,
                    offset: q.cursor,
                    newest_first: q.order,
                },
            )
            .await?;

            Ok(CoreResponse::ok_json(&out))
        }
        SubmitPatch::NSID => {
            let input: SubmitPatchInput = parse_json_body(&req.body)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out = social::submit_patch(svc, &hosted, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        ReserveKey::NSID => {
            let auth = pre_auth.into_knot_jwt(spec.nsid)?;
            let input: governance::ReserveKeyInput = parse_json_body(&req.body)?;
            let out = governance::reserve_key(svc, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        MintToken::NSID => {
            let input: governance::MintTokenInput = parse_json_body(&req.body)?;
            let _ = governance::parse_did_service(&input.aud)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out = governance::mint_token(svc, &hosted, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        MintLink::NSID => {
            let input: governance::MintLinkInput = parse_json_body(&req.body)?;
            governance::validate_mint_link_method(input.method.as_str())?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out = governance::mint_link(svc, &hosted, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out).with_static_header(header::CACHE_CONTROL, "no-store"))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_json_read_response_sets_etag_cache_control_and_handles_304_and_412() {
        let payload = serde_json::json!({ "entries": ["a", "b"] });

        let pub_req = CoreRequest::get("/xrpc/org.tangled.git.getTree");
        let pub_resp =
            git_json_read_response(&pub_req, Visibility::Public, false, &payload).unwrap();
        assert_eq!(pub_resp.status, StatusCode::OK);
        assert_eq!(
            pub_resp.header_str(&header::CACHE_CONTROL),
            Some("public, max-age=15, stale-while-revalidate=60")
        );
        let etag = pub_resp
            .header_str(&header::ETAG)
            .expect("missing ETag")
            .to_owned();
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        let expected_len = pub_resp.body.as_bytes().unwrap().len().to_string();
        assert_eq!(
            pub_resp.header_str(&header::CONTENT_LENGTH),
            Some(expected_len.as_str())
        );

        let imm_resp =
            git_json_read_response(&pub_req, Visibility::Public, true, &payload).unwrap();
        assert_eq!(imm_resp.status, StatusCode::OK);
        assert_eq!(
            imm_resp.header_str(&header::CACHE_CONTROL),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(imm_resp.header_str(&header::ETAG), Some(etag.as_str()));

        let priv_resp =
            git_json_read_response(&pub_req, Visibility::Private, true, &payload).unwrap();
        assert_eq!(priv_resp.status, StatusCode::OK);
        assert_eq!(
            priv_resp.header_str(&header::CACHE_CONTROL),
            Some("private, no-store")
        );
        assert_eq!(priv_resp.header_str(&header::ETAG), Some(etag.as_str()));

        // Matching If-None-Match -> 304 preserving Cache-Control.
        let inm_req = CoreRequest::get("/xrpc/org.tangled.git.getTree")
            .with_header(header::IF_NONE_MATCH, &etag);
        let not_mod =
            git_json_read_response(&inm_req, Visibility::Private, false, &payload).unwrap();
        assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);
        assert_eq!(
            not_mod.header_str(&header::CACHE_CONTROL),
            Some("private, no-store")
        );
        assert!(not_mod.body.as_bytes().unwrap().is_empty());

        // Mismatched or weak If-Match -> 412 Precondition Failed even if
        // If-None-Match also matches.
        let weak_etag = format!("W/{etag}");
        for bad_im in ["\"deadbeef\"", weak_etag.as_str()] {
            let im_req = CoreRequest::get("/xrpc/org.tangled.git.getTree")
                .with_header(header::IF_MATCH, bad_im)
                .with_header(header::IF_NONE_MATCH, &etag);
            let precond =
                git_json_read_response(&im_req, Visibility::Private, false, &payload).unwrap();
            assert_eq!(precond.status, StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                precond.header_str(&header::CACHE_CONTROL),
                Some("private, no-store")
            );
            assert_eq!(precond.header_str(&header::ETAG), Some(etag.as_str()));
            assert!(precond.body.as_bytes().unwrap().is_empty());
        }

        // Exact OID matching respects ObjectFormat and rejects names/prefixes.
        let sha1 = "a".repeat(40);
        let sha256 = "b".repeat(64);
        assert!(is_exact_commit_oid(Some(&sha1), ObjectFormat::Sha1));
        assert!(!is_exact_commit_oid(Some(&sha1), ObjectFormat::Sha256));
        assert!(is_exact_commit_oid(Some(&sha256), ObjectFormat::Sha256));
        assert!(!is_exact_commit_oid(Some(&sha256), ObjectFormat::Sha1));
        assert!(!is_exact_commit_oid(Some(&sha1[..7]), ObjectFormat::Sha1));
        assert!(!is_exact_commit_oid(Some("main"), ObjectFormat::Sha1));
        assert!(!is_exact_commit_oid(Some(""), ObjectFormat::Sha1));
        assert!(!is_exact_commit_oid(None, ObjectFormat::Sha1));
    }
}
