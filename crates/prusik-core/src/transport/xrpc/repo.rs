//! Repository record, lifecycle, Git mutation/probe, version history, patch
//! submission, and repo credential XRPC HTTP handlers (19 endpoints).

use http::header;
use prusik_atproto::{extract_auth_jwt, parse_service_jwt};
use prusik_ports::ListRecordVersionsQuery;
use prusik_protocol::xrpc::types::EmptyObject;
use prusik_protocol::xrpc::{
    CreateRecord, CreateRepo, DeleteBranch, DeleteRecord, DeleteRepo, DescribeRepo, EndpointSpec,
    GetImportStatus, GetRecord, ListRecordVersions, ListRecords, MintLink, MintToken,
    NotFoundStyle, PutRecord, ReceivePackProbe, ReserveKey, SetDefaultBranch, SubmitPatch,
    UploadBlob, UploadPackProbe, XrpcEndpoint, XrpcQuery,
};
use prusik_types::{BranchName, RecordCid, RecordCollection, RecordRkey, RepoDid, WireError};

use super::{auth_and_load_repo, json_read_cache_control, unknown_xrpc_method};
use crate::KnotService;
use crate::access::jwt::{self, AuthScheme};
use crate::access::links::{self, VerifiedLink};
use crate::access::policy;
use crate::domain::governance::{self, KnotGovernanceOp};
use crate::domain::social::{self, RecordWriteOp};
use crate::domain::{repo, sync};
use crate::http_types::{CoreRequest, CoreResponse, CoreResult, parse_json_body};
use crate::social::{SubmitPatchInput, WriteRecordInput, is_versioned_social_collection};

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
struct ListRecordVersionsQueryParams {
    uri: String,
    #[query(limit(
        default = social::RECORD_VERSIONS_DEFAULT,
        max = social::RECORD_VERSIONS_MAX
    ))]
    limit: u32,
    #[query(parse = "social::parse_versions_offset")]
    cursor: usize,
    #[query(rename = "order", parse = "social::parse_versions_newest_first")]
    newest_first: bool,
}

pub async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        GetRecord::NSID => {
            let (repo, _, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
            *verified_link = link;
            let q: GetRecordQuery = req.parse_query()?;
            let out = sync::get_record(svc, &repo, &q.collection, &q.rkey, q.cid.as_ref()).await?;

            Ok(CoreResponse::ok_json(&out).with_static_header(
                header::CACHE_CONTROL,
                json_read_cache_control(repo.visibility, false),
            ))
        }
        ListRecords::NSID => {
            let (repo, _, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
            *verified_link = link;
            let q: ListRecordsQuery = req.parse_query()?;
            let out =
                sync::list_records(svc, &repo, &q.collection, q.limit, q.cursor, q.reverse).await?;

            Ok(CoreResponse::ok_json(&out).with_static_header(
                header::CACHE_CONTROL,
                json_read_cache_control(repo.visibility, false),
            ))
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

            let audience = jwt::audience_for_spec(spec, Some(&repo_did))?;
            let auth = jwt::verify_parsed_jwt(svc, parsed_jwt, audience, &[spec.nsid], spec.replay)
                .await?;
            policy::ensure_not_blocked(svc, &auth.issuer).await?;

            let hosted = svc
                .registry
                .get_repo(&repo_did)
                .await?
                .ok_or_else(|| jwt::masked_not_found(NotFoundStyle::AtprotoRepo400))?;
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
        CreateRepo::NSID => {
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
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
            let branch = BranchName::new(&input.branch)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, false).await?;
            let out = repo::set_default_branch(svc, &auth.issuer, &hosted, &branch).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        DeleteBranch::NSID => {
            let input: repo::DeleteBranchInput = parse_json_body(&req.body)?;
            let branch = BranchName::new(&input.branch)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, false).await?;
            let out = repo::delete_branch(svc, &auth.issuer, &hosted, &branch).await?;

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
            let (repo, actor, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
            *verified_link = link;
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
                ListRecordVersionsQuery {
                    collection,
                    rkey,
                    limit: q.limit,
                    offset: q.cursor,
                    newest_first: q.newest_first,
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
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
            let input: governance::ReserveKeyInput = parse_json_body(&req.body)?;
            let out = governance::reserve_key(svc, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        MintToken::NSID => {
            let input: governance::MintTokenInput = parse_json_body(&req.body)?;
            let (aud_did, _) = governance::parse_did_service(&input.aud)?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out = governance::mint_token(svc, &hosted, &auth.issuer, &aud_did, input).await?;

            Ok(CoreResponse::ok_json(&out))
        }
        MintLink::NSID => {
            let input: governance::MintLinkInput = parse_json_body(&req.body)?;
            links::classify_link_method(input.method.as_str())?;
            let (auth, hosted) = auth_and_load_repo(svc, req, spec, &input.repo, true).await?;
            let out = governance::mint_link(svc, &hosted, &auth.issuer, input).await?;

            Ok(CoreResponse::ok_json(&out).with_static_header(header::CACHE_CONTROL, "no-store"))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}
