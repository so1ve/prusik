//! Knot discovery (`describeKnot`, `describeServer`, `resolveHandle`) and
//! `org.tangled.temp.server.*` admin / invite / handover / foster XRPC HTTP
//! handlers (12 endpoints).

use std::future::Future;

use http::header;
use prusik_protocol::xrpc::types::{
    AckHandoverInput, CreateInviteCodeInput, DeletePullMirrorInput, GetPullMirrorParams,
    ListReflogParams, RepairHandoverInput, RestoreReflogInput, SetPullMirrorInput,
    SyncPullMirrorInput,
};
use prusik_protocol::xrpc::{
    AckHandover, CancelHandover, CreateInviteCode, DeletePullMirror, DescribeKnot, DescribeServer,
    EndpointSpec, FosterUploadBlob, GetPullMirror, HandoverRepo, ListReflog, ReMintShadow,
    RedeemInviteCode, RepairHandover, ResolveHandle, RestoreReflog, SeedRepo, SetPullMirror,
    SyncPullMirror, XrpcEndpoint, XrpcQuery,
};
use prusik_types::{AccountDid, RepoDid};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::unknown_xrpc_method;
use crate::KnotService;
use crate::access::jwt;
use crate::domain::{governance, handover, identity, mirror, reflog};
use crate::http_types::{
    CoreRequest, CoreResponse, CoreResult, parse_json_body, parse_optional_json_body,
};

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

async fn run_admin_json_op<In, Out, F, Fut>(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    op: F,
) -> CoreResult<CoreResponse>
where
    In: DeserializeOwned,
    Out: Serialize,
    F: FnOnce(AccountDid, In) -> Fut,
    Fut: Future<Output = CoreResult<Out>>,
{
    let admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
    let input: In = parse_json_body(&req.body)?;
    let out = op(admin, input).await?;
    Ok(CoreResponse::ok_json(&out))
}

async fn run_admin_optional_json_op<In, Out, F, Fut>(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    op: F,
) -> CoreResult<CoreResponse>
where
    In: Default + DeserializeOwned,
    Out: Serialize,
    F: FnOnce(AccountDid, In) -> Fut,
    Fut: Future<Output = CoreResult<Out>>,
{
    let admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
    let input: In = parse_optional_json_body(&req.body)?;
    let out = op(admin, input).await?;
    Ok(CoreResponse::ok_json(&out))
}

pub(super) async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        DescribeKnot::NSID => Ok(CoreResponse::ok_json(&identity::describe_knot(svc))),
        DescribeServer::NSID => Ok(CoreResponse::ok_json(&identity::describe_server(svc))),
        ResolveHandle::NSID => {
            let q: ResolveHandleQuery = req.parse_query()?;
            let out = identity::resolve_handle(svc, &q.handle)?;
            Ok(CoreResponse::ok_json(&out))
        }
        CreateInviteCode::NSID => {
            run_admin_optional_json_op(
                svc,
                req,
                spec,
                |admin, input: CreateInviteCodeInput| async move {
                    governance::create_invite_code(svc, &admin, input).await
                },
            )
            .await
        }
        RedeemInviteCode::NSID => {
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
            let input: governance::RedeemInviteInput = parse_json_body(&req.body)?;
            let out = governance::redeem_invite_code(svc, &auth.issuer, input).await?;
            Ok(CoreResponse::ok_json(&out))
        }
        HandoverRepo::NSID => {
            run_admin_json_op(svc, req, spec, |_, input: handover::HandoverInput| {
                handover::handover_repo(svc, input)
            })
            .await
        }
        CancelHandover::NSID => {
            run_admin_json_op(svc, req, spec, |_, input: handover::CancelHandoverInput| {
                handover::cancel_handover(svc, input)
            })
            .await
        }
        RepairHandover::NSID => {
            run_admin_optional_json_op(svc, req, spec, |_, input: RepairHandoverInput| {
                handover::repair_handover(svc, input)
            })
            .await
        }
        AckHandover::NSID => {
            let input: AckHandoverInput = parse_json_body(&req.body)?;
            let out = handover::ack_handover(svc, input).await?;
            Ok(CoreResponse::ok_json(&out))
        }
        SeedRepo::NSID => {
            run_admin_json_op(svc, req, spec, |_, input: handover::SeedRepoInput| {
                handover::foster_seed_repo(svc, input)
            })
            .await
        }
        FosterUploadBlob::NSID => {
            let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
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
            run_admin_json_op(svc, req, spec, |_, input: handover::ReMintShadowInput| {
                handover::foster_remint_shadow(svc, input)
            })
            .await
        }
        ListReflog::NSID => {
            let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
            let q: ListReflogParams = req.parse_query()?;
            let out = reflog::list_reflog(svc, q).await?;
            Ok(CoreResponse::ok_json(&out))
        }
        RestoreReflog::NSID => {
            run_admin_json_op(
                svc,
                req,
                spec,
                |admin, input: RestoreReflogInput| async move {
                    reflog::restore_reflog(svc, &admin, input).await
                },
            )
            .await
        }
        SetPullMirror::NSID => {
            run_admin_json_op(svc, req, spec, |_, input: SetPullMirrorInput| async move {
                mirror::set_pull_mirror(svc, input).await
            })
            .await
        }
        GetPullMirror::NSID => {
            let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
            let q: GetPullMirrorParams = req.parse_query()?;
            let out = mirror::get_pull_mirror(svc, q).await?;
            Ok(CoreResponse::ok_json(&out))
        }
        DeletePullMirror::NSID => {
            run_admin_json_op(
                svc,
                req,
                spec,
                |_, input: DeletePullMirrorInput| async move {
                    mirror::delete_pull_mirror(svc, input).await
                },
            )
            .await
        }
        SyncPullMirror::NSID => {
            run_admin_json_op(svc, req, spec, |_, input: SyncPullMirrorInput| async move {
                mirror::sync_pull_mirror(svc, input).await
            })
            .await
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}
