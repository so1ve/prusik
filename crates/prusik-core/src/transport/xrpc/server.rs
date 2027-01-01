//! Knot discovery (`describeKnot`, `describeServer`, `resolveHandle`) and
//! `org.tangled.temp.server.*` admin / invite / handover / foster XRPC HTTP
//! handlers (12 endpoints).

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
use prusik_types::RepoDid;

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

macro_rules! admin_json {
    (
        $svc:expr, $req:expr, $spec:expr,opt, $ty:ty, | $admin:pat_param, $input:ident | $call:expr
    ) => {{
        let $admin = jwt::authenticate_admin_jwt_or_basic($svc, $req, $spec).await?;
        let $input: $ty = parse_optional_json_body(&$req.body)?;

        Ok(CoreResponse::ok_json(&$call.await?))
    }};
    ($svc:expr, $req:expr, $spec:expr, $ty:ty, | $admin:pat_param, $input:ident | $call:expr) => {{
        let $admin = jwt::authenticate_admin_jwt_or_basic($svc, $req, $spec).await?;
        let $input: $ty = parse_json_body(&$req.body)?;

        Ok(CoreResponse::ok_json(&$call.await?))
    }};
}

pub async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
) -> CoreResult<CoreResponse> {
    match spec.nsid {
        DescribeKnot::NSID => Ok(CoreResponse::ok_json(&identity::describe_knot(svc))),
        DescribeServer::NSID => Ok(CoreResponse::ok_json(&identity::describe_server(svc))),
        ResolveHandle::NSID => {
            let q: ResolveHandleQuery = req.parse_query()?;
            Ok(CoreResponse::ok_json(&identity::resolve_handle(
                svc, &q.handle,
            )?))
        }
        CreateInviteCode::NSID => admin_json!(
            svc,
            req,
            spec,
            opt,
            CreateInviteCodeInput,
            |admin, input| { governance::create_invite_code(svc, &admin, input) }
        ),
        RedeemInviteCode::NSID => {
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
            let input: governance::RedeemInviteInput = parse_json_body(&req.body)?;
            Ok(CoreResponse::ok_json(
                &governance::redeem_invite_code(svc, &auth.issuer, input).await?,
            ))
        }
        HandoverRepo::NSID => admin_json!(svc, req, spec, handover::HandoverInput, |_, input| {
            handover::handover_repo(svc, input)
        }),
        CancelHandover::NSID => {
            admin_json!(svc, req, spec, handover::CancelHandoverInput, |_, input| {
                handover::cancel_handover(svc, input)
            })
        }
        RepairHandover::NSID => {
            admin_json!(svc, req, spec, opt, RepairHandoverInput, |_, input| {
                handover::repair_handover(svc, input)
            })
        }
        AckHandover::NSID => {
            let input: AckHandoverInput = parse_json_body(&req.body)?;
            Ok(CoreResponse::ok_json(
                &handover::ack_handover(svc, input).await?,
            ))
        }
        SeedRepo::NSID => admin_json!(svc, req, spec, handover::SeedRepoInput, |_, input| {
            handover::foster_seed_repo(svc, input)
        }),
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
            admin_json!(svc, req, spec, handover::ReMintShadowInput, |_, input| {
                handover::foster_remint_shadow(svc, input)
            })
        }
        ListReflog::NSID => {
            let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
            let q: ListReflogParams = req.parse_query()?;
            Ok(CoreResponse::ok_json(&reflog::list_reflog(svc, q).await?))
        }
        RestoreReflog::NSID => admin_json!(svc, req, spec, RestoreReflogInput, |admin, input| {
            reflog::restore_reflog(svc, &admin, input)
        }),
        SetPullMirror::NSID => admin_json!(svc, req, spec, SetPullMirrorInput, |_, input| {
            mirror::set_pull_mirror(svc, input)
        }),
        GetPullMirror::NSID => {
            let _admin = jwt::authenticate_admin_jwt_or_basic(svc, req, spec).await?;
            let q: GetPullMirrorParams = req.parse_query()?;
            Ok(CoreResponse::ok_json(
                &mirror::get_pull_mirror(svc, q).await?,
            ))
        }
        DeletePullMirror::NSID => admin_json!(svc, req, spec, DeletePullMirrorInput, |_, input| {
            mirror::delete_pull_mirror(svc, input)
        }),
        SyncPullMirror::NSID => admin_json!(svc, req, spec, SyncPullMirrorInput, |_, input| {
            mirror::sync_pull_mirror(svc, input)
        }),
        other => Err(unknown_xrpc_method(req, other)),
    }
}
