//! `org.tangled.space.*` XRPC HTTP handlers (4 endpoints).

use prusik_protocol::xrpc::{
    EndpointSpec, ListRepoOps, ListSpaces, RefreshLease, RegisterNotify, XrpcEndpoint, XrpcQuery,
};
use prusik_types::{RepoDid, Tid};

use super::{auth_and_load_repo, unknown_xrpc_method};
use crate::KnotService;
use crate::access::links::VerifiedLink;
use crate::access::{jwt, policy};
use crate::domain::spaces;
use crate::http_types::{CoreRequest, CoreResponse, CoreResult, parse_json_body};

#[derive(XrpcQuery)]
#[query(decode_only)]
struct ListRepoOpsQuery {
    space: RepoDid,
    since: Option<Tid>,
    cursor: Option<Tid>,
    #[query(limit(default = spaces::OPS_DEFAULT, max = spaces::OPS_MAX, strict))]
    limit: usize,
}

pub(super) async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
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

            let out = spaces::list_repo_ops(svc, &hosted, q.since, q.cursor, q.limit).await?;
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
            let auth = jwt::authenticate_for_spec(svc, req, spec, None).await?;
            let input: spaces::RegisterNotifyInput = parse_json_body(&req.body)?;
            let out = spaces::register_notify(svc, &auth.issuer, input).await?;
            Ok(CoreResponse::ok_json(&out))
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}
