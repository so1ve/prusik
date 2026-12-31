//! Data-driven Tangled 1.0 & ATProto XRPC HTTP dispatcher backed by
//! [`prusik_protocol::xrpc::lookup_inbound`] and split by endpoint family.

mod git;
mod repo;
mod server;
mod spaces;
mod sync;

pub use git::format_xrpc_archive_response;
use http::Method;
use prusik_atproto::VerifiedServiceJwt;
use prusik_ports::HostedRepo;
use prusik_protocol::xrpc::{EndpointFamily, EndpointSpec, lookup_inbound};
use prusik_types::{RepoDid, Visibility, WireError};

use crate::KnotService;
use crate::access::links::VerifiedLink;
use crate::access::{jwt, policy};
use crate::http_types::{
    CoreRequest, CoreResponse, CoreResult, IMMUTABLE_CACHE_CONTROL,
    apply_link_token_security_headers,
};

pub(super) const PUBLIC_MUTABLE_CACHE_CONTROL: &str =
    "public, max-age=15, stale-while-revalidate=60";

pub(super) const fn json_read_cache_control(
    visibility: Visibility,
    immutable: bool,
) -> &'static str {
    match (visibility, immutable) {
        (Visibility::Public, true) => IMMUTABLE_CACHE_CONTROL,
        (Visibility::Public, false) => PUBLIC_MUTABLE_CACHE_CONTROL,
        (Visibility::Private, _) => "private, no-store",
    }
}

pub(super) const fn git_read_cache_control(visibility: Visibility) -> &'static str {
    match visibility {
        Visibility::Public => "no-cache",
        Visibility::Private => "no-store",
    }
}

pub(super) fn unknown_xrpc_method(req: &CoreRequest, nsid: &str) -> WireError {
    WireError::not_found(format!("unknown XRPC method: {} /xrpc/{nsid}", req.method))
}

/// Authenticates a repo-scoped XRPC procedure (optionally rejecting blocked
/// callers up front) and resolves the target [`HostedRepo`] using
/// `spec.not_found`.
pub(super) async fn auth_and_load_repo(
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

/// Top-level HTTP entrypoint for `/xrpc/*` routes (handling CORS preflight and
/// all canonical inbound XRPC endpoints).
pub async fn handle_xrpc_http(svc: &KnotService, req: &CoreRequest, nsid: &str) -> CoreResponse {
    if req.method == Method::OPTIONS {
        return CoreResponse::cors_preflight();
    }
    let mut resp = dispatch_xrpc(svc, req, nsid)
        .await
        .unwrap_or_else(|err| CoreResponse::wire_error(&err));

    if req.has_query_param("token") {
        resp = apply_link_token_security_headers(resp);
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

    let mut verified_link: Option<VerifiedLink> = None;

    let resp = match spec.family {
        EndpointFamily::Sync => sync::dispatch(svc, req, spec, &mut verified_link).await?,
        EndpointFamily::GitRead => git::dispatch(svc, req, spec, &mut verified_link).await?,
        EndpointFamily::Spaces => spaces::dispatch(svc, req, spec, &mut verified_link).await?,
        EndpointFamily::Server => server::dispatch(svc, req, spec).await?,
        EndpointFamily::Repo => repo::dispatch(svc, req, spec, &mut verified_link).await?,
    };

    Ok(resp.with_verified_link(verified_link.as_ref()))
}
