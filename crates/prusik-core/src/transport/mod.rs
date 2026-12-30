//! Thin framework-agnostic HTTP, XRPC, Git Smart HTTP, Git LFS, and internal
//! SSH gateway transport layer above [`crate::access`] and [`crate::domain`].

pub mod ssh_gateway;
pub mod transfer;
mod xrpc;

use http::{Method, StatusCode, header};
use prusik_types::{AccountDid, WireError};
pub use xrpc::format_xrpc_archive_response;

use crate::KnotService;
use crate::access::transfer::TransferAuth;
use crate::domain::{governance, identity};
use crate::http_types::{CoreRequest, CoreResponse, finalize_response};

/// Returns `true` when `(method, path)` targets a large-payload upload route
/// (`git-receive-pack`, `git-upload-pack`, LFS object `PUT`, or ATProto/foster
/// `uploadBlob`) that should use the large body limit rather than the ordinary
/// JSON XRPC cap.
pub fn is_large_body_route(method: &Method, path: &str) -> bool {
    prusik_protocol::xrpc::is_large_body_xrpc(method, path)
        || transfer::is_large_body_transfer_route(method, path)
}

/// Main framework-agnostic HTTP router handling all Tangled 1.0 endpoints,
/// global CORS headers, `OPTIONS /xrpc/*` preflight, and
/// `Cache-Control: no-store` on authenticated responses.
pub(crate) async fn handle_http(svc: &KnotService, req: CoreRequest) -> CoreResponse {
    let had_auth = req.has_authorization();
    let resp = route_inner(svc, &req).await;
    finalize_response(resp, had_auth)
}

/// Executes a Git Smart HTTP or Git LFS transfer request on behalf of an
/// already-authenticated in-process SSH session (`prusik-ssh`).
pub(crate) async fn handle_ssh_transfer(
    svc: &KnotService,
    actor: Option<&AccountDid>,
    req: CoreRequest,
) -> CoreResponse {
    let resp = transfer::dispatch(svc, &req, TransferAuth::InProcessSsh(actor)).await;
    finalize_response(resp, actor.is_some())
}

async fn route_inner(svc: &KnotService, req: &CoreRequest) -> CoreResponse {
    let path = req.path.as_str();

    if path == "/_internal/ssh/repo-access" {
        return ssh_gateway::handle_repo_access(svc, req).await;
    }

    if let Some(nsid) = path.strip_prefix("/xrpc/") {
        return xrpc::handle_xrpc_http(svc, req, nsid).await;
    }

    if req.method == Method::GET {
        match path {
            "/" => return CoreResponse::text(StatusCode::OK, identity::homepage_text(svc)),
            "/.well-known/did.json" => return CoreResponse::ok_json(&identity::did_doc(svc)),
            _ => {}
        }
        if let Some(code) = path.strip_prefix("/invite/")
            && !code.is_empty()
            && !code.contains('/')
        {
            return match governance::invite_redirect_url(svc, code) {
                Some(location) => CoreResponse::empty(StatusCode::FOUND)
                    .with_header(header::LOCATION, &location)
                    .with_static_header(header::CACHE_CONTROL, "no-store"),
                None => {
                    CoreResponse::wire_error(&WireError::invalid_request("invalid invite code"))
                }
            };
        }
    }

    transfer::dispatch(svc, req, TransferAuth::Http).await
}
