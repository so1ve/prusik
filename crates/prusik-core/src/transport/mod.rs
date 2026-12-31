//! Thin framework-agnostic HTTP, XRPC, Git Smart HTTP, Git LFS, and internal
//! SSH gateway transport layer above [`crate::access`] and [`crate::domain`].

pub mod ssh_gateway;
pub mod transfer;
mod xrpc;

use http::{HeaderValue, Method, StatusCode, header};
use prusik_protocol::ssh::SSH_REPO_ACCESS_ENDPOINT;
use prusik_protocol::xrpc::{HEALTH_PATH, SUBSCRIBE_REPOS_PATH};
use prusik_types::{AccountDid, WireError};
pub use xrpc::format_xrpc_archive_response;

use crate::KnotService;
use crate::access::transfer::TransferAuth;
use crate::domain::{governance, identity};
use crate::http_types::{CoreBody, CoreRequest, CoreResponse, finalize_response};

/// Top-level route ownership class derived directly from `prusik-core`'s own
/// route table so outer shells share one source of truth with the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpRouteKind {
    /// Static asset or browser SPA candidate (including `/`, where non-HTML
    /// clients still fall through to [`route_inner`]).
    Frontend,
    /// Backend-owned route (XRPC, ATProto discovery, internal SSH gateway,
    /// invite redirect, Git Smart HTTP, or Git LFS) that must never fall back
    /// to a static frontend shell.
    Backend,
    /// `GET /xrpc/com.atproto.sync.subscribeRepos` WebSocket Firehose stream.
    SubscribeRepos,
}

impl HttpRouteKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Frontend => "frontend",
            Self::Backend => "backend",
            Self::SubscribeRepos => "subscribe_repos",
        }
    }

    pub const fn is_backend(self) -> bool {
        !matches!(self, Self::Frontend)
    }
}

/// Classification of an HTTP `(method, path)` pair derived directly from
/// `prusik-core`'s own route table so outer shells (such as Cloudflare Workers
/// Static Assets and pre-read body-size / streaming offload guards) share one
/// source of truth with the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRouteClass {
    pub kind: HttpRouteKind,
    /// `true` when `(method, path)` targets a large-payload upload route
    /// (`git-receive-pack`, `git-upload-pack`, LFS object `PUT`, or ATProto
    /// `uploadBlob`).
    pub is_large_body: bool,
    /// `true` when `(method, path)` targets `POST .../{repo}/git-receive-pack`
    /// and may stream directly to compute offload.
    pub is_receive_pack: bool,
}

fn invite_code(path: &str) -> Option<&str> {
    path.strip_prefix("/invite/")
        .filter(|code| !code.is_empty() && !code.contains('/'))
}

/// Classifies `(method, path)` in a single pass using `prusik-core`'s own
/// route rules.
pub fn classify_http_route(method: &Method, path: &str) -> HttpRouteClass {
    if *method == Method::GET && path == SUBSCRIBE_REPOS_PATH {
        return HttpRouteClass {
            kind: HttpRouteKind::SubscribeRepos,
            is_large_body: false,
            is_receive_pack: false,
        };
    }

    let is_prefix_backend = path.starts_with("/_internal/")
        || path == "/xrpc"
        || path.starts_with("/xrpc/")
        || path.starts_with("/.well-known/")
        || invite_code(path).is_some();

    let transfer = if is_prefix_backend {
        None
    } else {
        transfer::parse_git_lfs_route(path).ok().flatten()
    };

    let is_receive_pack = *method == Method::POST
        && matches!(
            transfer,
            Some(transfer::ParsedTransferRoute {
                kind: transfer::TransferRouteKind::ReceivePack,
                ..
            })
        );

    let is_large_body = prusik_protocol::xrpc::is_large_body_xrpc(method, path)
        || is_receive_pack
        || (*method == Method::POST
            && matches!(
                transfer,
                Some(transfer::ParsedTransferRoute {
                    kind: transfer::TransferRouteKind::UploadPack,
                    ..
                })
            ))
        || (*method == Method::PUT
            && matches!(
                transfer,
                Some(transfer::ParsedTransferRoute {
                    kind: transfer::TransferRouteKind::LfsObject { .. },
                    ..
                })
            ));

    HttpRouteClass {
        kind: if is_prefix_backend || transfer.is_some() {
            HttpRouteKind::Backend
        } else {
            HttpRouteKind::Frontend
        },
        is_large_body,
        is_receive_pack,
    }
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
        CoreBody::ObjectRange { length, .. } => {
            if !resp.headers.contains_key(header::CONTENT_LENGTH)
                && let Some(len) = *length
            {
                resp.headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            }
            resp.body = CoreBody::empty();
        }
        CoreBody::GitPackStream(_) => {
            resp.body = CoreBody::empty();
        }
        CoreBody::ComputeStream(_) => {}
    }
}

/// Main framework-agnostic HTTP router handling all Tangled 1.0 endpoints,
/// global CORS headers, `OPTIONS /xrpc/*` preflight, `HEAD` body stripping,
/// and `Cache-Control: no-store` on authenticated responses.
pub(crate) async fn handle_http(svc: &KnotService, req: CoreRequest) -> CoreResponse {
    let had_auth = req.has_authorization();
    let is_head = req.method == Method::HEAD;
    let mut resp = route_inner(svc, &req).await;
    if is_head {
        strip_body_for_head(&mut resp);
    }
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

    if path == SSH_REPO_ACCESS_ENDPOINT {
        return ssh_gateway::handle_repo_access(svc, req).await;
    }

    if path == HEALTH_PATH && matches!(req.method, Method::GET | Method::HEAD) {
        return match identity::health(svc).await {
            Ok(out) => CoreResponse::ok_json(&out),
            Err(msg) => CoreResponse::text(StatusCode::SERVICE_UNAVAILABLE, msg),
        };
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
        if let Some(code) = invite_code(path) {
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
