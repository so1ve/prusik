//! Unified Git Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`,
//! `git-upload-archive`, streaming receive-pack offload) and Git LFS Batch API
//! v1 HTTP transport (`batch`, `verify`, object `GET`/`HEAD`/`PUT`).

mod git;
mod lfs;

pub use git::{
    StreamingReceivePackPlan, commit_streaming_receive_pack, format_git_upload_archive_response,
    frame_git_pack_stream, prepare_streaming_receive_pack,
};
use http::{Method, StatusCode};
use prusik_protocol::lfs::{BATCH_MEDIA_TYPE, BatchRequest, LfsError, LfsErrorBody};
use prusik_types::{AccountDid, WireError};

use crate::KnotService;
use crate::access::transfer::{self, ResolvedGitTarget, TransferAuth, TransferAuthError};
use crate::domain::git_transfer::GitInfoRefsService;
use crate::domain::lfs as domain_lfs;
use crate::http_types::{CoreRequest, CoreResponse, CoreResult, decode_path_segment};

fn parse_info_refs_service(req: &CoreRequest) -> CoreResult<GitInfoRefsService> {
    let Some(service) = req.query_param("service") else {
        return Err(WireError::invalid_request(
            "missing service query parameter",
        ));
    };
    match service.as_str() {
        "git-upload-pack" => Ok(GitInfoRefsService::UploadPack),
        "git-receive-pack" => Ok(GitInfoRefsService::ReceivePack),
        _ => Err(WireError::invalid_request(format!(
            "unsupported git service: {service}"
        ))),
    }
}

/// Transfer protocol surface mapping domain [`TransferAuthError`] values onto
/// Git Smart HTTP or Git LFS HTTP error responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransferSurface {
    Git,
    Lfs,
}

impl TransferSurface {
    fn unauthorized(self, message: &str) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::git_unauthorized(message),
            Self::Lfs => CoreResponse::lfs_unauthorized(message),
        }
    }

    fn not_found(self) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::wire_error(&WireError::repo_not_found(
                "repository not found on this knot",
            )),
            Self::Lfs => CoreResponse::lfs_error(&LfsError::NotFound),
        }
    }

    fn forbidden_write(self) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::wire_error(&WireError::forbidden(
                "not authorized to push to this repository",
            )),
            Self::Lfs => CoreResponse::bytes(
                StatusCode::FORBIDDEN,
                BATCH_MEDIA_TYPE,
                LfsErrorBody::new("not authorized to upload LFS objects to this repository")
                    .to_json_bytes(),
            ),
        }
    }

    fn auth_error(self, err: TransferAuthError) -> CoreResponse {
        match err {
            TransferAuthError::Unauthorized(msg) => self.unauthorized(&msg),
            TransferAuthError::NotFound => self.not_found(),
            TransferAuthError::ForbiddenWrite => self.forbidden_write(),
            TransferAuthError::Wire(err) => CoreResponse::wire_error(&err),
        }
    }
}

pub(super) async fn authorize_read(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    surface: TransferSurface,
    auth: TransferAuth<'_>,
) -> Result<Option<AccountDid>, CoreResponse> {
    transfer::authorize_transfer_read(svc, req, target, auth, surface == TransferSurface::Git)
        .await
        .map_err(|err| surface.auth_error(err))
}

pub(super) async fn authorize_write(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    surface: TransferSurface,
    auth: TransferAuth<'_>,
) -> Result<AccountDid, CoreResponse> {
    transfer::authorize_transfer_write(svc, req, target, auth)
        .await
        .map_err(|err| surface.auth_error(err))
}

/// Resolves a Git Smart HTTP or LFS route target, emitting identical `401`
/// Basic challenges for anonymous callers on missing repositories to avoid
/// private-repo existence probes.
pub(super) async fn resolve_route_repo_for_surface(
    svc: &KnotService,
    seg1: &str,
    seg2: Option<&str>,
    has_caller_auth: bool,
    surface: TransferSurface,
) -> Result<ResolvedGitTarget, CoreResponse> {
    transfer::resolve_git_route_repo(svc, seg1, seg2)
        .await
        .map_err(|err| {
            if !has_caller_auth {
                surface.unauthorized("authentication required")
            } else if surface == TransferSurface::Lfs {
                CoreResponse::lfs_error(&LfsError::NotFound)
            } else {
                CoreResponse::wire_error(&err)
            }
        })
}

pub(super) enum TransferRouteKind {
    InfoRefs,
    UploadPack,
    ReceivePack,
    UploadArchive,
    LfsBatch,
    LfsVerify,
    LfsObject { oid: String },
}

impl TransferRouteKind {
    const fn surface(&self) -> TransferSurface {
        match self {
            Self::InfoRefs | Self::UploadPack | Self::ReceivePack | Self::UploadArchive => {
                TransferSurface::Git
            }
            Self::LfsBatch | Self::LfsVerify | Self::LfsObject { .. } => TransferSurface::Lfs,
        }
    }

    fn allows_method(&self, method: &Method) -> bool {
        match self {
            Self::InfoRefs => *method == Method::GET,
            Self::UploadPack
            | Self::ReceivePack
            | Self::UploadArchive
            | Self::LfsBatch
            | Self::LfsVerify => *method == Method::POST,
            Self::LfsObject { .. } => matches!(*method, Method::GET | Method::HEAD | Method::PUT),
        }
    }
}

pub(super) struct ParsedTransferRoute {
    pub(super) seg1: String,
    pub(super) seg2: Option<String>,
    pub(super) kind: TransferRouteKind,
}

enum ValidatedTransferRoute {
    InfoRefs(GitInfoRefsService),
    UploadPack,
    ReceivePack,
    UploadArchive,
    LfsBatch(BatchRequest),
    LfsVerify,
    LfsObject { oid: String },
}

fn parse_route_suffix(suffix: &[&str]) -> Option<TransferRouteKind> {
    match suffix {
        ["info", "refs"] => Some(TransferRouteKind::InfoRefs),
        ["git-upload-pack"] => Some(TransferRouteKind::UploadPack),
        ["git-receive-pack"] => Some(TransferRouteKind::ReceivePack),
        ["git-upload-archive"] => Some(TransferRouteKind::UploadArchive),
        ["info", "lfs", "objects", "batch"] => Some(TransferRouteKind::LfsBatch),
        ["info", "lfs", "objects", "verify"] => Some(TransferRouteKind::LfsVerify),
        ["info", "lfs", "objects", oid] if !oid.is_empty() => Some(TransferRouteKind::LfsObject {
            oid: (*oid).to_owned(),
        }),
        _ => None,
    }
}

/// Decodes and classifies a URL path against Git Smart HTTP and Git LFS route
/// patterns (`/{did}/...` and `/{owner}/{name}/...`).
pub(super) fn parse_git_lfs_route(path: &str) -> CoreResult<Option<ParsedTransferRoute>> {
    let trimmed = path.trim_start_matches('/');
    let raw_segments: Vec<&str> = trimmed.split('/').collect();
    let mut segments = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        segments.push(decode_path_segment(seg)?);
    }
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();

    if segs.len() >= 2
        && !segs[0].is_empty()
        && let Some(kind) = parse_route_suffix(&segs[1..])
    {
        return Ok(Some(ParsedTransferRoute {
            seg1: segs[0].to_owned(),
            seg2: None,
            kind,
        }));
    }

    if segs.len() >= 3
        && !segs[0].is_empty()
        && !segs[1].is_empty()
        && let Some(kind) = parse_route_suffix(&segs[2..])
    {
        return Ok(Some(ParsedTransferRoute {
            seg1: segs[0].to_owned(),
            seg2: Some(segs[1].to_owned()),
            kind,
        }));
    }

    Ok(None)
}

/// Returns `true` when `(method, path)` targets a large-payload Git Smart HTTP
/// or Git LFS upload route (`git-receive-pack`, `git-upload-pack`, or LFS
/// object `PUT`).
pub(crate) fn is_large_body_transfer_route(method: &Method, path: &str) -> bool {
    if !matches!(*method, Method::POST | Method::PUT) {
        return false;
    }
    match parse_git_lfs_route(path) {
        Ok(Some(ParsedTransferRoute {
            kind: TransferRouteKind::ReceivePack | TransferRouteKind::UploadPack,
            ..
        })) => *method == Method::POST,
        Ok(Some(ParsedTransferRoute {
            kind: TransferRouteKind::LfsObject { .. },
            ..
        })) => *method == Method::PUT,
        _ => false,
    }
}

/// Validates request syntax before repository lookup so malformed `?service=`
/// queries or LFS batch bodies cannot distinguish missing repositories from
/// existing private repositories.
fn validate_transfer_route(
    kind: TransferRouteKind,
    req: &CoreRequest,
) -> Result<ValidatedTransferRoute, CoreResponse> {
    match kind {
        TransferRouteKind::InfoRefs => parse_info_refs_service(req)
            .map(ValidatedTransferRoute::InfoRefs)
            .map_err(|err| CoreResponse::wire_error(&err)),
        TransferRouteKind::UploadPack => Ok(ValidatedTransferRoute::UploadPack),
        TransferRouteKind::ReceivePack => Ok(ValidatedTransferRoute::ReceivePack),
        TransferRouteKind::UploadArchive => Ok(ValidatedTransferRoute::UploadArchive),
        TransferRouteKind::LfsBatch => domain_lfs::parse_batch_request(&req.body)
            .map(ValidatedTransferRoute::LfsBatch)
            .map_err(|err| CoreResponse::lfs_error(&err)),
        TransferRouteKind::LfsVerify => Ok(ValidatedTransferRoute::LfsVerify),
        TransferRouteKind::LfsObject { oid } => Ok(ValidatedTransferRoute::LfsObject { oid }),
    }
}

/// Dispatches a Git Smart HTTP or Git LFS transfer request.
pub(crate) async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let parsed = match parse_git_lfs_route(&req.path) {
        Ok(Some(route)) => route,
        Ok(None) => return CoreResponse::wire_error(&WireError::not_found("route not found")),
        Err(err) => return CoreResponse::wire_error(&err),
    };

    if !parsed.kind.allows_method(&req.method) {
        return CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED);
    }

    let surface = parsed.kind.surface();
    let validated = match validate_transfer_route(parsed.kind, req) {
        Ok(route) => route,
        Err(resp) => return resp,
    };

    let has_caller_auth = match auth {
        TransferAuth::Http => req.has_authorization(),
        TransferAuth::InProcessSsh(actor) => actor.is_some(),
    };

    let target = match resolve_route_repo_for_surface(
        svc,
        &parsed.seg1,
        parsed.seg2.as_deref(),
        has_caller_auth,
        surface,
    )
    .await
    {
        Ok(target) => target,
        Err(resp) => return resp,
    };

    match validated {
        ValidatedTransferRoute::InfoRefs(service) => {
            git::handle_git_info_refs(svc, req, target, service, auth).await
        }
        ValidatedTransferRoute::UploadPack => {
            git::handle_git_upload_pack(svc, req, target, auth).await
        }
        ValidatedTransferRoute::ReceivePack => {
            git::handle_git_receive_pack(svc, req, target, auth).await
        }
        ValidatedTransferRoute::UploadArchive => {
            git::handle_git_upload_archive(svc, req, target, auth).await
        }
        ValidatedTransferRoute::LfsBatch(batch_req) => {
            lfs::handle_lfs_batch(svc, req, target, batch_req, auth).await
        }
        ValidatedTransferRoute::LfsVerify => lfs::handle_lfs_verify(svc, req, target, auth).await,
        ValidatedTransferRoute::LfsObject { oid } => {
            lfs::handle_lfs_object(svc, req, target, &oid, auth).await
        }
    }
}
