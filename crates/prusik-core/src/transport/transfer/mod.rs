//! Unified Git Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`,
//! `git-upload-archive`, streaming receive-pack offload) and Git LFS Batch API
//! v1 HTTP transport (`batch`, `verify`, object `GET`/`HEAD`/`PUT`).

mod git;
mod lfs;

pub use git::{
    StreamingReceivePackPlan, commit_streaming_receive_pack, format_git_upload_archive_response,
    prepare_streaming_receive_pack,
};
use http::{Method, StatusCode};
use prusik_protocol::lfs::{BATCH_MEDIA_TYPE, LfsError, LfsErrorBody};
use prusik_types::{AccountDid, WireError};

use crate::KnotService;
use crate::access::transfer::{self, ResolvedGitTarget, TransferAuth, TransferAuthError};
use crate::domain::lfs as domain_lfs;
use crate::http_types::{CoreRequest, CoreResponse, CoreResult, decode_path_segment};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GitInfoRefsService {
    UploadPack,
    ReceivePack,
}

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
enum TransferSurface {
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

async fn authorize_read(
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

async fn authorize_write(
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

/// Parsed Git Smart HTTP or Git LFS route target (`/{did}/...` or
/// `/{owner}/{name}/...`).
enum GitLfsRoute {
    InfoRefs {
        seg1: String,
        seg2: Option<String>,
    },
    UploadPack {
        seg1: String,
        seg2: Option<String>,
    },
    ReceivePack {
        seg1: String,
        seg2: Option<String>,
    },
    UploadArchive {
        seg1: String,
        seg2: Option<String>,
    },
    LfsBatch {
        seg1: String,
        seg2: Option<String>,
    },
    LfsVerify {
        seg1: String,
        seg2: Option<String>,
    },
    LfsObject {
        seg1: String,
        seg2: Option<String>,
        oid: String,
    },
}

/// Decodes and classifies a URL path against Git Smart HTTP and Git LFS route
/// patterns (`/{did}/...` and `/{owner}/{name}/...`).
fn parse_git_lfs_route(path: &str) -> CoreResult<Option<GitLfsRoute>> {
    let trimmed = path.trim_start_matches('/');
    let raw_segments: Vec<&str> = trimmed.split('/').collect();
    let mut segments = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        segments.push(decode_path_segment(seg)?);
    }
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();

    let route = match segs.as_slice() {
        [s1, "info", "refs"] if !s1.is_empty() => Some(GitLfsRoute::InfoRefs {
            seg1: (*s1).to_owned(),
            seg2: None,
        }),
        [s1, s2, "info", "refs"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::InfoRefs {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "git-upload-pack"] if !s1.is_empty() => Some(GitLfsRoute::UploadPack {
            seg1: (*s1).to_owned(),
            seg2: None,
        }),
        [s1, s2, "git-upload-pack"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::UploadPack {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "git-receive-pack"] if !s1.is_empty() => Some(GitLfsRoute::ReceivePack {
            seg1: (*s1).to_owned(),
            seg2: None,
        }),
        [s1, s2, "git-receive-pack"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::ReceivePack {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "git-upload-archive"] if !s1.is_empty() => Some(GitLfsRoute::UploadArchive {
            seg1: (*s1).to_owned(),
            seg2: None,
        }),
        [s1, s2, "git-upload-archive"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::UploadArchive {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "info", "lfs", "objects", "batch"] if !s1.is_empty() => Some(GitLfsRoute::LfsBatch {
            seg1: (*s1).to_owned(),
            seg2: None,
        }),
        [s1, s2, "info", "lfs", "objects", "batch"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::LfsBatch {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "info", "lfs", "objects", "verify"] if !s1.is_empty() => {
            Some(GitLfsRoute::LfsVerify {
                seg1: (*s1).to_owned(),
                seg2: None,
            })
        }
        [s1, s2, "info", "lfs", "objects", "verify"] if !s1.is_empty() && !s2.is_empty() => {
            Some(GitLfsRoute::LfsVerify {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
            })
        }
        [s1, "info", "lfs", "objects", oid] if !s1.is_empty() && !oid.is_empty() => {
            Some(GitLfsRoute::LfsObject {
                seg1: (*s1).to_owned(),
                seg2: None,
                oid: (*oid).to_owned(),
            })
        }
        [s1, s2, "info", "lfs", "objects", oid]
            if !s1.is_empty() && !s2.is_empty() && !oid.is_empty() =>
        {
            Some(GitLfsRoute::LfsObject {
                seg1: (*s1).to_owned(),
                seg2: Some((*s2).to_owned()),
                oid: (*oid).to_owned(),
            })
        }
        _ => None,
    };
    Ok(route)
}

/// Returns `true` when `(method, path)` targets a large-payload Git Smart HTTP
/// or Git LFS upload route (`git-receive-pack`, `git-upload-pack`, or LFS
/// object `PUT`).
pub(crate) fn is_large_body_transfer_route(method: &Method, path: &str) -> bool {
    if !matches!(*method, Method::POST | Method::PUT) {
        return false;
    }
    match parse_git_lfs_route(path) {
        Ok(Some(GitLfsRoute::ReceivePack { .. } | GitLfsRoute::UploadPack { .. })) => {
            *method == Method::POST
        }
        Ok(Some(GitLfsRoute::LfsObject { .. })) => *method == Method::PUT,
        _ => false,
    }
}

/// Dispatches a Git Smart HTTP or Git LFS transfer request.
pub(crate) async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let route = match parse_git_lfs_route(&req.path) {
        Ok(Some(route)) => route,
        Ok(None) => return CoreResponse::wire_error(&WireError::not_found("route not found")),
        Err(err) => return CoreResponse::wire_error(&err),
    };

    let (seg1, seg2, is_lfs) = match &route {
        GitLfsRoute::InfoRefs { seg1, seg2 }
        | GitLfsRoute::UploadPack { seg1, seg2 }
        | GitLfsRoute::ReceivePack { seg1, seg2 }
        | GitLfsRoute::UploadArchive { seg1, seg2 } => (seg1.as_str(), seg2.as_deref(), false),
        GitLfsRoute::LfsBatch { seg1, seg2 }
        | GitLfsRoute::LfsVerify { seg1, seg2 }
        | GitLfsRoute::LfsObject { seg1, seg2, .. } => (seg1.as_str(), seg2.as_deref(), true),
    };

    let method_ok = match &route {
        GitLfsRoute::InfoRefs { .. } => req.method == Method::GET,
        GitLfsRoute::UploadPack { .. }
        | GitLfsRoute::ReceivePack { .. }
        | GitLfsRoute::UploadArchive { .. }
        | GitLfsRoute::LfsBatch { .. }
        | GitLfsRoute::LfsVerify { .. } => req.method == Method::POST,
        GitLfsRoute::LfsObject { .. } => {
            matches!(req.method, Method::GET | Method::HEAD | Method::PUT)
        }
    };
    if !method_ok {
        return CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED);
    }

    // Validate request syntax that would otherwise run before authorization so
    // malformed `?service=` queries or LFS batch bodies cannot distinguish
    // missing repositories from existing private repositories.
    let info_refs_service = match &route {
        GitLfsRoute::InfoRefs { .. } => match parse_info_refs_service(req) {
            Ok(service) => Some(service),
            Err(err) => return CoreResponse::wire_error(&err),
        },
        _ => None,
    };
    let lfs_batch_req = match &route {
        GitLfsRoute::LfsBatch { .. } => match domain_lfs::parse_batch_request(&req.body) {
            Ok(batch_req) => Some(batch_req),
            Err(err) => return CoreResponse::lfs_error(&err),
        },
        _ => None,
    };

    let has_caller_auth = match auth {
        TransferAuth::Http => req.has_authorization(),
        TransferAuth::InProcessSsh(actor) => actor.is_some(),
    };

    let target = match transfer::resolve_git_route_repo(svc, seg1, seg2).await {
        Ok(t) => t,
        Err(err) => {
            // Anonymous requests to missing repos receive the same 401 Basic
            // challenge as private repos so callers cannot probe private-repo
            // existence.
            if !has_caller_auth {
                return if is_lfs {
                    CoreResponse::lfs_unauthorized("authentication required")
                } else {
                    CoreResponse::git_unauthorized("authentication required")
                };
            }

            return if is_lfs {
                CoreResponse::lfs_error(&LfsError::NotFound)
            } else {
                CoreResponse::wire_error(&err)
            };
        }
    };

    match route {
        GitLfsRoute::InfoRefs { .. } => {
            let Some(service) = info_refs_service else {
                return CoreResponse::wire_error(&WireError::internal(
                    "missing parsed git info/refs service",
                ));
            };
            git::handle_git_info_refs(svc, req, target, service, auth).await
        }
        GitLfsRoute::UploadPack { .. } => git::handle_git_upload_pack(svc, req, target, auth).await,
        GitLfsRoute::ReceivePack { .. } => {
            git::handle_git_receive_pack(svc, req, target, auth).await
        }
        GitLfsRoute::UploadArchive { .. } => {
            git::handle_git_upload_archive(svc, req, target, auth).await
        }
        GitLfsRoute::LfsBatch { .. } => {
            let Some(batch_req) = lfs_batch_req else {
                return CoreResponse::wire_error(&WireError::internal(
                    "missing parsed LFS batch request",
                ));
            };
            lfs::handle_lfs_batch(svc, req, target, batch_req, auth).await
        }
        GitLfsRoute::LfsVerify { .. } => lfs::handle_lfs_verify(svc, req, target, auth).await,
        GitLfsRoute::LfsObject { oid, .. } => {
            lfs::handle_lfs_object(svc, req, target, &oid, auth).await
        }
    }
}
