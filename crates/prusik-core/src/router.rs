//! Framework-agnostic HTTP, XRPC, Git Smart HTTP, and Git LFS routing table
//! for [`KnotService`].

use http::{Method, StatusCode};
use prusik_social::{
    CREATE_RECORD_NSID, DELETE_RECORD_NSID, PUT_RECORD_NSID, SUBMIT_PATCH_NSID, UPLOAD_BLOB_NSID,
};
use prusik_types::{AccountDid, WireError};

use crate::auth::{TransferAuth, credentials};
use crate::git::imports;
use crate::git::lfs::LfsError;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult};
use crate::repo::{governance, handover, space};
use crate::{KnotService, http_types};

/// Parsed Git Smart HTTP or Git LFS route target (`/{did}/...` or
/// `/{owner}/{name}/...`).
pub enum GitLfsRoute {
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
pub fn parse_git_lfs_route(path: &str) -> CoreResult<Option<GitLfsRoute>> {
    let trimmed = path.trim_start_matches('/');
    let raw_segments: Vec<&str> = trimmed.split('/').collect();
    let mut segments = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        segments.push(http_types::decode_path_segment(seg)?);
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

/// Returns `true` when `(method, path)` targets a large-payload upload route
/// (`git-receive-pack`, `git-upload-pack`, LFS object `PUT`, or ATProto/foster
/// `uploadBlob`) that should use the large body limit rather than the ordinary
/// JSON XRPC cap.
pub fn is_large_body_route(method: &Method, path: &str) -> bool {
    if *method == Method::POST
        && matches!(
            path,
            "/xrpc/com.atproto.repo.uploadBlob" | "/xrpc/org.tangled.temp.server.uploadBlob"
        )
    {
        return true;
    }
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

impl KnotService {
    /// Main framework-agnostic HTTP router handling all Tangled 1.0 endpoints,
    /// global CORS headers, `OPTIONS /xrpc/*` preflight, and
    /// `Cache-Control: no-store` on authenticated responses.
    pub async fn handle_http(&self, req: CoreRequest) -> CoreResponse {
        let had_auth = req.has_authorization();
        let resp = self.route_inner(&req).await;
        http_types::finalize_response(resp, had_auth)
    }

    /// Executes a Git Smart HTTP or Git LFS transfer request on behalf of an
    /// already-authenticated in-process SSH session (`prusik-ssh`).
    ///
    /// Strictly scopes dispatch to Git/LFS transfer routes (never XRPC) and
    /// applies the exact same member read / push ACLs, private 404 masking,
    /// storage quotas, and Firehose delivery as HTTP `PrusikSsh` requests
    /// without requiring `ssh_gateway_secret` to be configured.
    pub async fn handle_ssh_transfer(
        &self,
        actor: Option<&AccountDid>,
        req: CoreRequest,
    ) -> CoreResponse {
        let resp = self
            .route_git_or_lfs(&req, TransferAuth::InProcessSsh(actor))
            .await;
        http_types::finalize_response(resp, actor.is_some())
    }

    async fn route_inner(&self, req: &CoreRequest) -> CoreResponse {
        let path = req.path.as_str();

        // CORS preflight for all XRPC endpoints.
        if req.method == Method::OPTIONS && path.starts_with("/xrpc/") {
            return CoreResponse::cors_preflight();
        }

        // Internal SSH gateway endpoint (`GET /_internal/ssh/repo-access`).
        if path == "/_internal/ssh/repo-access" {
            return self.handle_ssh_repo_access(req).await;
        }

        // Static / root / identity routes.
        match (&req.method, path) {
            (&Method::GET, "/") => return self.handle_homepage(),
            (&Method::GET, "/.well-known/did.json") => return self.handle_did_json(),
            (&Method::GET, "/xrpc/_health") => return self.handle_health().await,
            (&Method::GET, "/xrpc/org.tangled.knot.describeKnot") => {
                return self.handle_describe_knot();
            }
            (&Method::GET, "/xrpc/com.atproto.server.describeServer") => {
                return self.handle_describe_server();
            }
            (&Method::GET, "/xrpc/com.atproto.identity.resolveHandle") => {
                return self.handle_resolve_handle(req);
            }
            _ => {}
        }

        // Invite redirect (`GET /invite/<code>`).
        if req.method == Method::GET
            && let Some(code) = path.strip_prefix("/invite/")
            && !code.is_empty()
            && !code.contains('/')
        {
            return self.handle_invite_redirect(code);
        }

        // XRPC endpoints (`/xrpc/<nsid>`).
        if let Some(nsid) = path.strip_prefix("/xrpc/") {
            return self
                .route_xrpc(req, nsid)
                .await
                .unwrap_or_else(CoreResponse::core_error);
        }

        // Git Smart HTTP and Git LFS routes (`/{did}/...` or
        // `/{owner}/{name}/...`).
        self.route_git_or_lfs(req, TransferAuth::Http).await
    }

    async fn route_xrpc(&self, req: &CoreRequest, nsid: &str) -> CoreResult<CoreResponse> {
        match (&req.method, nsid) {
            // Repo lifecycle (POST)
            (&Method::POST, "org.tangled.repo.createRepo") => self.create_repo(req).await,
            (&Method::POST, "org.tangled.repo.deleteRepo") => self.delete_repo(req).await,
            (&Method::POST, "org.tangled.git.setDefaultBranch") => {
                self.set_default_branch(req).await
            }
            (&Method::POST, "org.tangled.git.deleteBranch") => self.delete_branch(req).await,
            (&Method::POST, "org.tangled.git.receivePack") => self.git_auth_probe(req, true).await,
            (&Method::POST, "org.tangled.git.uploadPack") => self.git_auth_probe(req, false).await,

            // All 13 Git Read XRPC queries (GET)
            (
                &Method::GET,
                "org.tangled.git.getTree"
                | "org.tangled.git.listCommits"
                | "org.tangled.git.listBranches"
                | "org.tangled.git.getBranch"
                | "org.tangled.git.listTags"
                | "org.tangled.git.getTag"
                | "org.tangled.git.getBlob"
                | "org.tangled.git.getEntry"
                | "org.tangled.git.getBlame"
                | "org.tangled.git.getDiff"
                | "org.tangled.git.getArchive"
                | "org.tangled.git.listLanguages"
                | "org.tangled.git.listRefs",
            ) => self.dispatch_git_read(req, nsid).await,

            // ATProto Sync queries (GET)
            (&Method::GET, "com.atproto.sync.listRepos") => self.sync_list_repos(req).await,
            (&Method::GET, "com.atproto.sync.getLatestCommit") => {
                self.sync_get_latest_commit(req).await
            }
            (&Method::GET, "com.atproto.sync.getRepoStatus") => {
                self.sync_get_repo_status(req).await
            }
            (&Method::GET, "com.atproto.sync.getRepo") => self.sync_get_repo(req).await,
            (&Method::GET, "com.atproto.sync.getRecord") => self.sync_get_record(req).await,
            (&Method::GET, "com.atproto.sync.getBlocks") => self.sync_get_blocks(req).await,
            (&Method::GET, "com.atproto.sync.listBlobs") => self.sync_list_blobs(req).await,
            (&Method::GET, "com.atproto.sync.getBlob") => self.sync_get_blob(req).await,

            // ATProto Repo queries (GET)
            (&Method::GET, "com.atproto.repo.getRecord") => self.repo_get_record(req).await,
            (&Method::GET, "com.atproto.repo.listRecords") => self.repo_list_records(req).await,
            (&Method::GET, "com.atproto.repo.describeRepo") => self.repo_describe_repo(req).await,
            (&Method::GET, prusik_social::LIST_RECORD_VERSIONS_NSID) => {
                self.repo_list_record_versions(req).await
            }

            // ATProto Repo & Tangled Social mutations (POST)
            (&Method::POST, CREATE_RECORD_NSID | PUT_RECORD_NSID | DELETE_RECORD_NSID) => {
                self.social_record_write(req, nsid).await
            }
            (&Method::POST, UPLOAD_BLOB_NSID) => self.repo_upload_blob(req).await,
            (&Method::POST, SUBMIT_PATCH_NSID) => self.submit_patch(req).await,

            // Private Spaces, Leases & Notify
            (&Method::GET, space::LIST_SPACES_NSID) => self.list_spaces(req).await,
            (&Method::GET, space::LIST_REPO_OPS_NSID) => self.list_repo_ops(req).await,
            (&Method::POST, space::REFRESH_LEASE_NSID) => self.refresh_lease(req).await,
            (&Method::POST, space::REGISTER_NOTIFY_NSID) => self.register_notify(req).await,

            // Credentials & Governance
            (&Method::POST, credentials::RESERVE_KEY_NSID) => self.reserve_key(req).await,
            (&Method::POST, credentials::MINT_TOKEN_NSID) => self.mint_token(req).await,
            (&Method::POST, credentials::MINT_LINK_NSID) => self.mint_link(req).await,
            (&Method::POST, governance::CREATE_INVITE_CODE_NSID) => {
                self.create_invite_code(req).await
            }
            (&Method::POST, governance::REDEEM_INVITE_CODE_NSID) => {
                self.redeem_invite_code(req).await
            }

            // Fork & Import status
            (&Method::GET, imports::GET_IMPORT_STATUS_NSID) => self.get_import_status(req).await,

            // Handover & Foster
            (&Method::POST, handover::HANDOVER_REPO_NSID) => self.handover_repo(req).await,
            (&Method::POST, handover::CANCEL_HANDOVER_NSID) => self.cancel_handover(req).await,
            (&Method::POST, handover::REPAIR_HANDOVER_NSID) => self.repair_handover(req).await,
            (&Method::POST, handover::ACK_HANDOVER_NSID) => self.ack_handover(req).await,
            (&Method::POST, handover::SEED_REPO_NSID) => self.foster_seed_repo(req).await,
            (&Method::POST, handover::FOSTER_UPLOAD_BLOB_NSID) => {
                self.foster_upload_blob(req).await
            }
            (&Method::POST, handover::REMINT_SHADOW_NSID) => self.foster_remint_shadow(req).await,

            _ => Err(CoreError::new(WireError::not_found(format!(
                "unknown XRPC method: {} /xrpc/{nsid}",
                req.method
            )))),
        }
    }

    async fn route_git_or_lfs(&self, req: &CoreRequest, auth: TransferAuth<'_>) -> CoreResponse {
        let route = match parse_git_lfs_route(&req.path) {
            Ok(Some(route)) => route,
            Ok(None) => return CoreResponse::wire_error(&WireError::not_found("route not found")),
            Err(err) => return CoreResponse::core_error(err),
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

        let has_caller_auth = match auth {
            TransferAuth::Http => req.has_authorization(),
            TransferAuth::InProcessSsh(actor) => actor.is_some(),
        };

        let target = match self.resolve_git_route_repo(seg1, seg2).await {
            Ok(t) => t,
            Err(err) => {
                // Anonymous requests to missing repos receive the same 401
                // Basic challenge as private repos so callers cannot probe
                // private-repo existence.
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
                    CoreResponse::core_error(err)
                };
            }
        };

        match route {
            GitLfsRoute::InfoRefs { .. } => self.handle_git_info_refs(req, target, auth).await,
            GitLfsRoute::UploadPack { .. } => self.handle_git_upload_pack(req, target, auth).await,
            GitLfsRoute::ReceivePack { .. } => {
                self.handle_git_receive_pack(req, target, auth).await
            }
            GitLfsRoute::UploadArchive { .. } => {
                self.handle_git_upload_archive(req, target, auth).await
            }
            GitLfsRoute::LfsBatch { .. } => self.handle_lfs_batch(req, target, auth).await,
            GitLfsRoute::LfsVerify { .. } => self.handle_lfs_verify(req, target, auth).await,
            GitLfsRoute::LfsObject { oid, .. } => {
                self.handle_lfs_object(req, target, &oid, auth).await
            }
        }
    }
}
