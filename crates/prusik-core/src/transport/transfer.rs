//! Unified Git Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`,
//! `git-upload-archive`, streaming receive-pack offload) and Git LFS Batch API
//! v1 HTTP transport (`batch`, `verify`, object `GET`/`HEAD`/`PUT`).

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, FetchNegotiation, MAX_PKT_DATA, MultiAckMode,
    PackBuildRequest, PackObjectReader, PktLine, RefStatus, SidebandChannel, UploadPackRequest,
    V2FetchResponseOpts, advertise_receive_pack, advertise_upload_pack_v1,
    advertise_upload_pack_v2, build_pack, format_ls_refs_response, format_object_info_response,
    format_receive_pack_report, format_v1_upload_pack_acks_only, format_v1_upload_pack_response,
    format_v2_error, format_v2_fetch_acks_only, format_v2_fetch_response, gunzip_bounded,
    ingest_pack, is_protocol_v2, pack_object_key, parse_pkt_lines, parse_receive_pack_request,
    parse_upload_pack_request, should_compact, truncate_utf8, write_band_chunks, write_flush,
    write_line_truncated,
};
use prusik_ports::{
    CommitRow, HeavyIngestRequest, HostedRepo, OffloadedReceivePackResult, PackLocation, PackMeta,
    PackState, PreparedPackSummary, PutOptions, ReceivePackCaps, RefSnapshot, RefUpdate,
};
use prusik_protocol::lfs::{
    BATCH_MEDIA_TYPE, BatchOperation, DEFAULT_MAX_OBJECT_BYTES, LfsError, LfsErrorBody, LfsOid,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams};
use prusik_types::{
    AccountDid, ObjectFormat, ObjectKind, Oid, PackLimits, RefName, RepoDid, WireError,
};
use serde::{Deserialize, Serialize};

use crate::access::transfer::{self, ResolvedGitTarget, TransferAuth, TransferAuthError};
use crate::domain::{compute, lfs, spaces};
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, CoreResult,
    apply_git_no_cache_headers, conditional_range_response, decode_path_segment, finalize_response,
};
use crate::store::commit::{self, RefsPushCommit};
use crate::{KnotService, RuntimeProfile};

const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_WASM_OFFLOAD_DECODE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TAG_PEEL_DEPTH: usize = 16;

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

/// Plan returned by [`prepare_streaming_receive_pack`] after authenticating the
/// pusher, resolving the target repository, and staging a consistent
/// [`prusik_ports::RepoGitSnapshot`] to [`prusik_ports::ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
    pub limits: PackLimits,
}

/// Bundled push artifacts passed into the single-exit receive-pack commit
/// pipeline.
struct PreparedPush {
    ref_updates: Vec<RefUpdate>,
    statuses: Vec<RefStatus>,
    pack: Option<PackMeta>,
    objects: Vec<PackLocation>,
    commits: Vec<CommitRow>,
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
        GitLfsRoute::InfoRefs { .. } => handle_git_info_refs(svc, req, target, auth).await,
        GitLfsRoute::UploadPack { .. } => handle_git_upload_pack(svc, req, target, auth).await,
        GitLfsRoute::ReceivePack { .. } => handle_git_receive_pack(svc, req, target, auth).await,
        GitLfsRoute::UploadArchive { .. } => {
            handle_git_upload_archive(svc, req, target, auth).await
        }
        GitLfsRoute::LfsBatch { .. } => handle_lfs_batch(svc, req, target, auth).await,
        GitLfsRoute::LfsVerify { .. } => handle_lfs_verify(svc, req, target, auth).await,
        GitLfsRoute::LfsObject { oid, .. } => handle_lfs_object(svc, req, target, &oid, auth).await,
    }
}

// Streaming receive-pack offload entrypoints.

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push permission, exports a consistent [`prusik_ports::RepoGitSnapshot`], and
/// stages it to [`prusik_ports::ObjectStore`] at
/// `staging/snapshots/<repo_did>/<tid>.json`.
///
/// Returns `Err(CoreResponse)` immediately on 401/403/404/405/400 without
/// waking compute or writing anything to object storage.
pub async fn prepare_streaming_receive_pack(
    svc: &KnotService,
    req: CoreRequest,
) -> Result<StreamingReceivePackPlan, CoreResponse> {
    let had_auth = req.has_authorization();
    let (target, _pusher) = match resolve_and_authorize_receive_pack_inner(svc, &req).await {
        Ok(v) => v,
        Err(resp) => return Err(finalize_response(resp, had_auth)),
    };

    let snapshot_key = match compute::stage_git_snapshot(svc, &target.repo.did).await {
        Ok(key) => key,
        Err(err) => {
            return Err(finalize_response(CoreResponse::wire_error(&err), had_auth));
        }
    };

    let limits = offload_pack_limits(svc);

    Ok(StreamingReceivePackPlan {
        repo_did: target.repo.did,
        object_format: target.repo.object_format,
        snapshot_key,
        limits,
    })
}

/// Re-verifies push authorization and storage quota for an offloaded streaming
/// `git-receive-pack` result, commits `PushCommitTx` atomically into
/// authoritative `svc.meta` (plus ATProto `#commit`, `pushEvent`,
/// outbox/Firehose, and storage usage accounting), and returns the standard
/// `application/x-git-receive-pack-result` [`CoreResponse`].
pub async fn commit_streaming_receive_pack(
    svc: &KnotService,
    req: CoreRequest,
    result: OffloadedReceivePackResult,
) -> CoreResponse {
    let had_auth = req.has_authorization();
    let resp = commit_streaming_receive_pack_inner(svc, &req, result).await;

    finalize_response(resp, had_auth)
}

// Git Smart HTTP handlers & helpers.

fn make_active_pack_meta(
    svc: &KnotService,
    pack_id: String,
    byte_size: u64,
    object_count: u64,
    inline_bytes: Option<Bytes>,
) -> PackMeta {
    PackMeta {
        pack_id,
        level: 0,
        byte_size,
        object_count,
        inline_bytes,
        state: PackState::Active,
        created_at_secs: svc.clock.now_unix_seconds(),
    }
}

fn receive_pack_report_response(
    unpack_result: Result<(), &str>,
    statuses: &[RefStatus],
    caps: &ReceivePackCaps,
) -> CoreResponse {
    let report = format_receive_pack_report(unpack_result, statuses, caps, &[]);
    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-receive-pack-result",
        report,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

fn mark_ok_statuses_ng(statuses: Vec<RefStatus>, reason: &str) -> Vec<RefStatus> {
    statuses
        .into_iter()
        .map(|s| {
            if s.error.is_none() {
                RefStatus::ng(s.ref_name, reason)
            } else {
                s
            }
        })
        .collect()
}

fn canonical_remote_pack_cleanup(
    repo_did: &RepoDid,
    summary: &PreparedPackSummary,
) -> Option<(String, String)> {
    let canonical = pack_object_key(repo_did, &summary.pack_id);
    summary
        .pack_key
        .as_deref()
        .filter(|k| *k == canonical)
        .map(|_| (summary.pack_id.clone(), canonical))
}

fn decode_git_request_body(req: &CoreRequest, limit: usize) -> CoreResult<Bytes> {
    let is_gzip = req
        .header_str(&header::CONTENT_ENCODING)
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));
    if is_gzip {
        Ok(Bytes::from(gunzip_bounded(&req.body, limit)?))
    } else if req.body.len() > limit {
        Err(WireError::request_too_large(format!(
            "request body exceeds {limit} byte limit"
        )))
    } else {
        Ok(req.body.clone())
    }
}

fn parse_tag_target_oid(bytes: &[u8], format: ObjectFormat) -> Option<Oid> {
    let rest = bytes.strip_prefix(b"object ")?;
    let newline = rest.iter().position(|&b| b == b'\n')?;
    let hex = std::str::from_utf8(&rest[..newline]).ok()?;
    let oid = Oid::from_hex(hex).ok()?;
    (oid.format() == format).then_some(oid)
}

fn check_receive_pack_preconditions(
    caps: &ReceivePackCaps,
    statuses: Vec<RefStatus>,
    valid_updates_empty: bool,
    had_rejected_command: bool,
    unpack_error: Option<&str>,
) -> Result<Vec<RefStatus>, CoreResponse> {
    if let Some(err_msg) = unpack_error {
        let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
        return Err(receive_pack_report_response(
            Err(err_msg),
            &fail_statuses,
            caps,
        ));
    }

    if caps.atomic && had_rejected_command {
        let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
        return Err(receive_pack_report_response(Ok(()), &atomic_statuses, caps));
    }

    if valid_updates_empty {
        return Err(receive_pack_report_response(Ok(()), &statuses, caps));
    }

    Ok(statuses)
}

fn offload_pack_limits(svc: &KnotService) -> PackLimits {
    if svc.config.runtime_profile == RuntimeProfile::Wasm {
        PackLimits::native_default()
    } else {
        svc.config.pack_limits
    }
}

fn receive_pack_decode_limit_bytes(svc: &KnotService) -> u64 {
    if svc.config.compute_offload.is_some() {
        if svc.config.runtime_profile == RuntimeProfile::Wasm {
            MAX_WASM_OFFLOAD_DECODE_BYTES
        } else {
            offload_pack_limits(svc).max_pack_bytes
        }
    } else {
        svc.config.pack_limits.max_pack_bytes
    }
}

async fn verify_required_targets_exist(
    svc: &KnotService,
    repo_did: &RepoDid,
    required_targets: &[Oid],
    statuses: Vec<RefStatus>,
    caps: &ReceivePackCaps,
) -> Result<Vec<RefStatus>, CoreResponse> {
    if required_targets.is_empty() {
        return Ok(statuses);
    }
    let all_present = match svc.meta.lookup_objects(repo_did, required_targets, 0).await {
        Ok(found) => {
            let present: HashSet<Oid> = found.into_iter().map(|loc| loc.oid).collect();
            required_targets.iter().all(|oid| present.contains(oid))
        }
        Err(_) => false,
    };
    if all_present {
        Ok(statuses)
    } else {
        let fail_statuses: Vec<RefStatus> = statuses
            .into_iter()
            .map(|s| RefStatus::ng(s.ref_name, "missing target object"))
            .collect();
        Err(receive_pack_report_response(
            Err("missing object"),
            &fail_statuses,
            caps,
        ))
    }
}

async fn peel_public_tags(reader: &PackObjectReader, refs: &RefSnapshot) -> BTreeMap<RefName, Oid> {
    let tag_refs: Vec<(RefName, Oid)> = refs
        .refs
        .iter()
        .filter(|(name, _)| name.is_tag())
        .map(|(name, &oid)| (name.clone(), oid))
        .collect();
    if tag_refs.is_empty() {
        return BTreeMap::new();
    }

    let initial_oids: Vec<Oid> = tag_refs.iter().map(|(_, oid)| *oid).collect();
    let Ok(initial_headers) = reader.headers(&initial_oids).await else {
        return BTreeMap::new();
    };
    let mut active: Vec<(RefName, Oid)> = tag_refs
        .into_iter()
        .filter(|(_, oid)| {
            initial_headers
                .get(oid)
                .is_some_and(|&(kind, _)| kind == ObjectKind::Tag)
        })
        .collect();

    let mut peeled = BTreeMap::new();
    for _ in 0..MAX_TAG_PEEL_DEPTH {
        if active.is_empty() {
            break;
        }
        let tag_oids: Vec<Oid> = active.iter().map(|(_, oid)| *oid).collect();
        let Ok(objs) = reader.read_batch(&tag_oids).await else {
            break;
        };

        let mut stepped = Vec::with_capacity(active.len());
        for (name, cur_oid) in active {
            if let Some((ObjectKind::Tag, bytes)) = objs.get(&cur_oid)
                && let Some(target) = parse_tag_target_oid(bytes, reader.format())
            {
                stepped.push((name, target));
            }
        }
        if stepped.is_empty() {
            break;
        }

        let target_oids: Vec<Oid> = stepped.iter().map(|(_, oid)| *oid).collect();
        let Ok(target_headers) = reader.headers(&target_oids).await else {
            break;
        };

        let mut next_active = Vec::new();
        for (name, target) in stepped {
            match target_headers.get(&target) {
                Some(&(ObjectKind::Tag, _)) => next_active.push((name, target)),
                Some(_) => {
                    peeled.insert(name, target);
                }
                None => {}
            }
        }
        active = next_active;
    }
    peeled
}

async fn find_common_haves(reader: &PackObjectReader, haves: &[Oid]) -> Vec<Oid> {
    if haves.is_empty() {
        return Vec::new();
    }
    let locs = match reader.lookup_locations(haves).await {
        Ok(locs) => locs,
        Err(err) => {
            tracing::warn!(
                repo = %reader.repo(),
                error = %err,
                "failed to look up common haves during upload-pack negotiation"
            );
            return Vec::new();
        }
    };
    haves
        .iter()
        .zip(locs)
        .filter_map(|(&oid, loc)| loc.map(|_| oid))
        .collect()
}

async fn resolve_and_authorize_receive_pack_inner(
    svc: &KnotService,
    req: &CoreRequest,
) -> Result<(ResolvedGitTarget, AccountDid), CoreResponse> {
    let (seg1, seg2) = match parse_git_lfs_route(&req.path) {
        Ok(Some(GitLfsRoute::ReceivePack { seg1, seg2 })) => (seg1, seg2),
        Ok(_) => {
            return Err(CoreResponse::wire_error(&WireError::not_found(
                "route not found",
            )));
        }
        Err(err) => return Err(CoreResponse::wire_error(&err)),
    };
    if req.method != Method::POST {
        return Err(CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED));
    }

    let target = match transfer::resolve_git_route_repo(svc, &seg1, seg2.as_deref()).await {
        Ok(t) => t,
        Err(err) => {
            if !req.has_authorization() {
                return Err(CoreResponse::git_unauthorized("authentication required"));
            }

            return Err(CoreResponse::wire_error(&err));
        }
    };
    let pusher =
        authorize_write(svc, req, &target, TransferSurface::Git, TransferAuth::Http).await?;

    Ok((target, pusher))
}

async fn cleanup_uncommitted_pack_best_effort(
    svc: &KnotService,
    repo_did: &RepoDid,
    pack_id_and_key: Option<(String, String)>,
) {
    let Some((pack_id, key)) = pack_id_and_key else {
        return;
    };
    match svc.meta.list_pack_headers(repo_did).await {
        Ok(packs) => {
            if !packs.iter().any(|p| p.pack_id == pack_id) {
                compute::delete_staged_objects_best_effort(svc, repo_did, &[key]).await;
            }
        }
        Err(err) => {
            tracing::warn!(
                repo = %repo_did,
                pack_id = %pack_id,
                error = %err,
                "failed to check committed pack headers before cleaning up uncommitted pack"
            );
        }
    }
}

/// Executes `f`, cleaning up any uncommitted remote pack object on any
/// `Err(CoreResponse)` exit in one single place.
async fn run_with_pack_cleanup<F, Fut>(
    svc: &KnotService,
    repo_did: &RepoDid,
    remote_pack_cleanup: Option<(String, String)>,
    f: F,
) -> CoreResponse
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<CoreResponse, CoreResponse>>,
{
    match f().await {
        Ok(resp) => resp,
        Err(resp) => {
            cleanup_uncommitted_pack_best_effort(svc, repo_did, remote_pack_cleanup).await;
            resp
        }
    }
}

async fn prepare_offloaded_pack_for_commit(
    svc: &KnotService,
    repo: &HostedRepo,
    summary: PreparedPackSummary,
    already_checked_bytes: u64,
) -> Result<(PackMeta, Vec<PackLocation>, Vec<CommitRow>), CoreResponse> {
    if summary.byte_size > already_checked_bytes
        && let Err(err) = svc.enforce_storage_quota(repo, summary.byte_size).await
    {
        return Err(CoreResponse::wire_error(&err));
    }
    let meta = make_active_pack_meta(
        svc,
        summary.pack_id,
        summary.byte_size,
        summary.object_count,
        None,
    );
    Ok((meta, summary.objects, summary.commits))
}

async fn commit_streaming_receive_pack_inner(
    svc: &KnotService,
    req: &CoreRequest,
    result: OffloadedReceivePackResult,
) -> CoreResponse {
    let (target, pusher) = match resolve_and_authorize_receive_pack_inner(svc, req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let remote_pack_cleanup = result
        .pack
        .as_ref()
        .and_then(|summary| canonical_remote_pack_cleanup(&target.repo.did, summary));

    run_with_pack_cleanup(svc, &target.repo.did, remote_pack_cleanup, || async {
        let caps = &result.caps;
        let mut statuses = Vec::with_capacity(
            result
                .rejected_commands
                .len()
                .saturating_add(result.ref_updates.len()),
        );
        for rej in &result.rejected_commands {
            statuses.push(RefStatus::ng(&rej.raw_ref, &rej.reason));
        }
        let mut required_targets = Vec::new();
        for upd in &result.ref_updates {
            if let Some(new_oid) = upd.transition.new_oid() {
                required_targets.push(new_oid);
            }
            statuses.push(RefStatus::ok(upd.name.as_str()));
        }
        let had_rejected_command = !result.rejected_commands.is_empty();

        let mut statuses = check_receive_pack_preconditions(
            caps,
            statuses,
            result.ref_updates.is_empty(),
            had_rejected_command,
            result.unpack_error.as_deref(),
        )?;

        let (pack, objects, commits) = if let Some(summary) = result.pack {
            let (meta, objects, commits) =
                prepare_offloaded_pack_for_commit(svc, &target.repo, summary, 0).await?;
            (Some(meta), objects, commits)
        } else {
            statuses = verify_required_targets_exist(
                svc,
                &target.repo.did,
                &required_targets,
                statuses,
                caps,
            )
            .await?;
            (None, Vec::new(), Vec::new())
        };

        let push = PreparedPush {
            ref_updates: result.ref_updates,
            statuses,
            pack,
            objects,
            commits,
        };
        finish_receive_pack_commit(svc, &target, &pusher, caps, &result.push_options, push).await
    })
    .await
}

async fn finish_receive_pack_commit(
    svc: &KnotService,
    target: &ResolvedGitTarget,
    pusher: &AccountDid,
    caps: &ReceivePackCaps,
    push_options: &[String],
    push: PreparedPush,
) -> Result<CoreResponse, CoreResponse> {
    let current_refs = svc
        .meta
        .list_refs(&target.repo.did)
        .await
        .map_err(|err| CoreResponse::wire_error(&WireError::from(err)))?;
    let next_refs = compute::apply_ref_updates_preview(&current_refs, &push.ref_updates);

    if let Err(err) = spaces::commit_refs_push_and_notify(
        svc,
        &target.repo.did,
        target.repo.visibility,
        RefsPushCommit {
            next_refs,
            ref_updates: push.ref_updates.clone(),
            new_default_branch: None,
            pack: push.pack,
            objects: push.objects,
            commits: push.commits,
        },
    )
    .await
    {
        if err.status() == StatusCode::CONFLICT {
            let fail_statuses = mark_ok_statuses_ng(push.statuses, err.message());
            return Err(receive_pack_report_response(Ok(()), &fail_statuses, caps));
        }

        return Err(CoreResponse::wire_error(&err));
    }

    // Sync owner storage accounting and schedule LSM compaction when L0
    // thresholds are met.
    svc.sync_repo_storage_bytes(&target.repo.did).await;
    match svc.meta.list_pack_headers(&target.repo.did).await {
        Ok(packs) if should_compact(&packs, &svc.config.compaction_policy) => {
            if let Err(err) = svc.meta.schedule_compaction(&target.repo.did, 300).await {
                tracing::warn!(
                    repo = %target.repo.did,
                    error = %err,
                    "failed to schedule pack compaction after push"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %target.repo.did,
                error = %err,
                "failed to inspect pack headers for compaction scheduling after push"
            );
        }
    }

    // Public repos ONLY: emit signed `org.tangled.git.pushEvent`.
    commit::emit_push_event_best_effort(
        svc,
        &target.repo.did,
        target.repo.visibility,
        pusher,
        &push.ref_updates,
        push_options,
    )
    .await;

    Ok(receive_pack_report_response(Ok(()), &push.statuses, caps))
}

/// `GET /{did}[/{name}]/info/refs?service=git-upload-pack|git-receive-pack`
async fn handle_git_info_refs(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let Some(service) = req.query_param("service") else {
        return CoreResponse::wire_error(&WireError::invalid_request(
            "missing service query parameter",
        ));
    };

    let (content_type, body) = match service.as_str() {
        "git-upload-pack" => {
            if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
                return resp;
            }
            let git_proto = req.header_str(&HeaderName::from_static("git-protocol"));
            let bytes = if is_protocol_v2(git_proto) {
                advertise_upload_pack_v2(target.repo.object_format, None)
            } else {
                let refs = match svc.meta.list_refs(&target.repo.did).await {
                    Ok(r) => r,
                    Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                };
                let reader = svc.pack_reader(&target.repo);
                let peeled = peel_public_tags(&reader, &refs).await;
                advertise_upload_pack_v1(target.repo.object_format, &refs, &peeled, None)
            };
            ("application/x-git-upload-pack-advertisement", bytes)
        }
        "git-receive-pack" => {
            if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Git, auth).await
            {
                return resp;
            }
            let refs = match svc.meta.list_refs(&target.repo.did).await {
                Ok(r) => r,
                Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
            };
            let bytes = advertise_receive_pack(target.repo.object_format, &refs, None);
            ("application/x-git-receive-pack-advertisement", bytes)
        }
        _ => {
            return CoreResponse::wire_error(&WireError::invalid_request(format!(
                "unsupported git service: {service}"
            )));
        }
    };

    let mut resp = CoreResponse::bytes(StatusCode::OK, content_type, body);
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

/// `POST /{did}[/{name}]/git-upload-pack`
async fn handle_git_upload_pack(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
        return resp;
    }
    let body = match decode_git_request_body(req, MAX_UPLOAD_PACK_REQUEST_BYTES) {
        Ok(b) => b,
        Err(err) => return CoreResponse::wire_error(&err),
    };
    let parsed = match parse_upload_pack_request(&body, target.repo.object_format) {
        Ok(p) => p,
        Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
    };

    let reader = svc.pack_reader(&target.repo);
    let reply = match parsed {
        UploadPackRequest::V2LsRefs(ls_req) => {
            let refs = match svc.meta.list_refs(&target.repo.did).await {
                Ok(r) => r,
                Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
            };
            let peeled = if ls_req.peel {
                peel_public_tags(&reader, &refs).await
            } else {
                BTreeMap::new()
            };
            format_ls_refs_response(&ls_req, &refs, &peeled)
        }
        UploadPackRequest::V2ObjectInfo(info_req) => {
            let headers = match reader.headers(&info_req.oids).await {
                Ok(h) => h,
                Err(err) => {
                    tracing::warn!(
                        repo = %target.repo.did,
                        error = %err,
                        "failed to read object headers for v2 object-info"
                    );
                    return CoreResponse::wire_error(&WireError::from(err));
                }
            };
            let entries: Vec<_> = info_req
                .oids
                .iter()
                .filter_map(|oid| headers.get(oid).map(|&(kind, size)| (*oid, kind, size)))
                .collect();
            format_object_info_response(&info_req, &entries)
        }
        UploadPackRequest::V2Fetch(fetch_req) => {
            let common = find_common_haves(&reader, &fetch_req.haves).await;
            let send_acks_only = match fetch_req.negotiation {
                FetchNegotiation::Done => false,
                FetchNegotiation::WaitForDone => true,
                FetchNegotiation::Continue => common.is_empty(),
            };
            if send_acks_only {
                format_v2_fetch_acks_only(&common, fetch_req.sideband_all)
            } else {
                let build_req = PackBuildRequest {
                    wants: fetch_req.wants,
                    haves: fetch_req.haves,
                    filter: fetch_req.filter,
                    shallow: fetch_req.shallow,
                    deepen: fetch_req.deepen,
                };
                match build_pack(&reader, &build_req).await {
                    Ok(built) => format_v2_fetch_response(
                        &V2FetchResponseOpts {
                            emit_acks_ready: fetch_req.negotiation != FetchNegotiation::Done,
                            common_haves: &common,
                            shallow: &built.shallow,
                            unshallow: &built.unshallow,
                            sideband_all: fetch_req.sideband_all,
                            no_progress: fetch_req.no_progress,
                            progress_messages: &[],
                        },
                        &built.pack_bytes,
                    ),
                    Err(err) => format_v2_error(&err.to_string()),
                }
            }
        }
        UploadPackRequest::V1(v1_req) => {
            let common = find_common_haves(&reader, &v1_req.haves).await;
            let send_pack = v1_req.done
                || (v1_req.caps.multi_ack == MultiAckMode::Detailed
                    && v1_req.caps.no_done
                    && !common.is_empty());
            if !send_pack {
                format_v1_upload_pack_acks_only(&v1_req.caps, &common, false, &[], &[])
            } else {
                let build_req = PackBuildRequest {
                    wants: v1_req.wants,
                    haves: v1_req.haves,
                    filter: v1_req.filter,
                    shallow: v1_req.shallow,
                    deepen: v1_req.deepen,
                };
                match build_pack(&reader, &build_req).await {
                    Ok(built) => format_v1_upload_pack_response(
                        &v1_req.caps,
                        &common,
                        v1_req.done,
                        &built.shallow,
                        &built.unshallow,
                        &built.pack_bytes,
                    ),
                    Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                }
            }
        }
    };

    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-pack-result",
        reply,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

/// `POST /{did}[/{name}]/git-receive-pack`
async fn handle_git_receive_pack(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let pusher = match authorize_write(svc, req, &target, TransferSurface::Git, auth).await {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let decode_limit_u64 = receive_pack_decode_limit_bytes(svc);
    let decode_limit = usize::try_from(decode_limit_u64).unwrap_or(usize::MAX);
    let body = match decode_git_request_body(req, decode_limit) {
        Ok(b) => b,
        Err(err) => return CoreResponse::wire_error(&err),
    };
    let parsed = match parse_receive_pack_request(&body, target.repo.object_format) {
        Ok(p) => p,
        Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
    };

    let classified = compute::classify_receive_commands(&parsed.commands);
    let valid_updates = classified.ref_updates;
    let required_targets = classified.required_targets;
    let mut statuses = match check_receive_pack_preconditions(
        &parsed.caps,
        classified.statuses,
        valid_updates.is_empty(),
        classified.had_rejected_command,
        None,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    if !parsed.pack.is_empty()
        && let Err(err) = svc
            .enforce_storage_quota(&target.repo, parsed.pack.len() as u64)
            .await
    {
        return CoreResponse::wire_error(&err);
    }

    let pack_id = svc.next_tid().to_string();
    let reader = svc.pack_reader(&target.repo);
    let should_offload = !parsed.pack.is_empty()
        && (parsed.pack.len() as u64) > svc.config.compute_offload_threshold_bytes
        && svc.config.compute_offload.is_some();

    if should_offload && let Some(offload) = &svc.config.compute_offload {
        let snapshot_key = match compute::stage_git_snapshot(svc, &target.repo.did).await {
            Ok(key) => key,
            Err(err) => return CoreResponse::wire_error(&err),
        };
        let staging_key = format!("staging/packs/{}/{pack_id}.pack", target.repo.did);
        if let Err(err) = svc
            .objects
            .put(
                &staging_key,
                Bytes::copy_from_slice(parsed.pack),
                PutOptions::default(),
            )
            .await
        {
            compute::delete_staged_objects_best_effort(svc, &target.repo.did, &[snapshot_key])
                .await;
            let fail_statuses: Vec<RefStatus> = statuses
                .into_iter()
                .map(|s| RefStatus::ng(s.ref_name, format!("pack staging failed: {err}")))
                .collect();
            return receive_pack_report_response(
                Err("pack storage error"),
                &fail_statuses,
                &parsed.caps,
            );
        }

        let offload_req = HeavyIngestRequest {
            repo_did: target.repo.did.clone(),
            object_format: target.repo.object_format,
            staging_key: Some(staging_key.clone()),
            ref_commands: valid_updates.clone(),
            limits: offload_pack_limits(svc),
            snapshot_key: Some(snapshot_key.clone()),
        };
        let ingest_res = offload.ingest_heavy_pack(offload_req).await;
        compute::delete_staged_objects_best_effort(
            svc,
            &target.repo.did,
            &[staging_key, snapshot_key],
        )
        .await;

        let summary = match ingest_res {
            Ok(summary) => summary,
            Err(err) => {
                let msg = err.to_string();
                let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                return receive_pack_report_response(Err(&msg), &fail_statuses, &parsed.caps);
            }
        };
        let remote_cleanup = canonical_remote_pack_cleanup(&target.repo.did, &summary);
        return run_with_pack_cleanup(svc, &target.repo.did, remote_cleanup, || async {
            let (meta, objects, commits) = prepare_offloaded_pack_for_commit(
                svc,
                &target.repo,
                summary,
                parsed.pack.len() as u64,
            )
            .await?;
            let push = PreparedPush {
                ref_updates: valid_updates,
                statuses,
                pack: Some(meta),
                objects,
                commits,
            };
            finish_receive_pack_commit(
                svc,
                &target,
                &pusher,
                &parsed.caps,
                &parsed.push_options,
                push,
            )
            .await
        })
        .await;
    }

    let (pack, objects, commits, remote_pack_key) = if !parsed.pack.is_empty() {
        match ingest_pack(
            parsed.pack,
            &pack_id,
            target.repo.object_format,
            svc.config.pack_limits,
            Some(&reader),
            &required_targets,
        )
        .await
        {
            Ok(ingested) => {
                let byte_size = ingested.pack_bytes.len() as u64;
                if byte_size > parsed.pack.len() as u64
                    && let Err(err) = svc.enforce_storage_quota(&target.repo, byte_size).await
                {
                    return CoreResponse::wire_error(&err);
                }
                let (inline_bytes, remote_key) = if byte_size <= DEFAULT_INLINE_PACK_THRESHOLD_BYTES
                {
                    (Some(ingested.pack_bytes), None)
                } else {
                    let key = pack_object_key(&target.repo.did, &pack_id);
                    if let Err(err) = svc
                        .objects
                        .put(&key, ingested.pack_bytes, PutOptions::default())
                        .await
                    {
                        let fail_statuses: Vec<RefStatus> = statuses
                            .into_iter()
                            .map(|s| {
                                RefStatus::ng(s.ref_name, format!("pack upload failed: {err}"))
                            })
                            .collect();
                        return receive_pack_report_response(
                            Err("pack storage error"),
                            &fail_statuses,
                            &parsed.caps,
                        );
                    }
                    (None, Some((pack_id.clone(), key)))
                };
                let meta = make_active_pack_meta(
                    svc,
                    pack_id,
                    byte_size,
                    ingested.object_count,
                    inline_bytes,
                );
                (Some(meta), ingested.objects, ingested.commits, remote_key)
            }
            Err(err) => {
                let msg = err.to_string();
                let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                return receive_pack_report_response(Err(&msg), &fail_statuses, &parsed.caps);
            }
        }
    } else {
        statuses = match verify_required_targets_exist(
            svc,
            &target.repo.did,
            &required_targets,
            statuses,
            &parsed.caps,
        )
        .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        (None, Vec::new(), Vec::new(), None)
    };

    let push = PreparedPush {
        ref_updates: valid_updates,
        statuses,
        pack,
        objects,
        commits,
    };
    run_with_pack_cleanup(svc, &target.repo.did, remote_pack_key, || async {
        finish_receive_pack_commit(
            svc,
            &target,
            &pusher,
            &parsed.caps,
            &parsed.push_options,
            push,
        )
        .await
    })
    .await
}

/// `POST /{did}[/{name}]/git-upload-archive`
async fn handle_git_upload_archive(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
        return resp;
    }

    let mut format = ArchiveFormat::Tar;
    let mut prefix = format!("{}-archive", target.repo.name);
    let mut treeish: Option<String> = None;

    for frame in parse_pkt_lines(&req.body, Some(1)) {
        let Ok((pkt, _)) = frame else {
            return archive_nack("malformed pkt-line");
        };
        match pkt {
            PktLine::Data(payload) => {
                let Ok(line) = std::str::from_utf8(payload) else {
                    return archive_nack("non-UTF-8 argument");
                };
                let line = line.strip_suffix('\n').unwrap_or(line);
                let Some(arg) = line.strip_prefix("argument ") else {
                    continue;
                };
                if let Some(fmt) = arg.strip_prefix("--format=") {
                    match ArchiveFormat::parse_git(fmt) {
                        Ok(f) => format = f,
                        Err(err) => return archive_nack(&err.to_string()),
                    }
                } else if let Some(pfx) = arg.strip_prefix("--prefix=") {
                    let cleaned = pfx.trim_matches('/');
                    if !cleaned.is_empty() {
                        prefix = cleaned.to_owned();
                    }
                } else if !arg.starts_with('-') && treeish.is_none() {
                    treeish = Some(arg.to_owned());
                }
            }
            PktLine::Flush => break,
            PktLine::Delim | PktLine::ResponseEnd => {}
        }
    }

    let Some(refspec) = treeish else {
        return archive_nack("missing tree-ish argument");
    };

    let engine = svc.read_engine(&target.repo);
    let archive = match engine
        .get_archive(GetArchiveParams {
            refspec,
            prefix,
            format,
            max_archive_bytes: None,
        })
        .await
    {
        Ok(a) => a,
        Err(err) => return archive_nack(&err.to_string()),
    };

    let mut out = Vec::new();
    write_line_truncated(&mut out, "ACK");
    write_flush(&mut out);
    write_band_chunks(&mut out, SidebandChannel::Data, &archive.bytes);
    write_flush(&mut out);

    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-archive-result",
        out,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

fn archive_nack(reason: &str) -> CoreResponse {
    let mut out = Vec::new();
    let clean =
        truncate_utf8(reason, MAX_PKT_DATA - "NACK \n".len()).replace(['\r', '\n', '\0'], " ");
    write_line_truncated(&mut out, &format!("NACK {clean}"));
    write_flush(&mut out);
    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-archive-result",
        out,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

// Git LFS HTTP handlers.

/// Parses a required `Content-Length` header value as a `u64`, rejecting
/// conflicting duplicates.
fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let n = value.to_str().ok()?.trim().parse::<u64>().ok()?;
        match parsed {
            None => parsed = Some(n),
            Some(prev) if prev == n => {}
            Some(_) => return None,
        }
    }
    parsed
}

/// `POST /{did}[/{name}]/info/lfs/objects/batch`
async fn handle_lfs_batch(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let batch_req = match lfs::parse_batch_request(&req.body) {
        Ok(r) => r,
        Err(err) => return CoreResponse::lfs_error(&err),
    };

    let actor = match batch_req.operation {
        BatchOperation::Upload => {
            match authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await {
                Ok(actor) => Some(actor),
                Err(resp) => return resp,
            }
        }
        BatchOperation::Download => {
            match authorize_read(svc, req, &target, TransferSurface::Lfs, auth).await {
                Ok(actor) => actor,
                Err(resp) => return resp,
            }
        }
    };

    match lfs::process_batch(svc, &target, actor.as_ref(), batch_req).await {
        Ok(batch_resp) => match serde_json::to_vec(&batch_resp) {
            Ok(bytes) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, bytes),
            Err(err) => CoreResponse::wire_error(&WireError::internal(err.to_string())),
        },
        Err(err) => CoreResponse::lfs_error(&err),
    }
}

/// `POST /{did}[/{name}]/info/lfs/objects/verify`
async fn handle_lfs_verify(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let verify_req = if matches!(auth, TransferAuth::Http)
        && let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
        && lfs::is_lfs_verify_auth_header(auth_hdr)
    {
        let token = match lfs::verify_lfs_capability_token(svc, auth_hdr, &target.repo.did) {
            Ok(token) => token,
            Err(msg) => return CoreResponse::lfs_unauthorized(msg),
        };
        let verify_req = match lfs::parse_verify_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        };
        if !token.matches(&verify_req.oid, verify_req.size) {
            return CoreResponse::lfs_unauthorized(
                "LFS verify token does not match requested object",
            );
        }
        verify_req
    } else {
        if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await {
            return resp;
        }
        match lfs::parse_verify_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        }
    };

    match lfs::complete_verify(svc, &target.repo, verify_req).await {
        Ok(()) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, Bytes::from_static(b"{}")),
        Err(err) => CoreResponse::lfs_error(&err),
    }
}

/// `GET` / `HEAD` / `PUT /{did}[/{name}]/info/lfs/objects/{oid}`
async fn handle_lfs_object(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    oid_raw: &str,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    match req.method {
        Method::GET | Method::HEAD => {
            if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Lfs, auth).await {
                return resp;
            }
            handle_lfs_get_or_head(svc, req, &target, oid_raw).await
        }
        Method::PUT => {
            if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Lfs, auth).await
            {
                return resp;
            }
            handle_lfs_put(svc, req, &target, oid_raw)
                .await
                .unwrap_or_else(|err| CoreResponse::lfs_error(&err))
        }
        _ => CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn handle_lfs_get_or_head(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    oid_raw: &str,
) -> CoreResponse {
    let Ok(oid) = LfsOid::new(oid_raw) else {
        return CoreResponse::lfs_error(&LfsError::NotFound);
    };
    let head = match lfs::resolve_object_download(svc, &target.repo, &oid).await {
        Ok(head) => head,
        Err(err) => return CoreResponse::lfs_error(&err),
    };

    let etag = oid.etag();
    let key = head.key;
    conditional_range_response(
        req,
        ConditionalRangeSpec {
            content_type: "application/octet-stream",
            etag: &etag,
            cache_control: lfs::lfs_cache_control(target.repo.visibility),
            total_size: head.size,
            last_modified_secs: head.last_modified_secs,
            emit_last_modified: false,
            content_disposition: None,
            link: None,
            is_head: req.method == Method::HEAD,
        },
        |range| match range {
            Some(r) => CoreBody::ObjectRange {
                key,
                offset: Some(r.start),
                length: Some(r.end - r.start),
            },
            None => CoreBody::ObjectRange {
                key,
                offset: None,
                length: None,
            },
        },
    )
}

async fn handle_lfs_put(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    oid_raw: &str,
) -> Result<CoreResponse, LfsError> {
    let oid = LfsOid::new(oid_raw).map_err(|_| LfsError::NotFound)?;
    let declared = parse_content_length(&req.headers).ok_or(LfsError::LengthRequired)?;
    if declared > DEFAULT_MAX_OBJECT_BYTES {
        return Err(LfsError::SizeLimitExceeded {
            declared,
            limit: DEFAULT_MAX_OBJECT_BYTES,
        });
    }

    let received = req.body.len() as u64;
    if received != declared {
        return Err(LfsError::SizeMismatch { declared, received });
    }

    lfs::put_object(svc, &target.repo, &oid, req.body.clone()).await?;
    Ok(CoreResponse::empty(StatusCode::OK))
}

#[cfg(test)]
mod archive_nack_tests {
    use super::*;

    #[test]
    fn archive_nack_truncates_oversized_utf8_reason_instead_of_emitting_empty_flush() {
        let huge_reason = "🦀".repeat(25_000);
        let resp = archive_nack(&huge_reason);
        assert_eq!(resp.status, StatusCode::OK);
        let frames: Vec<PktLine<'_>> =
            parse_pkt_lines(resp.body.as_bytes().expect("NACK body is bytes"), None)
                .map(|r| r.expect("valid archive NACK pkt-line").0)
                .collect();
        assert_eq!(frames.len(), 2);
        let PktLine::Data(payload) = frames[0] else {
            panic!("expected NACK data pkt-line before flush");
        };
        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).expect("valid UTF-8 NACK line");
        assert!(text.starts_with("NACK 🦀"));
        assert!(text.ends_with('\n'));
        assert_eq!(frames[1], PktLine::Flush);
    }
}
