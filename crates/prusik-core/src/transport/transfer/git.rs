//! Git Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`,
//! `git-upload-archive`) and streaming receive-pack offload handlers.

use std::collections::HashSet;
use std::future::Future;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, FetchFilter, FetchNegotiation, MAX_PKT_DATA, MultiAckMode,
    PktLine, RefStatus, SideBandMode, SidebandChannel, UploadPackRequest, advertise_receive_pack,
    advertise_upload_pack_v1, advertise_upload_pack_v2, format_receive_pack_report, gunzip_bounded,
    ingest_pack, is_protocol_v2, pack_object_key, parse_pkt_lines, parse_receive_pack_request,
    parse_upload_pack_request, should_compact, truncate_utf8, write_band_chunks, write_flush,
    write_line_truncated,
};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, HostedRepo, OffloadedReceivePackResult, PackIndex,
    PackMeta, PackState, PreparedPackSummary, PushPack, PutOptions, ReceivePackCaps, RefUpdate,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams};
use prusik_types::{AccountDid, ObjectFormat, Oid, RepoDid, WireError};
use serde::{Deserialize, Serialize};

use super::{
    GitInfoRefsService, GitLfsRoute, TransferSurface, authorize_read, authorize_write,
    parse_git_lfs_route,
};
use crate::KnotService;
use crate::access::transfer::{self, ResolvedGitTarget, TransferAuth};
use crate::domain::{compute, spaces};
use crate::http_types::{
    ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, CoreResult, GitPackStreamFraming,
    GitPackStreamSpec, apply_git_no_cache_headers, finalize_response,
};
use crate::store::commit::{self, RefsPushCommit};

const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Plan returned by [`prepare_streaming_receive_pack`] after authenticating the
/// pusher, resolving the target repository, and staging a consistent
/// [`prusik_ports::RepoGitSnapshot`] to [`prusik_ports::ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
}

/// Pack payload source entering the unified receive-pack commit pipeline.
enum ReceivePackSource {
    Offloaded(PreparedPackSummary),
    Local {
        pack: PushPack,
        remote_pack_cleanup: Option<(String, String)>,
    },
    NoPack {
        required_targets: Vec<Oid>,
    },
}

/// Precondition enforcement state for [`commit_receive_pack_push`].
enum ReceivePackPreconditions {
    AlreadyChecked,
    Pending {
        had_rejected_command: bool,
        unpack_error: Option<String>,
    },
}

/// Validated receive-pack command state ready for precondition enforcement and
/// atomic metadata commit.
struct ReceivePackCommitInput {
    ref_updates: Vec<RefUpdate>,
    statuses: Vec<RefStatus>,
    preconditions: ReceivePackPreconditions,
    source: ReceivePackSource,
}

/// Bundled push artifacts passed into the single-exit receive-pack commit
/// pipeline.
struct PreparedPush {
    ref_updates: Vec<RefUpdate>,
    statuses: Vec<RefStatus>,
    pack: Option<PushPack>,
}

// Streaming receive-pack offload entrypoints.

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push permission, exports a consistent [`prusik_ports::RepoGitSnapshot`], and
/// stages it to [`prusik_ports::ObjectStore`] at
/// `staging/snapshots/<repo_did>/<tid>.ndjson.gz`.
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

    let snapshot_key = match compute::stage_git_snapshot(svc, &target.repo.did, false).await {
        Ok(key) => key,
        Err(err) => {
            return Err(finalize_response(CoreResponse::wire_error(&err), had_auth));
        }
    };

    Ok(StreamingReceivePackPlan {
        repo_did: target.repo.did,
        object_format: target.repo.object_format,
        snapshot_key,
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

/// Formats raw archive bytes into a Git Smart HTTP `git-upload-archive`
/// sideband response (`ACK` + flush + data sideband chunks + flush).
pub fn format_git_upload_archive_response(archive_bytes: &[u8]) -> CoreResponse {
    let mut out = Vec::new();
    write_line_truncated(&mut out, "ACK");
    write_flush(&mut out);
    write_band_chunks(&mut out, SidebandChannel::Data, archive_bytes);
    write_flush(&mut out);

    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-archive-result",
        out,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

// Git Smart HTTP helpers.

fn pushed_l0_pack_meta(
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
        clean: false,
    }
}

fn receive_pack_report_response(
    unpack_result: Result<(), &str>,
    statuses: &[RefStatus],
    caps: &ReceivePackCaps,
    progress_messages: &[String],
) -> CoreResponse {
    let report = format_receive_pack_report(unpack_result, statuses, caps, progress_messages);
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
            &[],
        ));
    }

    if caps.atomic && had_rejected_command {
        let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
        return Err(receive_pack_report_response(
            Ok(()),
            &atomic_statuses,
            caps,
            &[],
        ));
    }

    if valid_updates_empty {
        return Err(receive_pack_report_response(Ok(()), &statuses, caps, &[]));
    }

    Ok(statuses)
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
            &[],
        ))
    }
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

async fn commit_receive_pack_push(
    svc: &KnotService,
    target: &ResolvedGitTarget,
    pusher: &AccountDid,
    caps: &ReceivePackCaps,
    push_options: &[String],
    input: ReceivePackCommitInput,
) -> CoreResponse {
    let remote_pack_cleanup = match &input.source {
        ReceivePackSource::Offloaded(summary) => Some((
            summary.pack_id.clone(),
            pack_object_key(&target.repo.did, &summary.pack_id),
        )),
        ReceivePackSource::Local {
            remote_pack_cleanup,
            ..
        } => remote_pack_cleanup.clone(),
        ReceivePackSource::NoPack { .. } => None,
    };
    let staged_index_cleanup = match &input.source {
        ReceivePackSource::Offloaded(PreparedPackSummary {
            index: PackIndex::Staged { index_key },
            ..
        }) => Some(index_key.clone()),
        ReceivePackSource::Offloaded(_)
        | ReceivePackSource::Local { .. }
        | ReceivePackSource::NoPack { .. } => None,
    };

    let resp = run_with_pack_cleanup(svc, &target.repo.did, remote_pack_cleanup, || async {
        let statuses = match input.preconditions {
            ReceivePackPreconditions::AlreadyChecked => input.statuses,
            ReceivePackPreconditions::Pending {
                had_rejected_command,
                unpack_error,
            } => check_receive_pack_preconditions(
                caps,
                input.statuses,
                input.ref_updates.is_empty(),
                had_rejected_command,
                unpack_error.as_deref(),
            )?,
        };

        let (statuses, pack) = match input.source {
            ReceivePackSource::Offloaded(summary) => {
                if let Err(err) = svc
                    .enforce_storage_quota(&target.repo, summary.byte_size)
                    .await
                {
                    return Err(CoreResponse::wire_error(&err));
                }
                let meta = pushed_l0_pack_meta(
                    svc,
                    summary.pack_id,
                    summary.byte_size,
                    summary.object_count,
                    None,
                );
                (
                    statuses,
                    Some(PushPack {
                        meta,
                        index: summary.index,
                    }),
                )
            }
            ReceivePackSource::Local { pack, .. } => (statuses, Some(pack)),
            ReceivePackSource::NoPack { required_targets } => {
                let statuses = verify_required_targets_exist(
                    svc,
                    &target.repo.did,
                    &required_targets,
                    statuses,
                    caps,
                )
                .await?;
                (statuses, None)
            }
        };

        let push = PreparedPush {
            ref_updates: input.ref_updates,
            statuses,
            pack,
        };
        finish_receive_pack_commit(svc, target, pusher, caps, push_options, push).await
    })
    .await;

    if let Some(index_key) = staged_index_cleanup {
        compute::delete_staged_objects_best_effort(svc, &target.repo.did, &[index_key]).await;
    }

    resp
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
    let source = match result.pack {
        Some(summary) => ReceivePackSource::Offloaded(summary),
        None => ReceivePackSource::NoPack { required_targets },
    };

    commit_receive_pack_push(
        svc,
        &target,
        &pusher,
        &result.caps,
        &result.push_options,
        ReceivePackCommitInput {
            ref_updates: result.ref_updates,
            statuses,
            preconditions: ReceivePackPreconditions::Pending {
                had_rejected_command,
                unpack_error: result.unpack_error,
            },
            source,
        },
    )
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
        },
    )
    .await
    {
        if err.status() == StatusCode::CONFLICT {
            let fail_statuses = mark_ok_statuses_ng(push.statuses, err.message());
            return Err(receive_pack_report_response(
                Ok(()),
                &fail_statuses,
                caps,
                &[],
            ));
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

    let spindle_messages = spaces::notify_spindle_push_best_effort(
        svc,
        &target.repo,
        pusher,
        &push.ref_updates,
        push_options,
    )
    .await;

    Ok(receive_pack_report_response(
        Ok(()),
        &push.statuses,
        caps,
        &spindle_messages,
    ))
}

async fn try_passthrough_upload_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    parsed: &UploadPackRequest,
) -> CoreResult<Option<CoreResponse>> {
    let (wants, framing) = match parsed {
        UploadPackRequest::V2Fetch(f)
            if f.negotiation == FetchNegotiation::Done
                && f.haves.is_empty()
                && f.filter == FetchFilter::None
                && f.shallow.is_empty()
                && f.deepen.is_empty()
                && !f.wants.is_empty()
                && f.pack_options.ofs_delta =>
        {
            (
                f.wants.as_slice(),
                GitPackStreamFraming::V2Fetch {
                    sideband_all: f.sideband_all,
                },
            )
        }
        UploadPackRequest::V1(v)
            if v.done
                && v.haves.is_empty()
                && v.filter == FetchFilter::None
                && v.shallow.is_empty()
                && v.deepen.is_empty()
                && !v.wants.is_empty()
                && v.caps.side_band != SideBandMode::None
                && v.caps.pack_options.ofs_delta =>
        {
            (
                v.wants.as_slice(),
                GitPackStreamFraming::V1 {
                    sideband_64k: v.caps.side_band == SideBandMode::Large64k,
                },
            )
        }
        _ => return Ok(None),
    };

    let packs = svc.meta.list_pack_headers(&repo.did).await?;
    let mut active_packs = packs.iter().filter(|p| p.state == PackState::Active);
    let Some(pack) = active_packs.next() else {
        return Ok(None);
    };
    if active_packs.next().is_some() || !pack.clean || pack.byte_size == 0 {
        return Ok(None);
    }

    let ref_snapshot = svc.meta.list_refs(&repo.did).await?;
    if ref_snapshot.refs.is_empty()
        || !ref_snapshot
            .refs
            .keys()
            .all(|name| name.is_head() || name.is_tag())
    {
        return Ok(None);
    }
    let public_tips: HashSet<Oid> = ref_snapshot
        .refs
        .values()
        .copied()
        .filter(|oid| !oid.is_null())
        .collect();
    if public_tips.is_empty() {
        return Ok(None);
    }
    let want_set: HashSet<Oid> = wants.iter().copied().collect();
    if want_set != public_tips {
        return Ok(None);
    }

    let mut resp = CoreResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: CoreBody::git_pack_stream(GitPackStreamSpec {
            key: pack_object_key(&repo.did, &pack.pack_id),
            framing,
        }),
    }
    .with_static_header(header::CONTENT_TYPE, "application/x-git-upload-pack-result");
    apply_git_no_cache_headers(&mut resp.headers);
    Ok(Some(resp))
}

async fn offload_upload_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    request_body: &[u8],
) -> CoreResult<CoreResponse> {
    let snapshot_key = compute::stage_git_snapshot(svc, &repo.did, true).await?;
    let mut resp = CoreResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: CoreBody::compute_stream(ComputeStreamSpec::UploadPack {
            repo_did: repo.did.clone(),
            object_format: repo.object_format,
            snapshot_key,
            request_body_b64: BASE64_STANDARD.encode(request_body),
        }),
    }
    .with_static_header(header::CONTENT_TYPE, "application/x-git-upload-pack-result");
    apply_git_no_cache_headers(&mut resp.headers);
    Ok(resp)
}

// Git Smart HTTP handlers.

/// `GET /{did}[/{name}]/info/refs?service=git-upload-pack|git-receive-pack`
pub(super) async fn handle_git_info_refs(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    service: GitInfoRefsService,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let (content_type, body) = match service {
        GitInfoRefsService::UploadPack => {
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
                let peeled = compute::peel_public_tags(&reader, &refs).await;
                advertise_upload_pack_v1(target.repo.object_format, &refs, &peeled, None)
            };
            ("application/x-git-upload-pack-advertisement", bytes)
        }
        GitInfoRefsService::ReceivePack => {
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
    };

    let mut resp = CoreResponse::bytes(StatusCode::OK, content_type, body);
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

/// `POST /{did}[/{name}]/git-upload-pack`
pub(super) async fn handle_git_upload_pack(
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

    match try_passthrough_upload_pack(svc, &target.repo, &parsed).await {
        Ok(Some(resp)) => return resp,
        Ok(None) => {}
        Err(err) => return CoreResponse::wire_error(&err),
    }

    let reader = svc.pack_reader(&target.repo);
    let mut precomputed_common: Option<Vec<Oid>> = None;
    let may_need_pack_build = match &parsed {
        UploadPackRequest::V2Fetch(fetch_req) => {
            !matches!(fetch_req.negotiation, FetchNegotiation::WaitForDone)
        }
        UploadPackRequest::V1(v1_req) => {
            v1_req.done || (v1_req.caps.multi_ack == MultiAckMode::Detailed && v1_req.caps.no_done)
        }
        UploadPackRequest::V2LsRefs(_) | UploadPackRequest::V2ObjectInfo(_) => false,
    };

    if may_need_pack_build && svc.config.compute_offload.is_some() {
        let exceeds_budget =
            match compute::repo_exceeds_local_pack_budget(svc, &target.repo.did).await {
                Ok(v) => v,
                Err(err) => return CoreResponse::wire_error(&err),
            };
        if exceeds_budget {
            let needs_pack_build = match &parsed {
                UploadPackRequest::V2Fetch(fetch_req) => match fetch_req.negotiation {
                    FetchNegotiation::Done => true,
                    FetchNegotiation::WaitForDone => false,
                    FetchNegotiation::Continue => {
                        let common = compute::find_common_haves(&reader, &fetch_req.haves).await;
                        let has_common = !common.is_empty();
                        precomputed_common = Some(common);
                        has_common
                    }
                },
                UploadPackRequest::V1(v1_req) => {
                    if v1_req.done {
                        true
                    } else {
                        let common = compute::find_common_haves(&reader, &v1_req.haves).await;
                        let has_common = !common.is_empty();
                        precomputed_common = Some(common);
                        has_common
                    }
                }
                UploadPackRequest::V2LsRefs(_) | UploadPackRequest::V2ObjectInfo(_) => false,
            };
            if needs_pack_build {
                return match offload_upload_pack(svc, &target.repo, &body).await {
                    Ok(resp) => resp,
                    Err(err) => CoreResponse::wire_error(&err),
                };
            }
        }
    }

    let reply = match compute::build_upload_pack_reply(
        svc.meta.as_ref(),
        &target.repo.did,
        &reader,
        parsed,
        precomputed_common,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(err) => return CoreResponse::wire_error(&err),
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
pub(super) async fn handle_git_receive_pack(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let pusher = match authorize_write(svc, req, &target, TransferSurface::Git, auth).await {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let decode_limit = usize::try_from(svc.config.pack_limits.max_pack_bytes).unwrap_or(usize::MAX);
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
    let had_rejected_command = !classified.rejected_commands.is_empty();
    let statuses = match check_receive_pack_preconditions(
        &parsed.caps,
        classified.statuses,
        valid_updates.is_empty(),
        had_rejected_command,
        None,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let pack_len = parsed.pack.len() as u64;
    if pack_len > 0
        && let Err(err) = svc.enforce_storage_quota(&target.repo, pack_len).await
    {
        return CoreResponse::wire_error(&err);
    }

    let source = if pack_len > 0 {
        let pack_bytes = body.slice_ref(parsed.pack);
        let pack_id = svc.next_tid().to_string();
        let reader = svc.pack_reader(&target.repo);
        match ingest_pack(
            pack_bytes,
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
                if byte_size > pack_len
                    && let Err(err) = svc.enforce_storage_quota(&target.repo, byte_size).await
                {
                    return CoreResponse::wire_error(&err);
                }
                let (inline_bytes, remote_pack_cleanup) =
                    if byte_size <= DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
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
                                &[],
                            );
                        }
                        (None, Some((pack_id.clone(), key)))
                    };
                let meta = pushed_l0_pack_meta(
                    svc,
                    pack_id,
                    byte_size,
                    ingested.object_count,
                    inline_bytes,
                );
                ReceivePackSource::Local {
                    pack: PushPack {
                        meta,
                        index: PackIndex::Inline {
                            objects: ingested.objects,
                            commits: ingested.commits,
                        },
                    },
                    remote_pack_cleanup,
                }
            }
            Err(err) => {
                let msg = err.to_string();
                let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                return receive_pack_report_response(Err(&msg), &fail_statuses, &parsed.caps, &[]);
            }
        }
    } else {
        ReceivePackSource::NoPack { required_targets }
    };

    commit_receive_pack_push(
        svc,
        &target,
        &pusher,
        &parsed.caps,
        &parsed.push_options,
        ReceivePackCommitInput {
            ref_updates: valid_updates,
            statuses,
            preconditions: ReceivePackPreconditions::AlreadyChecked,
            source,
        },
    )
    .await
}

/// `POST /{did}[/{name}]/git-upload-archive`
pub(super) async fn handle_git_upload_archive(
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

    if svc.config.compute_offload.is_some() {
        match compute::repo_exceeds_local_pack_budget(svc, &target.repo.did).await {
            Ok(true) => match compute::stage_git_snapshot(svc, &target.repo.did, false).await {
                Ok(snapshot_key) => {
                    let mut resp = CoreResponse {
                        status: StatusCode::OK,
                        headers: HeaderMap::new(),
                        body: CoreBody::compute_stream(ComputeStreamSpec::Archive(
                            ArchiveComputeRequest {
                                repo_did: target.repo.did.clone(),
                                object_format: target.repo.object_format,
                                snapshot_key,
                                refspec,
                                prefix,
                                format: format.as_str().to_owned(),
                                wire: ArchiveWireMode::GitUploadArchive,
                            },
                        )),
                    }
                    .with_static_header(
                        header::CONTENT_TYPE,
                        "application/x-git-upload-archive-result",
                    );
                    apply_git_no_cache_headers(&mut resp.headers);
                    return resp;
                }
                Err(err) => return CoreResponse::wire_error(&err),
            },
            Ok(false) => {}
            Err(err) => return CoreResponse::wire_error(&err),
        }
    }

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

    format_git_upload_archive_response(&archive.bytes)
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

#[cfg(test)]
mod archive_nack_tests {
    use super::*;

    #[test]
    fn archive_nack_truncates_oversized_utf8_reason_instead_of_emitting_empty_flush() {
        let huge_reason = "🦀".repeat(25_000);
        let resp = archive_nack(&huge_reason);
        assert_eq!(resp.status, StatusCode::OK);
        let frames: Vec<PktLine<'_>> = parse_pkt_lines(resp.body.as_bytes().unwrap(), None)
            .map(|r| r.unwrap().0)
            .collect();
        assert_eq!(frames.len(), 2);
        let PktLine::Data(payload) = frames[0] else {
            panic!("expected NACK data pkt-line before flush");
        };
        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).unwrap();
        assert!(text.starts_with("NACK 🦀"));
        assert!(text.ends_with('\n'));
        assert_eq!(frames[1], PktLine::Flush);
    }
}
