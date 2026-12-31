//! Pure HTTP-free Git Smart HTTP transfer orchestration (`info/refs`,
//! `git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and streaming
//! receive-pack offload).
//!
//! Keeps pack storage, quota checks, LSM compaction scheduling, `pushEvent` /
//! Spindle notifications, and clean-pack passthrough strictly inside `domain/`
//! so `transport/transfer/git.rs` remains thin HTTP parsing, auth, and wire
//! framing.

use std::collections::HashSet;
use std::future::Future;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::StatusCode;
use prusik_git::{
    BundleUriEntry, FetchFilter, FetchNegotiation, RefStatus, SideBandMode, UploadPackRequest,
    advertise_receive_pack, advertise_upload_pack_v1, advertise_upload_pack_v2, bundle_object_key,
    format_bundle_uri_response, ingest_pack, is_protocol_v2, pack_object_key,
    parse_receive_pack_request, parse_upload_pack_request, should_compact,
};
use prusik_ports::{
    ArchiveWireMode, HostedRepo, OffloadedReceivePackResult, PackIndex, PackMeta, PackState,
    PreparedPackSummary, PresignMethod, PresignRequest, PushPack, ReceivePackCaps, RefUpdate,
    ReflogContext, ReflogSource,
};
use prusik_reads::{ArchiveData, ArchiveFormat, GetArchiveParams};
use prusik_types::{AccountDid, ObjectFormat, Oid, RepoDid, WireError};
use serde::{Deserialize, Serialize};

use crate::KnotService;
use crate::domain::{compute, mirror, spindle};
use crate::http_types::{ComputeStreamSpec, CoreResult, GitPackStreamFraming, GitPackStreamSpec};
use crate::store::commit::{self, RefsPushCommit};
use crate::store::publish;

/// Plan returned by
/// [`crate::transport::transfer::prepare_streaming_receive_pack`] after
/// authenticating the pusher, resolving the target repository, and staging a
/// consistent [`prusik_ports::RepoGitSnapshot`] to
/// [`prusik_ports::ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
}

/// Git Smart HTTP `info/refs` service selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitInfoRefsService {
    UploadPack,
    ReceivePack,
}

/// Outcome of executing a `git-upload-pack` request.
pub enum UploadPackOutcome {
    Passthrough(GitPackStreamSpec),
    Offload(Box<ComputeStreamSpec>),
    Inline(Bytes),
}

/// Outcome of executing a `git-upload-archive` request.
pub enum UploadArchiveOutcome {
    Offload(ComputeStreamSpec),
    Local(ArchiveData),
}

/// Structured receive-pack wire report ready for HTTP pkt-line framing.
pub struct ReceivePackReport {
    pub unpack_error: Option<String>,
    pub statuses: Vec<RefStatus>,
    pub caps: ReceivePackCaps,
    pub progress_messages: Vec<String>,
}

/// Error returned during receive-pack execution: either a structured Git wire
/// report (`200 OK` with unpack/ref status lines) or an HTTP `WireError`.
pub enum ReceivePackOutcome {
    Report(ReceivePackReport),
    WireError(WireError),
}

impl From<ReceivePackReport> for ReceivePackOutcome {
    fn from(report: ReceivePackReport) -> Self {
        Self::Report(report)
    }
}

impl From<WireError> for ReceivePackOutcome {
    fn from(err: WireError) -> Self {
        Self::WireError(err)
    }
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
        created_at_secs: svc.now_unix_seconds(),
        clean: false,
    }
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

fn report_err(
    unpack_error: Option<String>,
    statuses: Vec<RefStatus>,
    caps: &ReceivePackCaps,
) -> ReceivePackOutcome {
    ReceivePackOutcome::Report(ReceivePackReport {
        unpack_error,
        statuses,
        caps: caps.clone(),
        progress_messages: Vec::new(),
    })
}

fn check_receive_pack_preconditions(
    caps: &ReceivePackCaps,
    statuses: Vec<RefStatus>,
    valid_updates_empty: bool,
    had_rejected_command: bool,
    unpack_error: Option<&str>,
) -> Result<Vec<RefStatus>, ReceivePackOutcome> {
    if let Some(err_msg) = unpack_error {
        let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
        return Err(report_err(Some(err_msg.to_owned()), fail_statuses, caps));
    }

    if caps.atomic && had_rejected_command {
        let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
        return Err(report_err(None, atomic_statuses, caps));
    }

    if valid_updates_empty {
        return Err(report_err(None, statuses, caps));
    }

    Ok(statuses)
}

async fn verify_required_targets_exist(
    svc: &KnotService,
    repo_did: &RepoDid,
    required_targets: &[Oid],
    statuses: Vec<RefStatus>,
    caps: &ReceivePackCaps,
) -> Result<Vec<RefStatus>, ReceivePackOutcome> {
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
        Err(report_err(
            Some("missing object".to_owned()),
            fail_statuses,
            caps,
        ))
    }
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

/// Executes `f`, cleaning up any uncommitted remote pack object on any `Err`
/// exit in one single place.
async fn run_with_pack_cleanup<F, Fut>(
    svc: &KnotService,
    repo_did: &RepoDid,
    remote_pack_cleanup: Option<(String, String)>,
    f: F,
) -> ReceivePackOutcome
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<ReceivePackReport, ReceivePackOutcome>>,
{
    match f().await {
        Ok(report) => ReceivePackOutcome::Report(report),
        Err(outcome) => {
            cleanup_uncommitted_pack_best_effort(svc, repo_did, remote_pack_cleanup).await;
            outcome
        }
    }
}

async fn finish_receive_pack_commit(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    caps: &ReceivePackCaps,
    push_options: &[String],
    mut push: PreparedPush,
) -> Result<ReceivePackReport, ReceivePackOutcome> {
    if let Err(err) = mirror::ensure_not_pull_mirror(svc, &repo.did).await {
        return Err(ReceivePackOutcome::WireError(err));
    }

    let current_refs = svc
        .meta
        .list_refs(&repo.did)
        .await
        .map_err(|err| ReceivePackOutcome::WireError(WireError::from(err)))?;

    // Re-enforce ref-mutation policy against authoritative live refs (covers
    // concurrent `setDefaultBranch` races between staging/classification and
    // commit).
    let mut rejected_live = false;
    let mut kept_updates = Vec::with_capacity(push.ref_updates.len());
    for upd in push.ref_updates {
        if let Err(reason) = compute::validate_ref_update_policy(&current_refs.default_branch, &upd)
        {
            rejected_live = true;
            for status in &mut push.statuses {
                if status.ref_name == upd.name.as_str() && status.error.is_none() {
                    status.error = Some(reason.to_owned());
                }
            }
        } else {
            kept_updates.push(upd);
        }
    }
    push.ref_updates = kept_updates;
    if rejected_live {
        if caps.atomic {
            let atomic_statuses = mark_ok_statuses_ng(push.statuses, "atomic push failed");
            return Err(report_err(None, atomic_statuses, caps));
        }
        if push.ref_updates.is_empty() {
            return Err(report_err(None, push.statuses, caps));
        }
    }

    let next_refs = compute::apply_ref_updates_preview(&current_refs, &push.ref_updates);

    if let Err(err) = publish::commit_refs_push_and_notify(
        svc,
        &repo.did,
        repo.visibility,
        RefsPushCommit {
            next_refs,
            ref_updates: push.ref_updates.clone(),
            new_default_branch: None,
            pack: push.pack,
            reflog: Some(ReflogContext {
                actor: Some(pusher.clone()),
                source: ReflogSource::GitPush,
            }),
        },
    )
    .await
    {
        if err.status() == StatusCode::CONFLICT {
            let fail_statuses = mark_ok_statuses_ng(push.statuses, err.message());
            return Err(report_err(None, fail_statuses, caps));
        }

        return Err(ReceivePackOutcome::WireError(err));
    }

    // Sync owner storage accounting and schedule LSM compaction when L0
    // thresholds are met.
    svc.sync_repo_storage_bytes(&repo.did).await;
    match svc.meta.list_pack_headers(&repo.did).await {
        Ok(packs) if should_compact(&packs, &svc.config.compaction_policy) => {
            if let Err(err) = svc.meta.schedule_compaction(&repo.did, 300).await {
                tracing::warn!(
                    repo = %repo.did,
                    error = %err,
                    "failed to schedule pack compaction after push"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                error = %err,
                "failed to inspect pack headers for compaction scheduling after push"
            );
        }
    }

    // Public repos ONLY: emit signed `org.tangled.git.pushEvent`.
    commit::emit_push_event_best_effort(
        svc,
        &repo.did,
        repo.visibility,
        pusher,
        &push.ref_updates,
        push_options,
    )
    .await;

    let progress_messages = spindle::notify_spindle_push_best_effort(
        svc,
        repo,
        pusher,
        &push.ref_updates,
        push_options,
    )
    .await;

    Ok(ReceivePackReport {
        unpack_error: None,
        statuses: push.statuses,
        caps: caps.clone(),
        progress_messages,
    })
}

async fn commit_receive_pack_push(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    caps: &ReceivePackCaps,
    push_options: &[String],
    input: ReceivePackCommitInput,
) -> ReceivePackOutcome {
    let remote_pack_cleanup = match &input.source {
        ReceivePackSource::Offloaded(summary) => Some((
            summary.pack_id.clone(),
            pack_object_key(&repo.did, &summary.pack_id),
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

    let outcome = run_with_pack_cleanup(svc, &repo.did, remote_pack_cleanup, || async {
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
                svc.enforce_storage_quota(repo, summary.byte_size).await?;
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
                    &repo.did,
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
        finish_receive_pack_commit(svc, repo, pusher, caps, push_options, push).await
    })
    .await;

    if let Some(index_key) = staged_index_cleanup {
        compute::delete_staged_objects_best_effort(svc, &repo.did, &[index_key]).await;
    }

    outcome
}

async fn try_passthrough_upload_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    parsed: &UploadPackRequest,
) -> CoreResult<Option<GitPackStreamSpec>> {
    let (wants, framing) = match parsed {
        UploadPackRequest::V2Fetch(f)
            if f.negotiation == FetchNegotiation::Done
                && f.haves.is_empty()
                && f.want_refs.is_empty()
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

    Ok(Some(GitPackStreamSpec {
        key: pack_object_key(&repo.did, &pack.pack_id),
        framing,
    }))
}

/// Generates a Git Smart HTTP `info/refs` advertisement body and content type.
pub async fn advertise_info_refs(
    svc: &KnotService,
    repo: &HostedRepo,
    service: GitInfoRefsService,
    git_protocol: Option<&str>,
) -> CoreResult<(&'static str, Vec<u8>)> {
    match service {
        GitInfoRefsService::UploadPack => {
            let bytes = if is_protocol_v2(git_protocol) {
                advertise_upload_pack_v2(repo.object_format, None)
            } else {
                let refs = svc.meta.list_refs(&repo.did).await?;
                let reader = svc.pack_reader(repo);
                let peeled = compute::peel_public_tags(&reader, &refs).await;
                advertise_upload_pack_v1(repo.object_format, &refs, &peeled, None)
            };
            Ok(("application/x-git-upload-pack-advertisement", bytes))
        }
        GitInfoRefsService::ReceivePack => {
            mirror::ensure_not_pull_mirror(svc, &repo.did).await?;
            let refs = svc.meta.list_refs(&repo.did).await?;
            let bytes = advertise_receive_pack(repo.object_format, &refs, None);
            Ok(("application/x-git-receive-pack-advertisement", bytes))
        }
    }
}

const BUNDLE_URI_PRESIGN_TTL_SECS: u64 = 900;

async fn resolve_bundle_uri_reply(svc: &KnotService, repo: &HostedRepo) -> CoreResult<Bytes> {
    let packs = svc.meta.list_pack_headers(&repo.did).await?;
    let best_l1 = packs
        .iter()
        .filter(|p| {
            p.state == PackState::Active
                && p.level >= 1
                && p.inline_bytes.is_none()
                && p.byte_size > 0
        })
        .max_by(|a, b| {
            a.created_at_secs
                .cmp(&b.created_at_secs)
                .then_with(|| a.pack_id.cmp(&b.pack_id))
        });

    let Some(pack) = best_l1 else {
        return Ok(Bytes::from(format_bundle_uri_response(&[])));
    };

    let key = bundle_object_key(&repo.did, &pack.pack_id);
    if svc.objects.head(&key).await?.is_none() {
        return Ok(Bytes::from(format_bundle_uri_response(&[])));
    }

    let presigned = svc
        .objects
        .presign(PresignRequest {
            method: PresignMethod::Get,
            key,
            expires_secs: BUNDLE_URI_PRESIGN_TTL_SECS,
            content_type: None,
            content_length: None,
            checksum_sha256_b64: None,
            if_none_match_star: false,
        })
        .await?;

    let entries = match presigned {
        Some(signed) if signed.headers.is_empty() => vec![BundleUriEntry {
            id: "base".to_owned(),
            uri: signed.url.to_string(),
            creation_token: u64::try_from(pack.created_at_secs.get().max(1)).unwrap_or(1),
        }],
        _ => Vec::new(),
    };
    Ok(Bytes::from(format_bundle_uri_response(&entries)))
}

/// Evaluates a `git-upload-pack` request, applying the clean-pack passthrough
/// fast path, unified negotiation, and optional compute offload.
pub async fn execute_upload_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    body: &[u8],
) -> CoreResult<UploadPackOutcome> {
    let parsed = parse_upload_pack_request(body, repo.object_format)?;

    if matches!(parsed, UploadPackRequest::V2BundleUri(_)) {
        let reply = resolve_bundle_uri_reply(svc, repo).await?;
        return Ok(UploadPackOutcome::Inline(reply));
    }

    if let Some(spec) = try_passthrough_upload_pack(svc, repo, &parsed).await? {
        return Ok(UploadPackOutcome::Passthrough(spec));
    }

    let can_offload = svc.config.compute_offload.is_some()
        && compute::upload_pack_may_need_pack_build(&parsed)
        && compute::repo_exceeds_local_pack_budget(svc, &repo.did).await?;

    let reader = svc.pack_reader(repo);
    let plan = compute::plan_upload_pack_negotiation(&reader, &parsed, can_offload).await;

    if can_offload && matches!(plan, compute::UploadPackNegotiation::NeedsPackBuild { .. }) {
        let snapshot_key = compute::stage_git_snapshot(svc, &repo.did, true).await?;
        return Ok(UploadPackOutcome::Offload(Box::new(
            ComputeStreamSpec::UploadPack {
                repo_did: repo.did.clone(),
                object_format: repo.object_format,
                snapshot_key,
                request_body_b64: BASE64_STANDARD.encode(body),
            },
        )));
    }

    let reply =
        compute::execute_upload_pack_plan(svc.meta.as_ref(), &repo.did, &reader, parsed, plan)
            .await?;
    Ok(UploadPackOutcome::Inline(reply))
}

/// Parses, ingests, and commits a local `git-receive-pack` push request.
pub async fn execute_receive_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    body: Bytes,
) -> ReceivePackOutcome {
    if let Err(err) = mirror::ensure_not_pull_mirror(svc, &repo.did).await {
        return ReceivePackOutcome::WireError(err);
    }

    let parsed = match parse_receive_pack_request(&body, repo.object_format) {
        Ok(p) => p,
        Err(err) => return ReceivePackOutcome::WireError(WireError::from(err)),
    };

    let classified = compute::classify_receive_commands(&parsed.commands, &repo.default_branch);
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
        Err(outcome) => return outcome,
    };

    let pack_len = parsed.pack.len() as u64;
    if pack_len > 0
        && let Err(err) = svc.enforce_storage_quota(repo, pack_len).await
    {
        return ReceivePackOutcome::WireError(err);
    }

    let source = if pack_len > 0 {
        let pack_bytes = body.slice_ref(parsed.pack);
        let pack_id = svc.next_tid().to_string();
        let reader = svc.pack_reader(repo);
        match ingest_pack(
            pack_bytes,
            &pack_id,
            repo.object_format,
            svc.config.pack_limits,
            Some(&reader),
            &required_targets,
        )
        .await
        {
            Ok(ingested) => {
                let byte_size = ingested.pack_bytes.len() as u64;
                if byte_size > pack_len
                    && let Err(err) = svc.enforce_storage_quota(repo, byte_size).await
                {
                    return ReceivePackOutcome::WireError(err);
                }
                let (inline_bytes, remote_key) = match compute::store_pack_inline_or_remote(
                    svc.objects.as_ref(),
                    &repo.did,
                    &pack_id,
                    ingested.pack_bytes,
                )
                .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let fail_statuses: Vec<RefStatus> = statuses
                            .into_iter()
                            .map(|s| {
                                RefStatus::ng(s.ref_name, format!("pack upload failed: {err}"))
                            })
                            .collect();
                        return report_err(
                            Some("pack storage error".to_owned()),
                            fail_statuses,
                            &parsed.caps,
                        );
                    }
                };
                let remote_pack_cleanup = remote_key.map(|key| (pack_id.clone(), key));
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
                let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                return report_err(Some(err.to_string()), fail_statuses, &parsed.caps);
            }
        }
    } else {
        ReceivePackSource::NoPack { required_targets }
    };

    commit_receive_pack_push(
        svc,
        repo,
        pusher,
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

/// Commits an offloaded streaming `git-receive-pack` result into authoritative
/// metadata, enforcing storage quota and cleaning up uncommitted artifacts on
/// failure.
pub async fn commit_offloaded_receive_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    result: OffloadedReceivePackResult,
) -> ReceivePackOutcome {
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
        repo,
        pusher,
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

/// Executes a `git-upload-archive` request, offloading when active packs exceed
/// local budgets or building the archive locally via
/// [`KnotService::read_engine`].
pub async fn execute_upload_archive(
    svc: &KnotService,
    repo: &HostedRepo,
    refspec: String,
    prefix: String,
    format: ArchiveFormat,
) -> CoreResult<UploadArchiveOutcome> {
    if let Some(spec) = compute::maybe_offload_archive(
        svc,
        repo,
        &refspec,
        &prefix,
        format,
        ArchiveWireMode::GitUploadArchive,
    )
    .await?
    {
        return Ok(UploadArchiveOutcome::Offload(spec));
    }

    let engine = svc.read_engine(repo);
    let archive = engine
        .get_archive(GetArchiveParams {
            refspec,
            prefix,
            format,
            max_archive_bytes: None,
        })
        .await?;
    Ok(UploadArchiveOutcome::Local(archive))
}
