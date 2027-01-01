//! Pure HTTP-free Git Smart HTTP transfer orchestration (`info/refs`,
//! `git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and streaming
//! receive-pack offload).
//!
//! Keeps pack storage, quota checks, LSM compaction scheduling, `pushEvent` /
//! Spindle notifications, and clean-pack passthrough strictly inside `domain/`
//! so `transport/transfer/git.rs` remains thin HTTP parsing, auth, and wire
//! framing.

use std::collections::HashSet;

use bytes::Bytes;
use http::StatusCode;
use prusik_git::{
    BundleUriEntry, FetchFilter, FetchNegotiation, RECEIVE_PACK_ADVERT_MIME, RefStatus,
    SideBandMode, UPLOAD_PACK_ADVERT_MIME, UploadPackRequest, advertise_receive_pack,
    advertise_upload_pack_v1, advertise_upload_pack_v2, bundle_object_key,
    format_bundle_uri_response, is_protocol_v2, pack_object_key, parse_receive_pack_request,
    parse_upload_pack_request,
};
use prusik_ports::{
    ArchiveWireMode, DEFAULT_PRESIGN_EXPIRES_SECS, HostedRepo, OffloadedReceivePackResult,
    PackIndex, PackMeta, PackState, PreparedPackSummary, PresignMethod, PresignRequest, PushPack,
    ReceivePackCaps, RefUpdate, ReflogContext, ReflogSource,
};
use prusik_reads::{ArchiveData, ArchiveFormat, GetArchiveParams};
use prusik_types::{AccountDid, Oid, RepoDid, WireError};

use crate::KnotService;
use crate::domain::{compute, maintenance, mirror};
use crate::http_types::{ComputeStreamSpec, CoreResult, GitPackStreamFraming, GitPackStreamSpec};
use crate::store::commit::RefsPushCommit;
use crate::store::publish;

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
        return Err(report_err(
            Some(err_msg.to_owned()),
            mark_ok_statuses_ng(statuses, "unpack failed"),
            caps,
        ));
    }

    if caps.atomic && had_rejected_command {
        return Err(report_err(
            None,
            mark_ok_statuses_ng(statuses, "atomic push failed"),
            caps,
        ));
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
        let fail_statuses = statuses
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
        Ok(packs) if !packs.iter().any(|p| p.pack_id == pack_id) => {
            compute::delete_staged_objects_best_effort(svc, repo_did, &[key]).await;
        }
        Ok(_) => {}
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

struct ReceivePackCommit {
    caps: ReceivePackCaps,
    push_options: Vec<String>,
    ref_updates: Vec<RefUpdate>,
    statuses: Vec<RefStatus>,
    pending_preconditions: Option<(bool, Option<String>)>,
    source: ReceivePackSource,
}

async fn commit_receive_pack_push(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    input: ReceivePackCommit,
) -> ReceivePackOutcome {
    let ReceivePackCommit {
        caps,
        push_options,
        mut ref_updates,
        mut statuses,
        pending_preconditions,
        source,
    } = input;
    let caps = &caps;
    let push_options = &push_options;

    let remote_pack_cleanup = match &source {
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

    let staged_index_cleanup = match &source {
        ReceivePackSource::Offloaded(PreparedPackSummary {
            index: PackIndex::Staged { index_key },
            ..
        }) => Some(index_key.clone()),
        _ => None,
    };

    let commit_res: Result<ReceivePackReport, ReceivePackOutcome> = async {
        if let Some((had_rejected_command, unpack_error)) = pending_preconditions {
            statuses = check_receive_pack_preconditions(
                caps,
                statuses,
                ref_updates.is_empty(),
                had_rejected_command,
                unpack_error.as_deref(),
            )?;
        }

        let pack = match source {
            ReceivePackSource::Offloaded(summary) => {
                svc.enforce_storage_quota(repo, summary.byte_size).await?;
                Some(PushPack {
                    meta: PackMeta {
                        pack_id: summary.pack_id,
                        level: 0,
                        byte_size: summary.byte_size,
                        object_count: summary.object_count,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: svc.now_unix_seconds(),
                        clean: false,
                    },
                    index: summary.index,
                })
            }
            ReceivePackSource::Local { pack, .. } => Some(pack),
            ReceivePackSource::NoPack { required_targets } => {
                statuses = verify_required_targets_exist(
                    svc,
                    &repo.did,
                    &required_targets,
                    statuses,
                    caps,
                )
                .await?;

                None
            }
        };

        mirror::ensure_not_pull_mirror(svc, &repo.did).await?;
        let current_refs = svc
            .meta
            .list_refs(&repo.did)
            .await
            .map_err(WireError::from)?;

        // Re-enforce ref-mutation policy against authoritative live refs
        // (covers concurrent `setDefaultBranch` races).
        let mut rejected_live = false;
        let mut kept_updates = Vec::with_capacity(ref_updates.len());

        for upd in ref_updates {
            if let Err(reason) =
                compute::validate_ref_update_policy(&current_refs.default_branch, &upd)
            {
                rejected_live = true;
                for status in &mut statuses {
                    if status.ref_name == upd.name.as_str() && status.error.is_none() {
                        status.error = Some(reason.to_owned());
                    }
                }
            } else {
                kept_updates.push(upd);
            }
        }

        ref_updates = kept_updates;

        if rejected_live {
            if caps.atomic {
                return Err(report_err(
                    None,
                    mark_ok_statuses_ng(statuses, "atomic push failed"),
                    caps,
                ));
            }
            if ref_updates.is_empty() {
                return Err(report_err(None, statuses, caps));
            }
        }

        let next_refs = compute::apply_ref_updates_preview(&current_refs, &ref_updates);
        if let Err(err) = publish::commit_refs_push_and_notify(
            svc,
            &repo.did,
            repo.visibility,
            RefsPushCommit {
                next_refs,
                ref_updates: ref_updates.clone(),
                new_default_branch: None,
                pack,
                reflog: Some(ReflogContext {
                    actor: Some(pusher.clone()),
                    source: ReflogSource::GitPush,
                }),
            },
        )
        .await
        {
            return Err(if err.status() == StatusCode::CONFLICT {
                report_err(None, mark_ok_statuses_ng(statuses, err.message()), caps)
            } else {
                ReceivePackOutcome::WireError(err)
            });
        }

        svc.sync_repo_storage_bytes(&repo.did).await;
        maintenance::schedule_compaction_if_needed(svc, &repo.did, "push").await;

        let progress_messages = svc
            .notify_git_ref_updates(repo, pusher, &ref_updates, push_options)
            .await;

        Ok(ReceivePackReport {
            unpack_error: None,
            statuses,
            caps: caps.clone(),
            progress_messages,
        })
    }
    .await;

    let outcome = match commit_res {
        Ok(report) => ReceivePackOutcome::Report(report),
        Err(outcome) => {
            cleanup_uncommitted_pack_best_effort(svc, &repo.did, remote_pack_cleanup).await;
            outcome
        }
    };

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

            Ok((UPLOAD_PACK_ADVERT_MIME, bytes))
        }
        GitInfoRefsService::ReceivePack => {
            mirror::ensure_not_pull_mirror(svc, &repo.did).await?;
            let refs = svc.meta.list_refs(&repo.did).await?;
            let bytes = advertise_receive_pack(repo.object_format, &refs, None);

            Ok((RECEIVE_PACK_ADVERT_MIME, bytes))
        }
    }
}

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
            expires_secs: DEFAULT_PRESIGN_EXPIRES_SECS,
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
                request_body: Bytes::copy_from_slice(body),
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

    let source = if !parsed.pack.is_empty() {
        let reader = svc.pack_reader(repo);
        match compute::ingest_and_store_pack(
            svc,
            repo,
            body.slice_ref(parsed.pack),
            compute::PackIngestSpec {
                object_format: repo.object_format,
                level: 0,
                clean_if_remote: false,
                reader: Some(&reader),
                required_targets: &required_targets,
            },
        )
        .await
        {
            Ok((pack, remote_key)) => {
                let remote_pack_cleanup = remote_key.map(|key| (pack.meta.pack_id.clone(), key));
                ReceivePackSource::Local {
                    pack,
                    remote_pack_cleanup,
                }
            }
            Err(compute::PackIngestError::Quota(err)) => return ReceivePackOutcome::WireError(err),
            Err(compute::PackIngestError::Storage(err)) => {
                let fail_statuses = statuses
                    .into_iter()
                    .map(|s| RefStatus::ng(s.ref_name, format!("pack upload failed: {err}")))
                    .collect();

                return report_err(
                    Some("pack storage error".to_owned()),
                    fail_statuses,
                    &parsed.caps,
                );
            }
            Err(compute::PackIngestError::Unpack(err)) => {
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
        ReceivePackCommit {
            caps: parsed.caps,
            push_options: parsed.push_options,
            ref_updates: valid_updates,
            statuses,
            pending_preconditions: None,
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
        ReceivePackCommit {
            caps: result.caps,
            push_options: result.push_options,
            ref_updates: result.ref_updates,
            statuses,
            pending_preconditions: Some((had_rejected_command, result.unpack_error)),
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
