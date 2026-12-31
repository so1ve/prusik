//! Scheduled Git pull mirror configuration, strict read-only write guard, and
//! incremental Smart HTTP sync engine
//! (`org.tangled.temp.server.{set,get,delete,sync}PullMirror`).

use std::collections::{BTreeMap, HashSet};

use prusik_git::{discover_remote_refs, fetch_remote_pack, ingest_pack, should_compact};
use prusik_ports::{
    HostedRepo, PackIndex, PackMeta, PackState, PullMirrorState, PullMirrorSyncStatus, PushPack,
    RefSnapshot, RefUpdate, ReflogContext, ReflogSource, RemoteSyncAuth, RepoPatch,
};
use prusik_protocol::xrpc::types::{
    DeletePullMirrorInput, DeletePullMirrorOut, GetPullMirrorOut, GetPullMirrorParams,
    PullMirrorOut, PullMirrorSyncStats, SetPullMirrorInput, SetPullMirrorOut, SyncPullMirrorInput,
    SyncPullMirrorOut,
};
use prusik_types::{BranchName, Oid, RefName, RefTransition, RepoDid, UnixSeconds, WireError};
use url::Url;

use crate::KnotService;
use crate::domain::repo::imports::extract_external_credentials;
use crate::domain::{compute, maintenance, spindle};
use crate::http_types::CoreResult;
use crate::store::commit::{self, RefsPushCommit};
use crate::store::publish;

/// Default pull mirror sync interval (1 hour).
pub const DEFAULT_MIRROR_INTERVAL_SECS: u64 = 3_600;
/// Minimum permitted pull mirror sync interval (1 minute).
pub const MIN_MIRROR_INTERVAL_SECS: u64 = 60;
/// Maximum permitted pull mirror sync interval (30 days).
pub const MAX_MIRROR_INTERVAL_SECS: u64 = 30 * 86_400;
/// Maximum number of local tip OIDs advertised as `have` lines during an
/// incremental mirror fetch.
const MAX_MIRROR_HAVES: usize = 64;

fn auth_scheme_name(auth: &RemoteSyncAuth) -> &'static str {
    match auth {
        RemoteSyncAuth::None => "none",
        RemoteSyncAuth::Bearer { .. } => "bearer",
        RemoteSyncAuth::Basic { .. } => "basic",
    }
}

fn to_wire_out(repo: RepoDid, state: &PullMirrorState) -> PullMirrorOut {
    PullMirrorOut {
        repo,
        remote_url: state.remote_url.clone(),
        auth_scheme: auth_scheme_name(&state.auth).to_owned(),
        interval_secs: state.interval_secs,
        emit_push_event: state.emit_push_event,
        next_sync_at: state.next_sync_at.to_rfc3339_utc(),
        last_sync_at: state.last_sync_at.map(UnixSeconds::to_rfc3339_utc),
        last_status: state.last_status.map(|s| s.as_str().to_owned()),
        last_error: state.last_error.clone(),
        consecutive_failures: state.consecutive_failures,
    }
}

fn validate_mirror_target(
    svc: &KnotService,
    repo_did: &RepoDid,
    input: &SetPullMirrorInput,
) -> CoreResult<(Url, RemoteSyncAuth, u64)> {
    let raw_url = input.remote_url.trim();
    let parsed = Url::parse(raw_url)
        .map_err(|err| WireError::invalid_request(format!("invalid remote mirror URL: {err}")))?;
    let (clean_url, url_auth) = extract_external_credentials(&parsed)?;

    let bearer = input
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let username = input.username.as_deref().filter(|s| !s.is_empty());
    let password = input.password.as_deref();

    if bearer.is_some() && (username.is_some() || password.is_some()) {
        return Err(WireError::invalid_request(
            "pass either bearerToken or username/password, not both",
        ));
    }

    let explicit_auth = if let Some(token) = bearer {
        Some(RemoteSyncAuth::Bearer {
            token: token.to_owned(),
        })
    } else if let Some(user) = username {
        if user.contains(':') {
            return Err(WireError::invalid_request(
                "Basic auth username cannot contain ':'",
            ));
        }
        Some(RemoteSyncAuth::Basic {
            username: user.to_owned(),
            password: password.unwrap_or_default().to_owned(),
        })
    } else if password.is_some() {
        return Err(WireError::invalid_request(
            "username is required when password is set",
        ));
    } else {
        None
    };

    let auth = match (url_auth, explicit_auth) {
        (RemoteSyncAuth::None, None) => RemoteSyncAuth::None,
        (RemoteSyncAuth::None, Some(explicit)) => explicit,
        (from_url, None) => from_url,
        (_, Some(_)) => {
            return Err(WireError::invalid_request(
                "do not combine credentials embedded in remoteUrl with explicit auth fields",
            ));
        }
    };

    // Guard against obvious self-mirroring loops targeting this same repo on
    // this knot.
    let same_origin = clean_url.scheme() == svc.config.service_url.scheme()
        && clean_url.host_str() == svc.config.service_url.host_str()
        && clean_url.port_or_known_default() == svc.config.service_url.port_or_known_default();
    if same_origin && clean_url.path().contains(repo_did.as_str()) {
        return Err(WireError::invalid_request(
            "repository cannot configure itself as its own pull mirror remote",
        ));
    }

    let interval_secs = input.interval_secs.unwrap_or(DEFAULT_MIRROR_INTERVAL_SECS);
    if !(MIN_MIRROR_INTERVAL_SECS..=MAX_MIRROR_INTERVAL_SECS).contains(&interval_secs) {
        return Err(WireError::invalid_request(format!(
            "intervalSecs must be between {MIN_MIRROR_INTERVAL_SECS} and {MAX_MIRROR_INTERVAL_SECS}"
        )));
    }

    Ok((clean_url, auth, interval_secs))
}

/// Rejects direct repository write mutations while a pull mirror is active so
/// mirrored repositories stay strictly read-only until the mirror is removed.
pub async fn ensure_not_pull_mirror(
    svc: &KnotService,
    repo_did: &RepoDid,
) -> CoreResult<()> {
    if let Some(mirror) = svc.meta.get_pull_mirror(repo_did).await? {
        return Err(WireError::forbidden(format!(
            "repository is a read-only pull mirror of {}",
            mirror.remote_url
        )));
    }
    Ok(())
}

/// Configures or updates the scheduled pull mirror for a hosted repository
/// (`org.tangled.temp.server.setPullMirror`).
pub async fn set_pull_mirror(
    svc: &KnotService,
    input: SetPullMirrorInput,
) -> CoreResult<SetPullMirrorOut> {
    let hosted = svc
        .registry
        .get_repo(&input.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    let (clean_url, auth, interval_secs) = validate_mirror_target(svc, &hosted.did, &input)?;
    let now = svc.now_unix_seconds();
    let existing = svc.meta.get_pull_mirror(&hosted.did).await?;
    let emit_push_event = input
        .emit_push_event
        .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.emit_push_event));
    let same_remote = existing
        .as_ref()
        .is_some_and(|e| e.remote_url == clean_url.as_str());

    let state = PullMirrorState {
        remote_url: clean_url.as_str().to_owned(),
        auth,
        interval_secs,
        emit_push_event,
        next_sync_at: now,
        last_sync_at: if same_remote {
            existing.as_ref().and_then(|e| e.last_sync_at)
        } else {
            None
        },
        last_status: if same_remote {
            existing.as_ref().and_then(|e| e.last_status)
        } else {
            None
        },
        last_error: if same_remote {
            existing.as_ref().and_then(|e| e.last_error.clone())
        } else {
            None
        },
        consecutive_failures: if same_remote {
            existing
                .as_ref()
                .map(|e| e.consecutive_failures)
                .unwrap_or(0)
        } else {
            0
        },
    };

    svc.meta.put_pull_mirror(&hosted.did, state.clone()).await?;

    if input.sync_now.unwrap_or(false) {
        let (updated_state, stats) = execute_mirror_sync(svc, &hosted, state).await?;
        return Ok(SetPullMirrorOut {
            mirror: to_wire_out(hosted.did, &updated_state),
            sync: Some(stats),
        });
    }

    Ok(SetPullMirrorOut {
        mirror: to_wire_out(hosted.did, &state),
        sync: None,
    })
}

/// Returns the current pull mirror configuration and status for a repository
/// (`org.tangled.temp.server.getPullMirror`).
pub async fn get_pull_mirror(
    svc: &KnotService,
    params: GetPullMirrorParams,
) -> CoreResult<GetPullMirrorOut> {
    let hosted = svc
        .registry
        .get_repo(&params.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    let mirror = svc
        .meta
        .get_pull_mirror(&hosted.did)
        .await?
        .map(|state| to_wire_out(hosted.did.clone(), &state));

    Ok(GetPullMirrorOut {
        repo: hosted.did,
        mirror,
    })
}

/// Removes a repository's pull mirror configuration, restoring normal
/// writability (`org.tangled.temp.server.deletePullMirror`).
pub async fn delete_pull_mirror(
    svc: &KnotService,
    input: DeletePullMirrorInput,
) -> CoreResult<DeletePullMirrorOut> {
    let hosted = svc
        .registry
        .get_repo(&input.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    let removed = svc.meta.delete_pull_mirror(&hosted.did).await?;

    Ok(DeletePullMirrorOut {
        repo: hosted.did,
        removed,
    })
}

/// Triggers an immediate pull mirror sync
/// (`org.tangled.temp.server.syncPullMirror`).
pub async fn sync_pull_mirror(
    svc: &KnotService,
    input: SyncPullMirrorInput,
) -> CoreResult<SyncPullMirrorOut> {
    let hosted = svc
        .registry
        .get_repo(&input.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    let state = svc
        .meta
        .get_pull_mirror(&hosted.did)
        .await?
        .ok_or_else(|| WireError::not_found("repository does not have a pull mirror configured"))?;
    let (updated_state, stats) = execute_mirror_sync(svc, &hosted, state).await?;

    Ok(SyncPullMirrorOut {
        repo: hosted.did.clone(),
        refs_updated: stats.refs_updated,
        objects_fetched: stats.objects_fetched,
        default_branch: stats.default_branch,
        mirror: to_wire_out(hosted.did, &updated_state),
    })
}

/// Runs a scheduled pull mirror sync during
/// [`maintenance::run_repo_maintenance_tick`] when a mirror is configured and
/// due at or before `now`.
pub async fn sync_due_pull_mirror(
    svc: &KnotService,
    repo_did: &RepoDid,
    now: UnixSeconds,
) -> CoreResult<bool> {
    let Some(state) = svc.meta.get_pull_mirror(repo_did).await? else {
        return Ok(false);
    };
    if state.next_sync_at > now {
        return Ok(false);
    }
    let Some(hosted) = svc.registry.get_repo(repo_did).await? else {
        return Ok(false);
    };

    match execute_mirror_sync(svc, &hosted, state).await {
        Ok(_) => Ok(true),
        Err(err) => {
            tracing::warn!(
                repo = %repo_did,
                error = %err,
                "scheduled pull mirror sync failed; backoff recorded"
            );
            Ok(false)
        }
    }
}

async fn execute_mirror_sync(
    svc: &KnotService,
    repo: &HostedRepo,
    mut state: PullMirrorState,
) -> CoreResult<(PullMirrorState, PullMirrorSyncStats)> {
    let now = svc.now_unix_seconds();
    let res = fetch_and_apply_mirror(svc, repo, &state).await;

    match res {
        Ok(stats) => {
            state.last_sync_at = Some(now);
            state.last_status = Some(PullMirrorSyncStatus::Ok);
            state.last_error = None;
            state.consecutive_failures = 0;
            state.next_sync_at = now.saturating_add_secs(state.interval_secs as i64);
            svc.meta.put_pull_mirror(&repo.did, state.clone()).await?;
            Ok((state, stats))
        }
        Err(err) => {
            state.last_sync_at = Some(now);
            state.last_status = Some(PullMirrorSyncStatus::Failed);
            state.last_error = Some(err.to_string());
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let backoff = maintenance::retry_backoff_secs(state.consecutive_failures);
            state.next_sync_at = now.saturating_add_secs(backoff);
            if let Err(persist_err) = svc.meta.put_pull_mirror(&repo.did, state).await {
                tracing::warn!(
                    repo = %repo.did,
                    error = %persist_err,
                    "failed to persist pull mirror failure status"
                );
            }
            Err(err)
        }
    }
}

fn collect_local_haves(current: &RefSnapshot) -> Vec<Oid> {
    let mut seen = HashSet::new();
    let mut haves = Vec::new();

    if let Some(&head_oid) = current.refs.get(&current.default_branch.head_ref())
        && !head_oid.is_null()
        && seen.insert(head_oid)
    {
        haves.push(head_oid);
    }

    for (name, &oid) in &current.refs {
        if haves.len() >= MAX_MIRROR_HAVES {
            break;
        }
        if (name.is_head() || name.is_tag()) && !oid.is_null() && seen.insert(oid) {
            haves.push(oid);
        }
    }

    haves
}

fn compute_mirror_ref_diff(
    current: &RefSnapshot,
    remote_refs: &BTreeMap<RefName, Oid>,
    remote_default_branch: Option<&BranchName>,
) -> (Vec<RefUpdate>, Option<BranchName>, RefSnapshot) {
    let mut ref_updates = Vec::new();
    let mut next_refs = BTreeMap::new();

    // Preserve internal/non-public refs (such as `refs/tngl/keep/*`).
    for (name, &oid) in &current.refs {
        if !(name.is_head() || name.is_tag()) {
            next_refs.insert(name.clone(), oid);
        }
    }

    // Mirror creates and advances (including upstream force-pushes).
    for (name, &new_oid) in remote_refs {
        next_refs.insert(name.clone(), new_oid);
        match current.refs.get(name).copied() {
            None => ref_updates.push(RefUpdate {
                name: name.clone(),
                transition: RefTransition::Create { new: new_oid },
            }),
            Some(old) if old != new_oid => ref_updates.push(RefUpdate {
                name: name.clone(),
                transition: RefTransition::Advance { old, new: new_oid },
            }),
            Some(_) => {}
        }
    }

    // Mirror deletions of public heads and tags removed upstream.
    for (name, &old_oid) in &current.refs {
        if (name.is_head() || name.is_tag()) && !remote_refs.contains_key(name) {
            ref_updates.push(RefUpdate {
                name: name.clone(),
                transition: RefTransition::Delete { old: old_oid },
            });
        }
    }

    let new_default_branch = remote_default_branch
        .filter(|b| *b != &current.default_branch)
        .cloned();
    let effective_default = new_default_branch
        .clone()
        .unwrap_or_else(|| current.default_branch.clone());

    (
        ref_updates,
        new_default_branch,
        RefSnapshot {
            default_branch: effective_default,
            refs: next_refs,
        },
    )
}

async fn fetch_and_apply_mirror(
    svc: &KnotService,
    repo: &HostedRepo,
    mirror: &PullMirrorState,
) -> CoreResult<PullMirrorSyncStats> {
    let url = Url::parse(&mirror.remote_url)
        .map_err(|err| WireError::invalid_request(format!("invalid mirror remote URL: {err}")))?;
    let discovery = discover_remote_refs(svc.http.as_ref(), &url, &mirror.auth).await?;
    if discovery.object_format != repo.object_format {
        return Err(WireError::invalid_request(format!(
            "mirror remote object format ({}) does not match repository format ({})",
            discovery.object_format, repo.object_format
        )));
    }

    let mut remote_refs = BTreeMap::new();
    let mut seen_remote_oids = HashSet::new();
    let mut unique_remote_oids = Vec::new();
    for remote_ref in &discovery.refs {
        let Some(oid) = remote_ref.oid else {
            continue;
        };
        let Ok(ref_name) = RefName::new(&remote_ref.name) else {
            continue;
        };
        if !(ref_name.is_head() || ref_name.is_tag()) {
            continue;
        }
        remote_refs.insert(ref_name, oid);
        if !oid.is_null() && seen_remote_oids.insert(oid) {
            unique_remote_oids.push(oid);
        }
    }
    let remote_default_branch = discovery.default_branch();

    let current = svc.meta.list_refs(&repo.did).await?;
    let (ref_updates, new_default_branch, next_refs) =
        compute_mirror_ref_diff(&current, &remote_refs, remote_default_branch.as_ref());

    // Fetch only OIDs not already present locally, negotiating incremental
    // delta packs via our current local ref tips as `have` lines.
    let missing_wants = if unique_remote_oids.is_empty() {
        Vec::new()
    } else {
        let present: HashSet<Oid> = svc
            .meta
            .lookup_objects(&repo.did, &unique_remote_oids, 0)
            .await?
            .into_iter()
            .map(|loc| loc.oid)
            .collect();
        unique_remote_oids
            .into_iter()
            .filter(|oid| !present.contains(oid))
            .collect()
    };

    if missing_wants.is_empty() && ref_updates.is_empty() && new_default_branch.is_none() {
        return Ok(PullMirrorSyncStats {
            refs_updated: 0,
            objects_fetched: 0,
            default_branch: None,
        });
    }

    let mut objects_fetched = 0u64;
    let mut remote_pack_cleanup: Option<String> = None;
    let push_pack = if missing_wants.is_empty() {
        None
    } else {
        let haves = collect_local_haves(&current);
        let pack_bytes = fetch_remote_pack(
            svc.http.as_ref(),
            &url,
            &mirror.auth,
            &discovery,
            &missing_wants,
            &haves,
            &svc.config.pack_limits,
        )
        .await?;
        let raw_len = pack_bytes.len() as u64;
        svc.enforce_storage_quota(repo, raw_len).await?;

        let pack_id = svc.next_tid().to_string();
        let reader = svc.pack_reader(repo);
        let ingested = ingest_pack(
            pack_bytes,
            &pack_id,
            repo.object_format,
            svc.config.pack_limits,
            Some(&reader),
            &missing_wants,
        )
        .await?;
        let byte_size = ingested.pack_bytes.len() as u64;
        if byte_size > raw_len {
            svc.enforce_storage_quota(repo, byte_size).await?;
        }
        objects_fetched = ingested.object_count;

        let (inline_bytes, remote_key) = compute::store_pack_inline_or_remote(
            svc.objects.as_ref(),
            &repo.did,
            &pack_id,
            ingested.pack_bytes,
        )
        .await?;
        remote_pack_cleanup = remote_key;

        let meta = PackMeta {
            pack_id,
            level: 0,
            byte_size,
            object_count: ingested.object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs: svc.now_unix_seconds(),
            clean: false,
        };
        Some(PushPack {
            meta,
            index: PackIndex::Inline {
                objects: ingested.objects,
                commits: ingested.commits,
            },
        })
    };

    let refs_updated = ref_updates.len() as u64;
    let commit_res = publish::commit_refs_push_and_notify(
        svc,
        &repo.did,
        repo.visibility,
        RefsPushCommit {
            next_refs,
            ref_updates: ref_updates.clone(),
            new_default_branch: new_default_branch.clone(),
            pack: push_pack,
            reflog: Some(ReflogContext {
                actor: None,
                source: ReflogSource::MirrorSync,
            }),
        },
    )
    .await;

    if let Err(err) = commit_res {
        if let Some(key) = remote_pack_cleanup {
            compute::delete_staged_objects_best_effort(svc, &repo.did, &[key]).await;
        }
        return Err(err);
    }

    if let Some(branch) = &new_default_branch {
        let patch = RepoPatch {
            default_branch: Some(branch.clone()),
            ..RepoPatch::default()
        };
        svc.registry.update_repo(&repo.did, patch).await?;
    }

    svc.sync_repo_storage_bytes(&repo.did).await;
    match svc.meta.list_pack_headers(&repo.did).await {
        Ok(packs) if should_compact(&packs, &svc.config.compaction_policy) => {
            if let Err(err) = svc.meta.schedule_compaction(&repo.did, 300).await {
                tracing::warn!(
                    repo = %repo.did,
                    error = %err,
                    "failed to schedule pack compaction after pull mirror sync"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                error = %err,
                "failed to inspect pack headers after pull mirror sync"
            );
        }
    }

    if mirror.emit_push_event && !ref_updates.is_empty() {
        commit::emit_push_event_best_effort(
            svc,
            &repo.did,
            repo.visibility,
            &repo.owner,
            &ref_updates,
            &[],
        )
        .await;
        let _ = spindle::notify_spindle_push_best_effort(svc, repo, &repo.owner, &ref_updates, &[])
            .await;
    }

    Ok(PullMirrorSyncStats {
        refs_updated,
        objects_fetched,
        default_branch: new_default_branch.map(BranchName::into_string),
    })
}
