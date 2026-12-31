//! Unified per-repository background maintenance engine shared across native
//! (`prusik`) and Cloudflare Workers (`prusik-wasm` / `RepoDO` alarms)
//! runtimes.
//!
//! Drives all four per-repo maintenance stages in one deterministic tick:
//! 1. Public outbox retry flush to [`prusik_ports::FirehoseHub`]
//! 2. Due LSM packfile compaction & reachability GC
//! 3. Expired retired packfile GC from object storage and SQLite
//! 4. Due unverified and unreferenced Git LFS garbage collection sweeps

use prusik_git::{bundle_object_key, pack_object_key, should_compact};
use prusik_ports::PackState;
use prusik_types::{RepoDid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::KnotService;
use crate::domain::{compute, lfs, mirror};
use crate::http_types::CoreResult;

const OUTBOX_FLUSH_BATCH_LIMIT: u32 = 32;
const RETIRED_PACKS_GC_BATCH_LIMIT: u32 = 64;
const BASE_RETRY_BACKOFF_SECS: i64 = 30;
const MAX_RETRY_BACKOFF_SECS: i64 = 3_600;
const LFS_SWEEP_RETRY_BACKOFF_SECS: i64 = 60;
const COMPACTION_SCHEDULE_DELAY_SECS: u64 = 300;

/// Summary returned by [`run_repo_maintenance_tick`] for scheduling the next
/// per-repository wake-up (native scheduler or Durable Object alarm).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceTickOutcome {
    pub outbox_flushed: u64,
    pub compaction_ran: bool,
    pub retired_packs_deleted: u64,
    pub lfs_unverified_deleted: u64,
    pub lfs_unreferenced_deleted: u64,
    #[serde(default)]
    pub mirror_synced: bool,
    pub next_due_at: Option<UnixSeconds>,
}

/// Computes exponential retry backoff: `30 * 2^(attempts - 1)`, capped at
/// `3,600` seconds (1 hour).
pub(crate) fn retry_backoff_secs(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(8);
    BASE_RETRY_BACKOFF_SECS
        .saturating_mul(1i64 << shift)
        .min(MAX_RETRY_BACKOFF_SECS)
}

/// Inspects active pack headers for `repo_did` and schedules LSM compaction
/// best-effort when the configured [`prusik_git::CompactionPolicy`] thresholds
/// are met.
pub(crate) async fn schedule_compaction_if_needed(
    svc: &KnotService,
    repo_did: &RepoDid,
    context: &str,
) {
    match svc.meta.list_pack_headers(repo_did).await {
        Ok(packs) if should_compact(&packs, &svc.config.compaction_policy) => {
            if let Err(err) = svc
                .meta
                .schedule_compaction(repo_did, COMPACTION_SCHEDULE_DELAY_SECS)
                .await
            {
                tracing::warn!(
                    repo = %repo_did,
                    context,
                    error = %err,
                    "failed to schedule pack compaction"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %repo_did,
                context,
                error = %err,
                "failed to inspect pack headers for compaction scheduling"
            );
        }
    }
}

/// Flushes up to 32 due undelivered public outbox frames for `repo_did` to
/// [`prusik_ports::FirehoseHub`], marking delivered rows and recording
/// exponential retry backoff (`30 * 2^(attempts - 1)`, capped at `3600s`) on
/// transient failures.
pub async fn flush_repo_outbox(svc: &KnotService, repo_did: &RepoDid) -> CoreResult<u64> {
    let now = svc.now_unix_seconds();
    let pending = svc
        .meta
        .list_pending_outbox(repo_did, now, OUTBOX_FLUSH_BATCH_LIMIT)
        .await?;

    let mut flushed = 0u64;
    for entry in pending {
        match svc
            .firehose
            .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
            .await
        {
            Ok(_) => {
                if let Err(err) = svc
                    .meta
                    .mark_outbox_delivered(&entry.repo_did, entry.rev)
                    .await
                {
                    tracing::warn!(
                        repo = %entry.repo_did,
                        rev = %entry.rev,
                        error = %err,
                        "outbox flush delivered frame but failed to mark row delivered"
                    );
                } else {
                    flushed = flushed.saturating_add(1);
                }
            }
            Err(err) => {
                let next_attempts = entry.attempts.saturating_add(1);
                let next_retry_at = now.saturating_add_secs(retry_backoff_secs(next_attempts));
                tracing::warn!(
                    repo = %entry.repo_did,
                    rev = %entry.rev,
                    attempts = next_attempts,
                    next_retry_at = next_retry_at.get(),
                    error = %err,
                    "outbox frame delivery failed; scheduling exponential backoff retry"
                );
                if let Err(record_err) = svc
                    .meta
                    .record_outbox_failure(&entry.repo_did, entry.rev, next_retry_at)
                    .await
                {
                    tracing::warn!(
                        repo = %entry.repo_did,
                        rev = %entry.rev,
                        error = %record_err,
                        "failed to persist outbox failure backoff"
                    );
                }
            }
        }
    }

    Ok(flushed)
}

/// Executes one complete per-repository maintenance tick covering public outbox
/// flushing, due LSM compaction, expired retired packfile GC, and due
/// unverified/unreferenced LFS sweeps, returning the authoritative
/// `next_due_at` timestamp from [`prusik_ports::RepoMetaStore`].
pub async fn run_repo_maintenance_tick(
    svc: &KnotService,
    repo_did: &RepoDid,
) -> CoreResult<MaintenanceTickOutcome> {
    let now = svc.now_unix_seconds();
    let mut state = svc.meta.get_maintenance_state(repo_did).await?;
    let mut state_dirty = false;

    // 1. Public outbox flush.
    let outbox_flushed = flush_repo_outbox(svc, repo_did).await?;

    // 2. Due LSM compaction.
    let mut compaction_ran = false;
    let compaction_retry_ready = state
        .compaction_next_retry_at
        .is_none_or(|retry_at| retry_at <= now);
    if compaction_retry_ready {
        let scheduled_due = svc.meta.take_due_compaction(repo_did, now).await?;
        let due = scheduled_due || state.compaction_next_retry_at.is_some();
        if due {
            let packs = svc.meta.list_pack_headers(repo_did).await?;
            let has_active_packs = packs.iter().any(|p| p.state == PackState::Active);
            if !has_active_packs {
                if state.compaction_retry_count != 0 || state.compaction_next_retry_at.is_some() {
                    state.compaction_retry_count = 0;
                    state.compaction_next_retry_at = None;
                    state_dirty = true;
                }
            } else {
                match compute::run_compaction(svc, repo_did).await {
                    Ok(summary) => {
                        compaction_ran = summary.new_pack_id.is_some();
                        if state.compaction_retry_count != 0
                            || state.compaction_next_retry_at.is_some()
                        {
                            state.compaction_retry_count = 0;
                            state.compaction_next_retry_at = None;
                            state_dirty = true;
                        }
                    }
                    Err(err) => {
                        state.compaction_retry_count =
                            state.compaction_retry_count.saturating_add(1);
                        let backoff = retry_backoff_secs(state.compaction_retry_count);
                        let retry_at = now.saturating_add_secs(backoff);
                        state.compaction_next_retry_at = Some(retry_at);
                        state_dirty = true;
                        tracing::warn!(
                            repo = %repo_did,
                            attempts = state.compaction_retry_count,
                            next_retry_at = retry_at.get(),
                            error = %err,
                            "repository compaction failed; scheduling exponential backoff retry"
                        );
                        if let Err(sched_err) =
                            svc.meta.schedule_compaction(repo_did, backoff as u64).await
                        {
                            tracing::warn!(
                                repo = %repo_did,
                                error = %sched_err,
                                "failed to reschedule compaction after failure"
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Expired retired packs GC.
    let mut retired_packs_deleted = 0u64;
    let retired_retry_ready = state
        .retired_packs_next_retry_at
        .is_none_or(|retry_at| retry_at <= now);
    if retired_retry_ready {
        let expired = svc
            .meta
            .expired_retiring_packs(repo_did, now, Some(RETIRED_PACKS_GC_BATCH_LIMIT))
            .await?;
        if expired.is_empty() {
            if state.retired_packs_retry_count != 0 || state.retired_packs_next_retry_at.is_some() {
                state.retired_packs_retry_count = 0;
                state.retired_packs_next_retry_at = None;
                state_dirty = true;
            }
        } else {
            let pack_ids: Vec<String> = expired.iter().map(|p| p.pack_id.clone()).collect();
            let mut remote_keys = Vec::new();
            for pack in &expired {
                if pack.inline_bytes.is_none() {
                    remote_keys.push(pack_object_key(repo_did, &pack.pack_id));
                    if pack.level >= 1 {
                        remote_keys.push(bundle_object_key(repo_did, &pack.pack_id));
                    }
                }
            }

            let remote_delete_res = if remote_keys.is_empty() {
                Ok(())
            } else {
                svc.objects.delete_batch(&remote_keys).await
            };

            match remote_delete_res {
                Ok(()) => {
                    retired_packs_deleted =
                        svc.meta.delete_retired_packs(repo_did, &pack_ids).await?;
                    if retired_packs_deleted > 0 {
                        svc.sync_repo_storage_bytes(repo_did).await;
                    }
                    if state.retired_packs_retry_count != 0
                        || state.retired_packs_next_retry_at.is_some()
                    {
                        state.retired_packs_retry_count = 0;
                        state.retired_packs_next_retry_at = None;
                        state_dirty = true;
                    }
                }
                Err(err) => {
                    state.retired_packs_retry_count =
                        state.retired_packs_retry_count.saturating_add(1);
                    let backoff = retry_backoff_secs(state.retired_packs_retry_count);
                    let retry_at = now.saturating_add_secs(backoff);
                    state.retired_packs_next_retry_at = Some(retry_at);
                    state_dirty = true;
                    tracing::warn!(
                        repo = %repo_did,
                        attempts = state.retired_packs_retry_count,
                        next_retry_at = retry_at.get(),
                        error = %err,
                        "retired pack object deletion failed; deferring packs with backoff"
                    );
                    if let Err(defer_err) = svc
                        .meta
                        .defer_retiring_packs(repo_did, &pack_ids, retry_at)
                        .await
                    {
                        tracing::warn!(
                            repo = %repo_did,
                            error = %defer_err,
                            "failed to defer retiring packs after object deletion error"
                        );
                    }
                }
            }
        }
    }

    // 4. Due unverified & unreferenced LFS sweeps.
    let mut lfs_unverified_deleted = 0u64;
    if state.lfs_unverified_due_at.is_some_and(|due| due <= now) {
        match lfs::sweep_unverified_lfs(svc, repo_did).await {
            Ok(outcome) => {
                lfs_unverified_deleted = outcome.deleted;
                state.lfs_unverified_due_at = outcome.next_due_at;
                state_dirty = true;
            }
            Err(err) => {
                let retry_at = now.saturating_add_secs(LFS_SWEEP_RETRY_BACKOFF_SECS);
                state.lfs_unverified_due_at = Some(retry_at);
                state_dirty = true;
                tracing::warn!(
                    repo = %repo_did,
                    next_retry_at = retry_at.get(),
                    error = %err,
                    "unverified LFS sweep failed; scheduling retry"
                );
            }
        }
    }

    let mut lfs_unreferenced_deleted = 0u64;
    if state.lfs_unreferenced_due_at.is_some_and(|due| due <= now) {
        match lfs::sweep_unreferenced_lfs(svc, repo_did).await {
            Ok(outcome) => {
                lfs_unreferenced_deleted = outcome.deleted;
                state.lfs_unreferenced_due_at = outcome.next_due_at;
                state_dirty = true;
            }
            Err(err) => {
                let retry_at = now.saturating_add_secs(LFS_SWEEP_RETRY_BACKOFF_SECS);
                state.lfs_unreferenced_due_at = Some(retry_at);
                state_dirty = true;
                tracing::warn!(
                    repo = %repo_did,
                    next_retry_at = retry_at.get(),
                    error = %err,
                    "unreferenced LFS sweep failed; scheduling retry"
                );
            }
        }
    }

    if state_dirty {
        svc.meta.put_maintenance_state(repo_did, state).await?;
    }

    // 5. Due scheduled pull mirror sync.
    let mirror_synced = mirror::sync_due_pull_mirror(svc, repo_did, now).await?;

    // 6. Authoritative next maintenance timestamp across all tables.
    let next_due_at = svc.meta.next_maintenance_due_at(repo_did).await?;

    Ok(MaintenanceTickOutcome {
        outbox_flushed,
        compaction_ran,
        retired_packs_deleted,
        lfs_unverified_deleted,
        lfs_unreferenced_deleted,
        mirror_synced,
        next_due_at,
    })
}
