//! Background repository maintenance sweepers for [`NativeKnot`]:
//! - transactional public outbox flushing
//! - LSM packfile compaction and orphan Git LFS garbage collection
//! - retired packfile garbage collection

use std::future::Future;

use http::StatusCode;
use prusik_core::domain::compute::run_compaction;
use prusik_core::domain::lfs::{sweep_unreferenced_lfs, sweep_unverified_lfs};
use prusik_git::{pack_object_key, should_compact};
use prusik_ports::{HostedRepo, PortError};
use prusik_types::{RepoDid, Visibility};
use tokio_util::sync::CancellationToken;

use super::server::NativeKnot;
use crate::storage::repo::MaintenanceKind;

const MAINTENANCE_RETRY_BACKOFF_SECS: i64 = 60;

#[derive(Clone, Copy)]
enum LfsSweepKind {
    Unverified,
    Unreferenced,
}

impl LfsSweepKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Unreferenced => "unreferenced",
        }
    }
}

impl NativeKnot {
    async fn sweep_repos<F, Fut>(
        &self,
        task: &'static str,
        shutdown: &CancellationToken,
        mut on_repo: F,
    ) -> (usize, bool)
    where
        F: FnMut(HostedRepo) -> Fut,
        Fut: Future<Output = usize>,
    {
        let mut cursor: Option<String> = None;
        let mut total = 0usize;
        let mut completed = true;

        loop {
            if shutdown.is_cancelled() {
                completed = false;
                break;
            }
            let page = match self
                .service
                .registry
                .list_repos(cursor.as_deref(), 200)
                .await
            {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "{task} failed to list repositories");
                    completed = false;
                    break;
                }
            };
            for repo in page.repos {
                if shutdown.is_cancelled() {
                    completed = false;
                    break;
                }
                total += on_repo(repo).await;
            }
            if !completed {
                break;
            }
            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = Some(next);
        }

        (total, completed)
    }

    async fn run_maintenance_sweep<F, Fut>(
        &self,
        kind: MaintenanceKind,
        task: &'static str,
        shutdown: &CancellationToken,
        mut on_repo: F,
    ) -> usize
    where
        F: FnMut(RepoDid, Option<u64>, Option<Visibility>) -> Fut,
        Fut: Future<Output = usize>,
    {
        if let Some(candidates) = self.maintenance_meta.snapshot_dirty(kind) {
            let mut total = 0usize;
            for (repo_did, seen_gen) in candidates {
                if shutdown.is_cancelled() {
                    break;
                }
                total += on_repo(repo_did, Some(seen_gen), None).await;
            }

            return total;
        }

        let (total, completed) = self
            .sweep_repos(task, shutdown, |repo| {
                on_repo(repo.did, None, Some(repo.visibility))
            })
            .await;
        if completed {
            self.maintenance_meta.finish_initial_scan(kind);
        }

        total
    }

    fn finish_repo_maintenance(
        &self,
        kind: MaintenanceKind,
        repo_did: &RepoDid,
        still_pending: bool,
        seen_gen: Option<u64>,
    ) {
        if still_pending {
            self.maintenance_meta.mark_dirty(kind, repo_did);
        } else if let Some(gen_id) = seen_gen {
            self.maintenance_meta
                .clear_dirty_if_unchanged(kind, repo_did, gen_id);
        }
    }

    async fn sweep_retired_packs_for_repo(
        &self,
        repo_did: &RepoDid,
        now_secs: i64,
        seen_gen: Option<u64>,
    ) -> usize {
        let expired = match self
            .maintenance_meta
            .expired_retiring_packs(repo_did, now_secs)
            .await
        {
            Ok(packs) => packs,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to query expired packs"
                );
                self.maintenance_meta
                    .mark_dirty(MaintenanceKind::RetiredPacks, repo_did);
                return 0;
            }
        };

        let mut deleted = 0usize;
        if !expired.is_empty() {
            let pack_ids: Vec<String> = expired.iter().map(|p| p.pack_id.clone()).collect();
            let remote_keys: Vec<String> = expired
                .iter()
                .filter(|p| p.inline_bytes.is_none())
                .map(|p| pack_object_key(repo_did, &p.pack_id))
                .collect();

            if !remote_keys.is_empty()
                && let Err(err) = self.service.objects.delete_batch(&remote_keys).await
            {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to delete objects; backing off"
                );
                let _ = self
                    .maintenance_meta
                    .defer_retiring_packs(
                        repo_did,
                        pack_ids,
                        now_secs.saturating_add(MAINTENANCE_RETRY_BACKOFF_SECS),
                    )
                    .await;
                self.maintenance_meta
                    .mark_dirty(MaintenanceKind::RetiredPacks, repo_did);
                return 0;
            }

            match self
                .maintenance_meta
                .delete_retired_packs(repo_did, pack_ids)
                .await
            {
                Ok(n) => deleted = n,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "retired pack GC failed to delete SQLite pack rows"
                    );
                    self.maintenance_meta
                        .mark_dirty(MaintenanceKind::RetiredPacks, repo_did);
                    return 0;
                }
            }
        }

        let has_more = self
            .maintenance_meta
            .has_retiring_packs(repo_did)
            .await
            .unwrap_or(true);
        self.finish_repo_maintenance(MaintenanceKind::RetiredPacks, repo_did, has_more, seen_gen);

        deleted
    }

    /// Deletes expired `PackState::Retiring` packs across repositories with
    /// pending retired packs (performing a one-time full registry scan on disk
    /// startup, then touching only mutated/active repositories).
    ///
    /// Returns the total number of retired pack rows permanently removed.
    pub async fn sweep_retired_packs(&self) -> usize {
        self.sweep_retired_packs_until(&CancellationToken::new())
            .await
    }

    pub(super) async fn sweep_retired_packs_until(&self, shutdown: &CancellationToken) -> usize {
        let now_secs = self.service.clock.now_unix_seconds();

        self.run_maintenance_sweep(
            MaintenanceKind::RetiredPacks,
            "retired pack GC",
            shutdown,
            |repo_did, seen_gen, _| async move {
                self.sweep_retired_packs_for_repo(&repo_did, now_secs, seen_gen)
                    .await
            },
        )
        .await
    }

    async fn sweep_compaction_for_repo(
        &self,
        repo_did: &RepoDid,
        now_secs: i64,
        seen_gen: Option<u64>,
    ) -> usize {
        let due = match self
            .maintenance_meta
            .take_due_compaction(repo_did, now_secs)
            .await
        {
            Ok(due) => due,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "compaction sweep failed to check schedule"
                );
                self.maintenance_meta
                    .mark_dirty(MaintenanceKind::Compaction, repo_did);
                return 0;
            }
        };

        let needs_compact = if due {
            true
        } else {
            match self.service.meta.list_pack_headers(repo_did).await {
                Ok(packs) => should_compact(&packs, &self.service.config.compaction_policy),
                Err(PortError::NotFound(_)) => {
                    self.finish_repo_maintenance(
                        MaintenanceKind::Compaction,
                        repo_did,
                        false,
                        seen_gen,
                    );
                    return 0;
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "compaction sweep failed to list pack headers"
                    );
                    self.maintenance_meta
                        .mark_dirty(MaintenanceKind::Compaction, repo_did);
                    return 0;
                }
            }
        };

        if !needs_compact {
            self.sweep_due_lfs_for_repo(repo_did, now_secs, seen_gen.is_none())
                .await;
            let scheduled = self
                .maintenance_meta
                .has_scheduled_compaction(repo_did)
                .await
                .unwrap_or(true);
            self.finish_repo_maintenance(
                MaintenanceKind::Compaction,
                repo_did,
                scheduled,
                seen_gen,
            );
            return 0;
        }

        match run_compaction(&self.service, repo_did).await {
            Ok(summary) => {
                // `run_compaction` is decoupled from LFS GC; run best-effort
                // unverified + unreferenced sweeps explicitly after compaction
                // (also consuming any due LFS schedule for this repo).
                self.sweep_due_lfs_for_repo(repo_did, now_secs, true).await;
                let still_scheduled = self
                    .maintenance_meta
                    .has_scheduled_compaction(repo_did)
                    .await
                    .unwrap_or(true);
                self.finish_repo_maintenance(
                    MaintenanceKind::Compaction,
                    repo_did,
                    still_scheduled,
                    seen_gen,
                );

                if summary.new_pack_id.is_some() {
                    tracing::info!(
                        repo = %repo_did,
                        packs_retired = summary.packs_retired,
                        objects_kept = summary.objects_kept,
                        objects_pruned = summary.objects_pruned,
                        "compacted repository packfiles"
                    );
                    1
                } else {
                    0
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "background pack compaction failed"
                );
                if due {
                    let _ = self
                        .service
                        .meta
                        .schedule_compaction(repo_did, MAINTENANCE_RETRY_BACKOFF_SECS as u64)
                        .await;
                }
                if seen_gen.is_none() && err.status() != StatusCode::NOT_FOUND {
                    let retry_at = self
                        .service
                        .clock
                        .now_unix_seconds()
                        .saturating_add(MAINTENANCE_RETRY_BACKOFF_SECS);
                    self.maintenance_meta
                        .schedule_lfs_unverified(repo_did, retry_at);
                    self.maintenance_meta
                        .schedule_lfs_unreferenced(repo_did, retry_at);
                }
                self.maintenance_meta
                    .mark_dirty(MaintenanceKind::Compaction, repo_did);
                0
            }
        }
    }

    async fn sweep_due_lfs_for_repo(&self, repo_did: &RepoDid, now_secs: i64, force_full: bool) {
        let (due_unverified, due_unreferenced) = self
            .maintenance_meta
            .take_due_lfs_sweeps_for_repo(repo_did, now_secs);
        let run_unverified = force_full || due_unverified;
        let run_unreferenced = force_full || due_unreferenced;
        if run_unverified || run_unreferenced {
            self.sweep_lfs_for_repo(repo_did, run_unverified, run_unreferenced)
                .await;
        }
    }

    fn schedule_lfs_sweep(&self, repo_did: &RepoDid, kind: LfsSweepKind, due_at_secs: i64) {
        match kind {
            LfsSweepKind::Unverified => self
                .maintenance_meta
                .schedule_lfs_unverified(repo_did, due_at_secs),
            LfsSweepKind::Unreferenced => self
                .maintenance_meta
                .schedule_lfs_unreferenced(repo_did, due_at_secs),
        }
    }

    async fn run_lfs_sweep(&self, repo_did: &RepoDid, kind: LfsSweepKind) {
        let result = match kind {
            LfsSweepKind::Unverified => sweep_unverified_lfs(&self.service, repo_did).await,
            LfsSweepKind::Unreferenced => sweep_unreferenced_lfs(&self.service, repo_did).await,
        };

        match result {
            Ok(outcome) => {
                if outcome.deleted > 0 {
                    tracing::debug!(
                        repo = %repo_did,
                        kind = kind.label(),
                        deleted = outcome.deleted,
                        "swept orphan LFS objects"
                    );
                }
                if let Some(next_due) = outcome.next_due_at {
                    self.schedule_lfs_sweep(repo_did, kind, next_due.get());
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    kind = kind.label(),
                    error = %err,
                    "background LFS sweep failed"
                );
                if err.status() != StatusCode::NOT_FOUND {
                    let retry_at = self
                        .service
                        .clock
                        .now_unix_seconds()
                        .saturating_add(MAINTENANCE_RETRY_BACKOFF_SECS);
                    self.schedule_lfs_sweep(repo_did, kind, retry_at);
                }
            }
        }
    }

    async fn sweep_lfs_for_repo(
        &self,
        repo_did: &RepoDid,
        run_unverified: bool,
        run_unreferenced: bool,
    ) {
        if run_unverified {
            self.run_lfs_sweep(repo_did, LfsSweepKind::Unverified).await;
        }
        if run_unreferenced {
            self.run_lfs_sweep(repo_did, LfsSweepKind::Unreferenced)
                .await;
        }
    }

    /// Runs due scheduled compactions, L0 threshold-triggered compactions, and
    /// due orphan Git LFS sweeps across repositories with pending/recent pack
    /// or LFS activity (performing a one-time full registry scan on disk
    /// startup, then avoiding unnecessary opens of idle untouched
    /// repositories).
    ///
    /// Returns the number of repositories compacted.
    pub async fn sweep_compactions(&self) -> usize {
        self.sweep_compactions_until(&CancellationToken::new())
            .await
    }

    pub(super) async fn sweep_compactions_until(&self, shutdown: &CancellationToken) -> usize {
        let now_secs = self.service.clock.now_unix_seconds();
        let compacted = self
            .run_maintenance_sweep(
                MaintenanceKind::Compaction,
                "compaction sweep",
                shutdown,
                |repo_did, seen_gen, _| async move {
                    self.sweep_compaction_for_repo(&repo_did, now_secs, seen_gen)
                        .await
                },
            )
            .await;

        for (repo_did, run_unverified, run_unreferenced) in
            self.maintenance_meta.take_due_lfs_sweeps(now_secs)
        {
            if shutdown.is_cancelled() {
                break;
            }
            self.sweep_lfs_for_repo(&repo_did, run_unverified, run_unreferenced)
                .await;
        }

        compacted
    }

    async fn flush_repo_outbox(&self, repo: &RepoDid) -> usize {
        let pending = match self.maintenance_meta.outbox_pending(repo, 256).await {
            Ok(entries) => entries,
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "outbox flush failed to load pending entries"
                );
                return 0;
            }
        };

        let mut delivered = 0usize;
        for entry in pending {
            match self
                .service
                .firehose
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await
            {
                Ok(_) => {
                    if let Err(err) = self
                        .service
                        .meta
                        .mark_outbox_delivered(&entry.repo_did, &entry.rev)
                        .await
                    {
                        tracing::warn!(
                            repo = %entry.repo_did,
                            rev = %entry.rev,
                            error = %err,
                            "outbox flush delivered frame but failed to remove outbox row"
                        );
                    } else {
                        delivered += 1;
                    }
                }
                Err(err) => {
                    let now = self.service.clock.now_unix_seconds();
                    match self
                        .maintenance_meta
                        .record_outbox_failure(&entry.repo_did, entry.rev, now)
                        .await
                    {
                        Ok(Some((attempts, next_retry_at))) => {
                            tracing::warn!(
                                repo = %entry.repo_did,
                                rev = %entry.rev,
                                attempts,
                                next_retry_at,
                                error = %err,
                                "outbox frame delivery failed; scheduled exponential backoff retry"
                            );
                        }
                        Ok(None) => {}
                        Err(backoff_err) => {
                            tracing::warn!(
                                repo = %entry.repo_did,
                                rev = %entry.rev,
                                error = %err,
                                backoff_error = %backoff_err,
                                "outbox frame delivery failed and backoff update failed"
                            );
                        }
                    }
                }
            }
        }

        delivered
    }

    async fn flush_outbox_for_repo(
        &self,
        repo_did: &RepoDid,
        known_visibility: Option<Visibility>,
        seen_gen: Option<u64>,
    ) -> usize {
        match known_visibility {
            Some(Visibility::Public) => {}
            Some(_) => return 0,
            None => match self.service.meta.get_repo(repo_did).await {
                Ok(Some(repo)) if repo.visibility == Visibility::Public => {}
                Ok(Some(_) | None) => {
                    self.finish_repo_maintenance(
                        MaintenanceKind::Outbox,
                        repo_did,
                        false,
                        seen_gen,
                    );
                    return 0;
                }
                Err(_) => {
                    self.maintenance_meta
                        .mark_dirty(MaintenanceKind::Outbox, repo_did);
                    return 0;
                }
            },
        }

        let delivered = self.flush_repo_outbox(repo_did).await;
        let has_pending = self
            .maintenance_meta
            .has_pending_public_outbox(repo_did)
            .await
            .unwrap_or(true);
        self.finish_repo_maintenance(MaintenanceKind::Outbox, repo_did, has_pending, seen_gen);

        delivered
    }

    /// Flushes any pending public outbox frames across hosted public
    /// repositories (performing a one-time full registry scan on disk startup,
    /// then touching only repositories with pending/recent public outboxes).
    ///
    /// Returns the total number of outbox entries delivered across all
    /// repositories.
    pub async fn flush_all_outboxes(&self) -> usize {
        self.flush_all_outboxes_until(&CancellationToken::new())
            .await
    }

    pub(super) async fn flush_all_outboxes_until(&self, shutdown: &CancellationToken) -> usize {
        self.run_maintenance_sweep(
            MaintenanceKind::Outbox,
            "outbox sweep",
            shutdown,
            |repo_did, seen_gen, visibility| async move {
                self.flush_outbox_for_repo(&repo_did, visibility, seen_gen)
                    .await
            },
        )
        .await
    }
}
