//! Background repository maintenance sweepers for [`NativeKnot`]:
//! - transactional public outbox flushing
//! - LSM packfile compaction and orphan Git LFS garbage collection
//! - retired packfile garbage collection

use std::future::Future;

use http::StatusCode;
use prusik_git::{pack_object_key, should_compact};
use prusik_ports::{
    GitMetaReader, HostedRepo, ObjectStore, PortError, RegistryStore, RepoMetaStore,
};
use prusik_types::{RepoDid, Visibility};

use super::server::NativeKnot;
use crate::storage::repo::MaintenanceKind;

const RETIRED_PACK_RETRY_BACKOFF_SECS: i64 = 60;

impl NativeKnot {
    async fn sweep_repos<F, Fut>(&self, task: &'static str, mut on_repo: F) -> (usize, bool)
    where
        F: FnMut(HostedRepo) -> Fut,
        Fut: Future<Output = usize>,
    {
        let mut cursor: Option<String> = None;
        let mut total = 0usize;
        let mut completed = true;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "{task} failed to list repositories");
                    completed = false;
                    break;
                }
            };
            for repo in page.repos {
                total += on_repo(repo).await;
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
        mut on_repo: F,
    ) -> usize
    where
        F: FnMut(RepoDid, Option<u64>, Option<Visibility>) -> Fut,
        Fut: Future<Output = usize>,
    {
        if let Some(candidates) = self.meta.snapshot_dirty(kind) {
            let mut total = 0usize;
            for (repo_did, seen_gen) in candidates {
                total += on_repo(repo_did, Some(seen_gen), None).await;
            }
            return total;
        }

        let (total, completed) = self
            .sweep_repos(task, |repo| on_repo(repo.did, None, Some(repo.visibility)))
            .await;
        if completed {
            self.meta.finish_initial_scan(kind);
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
            self.meta.mark_dirty(kind, repo_did);
        } else if let Some(gen_id) = seen_gen {
            self.meta.clear_dirty_if_unchanged(kind, repo_did, gen_id);
        }
    }

    async fn sweep_retired_packs_for_repo(
        &self,
        repo_did: &RepoDid,
        now_secs: i64,
        seen_gen: Option<u64>,
    ) -> usize {
        let expired = match self.meta.expired_retiring_packs(repo_did, now_secs).await {
            Ok(packs) => packs,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to query expired packs"
                );
                self.meta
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
                && let Err(err) = self.objects.delete_batch(&remote_keys).await
            {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to delete objects; backing off"
                );
                let _ = self
                    .meta
                    .defer_retiring_packs(
                        repo_did,
                        pack_ids,
                        now_secs.saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS),
                    )
                    .await;
                self.meta
                    .mark_dirty(MaintenanceKind::RetiredPacks, repo_did);
                return 0;
            }

            match self.meta.delete_retired_packs(repo_did, pack_ids).await {
                Ok(n) => deleted = n,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "retired pack GC failed to delete SQLite pack rows"
                    );
                    self.meta
                        .mark_dirty(MaintenanceKind::RetiredPacks, repo_did);
                    return 0;
                }
            }
        }

        let has_more = self.meta.has_retiring_packs(repo_did).await.unwrap_or(true);
        self.finish_repo_maintenance(MaintenanceKind::RetiredPacks, repo_did, has_more, seen_gen);

        deleted
    }

    /// Deletes expired `PackState::Retiring` packs across repositories with
    /// pending retired packs (performing a one-time full registry scan on disk
    /// startup, then touching only mutated/active repositories).
    ///
    /// Returns the total number of retired pack rows permanently removed.
    pub async fn sweep_retired_packs(&self) -> usize {
        let now_secs = self.service.clock().now_unix_seconds();
        self.run_maintenance_sweep(
            MaintenanceKind::RetiredPacks,
            "retired pack GC",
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
        let due = match self.meta.take_due_compaction(repo_did, now_secs).await {
            Ok(due) => due,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "compaction sweep failed to check schedule"
                );
                self.meta.mark_dirty(MaintenanceKind::Compaction, repo_did);
                return 0;
            }
        };
        let needs_compact = if due {
            true
        } else {
            match self.meta.list_pack_headers(repo_did).await {
                Ok(packs) => should_compact(&packs, &self.service.config().compaction_policy),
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
                    self.meta.mark_dirty(MaintenanceKind::Compaction, repo_did);
                    return 0;
                }
            }
        };
        if !needs_compact {
            self.sweep_due_lfs_for_repo(repo_did, now_secs, seen_gen.is_none())
                .await;
            let scheduled = self
                .meta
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

        match self.service.run_compaction(repo_did).await {
            Ok(summary) => {
                self.sweep_due_lfs_for_repo(repo_did, now_secs, seen_gen.is_none())
                    .await;
                let still_scheduled = self
                    .meta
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
                        packs_merged = summary.packs_merged,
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
                        .meta
                        .schedule_compaction(repo_did, RETIRED_PACK_RETRY_BACKOFF_SECS as u64)
                        .await;
                }
                if seen_gen.is_none() && err.status() != StatusCode::NOT_FOUND {
                    let retry_at = self
                        .service
                        .clock()
                        .now_unix_seconds()
                        .saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS);
                    self.meta.schedule_lfs_unverified(repo_did, retry_at);
                    self.meta.schedule_lfs_unreferenced(repo_did, retry_at);
                }
                self.meta.mark_dirty(MaintenanceKind::Compaction, repo_did);
                0
            }
        }
    }

    async fn sweep_due_lfs_for_repo(&self, repo_did: &RepoDid, now_secs: i64, force_full: bool) {
        let (due_unverified, due_unreferenced) =
            self.meta.take_due_lfs_sweeps_for_repo(repo_did, now_secs);
        let run_unverified = force_full || due_unverified;
        let run_unreferenced = force_full || due_unreferenced;
        if run_unverified || run_unreferenced {
            self.sweep_lfs_for_repo(repo_did, run_unverified, run_unreferenced)
                .await;
        }
    }

    async fn sweep_lfs_for_repo(
        &self,
        repo_did: &RepoDid,
        run_unverified: bool,
        run_unreferenced: bool,
    ) {
        if run_unverified {
            match self.service.sweep_unverified_lfs(repo_did).await {
                Ok(outcome) => {
                    if outcome.deleted > 0 {
                        tracing::debug!(
                            repo = %repo_did,
                            deleted = outcome.deleted,
                            "swept unverified LFS objects"
                        );
                    }
                    if let Some(next_due) = outcome.next_due_at {
                        self.meta.schedule_lfs_unverified(repo_did, next_due.get());
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "background unverified LFS sweep failed"
                    );
                    if err.status() != StatusCode::NOT_FOUND {
                        self.meta.schedule_lfs_unverified(
                            repo_did,
                            self.service
                                .clock()
                                .now_unix_seconds()
                                .saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS),
                        );
                    }
                }
            }
        }
        if run_unreferenced {
            match self.service.sweep_unreferenced_lfs(repo_did).await {
                Ok(outcome) => {
                    if outcome.deleted > 0 {
                        tracing::debug!(
                            repo = %repo_did,
                            deleted = outcome.deleted,
                            "swept unreferenced LFS objects"
                        );
                    }
                    if let Some(next_due) = outcome.next_due_at {
                        self.meta
                            .schedule_lfs_unreferenced(repo_did, next_due.get());
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "background unreferenced LFS sweep failed"
                    );
                    if err.status() != StatusCode::NOT_FOUND {
                        self.meta.schedule_lfs_unreferenced(
                            repo_did,
                            self.service
                                .clock()
                                .now_unix_seconds()
                                .saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS),
                        );
                    }
                }
            }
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
        let now_secs = self.service.clock().now_unix_seconds();
        let compacted = self
            .run_maintenance_sweep(
                MaintenanceKind::Compaction,
                "compaction sweep",
                |repo_did, seen_gen, _| async move {
                    self.sweep_compaction_for_repo(&repo_did, now_secs, seen_gen)
                        .await
                },
            )
            .await;

        for (repo_did, run_unverified, run_unreferenced) in self.meta.take_due_lfs_sweeps(now_secs)
        {
            self.sweep_lfs_for_repo(&repo_did, run_unverified, run_unreferenced)
                .await;
        }

        compacted
    }

    async fn flush_repo_outbox(&self, repo: &RepoDid) -> usize {
        let pending = match self.meta.outbox_pending(repo, 256).await {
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
            if entry.delivered || entry.visibility != Visibility::Public {
                continue;
            }
            match self
                .service
                .firehose()
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await
            {
                Ok(_) => {
                    if let Err(err) = self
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
                    let now = self.service.clock().now_unix_seconds();
                    match self
                        .meta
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
            None => match self.meta.get_repo(repo_did).await {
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
                    self.meta.mark_dirty(MaintenanceKind::Outbox, repo_did);
                    return 0;
                }
            },
        }

        let delivered = self.flush_repo_outbox(repo_did).await;
        let has_pending = self
            .meta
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
        self.run_maintenance_sweep(
            MaintenanceKind::Outbox,
            "outbox sweep",
            |repo_did, seen_gen, visibility| async move {
                self.flush_outbox_for_repo(&repo_did, visibility, seen_gen)
                    .await
            },
        )
        .await
    }
}
