//! Multi-repository background maintenance scheduler for [`NativeKnot`],
//! delegating all per-repository maintenance work (outbox flush, LSM
//! compaction, retired packfile GC, and orphan Git LFS sweeps) to
//! [`prusik_core::run_repo_maintenance_tick`] and
//! [`prusik_core::flush_repo_outbox`].

use std::future::Future;

use http::StatusCode;
use prusik_core::{MaintenanceTickOutcome, flush_repo_outbox, run_repo_maintenance_tick};
use prusik_ports::PortError;
use prusik_types::RepoDid;
use tokio_util::sync::CancellationToken;

use super::server::NativeKnot;

/// Aggregate counts produced by a multi-repository
/// [`NativeKnot::sweep_maintenance`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceSweepSummary {
    pub outbox_flushed: u64,
    pub repos_compacted: usize,
    pub retired_packs_deleted: u64,
    pub lfs_unverified_deleted: u64,
    pub lfs_unreferenced_deleted: u64,
}

impl MaintenanceSweepSummary {
    pub(super) fn absorb(&mut self, outcome: &MaintenanceTickOutcome) {
        self.outbox_flushed = self.outbox_flushed.saturating_add(outcome.outbox_flushed);
        if outcome.compaction_ran {
            self.repos_compacted = self.repos_compacted.saturating_add(1);
        }
        self.retired_packs_deleted = self
            .retired_packs_deleted
            .saturating_add(outcome.retired_packs_deleted);
        self.lfs_unverified_deleted = self
            .lfs_unverified_deleted
            .saturating_add(outcome.lfs_unverified_deleted);
        self.lfs_unreferenced_deleted = self
            .lfs_unreferenced_deleted
            .saturating_add(outcome.lfs_unreferenced_deleted);
    }

    pub(super) const fn has_activity(&self) -> bool {
        self.outbox_flushed > 0
            || self.repos_compacted > 0
            || self.retired_packs_deleted > 0
            || self.lfs_unverified_deleted > 0
            || self.lfs_unreferenced_deleted > 0
    }
}

impl NativeKnot {
    async fn sweep_repos<T, F, Fut>(
        &self,
        task: &'static str,
        shutdown: &CancellationToken,
        mut on_repo: F,
        mut on_result: impl FnMut(T),
    ) where
        F: FnMut(RepoDid) -> Fut,
        Fut: Future<Output = T>,
    {
        if !self.maintenance_meta.needs_initial_scan() {
            let mut candidates = self.maintenance_meta.take_dirty_repos().into_iter();
            while let Some(repo_did) = candidates.next() {
                if shutdown.is_cancelled() {
                    self.maintenance_meta.mark_repo_dirty(&repo_did);
                    for remaining in candidates {
                        self.maintenance_meta.mark_repo_dirty(&remaining);
                    }
                    break;
                }
                on_result(on_repo(repo_did).await);
            }
            return;
        }

        // First startup pass on disk: scan the registry once so any
        // pre-existing pending work is discovered and re-armed into the dirty
        // set, then skip untouched idle repositories on subsequent sweeps.
        let _ = self.maintenance_meta.take_dirty_repos();
        let mut cursor: Option<String> = None;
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
                on_result(on_repo(repo.did).await);
            }
            if !completed {
                break;
            }
            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = Some(next);
        }
        if completed {
            self.maintenance_meta.finish_initial_scan();
        }
    }

    async fn flush_outbox_for_repo(&self, repo_did: RepoDid) -> usize {
        let flushed = match flush_repo_outbox(&self.service, &repo_did).await {
            Ok(count) => count as usize,
            Err(err) if err.status() == StatusCode::NOT_FOUND => return 0,
            Err(err) => {
                tracing::warn!(repo = %repo_did, error = %err, "outbox flush failed");
                self.maintenance_meta.mark_repo_dirty(&repo_did);
                return 0;
            }
        };

        match self.service.meta.next_maintenance_due_at(&repo_did).await {
            Ok(Some(_)) => self.maintenance_meta.mark_repo_dirty(&repo_did),
            Ok(None) | Err(PortError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "failed to query remaining maintenance schedule after outbox flush"
                );
                self.maintenance_meta.mark_repo_dirty(&repo_did);
            }
        }

        flushed
    }

    async fn run_maintenance_for_repo(&self, repo_did: RepoDid) -> Option<MaintenanceTickOutcome> {
        match run_repo_maintenance_tick(&self.service, &repo_did).await {
            Ok(outcome) => {
                if outcome.next_due_at.is_some() {
                    self.maintenance_meta.mark_repo_dirty(&repo_did);
                }
                if outcome.compaction_ran {
                    tracing::info!(repo = %repo_did, "compacted repository packfiles");
                }
                Some(outcome)
            }
            Err(err) if err.status() == StatusCode::NOT_FOUND => None,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "repository maintenance tick failed"
                );
                self.maintenance_meta.mark_repo_dirty(&repo_did);
                None
            }
        }
    }

    /// Flushes due public outbox frames across dirty repositories (performing a
    /// one-time full registry scan on disk startup, then touching only mutated
    /// or pending repositories).
    ///
    /// Returns the total number of outbox entries delivered across all
    /// repositories.
    pub async fn flush_all_outboxes(&self) -> usize {
        self.flush_all_outboxes_until(&CancellationToken::new())
            .await
    }

    pub(super) async fn flush_all_outboxes_until(&self, shutdown: &CancellationToken) -> usize {
        let mut total = 0usize;
        self.sweep_repos(
            "outbox sweep",
            shutdown,
            |repo_did| self.flush_outbox_for_repo(repo_did),
            |flushed| total = total.saturating_add(flushed),
        )
        .await;
        total
    }

    /// Runs one unified maintenance tick (outbox flush, due LSM compaction,
    /// expired retired packfile GC, and due unverified/unreferenced LFS sweeps)
    /// across dirty repositories (performing a one-time full registry scan on
    /// disk startup, then skipping idle untouched repositories).
    pub async fn sweep_maintenance(&self) -> MaintenanceSweepSummary {
        self.sweep_maintenance_until(&CancellationToken::new())
            .await
    }

    pub(super) async fn sweep_maintenance_until(
        &self,
        shutdown: &CancellationToken,
    ) -> MaintenanceSweepSummary {
        let mut summary = MaintenanceSweepSummary::default();
        self.sweep_repos(
            "maintenance sweep",
            shutdown,
            |repo_did| self.run_maintenance_for_repo(repo_did),
            |outcome| {
                if let Some(outcome) = outcome {
                    summary.absorb(&outcome);
                }
            },
        )
        .await;
        summary
    }
}
