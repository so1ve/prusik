//! Orphan Git LFS garbage collection sweeps: unverified staged blobs
//! ([`sweep_unverified_lfs`]) and unreferenced verified objects across all
//! live refs including `refs/tngl/keep/*` ([`sweep_unreferenced_lfs`]).

use std::collections::HashSet;

use prusik_git::{GitError, collect_reachable_objects};
use prusik_ports::{UNVERIFIED_LFS_INITIAL_DELAY_SECS, lfs_repo_prefix};
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, LfsOid, LfsSweepOutcome};
use prusik_types::{ObjectKind, Oid, RepoDid, Sha256Digest, UnixSeconds, WireError};

use super::lfs_object_key;
use crate::KnotService;
use crate::http_types::CoreResult;

const LFS_UNVERIFIED_SWEEP_DELETE_CAP: usize = 512;
const LFS_SWEEP_TRUNCATED_RETRY_SECS: i64 = 60;

/// Best-effort fold of `lfs_unverified_due_at` into `repo_maintenance_state`
/// whenever presigned LFS upload URLs are minted, preserving any earlier
/// already-scheduled timestamp.
pub async fn schedule_unverified_lfs_sweep_best_effort(svc: &KnotService, repo: &RepoDid) {
    let due_at = svc
        .now_unix_seconds()
        .saturating_add_secs(UNVERIFIED_LFS_INITIAL_DELAY_SECS);

    let mut state = match svc.meta.get_maintenance_state(repo).await {
        Ok(state) => state,
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to load maintenance state for unverified LFS sweep scheduling"
            );
            return;
        }
    };

    let next = match state.lfs_unverified_due_at {
        Some(existing) if existing <= due_at => return,
        _ => Some(due_at),
    };
    state.lfs_unverified_due_at = next;
    if let Err(err) = svc.meta.put_maintenance_state(repo, state).await {
        tracing::warn!(
            repo = %repo,
            error = %err,
            "failed to persist unverified LFS sweep schedule"
        );
    }
}

const MAX_LFS_POINTER_BYTES: u64 = 1024;
const LFS_POINTER_VERSION_LINE: &str = "version https://git-lfs.github.com/spec/v1";
const LFS_GC_BLOB_READ_BATCH_SIZE: usize = 256;
const LFS_GC_DELETE_BATCH_SIZE: usize = 500;

/// Parses a Git LFS v1 pointer blob (`<= 1024` bytes) and returns its SHA-256
/// object digest if valid.
fn parse_lfs_pointer_oid(bytes: &[u8]) -> Option<Sha256Digest> {
    if bytes.len() > MAX_LFS_POINTER_BYTES as usize {
        return None;
    }

    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split('\n');
    let first = lines.next()?.trim_end_matches('\r');
    if first != LFS_POINTER_VERSION_LINE {
        return None;
    }

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if let Some(hex) = line.strip_prefix("oid sha256:") {
            return LfsOid::new(hex).ok().map(|oid| oid.digest());
        }
    }

    None
}

fn fold_earlier_due(current: Option<UnixSeconds>, candidate: UnixSeconds) -> Option<UnixSeconds> {
    Some(match current {
        Some(existing) => existing.min(candidate),
        None => candidate,
    })
}

/// Deletes abandoned unverified LFS blobs under `lfs/<repo>/` that are not
/// recorded in `lfs_objects` and are at least [`LFS_UNVERIFIED_GRACE_SECS`]
/// old, returning the deletion count and the earliest timestamp when another
/// sweep is due (if fresh unverified blobs remain under grace or the per-pass
/// deletion cap was reached).
pub async fn sweep_unverified_lfs(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<LfsSweepOutcome> {
    let prefix = lfs_repo_prefix(repo);
    let first_page = svc.objects.list(&prefix, None, 500).await?;
    if first_page.objects.is_empty() && first_page.next_cursor.is_none() {
        return Ok(LfsSweepOutcome::default());
    }

    let verified: HashSet<Sha256Digest> = svc
        .meta
        .list_lfs_objects(repo)
        .await?
        .into_iter()
        .map(|entry| entry.oid)
        .collect();
    let now = svc.clock.now_unix_seconds();

    let mut deleted = 0usize;
    let mut next_due_at: Option<UnixSeconds> = None;
    let mut truncated = false;
    let mut cursor: Option<String> = None;
    let mut page = first_page;

    loop {
        let remaining = LFS_UNVERIFIED_SWEEP_DELETE_CAP.saturating_sub(deleted);
        let mut stale_keys = Vec::new();
        for meta in page.objects {
            let Some(suffix) = meta.key.strip_prefix(&prefix) else {
                continue;
            };
            let Ok(oid) = LfsOid::new(suffix) else {
                continue;
            };
            let digest = oid.digest();
            if verified.contains(&digest) {
                continue;
            }

            let Some(last_modified) = meta.last_modified_secs else {
                continue;
            };

            if now.saturating_sub(last_modified.get()) >= LFS_UNVERIFIED_GRACE_SECS {
                if stale_keys.len() < remaining {
                    stale_keys.push(meta.key);
                } else {
                    truncated = true;
                }
            } else {
                let due_at = last_modified.saturating_add_secs(LFS_UNVERIFIED_GRACE_SECS);
                next_due_at = fold_earlier_due(next_due_at, due_at);
            }
        }

        if !stale_keys.is_empty() {
            svc.objects.delete_batch(&stale_keys).await?;
            deleted = deleted.saturating_add(stale_keys.len());
        }

        if truncated {
            break;
        }

        match page.next_cursor {
            Some(next) if Some(&next) != cursor.as_ref() => {
                if deleted >= LFS_UNVERIFIED_SWEEP_DELETE_CAP {
                    truncated = true;
                    break;
                }
                cursor = Some(next);
                page = svc.objects.list(&prefix, cursor.as_deref(), 500).await?;
            }
            _ => break,
        }
    }

    if truncated {
        let retry_at = UnixSeconds::new(now.saturating_add(LFS_SWEEP_TRUNCATED_RETRY_SECS));
        next_due_at = fold_earlier_due(next_due_at, retry_at);
    }

    Ok(LfsSweepOutcome {
        deleted: deleted as u64,
        next_due_at,
    })
}

/// Garbage-collects verified LFS objects older than [`LFS_GC_GRACE_SECS`] whose
/// SHA-256 OID is no longer referenced by any Git LFS pointer blob reachable
/// from any live ref (including `refs/tngl/keep/*`).
///
/// Returns immediately with zero Git object reads when no LFS objects have aged
/// past [`LFS_GC_GRACE_SECS`], while preserving the earliest `next_due_at`
/// among remaining under-grace objects.
pub async fn sweep_unreferenced_lfs(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<LfsSweepOutcome> {
    let now = svc.clock.now_unix_seconds();
    let mut candidates = HashSet::new();
    let mut next_due_at: Option<UnixSeconds> = None;

    for entry in svc.meta.list_lfs_objects(repo).await? {
        if now.saturating_sub(entry.created_at.get()) >= LFS_GC_GRACE_SECS {
            candidates.insert(entry.oid);
        } else {
            let due_at = entry.created_at.saturating_add_secs(LFS_GC_GRACE_SECS);
            next_due_at = fold_earlier_due(next_due_at, due_at);
        }
    }

    if candidates.is_empty() {
        return Ok(LfsSweepOutcome {
            deleted: 0,
            next_due_at,
        });
    }

    let Some(hosted) = svc.meta.get_repo(repo).await? else {
        return Err(WireError::repo_not_found("repository not found"));
    };

    let reader = svc.pack_reader(&hosted);
    reader.prefer_whole_pack_cache();
    let reachable = collect_reachable_objects(&reader, &[]).await?;
    let candidate_blobs: Vec<Oid> = reachable
        .values()
        .filter(|loc| loc.kind == ObjectKind::Blob && loc.uncompressed_len <= MAX_LFS_POINTER_BYTES)
        .map(|loc| loc.oid)
        .collect();

    for chunk in candidate_blobs.chunks(LFS_GC_BLOB_READ_BATCH_SIZE) {
        if candidates.is_empty() {
            break;
        }
        let fetched = reader.read_batch(chunk).await?;
        for blob_oid in chunk {
            let Some((kind, bytes)) = fetched.get(blob_oid) else {
                return Err(WireError::from(GitError::MissingObject(*blob_oid)));
            };
            if *kind == ObjectKind::Blob
                && let Some(digest) = parse_lfs_pointer_oid(bytes)
            {
                candidates.remove(&digest);
            }
        }
    }

    if candidates.is_empty() {
        return Ok(LfsSweepOutcome {
            deleted: 0,
            next_due_at,
        });
    }

    let mut unreferenced: Vec<Sha256Digest> = candidates.into_iter().collect();
    unreferenced.sort_unstable();

    let mut deleted = 0u64;
    for chunk in unreferenced.chunks(LFS_GC_DELETE_BATCH_SIZE) {
        deleted = deleted.saturating_add(svc.meta.delete_lfs_objects(repo, chunk).await?);
        let keys: Vec<String> = chunk
            .iter()
            .map(|digest| lfs_object_key(repo, &LfsOid::from_digest(*digest)))
            .collect();
        svc.objects.delete_batch(&keys).await?;
    }

    svc.sync_repo_storage_bytes(repo).await;

    Ok(LfsSweepOutcome {
        deleted,
        next_due_at,
    })
}
