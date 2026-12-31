//! Orphan Git LFS garbage collection sweeps: unverified staged blobs
//! ([`sweep_unverified_lfs`]) and unreferenced verified objects across all
//! live refs including `refs/tngl/keep/*` ([`sweep_unreferenced_lfs`]).

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use prusik_git::{
    GitError, PackObjectReader, extract_commit_row, parse_tag_target, parse_tree_entries,
};
use prusik_ports::{CommitRow, HostedRepo};
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, LfsOid, LfsSweepOutcome};
use prusik_types::{ObjectKind, Oid, RepoDid, Sha256Digest, UnixSeconds, WireError};

use super::lfs_object_key;
use crate::KnotService;
use crate::http_types::CoreResult;

const LFS_UNVERIFIED_SWEEP_DELETE_CAP: usize = 512;
const LFS_SWEEP_TRUNCATED_RETRY_SECS: i64 = 60;

/// Initial delay before sweeping abandoned unverified presigned LFS uploads
/// (1 hour grace + 15 minute presign TTL = 4,500 seconds).
pub const UNVERIFIED_LFS_INITIAL_DELAY_SECS: i64 = 3_600 + 900;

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
const LFS_GC_LOOKUP_BATCH_SIZE: usize = 512;
const LFS_GC_COMMIT_PREFETCH_LIMIT: usize = 4096;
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

async fn read_typed_batch(
    reader: &PackObjectReader,
    oids: &[Oid],
    expected_kind: ObjectKind,
) -> CoreResult<Vec<(Oid, Bytes)>> {
    let fetched = reader.read_batch(oids).await?;
    let mut out = Vec::with_capacity(oids.len());
    for &oid in oids {
        let Some((kind, bytes)) = fetched.get(&oid) else {
            return Err(WireError::from(GitError::MissingObject(oid)));
        };
        if *kind != expected_kind {
            return Err(WireError::from(GitError::ObjectTypeMismatch {
                oid,
                expected: expected_kind,
                actual: *kind,
            }));
        }
        out.push((oid, bytes.clone()));
    }
    Ok(out)
}

async fn collect_reachable_candidate_blobs(
    svc: &KnotService,
    hosted: &HostedRepo,
    reader: &PackObjectReader,
) -> CoreResult<Vec<Oid>> {
    let format = hosted.object_format;
    let empty_tree = format.empty_tree();
    let ref_snapshot = svc.meta.list_refs(&hosted.did).await?;

    let mut visited: HashSet<Oid> = HashSet::new();
    visited.insert(empty_tree);
    let mut frontier: Vec<Oid> = Vec::new();
    for &oid in ref_snapshot.refs.values() {
        if oid.is_null() {
            continue;
        }
        if oid.format() != format {
            return Err(WireError::from(GitError::UnsupportedObjectFormat {
                expected: format,
                actual: oid.format(),
            }));
        }
        if visited.insert(oid) {
            frontier.push(oid);
        }
    }

    let mut commit_cache: HashMap<Oid, CommitRow> = HashMap::new();
    let mut candidate_blobs: Vec<Oid> = Vec::new();

    while !frontier.is_empty() {
        let mut commits_to_expand = Vec::new();
        let mut tags_to_expand = Vec::new();
        let mut trees_to_expand = Vec::new();

        for chunk in frontier.chunks(LFS_GC_LOOKUP_BATCH_SIZE) {
            let found = reader.lookup_locations(chunk).await?;
            for (&oid, maybe_loc) in chunk.iter().zip(found) {
                let Some(loc) = maybe_loc else {
                    return Err(WireError::from(GitError::MissingObject(oid)));
                };
                match loc.kind {
                    ObjectKind::Commit => commits_to_expand.push(oid),
                    ObjectKind::Tag => tags_to_expand.push(oid),
                    ObjectKind::Tree => trees_to_expand.push(oid),
                    ObjectKind::Blob => {
                        if loc.uncompressed_len <= MAX_LFS_POINTER_BYTES {
                            candidate_blobs.push(oid);
                        }
                    }
                }
            }
        }

        let mut next_frontier = Vec::new();

        if !commits_to_expand.is_empty() {
            let uncached: Vec<Oid> = commits_to_expand
                .iter()
                .copied()
                .filter(|oid| !commit_cache.contains_key(oid))
                .collect();
            if !uncached.is_empty() {
                let limit = LFS_GC_COMMIT_PREFETCH_LIMIT.max(uncached.len());
                let rows = svc
                    .meta
                    .prefetch_commit_graph(&hosted.did, &uncached, &[], limit)
                    .await?;
                for row in rows {
                    commit_cache.entry(row.oid).or_insert(row);
                }
            }

            let mut unindexed_commits = Vec::new();
            for commit_oid in commits_to_expand {
                if let Some(row) = commit_cache.get(&commit_oid) {
                    if visited.insert(row.tree_oid) {
                        next_frontier.push(row.tree_oid);
                    }
                    for &parent in &row.parents {
                        if visited.insert(parent) {
                            next_frontier.push(parent);
                        }
                    }
                } else {
                    unindexed_commits.push(commit_oid);
                }
            }

            if !unindexed_commits.is_empty() {
                for (commit_oid, bytes) in
                    read_typed_batch(reader, &unindexed_commits, ObjectKind::Commit).await?
                {
                    let row = extract_commit_row(commit_oid, &bytes, format)?;
                    if visited.insert(row.tree_oid) {
                        next_frontier.push(row.tree_oid);
                    }
                    for &parent in &row.parents {
                        if visited.insert(parent) {
                            next_frontier.push(parent);
                        }
                    }
                    commit_cache.insert(commit_oid, row);
                }
            }
        }

        if !tags_to_expand.is_empty() {
            for (tag_oid, bytes) in
                read_typed_batch(reader, &tags_to_expand, ObjectKind::Tag).await?
            {
                let target =
                    parse_tag_target(&bytes, format).ok_or_else(|| GitError::CorruptObject {
                        oid: Some(tag_oid),
                        message: "invalid tag object".to_owned(),
                    })?;
                if visited.insert(target) {
                    next_frontier.push(target);
                }
            }
        }

        if !trees_to_expand.is_empty() {
            for (_, bytes) in read_typed_batch(reader, &trees_to_expand, ObjectKind::Tree).await? {
                for entry in parse_tree_entries(&bytes, format)? {
                    if (entry.is_tree || entry.is_blob) && visited.insert(entry.oid) {
                        next_frontier.push(entry.oid);
                    }
                }
            }
        }

        frontier = next_frontier;
    }

    Ok(candidate_blobs)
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
    let prefix = format!("lfs/{}/", repo.as_str());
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
    let candidate_blobs = collect_reachable_candidate_blobs(svc, &hosted, &reader).await?;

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
