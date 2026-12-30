//! Orphan Git LFS garbage collection sweeps: unverified staged blobs
//! ([`sweep_unverified_lfs`]) and unreferenced verified objects across all
//! live refs including `refs/tngl/keep/*` ([`sweep_unreferenced_lfs`]).

use std::collections::{HashMap, HashSet};

use prusik_git::{GitError, extract_commit_row};
use prusik_ports::CommitRow;
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, LfsOid, LfsSweepOutcome};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoDid, Sha256Digest, UnixSeconds, WireError};

use super::lfs_object_key;
use crate::KnotService;
use crate::http_types::CoreResult;

const LFS_UNVERIFIED_SWEEP_DELETE_CAP: usize = 512;
const LFS_SWEEP_TRUNCATED_RETRY_SECS: i64 = 60;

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

fn parse_tree_child_oids(
    tree_oid: Oid,
    bytes: &[u8],
    format: ObjectFormat,
) -> Result<Vec<Oid>, GitError> {
    let hash_len = format.hash_len();
    let mut pos = 0usize;
    let mut children = Vec::new();
    while pos < bytes.len() {
        let Some(space_rel) = bytes[pos..].iter().position(|&b| b == b' ') else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: missing mode separator".to_owned(),
            });
        };
        let mode = &bytes[pos..pos + space_rel];
        let name_start = pos + space_rel + 1;
        let Some(nul_rel) = bytes[name_start..].iter().position(|&b| b == 0) else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: missing NUL terminator".to_owned(),
            });
        };
        let oid_start = name_start + nul_rel + 1;
        let Some(oid_end) = oid_start.checked_add(hash_len) else {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: hash range overflow".to_owned(),
            });
        };
        if oid_end > bytes.len() {
            return Err(GitError::CorruptObject {
                oid: Some(tree_oid),
                message: "invalid tree entry: truncated object ID".to_owned(),
            });
        }
        // Skip submodule gitlinks (`160000`), which reference commits in other
        // repositories.
        if mode != b"160000" {
            let child = Oid::from_bytes(&bytes[oid_start..oid_end]).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(tree_oid),
                    message: format!("invalid tree entry OID: {e}"),
                }
            })?;
            children.push(child);
        }
        pos = oid_end;
    }
    Ok(children)
}

fn parse_tag_target_oid(tag_oid: Oid, bytes: &[u8], format: ObjectFormat) -> Result<Oid, GitError> {
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex_bytes) = line.strip_prefix(b"object ") {
            let hex = std::str::from_utf8(hex_bytes).map_err(|e| GitError::CorruptObject {
                oid: Some(tag_oid),
                message: format!("invalid tag object header: {e}"),
            })?;
            let target = Oid::from_hex(hex).map_err(|e| GitError::CorruptObject {
                oid: Some(tag_oid),
                message: format!("invalid tag target OID: {e}"),
            })?;
            if target.format() != format {
                return Err(GitError::UnsupportedObjectFormat {
                    expected: format,
                    actual: target.format(),
                });
            }
            return Ok(target);
        }
    }
    Err(GitError::CorruptObject {
        oid: Some(tag_oid),
        message: "invalid tag object: missing object header".to_owned(),
    })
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
            if now.saturating_sub(last_modified) >= LFS_UNVERIFIED_GRACE_SECS {
                if stale_keys.len() < remaining {
                    stale_keys.push(meta.key);
                } else {
                    truncated = true;
                }
            } else {
                let due_at =
                    UnixSeconds::new(last_modified.saturating_add(LFS_UNVERIFIED_GRACE_SECS));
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

    let format = hosted.object_format;
    let empty_tree = format.empty_tree();
    let reader = svc.pack_reader(&hosted);
    reader.prefer_whole_pack_cache();

    let ref_snapshot = svc.meta.list_refs(repo).await?;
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
                    .prefetch_commit_graph(repo, &uncached, &[], limit)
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
                let fetched = reader.read_batch(&unindexed_commits).await?;
                for commit_oid in unindexed_commits {
                    let Some((kind, bytes)) = fetched.get(&commit_oid) else {
                        return Err(WireError::from(GitError::MissingObject(commit_oid)));
                    };
                    if *kind != ObjectKind::Commit {
                        return Err(WireError::from(GitError::ObjectTypeMismatch {
                            oid: commit_oid,
                            expected: ObjectKind::Commit,
                            actual: *kind,
                        }));
                    }
                    let row = extract_commit_row(commit_oid, bytes, format)?;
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
            let fetched = reader.read_batch(&tags_to_expand).await?;
            for tag_oid in tags_to_expand {
                let Some((kind, bytes)) = fetched.get(&tag_oid) else {
                    return Err(WireError::from(GitError::MissingObject(tag_oid)));
                };
                if *kind != ObjectKind::Tag {
                    return Err(WireError::from(GitError::ObjectTypeMismatch {
                        oid: tag_oid,
                        expected: ObjectKind::Tag,
                        actual: *kind,
                    }));
                }
                let target = parse_tag_target_oid(tag_oid, bytes, format)?;
                if visited.insert(target) {
                    next_frontier.push(target);
                }
            }
        }

        if !trees_to_expand.is_empty() {
            let fetched = reader.read_batch(&trees_to_expand).await?;
            for tree_oid in trees_to_expand {
                let Some((kind, bytes)) = fetched.get(&tree_oid) else {
                    return Err(WireError::from(GitError::MissingObject(tree_oid)));
                };
                if *kind != ObjectKind::Tree {
                    return Err(WireError::from(GitError::ObjectTypeMismatch {
                        oid: tree_oid,
                        expected: ObjectKind::Tree,
                        actual: *kind,
                    }));
                }
                for child in parse_tree_child_oids(tree_oid, bytes, format)? {
                    if visited.insert(child) {
                        next_frontier.push(child);
                    }
                }
            }
        }

        frontier = next_frontier;
    }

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
        let keys: Vec<String> = chunk
            .iter()
            .map(|digest| lfs_object_key(repo, &LfsOid::from_digest(*digest)))
            .collect();
        svc.objects.delete_batch(&keys).await?;
        deleted = deleted.saturating_add(svc.meta.delete_lfs_objects(repo, chunk).await?);
    }
    svc.sync_repo_storage_bytes(repo).await;
    Ok(LfsSweepOutcome {
        deleted,
        next_due_at,
    })
}
