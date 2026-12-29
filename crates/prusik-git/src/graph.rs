use std::collections::{HashSet, VecDeque};
use std::future::Future;

use prusik_ports::GitMetaReader;
use prusik_types::{ObjectKind, Oid, RepoDid};

use crate::error::GitError;
use crate::pack::extract_commit_row;
use crate::reader::PackObjectReader;

async fn bfs_ancestry<F, Fut>(base: Oid, head: Oid, mut parents_of: F) -> Result<bool, GitError>
where
    F: FnMut(Oid) -> Fut,
    Fut: Future<Output = Result<Option<Vec<Oid>>, GitError>>,
{
    let Some(head_parents) = parents_of(head).await? else {
        return Ok(false);
    };
    if base == head {
        return Ok(true);
    }

    let mut visited = HashSet::new();
    visited.insert(head);
    let mut queue = VecDeque::new();
    for parent in head_parents {
        if parent == base {
            return Ok(true);
        }
        if visited.insert(parent) {
            queue.push_back(parent);
        }
    }

    while let Some(oid) = queue.pop_front() {
        let Some(parents) = parents_of(oid).await? else {
            continue;
        };
        for parent in parents {
            if parent == base {
                return Ok(true);
            }
            if visited.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(false)
}

/// Returns `true` if `base` is an ancestor of `head` (including `base == head`)
/// using the repository's SQLite commit-graph (`GitMetaReader::get_commit`)
/// with zero object-store reads.
///
/// Returns `Ok(false)` if `head` does not exist in the commit-graph or `base`
/// is not reachable.
pub async fn ancestry_reaches(
    meta: &dyn GitMetaReader,
    repo: &RepoDid,
    base: Oid,
    head: Oid,
) -> Result<bool, GitError> {
    bfs_ancestry(base, head, |oid| async move {
        Ok(meta.get_commit(repo, oid).await?.map(|row| row.parents))
    })
    .await
}

/// Checks if `base` is an ancestor of `head`, consulting `GitMetaReader`
/// commit-graph first and falling back to [`PackObjectReader`] if a commit is
/// not indexed yet.
pub async fn ancestry_reaches_with_reader(
    reader: &PackObjectReader,
    base: Oid,
    head: Oid,
) -> Result<bool, GitError> {
    bfs_ancestry(base, head, |oid| commit_parents_fallback(reader, oid)).await
}

async fn commit_parents_fallback(
    reader: &PackObjectReader,
    oid: Oid,
) -> Result<Option<Vec<Oid>>, GitError> {
    if let Some(row) = reader.meta().get_commit(reader.repo(), oid).await? {
        return Ok(Some(row.parents));
    }
    let Some((kind, bytes)) = reader.read(&oid, reader.limits().max_object_bytes).await? else {
        return Ok(None);
    };
    if kind != ObjectKind::Commit {
        return Ok(None);
    }
    let row = extract_commit_row(oid, &bytes, reader.format())?;
    Ok(Some(row.parents))
}
