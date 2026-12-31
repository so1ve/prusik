use std::collections::{HashMap, HashSet};

use prusik_ports::CommitRow;
use prusik_types::{ObjectKind, Oid};

use crate::error::GitError;
use crate::object::{dedup_oids, extract_commit_row};
use crate::reader::PackObjectReader;

pub const COMMIT_PREFETCH_LIMIT: usize = 4096;

/// Shared commit-graph cache with batched prefetching and unindexed pack-read
/// fallback used by both pack building and LSM compaction.
#[derive(Default)]
pub struct CommitCache {
    rows: HashMap<Oid, CommitRow>,
    /// OIDs already queried against the commit-graph index and confirmed
    /// absent, preventing repeated `prefetch_commit_graph` RPCs for unindexed
    /// commits or non-commit OIDs.
    unindexed: HashSet<Oid>,
}

impl CommitCache {
    pub fn get(&self, oid: &Oid) -> Option<&CommitRow> {
        self.rows.get(oid)
    }

    pub async fn prefetch(
        &mut self,
        reader: &PackObjectReader,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<(), GitError> {
        if limit == 0 {
            return Ok(());
        }
        let mut missing: Vec<Oid> = starts
            .iter()
            .copied()
            .filter(|oid| !self.rows.contains_key(oid) && !self.unindexed.contains(oid))
            .collect();
        dedup_oids(&mut missing);
        if missing.is_empty() {
            return Ok(());
        }

        let rows = reader
            .meta()
            .prefetch_commit_graph(reader.repo(), &missing, stop_at, limit)
            .await?;
        let exhausted = rows.len() < limit;
        for row in rows {
            self.rows.entry(row.oid).or_insert(row);
        }

        // `prefetch_commit_graph` traverses starts in BFS order before parents,
        // so any start within `limit` (or all starts when `exhausted`) that was
        // not returned is absent from the commit-graph index.
        let checked = if exhausted {
            missing.as_slice()
        } else {
            &missing[..missing.len().min(limit)]
        };
        for &oid in checked {
            if !self.rows.contains_key(&oid) {
                self.unindexed.insert(oid);
            }
        }

        Ok(())
    }

    pub async fn load(
        &mut self,
        reader: &PackObjectReader,
        oid: Oid,
        stop_at: &[Oid],
        prefetch_limit: usize,
    ) -> Result<Option<CommitRow>, GitError> {
        if let Some(row) = self.rows.get(&oid) {
            return Ok(Some(row.clone()));
        }
        if !self.unindexed.contains(&oid) {
            self.prefetch(reader, &[oid], stop_at, prefetch_limit)
                .await?;
            if let Some(row) = self.rows.get(&oid) {
                return Ok(Some(row.clone()));
            }
        }
        let Some((kind, bytes)) = reader.read(&oid, reader.limits().max_object_bytes).await? else {
            return Ok(None);
        };
        if kind != ObjectKind::Commit {
            return Ok(None);
        }
        let row = extract_commit_row(oid, &bytes, reader.format())?;
        self.rows.insert(oid, row.clone());

        Ok(Some(row))
    }

    /// Ensures every commit in `oids` is loaded into the cache via a batched
    /// commit-graph prefetch first (zero object-store reads), falling back to
    /// [`PackObjectReader::read_batch`] only for unindexed commits.
    pub async fn load_batch(
        &mut self,
        reader: &PackObjectReader,
        oids: &[Oid],
    ) -> Result<(), GitError> {
        if oids.is_empty() {
            return Ok(());
        }

        let limit = COMMIT_PREFETCH_LIMIT.max(oids.len());
        self.prefetch(reader, oids, &[], limit).await?;

        let mut unindexed_commits: Vec<Oid> = oids
            .iter()
            .copied()
            .filter(|oid| !self.rows.contains_key(oid))
            .collect();
        dedup_oids(&mut unindexed_commits);
        if unindexed_commits.is_empty() {
            return Ok(());
        }

        let fetched = reader.read_batch(&unindexed_commits).await?;
        let format = reader.format();
        for commit_oid in unindexed_commits {
            let Some((kind, bytes)) = fetched.get(&commit_oid) else {
                return Err(GitError::MissingObject(commit_oid));
            };
            if *kind != ObjectKind::Commit {
                return Err(GitError::ObjectTypeMismatch {
                    oid: commit_oid,
                    expected: ObjectKind::Commit,
                    actual: *kind,
                });
            }
            let row = extract_commit_row(commit_oid, bytes, format)?;
            self.rows.insert(commit_oid, row);
        }

        Ok(())
    }
}
