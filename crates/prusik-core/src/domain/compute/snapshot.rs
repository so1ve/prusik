//! Read-only in-memory [`GitMetaReader`] backed by a staged
//! [`RepoGitSnapshot`] for stateless compute workers.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use prusik_ports::{
    CommitGraphPage, CommitGraphQuery, CommitRow, GitMetaReader, PackLocation, PackMeta, PortError,
    RefSnapshot, RepoGitSnapshot, portable_async_trait, walk_commit_graph_from_tip,
};
use prusik_types::{BranchName, Oid, RefName, RepoDid};

/// Read-only in-memory [`GitMetaReader`] constructed from a
/// [`RepoGitSnapshot`], allowing compute workers to execute pack ingestion,
/// compaction, forks, upload-pack, and archives statelessly against shared
/// object storage with zero local SQLite state.
pub struct SnapshotGitMetaReader {
    repo_did: RepoDid,
    default_branch: BranchName,
    refs: BTreeMap<RefName, Oid>,
    packs: Vec<PackMeta>,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
}

impl SnapshotGitMetaReader {
    pub fn new(repo_did: RepoDid, snapshot: RepoGitSnapshot) -> Self {
        let RepoGitSnapshot {
            object_format: _,
            default_branch,
            refs,
            packs,
            objects: snapshot_objects,
            commits: snapshot_commits,
        } = snapshot;
        let default_branch = default_branch.unwrap_or_else(|| BranchName::new("main").unwrap());
        let mut objects = HashMap::with_capacity(snapshot_objects.len());
        for loc in snapshot_objects {
            objects.insert(loc.oid, loc);
        }

        let mut commits = HashMap::with_capacity(snapshot_commits.len());
        for row in snapshot_commits {
            commits.insert(row.oid, row);
        }

        Self {
            repo_did,
            default_branch,
            refs,
            packs,
            objects,
            commits,
        }
    }

    fn ensure_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }

        Ok(())
    }

    fn visit_commits(
        &self,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
        mut on_row: impl FnMut(&CommitRow),
    ) {
        if starts.is_empty() || limit == 0 {
            return;
        }

        let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        for &oid in starts {
            if seen.insert(oid) {
                queue.push_back(oid);
            }
        }

        let mut visited = 0usize;

        while let Some(oid) = queue.pop_front() {
            if visited >= limit {
                break;
            }

            let Some(row) = self.commits.get(&oid) else {
                continue;
            };
            if !stop_set.contains(&oid) {
                for &parent in &row.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }

            on_row(row);
            visited += 1;
        }
    }
}

#[portable_async_trait]
impl GitMetaReader for SnapshotGitMetaReader {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.ensure_repo(repo)?;

        Ok(RefSnapshot {
            default_branch: self.default_branch.clone(),
            refs: self.refs.clone(),
        })
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.ensure_repo(repo)?;
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let mut frontier = Vec::new();
        for &oid in oids {
            if seen.insert(oid) {
                frontier.push(oid);
            }
        }

        for depth in 0..=max_delta_depth {
            if frontier.is_empty() {
                break;
            }

            let mut next = Vec::new();
            for oid in frontier {
                let Some(loc) = self.objects.get(&oid) else {
                    continue;
                };
                if depth < max_delta_depth
                    && let Some(base) = loc.delta_base
                    && seen.insert(base)
                {
                    next.push(base);
                }
                found.push(loc.clone());
            }

            frontier = next;
        }

        Ok(found)
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.ensure_repo(repo)?;
        Ok(self.packs.clone())
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.ensure_repo(repo)?;

        Ok(self
            .packs
            .iter()
            .map(|p| PackMeta {
                inline_bytes: None,
                ..p.clone()
            })
            .collect())
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        self.ensure_repo(repo)?;
        let mut out = Vec::new();
        self.visit_commits(starts, stop_at, limit, |row| out.push(row.clone()));

        Ok(out)
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        self.ensure_repo(repo)?;

        if let Some(tip) = query.tip {
            walk_commit_graph_from_tip(tip, query.cursor, query.limit, |oid| {
                Ok(self.commits.get(&oid).cloned())
            })
        } else {
            let limit = query.limit.max(1) as usize;
            let mut all: Vec<&CommitRow> = self.commits.values().collect();
            all.sort_by(|a, b| {
                b.committer_time
                    .cmp(&a.committer_time)
                    .then_with(|| a.oid.cmp(&b.oid))
            });

            let start = match query.cursor {
                None => 0,
                Some(cursor) => match all.iter().position(|r| r.oid == cursor) {
                    Some(idx) => idx + 1,
                    None => all.len(),
                },
            };

            let commits = all[start..]
                .iter()
                .take(limit + 1)
                .map(|&r| r.clone())
                .collect();

            Ok(CommitGraphPage::from_overfetched(commits, limit))
        }
    }

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.ensure_repo(repo)?;
        let mut count = 0u64;
        self.visit_commits(&[tip], &[], usize::MAX, |_| count += 1);

        Ok(count)
    }
}
