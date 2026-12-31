//! Read-only in-memory [`GitMetaReader`] backed by a staged
//! [`RepoGitSnapshot`] for stateless compute workers.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use prusik_ports::{
    CommitGraphPage, CommitGraphQuery, CommitRow, GitMetaReader, PackLocation, PackMeta, PortError,
    RefSnapshot, RepoGitSnapshot, paginate_commits, portable_async_trait,
    walk_commit_graph_from_tip,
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
        if starts.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        for &oid in starts {
            if seen.insert(oid) {
                queue.push_back(oid);
            }
        }
        let mut out = Vec::new();
        while let Some(oid) = queue.pop_front() {
            if out.len() >= limit {
                break;
            }
            let Some(row) = self.commits.get(&oid).cloned() else {
                continue;
            };
            if !stop_set.contains(&oid) {
                for &parent in &row.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
            out.push(row);
        }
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
            let mut all: Vec<&CommitRow> = self.commits.values().collect();
            all.sort_by(|a, b| {
                b.committer_time
                    .cmp(&a.committer_time)
                    .then_with(|| a.oid.cmp(&b.oid))
            });
            paginate_commits(
                query.cursor,
                query.limit,
                all.into_iter().map(Ok),
                |row| row.oid,
                Clone::clone,
            )
        }
    }

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.ensure_repo(repo)?;
        if !self.commits.contains_key(&tip) {
            return Ok(0);
        }
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        seen.insert(tip);
        queue.push_back(tip);
        let mut count = 0u64;
        while let Some(oid) = queue.pop_front() {
            let Some(row) = self.commits.get(&oid) else {
                continue;
            };
            count += 1;
            for &parent in &row.parents {
                if seen.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
        Ok(count)
    }
}
