use std::collections::HashMap;

use prusik_types::{ObjectKind, Oid, RepoPath};

use crate::GitReadEngine;
use crate::cache::{
    BudgetTracker, CommitLite, CommitTimeQueue, HistoryCache, MAX_METADATA_OBJECT_BYTES, dedup_oids,
};
use crate::error::ReadsError;
use crate::http_util::content_etag;
use crate::objects::{
    Commit, EntryKind, MAX_TREE_DEPTH, PathEntry, Submodule, parse_commit, parse_gitmodules,
};
use crate::wire::{
    BlobData, CommitOut, EntryOut, GetBlobParams, GetEntryParams, SubmoduleOut, TreeEntryOut,
    TreeOut, TreeParams,
};

/// Tree entry paired with its resolved blob byte size (`0` for subtrees and
/// submodules).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SizedEntry {
    name: String,
    oid: Oid,
    kind: EntryKind,
    size: u64,
}

/// Compact bitset over tracked directory entry indices.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryBitSet {
    words: Vec<u64>,
    len: usize,
}

impl EntryBitSet {
    fn all(len: usize) -> Self {
        let word_count = len.div_ceil(64);
        let mut words = vec![u64::MAX; word_count];
        let rem = len % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self { words, len }
    }

    fn none(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(64)],
            len,
        }
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    fn insert(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    fn union_with(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            *a |= b;
        }
    }

    fn difference_with(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            *a &= !b;
        }
    }

    fn split_off(&mut self, mask: &Self) -> Self {
        let mut taken = vec![0u64; self.words.len()];
        for ((slot, &m), out) in self.words.iter_mut().zip(&mask.words).zip(&mut taken) {
            *out = *slot & m;
            *slot &= !m;
        }
        Self {
            words: taken,
            len: self.len,
        }
    }

    fn ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &word)| {
            let base = wi * 64;
            let mut w = word;
            std::iter::from_fn(move || {
                if w == 0 {
                    return None;
                }
                let tz = w.trailing_zeros() as usize;
                w &= w - 1;
                Some(base + tz)
            })
        })
    }
}

struct LastCommitWalk<'a> {
    tracked: Vec<&'a str>,
    budget: BudgetTracker,
    cache: HistoryCache,
    remaining: EntryBitSet,
    pending: HashMap<Oid, EntryBitSet>,
    queue: CommitTimeQueue,
    attributed: HashMap<String, Oid>,
}

impl<'a> LastCommitWalk<'a> {
    async fn start(
        engine: &GitReadEngine,
        start: Oid,
        dir: Option<&RepoPath>,
        names: &'a [String],
    ) -> Result<Self, ReadsError> {
        let mut tracked: Vec<&'a str> = names.iter().map(String::as_str).collect();
        tracked.sort_unstable();
        tracked.dedup();

        let budget = BudgetTracker::new(
            engine.clock.clone(),
            engine.budgets.tree_last_commit_timeout_micros,
            engine.budgets.max_tree_last_commit_steps,
        );
        let prefetch_limit = engine
            .budgets
            .max_tree_last_commit_steps
            .min(engine.budgets.max_object_cache_entries);
        let mut cache = HistoryCache::new(engine.budgets.max_object_cache_entries)
            .with_prefetch_limit(prefetch_limit)
            .with_dir(dir.cloned());
        cache
            .prefetch_commits(engine, &[start], &[], prefetch_limit)
            .await?;

        let remaining = EntryBitSet::all(tracked.len());
        let mut pending = HashMap::new();
        let mut queue = CommitTimeQueue::default();

        let start_lite = cache.commit_lite(engine, start).await?;
        queue.push(start, start_lite.committer_time);
        pending.insert(start, remaining.clone());

        Ok(Self {
            tracked,
            budget,
            cache,
            remaining,
            pending,
            queue,
            attributed: HashMap::new(),
        })
    }

    async fn run(mut self, engine: &GitReadEngine) -> Result<HashMap<String, Oid>, ReadsError> {
        while !self.remaining.is_empty() {
            let Some(commit_oid) = self.queue.pop() else {
                break;
            };
            if !self.budget.tick() {
                break;
            }
            let Some(mut open) = self.pending.remove(&commit_oid) else {
                continue;
            };
            open = open.split_off(&self.remaining);
            if open.is_empty() {
                continue;
            }

            let lite = self
                .cache
                .prepare_commit_step(
                    engine,
                    commit_oid,
                    self.queue.iter_oids(),
                    self.budget.remaining_steps(),
                )
                .await?;
            let here_dir = self.cache.resolve_dir(engine, lite.tree).await?;

            if lite.parents.is_empty() {
                self.attribute_root_commit(engine, commit_oid, here_dir, &open)
                    .await?;
            } else {
                self.step_parent_diffs(engine, commit_oid, &lite, here_dir, open)
                    .await?;
            }
        }

        Ok(self.attributed)
    }

    async fn attribute_root_commit(
        &mut self,
        engine: &GitReadEngine,
        commit_oid: Oid,
        here_dir: Option<Oid>,
        open: &EntryBitSet,
    ) -> Result<(), ReadsError> {
        let Some(here_tree_oid) = here_dir else {
            return Ok(());
        };
        let here_tree = self.cache.load_tree(engine, here_tree_oid).await?;
        let mut found = EntryBitSet::none(self.tracked.len());
        for idx in open.ones() {
            if here_tree.find_entry(self.tracked[idx]).is_some() {
                found.insert(idx);
                self.attributed
                    .insert(self.tracked[idx].to_string(), commit_oid);
            }
        }
        self.remaining.difference_with(&found);

        Ok(())
    }

    async fn step_parent_diffs(
        &mut self,
        engine: &GitReadEngine,
        commit_oid: Oid,
        lite: &CommitLite,
        here_dir: Option<Oid>,
        mut unresolved: EntryBitSet,
    ) -> Result<(), ReadsError> {
        for &parent_oid in &lite.parents {
            if unresolved.is_empty() {
                break;
            }
            let parent_lite = self.cache.commit_lite(engine, parent_oid).await?;
            let same = if parent_lite.tree == lite.tree {
                unresolved.clone()
            } else {
                let there_dir = self.cache.resolve_dir(engine, parent_lite.tree).await?;
                if here_dir == there_dir {
                    unresolved.clone()
                } else {
                    self.same_entries(engine, here_dir, there_dir, &unresolved)
                        .await?
                }
            };
            let passed = unresolved.split_off(&same);
            if !passed.is_empty() {
                if let Some(existing) = self.pending.get_mut(&parent_oid) {
                    existing.union_with(&passed);
                } else {
                    self.queue.push(parent_oid, parent_lite.committer_time);
                    self.pending.insert(parent_oid, passed);
                }
            }
        }

        if !unresolved.is_empty() {
            for idx in unresolved.ones() {
                self.attributed
                    .insert(self.tracked[idx].to_string(), commit_oid);
            }
            self.remaining.difference_with(&unresolved);
        }

        Ok(())
    }

    async fn same_entries(
        &mut self,
        engine: &GitReadEngine,
        here_dir: Option<Oid>,
        there_dir: Option<Oid>,
        unresolved: &EntryBitSet,
    ) -> Result<EntryBitSet, ReadsError> {
        let mut to_load = Vec::with_capacity(2);
        if let Some(oid) = here_dir {
            to_load.push(oid);
        }
        if let Some(oid) = there_dir {
            to_load.push(oid);
        }
        self.cache.ensure_trees(engine, &to_load).await?;
        let here_tree = here_dir.and_then(|oid| self.cache.cached_tree(&oid));
        let there_tree = there_dir.and_then(|oid| self.cache.cached_tree(&oid));
        let mut same = EntryBitSet::none(self.tracked.len());
        for idx in unresolved.ones() {
            let name = self.tracked[idx];
            let a = here_tree.and_then(|t| t.find_entry(name));
            let b = there_tree.and_then(|t| t.find_entry(name));
            if a == b {
                same.insert(idx);
            }
        }

        Ok(same)
    }
}

impl GitReadEngine {
    /// Reads raw blob bytes and strong ETag at `(ref, path)`
    /// (`org.tangled.git.getBlob`).
    ///
    /// Enforces `max_blob_bytes` (default 25 MiB ->
    /// [`ReadsError::BlobTooLarge`]).
    pub async fn get_blob(&self, params: GetBlobParams) -> Result<BlobData, ReadsError> {
        if params.path.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing path parameter".to_string(),
            ));
        }
        let commit = self.resolve_commit(params.refspec.as_deref()).await?;
        let file_path = RepoPath::new(&params.path).map_err(|_| ReadsError::FileNotFound)?;
        let entry = self
            .entry_at(commit, &file_path)
            .await?
            .filter(|e| e.kind.is_blob_or_link())
            .ok_or(ReadsError::FileNotFound)?;

        let bytes = self
            .read_blob(entry.oid, self.budgets.max_blob_bytes, |limit| {
                ReadsError::BlobTooLarge { limit }
            })
            .await
            .map_err(|err| err.map_domain_miss(|| ReadsError::FileNotFound))?;
        let etag = content_etag(&bytes);

        Ok(BlobData { bytes, etag })
    }

    /// Returns metadata for a single tree entry (`org.tangled.git.getEntry`),
    /// including `.gitmodules` submodule resolution and budgeted `lastCommit`
    /// attribution.
    pub async fn get_entry(&self, params: GetEntryParams) -> Result<EntryOut, ReadsError> {
        if params.path.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing path parameter".to_string(),
            ));
        }
        let commit = self.resolve_commit(params.refspec.as_deref()).await?;
        let file_path = RepoPath::new(&params.path).map_err(|_| ReadsError::EntryNotFound)?;
        let dir = file_path.parent();
        let name = file_path.file_name().to_string();

        let entry = self
            .entry_at(commit, &file_path)
            .await?
            .ok_or(ReadsError::EntryNotFound)?;

        let submodule = if entry.kind.is_submodule() {
            match self.submodules(commit).await {
                Ok(subs) => subs
                    .into_iter()
                    .find(|sub| sub.path.as_str() == file_path.as_str())
                    .map(|sub| SubmoduleOut {
                        name: sub.name,
                        url: sub.url,
                        branch: sub.branch,
                    }),
                Err(err) if err.is_domain_miss() => None,
                Err(err) => return Err(err),
            }
        } else {
            None
        };

        let size = if entry.kind.is_blob_or_link() {
            match self.objects.header(&entry.oid).await? {
                Some((ObjectKind::Blob, size)) => i64::try_from(size).unwrap_or(i64::MAX),
                _ => 0,
            }
        } else {
            0
        };

        let last_commit = match self
            .last_commits(commit, dir.as_ref(), std::slice::from_ref(&name))
            .await
        {
            Ok(map) => match map.get(&name).copied() {
                Some(cid) => match self.load_commit(cid).await {
                    Ok(c) => Some(self.verify_commit_out(&c).await),
                    Err(err) if err.is_domain_miss() => None,
                    Err(err) => return Err(err),
                },
                None => None,
            },
            Err(err) if err.is_domain_miss() => None,
            Err(err) => return Err(err),
        };

        Ok(EntryOut {
            name,
            mode: entry.kind.mode_octal().to_string(),
            oid: entry.oid,
            size,
            last_commit,
            submodule,
        })
    }

    /// Lists directory entries at `(ref, path)` with modes, blob sizes, and
    /// budgeted `lastCommit` attribution for each entry and for the directory
    /// itself (`org.tangled.git.getTree`).
    pub async fn get_tree(&self, params: TreeParams) -> Result<TreeOut, ReadsError> {
        let commit = self.resolve_commit(params.refspec.as_deref()).await?;
        let dir_path = match params.path.as_deref() {
            None | Some("") => None,
            Some(raw) => Some(RepoPath::new(raw).map_err(|_| ReadsError::PathNotFound)?),
        };

        let entries = self
            .tree_entries_at(commit, dir_path.as_ref())
            .await?
            .ok_or(ReadsError::PathNotFound)?;

        let names: Vec<String> = entries.iter().map(|entry| entry.name.clone()).collect();
        let attributed = match self.last_commits(commit, dir_path.as_ref(), &names).await {
            Ok(map) => map,
            Err(err) if err.is_domain_miss() => HashMap::new(),
            Err(err) => return Err(err),
        };

        let unique_cids = dedup_oids(&attributed.values().copied().collect::<Vec<_>>());
        let mut decoded_commits: HashMap<Oid, Commit> = HashMap::new();
        if !unique_cids.is_empty() {
            let raw_commits = self
                .objects
                .read_batch(&unique_cids, MAX_METADATA_OBJECT_BYTES)
                .await?;
            for cid in unique_cids {
                if let Some((ObjectKind::Commit, bytes)) = raw_commits.get(&cid) {
                    decoded_commits.insert(cid, parse_commit(cid, bytes)?);
                }
            }
        }

        let tree_entries: Vec<TreeEntryOut> = entries
            .into_iter()
            .map(|entry| {
                let last_commit = attributed
                    .get(&entry.name)
                    .and_then(|cid| decoded_commits.get(cid))
                    .map(CommitOut::of);
                TreeEntryOut {
                    name: entry.name,
                    mode: entry.kind.mode_octal().to_string(),
                    size: i64::try_from(entry.size).unwrap_or(i64::MAX),
                    last_commit,
                }
            })
            .collect();

        let newest = match attributed
            .values()
            .filter_map(|cid| decoded_commits.get(cid))
            .max_by_key(|c| (c.author.time, c.id))
        {
            Some(commit) => Some(self.verify_commit_out(commit).await),
            None => None,
        };

        Ok(TreeOut {
            entries: tree_entries,
            last_commit: newest,
        })
    }

    /// Parses `.gitmodules` at `commit`, returning an empty list if absent or
    /// non-file.
    async fn submodules(&self, commit: Oid) -> Result<Vec<Submodule>, ReadsError> {
        let Ok(gitmodules_path) = RepoPath::new(".gitmodules") else {
            return Ok(Vec::new());
        };
        let Some(entry) = self.entry_at(commit, &gitmodules_path).await? else {
            return Ok(Vec::new());
        };
        if !entry.kind.is_file() {
            return Ok(Vec::new());
        }
        let Some((ObjectKind::Blob, raw)) = self
            .objects
            .read(&entry.oid, MAX_METADATA_OBJECT_BYTES)
            .await?
        else {
            return Ok(Vec::new());
        };

        Ok(parse_gitmodules(&String::from_utf8_lossy(&raw)))
    }

    /// Resolves `path` inside `commit`'s root tree.
    pub(crate) async fn entry_at(
        &self,
        commit: Oid,
        path: &RepoPath,
    ) -> Result<Option<PathEntry>, ReadsError> {
        let root = self.commit_tree(commit).await?;
        self.entry_at_root(root, path).await
    }

    async fn entry_at_root(
        &self,
        root: Oid,
        path: &RepoPath,
    ) -> Result<Option<PathEntry>, ReadsError> {
        let mut current = root;
        let mut components = path.components().peekable();
        let mut depth = 0usize;
        while let Some(component) = components.next() {
            depth += 1;
            if depth > MAX_TREE_DEPTH {
                return Err(ReadsError::DepthExceeded("tree nesting"));
            }
            let tree = self.load_tree(current).await?;
            let Some(entry) = tree.find_entry(component) else {
                return Ok(None);
            };
            if components.peek().is_some() {
                if !entry.kind.is_tree() {
                    return Ok(None);
                }
                current = entry.oid;
            } else {
                return Ok(Some(PathEntry {
                    oid: entry.oid,
                    kind: entry.kind,
                }));
            }
        }

        Ok(None)
    }

    async fn tree_entries(&self, tree_oid: Oid) -> Result<Vec<SizedEntry>, ReadsError> {
        let tree = self.load_tree(tree_oid).await?;
        let blob_oids: Vec<Oid> = tree
            .entries
            .iter()
            .filter(|entry| entry.kind.is_blob_or_link())
            .map(|entry| entry.oid)
            .collect();
        let headers = if blob_oids.is_empty() {
            HashMap::new()
        } else {
            self.objects.headers(&blob_oids).await?
        };
        let out = tree
            .entries
            .into_iter()
            .map(|entry| {
                let size = if entry.kind.is_blob_or_link() {
                    match headers.get(&entry.oid) {
                        Some(&(ObjectKind::Blob, size)) => size,
                        _ => 0,
                    }
                } else {
                    0
                };
                SizedEntry {
                    name: entry.name,
                    oid: entry.oid,
                    kind: entry.kind,
                    size,
                }
            })
            .collect();

        Ok(out)
    }

    async fn tree_entries_at(
        &self,
        commit: Oid,
        dir: Option<&RepoPath>,
    ) -> Result<Option<Vec<SizedEntry>>, ReadsError> {
        let Some(dir) = dir else {
            let root = self.commit_tree(commit).await?;
            return self.tree_entries(root).await.map(Some);
        };
        match self.entry_at(commit, dir).await? {
            None => Ok(None),
            Some(entry) => match entry.kind {
                EntryKind::Tree => self.tree_entries(entry.oid).await.map(Some),
                EntryKind::Commit => Ok(None),
                EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                    Ok(Some(Vec::new()))
                }
            },
        }
    }

    /// Computes the most recent commit that touched each entry in `names`
    /// within `dir`, bounded by `max_tree_last_commit_steps` and
    /// `tree_last_commit_timeout_micros`.
    ///
    /// Returns partial attribution cleanly if the budget is exhausted (never
    /// hangs).
    async fn last_commits(
        &self,
        start: Oid,
        dir: Option<&RepoPath>,
        names: &[String],
    ) -> Result<HashMap<String, Oid>, ReadsError> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }

        LastCommitWalk::start(self, start, dir, names)
            .await?
            .run(self)
            .await
    }
}
