use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use prusik_ports::{Clock, CommitGraphQuery, GitMetaReader, GitObjectReader};
use prusik_types::{Oid, RepoPath};

use crate::error::ReadsError;
use crate::objects::{Commit, Tree, TreeEntry};
use crate::wire::{
    CommitOut, ListCommitsOut, ListCommitsParams, TreeEntryOut, TreeOut, TreeParams, clamp_limit,
};
use crate::{DEFAULT_PAGE, GitReadEngine, MAX_PAGE};

/// Portable step-count and optional wall-clock budget tracker (safe on
/// `wasm32-unknown-unknown`).
#[derive(Clone)]
pub(crate) struct BudgetTracker {
    clock: Option<Arc<dyn Clock>>,
    deadline_micros: Option<u64>,
    steps: usize,
    max_steps: usize,
}

impl BudgetTracker {
    pub(crate) fn new(
        clock: Option<Arc<dyn Clock>>,
        timeout_micros: Option<u64>,
        max_steps: usize,
    ) -> Self {
        let deadline_micros = match (&clock, timeout_micros) {
            (Some(clock), Some(timeout)) => Some(clock.now_unix_micros().saturating_add(timeout)),
            _ => None,
        };
        Self {
            clock,
            deadline_micros,
            steps: 0,
            max_steps,
        }
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        if self.steps >= self.max_steps {
            return true;
        }
        if let (Some(clock), Some(deadline)) = (&self.clock, self.deadline_micros)
            && clock.now_unix_micros() >= deadline
        {
            return true;
        }
        false
    }

    pub(crate) fn tick(&mut self) -> bool {
        if self.is_exhausted() {
            return false;
        }
        self.steps += 1;
        true
    }
}

/// Resumable cursor for path-filtered commit history
/// (`<start_oid>.<visits>.<last_oid>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bookmark {
    pub start: Oid,
    pub visits: u64,
    pub last: Oid,
}

impl Bookmark {
    fn origin(start: Oid) -> Self {
        Self {
            start,
            visits: 0,
            last: start,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ReadsError> {
        let mut parts = raw.splitn(3, '.');
        let stale = || {
            ReadsError::InvalidRequest(
                "this path's history changed or the cursor came from another path".to_string(),
            )
        };
        let start = Oid::from_hex(parts.next().ok_or_else(stale)?).map_err(|_| stale())?;
        let visits = parts
            .next()
            .ok_or_else(stale)?
            .parse::<u64>()
            .map_err(|_| stale())?;
        let last = Oid::from_hex(parts.next().ok_or_else(stale)?).map_err(|_| stale())?;
        Ok(Self {
            start,
            visits,
            last,
        })
    }
}

impl fmt::Display for Bookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.start, self.visits, self.last)
    }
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

#[derive(Debug, Clone)]
pub(crate) struct CommitLite {
    pub(crate) tree: Oid,
    pub(crate) parents: Vec<Oid>,
    pub(crate) committer_time: i64,
}

#[derive(Default)]
pub(crate) struct HistoryCache {
    commits: HashMap<Oid, CommitLite>,
    trees: HashMap<Oid, Tree>,
    dir_resolutions: HashMap<Oid, Option<Oid>>,
    max_entries: usize,
}

impl HistoryCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            commits: HashMap::new(),
            trees: HashMap::new(),
            dir_resolutions: HashMap::new(),
            max_entries: max_entries.max(64),
        }
    }

    pub(crate) async fn commit_lite<R: GitObjectReader, M: GitMetaReader>(
        &mut self,
        engine: &GitReadEngine<R, M>,
        oid: Oid,
    ) -> Result<CommitLite, ReadsError> {
        if let Some(cached) = self.commits.get(&oid) {
            return Ok(cached.clone());
        }
        let lite = if let Some(row) = engine.meta.get_commit(&engine.repo, oid).await? {
            CommitLite {
                tree: row.tree_oid,
                parents: row.parents,
                committer_time: row.committer_time,
            }
        } else {
            let commit = engine.load_commit(oid).await?;
            CommitLite {
                tree: commit.tree,
                parents: commit.parents,
                committer_time: commit.committer.time.get(),
            }
        };
        if self.commits.len() >= self.max_entries {
            self.commits.clear();
        }
        self.commits.insert(oid, lite.clone());
        Ok(lite)
    }

    pub(crate) async fn load_tree<R: GitObjectReader, M: GitMetaReader>(
        &mut self,
        engine: &GitReadEngine<R, M>,
        oid: Oid,
    ) -> Result<&Tree, ReadsError> {
        if !self.trees.contains_key(&oid) {
            let tree = engine.load_tree(oid).await?;
            if self.trees.len() >= self.max_entries {
                self.trees.clear();
            }
            self.trees.insert(oid, tree);
        }
        Ok(self.trees.get(&oid).expect("just inserted"))
    }

    pub(crate) async fn resolve_dir<R: GitObjectReader, M: GitMetaReader>(
        &mut self,
        engine: &GitReadEngine<R, M>,
        root: Oid,
        dir: Option<&RepoPath>,
    ) -> Result<Option<Oid>, ReadsError> {
        let Some(dir) = dir else {
            return Ok(Some(root));
        };
        if let Some(&cached) = self.dir_resolutions.get(&root) {
            return Ok(cached);
        }
        let mut current = root;
        let mut resolved = Some(root);
        for component in dir.components() {
            let tree = self.load_tree(engine, current).await?;
            let next = tree
                .entries
                .iter()
                .find(|entry| entry.name == component && entry.kind.is_tree())
                .map(|entry| entry.oid);
            match next {
                Some(subtree) => {
                    current = subtree;
                    resolved = Some(subtree);
                }
                None => {
                    resolved = None;
                    break;
                }
            }
        }
        if self.dir_resolutions.len() >= self.max_entries {
            self.dir_resolutions.clear();
        }
        self.dir_resolutions.insert(root, resolved);
        Ok(resolved)
    }
}

fn find_entry_in_tree<'a>(tree: &'a Tree, name: &str) -> Option<&'a TreeEntry> {
    tree.entries.iter().find(|entry| entry.name == name)
}

fn stale_cursor_err() -> ReadsError {
    ReadsError::InvalidRequest(
        "this path's history changed or the cursor came from another path".to_string(),
    )
}

impl<R, M> GitReadEngine<R, M>
where
    R: GitObjectReader,
    M: GitMetaReader,
{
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
        let attributed = self
            .last_commits(commit, dir_path.as_ref(), &names)
            .await
            .unwrap_or_default();

        let mut decoded_commits: HashMap<Oid, Commit> = HashMap::new();
        for &cid in attributed.values() {
            if !decoded_commits.contains_key(&cid)
                && let Ok(parsed) = self.load_commit(cid).await
            {
                decoded_commits.insert(cid, parsed);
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

        let newest = attributed
            .values()
            .filter_map(|cid| decoded_commits.get(cid))
            .max_by_key(|c| (c.author.time, c.id))
            .map(CommitOut::of);

        Ok(TreeOut {
            entries: tree_entries,
            last_commit: newest,
        })
    }

    /// Computes the most recent commit that touched each entry in `names`
    /// within `dir`, bounded by `max_tree_last_commit_steps` and
    /// `tree_last_commit_timeout_micros`.
    ///
    /// Returns partial attribution cleanly if the budget is exhausted (never
    /// hangs).
    pub async fn last_commits(
        &self,
        start: Oid,
        dir: Option<&RepoPath>,
        names: &[String],
    ) -> Result<HashMap<String, Oid>, ReadsError> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }

        let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();

        let mut budget = BudgetTracker::new(
            self.clock.clone(),
            self.budgets.tree_last_commit_timeout_micros,
            self.budgets.max_tree_last_commit_steps,
        );
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries);

        let mut remaining = EntryBitSet::all(sorted.len());
        let mut pending: HashMap<Oid, EntryBitSet> = HashMap::new();
        let mut queue: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
        let mut arrival = 0u64;

        let start_lite = cache.commit_lite(self, start).await?;
        arrival += 1;
        queue.push((start_lite.committer_time, Reverse(arrival), start));
        pending.insert(start, remaining.clone());

        let mut attributed: HashMap<String, Oid> = HashMap::new();

        while !remaining.is_empty() {
            let Some((_, _, commit_oid)) = queue.pop() else {
                break;
            };
            if !budget.tick() {
                break;
            }
            let Some(mut open) = pending.remove(&commit_oid) else {
                continue;
            };
            open = open.split_off(&remaining);
            if open.is_empty() {
                continue;
            }

            let lite = cache.commit_lite(self, commit_oid).await?;
            let here_dir = cache.resolve_dir(self, lite.tree, dir).await?;

            if lite.parents.is_empty() {
                // Root commit: every open entry present in this directory
                // belongs to this commit.
                if let Some(here_tree_oid) = here_dir {
                    let here_tree = cache.load_tree(self, here_tree_oid).await?.clone();
                    let mut found = EntryBitSet::none(sorted.len());
                    for idx in open.ones() {
                        if find_entry_in_tree(&here_tree, sorted[idx]).is_some() {
                            found.insert(idx);
                            attributed.insert(sorted[idx].to_string(), commit_oid);
                        }
                    }
                    remaining.difference_with(&found);
                }
                continue;
            }

            let mut unresolved = open;
            for &parent_oid in &lite.parents {
                if unresolved.is_empty() {
                    break;
                }
                let parent_lite = cache.commit_lite(self, parent_oid).await?;
                let same = if parent_lite.tree == lite.tree {
                    unresolved.clone()
                } else {
                    let there_dir = cache.resolve_dir(self, parent_lite.tree, dir).await?;
                    if here_dir == there_dir {
                        unresolved.clone()
                    } else {
                        self.same_entries(&mut cache, here_dir, there_dir, &sorted, &unresolved)
                            .await?
                    }
                };
                let passed = unresolved.split_off(&same);
                if !passed.is_empty() {
                    if let Some(existing) = pending.get_mut(&parent_oid) {
                        existing.union_with(&passed);
                    } else {
                        arrival += 1;
                        queue.push((parent_lite.committer_time, Reverse(arrival), parent_oid));
                        pending.insert(parent_oid, passed);
                    }
                }
            }

            if !unresolved.is_empty() {
                for idx in unresolved.ones() {
                    attributed.insert(sorted[idx].to_string(), commit_oid);
                }
                remaining.difference_with(&unresolved);
            }
        }

        Ok(attributed)
    }

    async fn same_entries(
        &self,
        cache: &mut HistoryCache,
        here_dir: Option<Oid>,
        there_dir: Option<Oid>,
        tracked: &[&str],
        unresolved: &EntryBitSet,
    ) -> Result<EntryBitSet, ReadsError> {
        let here_tree = match here_dir {
            Some(oid) => Some(cache.load_tree(self, oid).await?.clone()),
            None => None,
        };
        let there_tree = match there_dir {
            Some(oid) => Some(cache.load_tree(self, oid).await?.clone()),
            None => None,
        };
        let mut same = EntryBitSet::none(tracked.len());
        for idx in unresolved.ones() {
            let name = tracked[idx];
            let a = here_tree.as_ref().and_then(|t| find_entry_in_tree(t, name));
            let b = there_tree
                .as_ref()
                .and_then(|t| find_entry_in_tree(t, name));
            if a == b {
                same.insert(idx);
            }
        }
        Ok(same)
    }

    /// Lists commits reachable from `ref`, optionally filtered to a single
    /// `path`, with cursor pagination (`org.tangled.git.listCommits`).
    ///
    /// Uses [`RepoMetaStore::query_commits`] as a fast path when no path filter
    /// is supplied.
    pub async fn list_commits(
        &self,
        params: ListCommitsParams,
    ) -> Result<ListCommitsOut, ReadsError> {
        if params.refspec.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing ref parameter".to_string(),
            ));
        }
        let limit = clamp_limit(params.limit, DEFAULT_PAGE, MAX_PAGE);
        let start = self.resolve_commit(Some(&params.refspec)).await?;

        match params.path.as_deref() {
            None | Some("") => {
                self.full_commit_log(start, limit, params.cursor.as_deref())
                    .await
            }
            Some(raw_path) => {
                let Ok(repo_path) = RepoPath::new(raw_path) else {
                    return Ok(ListCommitsOut::default());
                };
                self.path_commit_log(start, &repo_path, limit, params.cursor.as_deref())
                    .await
            }
        }
    }

    async fn full_commit_log(
        &self,
        start: Oid,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListCommitsOut, ReadsError> {
        let after = match cursor {
            None | Some("") => None,
            Some(raw) => {
                let oid = Oid::from_hex(raw).map_err(|_| stale_cursor_err())?;
                let commit = self
                    .peel_to_commit(oid)
                    .await
                    .map_err(|_| stale_cursor_err())?;
                Some(commit)
            }
        };

        // Fast path: indexed commit-graph query via RepoMetaStore.
        let query_limit = u32::try_from(limit.saturating_add(1)).unwrap_or(u32::MAX);
        let page = self
            .meta
            .query_commits(
                &self.repo,
                CommitGraphQuery {
                    tip: Some(start),
                    cursor: after,
                    limit: query_limit,
                },
            )
            .await?;

        let usable_fast_path = !page.commits.is_empty()
            && match after {
                None => page.commits[0].oid == start,
                Some(after_oid) => page.commits[0].oid != after_oid,
            };

        if usable_fast_path {
            let has_more = page.commits.len() > limit || page.next_cursor.is_some();
            let mut commits = Vec::with_capacity(page.commits.len().min(limit));
            for row in page.commits.into_iter().take(limit) {
                let commit = self.load_commit(row.oid).await?;
                commits.push(CommitOut::of(&commit));
            }
            let next_cursor = has_more
                .then(|| commits.last().map(|c| c.hash.to_hex()))
                .flatten();
            return Ok(ListCommitsOut {
                commits,
                cursor: next_cursor,
            });
        }

        // Fallback: walk commit graph directly in newest-first committer-time
        // order.
        self.walk_full_log_fallback(start, limit, after).await
    }

    async fn walk_full_log_fallback(
        &self,
        start: Oid,
        limit: usize,
        after: Option<Oid>,
    ) -> Result<ListCommitsOut, ReadsError> {
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries);
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
        let mut arrival = 0u64;

        let start_lite = cache.commit_lite(self, start).await?;
        seen.insert(start);
        arrival += 1;
        queue.push((start_lite.committer_time, Reverse(arrival), start));

        let mut past_cursor = after.is_none();
        let mut collected: Vec<Oid> = Vec::with_capacity(limit + 1);

        while let Some((_, _, oid)) = queue.pop() {
            let lite = cache.commit_lite(self, oid).await?;
            for parent in lite.parents {
                if seen.insert(parent) {
                    let parent_lite = cache.commit_lite(self, parent).await?;
                    arrival += 1;
                    queue.push((parent_lite.committer_time, Reverse(arrival), parent));
                }
            }

            if past_cursor {
                collected.push(oid);
                if collected.len() > limit {
                    break;
                }
            } else if Some(oid) == after {
                past_cursor = true;
            }
        }

        if !past_cursor {
            return Err(stale_cursor_err());
        }

        let has_more = collected.len() > limit;
        let mut commits = Vec::with_capacity(collected.len().min(limit));
        for oid in collected.into_iter().take(limit) {
            let commit = self.load_commit(oid).await?;
            commits.push(CommitOut::of(&commit));
        }
        let next_cursor = has_more
            .then(|| commits.last().map(|c| c.hash.to_hex()))
            .flatten();

        Ok(ListCommitsOut {
            commits,
            cursor: next_cursor,
        })
    }

    async fn path_commit_log(
        &self,
        start: Oid,
        path: &RepoPath,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListCommitsOut, ReadsError> {
        let from = match cursor {
            None | Some("") => Bookmark::origin(start),
            Some(raw) => Bookmark::parse(raw)?,
        };

        let resumed = self
            .peel_to_commit(from.start)
            .await
            .map_err(|_| stale_cursor_err())?;
        if resumed != start && !self.is_ancestor_of(resumed, start).await? {
            return Err(stale_cursor_err());
        }

        let dir = path.parent();
        let entry_name = path.file_name();
        let mut budget = BudgetTracker::new(
            self.clock.clone(),
            self.budgets.path_log_timeout_micros,
            self.budgets.max_path_log_steps,
        );
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries);

        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
        let mut arrival = 0u64;

        let resumed_lite = cache.commit_lite(self, resumed).await?;
        seen.insert(resumed);
        arrival += 1;
        queue.push((resumed_lite.committer_time, Reverse(arrival), resumed));

        let mut bookmark = Bookmark::origin(resumed);

        // Fast-forward through already-visited commits to resume from exact
        // bookmark state.
        for _ in 0..from.visits {
            let Some((_, _, commit_oid)) = queue.pop() else {
                return Err(stale_cursor_err());
            };
            if !budget.tick() {
                return Err(ReadsError::HistoryTimeout);
            }
            bookmark.visits += 1;
            bookmark.last = commit_oid;

            let lite = cache.commit_lite(self, commit_oid).await?;
            let touched = self
                .enqueue_path_parents(
                    &mut cache,
                    &lite,
                    dir.as_ref(),
                    entry_name,
                    &mut seen,
                    &mut queue,
                    &mut arrival,
                )
                .await?;
            if touched {
                for &parent in &lite.parents {
                    if seen.insert(parent) {
                        let parent_lite = cache.commit_lite(self, parent).await?;
                        arrival += 1;
                        queue.push((parent_lite.committer_time, Reverse(arrival), parent));
                    }
                }
            }
        }

        if bookmark != from {
            return Err(stale_cursor_err());
        }

        let mut commit_oids: Vec<Oid> = Vec::with_capacity(limit);
        let mut next_bookmark: Option<Bookmark> = None;

        while let Some((_, _, commit_oid)) = queue.pop() {
            if !budget.tick() {
                // Re-insert or pause before this pop? We haven't consumed it
                // yet, so bookmark still reflects the last completed visit.
                if bookmark == from {
                    return Err(ReadsError::HistoryTimeout);
                }
                next_bookmark = Some(bookmark);
                break;
            }
            bookmark.visits += 1;
            bookmark.last = commit_oid;

            let lite = cache.commit_lite(self, commit_oid).await?;
            let touched = self
                .enqueue_path_parents(
                    &mut cache,
                    &lite,
                    dir.as_ref(),
                    entry_name,
                    &mut seen,
                    &mut queue,
                    &mut arrival,
                )
                .await?;
            if touched {
                for &parent in &lite.parents {
                    if seen.insert(parent) {
                        let parent_lite = cache.commit_lite(self, parent).await?;
                        arrival += 1;
                        queue.push((parent_lite.committer_time, Reverse(arrival), parent));
                    }
                }
                commit_oids.push(commit_oid);
                if commit_oids.len() >= limit {
                    if !queue.is_empty() {
                        next_bookmark = Some(bookmark);
                    }
                    break;
                }
            }
        }

        let mut commits = Vec::with_capacity(commit_oids.len());
        for oid in commit_oids {
            let commit = self.load_commit(oid).await?;
            commits.push(CommitOut::of(&commit));
        }

        Ok(ListCommitsOut {
            commits,
            cursor: next_bookmark.map(|b| b.to_string()),
        })
    }

    /// Compares `entry_name` in `dir` against each parent of `lite` (TREESAME
    /// semantics).
    ///
    /// If ANY parent has the exact same entry (including both absent), follows
    /// that parent and returns `Ok(false)` (commit did not touch the path).
    /// Otherwise returns `Ok(true)`.
    #[allow(clippy::too_many_arguments)]
    async fn enqueue_path_parents(
        &self,
        cache: &mut HistoryCache,
        lite: &CommitLite,
        dir: Option<&RepoPath>,
        entry_name: &str,
        seen: &mut HashSet<Oid>,
        queue: &mut BinaryHeap<(i64, Reverse<u64>, Oid)>,
        arrival: &mut u64,
    ) -> Result<bool, ReadsError> {
        let here_dir = cache.resolve_dir(self, lite.tree, dir).await?;

        if lite.parents.is_empty() {
            let present = match here_dir {
                Some(tree_oid) => {
                    let tree = cache.load_tree(self, tree_oid).await?;
                    find_entry_in_tree(tree, entry_name).is_some()
                }
                None => false,
            };
            return Ok(present);
        }

        let mut here_entry_loaded: Option<Option<TreeEntry>> = None;

        for &parent_oid in &lite.parents {
            let parent_lite = cache.commit_lite(self, parent_oid).await?;
            let is_same = if parent_lite.tree == lite.tree {
                true
            } else {
                let there_dir = cache.resolve_dir(self, parent_lite.tree, dir).await?;
                if here_dir == there_dir {
                    true
                } else {
                    if here_entry_loaded.is_none() {
                        here_entry_loaded = Some(match here_dir {
                            Some(oid) => {
                                find_entry_in_tree(cache.load_tree(self, oid).await?, entry_name)
                                    .cloned()
                            }
                            None => None,
                        });
                    }
                    let there_entry = match there_dir {
                        Some(oid) => {
                            find_entry_in_tree(cache.load_tree(self, oid).await?, entry_name)
                                .cloned()
                        }
                        None => None,
                    };
                    here_entry_loaded.as_ref().unwrap() == &there_entry
                }
            };
            if is_same {
                if seen.insert(parent_oid) {
                    *arrival += 1;
                    queue.push((parent_lite.committer_time, Reverse(*arrival), parent_oid));
                }
                return Ok(false);
            }
        }

        Ok(true)
    }

    async fn is_ancestor_of(&self, candidate: Oid, descendant: Oid) -> Result<bool, ReadsError> {
        if candidate == descendant {
            return Ok(true);
        }
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut stack = vec![descendant];
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            for parent in self.commit_parents(current).await? {
                if parent == candidate {
                    return Ok(true);
                }
                stack.push(parent);
            }
        }
        Ok(false)
    }
}
