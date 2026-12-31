use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use prusik_ports::{Clock, CommitGraphQuery};
use prusik_types::{ObjectKind, Oid, RepoPath};

use crate::error::ReadsError;
use crate::objects::{Commit, Tree, TreeEntry, parse_commit, parse_tree};
use crate::wire::{
    CommitOut, ListCommitsOut, ListCommitsParams, TreeEntryOut, TreeOut, TreeParams, clamp_limit,
};
use crate::{DEFAULT_PAGE, GitReadEngine, MAX_PAGE, dedup_oids};

const TREE_PREFETCH_BATCH: usize = 64;

/// Portable step-count and optional wall-clock budget tracker (safe on
/// `wasm32-unknown-unknown`).
#[derive(Clone)]
pub struct BudgetTracker {
    clock: Option<Arc<dyn Clock>>,
    deadline_micros: Option<u64>,
    steps: usize,
    max_steps: usize,
}

impl BudgetTracker {
    pub fn new(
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

    pub fn is_timed_out(&self) -> bool {
        if let (Some(clock), Some(deadline)) = (&self.clock, self.deadline_micros)
            && clock.now_unix_micros() >= deadline
        {
            return true;
        }
        false
    }

    pub fn is_exhausted(&self) -> bool {
        self.steps >= self.max_steps || self.is_timed_out()
    }

    pub fn tick(&mut self) -> bool {
        if self.is_exhausted() {
            return false;
        }
        self.steps += 1;
        true
    }

    pub fn remaining_steps(&self) -> usize {
        self.max_steps.saturating_sub(self.steps)
    }
}

/// Resumable cursor for path-filtered commit history
/// (`<start_oid>.<visits>.<last_oid>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bookmark {
    start: Oid,
    visits: u64,
    last: Oid,
}

impl Bookmark {
    fn origin(start: Oid) -> Self {
        Self {
            start,
            visits: 0,
            last: start,
        }
    }

    fn parse(raw: &str) -> Result<Self, ReadsError> {
        let mut parts = raw.splitn(3, '.');
        let start = Oid::from_hex(parts.next().ok_or_else(stale_cursor_err)?)
            .map_err(|_| stale_cursor_err())?;
        let visits = parts
            .next()
            .ok_or_else(stale_cursor_err)?
            .parse::<u64>()
            .map_err(|_| stale_cursor_err())?;
        let last = Oid::from_hex(parts.next().ok_or_else(stale_cursor_err)?)
            .map_err(|_| stale_cursor_err())?;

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

/// Priority queue yielding commit OIDs in newest-first `committer_time` order,
/// breaking ties by earliest insertion order (`arrival ASC`).
#[derive(Default)]
pub struct CommitTimeQueue {
    heap: BinaryHeap<(i64, Reverse<u64>, Oid)>,
    arrival: u64,
}

impl CommitTimeQueue {
    pub fn push(&mut self, oid: Oid, committer_time: i64) {
        self.arrival += 1;
        self.heap.push((committer_time, Reverse(self.arrival), oid));
    }

    pub fn pop(&mut self) -> Option<Oid> {
        self.heap.pop().map(|(_, _, oid)| oid)
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    pub fn iter_oids(&self) -> impl Iterator<Item = Oid> + '_ {
        self.heap.iter().map(|&(_, _, oid)| oid)
    }
}

#[derive(Debug, Clone)]
pub struct CommitLite {
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub committer_time: i64,
}

#[derive(Default)]
pub struct HistoryCache {
    commits: HashMap<Oid, CommitLite>,
    trees: HashMap<Oid, Tree>,
    dir_resolutions: HashMap<Oid, Option<Oid>>,
    max_entries: usize,
    prefetch_limit: usize,
}

impl HistoryCache {
    pub fn new(max_entries: usize) -> Self {
        let max_entries = max_entries.max(64);
        Self {
            commits: HashMap::new(),
            trees: HashMap::new(),
            dir_resolutions: HashMap::new(),
            max_entries,
            prefetch_limit: max_entries.min(512),
        }
    }

    pub fn with_prefetch_limit(mut self, limit: usize) -> Self {
        self.prefetch_limit = limit.clamp(1, self.max_entries);
        self
    }

    pub async fn prefetch_commits(
        &mut self,
        engine: &GitReadEngine,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<(), ReadsError> {
        if starts.is_empty() || limit == 0 {
            return Ok(());
        }
        let missing: Vec<Oid> = dedup_oids(
            &starts
                .iter()
                .copied()
                .filter(|oid| !self.commits.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return Ok(());
        }
        let batch_limit = limit.min(self.max_entries);
        let rows = engine
            .meta
            .prefetch_commit_graph(&engine.repo, &missing, stop_at, batch_limit)
            .await?;
        if !rows.is_empty() {
            if self.commits.len().saturating_add(rows.len()) > self.max_entries {
                self.commits.clear();
            }
            for row in rows {
                self.commits.insert(
                    row.oid,
                    CommitLite {
                        tree: row.tree_oid,
                        parents: row.parents,
                        committer_time: row.committer_time,
                    },
                );
            }
        }

        Ok(())
    }

    pub async fn ensure_commits(
        &mut self,
        engine: &GitReadEngine,
        oids: &[Oid],
    ) -> Result<(), ReadsError> {
        let missing: Vec<Oid> = dedup_oids(
            &oids
                .iter()
                .copied()
                .filter(|oid| !self.commits.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return Ok(());
        }
        self.prefetch_commits(engine, &missing, &[], self.prefetch_limit)
            .await?;

        let still_missing: Vec<Oid> = missing
            .into_iter()
            .filter(|oid| !self.commits.contains_key(oid))
            .collect();
        if !still_missing.is_empty() {
            let loaded = engine.load_commits_batch(&still_missing).await?;
            if self.commits.len().saturating_add(loaded.len()) > self.max_entries {
                self.commits.clear();
            }
            for commit in loaded {
                self.commits.insert(
                    commit.id,
                    CommitLite {
                        tree: commit.tree,
                        parents: commit.parents,
                        committer_time: commit.committer.time.get(),
                    },
                );
            }
        }

        Ok(())
    }

    pub async fn commit_lite(
        &mut self,
        engine: &GitReadEngine,
        oid: Oid,
    ) -> Result<CommitLite, ReadsError> {
        if let Some(cached) = self.commits.get(&oid) {
            return Ok(cached.clone());
        }
        self.ensure_commits(engine, &[oid]).await?;

        self.commits
            .get(&oid)
            .cloned()
            .ok_or(ReadsError::ObjectNotFound(oid))
    }

    pub async fn ensure_trees(
        &mut self,
        engine: &GitReadEngine,
        oids: &[Oid],
    ) -> Result<(), ReadsError> {
        let missing: Vec<Oid> = dedup_oids(
            &oids
                .iter()
                .copied()
                .filter(|oid| !self.trees.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return Ok(());
        }
        let loaded = engine.load_trees_batch(&missing).await?;
        if self.trees.len().saturating_add(loaded.len()) > self.max_entries {
            self.trees.clear();
        }
        self.trees.extend(loaded);

        Ok(())
    }

    pub fn cached_tree(&self, oid: &Oid) -> Option<&Tree> {
        self.trees.get(oid)
    }

    pub async fn load_tree(
        &mut self,
        engine: &GitReadEngine,
        oid: Oid,
    ) -> Result<&Tree, ReadsError> {
        if !self.trees.contains_key(&oid) {
            self.ensure_trees(engine, &[oid]).await?;
        }

        self.trees.get(&oid).ok_or(ReadsError::ObjectNotFound(oid))
    }

    pub async fn resolve_dir(
        &mut self,
        engine: &GitReadEngine,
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

    fn needs_dir_tree(&self, root: Oid, dir: Option<&RepoPath>) -> bool {
        match dir {
            None => !self.trees.contains_key(&root),
            Some(_) => match self.dir_resolutions.get(&root) {
                None => true,
                Some(Some(dir_oid)) => !self.trees.contains_key(dir_oid),
                Some(None) => false,
            },
        }
    }

    pub fn needs_step_trees(&self, lite: &CommitLite, dir: Option<&RepoPath>) -> bool {
        self.needs_dir_tree(lite.tree, dir)
            || lite.parents.iter().any(|parent| {
                self.commits
                    .get(parent)
                    .is_some_and(|p| self.needs_dir_tree(p.tree, dir))
            })
    }

    /// Best-effort batch tree prefetcher for the upcoming commit frontier.
    ///
    /// Walks already-cached commits in newest-first `committer_time` order
    /// starting at `current` and `queued`, then loads their uncached root trees
    /// and every directory level down to `dir` in batched `read_batch` calls so
    /// subsequent `resolve_dir` / `load_tree` calls hit memory instead of
    /// issuing serial 1-tree R2 RTTs.
    ///
    /// Errors on speculative future trees are intentionally ignored here so
    /// unvisited commits never fail a request early; any real error on a
    /// visited commit is surfaced by the normal `resolve_dir` / `load_tree`
    /// path.
    pub async fn prefetch_frontier_trees(
        &mut self,
        engine: &GitReadEngine,
        current: Oid,
        queued: impl IntoIterator<Item = Oid>,
        dir: Option<&RepoPath>,
        max_commits: usize,
    ) {
        let dir_depth = dir.map(|d| d.components().count()).unwrap_or(0);
        let cache_safe_batch =
            (self.max_entries / (dir_depth + 2).max(2)).clamp(1, TREE_PREFETCH_BATCH);
        let commit_limit = max_commits.clamp(1, cache_safe_batch);

        let mut heap: BinaryHeap<(i64, Oid)> = BinaryHeap::new();
        let mut visited: HashSet<Oid> = HashSet::new();
        for oid in std::iter::once(current).chain(queued) {
            if visited.insert(oid)
                && let Some(lite) = self.commits.get(&oid)
            {
                heap.push((lite.committer_time, oid));
            }
        }

        let mut root_trees: Vec<Oid> = Vec::with_capacity(cache_safe_batch);
        let mut seen_trees: HashSet<Oid> = HashSet::with_capacity(cache_safe_batch);
        let mut expanded = 0usize;

        while expanded < commit_limit && root_trees.len() < cache_safe_batch {
            let Some((_, oid)) = heap.pop() else {
                break;
            };
            let Some(lite) = self.commits.get(&oid) else {
                continue;
            };
            expanded += 1;
            if self.needs_dir_tree(lite.tree, dir) && seen_trees.insert(lite.tree) {
                root_trees.push(lite.tree);
            }
            for &parent in &lite.parents {
                if let Some(parent_lite) = self.commits.get(&parent) {
                    if root_trees.len() < cache_safe_batch
                        && self.needs_dir_tree(parent_lite.tree, dir)
                        && seen_trees.insert(parent_lite.tree)
                    {
                        root_trees.push(parent_lite.tree);
                    }
                    if visited.insert(parent) {
                        heap.push((parent_lite.committer_time, parent));
                    }
                }
            }
        }

        if root_trees.is_empty() {
            return;
        }

        self.prefetch_dir_trees(engine, &root_trees, dir).await;
    }

    async fn prefetch_dir_trees(
        &mut self,
        engine: &GitReadEngine,
        root_trees: &[Oid],
        dir: Option<&RepoPath>,
    ) {
        let Some(dir) = dir else {
            self.prefetch_trees_best_effort(engine, root_trees).await;
            return;
        };

        let mut in_flight: Vec<(Oid, Oid)> = Vec::with_capacity(root_trees.len());
        let mut leaf_trees: Vec<Oid> = Vec::new();
        for &root in root_trees {
            match self.dir_resolutions.get(&root) {
                Some(&Some(leaf)) => {
                    if !self.trees.contains_key(&leaf) {
                        leaf_trees.push(leaf);
                    }
                }
                Some(None) => {}
                None => in_flight.push((root, root)),
            }
        }

        let mut newly_resolved: Vec<(Oid, Option<Oid>)> = Vec::with_capacity(in_flight.len());
        for component in dir.components() {
            if in_flight.is_empty() {
                break;
            }
            let level_oids: Vec<Oid> = in_flight.iter().map(|&(_, cur)| cur).collect();
            self.prefetch_trees_best_effort(engine, &level_oids).await;

            let mut next_in_flight = Vec::with_capacity(in_flight.len());
            for (root, cur) in in_flight {
                let Some(tree) = self.trees.get(&cur) else {
                    continue;
                };
                let next = tree
                    .entries
                    .iter()
                    .find(|entry| entry.name == component && entry.kind.is_tree())
                    .map(|entry| entry.oid);
                match next {
                    Some(subtree) => next_in_flight.push((root, subtree)),
                    None => newly_resolved.push((root, None)),
                }
            }
            in_flight = next_in_flight;
        }

        for (root, leaf) in in_flight {
            newly_resolved.push((root, Some(leaf)));
            leaf_trees.push(leaf);
        }

        if !newly_resolved.is_empty() {
            if self
                .dir_resolutions
                .len()
                .saturating_add(newly_resolved.len())
                > self.max_entries
            {
                self.dir_resolutions.clear();
            }
            self.dir_resolutions.extend(newly_resolved);
        }

        if !leaf_trees.is_empty() {
            self.prefetch_trees_best_effort(engine, &leaf_trees).await;
        }
    }

    async fn prefetch_trees_best_effort(&mut self, engine: &GitReadEngine, oids: &[Oid]) {
        let missing: Vec<Oid> = dedup_oids(
            &oids
                .iter()
                .copied()
                .filter(|oid| !self.trees.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return;
        }

        let mut to_read = Vec::with_capacity(missing.len());
        let mut parsed = Vec::with_capacity(missing.len());
        for oid in missing {
            if oid == oid.format().empty_tree() {
                parsed.push((
                    oid,
                    Tree {
                        entries: Vec::new(),
                    },
                ));
            } else {
                to_read.push(oid);
            }
        }

        if !to_read.is_empty()
            && let Ok(mut raw) = engine
                .objects
                .read_batch(&to_read, crate::MAX_METADATA_OBJECT_BYTES)
                .await
        {
            for oid in to_read {
                if let Some((ObjectKind::Tree, bytes)) = raw.remove(&oid)
                    && let Ok(tree) = parse_tree(oid, &bytes)
                {
                    parsed.push((oid, tree));
                }
            }
        }

        if !parsed.is_empty() {
            if self.trees.len().saturating_add(parsed.len()) > self.max_entries {
                self.trees.clear();
            }
            self.trees.extend(parsed);
        }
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

struct PathLogWalker<'a> {
    dir: Option<RepoPath>,
    entry_name: &'a str,
    cache: HistoryCache,
    seen: HashSet<Oid>,
    queue: CommitTimeQueue,
    bookmark: Bookmark,
}

impl<'a> PathLogWalker<'a> {
    async fn start(
        engine: &GitReadEngine,
        resumed: Oid,
        path: &'a RepoPath,
    ) -> Result<Self, ReadsError> {
        let prefetch_limit = engine
            .budgets
            .max_path_log_steps
            .min(engine.budgets.max_object_cache_entries);
        let mut cache = HistoryCache::new(engine.budgets.max_object_cache_entries)
            .with_prefetch_limit(prefetch_limit);
        cache
            .prefetch_commits(engine, &[resumed], &[], prefetch_limit)
            .await?;

        let resumed_lite = cache.commit_lite(engine, resumed).await?;
        let seen = HashSet::from([resumed]);
        let mut queue = CommitTimeQueue::default();
        queue.push(resumed, resumed_lite.committer_time);

        Ok(Self {
            dir: path.parent(),
            entry_name: path.file_name(),
            cache,
            seen,
            queue,
            bookmark: Bookmark::origin(resumed),
        })
    }

    fn pop(&mut self) -> Option<Oid> {
        self.queue.pop()
    }

    fn is_queue_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Visits `commit_oid`, updates the bookmark, enqueues next parents under
    /// TREESAME semantics, and returns `true` iff `commit_oid` touched the
    /// tracked path.
    async fn visit(
        &mut self,
        engine: &GitReadEngine,
        commit_oid: Oid,
        remaining_steps: usize,
    ) -> Result<bool, ReadsError> {
        self.bookmark.visits += 1;
        self.bookmark.last = commit_oid;

        let lite = self.cache.commit_lite(engine, commit_oid).await?;
        self.cache.ensure_commits(engine, &lite.parents).await?;
        let dir = self.dir.as_ref();
        if self.cache.needs_step_trees(&lite, dir) {
            self.cache
                .prefetch_frontier_trees(
                    engine,
                    commit_oid,
                    self.queue.iter_oids(),
                    dir,
                    remaining_steps.saturating_add(1),
                )
                .await;
        }
        let touched = self.enqueue_path_parents(engine, &lite).await?;
        if touched {
            for &parent in &lite.parents {
                if self.seen.insert(parent) {
                    let parent_lite = self.cache.commit_lite(engine, parent).await?;
                    self.queue.push(parent, parent_lite.committer_time);
                }
            }
        }

        Ok(touched)
    }

    fn cached_entry_in_dir(&self, dir_oid: Option<Oid>) -> Option<TreeEntry> {
        dir_oid.and_then(|oid| {
            self.cache
                .cached_tree(&oid)
                .and_then(|tree| find_entry_in_tree(tree, self.entry_name))
                .cloned()
        })
    }

    async fn is_parent_treesame(
        &mut self,
        engine: &GitReadEngine,
        lite_tree: Oid,
        here_dir: Option<Oid>,
        parent_tree: Oid,
        here_entry_loaded: &mut Option<Option<TreeEntry>>,
    ) -> Result<bool, ReadsError> {
        if parent_tree == lite_tree {
            return Ok(true);
        }
        let there_dir = self
            .cache
            .resolve_dir(engine, parent_tree, self.dir.as_ref())
            .await?;
        if here_dir == there_dir {
            return Ok(true);
        }

        let mut to_load = Vec::with_capacity(2);
        if here_entry_loaded.is_none()
            && let Some(oid) = here_dir
        {
            to_load.push(oid);
        }
        if let Some(oid) = there_dir {
            to_load.push(oid);
        }
        self.cache.ensure_trees(engine, &to_load).await?;

        let here_entry =
            here_entry_loaded.get_or_insert_with(|| self.cached_entry_in_dir(here_dir));
        let there_entry = self.cached_entry_in_dir(there_dir);

        Ok(*here_entry == there_entry)
    }

    /// Compares `entry_name` in `dir` against each parent of `lite` (TREESAME
    /// semantics).
    ///
    /// If ANY parent has the exact same entry (including both absent), follows
    /// that parent and returns `Ok(false)` (commit did not touch the path).
    /// Otherwise returns `Ok(true)`.
    async fn enqueue_path_parents(
        &mut self,
        engine: &GitReadEngine,
        lite: &CommitLite,
    ) -> Result<bool, ReadsError> {
        let here_dir = self
            .cache
            .resolve_dir(engine, lite.tree, self.dir.as_ref())
            .await?;

        if lite.parents.is_empty() {
            let present = match here_dir {
                Some(tree_oid) => {
                    let tree = self.cache.load_tree(engine, tree_oid).await?;
                    find_entry_in_tree(tree, self.entry_name).is_some()
                }
                None => false,
            };
            return Ok(present);
        }

        let mut here_entry_loaded: Option<Option<TreeEntry>> = None;

        for &parent_oid in &lite.parents {
            let parent_lite = self.cache.commit_lite(engine, parent_oid).await?;
            let is_same = self
                .is_parent_treesame(
                    engine,
                    lite.tree,
                    here_dir,
                    parent_lite.tree,
                    &mut here_entry_loaded,
                )
                .await?;
            if is_same {
                if self.seen.insert(parent_oid) {
                    self.queue.push(parent_oid, parent_lite.committer_time);
                }
                return Ok(false);
            }
        }

        Ok(true)
    }
}

impl GitReadEngine {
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
                .read_batch(&unique_cids, crate::MAX_METADATA_OBJECT_BYTES)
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
    pub(crate) async fn last_commits(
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
        let prefetch_limit = self
            .budgets
            .max_tree_last_commit_steps
            .min(self.budgets.max_object_cache_entries);
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries)
            .with_prefetch_limit(prefetch_limit);
        cache
            .prefetch_commits(self, &[start], &[], prefetch_limit)
            .await?;

        let mut remaining = EntryBitSet::all(sorted.len());
        let mut pending: HashMap<Oid, EntryBitSet> = HashMap::new();
        let mut queue = CommitTimeQueue::default();

        let start_lite = cache.commit_lite(self, start).await?;
        queue.push(start, start_lite.committer_time);
        pending.insert(start, remaining.clone());

        let mut attributed: HashMap<String, Oid> = HashMap::new();

        while !remaining.is_empty() {
            let Some(commit_oid) = queue.pop() else {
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
            cache.ensure_commits(self, &lite.parents).await?;
            if cache.needs_step_trees(&lite, dir) {
                cache
                    .prefetch_frontier_trees(
                        self,
                        commit_oid,
                        queue.iter_oids(),
                        dir,
                        budget.remaining_steps().saturating_add(1),
                    )
                    .await;
            }
            let here_dir = cache.resolve_dir(self, lite.tree, dir).await?;

            if lite.parents.is_empty() {
                // Root commit: every open entry present in this directory
                // belongs to this commit.
                if let Some(here_tree_oid) = here_dir {
                    let here_tree = cache.load_tree(self, here_tree_oid).await?;
                    let mut found = EntryBitSet::none(sorted.len());
                    for idx in open.ones() {
                        if find_entry_in_tree(here_tree, sorted[idx]).is_some() {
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
                        queue.push(parent_oid, parent_lite.committer_time);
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
        let mut to_load = Vec::with_capacity(2);
        if let Some(oid) = here_dir {
            to_load.push(oid);
        }
        if let Some(oid) = there_dir {
            to_load.push(oid);
        }
        cache.ensure_trees(self, &to_load).await?;
        let here_tree = here_dir.and_then(|oid| cache.cached_tree(&oid));
        let there_tree = there_dir.and_then(|oid| cache.cached_tree(&oid));
        let mut same = EntryBitSet::none(tracked.len());
        for idx in unresolved.ones() {
            let name = tracked[idx];
            let a = here_tree.and_then(|t| find_entry_in_tree(t, name));
            let b = there_tree.and_then(|t| find_entry_in_tree(t, name));
            if a == b {
                same.insert(idx);
            }
        }

        Ok(same)
    }

    /// Lists commits reachable from `ref`, optionally filtered to a single
    /// `path`, with cursor pagination (`org.tangled.git.listCommits`).
    ///
    /// Uses [`prusik_ports::GitMetaReader::query_commits`] as a fast path when
    /// no path filter is supplied.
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
                    .map_err(|err| err.map_domain_miss(stale_cursor_err))?;
                Some(commit)
            }
        };

        // Fast path: indexed commit-graph query via GitMetaReader.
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
            let page_oids: Vec<Oid> = page
                .commits
                .into_iter()
                .take(limit)
                .map(|row| row.oid)
                .collect();
            let loaded = self.load_commits_batch(&page_oids).await?;
            let commits: Vec<CommitOut> = loaded.iter().map(CommitOut::of).collect();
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
        let prefetch_limit = if after.is_none() {
            limit
                .saturating_add(1)
                .clamp(64, self.budgets.max_object_cache_entries.max(64))
        } else {
            self.budgets.max_object_cache_entries.clamp(64, 512)
        };
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries)
            .with_prefetch_limit(prefetch_limit);
        cache
            .prefetch_commits(self, &[start], &[], prefetch_limit)
            .await?;

        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue = CommitTimeQueue::default();

        let start_lite = cache.commit_lite(self, start).await?;
        seen.insert(start);
        queue.push(start, start_lite.committer_time);

        let mut past_cursor = after.is_none();
        let mut collected: Vec<Oid> = Vec::with_capacity(limit + 1);

        while let Some(oid) = queue.pop() {
            let lite = cache.commit_lite(self, oid).await?;
            let unvisited_parents: Vec<Oid> = lite
                .parents
                .iter()
                .copied()
                .filter(|parent| !seen.contains(parent))
                .collect();
            if !unvisited_parents.is_empty() {
                cache.ensure_commits(self, &unvisited_parents).await?;
                for parent in unvisited_parents {
                    if seen.insert(parent) {
                        let parent_lite = cache.commit_lite(self, parent).await?;
                        queue.push(parent, parent_lite.committer_time);
                    }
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
        let page_oids: Vec<Oid> = collected.into_iter().take(limit).collect();
        let loaded = self.load_commits_batch(&page_oids).await?;
        let commits: Vec<CommitOut> = loaded.iter().map(CommitOut::of).collect();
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
            .map_err(|err| err.map_domain_miss(stale_cursor_err))?;
        if resumed != start && !self.is_reachable_from(&[start], resumed).await? {
            return Err(stale_cursor_err());
        }

        let mut budget = BudgetTracker::new(
            self.clock.clone(),
            self.budgets.path_log_timeout_micros,
            self.budgets.max_path_log_steps,
        );
        let mut walker = PathLogWalker::start(self, resumed, path).await?;

        // Fast-forward through already-visited commits to resume from exact
        // bookmark state.
        for _ in 0..from.visits {
            let Some(commit_oid) = walker.pop() else {
                return Err(stale_cursor_err());
            };
            if !budget.tick() {
                return Err(ReadsError::HistoryTimeout);
            }
            walker
                .visit(self, commit_oid, budget.remaining_steps())
                .await?;
        }

        if walker.bookmark != from {
            return Err(stale_cursor_err());
        }

        let mut commit_oids: Vec<Oid> = Vec::with_capacity(limit);
        let mut next_bookmark: Option<Bookmark> = None;

        while let Some(commit_oid) = walker.pop() {
            if !budget.tick() {
                if walker.bookmark == from {
                    return Err(ReadsError::HistoryTimeout);
                }
                next_bookmark = Some(walker.bookmark);
                break;
            }
            if walker
                .visit(self, commit_oid, budget.remaining_steps())
                .await?
            {
                commit_oids.push(commit_oid);
                if commit_oids.len() >= limit {
                    if !walker.is_queue_empty() {
                        next_bookmark = Some(walker.bookmark);
                    }
                    break;
                }
            }
        }

        let loaded = self.load_commits_batch(&commit_oids).await?;
        let commits: Vec<CommitOut> = loaded.iter().map(CommitOut::of).collect();

        Ok(ListCommitsOut {
            commits,
            cursor: next_bookmark.map(|b| b.to_string()),
        })
    }
}
