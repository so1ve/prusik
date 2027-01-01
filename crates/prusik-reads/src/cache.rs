use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use prusik_ports::{Clock, ObjectData, ObjectHeader, PortError, RefSnapshot};
use prusik_types::{ObjectKind, Oid, RepoPath};

use crate::GitReadEngine;
use crate::error::ReadsError;
use crate::objects::{Commit, ParsedTag, Tree, parse_commit, parse_tag, parse_tree};

pub const MAX_METADATA_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
const TREE_PREFETCH_BATCH: usize = 64;

pub fn dedup_oids(oids: impl IntoIterator<Item = Oid>) -> Vec<Oid> {
    let mut unique: Vec<Oid> = oids.into_iter().collect();
    unique.sort_unstable();
    unique.dedup();

    unique
}

/// Returns the longest leading prefix of `items` whose counted elements (those
/// for which `counted_size` returns `Some(size)`) stay within `max_count` and
/// `max_bytes`, always admitting at least one counted element before splitting.
pub fn next_bounded_batch<T>(
    items: &[T],
    max_count: usize,
    max_bytes: u64,
    mut counted_size: impl FnMut(&T) -> Option<u64>,
) -> &[T] {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut end = 0usize;

    while end < items.len() {
        if let Some(size) = counted_size(&items[end]) {
            if count > 0 && (count >= max_count || bytes.saturating_add(size) > max_bytes) {
                break;
            }

            count += 1;
            bytes = bytes.saturating_add(size);
        }
        end += 1;
    }

    &items[..end]
}

fn expect_kind(oid: Oid, expected: ObjectKind, actual: ObjectKind) -> Result<(), ReadsError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ReadsError::ObjectType {
            oid,
            expected,
            actual,
        })
    }
}

pub fn validate_blob_size(
    headers: &HashMap<Oid, ObjectHeader>,
    oid: Oid,
) -> Result<u64, ReadsError> {
    let &(actual, size) = headers.get(&oid).ok_or(ReadsError::ObjectNotFound(oid))?;
    expect_kind(oid, ObjectKind::Blob, actual)?;

    Ok(size)
}

pub fn validate_blob_batch(
    oids: &[Oid],
    raw: &HashMap<Oid, ObjectData>,
) -> Result<HashMap<Oid, Bytes>, ReadsError> {
    let mut blobs = HashMap::with_capacity(oids.len());

    for &oid in oids {
        let (actual, bytes) = raw.get(&oid).ok_or(ReadsError::ObjectNotFound(oid))?;
        expect_kind(oid, ObjectKind::Blob, *actual)?;
        blobs.insert(oid, bytes.clone());
    }

    Ok(blobs)
}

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

/// Priority queue pairing [`CommitTimeQueue`] with per-commit accumulated state
/// (shared by tree `lastCommit` attribution and line blame).
pub struct PendingCommitQueue<V> {
    pending: HashMap<Oid, V>,
    queue: CommitTimeQueue,
}

impl<V> Default for PendingCommitQueue<V> {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            queue: CommitTimeQueue::default(),
        }
    }
}

impl<V> PendingCommitQueue<V> {
    pub fn push_or_merge(
        &mut self,
        oid: Oid,
        committer_time: i64,
        value: V,
        merge: impl FnOnce(&mut V, V),
    ) {
        if let Some(existing) = self.pending.get_mut(&oid) {
            merge(existing, value);
        } else {
            self.queue.push(oid, committer_time);
            self.pending.insert(oid, value);
        }
    }

    pub fn get_mut(&mut self, oid: &Oid) -> Option<&mut V> {
        self.pending.get_mut(oid)
    }

    pub fn pop(&mut self) -> Option<(Oid, V)> {
        while let Some(oid) = self.queue.pop() {
            if let Some(val) = self.pending.remove(&oid) {
                return Some((oid, val));
            }
        }

        None
    }

    pub fn iter_oids(&self) -> impl Iterator<Item = Oid> + '_ {
        self.queue.iter_oids()
    }
}

/// Bounded clear-on-overflow `Oid`-keyed map shared by [`TreeCache`] and
/// [`HistoryCache`].
struct BoundedMap<V> {
    entries: HashMap<Oid, V>,
    max_entries: usize,
}

impl<V> Default for BoundedMap<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: 64,
        }
    }
}

impl<V> BoundedMap<V> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(64),
        }
    }

    fn contains(&self, oid: &Oid) -> bool {
        self.entries.contains_key(oid)
    }

    fn get(&self, oid: &Oid) -> Option<&V> {
        self.entries.get(oid)
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn insert(&mut self, oid: Oid, value: V) {
        if self.entries.len() >= self.max_entries {
            self.entries.clear();
        }
        self.entries.insert(oid, value);
    }

    fn extend_bounded(&mut self, items: impl ExactSizeIterator<Item = (Oid, V)>) {
        if items.len() == 0 {
            return;
        }

        if self.entries.len().saturating_add(items.len()) > self.max_entries {
            self.entries.clear();
        }
        self.entries.extend(items);
    }

    fn missing(&self, oids: &[Oid]) -> Vec<Oid> {
        dedup_oids(
            oids.iter()
                .copied()
                .filter(|oid| !self.entries.contains_key(oid)),
        )
    }
}

/// Bounded clear-on-overflow cache of parsed Git trees shared across archive,
/// diff, and history walkers.
#[derive(Default)]
pub struct TreeCache {
    entries: BoundedMap<Tree>,
}

impl TreeCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: BoundedMap::new(max_entries),
        }
    }

    pub fn contains(&self, oid: &Oid) -> bool {
        self.entries.contains(oid)
    }

    pub fn get(&self, oid: &Oid) -> Option<&Tree> {
        self.entries.get(oid)
    }

    /// Batch-loads any uncached tree OIDs into the cache (in chunks of
    /// `batch_size` when provided).
    pub async fn preload(
        &mut self,
        engine: &GitReadEngine,
        oids: &[Oid],
        batch_size: Option<usize>,
    ) -> Result<(), ReadsError> {
        let missing = self.entries.missing(oids);
        if missing.is_empty() {
            return Ok(());
        }

        let step = batch_size.unwrap_or(missing.len());
        for chunk in missing.chunks(step) {
            let loaded = engine.load_trees_batch(chunk).await?;
            self.entries.extend_bounded(loaded.into_iter());
        }

        Ok(())
    }

    /// Speculatively batch-loads uncached tree OIDs into the cache, silently
    /// ignoring transport or decode failures so unvisited trees never fail a
    /// traversal early.
    pub async fn preload_best_effort(&mut self, engine: &GitReadEngine, oids: &[Oid]) {
        let missing = self.entries.missing(oids);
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
                .read_batch(&to_read, MAX_METADATA_OBJECT_BYTES)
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

        self.entries.extend_bounded(parsed.into_iter());
    }

    /// Returns a cloned cached tree or loads it (short-circuiting empty trees).
    pub async fn get_or_load_cloned(
        &self,
        engine: &GitReadEngine,
        oid: Oid,
    ) -> Result<Tree, ReadsError> {
        if oid == oid.format().empty_tree() {
            return Ok(Tree {
                entries: Vec::new(),
            });
        }

        if let Some(tree) = self.entries.get(&oid) {
            return Ok(tree.clone());
        }

        engine.load_tree(oid).await
    }

    /// Ensures `oid` is present in the cache and returns a reference to it.
    pub async fn load(&mut self, engine: &GitReadEngine, oid: Oid) -> Result<&Tree, ReadsError> {
        if !self.entries.contains(&oid) {
            self.preload(engine, &[oid], None).await?;
        }

        self.entries
            .get(&oid)
            .ok_or(ReadsError::ObjectNotFound(oid))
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
    commits: BoundedMap<CommitLite>,
    pub trees: TreeCache,
    dir: Option<RepoPath>,
    dir_resolutions: BoundedMap<Option<Oid>>,
    max_entries: usize,
    prefetch_limit: usize,
}

impl HistoryCache {
    pub fn new(max_entries: usize) -> Self {
        let max_entries = max_entries.max(64);

        Self {
            commits: BoundedMap::new(max_entries),
            trees: TreeCache::new(max_entries),
            dir: None,
            dir_resolutions: BoundedMap::new(max_entries),
            max_entries,
            prefetch_limit: max_entries.min(512),
        }
    }

    /// Initializes a walk cache with engine limits and prefetches the commit
    /// graph starting from `start`.
    pub async fn for_walk(
        engine: &GitReadEngine,
        start: Oid,
        dir: Option<RepoPath>,
        prefetch_limit: usize,
    ) -> Result<Self, ReadsError> {
        let max_entries = engine.budgets.max_object_cache_entries.max(64);
        let prefetch_limit = prefetch_limit.clamp(1, max_entries);
        let mut cache = Self {
            prefetch_limit,
            dir,
            ..Self::new(max_entries)
        };

        cache
            .prefetch_commits(engine, &[start], prefetch_limit)
            .await?;

        Ok(cache)
    }

    /// Updates the tracked directory for [`Self::resolve_dir`], invalidating
    /// cached directory resolutions whenever `dir` changes.
    pub fn set_dir(&mut self, dir: Option<RepoPath>) {
        if self.dir != dir {
            self.dir = dir;
            self.dir_resolutions.clear();
        }
    }

    pub async fn prefetch_commits(
        &mut self,
        engine: &GitReadEngine,
        starts: &[Oid],
        limit: usize,
    ) -> Result<(), ReadsError> {
        if starts.is_empty() || limit == 0 {
            return Ok(());
        }

        let missing = self.commits.missing(starts);
        if missing.is_empty() {
            return Ok(());
        }

        let batch_limit = limit.min(self.max_entries);
        let rows = engine
            .meta
            .prefetch_commit_graph(&engine.repo, &missing, &[], batch_limit)
            .await?;

        self.commits.extend_bounded(rows.into_iter().map(|row| {
            (
                row.oid,
                CommitLite {
                    tree: row.tree_oid,
                    parents: row.parents,
                    committer_time: row.committer_time,
                },
            )
        }));

        Ok(())
    }

    pub async fn ensure_commits(
        &mut self,
        engine: &GitReadEngine,
        oids: &[Oid],
    ) -> Result<(), ReadsError> {
        let missing = self.commits.missing(oids);
        if missing.is_empty() {
            return Ok(());
        }

        self.prefetch_commits(engine, &missing, self.prefetch_limit)
            .await?;

        let still_missing: Vec<Oid> = missing
            .into_iter()
            .filter(|oid| !self.commits.contains(oid))
            .collect();

        if !still_missing.is_empty() {
            let loaded = engine.load_commits_batch(&still_missing).await?;
            self.commits
                .extend_bounded(loaded.into_iter().map(|commit| {
                    (
                        commit.id,
                        CommitLite {
                            tree: commit.tree,
                            parents: commit.parents,
                            committer_time: commit.committer.time.get(),
                        },
                    )
                }));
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

    /// Ensures `commit_oid`, its parents, and (when needed) upcoming frontier
    /// trees are loaded in batches before processing a traversal step.
    pub async fn prepare_commit_step(
        &mut self,
        engine: &GitReadEngine,
        commit_oid: Oid,
        queued: impl IntoIterator<Item = Oid>,
        remaining_steps: usize,
    ) -> Result<CommitLite, ReadsError> {
        let lite = self.commit_lite(engine, commit_oid).await?;
        self.ensure_commits(engine, &lite.parents).await?;

        if self.needs_step_trees(&lite) {
            self.prefetch_frontier_trees(
                engine,
                commit_oid,
                queued,
                remaining_steps.saturating_add(1),
            )
            .await;
        }

        Ok(lite)
    }

    /// Batch-preloads up to two optional directory tree OIDs.
    pub async fn ensure_dir_pair(
        &mut self,
        engine: &GitReadEngine,
        a: Option<Oid>,
        b: Option<Oid>,
    ) -> Result<(), ReadsError> {
        let oids: Vec<Oid> = [a, b].into_iter().flatten().collect();
        self.trees.preload(engine, &oids, None).await
    }

    pub async fn resolve_dir(
        &mut self,
        engine: &GitReadEngine,
        root: Oid,
    ) -> Result<Option<Oid>, ReadsError> {
        let Some(dir) = self.dir.clone() else {
            return Ok(Some(root));
        };
        if let Some(&cached) = self.dir_resolutions.get(&root) {
            return Ok(cached);
        }

        let mut current = root;
        let mut resolved = Some(root);

        for component in dir.components() {
            let tree = self.trees.load(engine, current).await?;
            let next = tree
                .find_entry(component)
                .filter(|entry| entry.kind.is_tree())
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

        self.dir_resolutions.insert(root, resolved);

        Ok(resolved)
    }

    fn needs_dir_tree(&self, root: Oid) -> bool {
        match self.dir {
            None => !self.trees.contains(&root),
            Some(_) => match self.dir_resolutions.get(&root) {
                None => true,
                Some(Some(dir_oid)) => !self.trees.contains(dir_oid),
                Some(None) => false,
            },
        }
    }

    fn needs_step_trees(&self, lite: &CommitLite) -> bool {
        self.needs_dir_tree(lite.tree)
            || lite.parents.iter().any(|parent| {
                self.commits
                    .get(parent)
                    .is_some_and(|p| self.needs_dir_tree(p.tree))
            })
    }

    /// Best-effort batch tree prefetcher for the upcoming commit frontier.
    ///
    /// Walks already-cached commits in newest-first `committer_time` order
    /// starting at `current` and `queued`, then loads their uncached root trees
    /// and every directory level down to `self.dir` in batched `read_batch`
    /// calls so subsequent `resolve_dir` / `load_tree` calls hit memory
    /// instead of issuing serial 1-tree RTTs.
    async fn prefetch_frontier_trees(
        &mut self,
        engine: &GitReadEngine,
        current: Oid,
        queued: impl IntoIterator<Item = Oid>,
        max_commits: usize,
    ) {
        let dir_depth = self
            .dir
            .as_ref()
            .map(|d| d.components().count())
            .unwrap_or(0);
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
            if self.needs_dir_tree(lite.tree) && seen_trees.insert(lite.tree) {
                root_trees.push(lite.tree);
            }

            for &parent in &lite.parents {
                if let Some(parent_lite) = self.commits.get(&parent) {
                    if root_trees.len() < cache_safe_batch
                        && self.needs_dir_tree(parent_lite.tree)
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

        self.prefetch_dir_trees(engine, &root_trees).await;
    }

    async fn prefetch_dir_trees(&mut self, engine: &GitReadEngine, root_trees: &[Oid]) {
        let Some(dir) = self.dir.clone() else {
            self.trees.preload_best_effort(engine, root_trees).await;
            return;
        };

        let mut in_flight: Vec<(Oid, Oid)> = Vec::with_capacity(root_trees.len());
        let mut leaf_trees: Vec<Oid> = Vec::new();

        for &root in root_trees {
            match self.dir_resolutions.get(&root) {
                Some(&Some(leaf)) => {
                    if !self.trees.contains(&leaf) {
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
            self.trees.preload_best_effort(engine, &level_oids).await;

            let mut next_in_flight = Vec::with_capacity(in_flight.len());
            for (root, cur) in in_flight {
                let Some(tree) = self.trees.get(&cur) else {
                    continue;
                };

                let next = tree
                    .find_entry(component)
                    .filter(|entry| entry.kind.is_tree())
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

        self.dir_resolutions
            .extend_bounded(newly_resolved.into_iter());

        if !leaf_trees.is_empty() {
            self.trees.preload_best_effort(engine, &leaf_trees).await;
        }
    }
}

impl GitReadEngine {
    pub(crate) async fn load_refs(&self) -> Result<RefSnapshot, ReadsError> {
        self.meta
            .list_refs(&self.repo)
            .await
            .map_err(|err| match err {
                PortError::NotFound(_) => ReadsError::RepoNotFound,
                other => ReadsError::Port(other),
            })
    }

    async fn read_typed<T>(
        &self,
        oid: Oid,
        expected: ObjectKind,
        parse: impl FnOnce(Oid, &[u8]) -> Result<T, ReadsError>,
    ) -> Result<T, ReadsError> {
        let Some((kind, bytes)) = self.objects.read(&oid, MAX_METADATA_OBJECT_BYTES).await? else {
            return Err(ReadsError::ObjectNotFound(oid));
        };
        expect_kind(oid, expected, kind)?;

        parse(oid, &bytes)
    }

    async fn read_typed_batch<T: Clone>(
        &self,
        oids: &[Oid],
        expected: ObjectKind,
        short_circuit: impl Fn(Oid) -> Option<T>,
        parse: impl Fn(Oid, &[u8]) -> Result<T, ReadsError>,
    ) -> Result<Vec<T>, ReadsError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }

        let unique = dedup_oids(oids.iter().copied());
        let mut parsed = HashMap::with_capacity(unique.len());
        let mut to_read = Vec::with_capacity(unique.len());

        for oid in unique {
            if let Some(value) = short_circuit(oid) {
                parsed.insert(oid, value);
            } else {
                to_read.push(oid);
            }
        }

        if !to_read.is_empty() {
            let mut raw = self
                .objects
                .read_batch(&to_read, MAX_METADATA_OBJECT_BYTES)
                .await?;

            for oid in to_read {
                let Some((kind, bytes)) = raw.remove(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                expect_kind(oid, expected, kind)?;
                parsed.insert(oid, parse(oid, &bytes)?);
            }
        }

        let mut out = Vec::with_capacity(oids.len());

        if parsed.len() == oids.len() {
            for &oid in oids {
                let Some(item) = parsed.remove(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push(item);
            }
        } else {
            for &oid in oids {
                let Some(item) = parsed.get(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push(item.clone());
            }
        }

        Ok(out)
    }

    pub(crate) async fn read_blob(
        &self,
        oid: Oid,
        cap: u64,
        on_too_large: impl FnOnce(u64) -> ReadsError,
    ) -> Result<Bytes, ReadsError> {
        let obj = match self.objects.read(&oid, cap).await {
            Ok(obj) => obj,
            Err(PortError::TooLarge { limit }) => return Err(on_too_large(limit)),
            Err(err) => return Err(ReadsError::Port(err)),
        };

        let Some((kind, bytes)) = obj else {
            return Err(ReadsError::ObjectNotFound(oid));
        };
        expect_kind(oid, ObjectKind::Blob, kind)?;

        Ok(bytes)
    }

    pub(crate) async fn read_blobs_batch(
        &self,
        oids: impl IntoIterator<Item = Oid>,
        cap: u64,
        on_too_large: impl FnOnce(u64) -> ReadsError,
    ) -> Result<HashMap<Oid, Bytes>, ReadsError> {
        let unique = dedup_oids(oids);
        if unique.is_empty() {
            return Ok(HashMap::new());
        }

        let raw = match self.objects.read_batch(&unique, cap).await {
            Ok(map) => map,
            Err(PortError::TooLarge { limit }) => return Err(on_too_large(limit)),
            Err(err) => return Err(ReadsError::Port(err)),
        };

        validate_blob_batch(&unique, &raw)
    }

    pub(crate) async fn load_commit(&self, oid: Oid) -> Result<Commit, ReadsError> {
        self.read_typed(oid, ObjectKind::Commit, parse_commit).await
    }

    pub(crate) async fn load_commits_batch(&self, oids: &[Oid]) -> Result<Vec<Commit>, ReadsError> {
        self.read_typed_batch(oids, ObjectKind::Commit, |_| None, parse_commit)
            .await
    }

    pub(crate) async fn load_tree(&self, oid: Oid) -> Result<Tree, ReadsError> {
        if oid == oid.format().empty_tree() {
            return Ok(Tree {
                entries: Vec::new(),
            });
        }

        self.read_typed(oid, ObjectKind::Tree, parse_tree).await
    }

    pub(crate) async fn load_trees_batch(
        &self,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, Tree)>, ReadsError> {
        let trees = self
            .read_typed_batch(
                oids,
                ObjectKind::Tree,
                |oid| {
                    (oid == oid.format().empty_tree()).then(|| Tree {
                        entries: Vec::new(),
                    })
                },
                parse_tree,
            )
            .await?;

        Ok(oids.iter().copied().zip(trees).collect())
    }

    pub(crate) async fn load_tag(&self, oid: Oid) -> Result<ParsedTag, ReadsError> {
        self.read_typed(oid, ObjectKind::Tag, |id, bytes| {
            parse_tag(id.format(), bytes)
        })
        .await
    }

    pub(crate) async fn commit_tree(&self, commit: Oid) -> Result<Oid, ReadsError> {
        if let Some(row) = self.meta.get_commit(&self.repo, commit).await? {
            return Ok(row.tree_oid);
        }

        Ok(self.load_commit(commit).await?.tree)
    }

    pub(crate) async fn commit_parents(&self, commit: Oid) -> Result<Vec<Oid>, ReadsError> {
        if let Some(row) = self.meta.get_commit(&self.repo, commit).await? {
            return Ok(row.parents);
        }

        Ok(self.load_commit(commit).await?.parents)
    }
}
