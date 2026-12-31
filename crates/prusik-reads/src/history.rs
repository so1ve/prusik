use std::collections::HashSet;
use std::fmt;

use prusik_ports::CommitGraphQuery;
use prusik_types::{Oid, RepoPath};

use crate::cache::{BudgetTracker, CommitLite, CommitTimeQueue, HistoryCache};
use crate::error::ReadsError;
use crate::http_util::clamp_limit;
use crate::objects::TreeEntry;
use crate::wire::{CommitOut, ListCommitsOut, ListCommitsParams};
use crate::{DEFAULT_PAGE, GitReadEngine, MAX_PAGE};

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

fn stale_cursor_err() -> ReadsError {
    ReadsError::InvalidRequest(
        "this path's history changed or the cursor came from another path".to_string(),
    )
}

struct PathLogWalker<'a> {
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
            .with_prefetch_limit(prefetch_limit)
            .with_dir(path.parent());
        cache
            .prefetch_commits(engine, &[resumed], &[], prefetch_limit)
            .await?;

        let resumed_lite = cache.commit_lite(engine, resumed).await?;
        let seen = HashSet::from([resumed]);
        let mut queue = CommitTimeQueue::default();
        queue.push(resumed, resumed_lite.committer_time);

        Ok(Self {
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

        let lite = self
            .cache
            .prepare_commit_step(engine, commit_oid, self.queue.iter_oids(), remaining_steps)
            .await?;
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
                .and_then(|tree| tree.find_entry(self.entry_name))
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
        let there_dir = self.cache.resolve_dir(engine, parent_tree).await?;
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
        let here_dir = self.cache.resolve_dir(engine, lite.tree).await?;

        if lite.parents.is_empty() {
            let present = match here_dir {
                Some(tree_oid) => {
                    let tree = self.cache.load_tree(engine, tree_oid).await?;
                    tree.find_entry(self.entry_name).is_some()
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

    async fn materialize_commit_page(
        &self,
        page_oids: &[Oid],
        has_more: bool,
    ) -> Result<ListCommitsOut, ReadsError> {
        let loaded = self.load_commits_batch(page_oids).await?;
        let commits: Vec<CommitOut> = loaded.iter().map(CommitOut::of).collect();
        let cursor = has_more
            .then(|| commits.last().map(|c| c.hash.to_hex()))
            .flatten();

        Ok(ListCommitsOut { commits, cursor })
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
            return self.materialize_commit_page(&page_oids, has_more).await;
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
        collected.truncate(limit);

        self.materialize_commit_page(&collected, has_more).await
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
