use std::cmp::{Reverse, max, min};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

use bytes::Bytes;
use gix_imara_diff::{Algorithm, Diff, InternedInput};
use prusik_types::{ObjectKind, Oid, RepoPath};

use crate::error::ReadsError;
use crate::history::{BudgetTracker, CommitLite, HistoryCache};
use crate::objects::EntryKind;
use crate::wire::{
    BlameAuthorOut, BlameCommitOut, BlameOut, BlameRunOut, GetBlameParams, fold_subject,
};
use crate::{GitReadEngine, dedup_oids};

#[derive(Debug, Clone, Copy)]
struct Span {
    source: u32,
    blamed: u32,
    lines: u32,
}

impl Span {
    fn end(self) -> u32 {
        self.source + self.lines
    }

    fn slice(self, from: u32, to: u32) -> Self {
        Self {
            source: from,
            blamed: self.blamed + (from - self.source),
            lines: to - from,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Kept {
    parent: u32,
    suspect: u32,
    lines: u32,
}

impl Kept {
    fn end(self) -> u32 {
        self.suspect + self.lines
    }

    fn in_parent(self, line: u32) -> u32 {
        self.parent + (line - self.suspect)
    }
}

#[derive(Debug, Clone, Copy)]
struct Attributed {
    blamed: u32,
    source: u32,
    lines: u32,
    commit: Oid,
}

enum Origin {
    SamePath {
        commit: Oid,
        committer_time: i64,
        blob: Oid,
    },
    Renamed {
        commit: Oid,
        path: RepoPath,
        blob: Oid,
    },
}

impl Origin {
    fn blob(&self) -> Oid {
        match self {
            Self::SamePath { blob, .. } | Self::Renamed { blob, .. } => *blob,
        }
    }
}

struct BlamePath<'a> {
    dir: Option<RepoPath>,
    file_name: &'a str,
}

struct BlameStep {
    commit: Oid,
    spans: Vec<Span>,
}

#[derive(Default)]
struct BlameQueue {
    pending: HashMap<Oid, Vec<Span>>,
    queue: BinaryHeap<(i64, Reverse<u64>, Oid)>,
    arrival: u64,
}

impl BlameQueue {
    fn push(&mut self, commit: Oid, committer_time: i64, spans: Vec<Span>) {
        if spans.is_empty() {
            return;
        }
        if let Some(existing) = self.pending.get_mut(&commit) {
            existing.extend(spans);
        } else {
            self.arrival += 1;
            self.queue
                .push((committer_time, Reverse(self.arrival), commit));
            self.pending.insert(commit, spans);
        }
    }

    fn pop(&mut self) -> Option<BlameStep> {
        while let Some((_, _, commit)) = self.queue.pop() {
            if let Some(spans) = self.pending.remove(&commit)
                && !spans.is_empty()
            {
                return Some(BlameStep { commit, spans });
            }
        }

        None
    }
}

struct BlameTraceCtx {
    initial_oid: Oid,
    initial_bytes: Bytes,
    cache: HistoryCache,
    budget: BudgetTracker,
    attributed: Vec<Attributed>,
    renamed: BTreeMap<RepoPath, Vec<(Oid, Vec<Span>)>>,
}

impl BlameTraceCtx {
    fn attribute(&mut self, commit: Oid, spans: Vec<Span>) {
        for span in spans {
            self.attributed.push(Attributed {
                blamed: span.blamed,
                source: span.source,
                lines: span.lines,
                commit,
            });
        }
    }

    fn pass_to_origin(&mut self, queue: &mut BlameQueue, origin: &Origin, spans: Vec<Span>) {
        if spans.is_empty() {
            return;
        }
        match origin {
            Origin::SamePath {
                commit,
                committer_time,
                ..
            } => queue.push(*commit, *committer_time, spans),
            Origin::Renamed { commit, path, .. } => {
                self.renamed
                    .entry(path.clone())
                    .or_default()
                    .push((*commit, spans));
            }
        }
    }
}

fn kept_lines(parent: &[u8], suspect: &[u8]) -> Vec<Kept> {
    let input = InternedInput::new(parent, suspect);
    let mut diff = Diff::compute(Algorithm::Myers, &input);
    diff.postprocess_lines(&input);
    let mut kept = Vec::new();
    let mut parent_at = 0u32;
    let mut suspect_at = 0u32;
    for hunk in diff.hunks() {
        if hunk.after.start > suspect_at {
            kept.push(Kept {
                parent: parent_at,
                suspect: suspect_at,
                lines: hunk.after.start - suspect_at,
            });
        }
        parent_at = hunk.before.end;
        suspect_at = hunk.after.end;
    }
    let after_len = input.after.len() as u32;
    if after_len > suspect_at {
        kept.push(Kept {
            parent: parent_at,
            suspect: suspect_at,
            lines: after_len - suspect_at,
        });
    }

    kept
}

fn carve(span: Span, kept: &[Kept]) -> (Vec<Span>, Vec<Span>) {
    let start = span.source;
    let end = span.end();
    let first = kept.partition_point(|segment| segment.end() <= start);
    let mut cursor = start;
    let mut passed = Vec::new();
    let mut rest = Vec::new();

    for segment in kept[first..].iter().take_while(|s| s.suspect < end) {
        let low = max(start, segment.suspect);
        let high = min(end, segment.end());
        if cursor < low {
            rest.push(span.slice(cursor, low));
        }
        passed.push(Span {
            source: segment.in_parent(low),
            blamed: span.blamed + (low - start),
            lines: high - low,
        });
        cursor = high;
    }
    if cursor < end {
        rest.push(span.slice(cursor, end));
    }

    (passed, rest)
}

fn carve_all(spans: Vec<Span>, kept: &[Kept]) -> (Vec<Span>, Vec<Span>) {
    let mut passed = Vec::new();
    let mut rest = Vec::new();
    for span in spans {
        let (more, left) = carve(span, kept);
        passed.extend(more);
        rest.extend(left);
    }

    (passed, rest)
}

fn count_lines(blob: &[u8]) -> u32 {
    let newlines = blob.iter().filter(|&&b| b == b'\n').count();
    let unterminated = usize::from(blob.last().is_some_and(|&b| b != b'\n'));

    u32::try_from(newlines + unterminated).unwrap_or(u32::MAX)
}

fn coalesce(mut attributed: Vec<Attributed>) -> Vec<BlameRunOut> {
    attributed.sort_by_key(|piece| piece.blamed);
    let mut merged: Vec<Attributed> = Vec::new();
    for piece in attributed {
        if let Some(last) = merged.last_mut()
            && last.commit == piece.commit
            && last.blamed + last.lines == piece.blamed
            && last.source + last.lines == piece.source
        {
            last.lines += piece.lines;
            continue;
        }
        merged.push(piece);
    }

    merged
        .into_iter()
        .map(|piece| BlameRunOut {
            start: piece.blamed + 1,
            count: piece.lines,
            commit: piece.commit,
        })
        .collect()
}

impl GitReadEngine {
    /// Computes line-by-line blame for `path` at `ref`
    /// (`org.tangled.git.getBlame`).
    ///
    /// Enforces `max_blame_bytes` (default 1 MiB ->
    /// [`ReadsError::BlameTooLarge`]), `max_blame_runs` (default 50,000 ->
    /// [`ReadsError::BlameTooLarge`]), and step/clock
    /// budgets ([`ReadsError::BlameTimeout`]).
    pub async fn get_blame(&self, params: GetBlameParams) -> Result<BlameOut, ReadsError> {
        if params.refspec.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing ref parameter".to_string(),
            ));
        }
        if params.path.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing path parameter".to_string(),
            ));
        }
        let target = self.resolve_commit(Some(&params.refspec)).await?;
        let file_path = RepoPath::new(&params.path).map_err(|_| ReadsError::FileNotFound)?;

        let budget = BudgetTracker::new(
            self.clock.clone(),
            self.budgets.blame_timeout_micros,
            self.budgets.max_blame_steps,
        );
        if budget.is_exhausted() {
            return Err(ReadsError::BlameTimeout);
        }

        let entry = self
            .entry_at(target, &file_path)
            .await?
            .filter(|e| e.kind.is_blob_or_link())
            .ok_or(ReadsError::FileNotFound)?;

        let initial_bytes = self.read_blame_blob(entry.oid).await?;
        let line_total = count_lines(&initial_bytes);
        if line_total == 0 {
            return Ok(BlameOut {
                commit: target,
                commits: Vec::new(),
                runs: Vec::new(),
            });
        }

        let prefetch_limit = self
            .budgets
            .max_blame_steps
            .min(self.budgets.max_object_cache_entries);
        let mut cache = HistoryCache::new(self.budgets.max_object_cache_entries)
            .with_prefetch_limit(prefetch_limit);
        cache
            .prefetch_commits(self, &[target], &[], prefetch_limit)
            .await?;

        let mut ctx = BlameTraceCtx {
            initial_oid: entry.oid,
            initial_bytes,
            cache,
            budget,
            attributed: Vec::new(),
            renamed: BTreeMap::from([(
                file_path,
                vec![(
                    target,
                    vec![Span {
                        source: 0,
                        blamed: 0,
                        lines: line_total,
                    }],
                )],
            )]),
        };

        while !ctx.renamed.is_empty() {
            let round = std::mem::take(&mut ctx.renamed);
            for (path, starts) in round {
                self.trace_blame_path(&path, starts, &mut ctx).await?;
            }
        }

        let runs = coalesce(ctx.attributed);
        if runs.len() > self.budgets.max_blame_runs {
            return Err(ReadsError::BlameTooLarge(format!(
                "blame produced {} runs exceeding limit {}",
                runs.len(),
                self.budgets.max_blame_runs
            )));
        }

        if ctx.budget.is_exhausted() {
            return Err(ReadsError::BlameTimeout);
        }

        let unique_commits: Vec<Oid> = runs
            .iter()
            .map(|run| run.commit)
            .collect::<BTreeSet<Oid>>()
            .into_iter()
            .collect();
        let loaded = self.load_commits_batch(&unique_commits).await?;
        let commits = loaded
            .into_iter()
            .map(|parsed| BlameCommitOut {
                sha: parsed.id,
                subject: fold_subject(&parsed.message),
                authored_at: parsed.author.time.to_rfc3339(parsed.author.offset_seconds),
                author: BlameAuthorOut {
                    name: parsed.author.name,
                    email: parsed.author.email,
                },
            })
            .collect();

        Ok(BlameOut {
            commit: target,
            commits,
            runs,
        })
    }

    async fn read_blame_blob(&self, oid: Oid) -> Result<Bytes, ReadsError> {
        let cap = self.budgets.max_blame_bytes;
        match self.objects.read(&oid, cap).await {
            Ok(Some((ObjectKind::Blob, bytes))) => Ok(bytes),
            Ok(_) => Err(ReadsError::FileNotFound),
            Err(prusik_ports::PortError::TooLarge { limit }) => Err(ReadsError::BlameTooLarge(
                format!("blob exceeds blame limit {limit}"),
            )),
            Err(err) => Err(ReadsError::Port(err)),
        }
    }

    async fn read_blame_blobs_batch(
        &self,
        oids: &[Oid],
    ) -> Result<HashMap<Oid, Bytes>, ReadsError> {
        if oids.is_empty() {
            return Ok(HashMap::new());
        }
        let unique = dedup_oids(oids);
        let cap = self.budgets.max_blame_bytes;
        let raw = match self.objects.read_batch(&unique, cap).await {
            Ok(map) => map,
            Err(prusik_ports::PortError::TooLarge { limit }) => {
                return Err(ReadsError::BlameTooLarge(format!(
                    "blob exceeds blame limit {limit}"
                )));
            }
            Err(err) => return Err(ReadsError::Port(err)),
        };

        let mut out = HashMap::with_capacity(unique.len());
        for oid in unique {
            match raw.get(&oid) {
                Some((ObjectKind::Blob, bytes)) => {
                    out.insert(oid, bytes.clone());
                }
                _ => return Err(ReadsError::FileNotFound),
            }
        }

        Ok(out)
    }

    async fn file_blob_at(
        &self,
        cache: &mut HistoryCache,
        root_tree: Oid,
        dir: Option<&RepoPath>,
        file_name: &str,
    ) -> Result<Option<Oid>, ReadsError> {
        let Some(dir_oid) = cache.resolve_dir(self, root_tree, dir).await? else {
            return Ok(None);
        };
        let tree = cache.load_tree(self, dir_oid).await?;

        Ok(tree
            .entries
            .iter()
            .find(|entry| entry.name == file_name && entry.kind.is_blob_or_link())
            .map(|entry| entry.oid))
    }

    async fn find_exact_rename_in_dir(
        &self,
        cache: &mut HistoryCache,
        parent_root: Oid,
        dir: Option<&RepoPath>,
        suspect_oid: Oid,
        exclude_name: &str,
    ) -> Result<Option<RepoPath>, ReadsError> {
        let Some(dir_oid) = cache.resolve_dir(self, parent_root, dir).await? else {
            return Ok(None);
        };
        let tree = cache.load_tree(self, dir_oid).await?;
        for entry in &tree.entries {
            if entry.oid == suspect_oid
                && entry.name != exclude_name
                && matches!(
                    entry.kind,
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link
                )
            {
                let full = match dir {
                    Some(d) => format!("{}/{}", d.as_str(), entry.name),
                    None => entry.name.clone(),
                };
                if let Ok(path) = RepoPath::new(full) {
                    return Ok(Some(path));
                }
            }
        }

        Ok(None)
    }

    async fn trace_blame_path(
        &self,
        path: &RepoPath,
        starts: Vec<(Oid, Vec<Span>)>,
        ctx: &mut BlameTraceCtx,
    ) -> Result<(), ReadsError> {
        let target_path = BlamePath {
            dir: path.parent(),
            file_name: path.file_name(),
        };
        let mut queue = self.seed_blame_queue(starts, &mut ctx.cache).await?;

        while let Some(step) = queue.pop() {
            if !ctx.budget.tick() {
                return Err(ReadsError::BlameTimeout);
            }
            self.blame_commit_step(&target_path, step, &mut queue, ctx)
                .await?;
        }

        Ok(())
    }

    async fn seed_blame_queue(
        &self,
        starts: Vec<(Oid, Vec<Span>)>,
        cache: &mut HistoryCache,
    ) -> Result<BlameQueue, ReadsError> {
        let start_commits: Vec<Oid> = starts.iter().map(|(c, _)| *c).collect();
        cache.ensure_commits(self, &start_commits).await?;

        let mut queue = BlameQueue::default();
        for (commit, spans) in starts {
            if spans.is_empty() {
                continue;
            }
            if let Some(existing) = queue.pending.get_mut(&commit) {
                existing.extend(spans);
            } else {
                let lite = cache.commit_lite(self, commit).await?;
                queue.push(commit, lite.committer_time, spans);
            }
        }

        Ok(queue)
    }

    async fn blame_commit_step(
        &self,
        target_path: &BlamePath<'_>,
        step: BlameStep,
        queue: &mut BlameQueue,
        ctx: &mut BlameTraceCtx,
    ) -> Result<(), ReadsError> {
        let lite = ctx.cache.commit_lite(self, step.commit).await?;
        let dir = target_path.dir.as_ref();
        let Some(suspect_blob) = self
            .file_blob_at(&mut ctx.cache, lite.tree, dir, target_path.file_name)
            .await?
        else {
            ctx.attribute(step.commit, step.spans);
            return Ok(());
        };

        ctx.cache.ensure_commits(self, &lite.parents).await?;

        // Fast path: first-parent TREESAME check without reading blobs.
        if let Some((first_parent, committer_time)) = self
            .try_first_parent_treesame(&mut ctx.cache, &lite, dir)
            .await?
        {
            queue.push(first_parent, committer_time, step.spans);
            return Ok(());
        }

        let origins = self
            .collect_parent_origins(&mut ctx.cache, &lite, target_path, suspect_blob)
            .await?;

        // If any parent has the exact same blob OID, pass all spans directly
        // to it.
        if let Some(whole) = origins.iter().find(|o| o.blob() == suspect_blob) {
            ctx.pass_to_origin(queue, whole, step.spans);
            return Ok(());
        }

        if origins.is_empty() {
            ctx.attribute(step.commit, step.spans);
            return Ok(());
        }

        self.diff_and_carve_origins(step, suspect_blob, &origins, queue, ctx)
            .await
    }

    async fn try_first_parent_treesame(
        &self,
        cache: &mut HistoryCache,
        lite: &CommitLite,
        dir: Option<&RepoPath>,
    ) -> Result<Option<(Oid, i64)>, ReadsError> {
        let Some(&first_parent) = lite.parents.first() else {
            return Ok(None);
        };
        let parent_lite = cache.commit_lite(self, first_parent).await?;
        let same = parent_lite.tree == lite.tree
            || cache.resolve_dir(self, parent_lite.tree, dir).await?
                == cache.resolve_dir(self, lite.tree, dir).await?;

        Ok(same.then_some((first_parent, parent_lite.committer_time)))
    }

    async fn collect_parent_origins(
        &self,
        cache: &mut HistoryCache,
        lite: &CommitLite,
        target_path: &BlamePath<'_>,
        suspect_blob: Oid,
    ) -> Result<Vec<Origin>, ReadsError> {
        if lite.parents.len() > 1 {
            let mut parent_trees = Vec::with_capacity(lite.parents.len());
            for &parent_oid in &lite.parents {
                let parent_lite = cache.commit_lite(self, parent_oid).await?;
                parent_trees.push(parent_lite.tree);
            }
            cache.ensure_trees(self, &parent_trees).await?;
        }

        let dir = target_path.dir.as_ref();
        let mut origins = Vec::with_capacity(lite.parents.len());
        for &parent_oid in &lite.parents {
            let parent_lite = cache.commit_lite(self, parent_oid).await?;
            if let Some(blob) = self
                .file_blob_at(cache, parent_lite.tree, dir, target_path.file_name)
                .await?
            {
                origins.push(Origin::SamePath {
                    commit: parent_oid,
                    committer_time: parent_lite.committer_time,
                    blob,
                });
            } else if let Some(old_path) = self
                .find_exact_rename_in_dir(
                    cache,
                    parent_lite.tree,
                    dir,
                    suspect_blob,
                    target_path.file_name,
                )
                .await?
            {
                origins.push(Origin::Renamed {
                    commit: parent_oid,
                    path: old_path,
                    blob: suspect_blob,
                });
            }
        }

        Ok(origins)
    }

    async fn load_blame_step_blobs(
        &self,
        suspect_blob: Oid,
        origins: &[Origin],
        initial_oid: Oid,
        initial_bytes: &Bytes,
    ) -> Result<(Bytes, Vec<Bytes>), ReadsError> {
        let mut to_read = Vec::with_capacity(origins.len() + 1);
        if suspect_blob != initial_oid {
            to_read.push(suspect_blob);
        }
        for origin in origins {
            let blob_oid = origin.blob();
            if blob_oid != initial_oid {
                to_read.push(blob_oid);
            }
        }

        let step_blobs = self.read_blame_blobs_batch(&to_read).await?;
        let resolve = |oid: Oid| -> Result<Bytes, ReadsError> {
            if oid == initial_oid {
                Ok(initial_bytes.clone())
            } else {
                step_blobs
                    .get(&oid)
                    .cloned()
                    .ok_or(ReadsError::FileNotFound)
            }
        };

        let suspect = resolve(suspect_blob)?;
        let parents = origins
            .iter()
            .map(|origin| resolve(origin.blob()))
            .collect::<Result<Vec<_>, _>>()?;

        Ok((suspect, parents))
    }

    async fn diff_and_carve_origins(
        &self,
        step: BlameStep,
        suspect_blob: Oid,
        origins: &[Origin],
        queue: &mut BlameQueue,
        ctx: &mut BlameTraceCtx,
    ) -> Result<(), ReadsError> {
        if ctx.budget.is_exhausted() {
            return Err(ReadsError::BlameTimeout);
        }

        let (suspect_bytes, parent_blobs) = self
            .load_blame_step_blobs(suspect_blob, origins, ctx.initial_oid, &ctx.initial_bytes)
            .await?;
        let mut remaining = step.spans;
        let mut seen_blobs: Vec<Oid> = Vec::new();

        for (origin, parent_bytes) in origins.iter().zip(&parent_blobs) {
            if remaining.is_empty() {
                break;
            }
            if seen_blobs.contains(&origin.blob()) {
                continue;
            }
            seen_blobs.push(origin.blob());
            if ctx.budget.is_exhausted() {
                return Err(ReadsError::BlameTimeout);
            }

            let kept = kept_lines(parent_bytes, &suspect_bytes);
            let (passed, rest) = carve_all(remaining, &kept);
            remaining = rest;
            if !passed.is_empty() {
                ctx.pass_to_origin(queue, origin, passed);
            }
        }

        ctx.attribute(step.commit, remaining);

        Ok(())
    }
}
