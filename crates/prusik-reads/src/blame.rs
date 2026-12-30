use std::cmp::{Reverse, max, min};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

use bytes::Bytes;
use gix_imara_diff::{Algorithm, Diff, InternedInput};
use prusik_types::{ObjectKind, Oid, RepoPath};

use crate::error::ReadsError;
use crate::history::{BudgetTracker, HistoryCache};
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

        let mut budget = BudgetTracker::new(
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

        let initial_blob = (entry.oid, initial_bytes);
        let mut seeds: BTreeMap<RepoPath, Vec<(Oid, Vec<Span>)>> = BTreeMap::new();
        seeds.insert(
            file_path,
            vec![(
                target,
                vec![Span {
                    source: 0,
                    blamed: 0,
                    lines: line_total,
                }],
            )],
        );

        let mut attributed: Vec<Attributed> = Vec::new();
        while !seeds.is_empty() {
            let round = std::mem::take(&mut seeds);
            for (path, starts) in round {
                self.trace_blame_path(
                    &path,
                    starts,
                    &initial_blob,
                    &mut cache,
                    &mut budget,
                    &mut attributed,
                    &mut seeds,
                )
                .await?;
            }
        }

        let runs = coalesce(attributed);
        if runs.len() > self.budgets.max_blame_runs {
            return Err(ReadsError::BlameTooLarge(format!(
                "blame produced {} runs exceeding limit {}",
                runs.len(),
                self.budgets.max_blame_runs
            )));
        }

        if budget.is_exhausted() {
            return Err(ReadsError::BlameTimeout);
        }

        let unique_commits: Vec<Oid> = runs
            .iter()
            .map(|run| run.commit)
            .collect::<BTreeSet<Oid>>()
            .into_iter()
            .collect();
        let loaded = self.load_commits_batch(&unique_commits).await?;
        let commits = unique_commits
            .into_iter()
            .map(|cid| {
                let parsed = loaded.get(&cid).expect("validated in load_commits_batch");
                BlameCommitOut {
                    sha: parsed.id,
                    subject: fold_subject(&parsed.message),
                    authored_at: parsed.author.time.to_rfc3339(parsed.author.offset_seconds),
                    author: BlameAuthorOut {
                        name: parsed.author.name.clone(),
                        email: parsed.author.email.clone(),
                    },
                }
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

    #[allow(clippy::too_many_arguments)]
    async fn trace_blame_path(
        &self,
        path: &RepoPath,
        starts: Vec<(Oid, Vec<Span>)>,
        initial_blob: &(Oid, Bytes),
        cache: &mut HistoryCache,
        budget: &mut BudgetTracker,
        attributed: &mut Vec<Attributed>,
        renamed: &mut BTreeMap<RepoPath, Vec<(Oid, Vec<Span>)>>,
    ) -> Result<(), ReadsError> {
        let dir = path.parent();
        let file_name = path.file_name();
        let mut pending: HashMap<Oid, Vec<Span>> = HashMap::new();
        let mut queue: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
        let mut arrival = 0u64;

        let start_commits: Vec<Oid> = starts.iter().map(|(c, _)| *c).collect();
        cache.ensure_commits(self, &start_commits).await?;

        for (commit, spans) in starts {
            if spans.is_empty() {
                continue;
            }
            if let Some(existing) = pending.get_mut(&commit) {
                existing.extend(spans);
            } else {
                let lite = cache.commit_lite(self, commit).await?;
                arrival += 1;
                queue.push((lite.committer_time, Reverse(arrival), commit));
                pending.insert(commit, spans);
            }
        }

        while let Some((_, _, commit)) = queue.pop() {
            if !budget.tick() {
                return Err(ReadsError::BlameTimeout);
            }
            let Some(spans) = pending.remove(&commit) else {
                continue;
            };
            if spans.is_empty() {
                continue;
            }

            let lite = cache.commit_lite(self, commit).await?;
            let Some(suspect_blob) = self
                .file_blob_at(cache, lite.tree, dir.as_ref(), file_name)
                .await?
            else {
                for span in spans {
                    attributed.push(Attributed {
                        blamed: span.blamed,
                        source: span.source,
                        lines: span.lines,
                        commit,
                    });
                }
                continue;
            };

            cache.ensure_commits(self, &lite.parents).await?;

            // Fast path: first-parent TREESAME check without reading blobs.
            if let Some(&first_parent) = lite.parents.first() {
                let parent_lite = cache.commit_lite(self, first_parent).await?;
                if parent_lite.tree == lite.tree
                    || cache
                        .resolve_dir(self, parent_lite.tree, dir.as_ref())
                        .await?
                        == cache.resolve_dir(self, lite.tree, dir.as_ref()).await?
                {
                    push_blame_spans(
                        &mut pending,
                        &mut queue,
                        &mut arrival,
                        first_parent,
                        parent_lite.committer_time,
                        spans,
                    );
                    continue;
                }
            }

            if lite.parents.len() > 1 {
                let mut parent_trees = Vec::with_capacity(lite.parents.len());
                for &parent_oid in &lite.parents {
                    let parent_lite = cache.commit_lite(self, parent_oid).await?;
                    parent_trees.push(parent_lite.tree);
                }
                cache.ensure_trees(self, &parent_trees).await?;
            }

            let mut origins: Vec<Origin> = Vec::with_capacity(lite.parents.len());
            for &parent_oid in &lite.parents {
                let parent_lite = cache.commit_lite(self, parent_oid).await?;
                if let Some(blob) = self
                    .file_blob_at(cache, parent_lite.tree, dir.as_ref(), file_name)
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
                        dir.as_ref(),
                        suspect_blob,
                        file_name,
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

            // If any parent has the exact same blob OID, pass all spans
            // directly to it.
            if let Some(whole) = origins.iter().find(|o| o.blob() == suspect_blob) {
                pass_origin_spans(
                    whole,
                    spans,
                    &mut pending,
                    &mut queue,
                    &mut arrival,
                    renamed,
                );
                continue;
            }

            if origins.is_empty() {
                for span in spans {
                    attributed.push(Attributed {
                        blamed: span.blamed,
                        source: span.source,
                        lines: span.lines,
                        commit,
                    });
                }
                continue;
            }

            if budget.is_exhausted() {
                return Err(ReadsError::BlameTimeout);
            }

            let mut to_read = Vec::with_capacity(origins.len() + 1);
            if suspect_blob != initial_blob.0 {
                to_read.push(suspect_blob);
            }
            for origin in &origins {
                let blob_oid = origin.blob();
                if blob_oid != initial_blob.0 {
                    to_read.push(blob_oid);
                }
            }
            let step_blobs = self.read_blame_blobs_batch(&to_read).await?;
            let blob_bytes = |oid: Oid| -> &[u8] {
                if oid == initial_blob.0 {
                    &initial_blob.1
                } else {
                    step_blobs
                        .get(&oid)
                        .expect("validated in read_blame_blobs_batch")
                }
            };

            let suspect_bytes = blob_bytes(suspect_blob);
            let mut remaining = spans;
            let mut seen_blobs: Vec<Oid> = Vec::new();

            for origin in &origins {
                if remaining.is_empty() {
                    break;
                }
                if seen_blobs.contains(&origin.blob()) {
                    continue;
                }
                seen_blobs.push(origin.blob());
                if budget.is_exhausted() {
                    return Err(ReadsError::BlameTimeout);
                }
                let parent_bytes = blob_bytes(origin.blob());
                let kept = kept_lines(parent_bytes, suspect_bytes);
                let (passed, rest) = carve_all(remaining, &kept);
                remaining = rest;
                if !passed.is_empty() {
                    pass_origin_spans(
                        origin,
                        passed,
                        &mut pending,
                        &mut queue,
                        &mut arrival,
                        renamed,
                    );
                }
            }

            for span in remaining {
                attributed.push(Attributed {
                    blamed: span.blamed,
                    source: span.source,
                    lines: span.lines,
                    commit,
                });
            }
        }

        Ok(())
    }
}

fn push_blame_spans(
    pending: &mut HashMap<Oid, Vec<Span>>,
    queue: &mut BinaryHeap<(i64, Reverse<u64>, Oid)>,
    arrival: &mut u64,
    commit: Oid,
    committer_time: i64,
    spans: Vec<Span>,
) {
    if spans.is_empty() {
        return;
    }
    if let Some(existing) = pending.get_mut(&commit) {
        existing.extend(spans);
    } else {
        *arrival += 1;
        queue.push((committer_time, Reverse(*arrival), commit));
        pending.insert(commit, spans);
    }
}

fn pass_origin_spans(
    origin: &Origin,
    spans: Vec<Span>,
    pending: &mut HashMap<Oid, Vec<Span>>,
    queue: &mut BinaryHeap<(i64, Reverse<u64>, Oid)>,
    arrival: &mut u64,
    renamed: &mut BTreeMap<RepoPath, Vec<(Oid, Vec<Span>)>>,
) {
    if spans.is_empty() {
        return;
    }
    match origin {
        Origin::SamePath {
            commit,
            committer_time,
            ..
        } => push_blame_spans(pending, queue, arrival, *commit, *committer_time, spans),
        Origin::Renamed { commit, path, .. } => {
            renamed
                .entry(path.clone())
                .or_default()
                .push((*commit, spans));
        }
    }
}
