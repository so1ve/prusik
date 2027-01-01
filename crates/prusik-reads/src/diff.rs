use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;

use bytes::Bytes;
use gix_imara_diff::{Algorithm, Diff, InternedInput};
use prusik_ports::{ObjectHeader, PortError};
use prusik_types::{ObjectFormat, Oid, RepoPath};

use crate::GitReadEngine;
use crate::cache::{TreeCache, dedup_oids, validate_blob_batch, validate_blob_size};
use crate::error::{ReadsError, require_non_empty};
use crate::objects::{EntryKind, MAX_TREE_DEPTH, Tree, TreeEntry, is_binary};
use crate::wire::{
    ByteChangesOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, FileDiffOut, LinePairOut,
};

const UNIFIED_CONTEXT_LINES: u32 = 3;
const DIFF_BATCH_FILES: usize = 32;

/// Classification of a file change in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchStatus {
    Added,
    Deleted,
    Modified,
}

fn subproject_line(oid: Oid) -> Vec<u8> {
    format!("Subproject commit {}\n", oid.to_hex()).into_bytes()
}

struct TextDiffResult {
    hunks: Vec<DiffHunkOut>,
    insertions: i64,
    deletions: i64,
}

/// Builds Tangled 1.0 unified [`DiffHunkOut`]s (3 lines of context) and line
/// change totals in a single pass over `gix_imara_diff::Diff`.
struct TextHunkBuilder {
    before_total: u32,
    hunks: Vec<DiffHunkOut>,
    insertions: i64,
    deletions: i64,
    lhs: u32,
    rhs: u32,
    novel_lhs: Vec<u32>,
    novel_rhs: Vec<u32>,
    lines: Vec<LinePairOut>,
}

impl TextHunkBuilder {
    fn compute(old: &[u8], new: &[u8], algorithm: Algorithm) -> TextDiffResult {
        let input = InternedInput::new(old, new);
        let diff = Diff::compute(algorithm, &input);
        let mut builder = Self {
            before_total: input.before.len() as u32,
            hunks: Vec::new(),
            insertions: 0,
            deletions: 0,
            lhs: 0,
            rhs: 0,
            novel_lhs: Vec::new(),
            novel_rhs: Vec::new(),
            lines: Vec::new(),
        };

        let mut active = false;

        for change in diff.hunks() {
            if active && change.before.start - builder.lhs > 2 * UNIFIED_CONTEXT_LINES {
                builder.flush();
                active = false;
            }
            if !active {
                let lead_ctx = change.before.start.min(UNIFIED_CONTEXT_LINES);
                builder.lhs = change.before.start - lead_ctx;
                builder.rhs = change.after.start - lead_ctx;
                active = true;
            }

            builder.push_context(change.before.start - builder.lhs);
            builder.push_deletes(change.before.end - change.before.start);
            builder.push_adds(change.after.end - change.after.start);
        }

        if active {
            builder.flush();
        }

        TextDiffResult {
            hunks: builder.hunks,
            insertions: builder.insertions,
            deletions: builder.deletions,
        }
    }

    fn push_context(&mut self, count: u32) {
        self.lines.reserve(count as usize);
        for _ in 0..count {
            self.lines.push(LinePairOut {
                lhs: Some(self.lhs),
                rhs: Some(self.rhs),
            });
            self.lhs += 1;
            self.rhs += 1;
        }
    }

    fn push_deletes(&mut self, count: u32) {
        self.novel_lhs.reserve(count as usize);
        self.lines.reserve(count as usize);

        for _ in 0..count {
            self.novel_lhs.push(self.lhs);
            self.lines.push(LinePairOut {
                lhs: Some(self.lhs),
                rhs: None,
            });
            self.lhs += 1;
        }

        self.deletions += i64::from(count);
    }

    fn push_adds(&mut self, count: u32) {
        self.novel_rhs.reserve(count as usize);
        self.lines.reserve(count as usize);

        for _ in 0..count {
            self.novel_rhs.push(self.rhs);
            self.lines.push(LinePairOut {
                lhs: None,
                rhs: Some(self.rhs),
            });
            self.rhs += 1;
        }

        self.insertions += i64::from(count);
    }

    fn flush(&mut self) {
        if self.lines.is_empty() {
            return;
        }

        let trail = (self.lhs + UNIFIED_CONTEXT_LINES).min(self.before_total) - self.lhs;
        self.push_context(trail);
        self.hunks.push(DiffHunkOut {
            novel_lhs: std::mem::take(&mut self.novel_lhs),
            novel_rhs: std::mem::take(&mut self.novel_rhs),
            lines: std::mem::take(&mut self.lines),
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum Side {
    Absent,
    Present { oid: Oid, kind: EntryKind },
}

impl Side {
    fn present(entry: &TreeEntry) -> Self {
        Self::Present {
            oid: entry.oid,
            kind: entry.kind,
        }
    }

    fn oid(self, null: Oid) -> Oid {
        match self {
            Self::Absent => null,
            Self::Present { oid, .. } => oid,
        }
    }

    fn kind(self) -> Option<EntryKind> {
        match self {
            Self::Absent => None,
            Self::Present { kind, .. } => Some(kind),
        }
    }

    fn blob_oid(self) -> Option<Oid> {
        match self {
            Self::Present { oid, kind } if kind.is_blob_or_link() => Some(oid),
            _ => None,
        }
    }
}

struct ChangedFile {
    status: PatchStatus,
    path: RepoPath,
    old: Side,
    new: Side,
}

struct DiffAccumulator {
    diffs: Vec<FileDiffOut>,
    insertions: i64,
    deletions: i64,
}

impl DiffAccumulator {
    fn with_capacity(cap: usize) -> Self {
        Self {
            diffs: Vec::with_capacity(cap),
            insertions: 0,
            deletions: 0,
        }
    }

    fn push_binary(
        &mut self,
        changed: &ChangedFile,
        null: Oid,
        old_size: u64,
        new_size: u64,
        has_byte_changes: bool,
    ) {
        let (lhs_src, rhs_src) = build_diff_srcs(changed, null, old_size, new_size, true);

        self.diffs.push(FileDiffOut {
            lhs_src,
            rhs_src,
            hunks: Vec::new(),
            has_byte_changes: has_byte_changes.then_some(ByteChangesOut {
                lhs: old_size,
                rhs: new_size,
            }),
            has_syntactic_changes: false,
        });
    }

    fn push_from_blobs(
        &mut self,
        changed: &ChangedFile,
        null: Oid,
        blobs: &HashMap<Oid, Bytes>,
    ) -> Result<(), ReadsError> {
        let same_oid = matches!(
            (changed.old, changed.new),
            (Side::Present { oid: a, .. }, Side::Present { oid: b, .. }) if a == b
        );
        let (old_size, old_content) = side_content_from_map(changed.old, blobs)?;
        let (new_size, new_content) = side_content_from_map(changed.new, blobs)?;

        if is_binary(&old_content) || is_binary(&new_content) {
            self.push_binary(changed, null, old_size, new_size, !same_oid);
        } else {
            let text = TextHunkBuilder::compute(&old_content, &new_content, Algorithm::Histogram);
            self.insertions += text.insertions;
            self.deletions += text.deletions;

            let (lhs_src, rhs_src) = build_diff_srcs(changed, null, old_size, new_size, false);
            self.diffs.push(FileDiffOut {
                lhs_src,
                rhs_src,
                hunks: text.hunks,
                has_byte_changes: None,
                has_syntactic_changes: text.insertions > 0 || text.deletions > 0,
            });
        }

        Ok(())
    }

    fn finish(self) -> DiffOut {
        let files_changed = self.diffs.len() as i64;

        DiffOut {
            stats: Some(DiffStatOut {
                insertions: self.insertions,
                deletions: self.deletions,
                files_changed,
            }),
            diffs: self.diffs,
        }
    }
}

fn build_diff_srcs(
    changed: &ChangedFile,
    null: Oid,
    old_size: u64,
    new_size: u64,
    is_binary: bool,
) -> (DiffSrcOut, DiffSrcOut) {
    let lhs_path = match changed.status {
        PatchStatus::Added => String::new(),
        PatchStatus::Deleted | PatchStatus::Modified => changed.path.as_str().to_string(),
    };
    let rhs_path = match changed.status {
        PatchStatus::Deleted => String::new(),
        PatchStatus::Added | PatchStatus::Modified => changed.path.as_str().to_string(),
    };
    let lhs_src = DiffSrcOut {
        path: lhs_path,
        oid: changed.old.oid(null),
        size: i64::try_from(old_size).unwrap_or(i64::MAX),
        is_binary,
        is_submodule: changed.old.kind() == Some(EntryKind::Commit),
    };
    let rhs_src = DiffSrcOut {
        path: rhs_path,
        oid: changed.new.oid(null),
        size: i64::try_from(new_size).unwrap_or(i64::MAX),
        is_binary,
        is_submodule: changed.new.kind() == Some(EntryKind::Commit),
    };

    (lhs_src, rhs_src)
}

fn is_same_or_under(path: &str, base: &str) -> bool {
    path == base
        || path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn normalize_filters(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.trim().trim_matches('/'))
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

fn path_matches_filters(path: &str, filters: &[String]) -> bool {
    filters.is_empty() || filters.iter().any(|f| is_same_or_under(path, f))
}

fn dir_may_match_filters(dir: &str, filters: &[String]) -> bool {
    filters.is_empty()
        || filters
            .iter()
            .any(|f| is_same_or_under(dir, f) || is_same_or_under(f, dir))
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn side_size_from_headers(
    side: Side,
    headers: &HashMap<Oid, ObjectHeader>,
) -> Result<u64, ReadsError> {
    match side.blob_oid() {
        Some(oid) => validate_blob_size(headers, oid),
        None => Ok(0),
    }
}

fn side_content_from_map<'a>(
    side: Side,
    blobs: &'a HashMap<Oid, Bytes>,
) -> Result<(u64, Cow<'a, [u8]>), ReadsError> {
    match side {
        Side::Absent
        | Side::Present {
            kind: EntryKind::Tree,
            ..
        } => Ok((0, Cow::Borrowed(&[]))),
        Side::Present {
            oid,
            kind: EntryKind::Commit,
        } => Ok((0, Cow::Owned(subproject_line(oid)))),
        Side::Present { oid, .. } => {
            let bytes = blobs.get(&oid).ok_or(ReadsError::ObjectNotFound(oid))?;

            Ok((bytes.len() as u64, Cow::Borrowed(bytes.as_ref())))
        }
    }
}

enum DiffWorkItem {
    File(ChangedFile),
    Subtree {
        prefix: String,
        old_tree: Option<Oid>,
        new_tree: Option<Oid>,
        depth: usize,
    },
}

struct DiffTreeBatch<'a> {
    depth: usize,
    filters: &'a [String],
    items: Vec<DiffWorkItem>,
    child_trees: Vec<Oid>,
}

impl<'a> DiffTreeBatch<'a> {
    fn new(depth: usize, filters: &'a [String]) -> Self {
        Self {
            depth,
            filters,
            items: Vec::new(),
            child_trees: Vec::new(),
        }
    }

    fn push_subtree(&mut self, path: String, old_tree: Option<Oid>, new_tree: Option<Oid>) {
        if !dir_may_match_filters(&path, self.filters) {
            return;
        }

        if self.depth < MAX_TREE_DEPTH {
            if let Some(oid) = old_tree {
                self.child_trees.push(oid);
            }
            if let Some(oid) = new_tree {
                self.child_trees.push(oid);
            }
        }

        self.items.push(DiffWorkItem::Subtree {
            prefix: path,
            old_tree,
            new_tree,
            depth: self.depth + 1,
        });
    }

    fn push_file(&mut self, status: PatchStatus, path: String, old: Side, new: Side) {
        if !path_matches_filters(&path, self.filters) {
            return;
        }

        if let Ok(repo_path) = RepoPath::new(path) {
            self.items.push(DiffWorkItem::File(ChangedFile {
                status,
                path: repo_path,
                old,
                new,
            }));
        }
    }
}

fn diff_tree_pair<'a>(
    prefix: &str,
    old: &Tree,
    new: &Tree,
    depth: usize,
    filters: &'a [String],
) -> DiffTreeBatch<'a> {
    let mut batch = DiffTreeBatch::new(depth, filters);
    let mut i = 0usize;
    let mut j = 0usize;

    while i < old.entries.len() || j < new.entries.len() {
        let cmp = match (old.entries.get(i), new.entries.get(j)) {
            (Some(a), Some(b)) => gix_object::tree::name_order(
                a.name.as_bytes(),
                a.kind.is_tree(),
                b.name.as_bytes(),
                b.kind.is_tree(),
            ),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };

        match cmp {
            Ordering::Equal => {
                let a = &old.entries[i];
                let b = &new.entries[j];
                i += 1;
                j += 1;
                if a.oid == b.oid && a.kind == b.kind {
                    continue;
                }

                let path = join_path(prefix, &a.name);

                if a.kind.is_tree() && b.kind.is_tree() {
                    batch.push_subtree(path, Some(a.oid), Some(b.oid));
                } else {
                    batch.push_file(
                        PatchStatus::Modified,
                        path,
                        Side::present(a),
                        Side::present(b),
                    );
                }
            }

            Ordering::Less => {
                let a = &old.entries[i];
                i += 1;

                let path = join_path(prefix, &a.name);

                if a.kind.is_tree() {
                    batch.push_subtree(path, Some(a.oid), None);
                } else {
                    batch.push_file(PatchStatus::Deleted, path, Side::present(a), Side::Absent);
                }
            }

            Ordering::Greater => {
                let b = &new.entries[j];
                j += 1;

                let path = join_path(prefix, &b.name);

                if b.kind.is_tree() {
                    batch.push_subtree(path, None, Some(b.oid));
                } else {
                    batch.push_file(PatchStatus::Added, path, Side::Absent, Side::present(b));
                }
            }
        }
    }

    batch
}

impl GitReadEngine {
    /// Computes structured Tangled 1.0 diff between `base` and `head` revisions
    /// (`org.tangled.git.getDiff`).
    pub async fn get_diff(
        &self,
        base: &str,
        head: &str,
        paths: &[String],
    ) -> Result<DiffOut, ReadsError> {
        require_non_empty(base, "base")?;
        require_non_empty(head, "head")?;

        let snapshot = self.load_refs().await?;
        let base = self.resolve_commit_with_refs(Some(base), &snapshot).await?;
        let head = self.resolve_commit_with_refs(Some(head), &snapshot).await?;
        let old_tree = self.commit_tree(base).await?;
        let new_tree = self.commit_tree(head).await?;

        self.diff_trees(old_tree, new_tree, head.format(), paths)
            .await
    }

    /// Computes structured [`DiffOut`] directly between two Git trees
    /// (supports both SHA-1 and SHA-256).
    async fn diff_trees(
        &self,
        old_tree: Oid,
        new_tree: Oid,
        format: ObjectFormat,
        paths: &[String],
    ) -> Result<DiffOut, ReadsError> {
        let filters = normalize_filters(paths);
        let changed = self
            .collect_tree_changes(old_tree, new_tree, &filters)
            .await?;
        let null = format.null_oid();
        let cap = self.budgets.max_diff_blob_bytes;
        let mut acc = DiffAccumulator::with_capacity(changed.len());

        for chunk in changed.chunks(DIFF_BATCH_FILES) {
            self.emit_chunk_diffs(chunk, null, cap, &mut acc).await?;
        }

        Ok(acc.finish())
    }

    async fn emit_chunk_diffs(
        &self,
        chunk: &[ChangedFile],
        null: Oid,
        cap: u64,
        acc: &mut DiffAccumulator,
    ) -> Result<(), ReadsError> {
        let blob_oids = dedup_oids(
            chunk
                .iter()
                .flat_map(|c| [c.old.blob_oid(), c.new.blob_oid()])
                .flatten(),
        );

        if blob_oids.is_empty() {
            let empty = HashMap::new();
            for change in chunk {
                acc.push_from_blobs(change, null, &empty)?;
            }

            return Ok(());
        }

        match self.objects.read_batch(&blob_oids, cap).await {
            Ok(raw) => {
                let blobs = validate_blob_batch(&blob_oids, &raw)?;

                for change in chunk {
                    acc.push_from_blobs(change, null, &blobs)?;
                }

                Ok(())
            }
            Err(PortError::TooLarge { .. }) => {
                self.emit_chunk_diffs_with_oversized(chunk, &blob_oids, null, cap, acc)
                    .await
            }
            Err(err) => Err(ReadsError::Port(err)),
        }
    }

    /// Fallback when at least one blob in `chunk` exceeds `cap`: inspects
    /// headers once so oversized files are omitted cleanly and only in-budget
    /// file pairs are read.
    async fn emit_chunk_diffs_with_oversized(
        &self,
        chunk: &[ChangedFile],
        blob_oids: &[Oid],
        null: Oid,
        cap: u64,
        acc: &mut DiffAccumulator,
    ) -> Result<(), ReadsError> {
        enum SizedChange<'a> {
            Oversized {
                change: &'a ChangedFile,
                old_size: u64,
                new_size: u64,
            },
            InBudget(&'a ChangedFile),
        }

        let headers = self.objects.headers(blob_oids).await?;

        let mut classified = Vec::with_capacity(chunk.len());
        let mut small_oids = Vec::new();

        for change in chunk {
            let old_size = side_size_from_headers(change.old, &headers)?;
            let new_size = side_size_from_headers(change.new, &headers)?;

            if old_size > cap || new_size > cap {
                classified.push(SizedChange::Oversized {
                    change,
                    old_size,
                    new_size,
                });
            } else {
                small_oids.extend(
                    [change.old.blob_oid(), change.new.blob_oid()]
                        .into_iter()
                        .flatten(),
                );
                classified.push(SizedChange::InBudget(change));
            }
        }

        let blobs = self
            .read_blobs_batch(small_oids, cap, |limit| {
                ReadsError::Port(PortError::TooLarge { limit })
            })
            .await?;

        for item in classified {
            match item {
                SizedChange::Oversized {
                    change,
                    old_size,
                    new_size,
                } => acc.push_binary(change, null, old_size, new_size, true),
                SizedChange::InBudget(change) => {
                    acc.push_from_blobs(change, null, &blobs)?;
                }
            }
        }

        Ok(())
    }

    async fn collect_tree_changes(
        &self,
        old_root: Oid,
        new_root: Oid,
        filters: &[String],
    ) -> Result<Vec<ChangedFile>, ReadsError> {
        if old_root == new_root {
            return Ok(Vec::new());
        }

        let mut tree_cache = TreeCache::new(self.budgets.max_object_cache_entries);
        tree_cache
            .preload(self, &[old_root, new_root], None)
            .await?;

        let mut stack = vec![DiffWorkItem::Subtree {
            prefix: String::new(),
            old_tree: Some(old_root),
            new_tree: Some(new_root),
            depth: 0,
        }];
        let mut results = Vec::new();

        while let Some(item) = stack.pop() {
            let (prefix, old_tree, new_tree, depth) = match item {
                DiffWorkItem::File(file) => {
                    results.push(file);
                    continue;
                }
                DiffWorkItem::Subtree {
                    prefix,
                    old_tree,
                    new_tree,
                    depth,
                } => (prefix, old_tree, new_tree, depth),
            };

            if depth > MAX_TREE_DEPTH {
                return Err(ReadsError::DepthExceeded("tree nesting"));
            }
            if old_tree == new_tree {
                continue;
            }

            let old = match old_tree {
                Some(oid) => tree_cache.get_or_load_cloned(self, oid).await?,
                None => Tree {
                    entries: Vec::new(),
                },
            };
            let new = match new_tree {
                Some(oid) => tree_cache.get_or_load_cloned(self, oid).await?,
                None => Tree {
                    entries: Vec::new(),
                },
            };
            let batch = diff_tree_pair(&prefix, &old, &new, depth, filters);

            if !batch.child_trees.is_empty() {
                tree_cache.preload(self, &batch.child_trees, None).await?;
            }

            stack.extend(batch.items.into_iter().rev());
        }

        Ok(results)
    }
}
