use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;

use bytes::Bytes;
use gix_imara_diff::{Algorithm, Diff, InternedInput};
use prusik_ports::PortError;
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoPath};

use crate::error::ReadsError;
use crate::objects::{EntryKind, MAX_TREE_DEPTH, Tree, TreeEntry, is_binary};
use crate::wire::{
    ByteChangesOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, FileDiffOut, GetDiffParams,
    LinePairOut,
};
use crate::{GitReadEngine, dedup_oids};

const UNIFIED_CONTEXT_LINES: u32 = 3;
const DIFF_BATCH_FILES: usize = 32;

/// Line operation in a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineOp {
    Context,
    Delete,
    Add,
}

/// Text diff hunk with 1-based line starts and per-line edit operations.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hunk {
    old_start: u32,
    new_start: u32,
    lines: Vec<LineOp>,
}

impl Hunk {
    fn added(&self) -> u32 {
        self.lines
            .iter()
            .filter(|&&op| op == LineOp::Add)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    fn deleted(&self) -> u32 {
        self.lines
            .iter()
            .filter(|&&op| op == LineOp::Delete)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }
}

/// Classification of a file change in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchStatus {
    Added,
    Deleted,
    Modified,
}

/// Byte sizes of a binary diff before and after the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BinarySizes {
    old: u64,
    new: u64,
}

/// Binary diff payload representation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BinaryDiff {
    Omitted(BinarySizes),
    Unchanged,
}

/// Text or binary body of a [`FilePatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum PatchBody {
    Text(Vec<Hunk>),
    Binary(BinaryDiff),
}

/// Structured file patch produced by diffing two trees.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FilePatch {
    status: PatchStatus,
    path: RepoPath,
    old_oid: Oid,
    new_oid: Oid,
    old_kind: Option<EntryKind>,
    new_kind: Option<EntryKind>,
    old_size: u64,
    new_size: u64,
    body: PatchBody,
}

impl FilePatch {
    fn is_binary(&self) -> bool {
        matches!(self.body, PatchBody::Binary(_))
    }

    fn hunks(&self) -> &[Hunk] {
        match &self.body {
            PatchBody::Text(hunks) => hunks,
            PatchBody::Binary(_) => &[],
        }
    }

    /// Converts this patch into Tangled 1.0 `org.tangled.git.defs#fileDiff`
    /// wire shape.
    fn to_wire(&self) -> FileDiffOut {
        let is_binary = self.is_binary();
        let lhs_path = match self.status {
            PatchStatus::Added => String::new(),
            PatchStatus::Deleted | PatchStatus::Modified => self.path.as_str().to_string(),
        };
        let rhs_path = match self.status {
            PatchStatus::Deleted => String::new(),
            PatchStatus::Added | PatchStatus::Modified => self.path.as_str().to_string(),
        };
        let lhs_src = DiffSrcOut {
            path: lhs_path,
            oid: self.old_oid,
            size: i64::try_from(self.old_size).unwrap_or(i64::MAX),
            is_binary,
            is_submodule: self.old_kind == Some(EntryKind::Commit),
        };
        let rhs_src = DiffSrcOut {
            path: rhs_path,
            oid: self.new_oid,
            size: i64::try_from(self.new_size).unwrap_or(i64::MAX),
            is_binary,
            is_submodule: self.new_kind == Some(EntryKind::Commit),
        };
        let hunks: Vec<DiffHunkOut> = self.hunks().iter().map(hunk_to_wire).collect();
        let has_byte_changes = match &self.body {
            PatchBody::Binary(BinaryDiff::Omitted(sizes)) => Some(ByteChangesOut {
                lhs: sizes.old,
                rhs: sizes.new,
            }),
            PatchBody::Binary(BinaryDiff::Unchanged) | PatchBody::Text(_) => None,
        };
        let has_syntactic_changes = self
            .hunks()
            .iter()
            .any(|hunk| hunk.added() > 0 || hunk.deleted() > 0);
        FileDiffOut {
            lhs_src,
            rhs_src,
            hunks,
            has_byte_changes,
            has_syntactic_changes,
        }
    }
}

fn hunk_to_wire(hunk: &Hunk) -> DiffHunkOut {
    let mut novel_lhs = Vec::new();
    let mut novel_rhs = Vec::new();
    let mut lines = Vec::with_capacity(hunk.lines.len());
    let mut lhs = hunk.old_start.saturating_sub(1);
    let mut rhs = hunk.new_start.saturating_sub(1);
    for &op in &hunk.lines {
        match op {
            LineOp::Context => {
                lines.push(LinePairOut {
                    lhs: Some(lhs),
                    rhs: Some(rhs),
                });
                lhs += 1;
                rhs += 1;
            }
            LineOp::Delete => {
                novel_lhs.push(lhs);
                lines.push(LinePairOut {
                    lhs: Some(lhs),
                    rhs: None,
                });
                lhs += 1;
            }
            LineOp::Add => {
                novel_rhs.push(rhs);
                lines.push(LinePairOut {
                    lhs: None,
                    rhs: Some(rhs),
                });
                rhs += 1;
            }
        }
    }
    DiffHunkOut {
        novel_lhs,
        novel_rhs,
        lines,
    }
}

/// Converts a slice of [`FilePatch`]es into the Tangled 1.0 [`DiffOut`] JSON
/// structure.
fn patches_to_diff_out(patches: &[FilePatch]) -> DiffOut {
    let insertions: i64 = patches
        .iter()
        .flat_map(|patch| patch.hunks().iter())
        .map(|hunk| i64::from(hunk.added()))
        .sum();
    let deletions: i64 = patches
        .iter()
        .flat_map(|patch| patch.hunks().iter())
        .map(|hunk| i64::from(hunk.deleted()))
        .sum();
    let diffs: Vec<FileDiffOut> = patches.iter().map(FilePatch::to_wire).collect();
    DiffOut {
        stats: Some(DiffStatOut {
            insertions,
            deletions,
            files_changed: patches.len() as i64,
        }),
        diffs,
    }
}

fn subproject_line(oid: Oid) -> Vec<u8> {
    format!("Subproject commit {}\n", oid.to_hex()).into_bytes()
}

/// Computes unified text diff hunks with 3 lines of context using
/// `gix-imara-diff`.
fn text_hunks(old: &[u8], new: &[u8], algorithm: Algorithm) -> Vec<Hunk> {
    let input = InternedInput::new(old, new);
    let diff = Diff::compute(algorithm, &input);
    let mut hunks = Vec::new();
    let mut ctx_pos: Option<u32> = None;
    let mut before_start = 0u32;
    let mut before_len = 0u32;
    let mut after_start = 0u32;
    let mut after_len = 0u32;
    let mut lines: Vec<LineOp> = Vec::new();

    let flush = |hunks: &mut Vec<Hunk>,
                 lines: &mut Vec<LineOp>,
                 before_start: u32,
                 before_len: &mut u32,
                 after_start: u32,
                 after_len: &mut u32,
                 pos: u32| {
        if *before_len == 0 && *after_len == 0 {
            return;
        }
        let end = (pos + UNIFIED_CONTEXT_LINES).min(input.before.len() as u32);
        let trail = end - pos;
        lines.resize(lines.len() + trail as usize, LineOp::Context);
        *before_len += trail;
        *after_len += trail;
        hunks.push(Hunk {
            old_start: if *before_len == 0 {
                before_start
            } else {
                before_start + 1
            },
            new_start: if *after_len == 0 {
                after_start
            } else {
                after_start + 1
            },
            lines: std::mem::take(lines),
        });
        *before_len = 0;
        *after_len = 0;
    };

    for change in diff.hunks() {
        let pos = match ctx_pos {
            Some(prev) if change.before.start - prev > 2 * UNIFIED_CONTEXT_LINES => {
                flush(
                    &mut hunks,
                    &mut lines,
                    before_start,
                    &mut before_len,
                    after_start,
                    &mut after_len,
                    prev,
                );
                let next = change.before.start - UNIFIED_CONTEXT_LINES;
                before_start = next;
                after_start = change.after.start - UNIFIED_CONTEXT_LINES;
                next
            }
            Some(prev) => prev,
            None => {
                let next = change.before.start.saturating_sub(UNIFIED_CONTEXT_LINES);
                before_start = next;
                after_start = change.after.start.saturating_sub(UNIFIED_CONTEXT_LINES);
                next
            }
        };

        let lead = change.before.start - pos;
        let del = change.before.end - change.before.start;
        let add = change.after.end - change.after.start;
        lines.resize(lines.len() + lead as usize, LineOp::Context);
        lines.resize(lines.len() + del as usize, LineOp::Delete);
        lines.resize(lines.len() + add as usize, LineOp::Add);
        before_len += lead + del;
        after_len += lead + add;
        ctx_pos = Some(change.before.end);
    }

    if let Some(pos) = ctx_pos {
        flush(
            &mut hunks,
            &mut lines,
            before_start,
            &mut before_len,
            after_start,
            &mut after_len,
            pos,
        );
    }

    hunks
}

#[derive(Debug, Clone, Copy)]
enum Side {
    Absent,
    Present { oid: Oid, kind: EntryKind },
}

impl Side {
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

fn git_tree_entry_cmp(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    let ab = a.name.as_bytes();
    let bb = b.name.as_bytes();
    let common = ab.len().min(bb.len());
    match ab[..common].cmp(&bb[..common]) {
        Ordering::Equal => {
            let next_a = ab
                .get(common)
                .copied()
                .or_else(|| a.kind.is_tree().then_some(b'/'));
            let next_b = bb
                .get(common)
                .copied()
                .or_else(|| b.kind.is_tree().then_some(b'/'));
            next_a.cmp(&next_b)
        }
        other => other,
    }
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
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|filter| {
        path == filter
            || path
                .strip_prefix(filter.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn dir_may_match_filters(dir: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|filter| {
        dir == filter
            || dir
                .strip_prefix(filter.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
            || filter
                .strip_prefix(dir)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn side_content_from_map<'a>(side: Side, blobs: &'a HashMap<Oid, Bytes>) -> (u64, Cow<'a, [u8]>) {
    match side {
        Side::Absent
        | Side::Present {
            kind: EntryKind::Tree,
            ..
        } => (0, Cow::Borrowed(&[])),
        Side::Present {
            oid,
            kind: EntryKind::Commit,
        } => (0, Cow::Owned(subproject_line(oid))),
        Side::Present { oid, .. } => {
            let bytes = blobs.get(&oid).expect("validated in blob batch");
            (bytes.len() as u64, Cow::Borrowed(bytes.as_ref()))
        }
    }
}

fn build_file_patch_from_loaded(
    changed: ChangedFile,
    null: Oid,
    cap: u64,
    sizes: Option<&HashMap<Oid, u64>>,
    blobs: &HashMap<Oid, Bytes>,
) -> FilePatch {
    let same_oid = matches!(
        (changed.old, changed.new),
        (Side::Present { oid: a, .. }, Side::Present { oid: b, .. }) if a == b
    );

    let (old_size, new_size, body) = if let Some(sizes_map) = sizes {
        let old_size = changed
            .old
            .blob_oid()
            .map(|oid| *sizes_map.get(&oid).expect("validated in header batch"))
            .unwrap_or(0);
        let new_size = changed
            .new
            .blob_oid()
            .map(|oid| *sizes_map.get(&oid).expect("validated in header batch"))
            .unwrap_or(0);
        if old_size > cap || new_size > cap {
            (
                old_size,
                new_size,
                PatchBody::Binary(BinaryDiff::Omitted(BinarySizes {
                    old: old_size,
                    new: new_size,
                })),
            )
        } else {
            let (_, old_content) = side_content_from_map(changed.old, blobs);
            let (_, new_content) = side_content_from_map(changed.new, blobs);
            let body = build_patch_body(&old_content, &new_content, same_oid);
            (old_size, new_size, body)
        }
    } else {
        let (old_size, old_content) = side_content_from_map(changed.old, blobs);
        let (new_size, new_content) = side_content_from_map(changed.new, blobs);
        let body = build_patch_body(&old_content, &new_content, same_oid);
        (old_size, new_size, body)
    };

    FilePatch {
        status: changed.status,
        path: changed.path,
        old_oid: changed.old.oid(null),
        new_oid: changed.new.oid(null),
        old_kind: changed.old.kind(),
        new_kind: changed.new.kind(),
        old_size,
        new_size,
        body,
    }
}

fn build_patch_body(old_content: &[u8], new_content: &[u8], same_oid: bool) -> PatchBody {
    if is_binary(old_content) || is_binary(new_content) {
        if same_oid {
            PatchBody::Binary(BinaryDiff::Unchanged)
        } else {
            PatchBody::Binary(BinaryDiff::Omitted(BinarySizes {
                old: old_content.len() as u64,
                new: new_content.len() as u64,
            }))
        }
    } else {
        PatchBody::Text(text_hunks(old_content, new_content, Algorithm::Histogram))
    }
}

impl GitReadEngine {
    /// Computes structured Tangled 1.0 diff between `base` and `head` revisions
    /// (`org.tangled.git.getDiff`).
    pub async fn get_diff(&self, params: GetDiffParams) -> Result<DiffOut, ReadsError> {
        if params.base.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing base parameter".to_string(),
            ));
        }
        if params.head.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing head parameter".to_string(),
            ));
        }
        let snapshot = self.load_refs().await?;
        let base = self
            .resolve_commit_with_refs(Some(&params.base), &snapshot)
            .await?;
        let head = self
            .resolve_commit_with_refs(Some(&params.head), &snapshot)
            .await?;
        let patches = self
            .diff_commit_patches(Some(base), head, &params.paths)
            .await?;
        Ok(patches_to_diff_out(&patches))
    }

    /// Computes structured [`FilePatch`]es between an optional `base` commit
    /// and `head` commit.
    async fn diff_commit_patches(
        &self,
        base: Option<Oid>,
        head: Oid,
        paths: &[String],
    ) -> Result<Vec<FilePatch>, ReadsError> {
        let new_tree = self.commit_tree(head).await?;
        let old_tree = match base {
            Some(base_commit) => Some(self.commit_tree(base_commit).await?),
            None => None,
        };
        self.diff_trees(old_tree, new_tree, head.format(), paths)
            .await
    }

    /// Computes structured [`FilePatch`]es directly between two Git trees
    /// (supports both SHA-1 and SHA-256).
    async fn diff_trees(
        &self,
        old_tree: Option<Oid>,
        new_tree: Oid,
        format: ObjectFormat,
        paths: &[String],
    ) -> Result<Vec<FilePatch>, ReadsError> {
        let filters = normalize_filters(paths);
        let changed = self
            .collect_tree_changes(old_tree, Some(new_tree), format, &filters)
            .await?;
        let null = format.null_oid();
        let cap = self.budgets.max_diff_blob_bytes;
        let mut patches = Vec::with_capacity(changed.len());

        let mut iter = changed.into_iter();
        loop {
            let chunk: Vec<ChangedFile> = iter.by_ref().take(DIFF_BATCH_FILES).collect();
            if chunk.is_empty() {
                break;
            }
            self.build_chunk_patches(chunk, null, cap, &mut patches)
                .await?;
        }
        Ok(patches)
    }

    async fn build_chunk_patches(
        &self,
        chunk: Vec<ChangedFile>,
        null: Oid,
        cap: u64,
        out: &mut Vec<FilePatch>,
    ) -> Result<(), ReadsError> {
        let blob_oids = dedup_oids(
            &chunk
                .iter()
                .flat_map(|c| [c.old.blob_oid(), c.new.blob_oid()])
                .flatten()
                .collect::<Vec<_>>(),
        );

        if blob_oids.is_empty() {
            let empty = HashMap::new();
            for change in chunk {
                out.push(build_file_patch_from_loaded(
                    change, null, cap, None, &empty,
                ));
            }
            return Ok(());
        }

        match self.objects.read_batch(&blob_oids, cap).await {
            Ok(raw) => {
                let mut blobs = HashMap::with_capacity(blob_oids.len());
                for oid in blob_oids {
                    match raw.get(&oid) {
                        Some((ObjectKind::Blob, bytes)) => {
                            blobs.insert(oid, bytes.clone());
                        }
                        Some((actual, _)) => {
                            return Err(ReadsError::ObjectType {
                                oid,
                                expected: ObjectKind::Blob,
                                actual: *actual,
                            });
                        }
                        None => return Err(ReadsError::ObjectNotFound(oid)),
                    }
                }
                for change in chunk {
                    out.push(build_file_patch_from_loaded(
                        change, null, cap, None, &blobs,
                    ));
                }
                Ok(())
            }
            Err(PortError::TooLarge { .. }) => {
                // At least one blob in this chunk exceeds `cap`. Inspect
                // headers once so oversized files are omitted cleanly and only
                // in-budget file pairs are read.
                let headers = self.objects.headers(&blob_oids).await?;
                let mut sizes = HashMap::with_capacity(blob_oids.len());
                for oid in blob_oids {
                    match headers.get(&oid) {
                        Some(&(ObjectKind::Blob, size)) => {
                            sizes.insert(oid, size);
                        }
                        Some(&(actual, _)) => {
                            return Err(ReadsError::ObjectType {
                                oid,
                                expected: ObjectKind::Blob,
                                actual,
                            });
                        }
                        None => return Err(ReadsError::ObjectNotFound(oid)),
                    }
                }

                let mut small_oids = Vec::new();
                for change in &chunk {
                    let old_size = change
                        .old
                        .blob_oid()
                        .and_then(|oid| sizes.get(&oid).copied())
                        .unwrap_or(0);
                    let new_size = change
                        .new
                        .blob_oid()
                        .and_then(|oid| sizes.get(&oid).copied())
                        .unwrap_or(0);
                    if old_size <= cap && new_size <= cap {
                        if let Some(oid) = change.old.blob_oid() {
                            small_oids.push(oid);
                        }
                        if let Some(oid) = change.new.blob_oid() {
                            small_oids.push(oid);
                        }
                    }
                }
                let small_oids = dedup_oids(&small_oids);
                let mut blobs = HashMap::with_capacity(small_oids.len());
                if !small_oids.is_empty() {
                    let raw = self.objects.read_batch(&small_oids, cap).await?;
                    for oid in small_oids {
                        match raw.get(&oid) {
                            Some((ObjectKind::Blob, bytes)) => {
                                blobs.insert(oid, bytes.clone());
                            }
                            Some((actual, _)) => {
                                return Err(ReadsError::ObjectType {
                                    oid,
                                    expected: ObjectKind::Blob,
                                    actual: *actual,
                                });
                            }
                            None => return Err(ReadsError::ObjectNotFound(oid)),
                        }
                    }
                }

                for change in chunk {
                    out.push(build_file_patch_from_loaded(
                        change,
                        null,
                        cap,
                        Some(&sizes),
                        &blobs,
                    ));
                }
                Ok(())
            }
            Err(err) => Err(ReadsError::Port(err)),
        }
    }

    async fn load_tree_or_empty(
        &self,
        oid: Option<Oid>,
        format: ObjectFormat,
        cache: &mut HashMap<Oid, Tree>,
    ) -> Result<Tree, ReadsError> {
        let Some(oid) = oid else {
            return Ok(Tree {
                entries: Vec::new(),
            });
        };
        if oid == format.empty_tree() {
            return Ok(Tree {
                entries: Vec::new(),
            });
        }
        if let Some(tree) = cache.get(&oid) {
            return Ok(tree.clone());
        }
        self.load_tree(oid).await
    }

    async fn preload_trees(
        &self,
        oids: &[Oid],
        format: ObjectFormat,
        cache: &mut HashMap<Oid, Tree>,
        max_cache: usize,
    ) -> Result<(), ReadsError> {
        let missing: Vec<Oid> = dedup_oids(
            &oids
                .iter()
                .copied()
                .filter(|&oid| oid != format.empty_tree() && !cache.contains_key(&oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return Ok(());
        }
        let loaded = self.load_trees_batch(&missing).await?;
        if cache.len().saturating_add(loaded.len()) > max_cache {
            cache.clear();
        }
        cache.extend(loaded);
        Ok(())
    }

    async fn collect_tree_changes(
        &self,
        old_root: Option<Oid>,
        new_root: Option<Oid>,
        format: ObjectFormat,
        filters: &[String],
    ) -> Result<Vec<ChangedFile>, ReadsError> {
        enum WorkItem {
            File(ChangedFile),
            Subtree {
                prefix: String,
                old_tree: Option<Oid>,
                new_tree: Option<Oid>,
                depth: usize,
            },
        }

        let max_cache = self.budgets.max_object_cache_entries.max(64);
        let mut tree_cache: HashMap<Oid, Tree> = HashMap::new();
        let initial_oids: Vec<Oid> = [old_root, new_root].into_iter().flatten().collect();
        self.preload_trees(&initial_oids, format, &mut tree_cache, max_cache)
            .await?;

        let mut stack = vec![WorkItem::Subtree {
            prefix: String::new(),
            old_tree: old_root,
            new_tree: new_root,
            depth: 0,
        }];
        let mut results = Vec::new();

        while let Some(item) = stack.pop() {
            let (prefix, old_tree, new_tree, depth) = match item {
                WorkItem::File(file) => {
                    results.push(file);
                    continue;
                }
                WorkItem::Subtree {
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
            let old = self
                .load_tree_or_empty(old_tree, format, &mut tree_cache)
                .await?;
            let new = self
                .load_tree_or_empty(new_tree, format, &mut tree_cache)
                .await?;

            let mut i = 0usize;
            let mut j = 0usize;
            let mut batch: Vec<WorkItem> = Vec::new();
            let mut child_trees: Vec<Oid> = Vec::new();

            while i < old.entries.len() || j < new.entries.len() {
                let cmp = match (old.entries.get(i), new.entries.get(j)) {
                    (Some(a), Some(b)) => git_tree_entry_cmp(a, b),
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
                        let path_str = join_path(&prefix, &a.name);
                        if a.kind.is_tree() && b.kind.is_tree() {
                            if dir_may_match_filters(&path_str, filters) {
                                if depth < MAX_TREE_DEPTH {
                                    child_trees.push(a.oid);
                                    child_trees.push(b.oid);
                                }
                                batch.push(WorkItem::Subtree {
                                    prefix: path_str,
                                    old_tree: Some(a.oid),
                                    new_tree: Some(b.oid),
                                    depth: depth + 1,
                                });
                            }
                        } else if path_matches_filters(&path_str, filters)
                            && let Ok(repo_path) = RepoPath::new(path_str)
                        {
                            batch.push(WorkItem::File(ChangedFile {
                                status: PatchStatus::Modified,
                                path: repo_path,
                                old: Side::Present {
                                    oid: a.oid,
                                    kind: a.kind,
                                },
                                new: Side::Present {
                                    oid: b.oid,
                                    kind: b.kind,
                                },
                            }));
                        }
                    }
                    Ordering::Less => {
                        let a = &old.entries[i];
                        i += 1;
                        let path_str = join_path(&prefix, &a.name);
                        if a.kind.is_tree() {
                            if dir_may_match_filters(&path_str, filters) {
                                if depth < MAX_TREE_DEPTH {
                                    child_trees.push(a.oid);
                                }
                                batch.push(WorkItem::Subtree {
                                    prefix: path_str,
                                    old_tree: Some(a.oid),
                                    new_tree: None,
                                    depth: depth + 1,
                                });
                            }
                        } else if path_matches_filters(&path_str, filters)
                            && let Ok(repo_path) = RepoPath::new(path_str)
                        {
                            batch.push(WorkItem::File(ChangedFile {
                                status: PatchStatus::Deleted,
                                path: repo_path,
                                old: Side::Present {
                                    oid: a.oid,
                                    kind: a.kind,
                                },
                                new: Side::Absent,
                            }));
                        }
                    }
                    Ordering::Greater => {
                        let b = &new.entries[j];
                        j += 1;
                        let path_str = join_path(&prefix, &b.name);
                        if b.kind.is_tree() {
                            if dir_may_match_filters(&path_str, filters) {
                                if depth < MAX_TREE_DEPTH {
                                    child_trees.push(b.oid);
                                }
                                batch.push(WorkItem::Subtree {
                                    prefix: path_str,
                                    old_tree: None,
                                    new_tree: Some(b.oid),
                                    depth: depth + 1,
                                });
                            }
                        } else if path_matches_filters(&path_str, filters)
                            && let Ok(repo_path) = RepoPath::new(path_str)
                        {
                            batch.push(WorkItem::File(ChangedFile {
                                status: PatchStatus::Added,
                                path: repo_path,
                                old: Side::Absent,
                                new: Side::Present {
                                    oid: b.oid,
                                    kind: b.kind,
                                },
                            }));
                        }
                    }
                }
            }

            if !child_trees.is_empty() {
                self.preload_trees(&child_trees, format, &mut tree_cache, max_cache)
                    .await?;
            }
            stack.extend(batch.into_iter().rev());
        }
        Ok(results)
    }
}
