use std::cmp::Ordering;
use std::fmt::Write as _;

use gix_imara_diff::{Algorithm, Diff, InternedInput};
use prusik_ports::{GitMetaReader, GitObjectReader};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoPath};

use crate::GitReadEngine;
use crate::error::ReadsError;
use crate::objects::{EntryKind, MAX_TREE_DEPTH, Tree, TreeEntry, is_binary};
use crate::wire::{
    ByteChangesOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, FileDiffOut, GetDiffParams,
    LinePairOut,
};

/// Line operation in a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineOp {
    Context,
    Delete,
    Add,
}

/// Single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkLine {
    pub op: LineOp,
    pub text: Vec<u8>,
}

/// Text diff hunk with 1-based line starts and raw line contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk {
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    pub lines: Vec<HunkLine>,
}

impl Hunk {
    pub fn added(&self) -> u32 {
        self.lines
            .iter()
            .filter(|line| line.op == LineOp::Add)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    pub fn deleted(&self) -> u32 {
        self.lines
            .iter()
            .filter(|line| line.op == LineOp::Delete)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }
}

/// Classification of a file change in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchStatus {
    Added,
    Deleted,
    Modified,
}

/// Byte sizes of a binary diff before and after the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinarySizes {
    pub old: u64,
    pub new: u64,
}

/// Binary diff payload representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryDiff {
    Omitted(BinarySizes),
    Unchanged(u64),
}

/// Text or binary body of a [`FilePatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchBody {
    Text(Vec<Hunk>),
    Binary(BinaryDiff),
}

/// Structured file patch produced by diffing two trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePatch {
    pub status: PatchStatus,
    pub path: RepoPath,
    pub old_oid: Oid,
    pub new_oid: Oid,
    pub old_kind: Option<EntryKind>,
    pub new_kind: Option<EntryKind>,
    pub old_size: u64,
    pub new_size: u64,
    pub body: PatchBody,
}

impl FilePatch {
    pub fn is_binary(&self) -> bool {
        matches!(self.body, PatchBody::Binary(_))
    }

    pub fn hunks(&self) -> &[Hunk] {
        match &self.body {
            PatchBody::Text(hunks) => hunks,
            PatchBody::Binary(_) => &[],
        }
    }

    /// Converts this patch into Tangled 1.0 `org.tangled.git.defs#fileDiff`
    /// wire shape.
    pub fn to_wire(&self) -> FileDiffOut {
        let is_binary = self.is_binary();
        let lhs_path = match self.status {
            PatchStatus::Added => String::new(),
            _ => self.path.as_str().to_string(),
        };
        let rhs_path = match self.status {
            PatchStatus::Deleted => String::new(),
            _ => self.path.as_str().to_string(),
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
            PatchBody::Binary(BinaryDiff::Unchanged(_)) | PatchBody::Text(_) => None,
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
    for line in &hunk.lines {
        match line.op {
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
pub fn patches_to_diff_out(patches: &[FilePatch]) -> DiffOut {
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

fn short_mode(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Tree => "040000",
        EntryKind::Blob => "100644",
        EntryKind::BlobExecutable => "100755",
        EntryKind::Link => "120000",
        EntryKind::Commit => "160000",
    }
}

/// Renders a slice of [`FilePatch`]es as standard Git unified diff text.
pub fn format_unified_patch(patches: &[FilePatch]) -> String {
    let mut out = String::new();
    for patch in patches {
        let path = patch.path.as_str();
        let _ = writeln!(out, "diff --git a/{path} b/{path}");
        match patch.status {
            PatchStatus::Added => {
                if let Some(kind) = patch.new_kind {
                    let _ = writeln!(out, "new file mode {}", short_mode(kind));
                }
            }
            PatchStatus::Deleted => {
                if let Some(kind) = patch.old_kind {
                    let _ = writeln!(out, "deleted file mode {}", short_mode(kind));
                }
            }
            PatchStatus::Modified => {
                if let (Some(old_k), Some(new_k)) = (patch.old_kind, patch.new_kind)
                    && old_k != new_k
                {
                    let _ = writeln!(out, "old mode {}", short_mode(old_k));
                    let _ = writeln!(out, "new mode {}", short_mode(new_k));
                }
            }
        }
        let old_hex = patch.old_oid.to_hex();
        let new_hex = patch.new_oid.to_hex();
        let mode_suffix = match (patch.old_kind, patch.new_kind) {
            (Some(a), Some(b)) if a == b => format!(" {}", short_mode(a)),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "index {}..{}{}",
            &old_hex[..7.min(old_hex.len())],
            &new_hex[..7.min(new_hex.len())],
            mode_suffix
        );

        match &patch.body {
            PatchBody::Binary(_) => {
                let lhs = match patch.status {
                    PatchStatus::Added => "/dev/null".to_string(),
                    _ => format!("a/{path}"),
                };
                let rhs = match patch.status {
                    PatchStatus::Deleted => "/dev/null".to_string(),
                    _ => format!("b/{path}"),
                };
                let _ = writeln!(out, "Binary files {lhs} and {rhs} differ");
            }
            PatchBody::Text(hunks) => {
                if hunks.is_empty() {
                    continue;
                }
                match patch.status {
                    PatchStatus::Added => {
                        let _ = writeln!(out, "--- /dev/null");
                        let _ = writeln!(out, "+++ b/{path}");
                    }
                    PatchStatus::Deleted => {
                        let _ = writeln!(out, "--- a/{path}");
                        let _ = writeln!(out, "+++ /dev/null");
                    }
                    PatchStatus::Modified => {
                        let _ = writeln!(out, "--- a/{path}");
                        let _ = writeln!(out, "+++ b/{path}");
                    }
                }
                for hunk in hunks {
                    let _ = writeln!(
                        out,
                        "@@ -{},{} +{},{} @@",
                        hunk.old_start, hunk.old_lines, hunk.new_start, hunk.new_lines
                    );
                    for line in &hunk.lines {
                        let prefix = match line.op {
                            LineOp::Context => ' ',
                            LineOp::Delete => '-',
                            LineOp::Add => '+',
                        };
                        out.push(prefix);
                        let text = String::from_utf8_lossy(&line.text);
                        out.push_str(&text);
                        if !line.text.ends_with(b"\n") {
                            out.push_str("\n\\ No newline at end of file\n");
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn subproject_line(oid: Oid) -> Vec<u8> {
    format!("Subproject commit {}\n", oid.to_hex()).into_bytes()
}

const UNIFIED_CONTEXT_LINES: u32 = 3;

/// Computes unified text diff hunks with 3 lines of context using
/// `gix-imara-diff`.
pub fn text_hunks(old: &[u8], new: &[u8], algorithm: Algorithm) -> Result<Vec<Hunk>, ReadsError> {
    let input = InternedInput::new(old, new);
    let diff = Diff::compute(algorithm, &input);
    let mut hunks = Vec::new();
    let mut ctx_pos: Option<u32> = None;
    let mut before_start = 0u32;
    let mut before_len = 0u32;
    let mut after_start = 0u32;
    let mut after_len = 0u32;
    let mut lines: Vec<HunkLine> = Vec::new();

    let flush = |hunks: &mut Vec<Hunk>,
                 lines: &mut Vec<HunkLine>,
                 before_start: u32,
                 before_len: &mut u32,
                 after_start: u32,
                 after_len: &mut u32,
                 pos: u32| {
        if *before_len == 0 && *after_len == 0 {
            return;
        }
        let end = (pos + UNIFIED_CONTEXT_LINES).min(input.before.len() as u32);
        for &token in &input.before[pos as usize..end as usize] {
            lines.push(HunkLine {
                op: LineOp::Context,
                text: input.interner[token].to_vec(),
            });
        }
        let trail = end - pos;
        *before_len += trail;
        *after_len += trail;
        hunks.push(Hunk {
            old_start: if *before_len == 0 {
                before_start
            } else {
                before_start + 1
            },
            old_lines: *before_len,
            new_start: if *after_len == 0 {
                after_start
            } else {
                after_start + 1
            },
            new_lines: *after_len,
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

        for &token in &input.before[pos as usize..change.before.start as usize] {
            lines.push(HunkLine {
                op: LineOp::Context,
                text: input.interner[token].to_vec(),
            });
        }
        let lead = change.before.start - pos;
        before_len += lead + (change.before.end - change.before.start);
        after_len += lead + (change.after.end - change.after.start);

        for &token in &input.before[change.before.start as usize..change.before.end as usize] {
            lines.push(HunkLine {
                op: LineOp::Delete,
                text: input.interner[token].to_vec(),
            });
        }
        for &token in &input.after[change.after.start as usize..change.after.end as usize] {
            lines.push(HunkLine {
                op: LineOp::Add,
                text: input.interner[token].to_vec(),
            });
        }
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

    Ok(hunks)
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

impl<R, M> GitReadEngine<R, M>
where
    R: GitObjectReader,
    M: GitMetaReader,
{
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

    /// Computes structured [`FilePatch`]es for a commit against its first
    /// parent (or empty tree for a root commit).
    pub async fn diff_commit(
        &self,
        commit_ref: &str,
        paths: &[String],
    ) -> Result<Vec<FilePatch>, ReadsError> {
        let head = self.resolve_commit(Some(commit_ref)).await?;
        let commit = self.load_commit(head).await?;
        let base = commit.parents.first().copied();
        self.diff_commit_patches(base, head, paths).await
    }

    /// Computes structured [`FilePatch`]es between an optional `base` commit
    /// and `head` commit.
    pub async fn diff_commit_patches(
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
    pub async fn diff_trees(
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
        let mut patches = Vec::with_capacity(changed.len());
        for change in changed {
            patches.push(self.build_file_patch(change, null).await?);
        }
        Ok(patches)
    }

    async fn load_tree_or_empty(
        &self,
        oid: Option<Oid>,
        format: ObjectFormat,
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
        self.load_tree(oid).await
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
            let old = self.load_tree_or_empty(old_tree, format).await?;
            let new = self.load_tree_or_empty(new_tree, format).await?;

            let mut i = 0usize;
            let mut j = 0usize;
            let mut batch: Vec<WorkItem> = Vec::new();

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

            stack.extend(batch.into_iter().rev());
        }
        Ok(results)
    }

    async fn side_blob_size(&self, side: Side) -> Result<u64, ReadsError> {
        match side {
            Side::Absent
            | Side::Present {
                kind: EntryKind::Tree | EntryKind::Commit,
                ..
            } => Ok(0),
            Side::Present { oid, .. } => match self.objects.header(&oid).await? {
                Some((ObjectKind::Blob, size)) => Ok(size),
                Some((actual, _)) => Err(ReadsError::ObjectType {
                    oid,
                    expected: ObjectKind::Blob,
                    actual,
                }),
                None => Err(ReadsError::ObjectNotFound(oid)),
            },
        }
    }

    async fn read_side_content(&self, side: Side) -> Result<Vec<u8>, ReadsError> {
        match side {
            Side::Absent
            | Side::Present {
                kind: EntryKind::Tree,
                ..
            } => Ok(Vec::new()),
            Side::Present {
                oid,
                kind: EntryKind::Commit,
            } => Ok(subproject_line(oid)),
            Side::Present { oid, .. } => {
                let Some((kind, bytes)) = self
                    .objects
                    .read(&oid, self.budgets.max_diff_blob_bytes)
                    .await?
                else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                if kind != ObjectKind::Blob {
                    return Err(ReadsError::ObjectType {
                        oid,
                        expected: ObjectKind::Blob,
                        actual: kind,
                    });
                }
                Ok(bytes.to_vec())
            }
        }
    }

    async fn build_file_patch(
        &self,
        changed: ChangedFile,
        null: Oid,
    ) -> Result<FilePatch, ReadsError> {
        let old_size = self.side_blob_size(changed.old).await?;
        let new_size = self.side_blob_size(changed.new).await?;
        let cap = self.budgets.max_diff_blob_bytes;

        let same_oid = matches!(
            (changed.old, changed.new),
            (Side::Present { oid: a, .. }, Side::Present { oid: b, .. }) if a == b
        );

        let body = if old_size > cap || new_size > cap {
            PatchBody::Binary(BinaryDiff::Omitted(BinarySizes {
                old: old_size,
                new: new_size,
            }))
        } else {
            let old_content = self.read_side_content(changed.old).await?;
            let new_content = self.read_side_content(changed.new).await?;
            if is_binary(&old_content) || is_binary(&new_content) {
                if same_oid {
                    PatchBody::Binary(BinaryDiff::Unchanged(new_content.len() as u64))
                } else {
                    PatchBody::Binary(BinaryDiff::Omitted(BinarySizes {
                        old: old_content.len() as u64,
                        new: new_content.len() as u64,
                    }))
                }
            } else {
                PatchBody::Text(text_hunks(
                    &old_content,
                    &new_content,
                    Algorithm::Histogram,
                )?)
            }
        };

        Ok(FilePatch {
            status: changed.status,
            path: changed.path,
            old_oid: changed.old.oid(null),
            new_oid: changed.new.oid(null),
            old_kind: changed.old.kind(),
            new_kind: changed.new.kind(),
            old_size,
            new_size,
            body,
        })
    }
}
