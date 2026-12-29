#![forbid(unsafe_code)]
//! Async Tangled 1.0 Git read engine (`org.tangled.git.*`).
//!
//! Operates over [`GitObjectReader`] + [`prusik_ports::RepoMetaStore`],
//! supports both SHA-1 and SHA-256 repositories, enforces strict resource/time
//! budgets, and compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

pub mod archive;
pub mod blame;
pub mod diff;
pub mod error;
pub mod history;
pub mod languages;
pub mod objects;
pub mod rev;
pub mod wire;

use std::sync::Arc;

use bytes::Bytes;
pub use diff::{
    BinaryDiff, BinarySizes, FilePatch, Hunk, HunkLine, LineOp, PatchBody, PatchStatus,
    format_unified_patch, patches_to_diff_out, subproject_line, text_hunks,
};
pub use error::ReadsError;
pub use history::Bookmark;
pub use objects::{
    BINARY_SNIFF_BYTES, Commit, EntryKind, Identity, MAX_TAG_DEPTH, MAX_TREE_DEPTH, ParsedTag,
    PathEntry, Peeled, Submodule, Tree, TreeEntry, is_binary, parse_commit, parse_gitmodules,
    parse_tag, parse_tree,
};
use prusik_ports::{BoxFuture, Clock, MaybeSend, PortError, RefSnapshot, RepoMetaStore};
use prusik_types::{ObjectKind, Oid, RepoDid, RepoPath};
pub use rev::is_public_ref;
use serde::{Deserialize, Serialize};
pub use wire::{
    AnnotationOut, ArchiveData, ArchiveFormat, ArchivePrefix, BlameAuthorOut, BlameCommitOut,
    BlameOut, BlameRunOut, BlobData, BranchInfoOut, BranchOut, ByteChangesOut, CommitOut,
    DefaultBranchOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, EntryOut, FileDiffOut,
    GetArchiveParams, GetBlameParams, GetBlobParams, GetBranchParams, GetDiffParams,
    GetEntryParams, GetTagParams, LanguageOut, LanguagesOut, LinePairOut, ListBranchesOut,
    ListBranchesParams, ListCommitsOut, ListCommitsParams, ListLanguagesParams, ListRefsOut,
    ListRefsParams, ListTagsOut, ListTagsParams, RefWireOut, SignatureOut, SubmoduleOut,
    TagInfoOut, TreeEntryOut, TreeOut, TreeParams, archive_etag, content_disposition, content_etag,
    etag_matches, fold_subject, format_rfc3339, quoted_etag, rfc5987_encode,
};

pub const DEFAULT_PAGE: usize = 50;
pub const MAX_PAGE: usize = 100;
pub const LIST_REFS_DEFAULT: usize = 100;
pub const LIST_REFS_MAX: usize = 1000;
pub const MAX_BLOB_BYTES: u64 = 25 * 1024 * 1024;
pub const MAX_DIFF_BLOB_BYTES: u64 = 25 * 1024 * 1024;
pub const MAX_BLAME_BYTES: u64 = 1024 * 1024;
pub const MAX_BLAME_RUNS: usize = 50_000;
pub const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
pub(crate) const MAX_METADATA_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

/// Async read-only Git object store abstraction implemented by packfile/storage
/// adapters.
///
/// Defined directly in `prusik-reads` so higher-level crates (`prusik-core`)
/// can adapt `prusik-git`'s `PackObjectReader` without coupling `prusik-reads`
/// to packfile storage.
pub trait GitObjectReader: MaybeSend {
    /// Returns the object kind and uncompressed byte size for `oid`, or `None`
    /// if absent.
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>>;

    /// Reads the object kind and uncompressed bytes for `oid`, enforcing
    /// `max_bytes`.
    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>>;
}

impl<T: GitObjectReader + ?Sized> GitObjectReader for Arc<T> {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        (**self).header(oid)
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        (**self).read(oid, max_bytes)
    }
}

impl<T: GitObjectReader + ?Sized> GitObjectReader for &T {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        (**self).header(oid)
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        (**self).read(oid, max_bytes)
    }
}

/// Resource and timeout limits applied by [`GitReadEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadBudgets {
    pub max_blob_bytes: u64,
    pub max_diff_blob_bytes: u64,
    pub max_blame_bytes: u64,
    pub max_blame_runs: usize,
    pub max_blame_steps: usize,
    pub blame_timeout_micros: Option<u64>,
    pub max_tree_last_commit_steps: usize,
    pub tree_last_commit_timeout_micros: Option<u64>,
    pub max_path_log_steps: usize,
    pub path_log_timeout_micros: Option<u64>,
    pub max_archive_bytes: u64,
    pub max_language_files: usize,
    pub language_timeout_micros: Option<u64>,
    pub max_object_cache_entries: usize,
}

impl Default for ReadBudgets {
    fn default() -> Self {
        Self {
            max_blob_bytes: MAX_BLOB_BYTES,
            max_diff_blob_bytes: MAX_DIFF_BLOB_BYTES,
            max_blame_bytes: MAX_BLAME_BYTES,
            max_blame_runs: MAX_BLAME_RUNS,
            max_blame_steps: 20_000,
            blame_timeout_micros: Some(5_000_000),
            max_tree_last_commit_steps: 4_096,
            tree_last_commit_timeout_micros: Some(2_000_000),
            max_path_log_steps: 20_000,
            path_log_timeout_micros: Some(5_000_000),
            max_archive_bytes: MAX_ARCHIVE_BYTES,
            max_language_files: 50_000,
            language_timeout_micros: Some(5_000_000),
            max_object_cache_entries: 4_096,
        }
    }
}

/// Tree entry paired with its resolved blob byte size (`0` for subtrees and
/// submodules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizedEntry {
    pub name: String,
    pub oid: Oid,
    pub kind: EntryKind,
    pub size: u64,
}

/// Async Tangled 1.0 Git read engine for a single repository.
pub struct GitReadEngine<R, M> {
    pub(crate) repo: RepoDid,
    pub(crate) objects: R,
    pub(crate) meta: M,
    pub(crate) clock: Option<Arc<dyn Clock>>,
    pub(crate) budgets: ReadBudgets,
}

impl<R, M> GitReadEngine<R, M>
where
    R: GitObjectReader,
    M: RepoMetaStore,
{
    /// Constructs a new read engine for `repo` over `objects` and `meta`.
    pub fn new(repo: RepoDid, objects: R, meta: M) -> Self {
        Self {
            repo,
            objects,
            meta,
            clock: None,
            budgets: ReadBudgets::default(),
        }
    }

    /// Attaches a portable [`Clock`] used to enforce wall-clock deadlines.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Overrides resource and step budgets.
    pub fn with_budgets(mut self, budgets: ReadBudgets) -> Self {
        self.budgets = budgets;
        self
    }

    pub fn repo(&self) -> &RepoDid {
        &self.repo
    }

    pub fn budgets(&self) -> ReadBudgets {
        self.budgets
    }

    pub fn objects(&self) -> &R {
        &self.objects
    }

    pub fn meta(&self) -> &M {
        &self.meta
    }

    /// Reads raw blob bytes and metadata at `(ref, path)`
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

        let cap = self.budgets.max_blob_bytes;
        let Some((kind, size)) = self.objects.header(&entry.oid).await? else {
            return Err(ReadsError::FileNotFound);
        };
        if kind != ObjectKind::Blob {
            return Err(ReadsError::FileNotFound);
        }
        if size > cap {
            return Err(ReadsError::BlobTooLarge { limit: cap });
        }

        let bytes = match self.objects.read(&entry.oid, cap).await {
            Ok(Some((ObjectKind::Blob, bytes))) => {
                if bytes.len() as u64 > cap {
                    return Err(ReadsError::BlobTooLarge { limit: cap });
                }
                bytes
            }
            Ok(_) => return Err(ReadsError::FileNotFound),
            Err(PortError::TooLarge { limit }) => return Err(ReadsError::BlobTooLarge { limit }),
            Err(err) => return Err(ReadsError::Port(err)),
        };

        let binary = is_binary(&bytes);
        let is_utf8 = !binary && std::str::from_utf8(&bytes).is_ok();
        let etag = content_etag(&bytes);

        Ok(BlobData {
            oid: entry.oid,
            kind: entry.kind,
            size: bytes.len() as u64,
            bytes,
            is_binary: binary,
            is_utf8,
            etag,
        })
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
            self.submodules(commit)
                .await
                .unwrap_or_default()
                .into_iter()
                .find(|sub| sub.path.as_str() == file_path.as_str())
                .map(|sub| SubmoduleOut {
                    name: sub.name,
                    url: sub.url,
                    branch: sub.branch,
                })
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
                Some(cid) => self.load_commit(cid).await.ok().map(|c| CommitOut::of(&c)),
                None => None,
            },
            Err(_) => None,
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

    /// Parses `.gitmodules` at `commit`, returning an empty list if absent or
    /// non-file.
    pub async fn submodules(&self, commit: Oid) -> Result<Vec<Submodule>, ReadsError> {
        let gitmodules_path = RepoPath::new(".gitmodules").unwrap();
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
    pub async fn entry_at(
        &self,
        commit: Oid,
        path: &RepoPath,
    ) -> Result<Option<PathEntry>, ReadsError> {
        let root = self.commit_tree(commit).await?;
        self.entry_at_root(root, path).await
    }

    pub(crate) async fn entry_at_root(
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
            let found = tree
                .entries
                .into_iter()
                .find(|entry| entry.name == component);
            let Some(entry) = found else {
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

    pub(crate) async fn tree_entries(&self, tree_oid: Oid) -> Result<Vec<SizedEntry>, ReadsError> {
        let tree = self.load_tree(tree_oid).await?;
        let mut out = Vec::with_capacity(tree.entries.len());
        for entry in tree.entries {
            let size = if entry.kind.is_blob_or_link() {
                match self.objects.header(&entry.oid).await? {
                    Some((ObjectKind::Blob, size)) => size,
                    _ => 0,
                }
            } else {
                0
            };
            out.push(SizedEntry {
                name: entry.name,
                oid: entry.oid,
                kind: entry.kind,
                size,
            });
        }
        Ok(out)
    }

    pub(crate) async fn tree_entries_at(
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

    pub(crate) async fn load_refs(&self) -> Result<RefSnapshot, ReadsError> {
        self.meta
            .list_refs(&self.repo)
            .await
            .map_err(|err| match err {
                PortError::NotFound(_) => ReadsError::RepoNotFound,
                other => ReadsError::Port(other),
            })
    }

    pub(crate) async fn load_commit(&self, oid: Oid) -> Result<Commit, ReadsError> {
        let Some((kind, bytes)) = self.objects.read(&oid, MAX_METADATA_OBJECT_BYTES).await? else {
            return Err(ReadsError::ObjectNotFound(oid));
        };
        if kind != ObjectKind::Commit {
            return Err(ReadsError::ObjectType {
                oid,
                expected: ObjectKind::Commit,
                actual: kind,
            });
        }
        parse_commit(oid, &bytes)
    }

    pub(crate) async fn load_tree(&self, oid: Oid) -> Result<Tree, ReadsError> {
        if oid == oid.format().empty_tree() {
            return Ok(Tree {
                entries: Vec::new(),
            });
        }
        let Some((kind, bytes)) = self.objects.read(&oid, MAX_METADATA_OBJECT_BYTES).await? else {
            return Err(ReadsError::ObjectNotFound(oid));
        };
        if kind != ObjectKind::Tree {
            return Err(ReadsError::ObjectType {
                oid,
                expected: ObjectKind::Tree,
                actual: kind,
            });
        }
        parse_tree(oid, &bytes)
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

#[cfg(test)]
mod tests;
