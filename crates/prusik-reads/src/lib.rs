#![forbid(unsafe_code)]
//! Async Tangled 1.0 Git read engine (`org.tangled.git.*`).
//!
//! Operates over [`GitObjectReader`] + [`GitMetaReader`], supports both SHA-1
//! and SHA-256 repositories, enforces strict resource/time budgets, and
//! compiles cleanly on both native targets and `wasm32-unknown-unknown`.

mod archive;
mod blame;
mod diff;
mod error;
mod history;
mod languages;
mod objects;
mod rev;
mod wire;

use std::collections::HashMap;
use std::sync::Arc;

pub use error::ReadsError;
use objects::{
    Commit, EntryKind, MAX_TREE_DEPTH, PathEntry, Submodule, Tree, parse_commit, parse_gitmodules,
    parse_tree,
};
use prusik_ports::{Clock, GitMetaReader, GitObjectReader, PortError, RefSnapshot};
use prusik_types::{ObjectKind, Oid, RepoDid, RepoPath};
use serde::{Deserialize, Serialize};
use wire::content_etag;
pub use wire::{
    AnnotationOut, ArchiveData, ArchiveFormat, ArchivePrefix, BlameAuthorOut, BlameCommitOut,
    BlameOut, BlameRunOut, BlobData, BranchInfoOut, BranchOut, ByteChangesOut, CommitOut,
    DefaultBranchOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, EntryOut, FileDiffOut,
    GetArchiveParams, GetBlameParams, GetBlobParams, GetBranchParams, GetDiffParams,
    GetEntryParams, GetTagParams, LanguageOut, LanguagesOut, LinePairOut, ListBranchesOut,
    ListBranchesParams, ListCommitsOut, ListCommitsParams, ListLanguagesParams, ListRefsOut,
    ListRefsParams, ListTagsOut, ListTagsParams, RefWireOut, SignatureOut, SubmoduleOut,
    TagInfoOut, TreeEntryOut, TreeOut, TreeParams,
};

pub(crate) const DEFAULT_PAGE: usize = 50;
pub(crate) const MAX_PAGE: usize = 100;
pub(crate) const LIST_REFS_DEFAULT: usize = 100;
pub(crate) const LIST_REFS_MAX: usize = 1000;
const MAX_BLOB_BYTES: u64 = 25 * 1024 * 1024;
const MAX_DIFF_BLOB_BYTES: u64 = 25 * 1024 * 1024;
const MAX_BLAME_BYTES: u64 = 1024 * 1024;
const MAX_BLAME_RUNS: usize = 50_000;
const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const WASM_MAX_DIFF_BLOB_BYTES: u64 = 8 * 1024 * 1024;
const WASM_MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAX_METADATA_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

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

impl ReadBudgets {
    /// Default read budgets for native server / container execution.
    pub const fn native_default() -> Self {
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

    /// Tighter read budgets for Cloudflare Workers WASM fast-path execution
    /// (128 MB isolate memory cap).
    pub const fn wasm_fast_path() -> Self {
        Self {
            max_blob_bytes: MAX_BLOB_BYTES,
            max_diff_blob_bytes: WASM_MAX_DIFF_BLOB_BYTES,
            max_blame_bytes: MAX_BLAME_BYTES,
            max_blame_runs: MAX_BLAME_RUNS,
            max_blame_steps: 10_000,
            blame_timeout_micros: Some(5_000_000),
            max_tree_last_commit_steps: 2_048,
            tree_last_commit_timeout_micros: Some(2_000_000),
            max_path_log_steps: 10_000,
            path_log_timeout_micros: Some(5_000_000),
            max_archive_bytes: WASM_MAX_ARCHIVE_BYTES,
            max_language_files: 10_000,
            language_timeout_micros: Some(5_000_000),
            max_object_cache_entries: 1_024,
        }
    }
}

impl Default for ReadBudgets {
    fn default() -> Self {
        Self::native_default()
    }
}

/// Tree entry paired with its resolved blob byte size (`0` for subtrees and
/// submodules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SizedEntry {
    pub(crate) name: String,
    pub(crate) oid: Oid,
    pub(crate) kind: EntryKind,
    pub(crate) size: u64,
}

pub(crate) fn dedup_oids(oids: &[Oid]) -> Vec<Oid> {
    let mut unique = oids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    unique
}

/// Bounded clear-on-overflow cache of parsed Git trees shared across archive,
/// diff, and history walkers.
#[derive(Default)]
pub(crate) struct TreeCache {
    entries: HashMap<Oid, Tree>,
    max_entries: usize,
}

impl TreeCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(64),
        }
    }

    pub(crate) fn contains(&self, oid: &Oid) -> bool {
        self.entries.contains_key(oid)
    }

    pub(crate) fn get(&self, oid: &Oid) -> Option<&Tree> {
        self.entries.get(oid)
    }

    pub(crate) fn insert_batch(&mut self, loaded: Vec<(Oid, Tree)>) {
        if loaded.is_empty() {
            return;
        }
        if self.entries.len().saturating_add(loaded.len()) > self.max_entries {
            self.entries.clear();
        }
        self.entries.extend(loaded);
    }

    /// Batch-loads any uncached tree OIDs into the cache (in chunks of
    /// `batch_size` when provided).
    pub(crate) async fn preload(
        &mut self,
        engine: &GitReadEngine,
        oids: &[Oid],
        batch_size: Option<usize>,
    ) -> Result<(), ReadsError> {
        let missing: Vec<Oid> = dedup_oids(
            &oids
                .iter()
                .copied()
                .filter(|oid| !self.entries.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if missing.is_empty() {
            return Ok(());
        }
        match batch_size {
            Some(size) => {
                for chunk in missing.chunks(size) {
                    let loaded = engine.load_trees_batch(chunk).await?;
                    self.insert_batch(loaded);
                }
            }
            None => {
                let loaded = engine.load_trees_batch(&missing).await?;
                self.insert_batch(loaded);
            }
        }

        Ok(())
    }

    /// Returns a cloned cached tree or loads it (short-circuiting empty trees).
    pub(crate) async fn get_or_load_cloned(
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
    pub(crate) async fn load(
        &mut self,
        engine: &GitReadEngine,
        oid: Oid,
    ) -> Result<&Tree, ReadsError> {
        if !self.entries.contains_key(&oid) {
            self.preload(engine, &[oid], None).await?;
        }

        self.entries
            .get(&oid)
            .ok_or(ReadsError::ObjectNotFound(oid))
    }
}

/// Async Tangled 1.0 Git read engine for a single repository.
pub struct GitReadEngine {
    pub(crate) repo: RepoDid,
    pub(crate) objects: Arc<dyn GitObjectReader>,
    pub(crate) meta: Arc<dyn GitMetaReader>,
    pub(crate) clock: Option<Arc<dyn Clock>>,
    pub(crate) budgets: ReadBudgets,
}

impl GitReadEngine {
    /// Constructs a new read engine for `repo` over `objects` and `meta`.
    pub fn new(
        repo: RepoDid,
        objects: Arc<dyn GitObjectReader>,
        meta: Arc<dyn GitMetaReader>,
    ) -> Self {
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

    /// Reads raw blob bytes and strong ETag at `(ref, path)`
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
        let bytes = match self.objects.read(&entry.oid, cap).await {
            Ok(Some((ObjectKind::Blob, bytes))) => bytes,
            Ok(_) => return Err(ReadsError::FileNotFound),
            Err(PortError::TooLarge { limit }) => return Err(ReadsError::BlobTooLarge { limit }),
            Err(err) => return Err(ReadsError::Port(err)),
        };

        let etag = content_etag(&bytes);

        Ok(BlobData { bytes, etag })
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
            match self.submodules(commit).await {
                Ok(subs) => subs
                    .into_iter()
                    .find(|sub| sub.path.as_str() == file_path.as_str())
                    .map(|sub| SubmoduleOut {
                        name: sub.name,
                        url: sub.url,
                        branch: sub.branch,
                    }),
                Err(err) if err.is_domain_miss() => None,
                Err(err) => return Err(err),
            }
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
                Some(cid) => match self.load_commit(cid).await {
                    Ok(c) => Some(CommitOut::of(&c)),
                    Err(err) if err.is_domain_miss() => None,
                    Err(err) => return Err(err),
                },
                None => None,
            },
            Err(err) if err.is_domain_miss() => None,
            Err(err) => return Err(err),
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
    async fn submodules(&self, commit: Oid) -> Result<Vec<Submodule>, ReadsError> {
        let Ok(gitmodules_path) = RepoPath::new(".gitmodules") else {
            return Ok(Vec::new());
        };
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
    pub(crate) async fn entry_at(
        &self,
        commit: Oid,
        path: &RepoPath,
    ) -> Result<Option<PathEntry>, ReadsError> {
        let root = self.commit_tree(commit).await?;
        self.entry_at_root(root, path).await
    }

    async fn entry_at_root(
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
        let blob_oids: Vec<Oid> = tree
            .entries
            .iter()
            .filter(|entry| entry.kind.is_blob_or_link())
            .map(|entry| entry.oid)
            .collect();
        let headers = if blob_oids.is_empty() {
            HashMap::new()
        } else {
            self.objects.headers(&blob_oids).await?
        };
        let out = tree
            .entries
            .into_iter()
            .map(|entry| {
                let size = if entry.kind.is_blob_or_link() {
                    match headers.get(&entry.oid) {
                        Some(&(ObjectKind::Blob, size)) => size,
                        _ => 0,
                    }
                } else {
                    0
                };
                SizedEntry {
                    name: entry.name,
                    oid: entry.oid,
                    kind: entry.kind,
                    size,
                }
            })
            .collect();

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

    pub(crate) async fn load_commits_batch(&self, oids: &[Oid]) -> Result<Vec<Commit>, ReadsError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let unique = dedup_oids(oids);
        let mut raw = self
            .objects
            .read_batch(&unique, MAX_METADATA_OBJECT_BYTES)
            .await?;

        let mut parsed = HashMap::with_capacity(unique.len());
        for oid in unique {
            let Some((kind, bytes)) = raw.remove(&oid) else {
                return Err(ReadsError::ObjectNotFound(oid));
            };
            if kind != ObjectKind::Commit {
                return Err(ReadsError::ObjectType {
                    oid,
                    expected: ObjectKind::Commit,
                    actual: kind,
                });
            }
            parsed.insert(oid, parse_commit(oid, &bytes)?);
        }

        let mut out = Vec::with_capacity(oids.len());
        if parsed.len() == oids.len() {
            for &oid in oids {
                let Some(commit) = parsed.remove(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push(commit);
            }
        } else {
            for &oid in oids {
                let Some(commit) = parsed.get(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push(commit.clone());
            }
        }

        Ok(out)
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

    pub(crate) async fn load_trees_batch(
        &self,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, Tree)>, ReadsError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let unique = dedup_oids(oids);
        let mut parsed = HashMap::with_capacity(unique.len());
        let mut to_read = Vec::with_capacity(unique.len());
        for oid in unique {
            if oid == oid.format().empty_tree() {
                parsed.insert(
                    oid,
                    Tree {
                        entries: Vec::new(),
                    },
                );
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
                if kind != ObjectKind::Tree {
                    return Err(ReadsError::ObjectType {
                        oid,
                        expected: ObjectKind::Tree,
                        actual: kind,
                    });
                }
                parsed.insert(oid, parse_tree(oid, &bytes)?);
            }
        }

        let mut out = Vec::with_capacity(oids.len());
        if parsed.len() == oids.len() {
            for &oid in oids {
                let Some(tree) = parsed.remove(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push((oid, tree));
            }
        } else {
            for &oid in oids {
                let Some(tree) = parsed.get(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                out.push((oid, tree.clone()));
            }
        }

        Ok(out)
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
