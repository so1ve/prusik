#![forbid(unsafe_code)]
//! Async Tangled 1.0 Git read engine (`org.tangled.git.*`).
//!
//! Operates over [`GitObjectReader`] + [`GitMetaReader`], supports both SHA-1
//! and SHA-256 repositories, enforces strict resource/time budgets, and
//! compiles cleanly on both native targets and `wasm32-unknown-unknown`.

mod archive;
mod blame;
mod cache;
mod diff;
mod error;
mod history;
mod http_util;
mod languages;
mod objects;
mod refs;
mod rev;
mod tree;
mod wire;

use std::sync::Arc;

pub use error::ReadsError;
use prusik_ports::{Clock, GitMetaReader, GitObjectReader};
use prusik_types::RepoDid;
use serde::{Deserialize, Serialize};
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
const MAX_BLOB_BYTES: u64 = 25 * 1024 * 1024;
const MAX_DIFF_BLOB_BYTES: u64 = 25 * 1024 * 1024;
const MAX_BLAME_BYTES: u64 = 1024 * 1024;
const MAX_BLAME_RUNS: usize = 50_000;
const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const WASM_MAX_DIFF_BLOB_BYTES: u64 = 8 * 1024 * 1024;
const WASM_MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;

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
}

#[cfg(test)]
mod tests;
