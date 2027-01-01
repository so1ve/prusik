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
use prusik_ports::{Clock, GitMetaReader, GitObjectReader, MaybeSend, portable_async_trait};
use prusik_types::RepoDid;
use serde::{Deserialize, Serialize};
pub use wire::{
    AnnotationOut, ArchiveData, ArchiveFormat, ArchivePrefix, BlameAuthorOut, BlameCommitOut,
    BlameOut, BlameRunOut, BlobData, BranchInfoOut, BranchOut, ByteChangesOut, CommitOut,
    DefaultBranchOut, DiffHunkOut, DiffOut, DiffSrcOut, DiffStatOut, EntryOut, FileDiffOut,
    GetArchiveParams, LanguageOut, LanguagesOut, LinePairOut, ListBranchesOut, ListCommitsOut,
    ListCommitsParams, ListRefsOut, ListTagsOut, PageParams, RefWireOut, SignatureFormat,
    SignatureOut, SignatureVerificationOut, SubmoduleOut, TagInfoOut, TreeEntryOut, TreeOut,
    VerificationStatus,
};

use crate::objects::{Commit, ParsedTag};

/// Input passed to [`SignatureVerifier::verify_signatures`] for a single signed
/// commit or annotated tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureVerifyInput {
    pub armor: String,
    pub signed_payload: Vec<u8>,
    pub author_name: String,
    pub author_email: String,
    pub committer_name: String,
    pub committer_email: String,
}

/// Optional asynchronous verifier attached to [`GitReadEngine`] to verify
/// embedded SSH (`SSHSIG`) and GPG (`PGP SIGNATURE`) signatures on commits and
/// annotated tags in batches.
#[portable_async_trait]
pub trait SignatureVerifier: MaybeSend + 'static {
    async fn verify_signatures(
        &self,
        inputs: Vec<SignatureVerifyInput>,
    ) -> Vec<Option<SignatureVerificationOut>>;
}

const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;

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
            max_blob_bytes: 25 * 1024 * 1024,
            max_diff_blob_bytes: 25 * 1024 * 1024,
            max_blame_bytes: 1024 * 1024,
            max_blame_runs: 50_000,
            max_blame_steps: 20_000,
            blame_timeout_micros: Some(5_000_000),
            max_tree_last_commit_steps: 4_096,
            tree_last_commit_timeout_micros: Some(2_000_000),
            max_path_log_steps: 20_000,
            path_log_timeout_micros: Some(5_000_000),
            max_archive_bytes: 1024 * 1024 * 1024,
            max_language_files: 50_000,
            language_timeout_micros: Some(5_000_000),
            max_object_cache_entries: 4_096,
        }
    }

    /// Tighter read budgets for Cloudflare Workers WASM fast-path execution
    /// (128 MB isolate memory cap).
    pub const fn wasm_fast_path() -> Self {
        Self {
            max_diff_blob_bytes: 8 * 1024 * 1024,
            max_blame_steps: 10_000,
            max_tree_last_commit_steps: 2_048,
            max_path_log_steps: 10_000,
            max_archive_bytes: 32 * 1024 * 1024,
            max_language_files: 10_000,
            max_object_cache_entries: 1_024,
            ..Self::native_default()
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
    repo: RepoDid,
    objects: Arc<dyn GitObjectReader>,
    meta: Arc<dyn GitMetaReader>,
    clock: Option<Arc<dyn Clock>>,
    budgets: ReadBudgets,
    signature_verifier: Option<Arc<dyn SignatureVerifier>>,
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
            signature_verifier: None,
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

    /// Attaches a [`SignatureVerifier`] for verifying embedded SSH and GPG
    /// signatures on commits and annotated tags.
    pub fn with_signature_verifier(mut self, verifier: Arc<dyn SignatureVerifier>) -> Self {
        self.signature_verifier = Some(verifier);
        self
    }

    async fn verify_batch<T>(
        &self,
        items: &[T],
        build_input: impl Fn(&T) -> Option<SignatureVerifyInput>,
    ) -> Vec<Option<SignatureVerificationOut>> {
        let mut results = vec![None; items.len()];
        let Some(verifier) = &self.signature_verifier else {
            return results;
        };

        let mut indices = Vec::new();
        let mut inputs = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            if let Some(input) = build_input(item) {
                indices.push(idx);
                inputs.push(input);
            }
        }

        if inputs.is_empty() {
            return results;
        }

        for (idx, sig) in indices
            .into_iter()
            .zip(verifier.verify_signatures(inputs).await)
        {
            if let Some(slot) = results.get_mut(idx) {
                *slot = sig;
            }
        }

        results
    }

    async fn verify_commits_out(&self, commits: &[Commit]) -> Vec<CommitOut> {
        let sigs = self
            .verify_batch(commits, |commit| {
                commit
                    .raw_signature
                    .as_ref()
                    .map(|raw_sig| SignatureVerifyInput {
                        armor: raw_sig.armor.clone(),
                        signed_payload: raw_sig.signed_payload.clone(),
                        author_name: commit.author.name.clone(),
                        author_email: commit.author.email.clone(),
                        committer_name: commit.committer.name.clone(),
                        committer_email: commit.committer.email.clone(),
                    })
            })
            .await;

        commits
            .iter()
            .zip(sigs)
            .map(|(commit, sig)| {
                let mut out = CommitOut::of(commit);
                out.signature = sig;

                out
            })
            .collect()
    }

    async fn verify_commit_out(&self, commit: &Commit) -> CommitOut {
        if self.signature_verifier.is_none() || commit.raw_signature.is_none() {
            return CommitOut::of(commit);
        }

        self.verify_commits_out(std::slice::from_ref(commit))
            .await
            .into_iter()
            .next()
            .unwrap()
    }

    async fn verify_tag_signatures(
        &self,
        tags: &[&ParsedTag],
    ) -> Vec<Option<SignatureVerificationOut>> {
        self.verify_batch(tags, |tag| {
            tag.raw_signature.as_ref().map(|raw_sig| {
                let (name, email) = tag
                    .tagger
                    .as_ref()
                    .map(|t| (t.name.clone(), t.email.clone()))
                    .unwrap_or_default();

                SignatureVerifyInput {
                    armor: raw_sig.armor.clone(),
                    signed_payload: raw_sig.signed_payload.clone(),
                    author_name: name.clone(),
                    author_email: email.clone(),
                    committer_name: name,
                    committer_email: email,
                }
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests;
