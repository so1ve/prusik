use bytes::Bytes;
use prusik_types::{BranchName, Oid, RefName, TagName, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::error::ReadsError;
use crate::objects::{Commit, Identity};

/// `org.tangled.git.defs#signature`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureOut {
    pub name: String,
    pub email: String,
    pub when: String,
}

impl SignatureOut {
    pub(crate) fn of(identity: &Identity) -> Self {
        Self {
            name: identity.name.clone(),
            email: identity.email.clone(),
            when: identity.time.to_rfc3339(identity.offset_seconds),
        }
    }

    pub(crate) fn zero() -> Self {
        Self {
            name: String::new(),
            email: String::new(),
            when: UnixSeconds::new(0).to_rfc3339_utc(),
        }
    }
}

/// Cryptographic signature verification status for a signed commit or tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationStatus {
    Verified,
    Unverified,
    Invalid,
}

/// Wire format of an embedded Git commit or annotated tag signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureFormat {
    Ssh,
    Gpg,
}

/// Cryptographic signature verification result attached to signed commits and
/// annotated tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureVerificationOut {
    pub status: VerificationStatus,
    pub format: SignatureFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `org.tangled.git.defs#commit`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOut {
    pub hash: Oid,
    pub author: SignatureOut,
    pub committer: SignatureOut,
    pub message: String,
    pub tree: Oid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureVerificationOut>,
}

impl CommitOut {
    pub(crate) fn of(commit: &Commit) -> Self {
        Self {
            hash: commit.id,
            author: SignatureOut::of(&commit.author),
            committer: SignatureOut::of(&commit.committer),
            message: commit.message.clone(),
            tree: commit.tree,
            signature: None,
        }
    }

    pub(crate) fn with_signature(mut self, signature: Option<SignatureVerificationOut>) -> Self {
        self.signature = signature;
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeParams {
    pub refspec: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeEntryOut {
    pub name: String,
    pub mode: String,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeOut {
    pub entries: Vec<TreeEntryOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListCommitsParams {
    pub refspec: String,
    pub path: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCommitsOut {
    pub commits: Vec<CommitOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListBranchesParams {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchInfoOut {
    pub name: BranchName,
    pub oid: Oid,
    pub message: String,
    pub author: SignatureOut,
    pub committer: SignatureOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBranchesOut {
    pub branches: Vec<BranchInfoOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetBranchParams {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchOut {
    pub name: BranchName,
    pub hash: Oid,
    pub message: String,
    pub author: SignatureOut,
    pub total_commits: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListTagsParams {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotationOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tagger: Option<SignatureOut>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureVerificationOut>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagInfoOut {
    pub name: TagName,
    pub oid: Oid,
    pub message: String,
    pub author: SignatureOut,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation: Option<AnnotationOut>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTagsOut {
    pub tags: Vec<TagInfoOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub total: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetTagParams {
    pub tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetBlobParams {
    pub refspec: Option<String>,
    pub path: String,
}

/// Raw blob payload and strong ETag returned by `get_blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobData {
    pub bytes: Bytes,
    pub etag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetEntryParams {
    pub refspec: Option<String>,
    pub path: String,
}

/// `org.tangled.git.defs#submodule`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmoduleOut {
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryOut {
    pub name: String,
    pub mode: String,
    pub oid: Oid,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submodule: Option<SubmoduleOut>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetBlameParams {
    pub refspec: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameAuthorOut {
    pub name: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlameCommitOut {
    pub sha: Oid,
    pub subject: String,
    pub authored_at: String,
    pub author: BlameAuthorOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameRunOut {
    /// 1-based starting line number in the final file.
    pub start: u32,
    pub count: u32,
    pub commit: Oid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameOut {
    pub commit: Oid,
    pub commits: Vec<BlameCommitOut>,
    pub runs: Vec<BlameRunOut>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetDiffParams {
    pub base: String,
    pub head: String,
    pub paths: Vec<String>,
}

/// `org.tangled.git.defs#diffSrc`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffSrcOut {
    pub path: String,
    pub oid: Oid,
    pub size: i64,
    pub is_binary: bool,
    pub is_submodule: bool,
}

/// `org.tangled.git.defs#linePair` (0-based on both sides).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinePairOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lhs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rhs: Option<u32>,
}

/// `org.tangled.git.defs#diffHunk`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffHunkOut {
    pub novel_lhs: Vec<u32>,
    pub novel_rhs: Vec<u32>,
    pub lines: Vec<LinePairOut>,
}

/// `org.tangled.git.defs#byteChanges`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteChangesOut {
    pub lhs: u64,
    pub rhs: u64,
}

/// `org.tangled.git.defs#fileDiff`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileDiffOut {
    pub lhs_src: DiffSrcOut,
    pub rhs_src: DiffSrcOut,
    pub hunks: Vec<DiffHunkOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_byte_changes: Option<ByteChangesOut>,
    pub has_syntactic_changes: bool,
}

/// `org.tangled.git.defs#diffStat`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffStatOut {
    pub insertions: i64,
    pub deletions: i64,
    pub files_changed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOut {
    pub diffs: Vec<FileDiffOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<DiffStatOut>,
}

/// Supported repository archive formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ArchiveFormat {
    #[default]
    TarGz,
    Zip,
    Tar,
}

impl ArchiveFormat {
    /// Parses the Tangled XRPC `format` query value (`"tar.gz"` or `"zip"`).
    pub fn parse_xrpc(raw: &str) -> Result<Self, ReadsError> {
        match raw {
            "" | "tar.gz" => Ok(Self::TarGz),
            "zip" => Ok(Self::Zip),
            _ => Err(ReadsError::InvalidRequest(
                "only tar.gz and zip formats are supported".to_string(),
            )),
        }
    }

    /// Parses Git `upload-archive` `--format` values (`tar`, `tar.gz`, `tgz`,
    /// `zip`).
    pub fn parse_git(raw: &str) -> Result<Self, ReadsError> {
        match raw {
            "tar" => Ok(Self::Tar),
            "tar.gz" | "tgz" => Ok(Self::TarGz),
            "zip" => Ok(Self::Zip),
            _ => Err(ReadsError::ArchiveError(format!(
                "unsupported archive format: {raw}"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
            Self::Tar => "tar",
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::TarGz => "application/gzip",
            Self::Zip => "application/zip",
            Self::Tar => "application/x-tar",
        }
    }
}

/// Validated non-empty archive root prefix staying strictly inside the archive
/// root.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArchivePrefix(String);

impl ArchivePrefix {
    pub const MAX_LEN: usize = 255;

    /// Cleans redundant `/` and `.` segments and validates safety constraints.
    pub(crate) fn parse_xrpc(raw: &str) -> Result<Self, ReadsError> {
        let cleaned = raw
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .collect::<Vec<_>>()
            .join("/");
        Self::new(cleaned)
    }

    fn new(value: impl Into<String>) -> Result<Self, ReadsError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= Self::MAX_LEN
            && !value.contains(['\0', '\\'])
            && !value.contains(char::is_control)
            && !value.starts_with('/')
            && value.split('/').all(|component| component != "..");
        if valid {
            Ok(Self(value))
        } else {
            Err(ReadsError::InvalidRequest(format!(
                "archive prefix must be non-empty inside the archive root within {} bytes, and must not contain backslashes or control characters",
                Self::MAX_LEN
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetArchiveParams {
    pub refspec: String,
    pub prefix: String,
    pub format: ArchiveFormat,
    /// Optional per-call archive byte limit override (falls back to engine
    /// budget).
    pub max_archive_bytes: Option<u64>,
}

/// Generated archive bytes and HTTP metadata returned by `get_archive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveData {
    pub commit: Oid,
    pub modified_secs: i64,
    pub format: ArchiveFormat,
    pub prefix: ArchivePrefix,
    pub content_type: &'static str,
    pub content_disposition: String,
    pub etag: String,
    pub bytes: Bytes,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListLanguagesParams {
    pub refspec: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanguageOut {
    pub name: String,
    pub size: u64,
    pub percentage: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanguagesOut {
    #[serde(rename = "ref")]
    pub refspec: String,
    pub languages: Vec<LanguageOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_files: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListRefsParams {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefWireOut {
    #[serde(rename = "ref")]
    pub name: RefName,
    pub sha: Oid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultBranchOut {
    #[serde(rename = "ref")]
    pub name: RefName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<Oid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRefsOut {
    pub refs: Vec<RefWireOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<DefaultBranchOut>,
}
