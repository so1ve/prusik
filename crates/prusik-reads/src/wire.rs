use bytes::Bytes;
use chrono::{DateTime, FixedOffset, SecondsFormat};
use prusik_types::{BranchName, Oid, RefName, RepoDid, TagName, UnixSeconds, lowercase_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ReadsError;
use crate::objects::{Commit, EntryKind, Identity};

/// Formats a Unix timestamp with the commit's original timezone offset as RFC
/// 3339 seconds (using `Z` for UTC, matching Tangled 1.0 `knot2`).
pub fn format_rfc3339(at: UnixSeconds, offset_seconds: i32) -> String {
    let offset = FixedOffset::east_opt(offset_seconds)
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("UTC offset is valid"));
    DateTime::from_timestamp(at.get(), 0)
        .unwrap_or_default()
        .with_timezone(&offset)
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Folds the first paragraph of a commit message into a single-line subject
/// (matching `knot2`).
pub fn fold_subject(message: &str) -> String {
    message
        .split("\n\n")
        .next()
        .unwrap_or_default()
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Formats a quoted strong ETag from a raw SHA-256 digest (`"<64hex>"`).
pub fn quoted_etag(digest: &[u8]) -> String {
    format!("\"{}\"", lowercase_hex(digest))
}

/// Computes a quoted SHA-256 ETag over arbitrary bytes.
pub fn content_etag(bytes: &[u8]) -> String {
    quoted_etag(&Sha256::digest(bytes))
}

/// Returns `true` if an `If-None-Match` header value matches `etag` (strong,
/// weak `W/`, or `*`).
pub fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if_none_match.split(',').map(str::trim).any(|candidate| {
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
    })
}

fn sanitize_filename(name: &str) -> String {
    name.replace(
        |c: char| c.is_ascii_control() || matches!(c, '"' | '\'' | '/' | '\\'),
        "-",
    )
}

/// RFC 5987 percent-encoding for non-ASCII `Content-Disposition` `filename*`.
pub fn rfc5987_encode(name: &str) -> String {
    name.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'!'
            | b'#'
            | b'$'
            | b'&'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~' => String::from(byte as char),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Builds a safe RFC 6266 / RFC 5987 `Content-Disposition: attachment` header
/// value.
pub fn content_disposition(filename: &str) -> String {
    let safe = sanitize_filename(filename);
    let ascii: String = safe
        .chars()
        .map(|c| if c.is_ascii() { c } else { '-' })
        .collect();
    if safe == ascii {
        format!("attachment; filename=\"{ascii}\"")
    } else {
        format!(
            "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
            rfc5987_encode(&safe)
        )
    }
}

/// Computes the deterministic Tangled 1.0 archive ETag
/// (`"<sha256(did\0commit\0fmt\0prefix)>"`).
pub fn archive_etag(repo: &RepoDid, commit: Oid, format: ArchiveFormat, prefix: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(repo.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(commit.to_hex().as_bytes());
    hasher.update(b"\0");
    hasher.update(format.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(prefix.as_bytes());
    quoted_etag(&hasher.finalize())
}

// ---------------------------------------------------------------------------
// Shared Tangled 1.0 Git wire types
// ---------------------------------------------------------------------------

/// `org.tangled.git.defs#signature`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureOut {
    pub name: String,
    pub email: String,
    pub when: String,
}

impl SignatureOut {
    pub fn of(identity: &Identity) -> Self {
        Self {
            name: identity.name.clone(),
            email: identity.email.clone(),
            when: format_rfc3339(identity.time, identity.offset_seconds),
        }
    }

    pub fn zero() -> Self {
        Self {
            name: String::new(),
            email: String::new(),
            when: format_rfc3339(UnixSeconds::new(0), 0),
        }
    }
}

/// `org.tangled.git.defs#commit`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOut {
    pub hash: Oid,
    pub author: SignatureOut,
    pub committer: SignatureOut,
    pub message: String,
    pub tree: Oid,
}

impl CommitOut {
    pub fn of(commit: &Commit) -> Self {
        Self {
            hash: commit.id,
            author: SignatureOut::of(&commit.author),
            committer: SignatureOut::of(&commit.committer),
            message: commit.message.clone(),
            tree: commit.tree,
        }
    }
}

// ---------------------------------------------------------------------------
// getTree
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeParams {
    pub refspec: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntryOut {
    pub name: String,
    pub mode: String,
    pub size: i64,
    #[serde(rename = "lastCommit", skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeOut {
    pub entries: Vec<TreeEntryOut>,
    #[serde(rename = "lastCommit", skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
}

// ---------------------------------------------------------------------------
// listCommits
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// listBranches / getBranch
// ---------------------------------------------------------------------------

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
pub struct ListBranchesOut {
    pub branches: Vec<BranchInfoOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub total: usize,
    #[serde(rename = "defaultBranch", skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetBranchParams {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchOut {
    pub name: BranchName,
    pub hash: Oid,
    pub message: String,
    pub author: SignatureOut,
    #[serde(rename = "totalCommits")]
    pub total_commits: usize,
}

// ---------------------------------------------------------------------------
// listTags / getTag
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// getBlob / getEntry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetBlobParams {
    pub refspec: Option<String>,
    pub path: String,
}

/// Raw blob payload and metadata returned by `get_blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobData {
    pub oid: Oid,
    pub kind: EntryKind,
    pub size: u64,
    pub bytes: Bytes,
    pub is_binary: bool,
    pub is_utf8: bool,
    pub etag: String,
}

impl BlobData {
    pub fn as_utf8(&self) -> Option<&str> {
        (!self.is_binary)
            .then(|| std::str::from_utf8(&self.bytes).ok())
            .flatten()
    }

    pub const fn is_symlink(&self) -> bool {
        matches!(self.kind, EntryKind::Link)
    }

    pub fn symlink_target(&self) -> Option<&str> {
        self.is_symlink()
            .then(|| std::str::from_utf8(&self.bytes).ok())
            .flatten()
    }

    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }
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
pub struct EntryOut {
    pub name: String,
    pub mode: String,
    pub oid: Oid,
    pub size: i64,
    #[serde(rename = "lastCommit", skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<CommitOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submodule: Option<SubmoduleOut>,
}

// ---------------------------------------------------------------------------
// getBlame
// ---------------------------------------------------------------------------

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
pub struct BlameCommitOut {
    pub sha: Oid,
    pub subject: String,
    #[serde(rename = "authoredAt")]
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

// ---------------------------------------------------------------------------
// getDiff
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetDiffParams {
    pub base: String,
    pub head: String,
    pub paths: Vec<String>,
}

/// `org.tangled.git.defs#diffSrc`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSrcOut {
    pub path: String,
    pub oid: Oid,
    pub size: i64,
    #[serde(rename = "isBinary")]
    pub is_binary: bool,
    #[serde(rename = "isSubmodule")]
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
pub struct DiffHunkOut {
    #[serde(rename = "novelLhs")]
    pub novel_lhs: Vec<u32>,
    #[serde(rename = "novelRhs")]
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
pub struct FileDiffOut {
    #[serde(rename = "lhsSrc")]
    pub lhs_src: DiffSrcOut,
    #[serde(rename = "rhsSrc")]
    pub rhs_src: DiffSrcOut,
    pub hunks: Vec<DiffHunkOut>,
    #[serde(rename = "hasByteChanges", skip_serializing_if = "Option::is_none")]
    pub has_byte_changes: Option<ByteChangesOut>,
    #[serde(rename = "hasSyntacticChanges")]
    pub has_syntactic_changes: bool,
}

/// `org.tangled.git.defs#diffStat`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffStatOut {
    pub insertions: i64,
    pub deletions: i64,
    #[serde(rename = "filesChanged")]
    pub files_changed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOut {
    pub diffs: Vec<FileDiffOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<DiffStatOut>,
}

// ---------------------------------------------------------------------------
// getArchive
// ---------------------------------------------------------------------------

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
    pub fn parse_xrpc(raw: &str) -> Result<Self, ReadsError> {
        let cleaned = raw
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .collect::<Vec<_>>()
            .join("/");
        Self::new(cleaned)
    }

    pub fn new(value: impl Into<String>) -> Result<Self, ReadsError> {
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

// ---------------------------------------------------------------------------
// listLanguages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListLanguagesParams {
    pub refspec: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageOut {
    pub name: String,
    pub size: u64,
    pub percentage: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguagesOut {
    #[serde(rename = "ref")]
    pub refspec: String,
    pub languages: Vec<LanguageOut>,
    #[serde(rename = "totalSize", skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(rename = "totalFiles", skip_serializing_if = "Option::is_none")]
    pub total_files: Option<i64>,
}

// ---------------------------------------------------------------------------
// listRefs
// ---------------------------------------------------------------------------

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
pub struct ListRefsOut {
    pub refs: Vec<RefWireOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(rename = "defaultBranch", skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<DefaultBranchOut>,
}

// ---------------------------------------------------------------------------
// Pagination helpers
// ---------------------------------------------------------------------------

pub(crate) fn clamp_limit(limit: Option<usize>, default: usize, max: usize) -> usize {
    match limit {
        None => default,
        Some(value) => value.clamp(1, max),
    }
}

pub(crate) fn parse_offset_cursor(cursor: Option<&str>) -> Result<usize, ReadsError> {
    match cursor {
        None | Some("") => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ReadsError::InvalidRequest("cursor must be an integer".to_string())),
    }
}

pub(crate) fn next_offset_cursor(offset: usize, limit: usize, total: usize) -> Option<String> {
    offset
        .checked_add(limit)
        .filter(|&end| end < total)
        .map(|end| end.to_string())
}
