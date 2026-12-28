use std::ops::ControlFlow;

use gix_actor::SignatureRef;
use gix_object::bstr::ByteSlice;
use prusik_types::{BranchName, ObjectFormat, ObjectKind, Oid, RepoPath, UnixSeconds};

use crate::error::ReadsError;

/// Maximum tree nesting depth accepted during traversal.
pub const MAX_TREE_DEPTH: usize = 1024;
/// Maximum annotated tag dereference chain length.
pub const MAX_TAG_DEPTH: usize = 32;
/// Number of leading bytes inspected for NUL to detect binary content (matches
/// Git).
pub const BINARY_SNIFF_BYTES: usize = 8000;

/// Git author/committer/tagger identity with original timezone offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub email: String,
    pub time: UnixSeconds,
    pub offset_seconds: i32,
}

/// Parsed Git commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub id: Oid,
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub author: Identity,
    pub committer: Identity,
    pub message: String,
    pub pgp_signature: Option<String>,
    pub merge_tag: Option<String>,
    pub extra_headers: Vec<(String, Vec<u8>)>,
}

/// Mode / entry type stored in a Git tree object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Tree,
    Blob,
    BlobExecutable,
    Link,
    Commit,
}

impl EntryKind {
    /// Tangled 1.0 7-digit octal mode string matching `knot2` (`0040000`,
    /// `0100644`, etc.).
    pub const fn mode_octal(self) -> &'static str {
        match self {
            Self::Tree => "0040000",
            Self::Blob => "0100644",
            Self::BlobExecutable => "0100755",
            Self::Link => "0120000",
            Self::Commit => "0160000",
        }
    }

    pub const fn is_file(self) -> bool {
        matches!(self, Self::Blob | Self::BlobExecutable)
    }

    pub const fn is_blob_or_link(self) -> bool {
        matches!(self, Self::Blob | Self::BlobExecutable | Self::Link)
    }

    pub const fn is_tree(self) -> bool {
        matches!(self, Self::Tree)
    }

    pub const fn is_submodule(self) -> bool {
        matches!(self, Self::Commit)
    }
}

impl From<gix_object::tree::EntryKind> for EntryKind {
    fn from(kind: gix_object::tree::EntryKind) -> Self {
        use gix_object::tree::EntryKind as Source;
        match kind {
            Source::Tree => Self::Tree,
            Source::Blob => Self::Blob,
            Source::BlobExecutable => Self::BlobExecutable,
            Source::Link => Self::Link,
            Source::Commit => Self::Commit,
        }
    }
}

/// Single entry inside a Git tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub name: String,
    pub oid: Oid,
    pub kind: EntryKind,
}

/// Parsed Git tree object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub entries: Vec<TreeEntry>,
}

/// Entry resolved by walking a path inside a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathEntry {
    pub oid: Oid,
    pub kind: EntryKind,
}

/// Parsed Git annotated tag object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTag {
    pub id: Oid,
    pub name: String,
    pub target: Oid,
    pub target_kind: ObjectKind,
    pub tagger: Option<Identity>,
    pub message: String,
    pub pgp_signature: Option<String>,
}

/// Result of peeling an object (following zero or more annotated tags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peeled {
    Commit(Oid),
    Tree(Oid),
    Blob(Oid),
}

impl Peeled {
    pub const fn oid(self) -> Oid {
        match self {
            Self::Commit(oid) | Self::Tree(oid) | Self::Blob(oid) => oid,
        }
    }

    pub const fn kind(self) -> ObjectKind {
        match self {
            Self::Commit(_) => ObjectKind::Commit,
            Self::Tree(_) => ObjectKind::Tree,
            Self::Blob(_) => ObjectKind::Blob,
        }
    }
}

/// Submodule entry parsed from `.gitmodules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submodule {
    pub name: String,
    pub path: RepoPath,
    pub url: String,
    pub branch: Option<BranchName>,
}

/// Returns `true` if `content` contains a NUL byte within the first 8000 bytes
/// (Git's heuristic).
pub fn is_binary(content: &[u8]) -> bool {
    content[..content.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

pub fn map_gix_kind(kind: gix_object::Kind) -> ObjectKind {
    match kind {
        gix_object::Kind::Commit => ObjectKind::Commit,
        gix_object::Kind::Tree => ObjectKind::Tree,
        gix_object::Kind::Blob => ObjectKind::Blob,
        gix_object::Kind::Tag => ObjectKind::Tag,
    }
}

fn decode_err(error: impl std::fmt::Display) -> ReadsError {
    ReadsError::Decode(error.to_string())
}

pub fn parse_identity(signature: SignatureRef<'_>) -> Result<Identity, ReadsError> {
    let signature = signature.trim();
    let time = signature.time().map_err(decode_err)?;
    Ok(Identity {
        name: signature.name.to_str_lossy().into_owned(),
        email: signature.email.to_str_lossy().into_owned(),
        time: UnixSeconds::new(time.seconds),
        offset_seconds: time.offset,
    })
}

fn parse_hex_oid(raw: &gix_object::bstr::BStr) -> Result<Oid, ReadsError> {
    gix_hash::ObjectId::from_hex(raw)
        .map(Oid::from)
        .map_err(decode_err)
}

/// Parses raw Git commit object bytes using the hash format implied by `id`.
pub fn parse_commit(id: Oid, data: &[u8]) -> Result<Commit, ReadsError> {
    let kind = id.format().kind();
    let decoded = gix_object::CommitRef::from_bytes(data, kind).map_err(decode_err)?;
    let tree = parse_hex_oid(decoded.tree)?;
    let parents = decoded
        .parents
        .iter()
        .map(|raw| parse_hex_oid(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let author = parse_identity(decoded.author().map_err(decode_err)?)?;
    let committer = parse_identity(decoded.committer().map_err(decode_err)?)?;
    let mut pgp_signature = None;
    let mut merge_tag = None;
    let mut extra_headers = Vec::new();
    for (name, value) in &decoded.extra_headers {
        match name.as_bytes() {
            b"gpgsig" => pgp_signature = Some(value.to_str_lossy().into_owned()),
            b"mergetag" => merge_tag = Some(value.to_str_lossy().into_owned()),
            other => {
                extra_headers.push((String::from_utf8_lossy(other).into_owned(), value.to_vec()));
            }
        }
    }
    Ok(Commit {
        id,
        tree,
        parents,
        author,
        committer,
        message: decoded.message.to_str_lossy().into_owned(),
        pgp_signature,
        merge_tag,
        extra_headers,
    })
}

/// Parses raw Git tree object bytes using the hash format implied by `id`.
pub fn parse_tree(id: Oid, data: &[u8]) -> Result<Tree, ReadsError> {
    parse_tree_with_format(id.format(), data)
}

/// Parses raw Git tree object bytes using an explicit [`ObjectFormat`].
pub fn parse_tree_with_format(format: ObjectFormat, data: &[u8]) -> Result<Tree, ReadsError> {
    let decoded = gix_object::TreeRef::from_bytes(data, format.kind()).map_err(decode_err)?;
    let entries = decoded
        .entries
        .iter()
        .map(|entry| TreeEntry {
            name: entry.filename.to_str_lossy().into_owned(),
            oid: Oid::from(entry.oid.to_owned()),
            kind: entry.mode.kind().into(),
        })
        .collect();
    Ok(Tree { entries })
}

/// Parses raw Git annotated tag object bytes using the hash format implied by
/// `id`.
pub fn parse_tag(id: Oid, data: &[u8]) -> Result<ParsedTag, ReadsError> {
    let decoded = gix_object::TagRef::from_bytes(data, id.format().kind()).map_err(decode_err)?;
    let tagger = decoded
        .tagger()
        .map_err(decode_err)?
        .map(parse_identity)
        .transpose()?;
    let pgp_signature = decoded
        .signature()
        .map(|sig| sig.data.to_str_lossy().into_owned());
    Ok(ParsedTag {
        id,
        name: decoded.name.to_str_lossy().into_owned(),
        target: Oid::from(decoded.target()),
        target_kind: map_gix_kind(decoded.target_kind),
        tagger,
        message: decoded.message.to_str_lossy().into_owned(),
        pgp_signature,
    })
}

fn strip_config_comment(line: &str) -> String {
    let flow = line.chars().try_fold(
        (String::new(), false, false),
        |(mut out, quoted, escaped), ch| match (escaped, quoted, ch) {
            (false, false, '#' | ';') => ControlFlow::Break(out),
            (false, _, '"') => {
                out.push(ch);
                ControlFlow::Continue((out, !quoted, false))
            }
            (false, _, '\\') => {
                out.push(ch);
                ControlFlow::Continue((out, quoted, true))
            }
            _ => {
                out.push(ch);
                ControlFlow::Continue((out, quoted, false))
            }
        },
    );
    match flow {
        ControlFlow::Continue((out, ..)) | ControlFlow::Break(out) => out,
    }
}

fn unquote_config_value(raw: &str) -> String {
    raw.trim()
        .chars()
        .fold((String::new(), false), |(mut out, escaped), ch| {
            match (escaped, ch) {
                (true, 'n') => {
                    out.push('\n');
                    (out, false)
                }
                (true, 't') => {
                    out.push('\t');
                    (out, false)
                }
                (true, 'b') => {
                    out.push('\u{0008}');
                    (out, false)
                }
                (false, '\\') => (out, true),
                (false, '"') => (out, false),
                (_, other) => {
                    out.push(other);
                    (out, false)
                }
            }
        })
        .0
}

/// Parses `.gitmodules` INI content into structured submodule entries.
pub fn parse_gitmodules(content: &str) -> Vec<Submodule> {
    struct Partial {
        name: String,
        path: Option<String>,
        url: Option<String>,
        branch: Option<String>,
    }

    let finish = |partial: Partial| -> Option<Submodule> {
        let path = partial.path.and_then(|raw| RepoPath::new(raw).ok())?;
        let url = partial.url?;
        let branch = partial.branch.and_then(|raw| BranchName::new(raw).ok());
        Some(Submodule {
            name: partial.name,
            path,
            url,
            branch,
        })
    };

    let mut sections = Vec::new();
    let mut current: Option<Partial> = None;

    for raw_line in content.lines() {
        let stripped = strip_config_comment(raw_line);
        let line = stripped.trim();
        if let Some(rest) = line.strip_prefix("[submodule \"")
            && let Some(name) = rest.strip_suffix("\"]")
        {
            if let Some(prev) = current.take().and_then(finish) {
                sections.push(prev);
            }
            current = Some(Partial {
                name: name.to_string(),
                path: None,
                url: None,
                branch: None,
            });
            continue;
        }
        if line.starts_with('[') {
            if let Some(prev) = current.take().and_then(finish) {
                sections.push(prev);
            }
            continue;
        }
        if let Some(partial) = current.as_mut()
            && let Some((key, value)) = line.split_once('=')
        {
            let value = unquote_config_value(value);
            match key.trim() {
                "path" => partial.path = Some(value),
                "url" => partial.url = Some(value),
                "branch" => partial.branch = Some(value),
                _ => {}
            }
        }
    }

    if let Some(last) = current.and_then(finish) {
        sections.push(last);
    }
    sections
}
