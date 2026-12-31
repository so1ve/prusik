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
const BINARY_SNIFF_BYTES: usize = 8000;

/// Git author/committer/tagger identity with original timezone offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub email: String,
    pub time: UnixSeconds,
    pub offset_seconds: i32,
}

/// Raw embedded cryptographic signature extracted from a Git commit or
/// annotated tag alongside the exact byte-for-byte signed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawGitSignature {
    pub armor: String,
    pub signed_payload: Vec<u8>,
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
    pub raw_signature: Option<RawGitSignature>,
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

impl Tree {
    pub fn find_entry(&self, name: &str) -> Option<&TreeEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }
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
    pub target: Oid,
    pub target_kind: ObjectKind,
    pub tagger: Option<Identity>,
    pub message: String,
    pub raw_signature: Option<RawGitSignature>,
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

fn map_gix_kind(kind: gix_object::Kind) -> ObjectKind {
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

fn parse_identity(signature: SignatureRef<'_>) -> Result<Identity, ReadsError> {
    let signature = signature.trim();
    let time = signature.time().map_err(decode_err)?;

    Ok(Identity {
        name: signature.name.to_str_lossy().into_owned(),
        email: signature.email.to_str_lossy().into_owned(),
        time: UnixSeconds::new(time.seconds),
        offset_seconds: time.offset,
    })
}

/// Extracts a `gpgsig` or `gpgsig-sha256` commit signature header and builds
/// the exact byte-for-byte signed payload (original raw commit with the
/// signature header and its continuation lines removed).
pub fn extract_commit_signature(raw: &[u8]) -> Option<RawGitSignature> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel + 1,
            None => raw.len(),
        };
        let line = &raw[pos..line_end];
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        if trimmed.is_empty() {
            // Reached end of commit headers.
            break;
        }

        let first_value = trimmed
            .strip_prefix(b"gpgsig ")
            .or_else(|| trimmed.strip_prefix(b"gpgsig-sha256 "));
        if let Some(first) = first_value {
            let sig_start = pos;
            let mut armor_bytes = Vec::new();
            armor_bytes.extend_from_slice(first);

            let mut scan = line_end;
            while scan < raw.len() && raw[scan] == b' ' {
                let cont_end = match raw[scan..].iter().position(|&b| b == b'\n') {
                    Some(rel) => scan + rel + 1,
                    None => raw.len(),
                };
                armor_bytes.push(b'\n');
                let cont = &raw[scan + 1..cont_end];
                armor_bytes.extend_from_slice(cont.strip_suffix(b"\n").unwrap_or(cont));
                scan = cont_end;
            }
            let sig_end = scan;

            let mut signed_payload = Vec::with_capacity(raw.len() - (sig_end - sig_start));
            signed_payload.extend_from_slice(&raw[..sig_start]);
            signed_payload.extend_from_slice(&raw[sig_end..]);

            return Some(RawGitSignature {
                armor: String::from_utf8_lossy(&armor_bytes).into_owned(),
                signed_payload,
            });
        }

        pos = line_end;
    }

    None
}

/// Extracts an appended SSH or PGP signature block from a raw Git annotated
/// tag object, returning the raw signature + signed payload and the message
/// text with the signature block stripped.
pub fn extract_tag_signature(raw: &[u8]) -> Option<(RawGitSignature, String)> {
    const SSH_BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----";
    const SSH_END: &[u8] = b"-----END SSH SIGNATURE-----";
    const PGP_BEGIN: &[u8] = b"-----BEGIN PGP SIGNATURE-----";
    const PGP_END: &[u8] = b"-----END PGP SIGNATURE-----";

    let body_start = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|idx| idx + 2)?;
    let trimmed_end = raw
        .iter()
        .rposition(|&b| !matches!(b, b'\n' | b'\r' | b' ' | b'\t'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let trimmed_raw = &raw[..trimmed_end];
    let begin_marker = if trimmed_raw.ends_with(SSH_END) {
        SSH_BEGIN
    } else if trimmed_raw.ends_with(PGP_END) {
        PGP_BEGIN
    } else {
        return None;
    };

    // Pick the last matching signature header on a line boundary inside the tag
    // body (mirrors Git's `parse_signature` behavior).
    let mut last_match: Option<usize> = None;
    let mut pos = body_start;
    while pos < raw.len() {
        let rest = &raw[pos..];
        if rest.starts_with(begin_marker)
            && matches!(rest.get(begin_marker.len()).copied(), Some(b'\n' | b'\r'))
        {
            last_match = Some(pos);
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(rel) => pos += rel + 1,
            None => break,
        }
    }

    let sig_pos = last_match?;
    let signed_payload = raw[..sig_pos].to_vec();
    let armor = String::from_utf8_lossy(&raw[sig_pos..]).into_owned();
    let clean_message = String::from_utf8_lossy(&raw[body_start..sig_pos]).into_owned();
    Some((
        RawGitSignature {
            armor,
            signed_payload,
        },
        clean_message,
    ))
}

/// Parses raw Git commit object bytes using the hash format implied by `id`.
pub fn parse_commit(id: Oid, data: &[u8]) -> Result<Commit, ReadsError> {
    let kind = id.format().kind();
    let decoded = gix_object::CommitRef::from_bytes(data, kind).map_err(decode_err)?;
    let tree = Oid::from(decoded.tree());
    let parents: Vec<Oid> = decoded.parents().map(Oid::from).collect();
    let author = parse_identity(decoded.author().map_err(decode_err)?)?;
    let committer = parse_identity(decoded.committer().map_err(decode_err)?)?;
    let raw_signature = extract_commit_signature(data);

    Ok(Commit {
        id,
        tree,
        parents,
        author,
        committer,
        message: decoded.message.to_str_lossy().into_owned(),
        raw_signature,
    })
}

/// Parses raw Git tree object bytes using the hash format implied by `id`.
pub fn parse_tree(id: Oid, data: &[u8]) -> Result<Tree, ReadsError> {
    let decoded = gix_object::TreeRef::from_bytes(data, id.format().kind()).map_err(decode_err)?;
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

/// Parses raw Git annotated tag object bytes using `format`.
pub fn parse_tag(format: ObjectFormat, data: &[u8]) -> Result<ParsedTag, ReadsError> {
    let decoded = gix_object::TagRef::from_bytes(data, format.kind()).map_err(decode_err)?;
    let tagger = decoded
        .tagger()
        .map_err(decode_err)?
        .map(parse_identity)
        .transpose()?;
    let (raw_signature, message) = match extract_tag_signature(data) {
        Some((sig, clean_msg)) => (Some(sig), clean_msg),
        None => (None, decoded.message.to_str_lossy().into_owned()),
    };

    Ok(ParsedTag {
        target: Oid::from(decoded.target()),
        target_kind: map_gix_kind(decoded.target_kind),
        tagger,
        message,
        raw_signature,
    })
}

fn strip_config_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
        } else {
            match ch {
                '#' | ';' if !quoted => return &line[..idx],
                '"' => quoted = !quoted,
                '\\' => escaped = true,
                _ => {}
            }
        }
    }

    line
}

fn unquote_config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for ch in raw.trim().chars() {
        if escaped {
            out.push(match ch {
                'n' => '\n',
                't' => '\t',
                'b' => '\u{0008}',
                other => other,
            });
            escaped = false;
        } else {
            match ch {
                '\\' => escaped = true,
                '"' => {}
                other => out.push(other),
            }
        }
    }

    out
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
        let line = strip_config_comment(raw_line).trim();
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
