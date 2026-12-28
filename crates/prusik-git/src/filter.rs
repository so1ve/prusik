use std::fmt::Write;

use crate::error::GitError;

const MAX_COMBINE_DEPTH: usize = 8;
const MAX_COMBINE_SUBSPECS: usize = 64;

/// Partial-clone object filter specification for `git-upload-pack`
/// (`--filter=...`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FetchFilter {
    /// No filter; send all reachable objects.
    #[default]
    None,
    /// `blob:none` — omit all blobs.
    BlobNone,
    /// `tree:0` — omit all trees and blobs (commits and tags only).
    TreeZero,
    /// `tree:<depth>` — omit trees and blobs at depth `>= depth` (commit root
    /// tree is depth 0).
    TreeDepth(u32),
    /// `blob:limit=<N>` — omit blobs with uncompressed size `>= N` bytes.
    BlobLimit(u64),
    /// `combine:<spec>+<spec>` — intersection of multiple filters.
    Combine(Vec<Self>),
}

/// Normalized intersection of one or more [`FetchFilter`] rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NormalizedFilter {
    /// `None` = allow all blobs; `Some(0)` = omit all blobs; `Some(n)` = keep
    /// blobs `< n` bytes.
    pub blob_limit: Option<u64>,
    /// `None` = unlimited tree depth; `Some(0)` = omit root tree and everything
    /// under it; `Some(d)` = keep trees with remaining budget `> 0` (root tree
    /// starts at budget `d`).
    pub tree_depth: Option<u32>,
}

impl NormalizedFilter {
    pub const NONE: Self = Self {
        blob_limit: None,
        tree_depth: None,
    };

    pub const fn is_none(self) -> bool {
        self.blob_limit.is_none() && self.tree_depth.is_none()
    }

    pub const fn excludes_all_blobs(self) -> bool {
        matches!(self.blob_limit, Some(0))
    }

    pub const fn excludes_all_trees(self) -> bool {
        matches!(self.tree_depth, Some(0))
    }

    pub const fn allows_blob(self, uncompressed_len: u64) -> bool {
        match self.blob_limit {
            None => true,
            Some(limit) => uncompressed_len < limit,
        }
    }

    pub const fn intersect(self, other: Self) -> Self {
        let blob_limit = match (self.blob_limit, other.blob_limit) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(if a <= b { a } else { b }),
        };
        let tree_depth = match (self.tree_depth, other.tree_depth) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(if a <= b { a } else { b }),
        };
        Self {
            blob_limit,
            tree_depth,
        }
    }
}

impl FetchFilter {
    /// Parses a Git filter spec (`blob:none`, `tree:<N>`,
    /// `blob:limit=<N[kKmMgG]>`, `combine:...`).
    pub fn parse(spec: &str) -> Result<Self, GitError> {
        parse_with_depth(spec, MAX_COMBINE_DEPTH)
    }

    /// Evaluates this filter (including any `Combine` tree) into its canonical
    /// [`NormalizedFilter`].
    pub fn normalize(&self) -> NormalizedFilter {
        match self {
            Self::None => NormalizedFilter::NONE,
            Self::BlobNone => NormalizedFilter {
                blob_limit: Some(0),
                tree_depth: None,
            },
            Self::TreeZero => NormalizedFilter {
                blob_limit: None,
                tree_depth: Some(0),
            },
            Self::TreeDepth(depth) => NormalizedFilter {
                blob_limit: None,
                tree_depth: Some(*depth),
            },
            Self::BlobLimit(limit) => NormalizedFilter {
                blob_limit: Some(*limit),
                tree_depth: None,
            },
            Self::Combine(parts) => parts.iter().fold(NormalizedFilter::NONE, |acc, part| {
                acc.intersect(part.normalize())
            }),
        }
    }

    pub fn is_none(&self) -> bool {
        self.normalize().is_none()
    }

    /// Encodes this filter as a Git wire filter spec string, or `None` for
    /// [`FetchFilter::None`].
    pub fn to_wire_string(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::BlobNone => Some("blob:none".to_string()),
            Self::TreeZero => Some("tree:0".to_string()),
            Self::TreeDepth(d) => Some(format!("tree:{d}")),
            Self::BlobLimit(n) => Some(format!("blob:limit={n}")),
            Self::Combine(parts) => {
                let encoded: Vec<String> = parts
                    .iter()
                    .filter_map(|p| p.to_wire_string().map(|s| percent_encode_subspec(&s)))
                    .collect();
                if encoded.is_empty() {
                    None
                } else {
                    Some(format!("combine:{}", encoded.join("+")))
                }
            }
        }
    }
}

fn parse_with_depth(spec: &str, depth_budget: usize) -> Result<FetchFilter, GitError> {
    if spec == "blob:none" {
        return Ok(FetchFilter::BlobNone);
    }
    if let Some(rest) = spec.strip_prefix("blob:limit=") {
        let limit = parse_size(rest)
            .ok_or_else(|| GitError::Protocol(format!("invalid blob:limit filter: {spec}")))?;
        return Ok(FetchFilter::BlobLimit(limit));
    }
    if let Some(rest) = spec.strip_prefix("tree:") {
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return Err(GitError::Protocol(format!("invalid tree filter: {spec}")));
        }
        let depth: u32 = rest
            .parse()
            .map_err(|_| GitError::Protocol(format!("invalid tree filter depth: {spec}")))?;
        return Ok(if depth == 0 {
            FetchFilter::TreeZero
        } else {
            FetchFilter::TreeDepth(depth)
        });
    }
    if let Some(rest) = spec.strip_prefix("combine:") {
        if depth_budget == 0 {
            return Err(GitError::Protocol(format!(
                "combine filter nesting exceeds {MAX_COMBINE_DEPTH} levels"
            )));
        }
        if rest.is_empty() {
            return Err(GitError::Protocol("empty combine filter".into()));
        }
        let raw_parts: Vec<&str> = rest.split('+').collect();
        if raw_parts.len() > MAX_COMBINE_SUBSPECS {
            return Err(GitError::Protocol(format!(
                "combine filter exceeds {MAX_COMBINE_SUBSPECS} subspecs"
            )));
        }
        let mut parsed = Vec::with_capacity(raw_parts.len());
        for part in raw_parts {
            if part.is_empty() {
                return Err(GitError::Protocol(format!(
                    "empty subspec in combine filter: {spec}"
                )));
            }
            let decoded = percent_decode(part)?;
            parsed.push(parse_with_depth(&decoded, depth_budget - 1)?);
        }
        return Ok(FetchFilter::Combine(parsed));
    }
    Err(GitError::Protocol(format!(
        "unsupported filter specification: {spec}"
    )))
}

fn parse_size(text: &str) -> Option<u64> {
    let (digits, multiplier) = match text.as_bytes().last() {
        Some(b'k' | b'K') => (&text[..text.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&text[..text.len() - 1], 1024u64 * 1024),
        Some(b'g' | b'G') => (&text[..text.len() - 1], 1024u64 * 1024 * 1024),
        _ => (text, 1u64),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(multiplier)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Result<String, GitError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(GitError::Protocol(format!(
                    "truncated percent escape in filter: {input}"
                )));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                GitError::Protocol(format!("malformed percent escape in filter: {input}"))
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                GitError::Protocol(format!("malformed percent escape in filter: {input}"))
            })?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(GitError::Protocol(
                    "NUL byte forbidden in filter specification".into(),
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| GitError::Protocol(format!("non-UTF-8 filter after percent-decode: {input}")))
}

fn percent_encode_subspec(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte == b'%' || byte == b'+' {
            let _ = write!(out, "%{byte:02x}");
        } else {
            out.push(byte as char);
        }
    }
    out
}
