use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use prusik_types::{Oid, RepoDid, lowercase_hex};
use sha2::{Digest, Sha256};

use crate::error::ReadsError;
use crate::wire::ArchiveFormat;

/// RFC 5987 `attr-char` percent-encoding set (encodes everything except ASCII
/// alphanumerics and `!#$&+-.^_`|~`).
const RFC5987_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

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
fn quoted_etag(digest: &[u8]) -> String {
    format!("\"{}\"", lowercase_hex(digest))
}

/// Computes a quoted SHA-256 ETag over arbitrary bytes.
pub fn content_etag(bytes: &[u8]) -> String {
    quoted_etag(&Sha256::digest(bytes))
}

fn sanitize_filename(name: &str) -> String {
    name.replace(
        |c: char| c.is_ascii_control() || matches!(c, '"' | '\'' | '/' | '\\'),
        "-",
    )
}

/// RFC 5987 percent-encoding for non-ASCII `Content-Disposition` `filename*`.
fn rfc5987_encode(name: &str) -> String {
    utf8_percent_encode(name, RFC5987_SET).to_string()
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

pub fn clamp_limit(limit: Option<usize>, default: usize, max: usize) -> usize {
    match limit {
        None => default,
        Some(value) => value.clamp(1, max),
    }
}

pub fn parse_offset_cursor(cursor: Option<&str>) -> Result<usize, ReadsError> {
    match cursor {
        None | Some("") => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ReadsError::InvalidRequest("cursor must be an integer".to_string())),
    }
}

pub fn next_offset_cursor(offset: usize, limit: usize, total: usize) -> Option<String> {
    offset
        .checked_add(limit)
        .filter(|&end| end < total)
        .map(|end| end.to_string())
}
