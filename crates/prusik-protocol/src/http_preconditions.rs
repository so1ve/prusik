//! Generic HTTP conditional request and single byte-range precondition helpers
//! (RFC 9110 `If-Match`, `If-None-Match`, `If-Range`, and `Range: bytes=...`).

use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderMap, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

const RFC5987_ATTR_CHAR_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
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

const fn is_safe_ascii_filename_byte(b: u8) -> bool {
    matches!(b, 0x20..=0x7E) && b != b'"' && b != b'\\'
}

/// Formats an RFC 6266 / RFC 5987 `Content-Disposition: attachment` header
/// value guaranteed to be pure printable ASCII (`HeaderValue`-safe) for every
/// UTF-8 filename.
pub fn format_attachment_content_disposition(filename: &str) -> String {
    if !filename.is_empty() && filename.bytes().all(is_safe_ascii_filename_byte) {
        return format!("attachment; filename=\"{filename}\"");
    }

    let mut fallback = String::with_capacity(filename.len());
    for ch in filename.chars() {
        if ch.is_ascii() && is_safe_ascii_filename_byte(ch as u8) {
            fallback.push(ch);
        } else {
            fallback.push('_');
        }
    }

    if fallback.is_empty() || fallback.bytes().all(|b| b == b'_') {
        fallback = "download".to_owned();
    }

    let encoded = utf8_percent_encode(filename, RFC5987_ATTR_CHAR_ENCODE_SET);

    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// Half-open byte range (`start..end_exclusive`) parsed from a single HTTP
/// `Range: bytes=...` header.
pub type ByteRange = Range<u64>;

/// Error returned when a `Range` header cannot be satisfied for the stored
/// object length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    #[error("requested range is not satisfiable for object of {total_size} bytes")]
    Unsatisfiable { total_size: u64 },
}

fn is_strong_etag(tag: &str) -> bool {
    tag.len() >= 2
        && tag.starts_with('"')
        && tag.ends_with('"')
        && !tag[1..tag.len() - 1].contains('"')
}

fn split_entity_tags(value: &str) -> Vec<&str> {
    let mut tags = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;

    for (idx, b) in value.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                let part = value[start..idx].trim();
                if !part.is_empty() {
                    tags.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    let tail = value[start..].trim();
    if !tail.is_empty() {
        tags.push(tail);
    }

    tags
}

/// Evaluates RFC 9110 §13.1.1 strong `If-Match` preconditions against
/// `current_etag`.
///
/// Returns `false` when no `If-Match` header is present, when `*` is listed,
/// or when `current_etag` is strong and byte-equal to any strong entity-tag in
/// `If-Match`. Otherwise returns `true` (`412 Precondition Failed`).
pub fn if_match_fails(headers: &HeaderMap, current_etag: &str) -> bool {
    let mut values = headers.get_all(header::IF_MATCH).iter().peekable();
    if values.peek().is_none() {
        return false;
    }

    let current_is_strong = is_strong_etag(current_etag);

    for val in values {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for candidate in split_entity_tags(raw) {
            if candidate == "*" {
                return false;
            }
            if current_is_strong && is_strong_etag(candidate) && candidate == current_etag {
                return false;
            }
        }
    }

    true
}

/// Evaluates a single `If-None-Match` header value against a quoted strong
/// `etag` using weak comparison (`*`, exact quoted match, or `W/` weak tag).
pub fn etag_matches_value(if_none_match: &str, etag: &str) -> bool {
    split_entity_tags(if_none_match)
        .into_iter()
        .any(|candidate| {
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
        })
}

/// Evaluates all HTTP `If-None-Match` header values in `headers` against a
/// quoted strong `etag`.
pub fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| etag_matches_value(value, etag))
}

fn pinned_modified(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

/// Evaluates HTTP `If-Range` precondition (RFC 9110 §13.1.5).
///
/// Returns `true` when no `If-Range` header is present or when the precondition
/// matches strongly (exact strong ETag match or exact HTTP-date match). Weak
/// ETags never match `If-Range`.
pub fn if_range_allows(headers: &HeaderMap, etag: &str, last_modified_secs: Option<i64>) -> bool {
    let Some(value) = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return true;
    };

    if value.starts_with('"') || value.starts_with("W/") {
        value.starts_with('"') && value == etag
    } else if let Some(secs) = last_modified_secs {
        httpdate::parse_http_date(value).is_ok_and(|client| client == pinned_modified(secs))
    } else {
        false
    }
}

/// Parses a single HTTP `Range: bytes=...` byte range against `total_size`.
///
/// - Returns `Ok(Some(start..end_exclusive))` for a satisfiable single byte
///   range.
/// - Returns `Ok(None)` for non-`bytes` units or multi-range headers (serving
///   full `200 OK`).
/// - Returns `Err(RangeError::Unsatisfiable)` for invalid/out-of-bounds single
///   byte ranges (`416`).
pub fn parse_single_byte_range(
    header_val: &str,
    total_size: u64,
) -> Result<Option<ByteRange>, RangeError> {
    let trimmed = header_val.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Ok(None);
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ok(None);
    }

    let spec = spec.trim();
    if spec.contains(',') {
        // Multi-range requests fall back to serving the complete representation
        // per RFC 9110.
        return Ok(None);
    }

    let Some((start_str, end_str)) = spec.split_once('-') else {
        return Err(RangeError::Unsatisfiable { total_size });
    };

    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if total_size == 0 {
        return Err(RangeError::Unsatisfiable { total_size });
    }

    if start_str.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_str
            .parse()
            .map_err(|_| RangeError::Unsatisfiable { total_size })?;
        if suffix == 0 {
            return Err(RangeError::Unsatisfiable { total_size });
        }

        let start = total_size.saturating_sub(suffix);

        return Ok(Some(start..total_size));
    }

    let start: u64 = start_str
        .parse()
        .map_err(|_| RangeError::Unsatisfiable { total_size })?;
    if start >= total_size {
        return Err(RangeError::Unsatisfiable { total_size });
    }

    let end_exclusive = if end_str.is_empty() {
        // Open-ended range: bytes=N-
        total_size
    } else {
        let end_inclusive: u64 = end_str
            .parse()
            .map_err(|_| RangeError::Unsatisfiable { total_size })?;
        if end_inclusive < start {
            return Err(RangeError::Unsatisfiable { total_size });
        }
        end_inclusive.min(total_size - 1) + 1
    };

    Ok(Some(start..end_exclusive))
}

#[cfg(test)]
mod tests {
    use http::{HeaderName, HeaderValue};

    use super::*;

    fn hdrs(pairs: &[(HeaderName, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, val) in pairs {
            map.append(name.clone(), HeaderValue::from_str(val).unwrap());
        }

        map
    }

    #[test]
    fn etag_if_match_and_if_range_preconditions() {
        let etag = "\"abc123\"";
        for (val, tag, ok) in [
            (etag, etag, true),
            ("W/\"abc123\"", etag, true),
            ("*", etag, true),
            ("\"other\", W/\"abc123\"", etag, true),
            ("\"a,b\", \"c\"", "\"a,b\"", true),
            ("\"other\"", etag, false),
        ] {
            assert_eq!(etag_matches_value(val, tag), ok, "{val}");
        }

        assert!(!etag_matches(
            &hdrs(&[(header::IF_NONE_MATCH, "\"nope\"")]),
            etag
        ));
        assert!(etag_matches(
            &hdrs(&[
                (header::IF_NONE_MATCH, "\"nope\""),
                (header::IF_NONE_MATCH, "W/\"abc123\"")
            ]),
            etag
        ));

        assert!(!if_match_fails(&HeaderMap::new(), "\"abc\""));

        let wild = hdrs(&[(header::IF_MATCH, "*")]);
        assert!(!if_match_fails(&wild, "\"abc\"") && !if_match_fails(&wild, "W/\"abc\""));

        let list = hdrs(&[(header::IF_MATCH, "W/\"weak\", \"a,b\", \"c\"")]);
        for (tag, fails) in [
            ("\"a,b\"", false),
            ("\"c\"", false),
            ("\"weak\"", true),
            ("\"a\"", true),
            ("W/\"a,b\"", true),
        ] {
            assert_eq!(if_match_fails(&list, tag), fails, "{tag}");
        }

        let multi = hdrs(&[
            (header::IF_MATCH, "\"first\""),
            (header::IF_MATCH, "\"second\""),
        ]);
        assert!(!if_match_fails(&multi, "\"second\"") && if_match_fails(&multi, "\"third\""));
        assert!(if_match_fails(&hdrs(&[(header::IF_MATCH, "")]), "\"abc\""));

        let modified = 1_700_000_000i64;
        let date = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(modified as u64));

        for (val, m, ok) in [
            (None, Some(modified), true),
            (Some("\"strong\""), Some(modified), true),
            (Some("W/\"strong\""), Some(modified), false),
            (Some(date.as_str()), Some(modified), true),
            (Some(date.as_str()), Some(modified + 1), false),
            (Some(date.as_str()), None, false),
        ] {
            let h = match val {
                Some(v) => hdrs(&[(header::IF_RANGE, v)]),
                None => HeaderMap::new(),
            };
            assert_eq!(if_range_allows(&h, "\"strong\"", m), ok, "{val:?}/{m:?}");
        }
    }

    #[test]
    fn byte_range_and_content_disposition_rfc_rules() {
        for (raw, total, expected) in [
            ("bytes=0-3", 10, Ok(Some(0..4))),
            ("bytes=5-", 10, Ok(Some(5..10))),
            ("bytes=5-99", 10, Ok(Some(5..10))),
            ("bytes=-4", 10, Ok(Some(6..10))),
            ("bytes=-50", 10, Ok(Some(0..10))),
            ("bytes=0-1, 4-5", 10, Ok(None)),
            ("items=0-3", 10, Ok(None)),
            (
                "bytes=10-12",
                10,
                Err(RangeError::Unsatisfiable { total_size: 10 }),
            ),
            (
                "bytes=5-2",
                10,
                Err(RangeError::Unsatisfiable { total_size: 10 }),
            ),
            (
                "bytes=-0",
                10,
                Err(RangeError::Unsatisfiable { total_size: 10 }),
            ),
            (
                "bytes=0-0",
                0,
                Err(RangeError::Unsatisfiable { total_size: 0 }),
            ),
        ] {
            assert_eq!(parse_single_byte_range(raw, total), expected, "{raw}");
        }

        for (name, expected) in [
            ("readme.txt", "attachment; filename=\"readme.txt\""),
            (
                "my report (1).pdf",
                "attachment; filename=\"my report (1).pdf\"",
            ),
            (
                "说明.txt",
                "attachment; filename=\"__.txt\"; filename*=UTF-8''%E8%AF%B4%E6%98%8E.txt",
            ),
            (
                "中文",
                "attachment; filename=\"download\"; filename*=UTF-8''%E4%B8%AD%E6%96%87",
            ),
            (
                "a\"b\\c.txt",
                "attachment; filename=\"a_b_c.txt\"; filename*=UTF-8''a%22b%5Cc.txt",
            ),
            ("", "attachment; filename=\"download\"; filename*=UTF-8''"),
            (
                "a!#$&+-.^_`|~z\n",
                "attachment; filename=\"a!#$&+-.^_`|~z_\"; filename*=UTF-8''a!#$&+-.^_`|~z%0A",
            ),
        ] {
            assert_eq!(format_attachment_content_disposition(name), expected);
        }

        for sample in [
            "",
            "line1\r\nInjected: bad",
            "null\0byte",
            "\"\"\"\\\\\\",
            "🚀-release.zip",
        ] {
            assert!(HeaderValue::from_str(&format_attachment_content_disposition(sample)).is_ok());
        }
    }
}
