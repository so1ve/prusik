//! Generic HTTP conditional request and single byte-range precondition helpers
//! (RFC 9110 `If-Match`, `If-None-Match`, `If-Range`, and `Range: bytes=...`).

use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderMap, header};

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
    use http::HeaderValue;

    use super::*;

    #[test]
    fn etag_matching_handles_strong_weak_wildcard_and_lists() {
        let etag = "\"abc123\"";
        assert!(etag_matches_value(etag, etag));
        assert!(etag_matches_value("W/\"abc123\"", etag));
        assert!(etag_matches_value("*", etag));
        assert!(etag_matches_value("\"other\", W/\"abc123\"", etag));
        assert!(etag_matches_value("\"a,b\", \"c\"", "\"a,b\""));
        assert!(!etag_matches_value("\"other\"", etag));

        let mut headers = HeaderMap::new();
        headers.append(header::IF_NONE_MATCH, HeaderValue::from_static("\"nope\""));
        assert!(!etag_matches(&headers, etag));
        headers.append(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"abc123\""),
        );
        assert!(etag_matches(&headers, etag));
    }

    #[test]
    fn if_match_enforces_strong_comparison_wildcard_and_quoted_commas() {
        assert!(!if_match_fails(&HeaderMap::new(), "\"abc\""));

        let mut wildcard = HeaderMap::new();
        wildcard.insert(header::IF_MATCH, HeaderValue::from_static("*"));
        assert!(!if_match_fails(&wildcard, "\"abc\""));
        assert!(!if_match_fails(&wildcard, "W/\"abc\""));

        let mut list = HeaderMap::new();
        list.insert(
            header::IF_MATCH,
            HeaderValue::from_static("W/\"weak\", \"a,b\", \"c\""),
        );
        assert!(!if_match_fails(&list, "\"a,b\""));
        assert!(!if_match_fails(&list, "\"c\""));
        assert!(if_match_fails(&list, "\"weak\""));
        assert!(if_match_fails(&list, "\"a\""));
        assert!(if_match_fails(&list, "W/\"a,b\""));

        let mut multi = HeaderMap::new();
        multi.append(header::IF_MATCH, HeaderValue::from_static("\"first\""));
        multi.append(header::IF_MATCH, HeaderValue::from_static("\"second\""));
        assert!(!if_match_fails(&multi, "\"second\""));
        assert!(if_match_fails(&multi, "\"third\""));

        let mut empty = HeaderMap::new();
        empty.insert(header::IF_MATCH, HeaderValue::from_static(""));
        assert!(if_match_fails(&empty, "\"abc\""));
    }

    #[test]
    fn if_range_requires_strong_etag_or_exact_http_date() {
        let etag = "\"strong\"";
        let modified = 1_700_000_000i64;
        let date = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(modified as u64));

        assert!(if_range_allows(&HeaderMap::new(), etag, Some(modified)));

        let mut strong = HeaderMap::new();
        strong.insert(header::IF_RANGE, HeaderValue::from_static("\"strong\""));
        assert!(if_range_allows(&strong, etag, Some(modified)));

        let mut weak = HeaderMap::new();
        weak.insert(header::IF_RANGE, HeaderValue::from_static("W/\"strong\""));
        assert!(!if_range_allows(&weak, etag, Some(modified)));

        let mut matching_date = HeaderMap::new();
        matching_date.insert(header::IF_RANGE, HeaderValue::from_str(&date).unwrap());
        assert!(if_range_allows(&matching_date, etag, Some(modified)));
        assert!(!if_range_allows(&matching_date, etag, Some(modified + 1)));
        assert!(!if_range_allows(&matching_date, etag, None));
    }

    #[test]
    fn single_byte_range_parsing_covers_bounds_suffix_and_fallback() {
        assert_eq!(parse_single_byte_range("bytes=0-3", 10), Ok(Some(0..4)));
        assert_eq!(parse_single_byte_range("bytes=5-", 10), Ok(Some(5..10)));
        assert_eq!(parse_single_byte_range("bytes=5-99", 10), Ok(Some(5..10)));
        assert_eq!(parse_single_byte_range("bytes=-4", 10), Ok(Some(6..10)));
        assert_eq!(parse_single_byte_range("bytes=-50", 10), Ok(Some(0..10)));
        assert_eq!(parse_single_byte_range("bytes=0-1, 4-5", 10), Ok(None));
        assert_eq!(parse_single_byte_range("items=0-3", 10), Ok(None));

        assert_eq!(
            parse_single_byte_range("bytes=10-12", 10),
            Err(RangeError::Unsatisfiable { total_size: 10 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=5-2", 10),
            Err(RangeError::Unsatisfiable { total_size: 10 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=-0", 10),
            Err(RangeError::Unsatisfiable { total_size: 10 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=0-0", 0),
            Err(RangeError::Unsatisfiable { total_size: 0 })
        );
    }
}
