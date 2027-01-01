use http::{HeaderValue, header};
use prusik_ports::{HttpClient, HttpRequest};
use prusik_types::{AccountDid, Handle};
use serde::Deserialize;
use url::Url;

use crate::AtprotoError;

/// Cloudflare DNS-over-HTTPS JSON endpoint used for `_atproto.<handle>` TXT
/// lookups across both native and `wasm32-unknown-unknown` runtimes.
pub const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

const DNS_RR_TYPE_TXT: u16 = 16;
const DNS_RCODE_NOERROR: u16 = 0;
const DNS_RCODE_SERVFAIL: u16 = 2;

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Status", default)]
    status: Option<u16>,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: u16,
    #[serde(default)]
    data: String,
}

/// Unquotes an RFC 1035 / DNS-JSON TXT `data` string (handling single quoted
/// strings, multi-chunk `"part1" "part2"` records, backslash escapes, and raw
/// unquoted values).
fn unquote_txt_record(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.starts_with('"') {
        return Some(trimmed.to_owned());
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch != '"' {
            return None;
        }

        chars.next();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let escaped = chars.next()?;
                    out.push(escaped);
                }
                other => out.push(other),
            }
        }

        if !closed {
            return None;
        }
    }

    Some(out)
}

/// Resolves an ATProto handle to its claimed DID via DNS-over-HTTPS TXT lookup
/// of `_atproto.<handle>` (`application/dns-json`).
///
/// Returns `Ok(Some(did))` only when TXT answers contain a single unambiguous
/// valid `did=<AccountDid>` entry per the ATProto Handle Resolution spec, and
/// `Ok(None)` when no valid single `did=` TXT answer is present.
pub async fn resolve_handle_dns_txt(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<Option<AccountDid>, AtprotoError> {
    let mut url = Url::parse(DOH_ENDPOINT)
        .map_err(|_| AtprotoError::Resolution(format!("handle {handle} could not be resolved")))?;
    url.query_pairs_mut()
        .append_pair("name", &format!("_atproto.{}", handle.as_str()))
        .append_pair("type", "TXT");

    let mut req = HttpRequest::get(url);
    req.headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/dns-json"),
    );

    let resp = http.execute(req).await?;
    if !resp.status.is_success() {
        let code = resp.status.as_u16();
        return if code == 429 || (500..600).contains(&code) {
            Err(AtprotoError::HttpStatus { status: code })
        } else {
            Ok(None)
        };
    }

    let Ok(parsed) = serde_json::from_slice::<DohResponse>(&resp.body) else {
        return Ok(None);
    };
    if let Some(rcode) = parsed.status
        && rcode != DNS_RCODE_NOERROR
    {
        return if rcode == DNS_RCODE_SERVFAIL {
            Err(AtprotoError::HttpStatus { status: 503 })
        } else {
            Ok(None)
        };
    }

    let mut found: Option<AccountDid> = None;
    for ans in parsed.answer {
        if ans.rr_type != DNS_RR_TYPE_TXT {
            continue;
        }

        let Some(txt) = unquote_txt_record(&ans.data) else {
            continue;
        };
        let Some(value) = txt.trim().strip_prefix("did=").map(str::trim) else {
            continue;
        };
        let Ok(did) = AccountDid::new(value) else {
            return Ok(None);
        };

        match &found {
            Some(existing) if existing != &did => return Ok(None),
            Some(_) => {}
            None => found = Some(did),
        }
    }

    Ok(found)
}

/// Resolves an ATProto handle to its claimed DID via `https://<handle>/.well-known/atproto-did`.
pub async fn resolve_handle_well_known(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<AccountDid, AtprotoError> {
    let unresolvable =
        || AtprotoError::Resolution(format!("handle {handle} could not be resolved"));
    let url = Url::parse(&format!(
        "https://{}/.well-known/atproto-did",
        handle.as_str()
    ))
    .map_err(|_| unresolvable())?;
    let resp = http.execute(HttpRequest::get(url)).await?;

    if !resp.status.is_success() {
        let code = resp.status.as_u16();
        return if code == 429 || (500..600).contains(&code) {
            Err(AtprotoError::HttpStatus { status: code })
        } else {
            Err(unresolvable())
        };
    }

    let text = std::str::from_utf8(&resp.body)
        .map_err(|_| unresolvable())?
        .trim();

    AccountDid::new(text).map_err(|_| unresolvable())
}

pub async fn resolve_handle_did(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<AccountDid, AtprotoError> {
    match resolve_handle_dns_txt(http, handle).await {
        Ok(Some(did)) => Ok(did),
        Ok(None) => resolve_handle_well_known(http, handle).await,
        Err(dns_err) => match resolve_handle_well_known(http, handle).await {
            Ok(did) => Ok(did),
            Err(_) if dns_err.is_transient() => Err(dns_err),
            Err(wk_err) => Err(wk_err),
        },
    }
}
