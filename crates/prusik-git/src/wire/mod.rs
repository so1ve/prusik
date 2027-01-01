//! Git Smart HTTP / wire protocol v0/v1/v2 advertisement, `upload-pack`, and
//! `receive-pack` codecs.

mod advertise;
mod receive_pack;
mod upload_v1;
mod upload_v2;

use std::io::Read;

pub use advertise::{advertise_receive_pack, advertise_upload_pack_v1, advertise_upload_pack_v2};
use flate2::read::GzDecoder;
pub use prusik_ports::SideBandMode;
use prusik_types::{ObjectFormat, Oid, PackLimitExceeded};
pub use receive_pack::{
    ReceiveCommand, ReceivePackRequest, RefClassification, RefStatus, format_receive_pack_report,
    parse_receive_pack_request,
};
pub use upload_v1::{
    MultiAckMode, V1UploadCaps, V1UploadPackRequest, format_v1_upload_pack_acks_only,
    format_v1_upload_pack_response,
};
pub use upload_v2::{
    BundleUriEntry, BundleUriRequest, FetchNegotiation, FetchRequest, LsRefsRequest,
    ObjectInfoRequest, V2FetchResponseOpts, format_bundle_uri_response, format_ls_refs_response,
    format_object_info_response, format_v2_error, format_v2_fetch_acks_only,
    format_v2_fetch_response,
};

use crate::error::GitError;
use crate::filter::FetchFilter;
use crate::pkt::{self, PktLine, SidebandChannel};

/// Default Git protocol agent identifier advertised by `prusik`.
pub const DEFAULT_AGENT: &str = "prusik/0.1";

/// Parsed `POST git-upload-pack` request (auto-detected v2 vs v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadPackRequest {
    V2LsRefs(LsRefsRequest),
    V2Fetch(FetchRequest),
    V2ObjectInfo(ObjectInfoRequest),
    V2BundleUri(BundleUriRequest),
    V1(V1UploadPackRequest),
}

/// Shallow deepen arguments shared by v1 and v2 fetch requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepenSpec {
    pub depth: Option<u32>,
    pub since: Option<i64>,
    pub not: Vec<String>,
    pub relative: bool,
}

impl DeepenSpec {
    pub fn is_empty(&self) -> bool {
        self.depth.is_none() && self.since.is_none() && self.not.is_empty()
    }
}

/// Packfile encoding preferences shared by protocol v1 and v2 `upload-pack`
/// requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackTransferOptions {
    pub ofs_delta: bool,
    pub thin_pack: bool,
    pub include_tag: bool,
}

impl PackTransferOptions {
    pub fn try_apply_token(&mut self, token: &str) -> bool {
        match token {
            "ofs-delta" => self.ofs_delta = true,
            "thin-pack" => self.thin_pack = true,
            "include-tag" => self.include_tag = true,
            _ => return false,
        }

        true
    }
}

/// Common fetch/negotiation arguments parsed identically in protocol v1 and
/// protocol v2 `upload-pack` requests.
#[derive(Default)]
pub struct CommonFetchArgs {
    pub haves: Vec<Oid>,
    pub done: bool,
    pub filter: FetchFilter,
    seen_filter: bool,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
}

impl CommonFetchArgs {
    pub fn try_parse_line(
        &mut self,
        line: &str,
        expected_format: ObjectFormat,
    ) -> Result<bool, GitError> {
        if let Some(hex) = line.strip_prefix("have ") {
            self.haves.push(parse_typed_oid(hex, expected_format)?);
        } else if line == "done" {
            self.done = true;
        } else if let Some(spec) = line.strip_prefix("filter ") {
            if self.seen_filter {
                return Err(GitError::Protocol(
                    "multiple filter arguments in upload-pack request".into(),
                ));
            }
            self.seen_filter = true;
            self.filter = FetchFilter::parse(spec)?;
        } else if let Some(hex) = line.strip_prefix("shallow ") {
            self.shallow.push(parse_typed_oid(hex, expected_format)?);
        } else if let Some(depth) = line.strip_prefix("deepen ") {
            let n: u32 = depth
                .parse()
                .map_err(|_| GitError::Protocol(format!("invalid deepen value: {depth}")))?;
            if n == 0 {
                return Err(GitError::Protocol("deepen depth must be positive".into()));
            }
            self.deepen.depth = Some(n);
        } else if line == "deepen-relative" {
            self.deepen.relative = true;
        } else if let Some(ts) = line.strip_prefix("deepen-since ") {
            let secs: i64 = ts
                .parse()
                .map_err(|_| GitError::Protocol(format!("invalid deepen-since value: {ts}")))?;
            self.deepen.since = Some(secs);
        } else if let Some(not_ref) = line.strip_prefix("deepen-not ") {
            self.deepen.not.push(not_ref.to_string());
        } else {
            return Ok(false);
        }

        Ok(true)
    }
}

/// Parses an incoming `POST git-upload-pack` request body (either protocol v2
/// or protocol v1).
pub fn parse_upload_pack_request(
    body: &[u8],
    expected_format: ObjectFormat,
) -> Result<UploadPackRequest, GitError> {
    let mut caps_section: Vec<&[u8]> = Vec::new();
    let mut args_section: Vec<&[u8]> = Vec::new();
    let mut seen_delim = false;

    for frame in pkt::parse_pkt_lines(body, Some(1)) {
        let (pkt, _) = frame?;
        match pkt {
            PktLine::Delim => seen_delim = true,
            PktLine::Data(payload) => {
                if seen_delim {
                    args_section.push(payload);
                } else {
                    caps_section.push(payload);
                }
            }
            PktLine::Flush | PktLine::ResponseEnd => {}
        }
    }

    if caps_section.iter().any(|l| l.starts_with(b"command=")) {
        return upload_v2::parse_v2_request(&caps_section, &args_section, expected_format);
    }

    upload_v1::parse_v1_upload_pack(body, expected_format).map(UploadPackRequest::V1)
}

/// Returns `true` if the `Git-Protocol` HTTP header requests Git wire protocol
/// v2.
///
/// Protocol tokens are colon-separated (e.g. `version=2` or
/// `foo=bar:version=2`).
pub fn is_protocol_v2(git_protocol_header: Option<&str>) -> bool {
    git_protocol_header.is_some_and(|hdr| hdr.split(':').any(|token| token.trim() == "version=2"))
}

/// Stream-decompresses a gzip HTTP request body enforcing an exact `max_bytes`
/// ceiling before buffering to defend against decompression bombs.
///
/// Returns [`GitError::LimitExceeded`] (`PackBytes`) when decompressed output
/// exceeds `max_bytes` and [`GitError::Protocol`] on malformed gzip input.
pub fn gunzip_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, GitError> {
    let mut out = Vec::new();
    GzDecoder::new(input)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|err| GitError::Protocol(format!("invalid gzip body: {err}")))?;

    if out.len() > max_bytes {
        return Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes {
            actual: out.len() as u64,
            limit: max_bytes as u64,
        }));
    }

    Ok(out)
}

pub fn parse_typed_oid(hex: &str, expected_format: ObjectFormat) -> Result<Oid, GitError> {
    let oid = Oid::from_hex(hex)
        .map_err(|_| GitError::Protocol(format!("malformed object id: {hex:?}")))?;
    if oid.format() != expected_format {
        return Err(GitError::UnsupportedObjectFormat {
            expected: expected_format,
            actual: oid.format(),
        });
    }

    Ok(oid)
}

pub fn parse_object_format_cap(
    val: &str,
    expected_format: ObjectFormat,
) -> Result<ObjectFormat, GitError> {
    let fmt = ObjectFormat::from_capability(val)
        .ok_or_else(|| GitError::Protocol(format!("unknown object-format capability: {val}")))?;
    if fmt != expected_format {
        return Err(GitError::UnsupportedObjectFormat {
            expected: expected_format,
            actual: fmt,
        });
    }

    Ok(fmt)
}

pub fn trim_lf_bytes(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

pub fn decode_utf8_line<'a>(raw: &'a [u8], label: &str) -> Result<&'a str, GitError> {
    std::str::from_utf8(trim_lf_bytes(raw))
        .map_err(|_| GitError::Protocol(format!("non-UTF-8 {label}")))
}

pub fn apply_sideband_cap(current: &mut SideBandMode, token: &str) -> bool {
    match token {
        "side-band" => {
            if *current == SideBandMode::None {
                *current = SideBandMode::Standard;
            }
            true
        }
        "side-band-64k" => {
            *current = SideBandMode::Large64k;
            true
        }
        _ => false,
    }
}

pub const fn sideband_max_chunk(mode: SideBandMode) -> Option<usize> {
    match mode {
        SideBandMode::None => None,
        SideBandMode::Standard => Some(pkt::MAX_STANDARD_SIDEBAND_DATA),
        SideBandMode::Large64k => Some(pkt::MAX_SIDEBAND_DATA),
    }
}

pub fn write_sideband_progress(out: &mut Vec<u8>, messages: &[String], max_chunk: usize) {
    for msg in messages {
        let line = format!("{}\n", sanitize_report_text(msg));
        pkt::write_band_chunks_capped(out, SidebandChannel::Progress, line.as_bytes(), max_chunk);
    }
}

pub fn sanitize_report_text(s: &str) -> String {
    s.replace(['\r', '\n', '\0'], " ")
}

pub fn sanitize_truncated(s: &str, max_bytes: usize) -> String {
    sanitize_report_text(pkt::truncate_utf8(s, max_bytes))
}
