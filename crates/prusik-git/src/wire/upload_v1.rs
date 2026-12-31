use prusik_ports::SideBandMode;
use prusik_types::{ObjectFormat, Oid};

use super::{
    CommonFetchArgs, DeepenSpec, PackTransferOptions, apply_sideband_cap, decode_utf8_line,
    parse_object_format_cap, parse_typed_oid, sideband_max_chunk,
};
use crate::error::GitError;
use crate::filter::FetchFilter;
use crate::pkt::{self, PktLine, SidebandChannel};

/// Negotiated `multi_ack` capability mode in a protocol v1 `upload-pack`
/// request.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MultiAckMode {
    #[default]
    None,
    Detailed,
}

/// Negotiated capabilities from a protocol v1 `upload-pack` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V1UploadCaps {
    pub multi_ack: MultiAckMode,
    pub side_band: SideBandMode,
    pub pack_options: PackTransferOptions,
    pub no_done: bool,
    pub no_progress: bool,
    pub object_format: Option<ObjectFormat>,
}

impl V1UploadCaps {
    pub const fn uses_sideband(&self) -> bool {
        !matches!(self.side_band, SideBandMode::None)
    }
}

/// Parsed protocol v0/v1 `upload-pack` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V1UploadPackRequest {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub done: bool,
    pub caps: V1UploadCaps,
    pub filter: FetchFilter,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
}

pub fn parse_v1_upload_pack(
    body: &[u8],
    expected_format: ObjectFormat,
) -> Result<V1UploadPackRequest, GitError> {
    let mut wants = Vec::new();
    let mut caps = V1UploadCaps::default();
    let mut seen_first_want = false;
    let mut common = CommonFetchArgs::default();

    for frame in pkt::parse_pkt_lines(body, None) {
        let (pkt, _) = frame?;
        let PktLine::Data(raw) = pkt else {
            continue;
        };
        let line = decode_utf8_line(raw, "protocol v1 upload-pack line")?;
        if let Some(rest) = line.strip_prefix("want ") {
            if !seen_first_want {
                seen_first_want = true;
                let mut tokens = rest.split_whitespace();
                let oid_hex = tokens
                    .next()
                    .ok_or_else(|| GitError::Protocol("empty want line".into()))?;
                wants.push(parse_typed_oid(oid_hex, expected_format)?);
                caps = parse_v1_caps(tokens, expected_format)?;
            } else {
                wants.push(parse_typed_oid(rest, expected_format)?);
            }
        } else if common.try_parse_line(line, expected_format)? {
        } else {
            return Err(GitError::Protocol(format!(
                "unknown v1 upload-pack line: {line}"
            )));
        }
    }

    Ok(V1UploadPackRequest {
        wants,
        haves: common.haves,
        done: common.done,
        caps,
        filter: common.filter,
        shallow: common.shallow,
        deepen: common.deepen,
    })
}

fn parse_v1_caps<'a>(
    tokens: impl Iterator<Item = &'a str>,
    expected_format: ObjectFormat,
) -> Result<V1UploadCaps, GitError> {
    let mut caps = V1UploadCaps::default();

    for cap in tokens {
        if apply_sideband_cap(&mut caps.side_band, cap) {
            continue;
        }
        match cap {
            "multi_ack_detailed" => caps.multi_ack = MultiAckMode::Detailed,
            "no-done" => caps.no_done = true,
            "ofs-delta" => caps.pack_options.ofs_delta = true,
            "thin-pack" => caps.pack_options.thin_pack = true,
            "include-tag" => caps.pack_options.include_tag = true,
            "no-progress" => caps.no_progress = true,
            "multi_ack" | "filter" => {}
            other => {
                if let Some(val) = other.strip_prefix("object-format=") {
                    caps.object_format = Some(parse_object_format_cap(val, expected_format)?);
                }
            }
        }
    }

    Ok(caps)
}

#[derive(Clone, Copy)]
enum V1AckTail {
    AcksOnly { ready: bool },
    WithPack { done: bool },
}

fn write_v1_shallow_preamble(out: &mut Vec<u8>, shallow: &[Oid], unshallow: &[Oid]) {
    if !shallow.is_empty() || !unshallow.is_empty() {
        for oid in shallow {
            pkt::write_line_truncated(out, &format!("shallow {oid}"));
        }
        for oid in unshallow {
            pkt::write_line_truncated(out, &format!("unshallow {oid}"));
        }
        pkt::write_flush(out);
    }
}

fn write_v1_acks(out: &mut Vec<u8>, caps: &V1UploadCaps, common_haves: &[Oid], tail: V1AckTail) {
    if caps.multi_ack == MultiAckMode::Detailed {
        for oid in common_haves {
            pkt::write_line_truncated(out, &format!("ACK {oid} common"));
        }
        match (tail, common_haves.last().copied()) {
            (V1AckTail::AcksOnly { ready: true }, Some(last)) => {
                pkt::write_line_truncated(out, &format!("ACK {last} ready"));
                pkt::write_line_truncated(out, "NAK");
            }
            (V1AckTail::WithPack { done: true }, Some(last)) => {
                pkt::write_line_truncated(out, &format!("ACK {last}"));
            }
            (V1AckTail::WithPack { done: false }, Some(last)) if caps.no_done => {
                pkt::write_line_truncated(out, &format!("ACK {last} ready"));
                pkt::write_line_truncated(out, "NAK");
                pkt::write_line_truncated(out, &format!("ACK {last}"));
            }
            _ => {
                pkt::write_line_truncated(out, "NAK");
            }
        }
    } else if let Some(&first) = common_haves.first() {
        pkt::write_line_truncated(out, &format!("ACK {first}"));
    } else {
        pkt::write_line_truncated(out, "NAK");
    }
}

/// Formats a protocol v1 `upload-pack` negotiation-only response (when `!done`
/// and no packfile is sent yet).
pub fn format_v1_upload_pack_acks_only(
    caps: &V1UploadCaps,
    common_haves: &[Oid],
    ready: bool,
    shallow: &[Oid],
    unshallow: &[Oid],
) -> Vec<u8> {
    let mut out = Vec::new();
    write_v1_shallow_preamble(&mut out, shallow, unshallow);
    write_v1_acks(&mut out, caps, common_haves, V1AckTail::AcksOnly { ready });
    out
}

/// Formats a protocol v1 `upload-pack` response carrying shallow info, ACK/NAK,
/// and packfile.
///
/// Follows Git's `multi_ack_detailed` / `no-done` framing:
/// - When `done == true` and `multi_ack_detailed`: emits `ACK <oid> common\n`
///   for each common have, followed by `ACK <last>\n` (or `NAK\n` if none) and
///   the packfile (no `ready`, no extra `NAK`).
/// - When `done == false` and `multi_ack_detailed && no_done`: emits `ACK <oid>
///   common\n`, `ACK <last> ready\n`, `NAK\n`, `ACK <last>\n` and the packfile.
/// - Without `multi_ack_detailed`: emits `ACK <first>\n` (or `NAK\n`) and the
///   packfile.
pub fn format_v1_upload_pack_response(
    caps: &V1UploadCaps,
    common_haves: &[Oid],
    done: bool,
    shallow: &[Oid],
    unshallow: &[Oid],
    pack_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    write_v1_shallow_preamble(&mut out, shallow, unshallow);
    write_v1_acks(&mut out, caps, common_haves, V1AckTail::WithPack { done });

    if let Some(max_chunk) = sideband_max_chunk(caps.side_band) {
        pkt::write_band_chunks_capped(&mut out, SidebandChannel::Data, pack_bytes, max_chunk);
        pkt::write_flush(&mut out);
    } else {
        out.extend_from_slice(pack_bytes);
    }

    out
}
