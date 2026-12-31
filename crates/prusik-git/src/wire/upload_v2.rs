use std::collections::BTreeMap;
use std::fmt::Write;

use prusik_ports::RefSnapshot;
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName};

use super::{
    CommonFetchArgs, DeepenSpec, PackTransferOptions, UploadPackRequest, decode_utf8_line,
    parse_object_format_cap, parse_typed_oid, sanitize_truncated, write_sideband_progress,
};
use crate::error::GitError;
use crate::filter::FetchFilter;
use crate::pkt::{self, SidebandChannel};

/// Parsed protocol v2 `command=ls-refs` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsRefsRequest {
    pub symrefs: bool,
    pub peel: bool,
    pub unborn: bool,
    pub ref_prefixes: Vec<String>,
    pub object_format: Option<ObjectFormat>,
}

/// Negotiation termination state for a protocol v2 `fetch` request.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FetchNegotiation {
    /// Client has not sent `done`; server may reply with `ready` + packfile
    /// once common haves are found.
    #[default]
    Continue,
    /// Client sent `wait-for-done` (without `done`); server must only send
    /// `acknowledgments` until a subsequent request sends `done`.
    WaitForDone,
    /// Client sent `done`; server must finish negotiation and send the
    /// packfile immediately.
    Done,
}

/// Parsed protocol v2 `command=fetch` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchRequest {
    pub wants: Vec<Oid>,
    pub want_refs: Vec<String>,
    pub haves: Vec<Oid>,
    pub negotiation: FetchNegotiation,
    pub pack_options: PackTransferOptions,
    pub no_progress: bool,
    pub sideband_all: bool,
    pub filter: FetchFilter,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
    pub object_format: Option<ObjectFormat>,
}

/// Parsed protocol v2 `command=object-info` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectInfoRequest {
    pub size: bool,
    pub object_type: bool,
    pub oids: Vec<Oid>,
    pub object_format: Option<ObjectFormat>,
}

/// Parsed protocol v2 `command=bundle-uri` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleUriRequest {
    pub object_format: Option<ObjectFormat>,
}

/// Single advertised bundle entry for protocol v2 `command=bundle-uri`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleUriEntry {
    pub id: String,
    pub uri: String,
    pub creation_token: u64,
}

/// Parameters controlling protocol v2 `fetch` response framing.
#[derive(Debug, Clone, Default)]
pub struct V2FetchResponseOpts<'a> {
    pub emit_acks_ready: bool,
    pub common_haves: &'a [Oid],
    pub shallow: &'a [Oid],
    pub unshallow: &'a [Oid],
    pub wanted_refs: &'a [(Oid, String)],
    pub sideband_all: bool,
    pub no_progress: bool,
    pub progress_messages: &'a [String],
}

pub fn parse_v2_request(
    caps: &[&[u8]],
    args: &[&[u8]],
    expected_format: ObjectFormat,
) -> Result<UploadPackRequest, GitError> {
    let mut command: Option<&str> = None;
    let mut object_format: Option<ObjectFormat> = None;

    for raw in caps {
        let line = decode_utf8_line(raw, "protocol v2 capability line")?;
        if let Some(cmd) = line.strip_prefix("command=") {
            if command.is_some() {
                return Err(GitError::Protocol(
                    "multiple command= lines in protocol v2 request".into(),
                ));
            }
            command = Some(cmd);
        } else if let Some(val) = line.strip_prefix("object-format=") {
            object_format = Some(parse_object_format_cap(val, expected_format)?);
        }
    }

    match command {
        Some("ls-refs") => {
            parse_v2_ls_refs_args(args, object_format).map(UploadPackRequest::V2LsRefs)
        }
        Some("fetch") => parse_v2_fetch_args(args, expected_format, object_format)
            .map(UploadPackRequest::V2Fetch),
        Some("object-info") => parse_v2_object_info_args(args, expected_format, object_format)
            .map(UploadPackRequest::V2ObjectInfo),
        Some("bundle-uri") => {
            if let Some(raw) = args.first() {
                let line = decode_utf8_line(raw, "bundle-uri argument")?;
                return Err(GitError::Protocol(format!(
                    "unsupported bundle-uri argument: {line}"
                )));
            }
            Ok(UploadPackRequest::V2BundleUri(BundleUriRequest {
                object_format,
            }))
        }
        Some(other) => Err(GitError::Protocol(format!(
            "unsupported protocol v2 command: {other}"
        ))),
        None => Err(GitError::Protocol(
            "missing command= in protocol v2 request".into(),
        )),
    }
}

fn parse_v2_ls_refs_args(
    args: &[&[u8]],
    object_format: Option<ObjectFormat>,
) -> Result<LsRefsRequest, GitError> {
    let mut req = LsRefsRequest {
        object_format,
        ..LsRefsRequest::default()
    };

    for raw in args {
        let line = decode_utf8_line(raw, "ls-refs argument")?;
        if line == "symrefs" {
            req.symrefs = true;
        } else if line == "peel" {
            req.peel = true;
        } else if line == "unborn" {
            req.unborn = true;
        } else if let Some(prefix) = line.strip_prefix("ref-prefix ") {
            req.ref_prefixes.push(prefix.to_string());
        } else {
            return Err(GitError::Protocol(format!(
                "unsupported ls-refs argument: {line}"
            )));
        }
    }

    Ok(req)
}

fn parse_v2_fetch_args(
    args: &[&[u8]],
    expected_format: ObjectFormat,
    object_format: Option<ObjectFormat>,
) -> Result<FetchRequest, GitError> {
    let mut wants = Vec::new();
    let mut want_refs = Vec::new();
    let mut pack_options = PackTransferOptions::default();
    let mut wait_for_done = false;
    let mut no_progress = false;
    let mut sideband_all = false;
    let mut common = CommonFetchArgs::default();

    for raw in args {
        let line = decode_utf8_line(raw, "fetch argument")?;
        if let Some(hex) = line.strip_prefix("want ") {
            wants.push(parse_typed_oid(hex, expected_format)?);
        } else if let Some(ref_name) = line.strip_prefix("want-ref ") {
            if ref_name.is_empty() {
                return Err(GitError::Protocol("empty want-ref argument".into()));
            }
            want_refs.push(ref_name.to_owned());
        } else if line == "wait-for-done" {
            wait_for_done = true;
        } else if line == "ofs-delta" {
            pack_options.ofs_delta = true;
        } else if line == "thin-pack" {
            pack_options.thin_pack = true;
        } else if line == "include-tag" {
            pack_options.include_tag = true;
        } else if line == "no-progress" {
            no_progress = true;
        } else if line == "sideband-all" {
            sideband_all = true;
        } else if common.try_parse_line(line, expected_format)? {
        } else if line.starts_with("packfile-uris ") {
            return Err(GitError::Protocol(format!(
                "unsupported fetch argument: {line}"
            )));
        } else {
            return Err(GitError::Protocol(format!(
                "unknown fetch argument: {line}"
            )));
        }
    }

    let negotiation = if common.done {
        FetchNegotiation::Done
    } else if wait_for_done {
        FetchNegotiation::WaitForDone
    } else {
        FetchNegotiation::Continue
    };

    Ok(FetchRequest {
        wants,
        want_refs,
        haves: common.haves,
        negotiation,
        pack_options,
        no_progress,
        sideband_all,
        filter: common.filter,
        shallow: common.shallow,
        deepen: common.deepen,
        object_format,
    })
}

fn parse_v2_object_info_args(
    args: &[&[u8]],
    expected_format: ObjectFormat,
    object_format: Option<ObjectFormat>,
) -> Result<ObjectInfoRequest, GitError> {
    let mut req = ObjectInfoRequest {
        object_format,
        ..ObjectInfoRequest::default()
    };

    for raw in args {
        let line = decode_utf8_line(raw, "object-info argument")?;
        if line == "size" {
            req.size = true;
        } else if line == "type" {
            req.object_type = true;
        } else if let Some(hex) = line.strip_prefix("oid ") {
            req.oids.push(parse_typed_oid(hex, expected_format)?);
        } else {
            return Err(GitError::Protocol(format!(
                "unsupported object-info argument: {line}"
            )));
        }
    }

    Ok(req)
}

/// Formats a protocol v2 `ls-refs` response.
///
/// - Emits `unborn HEAD symref-target:<default_ref>\n` ONLY when `HEAD` is
///   unborn AND `req.unborn` is `true` (matching Tangled 1.0 contract #4).
/// - Hides reserved refs by default and under broad prefixes (e.g. `refs/`),
///   but exposes `refs/tngl/*` or `refs/cobs/*` when a `ref-prefix` explicitly
///   targets that namespace.
pub fn format_ls_refs_response(
    req: &LsRefsRequest,
    refs: &RefSnapshot,
    peeled: &BTreeMap<RefName, Oid>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let head_ref = refs.default_branch.head_ref();

    if matches_prefixes("HEAD", &req.ref_prefixes) {
        if let Some(&head_oid) = refs.refs.get(&head_ref) {
            let mut line = format!("{head_oid} HEAD");
            if req.symrefs {
                let _ = write!(line, " symref-target:{head_ref}");
            }
            pkt::write_line_truncated(&mut out, &line);
        } else if req.unborn {
            let line = format!("unborn HEAD symref-target:{head_ref}");
            pkt::write_line_truncated(&mut out, &line);
        }
    }

    let allow_tngl = req
        .ref_prefixes
        .iter()
        .any(|p| p == "refs/tngl" || p.starts_with("refs/tngl/"));
    let allow_cobs = req
        .ref_prefixes
        .iter()
        .any(|p| p == "refs/cobs" || p.starts_with("refs/cobs/"));

    for (name, &oid) in &refs.refs {
        let visible = match name.reserved_namespace() {
            None => name.is_public(),
            Some("refs/tngl") => allow_tngl,
            Some("refs/cobs") => allow_cobs,
            Some(_) => false,
        };
        if !visible || !matches_prefixes(name.as_str(), &req.ref_prefixes) {
            continue;
        }
        let mut line = format!("{oid} {name}");
        if req.peel
            && let Some(&peeled_oid) = peeled.get(name)
        {
            let _ = write!(line, " peeled:{peeled_oid}");
        }
        pkt::write_line_truncated(&mut out, &line);
    }

    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `fetch` acknowledgments-only response (when
/// negotiation continues).
pub fn format_v2_fetch_acks_only(common_haves: &[Oid], sideband_all: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_v2_section_line(&mut out, sideband_all, "acknowledgments");
    if common_haves.is_empty() {
        write_v2_section_line(&mut out, sideband_all, "NAK");
    } else {
        for oid in common_haves {
            write_v2_section_line(&mut out, sideband_all, &format!("ACK {oid}"));
        }
    }
    pkt::write_flush(&mut out);
    out
}

/// Formats a complete protocol v2 `fetch` response carrying a packfile.
pub fn format_v2_fetch_response(opts: &V2FetchResponseOpts<'_>, pack_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();

    if opts.emit_acks_ready {
        write_v2_section_line(&mut out, opts.sideband_all, "acknowledgments");
        for oid in opts.common_haves {
            write_v2_section_line(&mut out, opts.sideband_all, &format!("ACK {oid}"));
        }
        write_v2_section_line(&mut out, opts.sideband_all, "ready");
        pkt::write_delim(&mut out);
    }

    if !opts.shallow.is_empty() || !opts.unshallow.is_empty() {
        write_v2_section_line(&mut out, opts.sideband_all, "shallow-info");
        for oid in opts.shallow {
            write_v2_section_line(&mut out, opts.sideband_all, &format!("shallow {oid}"));
        }
        for oid in opts.unshallow {
            write_v2_section_line(&mut out, opts.sideband_all, &format!("unshallow {oid}"));
        }
        pkt::write_delim(&mut out);
    }

    if !opts.wanted_refs.is_empty() {
        write_v2_section_line(&mut out, opts.sideband_all, "wanted-refs");
        for (oid, name) in opts.wanted_refs {
            write_v2_section_line(&mut out, opts.sideband_all, &format!("{oid} {name}"));
        }
        pkt::write_delim(&mut out);
    }

    write_v2_section_line(&mut out, opts.sideband_all, "packfile");
    if !opts.no_progress {
        write_sideband_progress(&mut out, opts.progress_messages, pkt::MAX_SIDEBAND_DATA);
    }
    pkt::write_band_chunks(&mut out, SidebandChannel::Data, pack_bytes);
    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `ERR <msg>\n` + flush packet.
pub fn format_v2_error(message: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let clean = sanitize_truncated(message, pkt::MAX_PKT_DATA - "ERR \n".len());
    pkt::write_line_truncated(&mut out, &format!("ERR {clean}"));
    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `object-info` response.
pub fn format_object_info_response(
    req: &ObjectInfoRequest,
    entries: &[(Oid, ObjectKind, u64)],
) -> Vec<u8> {
    let mut out = Vec::new();
    if req.size {
        pkt::write_line_truncated(&mut out, "size");
    }
    if req.object_type {
        pkt::write_line_truncated(&mut out, "type");
    }
    for &(oid, kind, size) in entries {
        let mut line = oid.to_hex();
        if req.size {
            let _ = write!(line, " {size}");
        }
        if req.object_type {
            let _ = write!(line, " {}", kind.as_str());
        }
        pkt::write_line_truncated(&mut out, &line);
    }
    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `command=bundle-uri` response (`bundle.version=1`
/// with `creationToken` heuristic, or an empty flush when no bundles are
/// advertised).
pub fn format_bundle_uri_response(entries: &[BundleUriEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    if !entries.is_empty() {
        pkt::write_line_truncated(&mut out, "bundle.version=1");
        pkt::write_line_truncated(&mut out, "bundle.mode=all");
        pkt::write_line_truncated(&mut out, "bundle.heuristic=creationToken");
        for entry in entries {
            pkt::write_line_truncated(&mut out, &format!("bundle.{}.uri={}", entry.id, entry.uri));
            pkt::write_line_truncated(
                &mut out,
                &format!("bundle.{}.creationToken={}", entry.id, entry.creation_token),
            );
        }
    }
    pkt::write_flush(&mut out);
    out
}

fn write_v2_section_line(out: &mut Vec<u8>, sideband_all: bool, line: &str) {
    let body = line.strip_suffix('\n').unwrap_or(line);
    if sideband_all {
        let truncated = pkt::truncate_utf8(body, pkt::MAX_SIDEBAND_DATA - 1);
        let mut buf = Vec::with_capacity(truncated.len() + 1);
        buf.extend_from_slice(truncated.as_bytes());
        buf.push(b'\n');
        pkt::write_band_chunks(out, SidebandChannel::Data, &buf);
    } else {
        pkt::write_line_truncated(out, body);
    }
}

fn matches_prefixes(name: &str, prefixes: &[String]) -> bool {
    prefixes.is_empty() || prefixes.iter().any(|prefix| name.starts_with(prefix))
}
