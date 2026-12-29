use std::collections::BTreeMap;
use std::fmt::Write;

use prusik_ports::RefSnapshot;
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName};

use super::{parse_typed_oid, sanitize_report_text, trim_lf};
use crate::error::GitError;
use crate::filter::FetchFilter;
use crate::pkt::{self, PktLine, SidebandChannel};

/// Parsed `POST git-upload-pack` request (auto-detected v2 vs v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadPackRequest {
    V2LsRefs(LsRefsRequest),
    V2Fetch(FetchRequest),
    V2ObjectInfo(ObjectInfoRequest),
    V1(V1UploadPackRequest),
}

/// Parsed protocol v2 `command=ls-refs` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsRefsRequest {
    pub symrefs: bool,
    pub peel: bool,
    pub unborn: bool,
    pub ref_prefixes: Vec<String>,
    pub agent: Option<String>,
    pub object_format: Option<ObjectFormat>,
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

/// Parsed protocol v2 `command=fetch` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct FetchRequest {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub done: bool,
    pub wait_for_done: bool,
    pub ofs_delta: bool,
    pub thin_pack: bool,
    pub no_progress: bool,
    pub sideband_all: bool,
    pub include_tag: bool,
    pub filter: FetchFilter,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
    pub agent: Option<String>,
    pub object_format: Option<ObjectFormat>,
}

/// Parsed protocol v2 `command=object-info` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectInfoRequest {
    pub size: bool,
    pub object_type: bool,
    pub oids: Vec<Oid>,
    pub agent: Option<String>,
    pub object_format: Option<ObjectFormat>,
}

/// Negotiated capabilities from a protocol v1 `upload-pack` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct V1UploadCaps {
    pub multi_ack: bool,
    pub multi_ack_detailed: bool,
    pub no_done: bool,
    pub side_band: bool,
    pub side_band_64k: bool,
    pub ofs_delta: bool,
    pub thin_pack: bool,
    pub no_progress: bool,
    pub include_tag: bool,
    pub filter: bool,
    pub object_format: Option<ObjectFormat>,
    pub agent: Option<String>,
}

impl V1UploadCaps {
    pub const fn uses_sideband(&self) -> bool {
        self.side_band_64k || self.side_band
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
        return parse_v2_request(&caps_section, &args_section, expected_format);
    }
    parse_v1_upload_pack(body, expected_format).map(UploadPackRequest::V1)
}

fn parse_v2_request(
    caps: &[&[u8]],
    args: &[&[u8]],
    expected_format: ObjectFormat,
) -> Result<UploadPackRequest, GitError> {
    let mut command: Option<&str> = None;
    let mut agent: Option<String> = None;
    let mut object_format: Option<ObjectFormat> = None;

    for raw in caps {
        let line = trim_lf(
            std::str::from_utf8(raw)
                .map_err(|_| GitError::Protocol("non-UTF-8 protocol v2 capability line".into()))?,
        );
        if let Some(cmd) = line.strip_prefix("command=") {
            if command.is_some() {
                return Err(GitError::Protocol(
                    "multiple command= lines in protocol v2 request".into(),
                ));
            }
            command = Some(cmd);
        } else if let Some(val) = line.strip_prefix("agent=") {
            agent = Some(val.to_string());
        } else if let Some(val) = line.strip_prefix("object-format=") {
            let fmt = ObjectFormat::from_capability(val).ok_or_else(|| {
                GitError::Protocol(format!("unknown object-format capability: {val}"))
            })?;
            if fmt != expected_format {
                return Err(GitError::UnsupportedObjectFormat {
                    expected: expected_format,
                    actual: fmt,
                });
            }
            object_format = Some(fmt);
        }
    }

    match command {
        Some("ls-refs") => {
            let mut req = LsRefsRequest {
                agent,
                object_format,
                ..LsRefsRequest::default()
            };
            for raw in args {
                let line = trim_lf(
                    std::str::from_utf8(raw)
                        .map_err(|_| GitError::Protocol("non-UTF-8 ls-refs argument".into()))?,
                );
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
            Ok(UploadPackRequest::V2LsRefs(req))
        }
        Some("fetch") => {
            let mut req = FetchRequest {
                agent,
                object_format,
                ..FetchRequest::default()
            };
            let mut seen_filter = false;
            for raw in args {
                let line = trim_lf(
                    std::str::from_utf8(raw)
                        .map_err(|_| GitError::Protocol("non-UTF-8 fetch argument".into()))?,
                );
                if let Some(hex) = line.strip_prefix("want ") {
                    req.wants.push(parse_typed_oid(hex, expected_format)?);
                } else if let Some(hex) = line.strip_prefix("have ") {
                    req.haves.push(parse_typed_oid(hex, expected_format)?);
                } else if line == "done" {
                    req.done = true;
                } else if line == "wait-for-done" {
                    req.wait_for_done = true;
                } else if line == "ofs-delta" {
                    req.ofs_delta = true;
                } else if line == "thin-pack" {
                    req.thin_pack = true;
                } else if line == "no-progress" {
                    req.no_progress = true;
                } else if line == "sideband-all" {
                    req.sideband_all = true;
                } else if line == "include-tag" {
                    req.include_tag = true;
                } else if let Some(spec) = line.strip_prefix("filter ") {
                    if seen_filter {
                        return Err(GitError::Protocol(
                            "multiple filter arguments in fetch request".into(),
                        ));
                    }
                    seen_filter = true;
                    req.filter = FetchFilter::parse(spec)?;
                } else if let Some(hex) = line.strip_prefix("shallow ") {
                    req.shallow.push(parse_typed_oid(hex, expected_format)?);
                } else if let Some(depth) = line.strip_prefix("deepen ") {
                    let n: u32 = depth.parse().map_err(|_| {
                        GitError::Protocol(format!("invalid deepen value: {depth}"))
                    })?;
                    if n == 0 {
                        return Err(GitError::Protocol("deepen depth must be positive".into()));
                    }
                    req.deepen.depth = Some(n);
                } else if line == "deepen-relative" {
                    req.deepen.relative = true;
                } else if let Some(ts) = line.strip_prefix("deepen-since ") {
                    let secs: i64 = ts.parse().map_err(|_| {
                        GitError::Protocol(format!("invalid deepen-since value: {ts}"))
                    })?;
                    req.deepen.since = Some(secs);
                } else if let Some(not_ref) = line.strip_prefix("deepen-not ") {
                    req.deepen.not.push(not_ref.to_string());
                } else if line.starts_with("want-ref ") || line.starts_with("packfile-uris ") {
                    return Err(GitError::Protocol(format!(
                        "unsupported fetch argument: {line}"
                    )));
                } else {
                    return Err(GitError::Protocol(format!(
                        "unknown fetch argument: {line}"
                    )));
                }
            }
            Ok(UploadPackRequest::V2Fetch(req))
        }
        Some("object-info") => {
            let mut req = ObjectInfoRequest {
                agent,
                object_format,
                ..ObjectInfoRequest::default()
            };
            for raw in args {
                let line =
                    trim_lf(std::str::from_utf8(raw).map_err(|_| {
                        GitError::Protocol("non-UTF-8 object-info argument".into())
                    })?);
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
            Ok(UploadPackRequest::V2ObjectInfo(req))
        }
        Some(other) => Err(GitError::Protocol(format!(
            "unsupported protocol v2 command: {other}"
        ))),
        None => Err(GitError::Protocol(
            "missing command= in protocol v2 request".into(),
        )),
    }
}

fn parse_v1_upload_pack(
    body: &[u8],
    expected_format: ObjectFormat,
) -> Result<V1UploadPackRequest, GitError> {
    let mut req = V1UploadPackRequest::default();
    let mut seen_first_want = false;
    let mut seen_filter = false;

    for frame in pkt::parse_pkt_lines(body, None) {
        let (pkt, _) = frame?;
        let PktLine::Data(raw) = pkt else {
            continue;
        };
        let line =
            trim_lf(std::str::from_utf8(raw).map_err(|_| {
                GitError::Protocol("non-UTF-8 protocol v1 upload-pack line".into())
            })?);
        if let Some(rest) = line.strip_prefix("want ") {
            if !seen_first_want {
                seen_first_want = true;
                let mut tokens = rest.split_whitespace();
                let oid_hex = tokens
                    .next()
                    .ok_or_else(|| GitError::Protocol("empty want line".into()))?;
                req.wants.push(parse_typed_oid(oid_hex, expected_format)?);
                for cap in tokens {
                    match cap {
                        "multi_ack" => req.caps.multi_ack = true,
                        "multi_ack_detailed" => req.caps.multi_ack_detailed = true,
                        "no-done" => req.caps.no_done = true,
                        "side-band" => req.caps.side_band = true,
                        "side-band-64k" => req.caps.side_band_64k = true,
                        "ofs-delta" => req.caps.ofs_delta = true,
                        "thin-pack" => req.caps.thin_pack = true,
                        "no-progress" => req.caps.no_progress = true,
                        "include-tag" => req.caps.include_tag = true,
                        "filter" => req.caps.filter = true,
                        other => {
                            if let Some(val) = other.strip_prefix("object-format=") {
                                let fmt = ObjectFormat::from_capability(val).ok_or_else(|| {
                                    GitError::Protocol(format!("unknown object-format: {val}"))
                                })?;
                                if fmt != expected_format {
                                    return Err(GitError::UnsupportedObjectFormat {
                                        expected: expected_format,
                                        actual: fmt,
                                    });
                                }
                                req.caps.object_format = Some(fmt);
                            } else if let Some(val) = other.strip_prefix("agent=") {
                                req.caps.agent = Some(val.to_string());
                            }
                        }
                    }
                }
            } else {
                req.wants.push(parse_typed_oid(rest, expected_format)?);
            }
        } else if let Some(hex) = line.strip_prefix("have ") {
            req.haves.push(parse_typed_oid(hex, expected_format)?);
        } else if line == "done" {
            req.done = true;
        } else if let Some(spec) = line.strip_prefix("filter ") {
            if seen_filter {
                return Err(GitError::Protocol(
                    "multiple filter lines in upload-pack request".into(),
                ));
            }
            seen_filter = true;
            req.filter = FetchFilter::parse(spec)?;
        } else if let Some(hex) = line.strip_prefix("shallow ") {
            req.shallow.push(parse_typed_oid(hex, expected_format)?);
        } else if let Some(depth) = line.strip_prefix("deepen ") {
            let n: u32 = depth
                .parse()
                .map_err(|_| GitError::Protocol(format!("invalid deepen value: {depth}")))?;
            if n == 0 {
                return Err(GitError::Protocol("deepen depth must be positive".into()));
            }
            req.deepen.depth = Some(n);
        } else if line == "deepen-relative" {
            req.deepen.relative = true;
        } else if let Some(ts) = line.strip_prefix("deepen-since ") {
            let secs: i64 = ts
                .parse()
                .map_err(|_| GitError::Protocol(format!("invalid deepen-since value: {ts}")))?;
            req.deepen.since = Some(secs);
        } else if let Some(not_ref) = line.strip_prefix("deepen-not ") {
            req.deepen.not.push(not_ref.to_string());
        } else {
            return Err(GitError::Protocol(format!(
                "unknown v1 upload-pack line: {line}"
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
            line.push('\n');
            pkt::write_str(&mut out, &line).expect("HEAD line fits");
        } else if req.unborn {
            let line = format!("unborn HEAD symref-target:{head_ref}\n");
            pkt::write_str(&mut out, &line).expect("unborn HEAD line fits");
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
        line.push('\n');
        pkt::write_str(&mut out, &line).expect("ref line fits");
    }

    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `fetch` acknowledgments-only response (when
/// negotiation continues).
pub fn format_v2_fetch_acks_only(common_haves: &[Oid], sideband_all: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_v2_section_line(&mut out, sideband_all, b"acknowledgments\n");
    if common_haves.is_empty() {
        write_v2_section_line(&mut out, sideband_all, b"NAK\n");
    } else {
        for oid in common_haves {
            write_v2_section_line(&mut out, sideband_all, format!("ACK {oid}\n").as_bytes());
        }
    }
    pkt::write_flush(&mut out);
    out
}

/// Parameters controlling protocol v2 `fetch` response framing.
#[derive(Debug, Clone, Default)]
pub struct V2FetchResponseOpts<'a> {
    pub emit_acks_ready: bool,
    pub common_haves: &'a [Oid],
    pub shallow: &'a [Oid],
    pub unshallow: &'a [Oid],
    pub sideband_all: bool,
    pub no_progress: bool,
    pub progress_messages: &'a [String],
}

/// Formats a complete protocol v2 `fetch` response carrying a packfile.
pub fn format_v2_fetch_response(opts: &V2FetchResponseOpts<'_>, pack_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();

    if opts.emit_acks_ready {
        write_v2_section_line(&mut out, opts.sideband_all, b"acknowledgments\n");
        for oid in opts.common_haves {
            write_v2_section_line(
                &mut out,
                opts.sideband_all,
                format!("ACK {oid}\n").as_bytes(),
            );
        }
        write_v2_section_line(&mut out, opts.sideband_all, b"ready\n");
        pkt::write_delim(&mut out);
    }

    if !opts.shallow.is_empty() || !opts.unshallow.is_empty() {
        write_v2_section_line(&mut out, opts.sideband_all, b"shallow-info\n");
        for oid in opts.shallow {
            write_v2_section_line(
                &mut out,
                opts.sideband_all,
                format!("shallow {oid}\n").as_bytes(),
            );
        }
        for oid in opts.unshallow {
            write_v2_section_line(
                &mut out,
                opts.sideband_all,
                format!("unshallow {oid}\n").as_bytes(),
            );
        }
        pkt::write_delim(&mut out);
    }

    write_v2_section_line(&mut out, opts.sideband_all, b"packfile\n");
    if !opts.no_progress {
        for msg in opts.progress_messages {
            let line = format!("{}\n", sanitize_report_text(msg));
            pkt::write_band_chunks(&mut out, SidebandChannel::Progress, line.as_bytes());
        }
    }
    pkt::write_band_chunks(&mut out, SidebandChannel::Data, pack_bytes);
    pkt::write_flush(&mut out);
    out
}

/// Formats a protocol v2 `ERR <msg>\n` + flush packet.
pub fn format_v2_error(message: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let line = format!("ERR {}\n", sanitize_report_text(message));
    pkt::write_str(&mut out, &line).expect("error line fits");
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
        pkt::write_str(&mut out, "size\n").expect("short line");
    }
    if req.object_type {
        pkt::write_str(&mut out, "type\n").expect("short line");
    }
    for &(oid, kind, size) in entries {
        let mut line = oid.to_hex();
        if req.size {
            let _ = write!(line, " {size}");
        }
        if req.object_type {
            let _ = write!(line, " {}", kind.as_str());
        }
        line.push('\n');
        pkt::write_str(&mut out, &line).expect("object-info line fits");
    }
    pkt::write_flush(&mut out);
    out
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

    if caps.multi_ack_detailed {
        for oid in common_haves {
            pkt::write_str(&mut out, &format!("ACK {oid} common\n")).expect("ack fits");
        }
        if ready && let Some(&last) = common_haves.last() {
            pkt::write_str(&mut out, &format!("ACK {last} ready\n")).expect("ack fits");
        }
        pkt::write_str(&mut out, "NAK\n").expect("nak fits");
    } else if let Some(&first) = common_haves.first() {
        pkt::write_str(&mut out, &format!("ACK {first}\n")).expect("ack fits");
    } else {
        pkt::write_str(&mut out, "NAK\n").expect("nak fits");
    }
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

    if caps.multi_ack_detailed {
        for oid in common_haves {
            pkt::write_str(&mut out, &format!("ACK {oid} common\n")).expect("ack fits");
        }
        match (done, caps.no_done, common_haves.last().copied()) {
            (true, _, Some(last)) => {
                pkt::write_str(&mut out, &format!("ACK {last}\n")).expect("ack fits");
            }
            (false, true, Some(last)) => {
                pkt::write_str(&mut out, &format!("ACK {last} ready\n")).expect("ack fits");
                pkt::write_str(&mut out, "NAK\n").expect("nak fits");
                pkt::write_str(&mut out, &format!("ACK {last}\n")).expect("ack fits");
            }
            _ => {
                pkt::write_str(&mut out, "NAK\n").expect("nak fits");
            }
        }
    } else if let Some(&first) = common_haves.first() {
        pkt::write_str(&mut out, &format!("ACK {first}\n")).expect("ack fits");
    } else {
        pkt::write_str(&mut out, "NAK\n").expect("nak fits");
    }

    if caps.uses_sideband() {
        pkt::write_band_chunks(&mut out, SidebandChannel::Data, pack_bytes);
        pkt::write_flush(&mut out);
    } else {
        out.extend_from_slice(pack_bytes);
    }
    out
}

fn write_v1_shallow_preamble(out: &mut Vec<u8>, shallow: &[Oid], unshallow: &[Oid]) {
    if !shallow.is_empty() || !unshallow.is_empty() {
        for oid in shallow {
            pkt::write_str(out, &format!("shallow {oid}\n")).expect("shallow line fits");
        }
        for oid in unshallow {
            pkt::write_str(out, &format!("unshallow {oid}\n")).expect("unshallow line fits");
        }
        pkt::write_flush(out);
    }
}

fn write_v2_section_line(out: &mut Vec<u8>, sideband_all: bool, line: &[u8]) {
    if sideband_all {
        pkt::write_band(out, SidebandChannel::Data, line).expect("section line fits");
    } else {
        pkt::write_data(out, line).expect("section line fits");
    }
}

fn matches_prefixes(name: &str, prefixes: &[String]) -> bool {
    prefixes.is_empty() || prefixes.iter().any(|prefix| name.starts_with(prefix))
}
