use std::collections::BTreeMap;
use std::fmt::Write;

use prusik_ports::RefSnapshot;
pub use prusik_ports::SideBandMode;
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName};

use super::{
    parse_object_format_cap, parse_typed_oid, sanitize_report_text, sanitize_truncated, trim_lf,
};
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

/// Packfile encoding preferences shared by protocol v1 and v2 `upload-pack`
/// requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackTransferOptions {
    pub ofs_delta: bool,
    pub thin_pack: bool,
    pub include_tag: bool,
}

/// Parsed protocol v2 `command=fetch` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchRequest {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub negotiation: FetchNegotiation,
    pub pack_options: PackTransferOptions,
    pub no_progress: bool,
    pub sideband_all: bool,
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

/// Negotiated `multi_ack` capability mode in a protocol v1 `upload-pack`
/// request.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MultiAckMode {
    #[default]
    None,
    Basic,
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
    pub filter: bool,
    pub object_format: Option<ObjectFormat>,
    pub agent: Option<String>,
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
            object_format = Some(parse_object_format_cap(val, expected_format)?);
        }
    }

    match command {
        Some("ls-refs") => {
            parse_v2_ls_refs_args(args, agent, object_format).map(UploadPackRequest::V2LsRefs)
        }
        Some("fetch") => parse_v2_fetch_args(args, expected_format, agent, object_format)
            .map(UploadPackRequest::V2Fetch),
        Some("object-info") => {
            parse_v2_object_info_args(args, expected_format, agent, object_format)
                .map(UploadPackRequest::V2ObjectInfo)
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
    agent: Option<String>,
    object_format: Option<ObjectFormat>,
) -> Result<LsRefsRequest, GitError> {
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

    Ok(req)
}

fn parse_v2_fetch_args(
    args: &[&[u8]],
    expected_format: ObjectFormat,
    agent: Option<String>,
    object_format: Option<ObjectFormat>,
) -> Result<FetchRequest, GitError> {
    let mut wants = Vec::new();
    let mut pack_options = PackTransferOptions::default();
    let mut wait_for_done = false;
    let mut no_progress = false;
    let mut sideband_all = false;
    let mut common = CommonFetchArgs::default();

    for raw in args {
        let line = trim_lf(
            std::str::from_utf8(raw)
                .map_err(|_| GitError::Protocol("non-UTF-8 fetch argument".into()))?,
        );
        if let Some(hex) = line.strip_prefix("want ") {
            wants.push(parse_typed_oid(hex, expected_format)?);
        } else if line == "wait-for-done" {
            wait_for_done = true;
        } else if line == "ofs-delta" {
            pack_options.ofs_delta = true;
        } else if line == "thin-pack" {
            pack_options.thin_pack = true;
        } else if line == "no-progress" {
            no_progress = true;
        } else if line == "sideband-all" {
            sideband_all = true;
        } else if line == "include-tag" {
            pack_options.include_tag = true;
        } else if common.try_parse_line(line, expected_format)? {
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

    let negotiation = if common.done {
        FetchNegotiation::Done
    } else if wait_for_done {
        FetchNegotiation::WaitForDone
    } else {
        FetchNegotiation::Continue
    };

    Ok(FetchRequest {
        wants,
        haves: common.haves,
        negotiation,
        pack_options,
        no_progress,
        sideband_all,
        filter: common.filter,
        shallow: common.shallow,
        deepen: common.deepen,
        agent,
        object_format,
    })
}

fn parse_v2_object_info_args(
    args: &[&[u8]],
    expected_format: ObjectFormat,
    agent: Option<String>,
    object_format: Option<ObjectFormat>,
) -> Result<ObjectInfoRequest, GitError> {
    let mut req = ObjectInfoRequest {
        agent,
        object_format,
        ..ObjectInfoRequest::default()
    };

    for raw in args {
        let line = trim_lf(
            std::str::from_utf8(raw)
                .map_err(|_| GitError::Protocol("non-UTF-8 object-info argument".into()))?,
        );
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

fn parse_v1_upload_pack(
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
        match cap {
            "multi_ack" => {
                if caps.multi_ack == MultiAckMode::None {
                    caps.multi_ack = MultiAckMode::Basic;
                }
            }
            "multi_ack_detailed" => caps.multi_ack = MultiAckMode::Detailed,
            "no-done" => caps.no_done = true,
            "side-band" => {
                if caps.side_band == SideBandMode::None {
                    caps.side_band = SideBandMode::Standard;
                }
            }
            "side-band-64k" => caps.side_band = SideBandMode::Large64k,
            "ofs-delta" => caps.pack_options.ofs_delta = true,
            "thin-pack" => caps.pack_options.thin_pack = true,
            "no-progress" => caps.no_progress = true,
            "include-tag" => caps.pack_options.include_tag = true,
            "filter" => caps.filter = true,
            other => {
                if let Some(val) = other.strip_prefix("object-format=") {
                    caps.object_format = Some(parse_object_format_cap(val, expected_format)?);
                } else if let Some(val) = other.strip_prefix("agent=") {
                    caps.agent = Some(val.to_string());
                }
            }
        }
    }

    Ok(caps)
}

#[derive(Default)]
struct CommonFetchArgs {
    haves: Vec<Oid>,
    done: bool,
    filter: FetchFilter,
    seen_filter: bool,
    shallow: Vec<Oid>,
    deepen: DeepenSpec,
}

impl CommonFetchArgs {
    fn try_parse_line(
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

    write_v2_section_line(&mut out, opts.sideband_all, "packfile");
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

    if caps.multi_ack == MultiAckMode::Detailed {
        for oid in common_haves {
            pkt::write_line_truncated(&mut out, &format!("ACK {oid} common"));
        }
        if ready && let Some(&last) = common_haves.last() {
            pkt::write_line_truncated(&mut out, &format!("ACK {last} ready"));
        }
        pkt::write_line_truncated(&mut out, "NAK");
    } else if let Some(&first) = common_haves.first() {
        pkt::write_line_truncated(&mut out, &format!("ACK {first}"));
    } else {
        pkt::write_line_truncated(&mut out, "NAK");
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

    if caps.multi_ack == MultiAckMode::Detailed {
        for oid in common_haves {
            pkt::write_line_truncated(&mut out, &format!("ACK {oid} common"));
        }
        match (done, caps.no_done, common_haves.last().copied()) {
            (true, _, Some(last)) => {
                pkt::write_line_truncated(&mut out, &format!("ACK {last}"));
            }
            (false, true, Some(last)) => {
                pkt::write_line_truncated(&mut out, &format!("ACK {last} ready"));
                pkt::write_line_truncated(&mut out, "NAK");
                pkt::write_line_truncated(&mut out, &format!("ACK {last}"));
            }
            _ => {
                pkt::write_line_truncated(&mut out, "NAK");
            }
        }
    } else if let Some(&first) = common_haves.first() {
        pkt::write_line_truncated(&mut out, &format!("ACK {first}"));
    } else {
        pkt::write_line_truncated(&mut out, "NAK");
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
            pkt::write_line_truncated(out, &format!("shallow {oid}"));
        }
        for oid in unshallow {
            pkt::write_line_truncated(out, &format!("unshallow {oid}"));
        }
        pkt::write_flush(out);
    }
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
