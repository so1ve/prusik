use std::collections::BTreeMap;
use std::fmt::Write;

use prusik_ports::{RefSnapshot, RefUpdate};
use prusik_types::{ObjectFormat, Oid, RefName, RefTransition};

use crate::error::GitError;
use crate::filter::FetchFilter;
use crate::pkt::{self, PktLine, SidebandChannel};

/// Default Git protocol agent identifier advertised by `prusik`.
pub const DEFAULT_AGENT: &str = "prusik/0.1";

const V1_UPLOAD_CAPS_BASE: &str =
    "multi_ack_detailed no-done side-band-64k ofs-delta shallow deepen-since deepen-not filter";
const RECEIVE_CAPS_BASE: &str =
    "report-status report-status-v2 delete-refs ofs-delta atomic side-band-64k push-options";

/// Returns `true` if the `Git-Protocol` HTTP header requests Git wire protocol
/// v2.
///
/// Protocol tokens are colon-separated (e.g. `version=2` or
/// `foo=bar:version=2`).
pub fn is_protocol_v2(git_protocol_header: Option<&str>) -> bool {
    git_protocol_header.is_some_and(|hdr| hdr.split(':').any(|token| token.trim() == "version=2"))
}

fn reserved_namespace(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("refs/")?;
    let segment = rest.split('/').next()?;
    match segment {
        "cobs" => Some("refs/cobs"),
        "cob-checkpoints" => Some("refs/cob-checkpoints"),
        "hidden" => Some("refs/hidden"),
        "atproto" => Some("refs/atproto"),
        "tngl" => Some("refs/tngl"),
        _ => None,
    }
}

/// Returns `true` for knot-reserved internal namespaces (`refs/tngl`,
/// `refs/cobs`, `refs/cob-checkpoints`, `refs/hidden`, `refs/atproto`) matching
/// exact top-level segments after `refs/` (both `refs/<ns>` and
/// `refs/<ns>/...`), while permitting public branches such as
/// `refs/heads/hidden`.
pub fn is_reserved_ref(name: &str) -> bool {
    reserved_namespace(name).is_some()
}

/// Returns `true` if `name` is a public ref visible in Smart HTTP
/// advertisements.
pub fn is_public_ref(name: &str) -> bool {
    name.starts_with("refs/") && !is_reserved_ref(name)
}

/// Formats `GET info/refs?service=git-upload-pack` for protocol v2 (with HTTP
/// service wrapper).
pub fn advertise_upload_pack_v2(format: ObjectFormat, agent: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_str(&mut out, "# service=git-upload-pack\n").expect("short pkt-line");
    pkt::write_flush(&mut out);
    write_upload_pack_v2_caps(&mut out, format, agent);
    out
}

/// Formats raw protocol v2 capability advertisement without the HTTP `#
/// service=` preamble.
pub fn advertise_upload_pack_v2_raw(format: ObjectFormat, agent: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    write_upload_pack_v2_caps(&mut out, format, agent);
    out
}

fn write_upload_pack_v2_caps(out: &mut Vec<u8>, format: ObjectFormat, agent: Option<&str>) {
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let lines = [
        "version 2\n".to_string(),
        format!("agent={agent}\n"),
        "ls-refs=unborn\n".to_string(),
        "fetch=shallow filter wait-for-done sideband-all\n".to_string(),
        "object-info=size type\n".to_string(),
        "server-option\n".to_string(),
        format!("object-format={}\n", format.capability()),
    ];
    for line in &lines {
        pkt::write_str(out, line).expect("capability pkt-line fits");
    }
    pkt::write_flush(out);
}

/// Formats `GET info/refs?service=git-upload-pack` for protocol v0/v1 (with
/// HTTP service wrapper).
pub fn advertise_upload_pack_v1(
    format: ObjectFormat,
    refs: &RefSnapshot,
    peeled: &BTreeMap<RefName, Oid>,
    agent: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_str(&mut out, "# service=git-upload-pack\n").expect("short pkt-line");
    pkt::write_flush(&mut out);
    write_upload_pack_v1_refs(&mut out, format, refs, peeled, agent);
    out
}

/// Formats raw protocol v0/v1 upload-pack advertisement without the HTTP `#
/// service=` preamble.
pub fn advertise_upload_pack_v1_raw(
    format: ObjectFormat,
    refs: &RefSnapshot,
    peeled: &BTreeMap<RefName, Oid>,
    agent: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    write_upload_pack_v1_refs(&mut out, format, refs, peeled, agent);
    out
}

fn write_upload_pack_v1_refs(
    out: &mut Vec<u8>,
    format: ObjectFormat,
    refs: &RefSnapshot,
    peeled: &BTreeMap<RefName, Oid>,
    agent: Option<&str>,
) {
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let head_oid = refs.refs.get(&head_ref).copied();
    let public_refs: Vec<(&RefName, Oid)> = refs
        .refs
        .iter()
        .filter(|(name, _)| is_public_ref(name.as_str()))
        .map(|(name, &oid)| (name, oid))
        .collect();

    let base_caps = format!(
        "{V1_UPLOAD_CAPS_BASE} agent={agent} object-format={}",
        format.capability()
    );

    if let Some(oid) = head_oid {
        let caps = format!("{base_caps} symref=HEAD:{head_ref}");
        let line = format!("{oid} HEAD\0{caps}\n");
        pkt::write_str(out, &line).expect("ref line fits");
        for (name, target) in public_refs {
            pkt::write_str(out, &format!("{target} {name}\n")).expect("ref line fits");
            if let Some(peeled_oid) = peeled.get(name) {
                pkt::write_str(out, &format!("{peeled_oid} {name}^{{}}\n")).expect("ref line fits");
            }
        }
    } else if let Some(((first_name, first_oid), rest)) = public_refs.split_first() {
        let line = format!("{first_oid} {first_name}\0{base_caps}\n");
        pkt::write_str(out, &line).expect("ref line fits");
        if let Some(peeled_oid) = peeled.get(*first_name) {
            pkt::write_str(out, &format!("{peeled_oid} {first_name}^{{}}\n"))
                .expect("ref line fits");
        }
        for (name, target) in rest {
            pkt::write_str(out, &format!("{target} {name}\n")).expect("ref line fits");
            if let Some(peeled_oid) = peeled.get(*name) {
                pkt::write_str(out, &format!("{peeled_oid} {name}^{{}}\n")).expect("ref line fits");
            }
        }
    } else {
        let line = format!(
            "{} capabilities^{{}}\0{base_caps} symref=HEAD:{head_ref}\n",
            format.null_oid()
        );
        pkt::write_str(out, &line).expect("empty advert line fits");
    }
    pkt::write_flush(out);
}

/// Formats `GET info/refs?service=git-receive-pack` (protocol v0/v1 with HTTP
/// service wrapper).
pub fn advertise_receive_pack(
    format: ObjectFormat,
    refs: &RefSnapshot,
    agent: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_str(&mut out, "# service=git-receive-pack\n").expect("short pkt-line");
    pkt::write_flush(&mut out);
    write_receive_pack_refs(&mut out, format, refs, agent);
    out
}

/// Formats raw protocol v0/v1 receive-pack advertisement without the HTTP `#
/// service=` preamble.
pub fn advertise_receive_pack_raw(
    format: ObjectFormat,
    refs: &RefSnapshot,
    agent: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    write_receive_pack_refs(&mut out, format, refs, agent);
    out
}

fn write_receive_pack_refs(
    out: &mut Vec<u8>,
    format: ObjectFormat,
    refs: &RefSnapshot,
    agent: Option<&str>,
) {
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let caps = format!(
        "{RECEIVE_CAPS_BASE} agent={agent} object-format={} symref=HEAD:{head_ref}",
        format.capability()
    );
    let public_refs: Vec<(&RefName, Oid)> = refs
        .refs
        .iter()
        .filter(|(name, _)| is_public_ref(name.as_str()))
        .map(|(name, &oid)| (name, oid))
        .collect();

    if let Some(((first_name, first_oid), rest)) = public_refs.split_first() {
        pkt::write_str(out, &format!("{first_oid} {first_name}\0{caps}\n")).expect("ref line fits");
        for (name, target) in rest {
            pkt::write_str(out, &format!("{target} {name}\n")).expect("ref line fits");
        }
    } else {
        pkt::write_str(
            out,
            &format!("{} capabilities^{{}}\0{caps}\n", format.null_oid()),
        )
        .expect("empty receive advert fits");
    }
    pkt::write_flush(out);
}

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
        let visible = match reserved_namespace(name.as_str()) {
            None => name.as_str().starts_with("refs/"),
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
    entries: &[(Oid, prusik_types::ObjectKind, u64)],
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

/// Capabilities parsed from the first `git-receive-pack` command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReceiveCaps {
    pub report_status: bool,
    pub report_status_v2: bool,
    pub side_band: bool,
    pub side_band_64k: bool,
    pub quiet: bool,
    pub atomic: bool,
    pub push_options: bool,
    pub delete_refs: bool,
    pub ofs_delta: bool,
    pub object_format: Option<ObjectFormat>,
    pub agent: Option<String>,
}

impl ReceiveCaps {
    pub const fn uses_sideband(&self) -> bool {
        self.side_band_64k || self.side_band
    }

    pub const fn wants_report(&self) -> bool {
        self.report_status || self.report_status_v2
    }
}

/// Classification of a target ref name in a `git-receive-pack` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefClassification {
    Public(RefName),
    Reserved(RefName),
    Invalid(String),
}

/// Single `<old> <new> <ref>` command in a `git-receive-pack` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveCommand {
    pub old: Oid,
    pub new: Oid,
    pub raw_ref: String,
    pub classification: RefClassification,
}

impl ReceiveCommand {
    pub fn is_create(&self) -> bool {
        self.old.is_null() && !self.new.is_null()
    }

    pub fn is_delete(&self) -> bool {
        self.new.is_null() && !self.old.is_null()
    }

    pub fn is_advance(&self) -> bool {
        !self.old.is_null() && !self.new.is_null()
    }

    /// Converts a valid public command into a [`RefUpdate`].
    ///
    /// Returns `None` for reserved refs, invalid ref names, or no-op null->null
    /// transitions.
    pub fn to_ref_update(&self) -> Option<RefUpdate> {
        let RefClassification::Public(name) = &self.classification else {
            return None;
        };
        let transition = match (self.old.is_null(), self.new.is_null()) {
            (true, true) => return None,
            (true, false) => RefTransition::Create { new: self.new },
            (false, true) => RefTransition::Delete { old: self.old },
            (false, false) => RefTransition::Advance {
                old: self.old,
                new: self.new,
            },
        };
        Some(RefUpdate {
            name: name.clone(),
            transition,
        })
    }
}

/// Parsed `POST git-receive-pack` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivePackRequest<'a> {
    pub shallow: Vec<Oid>,
    pub commands: Vec<ReceiveCommand>,
    pub caps: ReceiveCaps,
    pub push_options: Vec<String>,
    pub pack: &'a [u8],
}

/// Parses an incoming `POST git-receive-pack` body into commands, capabilities,
/// push options, and the raw trailing packfile slice.
pub fn parse_receive_pack_request(
    body: &[u8],
    expected_format: ObjectFormat,
) -> Result<ReceivePackRequest<'_>, GitError> {
    let mut shallow = Vec::new();
    let mut raw_commands: Vec<&[u8]> = Vec::new();
    let mut first_flush_end: Option<usize> = None;

    for frame in pkt::parse_pkt_lines(body, Some(1)) {
        let (pkt, end) = frame?;
        match pkt {
            PktLine::Data(payload) => {
                if let Some(rest) = payload.strip_prefix(b"shallow ") {
                    let hex = std::str::from_utf8(rest)
                        .map_err(|_| GitError::Protocol("non-UTF-8 shallow line".into()))?;
                    shallow.push(parse_typed_oid(trim_lf(hex), expected_format)?);
                } else {
                    raw_commands.push(payload);
                }
            }
            PktLine::Flush => {
                first_flush_end = Some(end);
            }
            PktLine::Delim | PktLine::ResponseEnd => {
                return Err(GitError::Protocol(
                    "unexpected v2 control packet in receive-pack request".into(),
                ));
            }
        }
    }

    let after_commands = first_flush_end.ok_or_else(|| {
        GitError::Protocol("missing flush packet after receive-pack commands".into())
    })?;

    let mut caps = ReceiveCaps::default();
    let mut commands = Vec::with_capacity(raw_commands.len());

    for (index, &line) in raw_commands.iter().enumerate() {
        let (cmd_bytes, cap_bytes) = if index == 0 {
            match line.iter().position(|&b| b == 0) {
                Some(nul) => (&line[..nul], Some(&line[nul + 1..])),
                None => (line, None),
            }
        } else {
            (line, None)
        };

        if let Some(cap_bytes) = cap_bytes {
            caps = parse_receive_caps(cap_bytes, expected_format)?;
        }

        let cmd_text = trim_lf(
            std::str::from_utf8(cmd_bytes)
                .map_err(|_| GitError::Protocol("non-UTF-8 receive-pack command line".into()))?,
        );
        let mut parts = cmd_text.splitn(3, ' ');
        let old_hex = parts
            .next()
            .ok_or_else(|| GitError::Protocol("missing old OID in receive-pack command".into()))?;
        let new_hex = parts
            .next()
            .ok_or_else(|| GitError::Protocol("missing new OID in receive-pack command".into()))?;
        let raw_ref = parts
            .next()
            .ok_or_else(|| GitError::Protocol("missing ref name in receive-pack command".into()))?;
        if raw_ref.is_empty() {
            return Err(GitError::Protocol(
                "empty ref name in receive-pack command".into(),
            ));
        }

        let old = parse_typed_oid(old_hex, expected_format)?;
        let new = parse_typed_oid(new_hex, expected_format)?;
        let classification = match RefName::new(raw_ref) {
            Ok(name) if is_reserved_ref(name.as_str()) => RefClassification::Reserved(name),
            Ok(name) => RefClassification::Public(name),
            Err(_) => RefClassification::Invalid(raw_ref.to_string()),
        };
        commands.push(ReceiveCommand {
            old,
            new,
            raw_ref: raw_ref.to_string(),
            classification,
        });
    }

    let mut push_options = Vec::new();
    let pack_start = if caps.push_options {
        let mut second_flush_end = None;
        for frame in pkt::parse_pkt_lines(&body[after_commands..], Some(1)) {
            let (pkt, rel_end) = frame?;
            match pkt {
                PktLine::Data(payload) => {
                    let opt = trim_lf(
                        std::str::from_utf8(payload)
                            .map_err(|_| GitError::Protocol("non-UTF-8 push option".into()))?,
                    );
                    push_options.push(opt.to_string());
                }
                PktLine::Flush => {
                    second_flush_end = Some(after_commands + rel_end);
                }
                PktLine::Delim | PktLine::ResponseEnd => {
                    return Err(GitError::Protocol(
                        "unexpected control packet in push-options section".into(),
                    ));
                }
            }
        }
        second_flush_end.ok_or_else(|| {
            GitError::Protocol("missing flush packet after receive-pack push-options".into())
        })?
    } else {
        after_commands
    };

    Ok(ReceivePackRequest {
        shallow,
        commands,
        caps,
        push_options,
        pack: &body[pack_start..],
    })
}

fn parse_receive_caps(
    cap_bytes: &[u8],
    expected_format: ObjectFormat,
) -> Result<ReceiveCaps, GitError> {
    let text = trim_lf(
        std::str::from_utf8(cap_bytes)
            .map_err(|_| GitError::Protocol("non-UTF-8 receive-pack capabilities".into()))?,
    );
    let mut caps = ReceiveCaps::default();
    for token in text.split_whitespace() {
        match token {
            "report-status" => caps.report_status = true,
            "report-status-v2" => caps.report_status_v2 = true,
            "side-band" => caps.side_band = true,
            "side-band-64k" => caps.side_band_64k = true,
            "quiet" => caps.quiet = true,
            "atomic" => caps.atomic = true,
            "push-options" => caps.push_options = true,
            "delete-refs" => caps.delete_refs = true,
            "ofs-delta" => caps.ofs_delta = true,
            other => {
                if let Some(val) = other.strip_prefix("object-format=") {
                    let fmt = ObjectFormat::from_capability(val).ok_or_else(|| {
                        GitError::Protocol(format!("unknown object-format capability: {val}"))
                    })?;
                    if fmt != expected_format {
                        return Err(GitError::UnsupportedObjectFormat {
                            expected: expected_format,
                            actual: fmt,
                        });
                    }
                    caps.object_format = Some(fmt);
                } else if let Some(val) = other.strip_prefix("agent=") {
                    caps.agent = Some(val.to_string());
                }
            }
        }
    }
    Ok(caps)
}

/// Per-ref status line for `git-receive-pack` `report-status` /
/// `report-status-v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefStatus {
    pub ref_name: String,
    pub error: Option<String>,
}

impl RefStatus {
    pub fn ok(ref_name: impl Into<String>) -> Self {
        Self {
            ref_name: ref_name.into(),
            error: None,
        }
    }

    pub fn ng(ref_name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            ref_name: ref_name.into(),
            error: Some(reason.into()),
        }
    }
}

/// Formats a `git-receive-pack` `report-status` / `report-status-v2` response.
///
/// When `caps.uses_sideband()` is `true`, the pkt-line report rides on sideband
/// channel 1, optional `progress_messages` ride on channel 2 (unless
/// `caps.quiet`), and an outer `0000` flush closes the response.
pub fn format_receive_pack_report(
    unpack_result: Result<(), &str>,
    ref_statuses: &[RefStatus],
    caps: &ReceiveCaps,
    progress_messages: &[String],
) -> Vec<u8> {
    let mut report = Vec::new();
    match unpack_result {
        Ok(()) => pkt::write_str(&mut report, "unpack ok\n").expect("short line"),
        Err(reason) => {
            let line = format!("unpack {}\n", sanitize_report_text(reason));
            pkt::write_str(&mut report, &line).expect("unpack error line fits");
        }
    }
    for status in ref_statuses {
        let line = match &status.error {
            None => format!("ok {}\n", sanitize_report_text(&status.ref_name)),
            Some(reason) => format!(
                "ng {} {}\n",
                sanitize_report_text(&status.ref_name),
                sanitize_report_text(reason)
            ),
        };
        pkt::write_str(&mut report, &line).expect("ref status line fits");
    }
    pkt::write_flush(&mut report);

    if !caps.uses_sideband() {
        return report;
    }

    let mut muxed = Vec::new();
    pkt::write_band_chunks(&mut muxed, SidebandChannel::Data, &report);
    if !caps.quiet {
        for msg in progress_messages {
            let line = format!("{}\n", sanitize_report_text(msg));
            pkt::write_band_chunks(&mut muxed, SidebandChannel::Progress, line.as_bytes());
        }
    }
    pkt::write_flush(&mut muxed);
    muxed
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

fn parse_typed_oid(hex: &str, expected_format: ObjectFormat) -> Result<Oid, GitError> {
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

fn trim_lf(s: &str) -> &str {
    s.strip_suffix('\n').unwrap_or(s)
}

fn sanitize_report_text(s: &str) -> String {
    s.replace(['\r', '\n', '\0'], " ")
}
