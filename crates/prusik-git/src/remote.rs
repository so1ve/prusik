use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use prusik_ports::{HttpClient, HttpRequest, RemoteSyncAuth};
use prusik_types::{BranchName, ObjectFormat, Oid, PackLimits};
use url::Url;

use crate::error::GitError;
use crate::pack_format::{PACK_HEADER_LEN, PACK_MAGIC, empty_pack};
use crate::pkt::{self, PktLine, SidebandChannel};
use crate::wire::{DEFAULT_AGENT, decode_utf8_line, parse_typed_oid, trim_lf_bytes};

pub const GIT_PROTOCOL_HEADER: HeaderName = HeaderName::from_static("git-protocol");
pub const GIT_PROTOCOL_V2: &str = "version=2";
pub const UPLOAD_PACK_REQUEST_MIME: &str = "application/x-git-upload-pack-request";
pub const UPLOAD_PACK_RESULT_MIME: &str = "application/x-git-upload-pack-result";
pub const UPLOAD_PACK_ADVERT_MIME: &str = "application/x-git-upload-pack-advertisement";
pub const RECEIVE_PACK_REQUEST_MIME: &str = "application/x-git-receive-pack-request";
pub const RECEIVE_PACK_RESULT_MIME: &str = "application/x-git-receive-pack-result";
pub const RECEIVE_PACK_ADVERT_MIME: &str = "application/x-git-receive-pack-advertisement";
pub const UPLOAD_ARCHIVE_REQUEST_MIME: &str = "application/x-git-upload-archive-request";
pub const UPLOAD_ARCHIVE_RESULT_MIME: &str = "application/x-git-upload-archive-result";

/// Git Smart HTTP wire protocol version negotiated with a remote server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteProtocol {
    V1,
    V2,
}

/// A single Git reference discovered from a remote repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRef {
    /// Full ref name (e.g. `"HEAD"`, `"refs/heads/main"`, `"refs/tags/v1.0"`).
    pub name: String,
    /// Target object ID, or `None` for an `unborn` HEAD on an empty repository.
    pub oid: Option<Oid>,
    /// Peeled target OID for an annotated tag, if advertised.
    pub peeled: Option<Oid>,
}

/// Result of Smart HTTP ref discovery against a remote Git server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDiscovery {
    pub protocol: RemoteProtocol,
    pub object_format: ObjectFormat,
    /// Capabilities advertised by the server (e.g. `"ofs-delta"`,
    /// `"side-band-64k"`, `"ls-refs=unborn"`, `"object-format=sha256"`).
    pub capabilities: Vec<String>,
    /// Symbolic target of `HEAD` if advertised (e.g. `"refs/heads/main"`).
    pub head_symref: Option<String>,
    /// All advertised references (including `HEAD` when reported).
    pub refs: Vec<RemoteRef>,
}

impl RemoteDiscovery {
    /// Returns `true` if the server advertised capability `name` (either as a
    /// bare token `"name"` or key-value `"name=..."`).
    fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|cap| {
            cap == name
                || cap
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('='))
        })
    }

    /// Returns the value portion `<val>` of a `"<name>=<val>"` server
    /// capability if present.
    fn capability_value(&self, name: &str) -> Option<&str> {
        self.capabilities.iter().find_map(|cap| {
            cap.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
        })
    }

    /// Returns `true` if the server advertised `ls-refs=unborn`.
    fn ls_refs_has_unborn(&self) -> bool {
        self.capability_value("ls-refs")
            .is_some_and(|v| v.split_whitespace().any(|tok| tok == "unborn"))
    }

    /// Returns `true` if the remote repository currently has no OID-bearing
    /// references (e.g., an empty or unborn repository).
    pub fn is_empty(&self) -> bool {
        !self.refs.iter().any(|r| r.oid.is_some())
    }

    /// Extracts the default branch name from `head_symref` or by matching
    /// `HEAD`'s OID against advertised `refs/heads/*` refs.
    pub fn default_branch(&self) -> Option<BranchName> {
        if let Some(symref) = &self.head_symref
            && let Some(branch) = symref
                .strip_prefix("refs/heads/")
                .and_then(|name| BranchName::new(name).ok())
        {
            return Some(branch);
        }
        let head_oid = self
            .refs
            .iter()
            .find(|r| r.name == "HEAD")
            .and_then(|r| r.oid)?;
        self.refs.iter().find_map(|r| {
            if r.oid == Some(head_oid) {
                r.name
                    .strip_prefix("refs/heads/")
                    .and_then(|name| BranchName::new(name).ok())
            } else {
                None
            }
        })
    }
}

struct RemoteClient<'a> {
    http: &'a dyn HttpClient,
    url: &'a Url,
    auth: &'a RemoteSyncAuth,
}

impl RemoteClient<'_> {
    async fn get_info_refs(&self) -> Result<Bytes, GitError> {
        let info_url = endpoint_url(self.url, "info/refs", Some("service=git-upload-pack"))?;
        let mut req = HttpRequest::get(info_url);
        apply_common_headers(&mut req, self.auth, true)?;
        req.headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(UPLOAD_PACK_ADVERT_MIME),
        );

        let resp = self.http.execute(req).await?;
        if !resp.status.is_success() {
            return Err(http_status_error("info/refs", resp.status, &resp.body));
        }
        Ok(resp.body)
    }

    async fn post_upload_pack(
        &self,
        stage: &str,
        body: Vec<u8>,
        protocol_v2: bool,
        max_response_bytes: Option<u64>,
    ) -> Result<Bytes, GitError> {
        let upload_url = endpoint_url(self.url, "git-upload-pack", None)?;
        let mut req = HttpRequest::post(upload_url, Bytes::from(body));
        if let Some(limit) = max_response_bytes {
            req = req.with_max_response_bytes(limit);
        }
        apply_common_headers(&mut req, self.auth, protocol_v2)?;
        req.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(UPLOAD_PACK_REQUEST_MIME),
        );
        req.headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(UPLOAD_PACK_RESULT_MIME),
        );

        let resp = self.http.execute(req).await?;
        if !resp.status.is_success() {
            return Err(http_status_error(stage, resp.status, &resp.body));
        }
        Ok(resp.body)
    }

    async fn discover_v2_ls_refs(&self, cap_lines: &[&[u8]]) -> Result<RemoteDiscovery, GitError> {
        let mut capabilities = Vec::with_capacity(cap_lines.len());
        let mut object_format = ObjectFormat::Sha1;

        for raw in cap_lines {
            let line = decode_remote_line(raw)?;
            if line.is_empty() {
                continue;
            }
            if let Some(val) = line.strip_prefix("object-format=") {
                object_format = ObjectFormat::from_capability(val).ok_or_else(|| {
                    GitError::Protocol(format!("remote advertised unknown object-format={val}"))
                })?;
            }
            capabilities.push(line.to_string());
        }

        let mut discovery = RemoteDiscovery {
            protocol: RemoteProtocol::V2,
            object_format,
            capabilities,
            head_symref: None,
            refs: Vec::new(),
        };

        let mut body = write_v2_command_header("ls-refs", &discovery)?;
        pkt::write_str(&mut body, "peel\n")?;
        pkt::write_str(&mut body, "symrefs\n")?;
        if discovery.ls_refs_has_unborn() {
            pkt::write_str(&mut body, "unborn\n")?;
        }
        pkt::write_flush(&mut body);

        let resp_body = self.post_upload_pack("ls-refs", body, true, None).await?;
        for frame in pkt::parse_pkt_lines(&resp_body, None) {
            let (pkt, _) = frame?;
            match pkt {
                PktLine::Flush | PktLine::ResponseEnd => break,
                PktLine::Delim => continue,
                PktLine::Data(raw) => {
                    if let Some((remote_ref, head_symref)) = parse_ls_refs_line(raw, object_format)?
                    {
                        if let Some(symref) = head_symref {
                            discovery.head_symref = Some(symref);
                        }
                        discovery.refs.push(remote_ref);
                    }
                }
            }
        }

        Ok(discovery)
    }

    async fn fetch_v2_pack(
        &self,
        discovery: &RemoteDiscovery,
        wants: &[Oid],
        haves: &[Oid],
        limits: &PackLimits,
    ) -> Result<Bytes, GitError> {
        let mut body = write_v2_command_header("fetch", discovery)?;
        pkt::write_str(&mut body, "ofs-delta\n")?;
        pkt::write_str(&mut body, "no-progress\n")?;
        for oid in wants {
            pkt::write_str(&mut body, &format!("want {oid}\n"))?;
        }
        for oid in haves {
            pkt::write_str(&mut body, &format!("have {oid}\n"))?;
        }
        pkt::write_str(&mut body, "done\n")?;
        pkt::write_flush(&mut body);

        let resp_body = self
            .post_upload_pack(
                "v2 fetch",
                body,
                true,
                Some(upload_pack_response_limit(limits.max_pack_bytes)),
            )
            .await?;

        parse_v2_fetch_response(&resp_body, limits)
    }

    async fn fetch_v1_pack(
        &self,
        discovery: &RemoteDiscovery,
        wants: &[Oid],
        haves: &[Oid],
        limits: &PackLimits,
    ) -> Result<Bytes, GitError> {
        let mut caps = Vec::new();
        let use_sideband = if discovery.has_capability("side-band-64k") {
            caps.push("side-band-64k".to_string());
            true
        } else if discovery.has_capability("side-band") {
            caps.push("side-band".to_string());
            true
        } else {
            false
        };
        if discovery.has_capability("ofs-delta") {
            caps.push("ofs-delta".to_string());
        }
        if discovery.has_capability("no-progress") {
            caps.push("no-progress".to_string());
        }
        if discovery.has_capability("object-format") {
            caps.push(format!(
                "object-format={}",
                discovery.object_format.capability()
            ));
        }
        if discovery.has_capability("agent") {
            caps.push(format!("agent={DEFAULT_AGENT}"));
        }

        let mut body = Vec::new();
        for (idx, oid) in wants.iter().enumerate() {
            if idx == 0 && !caps.is_empty() {
                pkt::write_str(&mut body, &format!("want {oid} {}\n", caps.join(" ")))?;
            } else {
                pkt::write_str(&mut body, &format!("want {oid}\n"))?;
            }
        }
        pkt::write_flush(&mut body);
        for oid in haves {
            pkt::write_str(&mut body, &format!("have {oid}\n"))?;
        }
        pkt::write_str(&mut body, "done\n")?;

        let resp_body = self
            .post_upload_pack(
                "v1 upload-pack",
                body,
                false,
                Some(upload_pack_response_limit(limits.max_pack_bytes)),
            )
            .await?;

        parse_v1_upload_pack_response(&resp_body, use_sideband, limits)
    }
}

/// Discovers protocol version, object format, capabilities, and advertised
/// references of a remote Git repository via Smart HTTP.
///
/// Issues `GET <url>/info/refs?service=git-upload-pack` with
/// `Git-Protocol: version=2`. When the remote responds with protocol v2
/// capabilities, automatically follows up with `POST <url>/git-upload-pack`
/// running `command=ls-refs` (`peel`, `symrefs`, and `unborn` when supported).
/// Otherwise parses the protocol v0/v1 ref advertisement directly.
///
/// All network calls flow through `http`, automatically inheriting SSRF
/// protection on both native and Cloudflare Workers WASM targets.
pub async fn discover_remote_refs(
    http: &dyn HttpClient,
    url: &Url,
    auth: &RemoteSyncAuth,
) -> Result<RemoteDiscovery, GitError> {
    let client = RemoteClient { http, url, auth };
    let body = client.get_info_refs().await?;

    let advert_lines = parse_info_refs_lines(&body)?;
    if let Some(first) = advert_lines.first()
        && trim_lf_bytes(first) == b"version 2"
    {
        return client.discover_v2_ls_refs(&advert_lines[1..]).await;
    }

    parse_v1_discovery(&advert_lines)
}

/// Fetches a Git PACK v2 from a remote repository via Smart HTTP.
///
/// Speaks protocol v2 `command=fetch` (`ofs-delta`, `no-progress`, `want`,
/// `have`, `done`) when `discovery.protocol == RemoteProtocol::V2`, or falls
/// back to protocol v1 `git-upload-pack` otherwise. Strips sideband channel 1
/// (`Data`), ignores channel 2 (`Progress`), surfaces channel 3 (`Error`) and
/// `ERR` frames as [`GitError::Protocol`], and enforces
/// `limits.max_pack_bytes`.
///
/// Returns a valid 0-object empty PACK v2 with zero HTTP calls when `wants` is
/// empty (e.g., for an empty remote repository).
pub async fn fetch_remote_pack(
    http: &dyn HttpClient,
    url: &Url,
    auth: &RemoteSyncAuth,
    discovery: &RemoteDiscovery,
    wants: &[Oid],
    haves: &[Oid],
    limits: &PackLimits,
) -> Result<Bytes, GitError> {
    let format = discovery.object_format;
    let unique_wants = validate_unique_oids(wants, format)?;
    let unique_haves = validate_unique_oids(haves, format)?;

    if unique_wants.is_empty() {
        let (pack, _) = empty_pack(format);
        limits.check_pack_bytes(pack.len() as u64)?;

        return Ok(pack);
    }

    let client = RemoteClient { http, url, auth };
    let pack = match discovery.protocol {
        RemoteProtocol::V2 => {
            client
                .fetch_v2_pack(discovery, &unique_wants, &unique_haves, limits)
                .await?
        }
        RemoteProtocol::V1 => {
            client
                .fetch_v1_pack(discovery, &unique_wants, &unique_haves, limits)
                .await?
        }
    };

    let min_pack_len = PACK_HEADER_LEN + format.hash_len();
    if pack.len() < min_pack_len || !pack.starts_with(PACK_MAGIC) {
        return Err(GitError::Pack(
            "remote upload-pack response did not contain a valid Git PACK".into(),
        ));
    }
    limits.check_pack_bytes(pack.len() as u64)?;

    Ok(pack)
}

fn validate_unique_oids(oids: &[Oid], format: ObjectFormat) -> Result<Vec<Oid>, GitError> {
    let mut seen = HashSet::with_capacity(oids.len());
    let mut unique = Vec::with_capacity(oids.len());
    for &oid in oids {
        if oid.format() != format {
            return Err(GitError::UnsupportedObjectFormat {
                expected: format,
                actual: oid.format(),
            });
        }
        if !oid.is_null() && seen.insert(oid) {
            unique.push(oid);
        }
    }
    Ok(unique)
}

fn parse_ls_refs_line(
    raw: &[u8],
    object_format: ObjectFormat,
) -> Result<Option<(RemoteRef, Option<String>)>, GitError> {
    let line = decode_remote_line(raw)?;
    if let Some(err_msg) = line.strip_prefix("ERR ") {
        return Err(GitError::Protocol(format!(
            "remote ls-refs error: {}",
            err_msg.trim()
        )));
    }
    if line.is_empty() {
        return Ok(None);
    }

    let mut parts = line.split(' ');
    let oid_or_unborn = parts
        .next()
        .ok_or_else(|| GitError::Protocol("malformed ls-refs response line".into()))?;
    let ref_name = parts
        .next()
        .ok_or_else(|| GitError::Protocol("missing ref name in ls-refs line".into()))?;
    if ref_name.is_empty() {
        return Err(GitError::Protocol("empty ref name in ls-refs line".into()));
    }

    let oid = if oid_or_unborn == "unborn" {
        None
    } else {
        Some(parse_typed_oid(oid_or_unborn, object_format)?)
    };

    let mut peeled = None;
    let mut head_symref = None;
    for attr in parts {
        if let Some(target) = attr.strip_prefix("symref-target:") {
            if ref_name == "HEAD" {
                head_symref = Some(target.to_string());
            }
        } else if let Some(peel_hex) = attr.strip_prefix("peeled:") {
            peeled = Some(parse_typed_oid(peel_hex, object_format)?);
        }
    }

    Ok(Some((
        RemoteRef {
            name: ref_name.to_string(),
            oid,
            peeled,
        },
        head_symref,
    )))
}

fn parse_v1_discovery(lines: &[&[u8]]) -> Result<RemoteDiscovery, GitError> {
    let Some((&first_raw, rest)) = lines.split_first() else {
        return Ok(RemoteDiscovery {
            protocol: RemoteProtocol::V1,
            object_format: ObjectFormat::Sha1,
            capabilities: Vec::new(),
            head_symref: None,
            refs: Vec::new(),
        });
    };

    let (first_ref_bytes, cap_bytes) = match first_raw.iter().position(|&b| b == 0) {
        Some(nul) => (&first_raw[..nul], Some(&first_raw[nul + 1..])),
        None => (first_raw, None),
    };

    let mut capabilities = Vec::new();
    let mut object_format = ObjectFormat::Sha1;
    let mut head_symref = None;

    if let Some(cap_bytes) = cap_bytes {
        let cap_text = decode_remote_line(cap_bytes)?;
        for token in cap_text.split_whitespace() {
            if let Some(val) = token.strip_prefix("object-format=") {
                object_format = ObjectFormat::from_capability(val).ok_or_else(|| {
                    GitError::Protocol(format!("remote advertised unknown object-format={val}"))
                })?;
            } else if let Some(target) = token.strip_prefix("symref=HEAD:") {
                head_symref = Some(target.to_string());
            }
            capabilities.push(token.to_string());
        }
    }

    let mut refs: Vec<RemoteRef> = Vec::new();

    // Parse first ref line (ignoring the empty-repo `capabilities^{}`
    // placeholder).
    let first_ref_line = decode_remote_line(first_ref_bytes)?;
    if let Some(err_msg) = first_ref_line.strip_prefix("ERR ") {
        return Err(GitError::Protocol(format!(
            "remote info/refs error: {}",
            err_msg.trim()
        )));
    }
    if !first_ref_line.is_empty() {
        let (oid_hex, ref_name) = split_v1_ref_line(first_ref_line)?;
        let oid = parse_typed_oid(oid_hex, object_format)?;
        if ref_name != "capabilities^{}" {
            refs.push(RemoteRef {
                name: ref_name.to_string(),
                oid: Some(oid),
                peeled: None,
            });
        }
    }

    for &raw in rest {
        let line = decode_remote_line(raw)?;
        if line.is_empty() {
            continue;
        }
        let (oid_hex, ref_name) = split_v1_ref_line(line)?;
        let oid = parse_typed_oid(oid_hex, object_format)?;
        if let Some(base_ref) = ref_name.strip_suffix("^{}") {
            if let Some(prev) = refs.iter_mut().rev().find(|r| r.name == base_ref) {
                prev.peeled = Some(oid);
            }
        } else {
            refs.push(RemoteRef {
                name: ref_name.to_string(),
                oid: Some(oid),
                peeled: None,
            });
        }
    }

    Ok(RemoteDiscovery {
        protocol: RemoteProtocol::V1,
        object_format,
        capabilities,
        head_symref,
        refs,
    })
}

fn parse_v2_fetch_response(body: &[u8], limits: &PackLimits) -> Result<Bytes, GitError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Header,
        Packfile,
        Other,
    }

    let mut section = Section::Header;
    let mut saw_packfile = false;
    let mut pack_buf = Vec::new();

    for frame in pkt::parse_pkt_lines(body, None) {
        let (pkt, _) = frame?;
        match pkt {
            PktLine::Flush | PktLine::ResponseEnd => break,
            PktLine::Delim => {
                section = Section::Header;
            }
            PktLine::Data(raw) => {
                // Handle sideband framing inside `packfile` (and tolerate
                // `sideband-all` frames on section headers too).
                if section == Section::Packfile {
                    let (channel, data) = pkt::parse_sideband(raw)?;
                    handle_sideband_frame(channel, data, &mut pack_buf, limits)?;
                    continue;
                }

                let inner = match raw.first().copied().and_then(SidebandChannel::from_byte) {
                    Some(SidebandChannel::Data) => &raw[1..],
                    Some(SidebandChannel::Progress) => continue,
                    Some(SidebandChannel::Error) => {
                        let msg = String::from_utf8_lossy(&raw[1..]).trim().to_string();

                        return Err(GitError::Protocol(format!("remote error: {msg}")));
                    }
                    None => raw,
                };

                check_remote_err_prefix(inner)?;

                if section == Section::Header {
                    let header_name = trim_lf_bytes(inner);
                    if header_name == b"packfile" {
                        section = Section::Packfile;
                        saw_packfile = true;
                    } else {
                        section = Section::Other;
                    }
                }
            }
        }
    }

    if !saw_packfile {
        return Err(GitError::Protocol(
            "remote v2 fetch response missing packfile section".into(),
        ));
    }

    Ok(Bytes::from(pack_buf))
}

fn parse_v1_upload_pack_response(
    body: &Bytes,
    use_sideband: bool,
    limits: &PackLimits,
) -> Result<Bytes, GitError> {
    let mut pos = 0usize;
    let mut in_sideband = false;
    let mut pack_buf = Vec::new();

    while pos < body.len() {
        // Non-sideband servers emit raw `PACK...` immediately after NAK/ACK.
        if !in_sideband && body[pos..].starts_with(PACK_MAGIC) {
            let raw_pack = body.slice(pos..);
            limits.check_pack_bytes(raw_pack.len() as u64)?;

            return Ok(raw_pack);
        }

        let Some(frame) = pkt::parse_pkt_lines(&body[pos..], None).next() else {
            break;
        };
        let (pkt, consumed) = frame?;
        pos += consumed;

        match pkt {
            PktLine::Flush => {
                if in_sideband {
                    break;
                }
            }
            PktLine::Delim | PktLine::ResponseEnd => {
                return Err(GitError::Protocol(
                    "unexpected v2 control packet in v1 upload-pack response".into(),
                ));
            }
            PktLine::Data(raw) => {
                if in_sideband {
                    let (channel, data) = pkt::parse_sideband(raw)?;
                    handle_sideband_frame(channel, data, &mut pack_buf, limits)?;
                    continue;
                }

                if use_sideband
                    && let Some(channel) = raw.first().copied().and_then(SidebandChannel::from_byte)
                {
                    in_sideband = true;
                    handle_sideband_frame(channel, &raw[1..], &mut pack_buf, limits)?;
                    continue;
                }

                let line = trim_lf_bytes(raw);
                check_remote_err_prefix(line)?;
                // Consume standard v1 negotiation lines (`NAK`, `ACK ...`,
                // `shallow ...`, `unshallow ...`).
                if line == b"NAK"
                    || line.starts_with(b"ACK ")
                    || line.starts_with(b"shallow ")
                    || line.starts_with(b"unshallow ")
                {
                    continue;
                }

                return Err(GitError::Protocol(format!(
                    "unexpected v1 upload-pack line: {}",
                    String::from_utf8_lossy(line)
                )));
            }
        }
    }

    Ok(Bytes::from(pack_buf))
}

fn parse_info_refs_lines(body: &[u8]) -> Result<Vec<&[u8]>, GitError> {
    let mut frames = pkt::parse_pkt_lines(body, None).peekable();

    // Check for the Smart HTTP `# service=git-upload-pack` preamble.
    let mut skip_to_flush = false;
    if let Some(Ok((PktLine::Data(payload), _))) = frames.peek()
        && payload.starts_with(b"# ")
    {
        let line = trim_lf_bytes(payload);
        if line != b"# service=git-upload-pack" {
            return Err(GitError::Protocol(format!(
                "unexpected Smart HTTP service preamble: {}",
                String::from_utf8_lossy(line)
            )));
        }
        skip_to_flush = true;
    }

    if skip_to_flush {
        let mut saw_flush = false;
        for frame in frames.by_ref() {
            let (pkt, _) = frame?;
            if pkt == PktLine::Flush {
                saw_flush = true;
                break;
            }
        }
        if !saw_flush {
            return Err(GitError::Protocol(
                "missing flush packet after Smart HTTP service preamble".into(),
            ));
        }
    }

    let mut lines = Vec::new();
    for frame in frames {
        let (pkt, _) = frame?;
        match pkt {
            PktLine::Flush | PktLine::ResponseEnd => break,
            PktLine::Delim => continue,
            PktLine::Data(payload) => lines.push(payload),
        }
    }

    Ok(lines)
}

fn endpoint_url(base: &Url, suffix: &str, query: Option<&str>) -> Result<Url, GitError> {
    if !matches!(base.scheme(), "http" | "https") {
        return Err(GitError::Protocol(format!(
            "unsupported remote URL scheme: {}",
            base.scheme()
        )));
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err(GitError::Protocol(
            "remote repository URL must not include query parameters or fragments".into(),
        ));
    }

    let mut url = base.clone();
    // Strip any accidental URL userinfo so credentials travel strictly via the
    // `Authorization` header.
    let _ = url.set_username("");
    let _ = url.set_password(None);

    let trimmed = url.path().trim_end_matches('/');
    let new_path = format!("{trimmed}/{suffix}");
    url.set_path(&new_path);
    url.set_query(query);

    Ok(url)
}

fn apply_common_headers(
    req: &mut HttpRequest,
    auth: &RemoteSyncAuth,
    protocol_v2: bool,
) -> Result<(), GitError> {
    req.headers
        .insert(header::USER_AGENT, HeaderValue::from_static(DEFAULT_AGENT));
    if protocol_v2 {
        req.headers
            .insert(GIT_PROTOCOL_HEADER, HeaderValue::from_static("version=2"));
    }
    match auth {
        RemoteSyncAuth::None => {}
        RemoteSyncAuth::Bearer { token } => {
            let val = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| GitError::Protocol("invalid Bearer authorization token".into()))?;
            req.headers.insert(header::AUTHORIZATION, val);
        }
        RemoteSyncAuth::Basic { username, password } => {
            let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
            let val = HeaderValue::from_str(&format!("Basic {encoded}"))
                .map_err(|_| GitError::Protocol("invalid Basic authorization header".into()))?;
            req.headers.insert(header::AUTHORIZATION, val);
        }
    }

    Ok(())
}

fn http_status_error(stage: &str, status: http::StatusCode, body: &[u8]) -> GitError {
    let detail = String::from_utf8_lossy(body);
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        GitError::Protocol(format!("remote {stage} failed with HTTP {status}"))
    } else {
        let preview: String = trimmed.chars().take(200).collect();
        GitError::Protocol(format!(
            "remote {stage} failed with HTTP {status}: {preview}"
        ))
    }
}

fn split_v1_ref_line(line: &str) -> Result<(&str, &str), GitError> {
    let (oid_hex, ref_name) = line
        .split_once(' ')
        .ok_or_else(|| GitError::Protocol(format!("malformed v1 ref line: {line:?}")))?;
    if ref_name.is_empty() {
        return Err(GitError::Protocol("empty ref name in v1 ref line".into()));
    }

    Ok((oid_hex, ref_name))
}

fn handle_sideband_frame(
    channel: SidebandChannel,
    data: &[u8],
    pack_buf: &mut Vec<u8>,
    limits: &PackLimits,
) -> Result<(), GitError> {
    match channel {
        SidebandChannel::Data => {
            let new_len = (pack_buf.len() as u64).saturating_add(data.len() as u64);
            limits.check_pack_bytes(new_len)?;
            pack_buf.extend_from_slice(data);

            Ok(())
        }
        SidebandChannel::Progress => Ok(()),
        SidebandChannel::Error => {
            let msg = String::from_utf8_lossy(data).trim().to_string();
            Err(GitError::Protocol(format!("remote error: {msg}")))
        }
    }
}

const fn upload_pack_response_limit(max_pack_bytes: u64) -> u64 {
    max_pack_bytes
        .saturating_add(max_pack_bytes.div_ceil(65_000).saturating_mul(16))
        .saturating_add(64 * 1024)
}

fn write_v2_command_header(
    command: &str,
    discovery: &RemoteDiscovery,
) -> Result<Vec<u8>, GitError> {
    let mut body = Vec::new();
    pkt::write_str(&mut body, &format!("command={command}\n"))?;
    pkt::write_str(&mut body, &format!("agent={DEFAULT_AGENT}\n"))?;
    if discovery.has_capability("object-format") {
        pkt::write_str(
            &mut body,
            &format!("object-format={}\n", discovery.object_format.capability()),
        )?;
    }
    pkt::write_delim(&mut body);
    Ok(body)
}

fn check_remote_err_prefix(line: &[u8]) -> Result<(), GitError> {
    if let Some(err_bytes) = line.strip_prefix(b"ERR ") {
        let msg = String::from_utf8_lossy(err_bytes).trim().to_string();
        return Err(GitError::Protocol(format!("remote error: {msg}")));
    }
    Ok(())
}

fn decode_remote_line(bytes: &[u8]) -> Result<&str, GitError> {
    decode_utf8_line(bytes, "line in remote Git response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_pack_response_limit_accounts_for_sideband_64k_framing_and_saturates() {
        let one_gib = 1024 * 1024 * 1024;
        let limit = upload_pack_response_limit(one_gib);
        assert!(
            limit > one_gib + 256 * 1024,
            "expected > 1 GiB + 256 KiB framing headroom, got {limit}"
        );
        assert_eq!(upload_pack_response_limit(u64::MAX), u64::MAX);
    }
}
