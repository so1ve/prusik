use prusik_ports::{ReceivePackCaps, RefUpdate};
use prusik_types::{ObjectFormat, Oid, RefName, RefTransition};

use super::{parse_typed_oid, sanitize_report_text, sanitize_truncated, trim_lf};
use crate::error::GitError;
use crate::pkt::{self, PktLine, SidebandChannel};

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
    pub caps: ReceivePackCaps,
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

    let mut caps = ReceivePackCaps::default();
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
            Ok(name) if name.is_reserved() => RefClassification::Reserved(name),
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
) -> Result<ReceivePackCaps, GitError> {
    let text = trim_lf(
        std::str::from_utf8(cap_bytes)
            .map_err(|_| GitError::Protocol("non-UTF-8 receive-pack capabilities".into()))?,
    );
    let mut caps = ReceivePackCaps::default();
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
    caps: &ReceivePackCaps,
    progress_messages: &[String],
) -> Vec<u8> {
    let mut report = Vec::new();
    match unpack_result {
        Ok(()) => pkt::write_line_truncated(&mut report, "unpack ok"),
        Err(reason) => {
            let clean = sanitize_truncated(reason, pkt::MAX_PKT_DATA - "unpack \n".len());
            pkt::write_line_truncated(&mut report, &format!("unpack {clean}"));
        }
    }
    for status in ref_statuses {
        let line = match &status.error {
            None => {
                let clean_ref =
                    sanitize_truncated(&status.ref_name, pkt::MAX_PKT_DATA - "ok \n".len());
                format!("ok {clean_ref}")
            }
            Some(reason) => {
                // Reserve space for `ng <ref> <reason>\n` so an oversized
                // invalid ref name cannot crowd out the rejection reason.
                let payload_budget = pkt::MAX_PKT_DATA - "ng  \n".len();
                let reason_reserve = reason.len().min(1024);
                let ref_budget = payload_budget.saturating_sub(reason_reserve);
                let clean_ref = sanitize_truncated(&status.ref_name, ref_budget);
                let reason_budget = payload_budget.saturating_sub(clean_ref.len());
                let clean_reason = sanitize_truncated(reason, reason_budget);
                format!("ng {clean_ref} {clean_reason}")
            }
        };
        pkt::write_line_truncated(&mut report, &line);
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
