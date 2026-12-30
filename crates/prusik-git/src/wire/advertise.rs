use std::collections::BTreeMap;

use prusik_ports::RefSnapshot;
use prusik_types::{ObjectFormat, Oid, RefName};

use super::DEFAULT_AGENT;
use crate::pkt;

const V1_UPLOAD_CAPS_BASE: &str =
    "multi_ack_detailed no-done side-band-64k ofs-delta shallow deepen-since deepen-not filter";
const RECEIVE_CAPS_BASE: &str =
    "report-status report-status-v2 delete-refs ofs-delta atomic side-band-64k push-options";

/// Formats `GET info/refs?service=git-upload-pack` for protocol v2 (with HTTP
/// service wrapper).
pub fn advertise_upload_pack_v2(format: ObjectFormat, agent: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_line_truncated(&mut out, "# service=git-upload-pack");
    pkt::write_flush(&mut out);
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let lines = [
        "version 2".to_string(),
        format!("agent={agent}"),
        "ls-refs=unborn".to_string(),
        "fetch=shallow filter wait-for-done sideband-all".to_string(),
        "object-info=size type".to_string(),
        "server-option".to_string(),
        format!("object-format={}", format.capability()),
    ];
    for line in &lines {
        pkt::write_line_truncated(&mut out, line);
    }
    pkt::write_flush(&mut out);
    out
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
    pkt::write_line_truncated(&mut out, "# service=git-upload-pack");
    pkt::write_flush(&mut out);
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let head_oid = refs.refs.get(&head_ref).copied();
    let public_refs: Vec<(&RefName, Oid)> = refs
        .refs
        .iter()
        .filter(|(name, _)| name.is_public())
        .map(|(name, &oid)| (name, oid))
        .collect();

    let base_caps = format!(
        "{V1_UPLOAD_CAPS_BASE} agent={agent} object-format={}",
        format.capability()
    );

    if let Some(oid) = head_oid {
        let caps = format!("{base_caps} symref=HEAD:{head_ref}");
        let line = format!("{oid} HEAD\0{caps}");
        pkt::write_line_truncated(&mut out, &line);
        for (name, target) in public_refs {
            pkt::write_line_truncated(&mut out, &format!("{target} {name}"));
            if let Some(peeled_oid) = peeled.get(name) {
                pkt::write_line_truncated(&mut out, &format!("{peeled_oid} {name}^{{}}"));
            }
        }
    } else if let Some(((first_name, first_oid), rest)) = public_refs.split_first() {
        let line = format!("{first_oid} {first_name}\0{base_caps}");
        pkt::write_line_truncated(&mut out, &line);
        if let Some(peeled_oid) = peeled.get(*first_name) {
            pkt::write_line_truncated(&mut out, &format!("{peeled_oid} {first_name}^{{}}"));
        }
        for (name, target) in rest {
            pkt::write_line_truncated(&mut out, &format!("{target} {name}"));
            if let Some(peeled_oid) = peeled.get(*name) {
                pkt::write_line_truncated(&mut out, &format!("{peeled_oid} {name}^{{}}"));
            }
        }
    } else {
        let line = format!(
            "{} capabilities^{{}}\0{base_caps} symref=HEAD:{head_ref}",
            format.null_oid()
        );
        pkt::write_line_truncated(&mut out, &line);
    }
    pkt::write_flush(&mut out);
    out
}

/// Formats `GET info/refs?service=git-receive-pack` (protocol v0/v1 with HTTP
/// service wrapper).
pub fn advertise_receive_pack(
    format: ObjectFormat,
    refs: &RefSnapshot,
    agent: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_line_truncated(&mut out, "# service=git-receive-pack");
    pkt::write_flush(&mut out);
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let caps = format!(
        "{RECEIVE_CAPS_BASE} agent={agent} object-format={} symref=HEAD:{head_ref}",
        format.capability()
    );
    let public_refs: Vec<(&RefName, Oid)> = refs
        .refs
        .iter()
        .filter(|(name, _)| name.is_public())
        .map(|(name, &oid)| (name, oid))
        .collect();

    if let Some(((first_name, first_oid), rest)) = public_refs.split_first() {
        pkt::write_line_truncated(&mut out, &format!("{first_oid} {first_name}\0{caps}"));
        for (name, target) in rest {
            pkt::write_line_truncated(&mut out, &format!("{target} {name}"));
        }
    } else {
        pkt::write_line_truncated(
            &mut out,
            &format!("{} capabilities^{{}}\0{caps}", format.null_oid()),
        );
    }
    pkt::write_flush(&mut out);
    out
}
