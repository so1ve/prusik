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
        .filter(|(name, _)| name.is_public())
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
        .filter(|(name, _)| name.is_public())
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
