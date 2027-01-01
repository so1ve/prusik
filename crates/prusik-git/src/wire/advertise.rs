use std::collections::BTreeMap;

use prusik_ports::RefSnapshot;
use prusik_types::{ObjectFormat, Oid, RefName};

use super::DEFAULT_AGENT;
use crate::pkt;

const V1_UPLOAD_CAPS_BASE: &str = "multi_ack_detailed no-done side-band-64k ofs-delta thin-pack include-tag shallow deepen-since deepen-not filter";
const RECEIVE_CAPS_BASE: &str =
    "report-status report-status-v2 delete-refs ofs-delta atomic side-band-64k push-options";

fn begin_service(service: &str) -> Vec<u8> {
    let mut out = Vec::new();
    pkt::write_line_truncated(&mut out, &format!("# service={service}"));
    pkt::write_flush(&mut out);

    out
}

fn public_refs(refs: &RefSnapshot) -> Vec<(&RefName, Oid)> {
    refs.refs
        .iter()
        .filter(|(name, _)| name.is_public())
        .map(|(name, &oid)| (name, oid))
        .collect()
}

fn write_peeled(out: &mut Vec<u8>, name: &RefName, peeled: &BTreeMap<RefName, Oid>) {
    if let Some(peeled_oid) = peeled.get(name) {
        pkt::write_line_truncated(out, &format!("{peeled_oid} {name}^{{}}"));
    }
}

fn finish_v1_advert(
    mut out: Vec<u8>,
    format: ObjectFormat,
    refs: &[(&RefName, Oid)],
    peeled: &BTreeMap<RefName, Oid>,
    first_caps: &str,
    empty_caps: &str,
) -> Vec<u8> {
    if let Some((&(first_name, first_oid), rest)) = refs.split_first() {
        pkt::write_line_truncated(&mut out, &format!("{first_oid} {first_name}\0{first_caps}"));
        write_peeled(&mut out, first_name, peeled);
        for &(name, target) in rest {
            pkt::write_line_truncated(&mut out, &format!("{target} {name}"));
            write_peeled(&mut out, name, peeled);
        }
    } else {
        pkt::write_line_truncated(
            &mut out,
            &format!("{} capabilities^{{}}\0{empty_caps}", format.null_oid()),
        );
    }

    pkt::write_flush(&mut out);

    out
}

/// Formats `GET info/refs?service=git-upload-pack` for protocol v2 (with HTTP
/// service wrapper).
pub fn advertise_upload_pack_v2(format: ObjectFormat, agent: Option<&str>) -> Vec<u8> {
    let mut out = begin_service("git-upload-pack");
    let agent = agent.unwrap_or(DEFAULT_AGENT);

    for line in [
        "version 2",
        &format!("agent={agent}"),
        "ls-refs=unborn",
        "fetch=shallow filter ref-in-want wait-for-done sideband-all",
        "bundle-uri",
        "object-info=size type",
        "server-option",
        &format!("object-format={}", format.capability()),
    ] {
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
    let mut out = begin_service("git-upload-pack");
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let refs_list = public_refs(refs);
    let base_caps = format!(
        "{V1_UPLOAD_CAPS_BASE} agent={agent} object-format={}",
        format.capability()
    );
    let symref_caps = format!("{base_caps} symref=HEAD:{head_ref}");

    if let Some(&oid) = refs.refs.get(&head_ref) {
        pkt::write_line_truncated(&mut out, &format!("{oid} HEAD\0{symref_caps}"));
        for &(name, target) in &refs_list {
            pkt::write_line_truncated(&mut out, &format!("{target} {name}"));
            write_peeled(&mut out, name, peeled);
        }

        pkt::write_flush(&mut out);

        out
    } else {
        finish_v1_advert(out, format, &refs_list, peeled, &base_caps, &symref_caps)
    }
}

/// Formats `GET info/refs?service=git-receive-pack` (protocol v0/v1 with HTTP
/// service wrapper).
pub fn advertise_receive_pack(
    format: ObjectFormat,
    refs: &RefSnapshot,
    agent: Option<&str>,
) -> Vec<u8> {
    let out = begin_service("git-receive-pack");
    let agent = agent.unwrap_or(DEFAULT_AGENT);
    let head_ref = refs.default_branch.head_ref();
    let caps = format!(
        "{RECEIVE_CAPS_BASE} agent={agent} object-format={} symref=HEAD:{head_ref}",
        format.capability()
    );
    let refs_list = public_refs(refs);

    finish_v1_advert(out, format, &refs_list, &BTreeMap::new(), &caps, &caps)
}
