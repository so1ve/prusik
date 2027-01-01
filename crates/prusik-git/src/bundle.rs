//! Git bundle v2 (SHA-1) and v3 (SHA-256) encoder for self-contained L1 base
//! packs served via Protocol v2 `bundle-uri`.

use std::fmt::Write;

use bytes::Bytes;
use prusik_ports::RefSnapshot;
use prusik_types::{ObjectFormat, RepoDid};

/// Canonical object-store key for a repository's prebuilt L1 Git bundle.
pub fn bundle_object_key(repo: &RepoDid, pack_id: &str) -> String {
    format!("bundles/{repo}/{pack_id}.bundle")
}

/// Encodes a self-contained Git bundle (v2 for SHA-1, v3 with
/// `@object-format=sha256` for SHA-256) wrapping `pack_bytes` with all public
/// non-null refs (plus `HEAD` when the default branch exists).
///
/// Returns `None` when `refs` contains no public non-null refs or `pack_bytes`
/// is empty.
pub fn encode_git_bundle(
    format: ObjectFormat,
    refs: &RefSnapshot,
    pack_bytes: &[u8],
) -> Option<Bytes> {
    if pack_bytes.is_empty() {
        return None;
    }

    let mut header = String::new();
    match format {
        ObjectFormat::Sha1 => header.push_str("# v2 git bundle\n"),
        ObjectFormat::Sha256 => {
            header.push_str("# v3 git bundle\n");
            header.push_str("@object-format=sha256\n");
        }
    }

    let mut ref_count = 0usize;
    let head_ref = refs.default_branch.head_ref();
    if let Some(&head_oid) = refs.refs.get(&head_ref)
        && !head_oid.is_null()
    {
        let _ = writeln!(header, "{head_oid} HEAD");
        ref_count += 1;
    }

    for (name, &oid) in &refs.refs {
        if !name.is_public() || oid.is_null() {
            continue;
        }
        let _ = writeln!(header, "{oid} {name}");
        ref_count += 1;
    }

    if ref_count == 0 {
        return None;
    }

    header.push('\n');
    let mut out = Vec::with_capacity(header.len() + pack_bytes.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(pack_bytes);

    Some(Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use prusik_types::{BranchName, Oid, RefName};

    use super::*;

    fn snapshot(entries: &[(&str, Oid)]) -> RefSnapshot {
        RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: entries
                .iter()
                .map(|&(k, v)| (RefName::new(k).unwrap(), v))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn encodes_v2_sha1_and_v3_sha256_bundles_hiding_reserved_refs() {
        let sha1 = Oid::from_bytes(&[0x11; 20]).unwrap();
        let keep = Oid::from_bytes(&[0x22; 20]).unwrap();
        let snap1 = snapshot(&[("refs/heads/main", sha1), ("refs/tngl/keep/p1", keep)]);
        let expected1 = format!("# v2 git bundle\n{sha1} HEAD\n{sha1} refs/heads/main\n\nPACK...");
        assert_eq!(
            encode_git_bundle(ObjectFormat::Sha1, &snap1, b"PACK...")
                .unwrap()
                .as_ref(),
            expected1.as_bytes()
        );

        let sha256 = Oid::from_bytes(&[0x33; 32]).unwrap();
        let snap256 = snapshot(&[("refs/heads/main", sha256)]);
        let expected256 = format!(
            "# v3 git bundle\n@object-format=sha256\n{sha256} HEAD\n{sha256} refs/heads/main\n\nPACK256"
        );

        assert_eq!(
            encode_git_bundle(ObjectFormat::Sha256, &snap256, b"PACK256")
                .unwrap()
                .as_ref(),
            expected256.as_bytes()
        );

        assert!(encode_git_bundle(ObjectFormat::Sha1, &snapshot(&[]), b"PACK").is_none());
        assert!(encode_git_bundle(ObjectFormat::Sha1, &snap1, b"").is_none());
    }
}
