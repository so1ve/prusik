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

    #[test]
    fn encodes_v2_sha1_and_v3_sha256_bundles_hiding_reserved_refs() {
        let sha1 = Oid::from_bytes(&[0x11; 20]).unwrap();
        let keep = Oid::from_bytes(&[0x22; 20]).unwrap();
        let mut refs = BTreeMap::new();
        refs.insert(RefName::new("refs/heads/main").unwrap(), sha1);
        refs.insert(RefName::new("refs/tngl/keep/p1").unwrap(), keep);
        let snap = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs,
        };

        let bundle = encode_git_bundle(ObjectFormat::Sha1, &snap, b"PACK...").unwrap();
        let expected = format!("# v2 git bundle\n{sha1} HEAD\n{sha1} refs/heads/main\n\nPACK...");
        assert_eq!(bundle.as_ref(), expected.as_bytes());

        let sha256 = Oid::from_bytes(&[0x33; 32]).unwrap();
        let mut refs256 = BTreeMap::new();
        refs256.insert(RefName::new("refs/heads/main").unwrap(), sha256);
        let snap256 = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: refs256,
        };
        let bundle256 = encode_git_bundle(ObjectFormat::Sha256, &snap256, b"PACK256").unwrap();
        let expected256 = format!(
            "# v3 git bundle\n@object-format=sha256\n{sha256} HEAD\n{sha256} refs/heads/main\n\nPACK256"
        );
        assert_eq!(bundle256.as_ref(), expected256.as_bytes());
    }

    #[test]
    fn returns_none_for_empty_refs_or_empty_pack() {
        let empty = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        assert!(encode_git_bundle(ObjectFormat::Sha1, &empty, b"PACK").is_none());

        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::new("refs/heads/main").unwrap(),
            Oid::from_bytes(&[0x11; 20]).unwrap(),
        );
        let snap = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs,
        };
        assert!(encode_git_bundle(ObjectFormat::Sha1, &snap, b"").is_none());
    }
}
