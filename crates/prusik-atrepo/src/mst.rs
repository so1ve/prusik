use std::collections::{BTreeMap, HashSet};
use std::ops::Bound;

use cid::Cid;
use ipld_core::ipld::Ipld;
use sha2::{Digest, Sha256};

use crate::{AtrepoError, cid_of, decode, encode, link, map};

/// Built ATProto Merkle Search Tree (MST) containing its root CID and all node
/// blocks.
#[derive(Debug, Clone)]
pub struct Tree {
    pub root: Cid,
    pub nodes: Vec<(Cid, Vec<u8>)>,
}

/// Computes the MST layer of `key`: fanout 4 (2 leading zero bits of
/// `SHA-256(key)` per layer).
pub fn layer(key: &str) -> u32 {
    let digest = Sha256::digest(key.as_bytes());
    let mut zeros = 0u32;
    for byte in digest {
        zeros += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    zeros / 2
}

struct Leaf<'a> {
    key: &'a str,
    value: Cid,
    layer: u32,
}

/// Builds a canonical ATProto MST from a sorted map of `<collection>/<rkey> ->
/// record CID`.
pub fn build(records: &BTreeMap<String, Cid>) -> Result<Tree, AtrepoError> {
    let leaves: Vec<Leaf<'_>> = records
        .iter()
        .map(|(key, value)| Leaf {
            key,
            value: *value,
            layer: layer(key),
        })
        .collect();
    let height = leaves.iter().map(|leaf| leaf.layer).max().unwrap_or(0);
    let mut nodes = Vec::new();
    let root = build_node(&leaves, height, &mut nodes)?;
    Ok(Tree { root, nodes })
}

fn build_node(
    leaves: &[Leaf<'_>],
    height: u32,
    nodes: &mut Vec<(Cid, Vec<u8>)>,
) -> Result<Cid, AtrepoError> {
    let subtrees = leaves
        .split(|leaf| leaf.layer >= height)
        .map(|run| {
            if run.is_empty() {
                Ok(None)
            } else {
                build_node(run, height - 1, nodes).map(Some)
            }
        })
        .collect::<Result<Vec<_>, AtrepoError>>()?;

    let entries = leaves.iter().filter(|leaf| leaf.layer >= height);
    let mut previous: &[u8] = &[];
    let encoded: Vec<Ipld> = entries
        .zip(&subtrees[1..])
        .map(|(leaf, right)| {
            let key = leaf.key.as_bytes();
            let shared = previous.iter().zip(key).take_while(|(a, b)| a == b).count();
            previous = key;
            map([
                ("k", Ipld::Bytes(key[shared..].to_vec())),
                ("p", Ipld::Integer(shared as i128)),
                ("t", link(*right)),
                ("v", Ipld::Link(leaf.value)),
            ])
        })
        .collect();

    let bytes = encode(&map([("e", Ipld::List(encoded)), ("l", link(subtrees[0]))]))?;
    let cid = cid_of(&bytes);
    nodes.push((cid, bytes));
    Ok(cid)
}

/// Decodes an MST from `root` and its block map back into sorted `(key ->
/// value_cid)` entries.
pub fn read_tree(
    root: Cid,
    blocks: &BTreeMap<Cid, Vec<u8>>,
) -> Result<BTreeMap<String, Cid>, AtrepoError> {
    let mut out = BTreeMap::new();
    read_node(root, blocks, &mut out)?;
    Ok(out)
}

fn read_node(
    cid: Cid,
    blocks: &BTreeMap<Cid, Vec<u8>>,
    out: &mut BTreeMap<String, Cid>,
) -> Result<(), AtrepoError> {
    let bytes = blocks
        .get(&cid)
        .ok_or_else(|| AtrepoError::Record(format!("missing MST node block {cid}")))?;
    let Ipld::Map(node) = decode(bytes)? else {
        return Err(AtrepoError::Record("MST node is not a CBOR map".into()));
    };

    if let Some(Ipld::Link(left)) = node.get("l") {
        read_node(*left, blocks, out)?;
    }

    let Ipld::List(entries) = node
        .get("e")
        .ok_or_else(|| AtrepoError::Record("MST node missing 'e' entries".into()))?
    else {
        return Err(AtrepoError::Record("MST node 'e' is not a list".into()));
    };

    let mut prev_key: Vec<u8> = Vec::new();
    for entry in entries {
        let Ipld::Map(fields) = entry else {
            return Err(AtrepoError::Record("MST entry is not a map".into()));
        };
        let prefix_len = match fields.get("p") {
            Some(Ipld::Integer(n)) => usize::try_from(*n)
                .map_err(|_| AtrepoError::Record("invalid MST prefix length".into()))?,
            _ => return Err(AtrepoError::Record("MST entry missing 'p'".into())),
        };
        let Some(Ipld::Bytes(suffix)) = fields.get("k") else {
            return Err(AtrepoError::Record("MST entry missing 'k'".into()));
        };
        let value = match fields.get("v") {
            Some(Ipld::Link(c)) => *c,
            _ => return Err(AtrepoError::Record("MST entry missing 'v'".into())),
        };
        if prefix_len > prev_key.len() {
            return Err(AtrepoError::Record(
                "MST prefix length exceeds previous key".into(),
            ));
        }
        let mut full_key = Vec::with_capacity(prefix_len + suffix.len());
        full_key.extend_from_slice(&prev_key[..prefix_len]);
        full_key.extend_from_slice(suffix);
        let key_str = String::from_utf8(full_key.clone())
            .map_err(|_| AtrepoError::Record("MST key is not valid UTF-8".into()))?;
        out.insert(key_str, value);
        prev_key = full_key;

        if let Some(Ipld::Link(right)) = fields.get("t") {
            read_node(*right, blocks, out)?;
        }
    }
    Ok(())
}

/// Collects the MST root and the minimal proof chain of MST node blocks needed
/// to verify inclusion or non-inclusion of `target_key` (used by
/// `com.atproto.sync.getRecord`).
///
/// For ATProto Sync v1.1 non-inclusion proofs, this includes the lookup path
/// for `target_key` plus the paths to its immediate sorted predecessor and
/// successor neighbors, deduplicated by CID.
pub fn proof(records: &BTreeMap<String, Cid>, target_key: &str) -> Result<Tree, AtrepoError> {
    let tree = build(records)?;
    let block_map: BTreeMap<Cid, Vec<u8>> = tree.nodes.iter().cloned().collect();
    let mut kept = Vec::new();
    let mut seen = HashSet::new();

    collect_proof(tree.root, target_key, &block_map, &mut seen, &mut kept)?;

    if !records.contains_key(target_key) {
        if let Some((prev_key, _)) = records
            .range::<str, _>((Bound::Unbounded, Bound::Excluded(target_key)))
            .next_back()
        {
            collect_proof(tree.root, prev_key, &block_map, &mut seen, &mut kept)?;
        }
        if let Some((next_key, _)) = records
            .range::<str, _>((Bound::Excluded(target_key), Bound::Unbounded))
            .next()
        {
            collect_proof(tree.root, next_key, &block_map, &mut seen, &mut kept)?;
        }
    }

    Ok(Tree {
        root: tree.root,
        nodes: kept,
    })
}

fn collect_proof(
    cid: Cid,
    target_key: &str,
    blocks: &BTreeMap<Cid, Vec<u8>>,
    seen: &mut HashSet<Cid>,
    kept: &mut Vec<(Cid, Vec<u8>)>,
) -> Result<(), AtrepoError> {
    let bytes = blocks
        .get(&cid)
        .ok_or_else(|| AtrepoError::Record(format!("missing MST node block {cid}")))?;
    if seen.insert(cid) {
        kept.push((cid, bytes.clone()));
    }

    let Ipld::Map(node) = decode(bytes)? else {
        return Err(AtrepoError::Record("MST node is not a CBOR map".into()));
    };
    let left = match node.get("l") {
        Some(Ipld::Link(c)) => Some(*c),
        _ => None,
    };
    let Ipld::List(entries) = node
        .get("e")
        .ok_or_else(|| AtrepoError::Record("MST node missing 'e'".into()))?
    else {
        return Err(AtrepoError::Record("MST node 'e' is not a list".into()));
    };

    let mut prev_key: Vec<u8> = Vec::new();
    let mut next_subtree = left;
    for entry in entries {
        let Ipld::Map(fields) = entry else {
            return Err(AtrepoError::Record("MST entry is not a map".into()));
        };
        let prefix_len = match fields.get("p") {
            Some(Ipld::Integer(n)) => usize::try_from(*n).unwrap_or(0),
            _ => return Err(AtrepoError::Record("MST entry missing 'p'".into())),
        };
        let Some(Ipld::Bytes(suffix)) = fields.get("k") else {
            return Err(AtrepoError::Record("MST entry missing 'k'".into()));
        };
        let mut full_key = Vec::with_capacity(prefix_len + suffix.len());
        full_key.extend_from_slice(&prev_key[..prefix_len]);
        full_key.extend_from_slice(suffix);
        let key_str = String::from_utf8(full_key.clone())
            .map_err(|_| AtrepoError::Record("MST key is not valid UTF-8".into()))?;
        prev_key = full_key;

        match target_key.cmp(key_str.as_str()) {
            std::cmp::Ordering::Equal => return Ok(()),
            std::cmp::Ordering::Less => {
                if let Some(child) = next_subtree {
                    collect_proof(child, target_key, blocks, seen, kept)?;
                }
                return Ok(());
            }
            std::cmp::Ordering::Greater => {
                next_subtree = match fields.get("t") {
                    Some(Ipld::Link(c)) => Some(*c),
                    _ => None,
                };
            }
        }
    }

    if let Some(child) = next_subtree {
        collect_proof(child, target_key, blocks, seen, kept)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_matches_official_atproto_vectors() {
        // Official ATProto MST spec test vectors (fanout 4, 2 zero bits per
        // layer):
        assert_eq!(layer("2653ae71"), 0);
        assert_eq!(layer("blue"), 1);
        assert_eq!(layer("app.bsky.feed.post/454397e440ec"), 4);
        assert_eq!(layer("app.bsky.feed.post/9adeb165882c"), 8);
    }

    #[test]
    fn empty_and_populated_mst_round_trip() {
        let empty = BTreeMap::new();
        let empty_tree = build(&empty).unwrap();
        assert_eq!(empty_tree.nodes.len(), 1);
        let blocks: BTreeMap<Cid, Vec<u8>> = empty_tree.nodes.into_iter().collect();
        assert_eq!(read_tree(empty_tree.root, &blocks).unwrap(), empty);

        let mut records = BTreeMap::new();
        for i in 0..64u32 {
            let key = format!("org.tangled.track.ticket/3lubrptx57d{i:02}");
            let block = encode(&Ipld::Integer(i.into())).unwrap();
            records.insert(key, cid_of(&block));
        }

        let tree = build(&records).unwrap();
        assert!(
            tree.nodes.len() > 1,
            "64 keys should span multiple MST nodes"
        );
        let block_map: BTreeMap<Cid, Vec<u8>> = tree.nodes.into_iter().collect();
        let recovered = read_tree(tree.root, &block_map).unwrap();
        assert_eq!(recovered, records);

        // Proof chain is strictly smaller than full tree and starts at root
        let p = proof(&records, "org.tangled.track.ticket/3lubrptx57d10").unwrap();
        assert_eq!(p.root, tree.root);
        assert!(!p.nodes.is_empty());
        assert!(p.nodes.len() <= block_map.len());

        // Non-inclusion proof includes neighbor paths and deduplicates node
        // CIDs
        let missing = proof(&records, "org.tangled.track.ticket/3lubrptx57d10a").unwrap();
        assert_eq!(missing.root, tree.root);
        let unique_cids: HashSet<Cid> = missing.nodes.iter().map(|(c, _)| *c).collect();
        assert_eq!(unique_cids.len(), missing.nodes.len());
        // Both immediate neighbor paths must be verifiable inside the proof
        // block subset
        let proof_map: BTreeMap<Cid, Vec<u8>> = missing.nodes.into_iter().collect();
        let mut check_seen = HashSet::new();
        let mut check_kept = Vec::new();
        collect_proof(
            tree.root,
            "org.tangled.track.ticket/3lubrptx57d10",
            &proof_map,
            &mut check_seen,
            &mut check_kept,
        )
        .unwrap();
        collect_proof(
            tree.root,
            "org.tangled.track.ticket/3lubrptx57d11",
            &proof_map,
            &mut check_seen,
            &mut check_kept,
        )
        .unwrap();
    }
}
