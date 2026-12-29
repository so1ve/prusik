use std::collections::{BTreeMap, HashSet};
use std::ops::Bound;

use cid::Cid;
use ipld_core::ipld::Ipld;
use sha2::{Digest, Sha256};

use crate::{AtrepoError, cid_of, decode, encode, link, map};

/// Maximum MST traversal depth before rejecting a tree as cyclic or
/// pathologically deep.
pub const MAX_MST_DEPTH: usize = 64;

/// Maximum decoded MST key byte length.
pub const MAX_MST_KEY_BYTES: usize = 1024;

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

struct DecodedEntry {
    key: String,
    value: Cid,
    right: Option<Cid>,
}

struct DecodedNode {
    left: Option<Cid>,
    entries: Vec<DecodedEntry>,
}

fn decode_optional_link(
    fields: &BTreeMap<String, Ipld>,
    field: &str,
) -> Result<Option<Cid>, AtrepoError> {
    match fields.get(field) {
        None | Some(Ipld::Null) => Ok(None),
        Some(Ipld::Link(c)) => Ok(Some(*c)),
        Some(_) => Err(AtrepoError::Record(format!(
            "MST field '{field}' is not a CID link or null"
        ))),
    }
}

fn decode_entry_key(
    fields: &BTreeMap<String, Ipld>,
    prev_key: &[u8],
) -> Result<String, AtrepoError> {
    let prefix_len = match fields.get("p") {
        Some(Ipld::Integer(n)) => usize::try_from(*n)
            .map_err(|_| AtrepoError::Record("invalid MST prefix length".into()))?,
        _ => return Err(AtrepoError::Record("MST entry missing 'p'".into())),
    };
    let Some(Ipld::Bytes(suffix)) = fields.get("k") else {
        return Err(AtrepoError::Record("MST entry missing 'k'".into()));
    };
    if prefix_len > prev_key.len() {
        return Err(AtrepoError::Record(
            "MST prefix length exceeds previous key".into(),
        ));
    }
    let full_len = prefix_len
        .checked_add(suffix.len())
        .ok_or_else(|| AtrepoError::Record("MST key length overflow".into()))?;
    if full_len > MAX_MST_KEY_BYTES {
        return Err(AtrepoError::Record(format!(
            "MST key length {full_len} exceeds limit of {MAX_MST_KEY_BYTES} bytes"
        )));
    }
    let mut full_key = Vec::with_capacity(full_len);
    full_key.extend_from_slice(&prev_key[..prefix_len]);
    full_key.extend_from_slice(suffix);
    String::from_utf8(full_key)
        .map_err(|_| AtrepoError::Record("MST key is not valid UTF-8".into()))
}

fn decode_mst_node(bytes: &[u8]) -> Result<DecodedNode, AtrepoError> {
    let Ipld::Map(node) = decode(bytes)? else {
        return Err(AtrepoError::Record("MST node is not a CBOR map".into()));
    };
    let left = decode_optional_link(&node, "l")?;
    let Ipld::List(raw_entries) = node
        .get("e")
        .ok_or_else(|| AtrepoError::Record("MST node missing 'e' entries".into()))?
    else {
        return Err(AtrepoError::Record("MST node 'e' is not a list".into()));
    };

    let mut entries: Vec<DecodedEntry> = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        let Ipld::Map(fields) = entry else {
            return Err(AtrepoError::Record("MST entry is not a map".into()));
        };
        let prev_key = entries.last().map(|e| e.key.as_bytes()).unwrap_or(&[]);
        let key = decode_entry_key(fields, prev_key)?;
        let value = match fields.get("v") {
            Some(Ipld::Link(c)) => *c,
            _ => return Err(AtrepoError::Record("MST entry missing 'v'".into())),
        };
        let right = decode_optional_link(fields, "t")?;
        entries.push(DecodedEntry { key, value, right });
    }
    Ok(DecodedNode { left, entries })
}

/// Decodes an MST from `root` and its block map back into sorted `(key ->
/// value_cid)` entries.
pub fn read_tree(
    root: Cid,
    blocks: &BTreeMap<Cid, Vec<u8>>,
) -> Result<BTreeMap<String, Cid>, AtrepoError> {
    let mut out = BTreeMap::new();
    let mut visited = HashSet::new();
    read_node(root, blocks, 0, &mut visited, &mut out)?;
    Ok(out)
}

fn read_node(
    cid: Cid,
    blocks: &BTreeMap<Cid, Vec<u8>>,
    depth: usize,
    visited: &mut HashSet<Cid>,
    out: &mut BTreeMap<String, Cid>,
) -> Result<(), AtrepoError> {
    if depth > MAX_MST_DEPTH {
        return Err(AtrepoError::Record(format!(
            "MST depth exceeds maximum of {MAX_MST_DEPTH}"
        )));
    }
    if !visited.insert(cid) {
        return Err(AtrepoError::Record(format!(
            "cyclic or duplicate MST node {cid}"
        )));
    }
    let bytes = blocks
        .get(&cid)
        .ok_or_else(|| AtrepoError::Record(format!("missing MST node block {cid}")))?;
    let node = decode_mst_node(bytes)?;

    if let Some(left) = node.left {
        read_node(left, blocks, depth + 1, visited, out)?;
    }
    for entry in node.entries {
        out.insert(entry.key, entry.value);
        if let Some(right) = entry.right {
            read_node(right, blocks, depth + 1, visited, out)?;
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

    collect_proof(
        tree.root,
        target_key,
        &block_map,
        0,
        &mut HashSet::new(),
        &mut seen,
        &mut kept,
    )?;

    if !records.contains_key(target_key) {
        if let Some((prev_key, _)) = records
            .range::<str, _>((Bound::Unbounded, Bound::Excluded(target_key)))
            .next_back()
        {
            collect_proof(
                tree.root,
                prev_key,
                &block_map,
                0,
                &mut HashSet::new(),
                &mut seen,
                &mut kept,
            )?;
        }
        if let Some((next_key, _)) = records
            .range::<str, _>((Bound::Excluded(target_key), Bound::Unbounded))
            .next()
        {
            collect_proof(
                tree.root,
                next_key,
                &block_map,
                0,
                &mut HashSet::new(),
                &mut seen,
                &mut kept,
            )?;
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
    depth: usize,
    path_visited: &mut HashSet<Cid>,
    seen: &mut HashSet<Cid>,
    kept: &mut Vec<(Cid, Vec<u8>)>,
) -> Result<(), AtrepoError> {
    if depth > MAX_MST_DEPTH {
        return Err(AtrepoError::Record(format!(
            "MST depth exceeds maximum of {MAX_MST_DEPTH}"
        )));
    }
    if !path_visited.insert(cid) {
        return Err(AtrepoError::Record(format!("cyclic MST node {cid}")));
    }
    let bytes = blocks
        .get(&cid)
        .ok_or_else(|| AtrepoError::Record(format!("missing MST node block {cid}")))?;
    if seen.insert(cid) {
        kept.push((cid, bytes.clone()));
    }

    let node = decode_mst_node(bytes)?;
    let mut next_subtree = node.left;
    for entry in node.entries {
        match target_key.cmp(entry.key.as_str()) {
            std::cmp::Ordering::Equal => return Ok(()),
            std::cmp::Ordering::Less => {
                if let Some(child) = next_subtree {
                    collect_proof(
                        child,
                        target_key,
                        blocks,
                        depth + 1,
                        path_visited,
                        seen,
                        kept,
                    )?;
                }
                return Ok(());
            }
            std::cmp::Ordering::Greater => {
                next_subtree = entry.right;
            }
        }
    }

    if let Some(child) = next_subtree {
        collect_proof(
            child,
            target_key,
            blocks,
            depth + 1,
            path_visited,
            seen,
            kept,
        )?;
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
            0,
            &mut HashSet::new(),
            &mut check_seen,
            &mut check_kept,
        )
        .unwrap();
        collect_proof(
            tree.root,
            "org.tangled.track.ticket/3lubrptx57d11",
            &proof_map,
            0,
            &mut HashSet::new(),
            &mut check_seen,
            &mut check_kept,
        )
        .unwrap();
    }

    #[test]
    fn corrupt_prefix_len_and_oversized_key_return_err_without_panicking() {
        let val_cid = cid_of(&encode(&Ipld::Integer(1)).unwrap());

        // Entry with prefix_len > prev_key.len() (first entry has empty
        // prev_key, p = 5).
        let bad_prefix_node = encode(&map([
            (
                "e",
                Ipld::List(vec![map([
                    ("k", Ipld::Bytes(b"abc".to_vec())),
                    ("p", Ipld::Integer(5)),
                    ("t", Ipld::Null),
                    ("v", Ipld::Link(val_cid)),
                ])]),
            ),
            ("l", Ipld::Null),
        ]))
        .unwrap();
        let bad_cid = cid_of(&bad_prefix_node);
        let blocks = BTreeMap::from([(bad_cid, bad_prefix_node)]);

        assert!(matches!(
            read_tree(bad_cid, &blocks),
            Err(AtrepoError::Record(_))
        ));
        let mut seen = HashSet::new();
        let mut kept = Vec::new();
        assert!(matches!(
            collect_proof(
                bad_cid,
                "any/key",
                &blocks,
                0,
                &mut HashSet::new(),
                &mut seen,
                &mut kept
            ),
            Err(AtrepoError::Record(_))
        ));

        // Negative prefix length must fail cleanly rather than defaulting to 0.
        let neg_prefix_node = encode(&map([
            (
                "e",
                Ipld::List(vec![map([
                    ("k", Ipld::Bytes(b"abc".to_vec())),
                    ("p", Ipld::Integer(-1)),
                    ("t", Ipld::Null),
                    ("v", Ipld::Link(val_cid)),
                ])]),
            ),
            ("l", Ipld::Null),
        ]))
        .unwrap();
        let neg_cid = cid_of(&neg_prefix_node);
        let neg_blocks = BTreeMap::from([(neg_cid, neg_prefix_node)]);
        assert!(matches!(
            read_tree(neg_cid, &neg_blocks),
            Err(AtrepoError::Record(_))
        ));
        assert!(matches!(
            collect_proof(
                neg_cid,
                "any/key",
                &neg_blocks,
                0,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut Vec::new()
            ),
            Err(AtrepoError::Record(_))
        ));

        // Key exceeding MAX_MST_KEY_BYTES must be rejected cleanly.
        let huge_key_node = encode(&map([
            (
                "e",
                Ipld::List(vec![map([
                    ("k", Ipld::Bytes(vec![b'a'; MAX_MST_KEY_BYTES + 1])),
                    ("p", Ipld::Integer(0)),
                    ("t", Ipld::Null),
                    ("v", Ipld::Link(val_cid)),
                ])]),
            ),
            ("l", Ipld::Null),
        ]))
        .unwrap();
        let huge_cid = cid_of(&huge_key_node);
        let huge_blocks = BTreeMap::from([(huge_cid, huge_key_node)]);
        assert!(matches!(
            read_tree(huge_cid, &huge_blocks),
            Err(AtrepoError::Record(_))
        ));
        assert!(matches!(
            collect_proof(
                huge_cid,
                "any/key",
                &huge_blocks,
                0,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut Vec::new()
            ),
            Err(AtrepoError::Record(_))
        ));
    }

    #[test]
    fn cyclic_and_over_deep_mst_blocks_return_err_cleanly() {
        // 1. Direct self-cycle (CID A -> left = CID A).
        let cid_a = cid_of(b"synthetic-cycle-a");
        let self_cycle_bytes =
            encode(&map([("e", Ipld::List(vec![])), ("l", Ipld::Link(cid_a))])).unwrap();
        let self_blocks = BTreeMap::from([(cid_a, self_cycle_bytes)]);

        assert!(matches!(
            read_tree(cid_a, &self_blocks),
            Err(AtrepoError::Record(_))
        ));
        assert!(matches!(
            collect_proof(
                cid_a,
                "target/key",
                &self_blocks,
                0,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut Vec::new()
            ),
            Err(AtrepoError::Record(_))
        ));

        // 2. Two-node cycle (CID A -> CID B -> CID A).
        let cid_b = cid_of(b"synthetic-cycle-b");
        let node_a = encode(&map([("e", Ipld::List(vec![])), ("l", Ipld::Link(cid_b))])).unwrap();
        let node_b = encode(&map([("e", Ipld::List(vec![])), ("l", Ipld::Link(cid_a))])).unwrap();
        let cycle_blocks = BTreeMap::from([(cid_a, node_a), (cid_b, node_b)]);

        assert!(matches!(
            read_tree(cid_a, &cycle_blocks),
            Err(AtrepoError::Record(_))
        ));
        assert!(matches!(
            collect_proof(
                cid_a,
                "target/key",
                &cycle_blocks,
                0,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut Vec::new()
            ),
            Err(AtrepoError::Record(_))
        ));

        // 3. Acyclic chain deeper than MAX_MST_DEPTH.
        let mut deep_blocks = BTreeMap::new();
        let mut child: Option<Cid> = None;
        for depth in 0..=(MAX_MST_DEPTH + 2) {
            let tag = format!("deep-node-{depth}");
            let cid = cid_of(tag.as_bytes());
            let bytes = encode(&map([("e", Ipld::List(vec![])), ("l", link(child))])).unwrap();
            deep_blocks.insert(cid, bytes);
            child = Some(cid);
        }
        let deep_root = child.unwrap();

        assert!(matches!(
            read_tree(deep_root, &deep_blocks),
            Err(AtrepoError::Record(_))
        ));
        assert!(matches!(
            collect_proof(
                deep_root,
                "target/key",
                &deep_blocks,
                0,
                &mut HashSet::new(),
                &mut HashSet::new(),
                &mut Vec::new()
            ),
            Err(AtrepoError::Record(_))
        ));
    }
}
