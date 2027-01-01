use std::collections::{BTreeMap, HashSet};
use std::ops::Bound;

use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_types::dag_cbor_cid;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{encode, link, map};
use crate::AtprotoError;

/// Maximum MST traversal depth before rejecting a tree as cyclic or
/// pathologically deep.
const MAX_MST_DEPTH: usize = 64;

/// Structural decoding ceiling for MST keys when reading arbitrary CAR/MST
/// blocks (intentionally larger than [`prusik_types::MST_KEY_MAX_BYTES`] =
/// 256, which caps locally constructed record addresses).
const DECODE_MST_KEY_MAX_BYTES: usize = 1024;

/// Built ATProto Merkle Search Tree (MST) containing its root CID and all node
/// blocks.
#[derive(Debug, Clone)]
pub struct Tree {
    pub root: Cid,
    pub nodes: Vec<(Cid, Vec<u8>)>,
}

/// Computes the MST layer of `key`: fanout 4 (2 leading zero bits of
/// `SHA-256(key)` per layer).
fn layer(key: &str) -> u32 {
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

#[derive(Clone, Copy)]
enum Keep<'a> {
    All,
    Targets(&'a [&'a str]),
}

/// Builds a canonical ATProto MST from a sorted map of `<collection>/<rkey> ->
/// record CID`.
pub fn build(records: &BTreeMap<String, Cid>) -> Result<Tree, AtprotoError> {
    build_filtered(records, Keep::All)
}

/// Collects the MST root and the minimal proof chain of MST node blocks needed
/// to verify inclusion or non-inclusion of `target_key` (used by
/// `com.atproto.sync.getRecord`).
///
/// For ATProto Sync v1.1 non-inclusion proofs, this includes the lookup path
/// for `target_key` plus the paths to its immediate sorted predecessor and
/// successor neighbors, deduplicated by CID.
pub fn proof(records: &BTreeMap<String, Cid>, target_key: &str) -> Result<Tree, AtprotoError> {
    let mut targets = [""; 3];
    targets[0] = target_key;
    let mut len = 1;

    if !records.contains_key(target_key) {
        if let Some((prev_key, _)) = records
            .range::<str, _>((Bound::Unbounded, Bound::Excluded(target_key)))
            .next_back()
        {
            targets[len] = prev_key.as_str();
            len += 1;
        }

        if let Some((next_key, _)) = records
            .range::<str, _>((Bound::Excluded(target_key), Bound::Unbounded))
            .next()
        {
            targets[len] = next_key.as_str();
            len += 1;
        }
    }

    build_filtered(records, Keep::Targets(&targets[..len]))
}

fn build_filtered(records: &BTreeMap<String, Cid>, keep: Keep<'_>) -> Result<Tree, AtprotoError> {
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
    let root = build_node(&leaves, height, keep, &mut nodes)?;

    Ok(Tree { root, nodes })
}

fn build_node(
    leaves: &[Leaf<'_>],
    height: u32,
    keep: Keep<'_>,
    nodes: &mut Vec<(Cid, Vec<u8>)>,
) -> Result<Cid, AtprotoError> {
    let pivots: Vec<&Leaf<'_>> = leaves.iter().filter(|leaf| leaf.layer >= height).collect();

    let (keep_this, routed_buf, routed_len) = match keep {
        Keep::All => (true, [(0usize, ""); 3], 0usize),
        Keep::Targets([]) => (false, [(0usize, ""); 3], 0usize),
        Keep::Targets(targets) => {
            let mut routed = [(0usize, ""); 3];
            let mut len = 0usize;
            for &target in targets {
                if let Err(run_idx) = pivots.binary_search_by(|leaf| leaf.key.cmp(target)) {
                    routed[len] = (run_idx, target);
                    len += 1;
                }
            }

            (true, routed, len)
        }
    };

    let subtrees = leaves
        .split(|leaf| leaf.layer >= height)
        .enumerate()
        .map(|(run_idx, run)| {
            if run.is_empty() {
                return Ok(None);
            }

            match keep {
                Keep::All => build_node(run, height - 1, Keep::All, nodes).map(Some),
                Keep::Targets(_) => {
                    let mut child_targets = [""; 3];
                    let mut child_len = 0usize;
                    for &(idx, target) in &routed_buf[..routed_len] {
                        if idx == run_idx {
                            child_targets[child_len] = target;
                            child_len += 1;
                        }
                    }

                    build_node(
                        run,
                        height - 1,
                        Keep::Targets(&child_targets[..child_len]),
                        nodes,
                    )
                    .map(Some)
                }
            }
        })
        .collect::<Result<Vec<_>, AtprotoError>>()?;

    let mut previous: &[u8] = &[];
    let encoded: Vec<Ipld> = pivots
        .iter()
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
    let cid = dag_cbor_cid(&bytes);
    if keep_this {
        nodes.push((cid, bytes));
    }

    Ok(cid)
}

#[derive(Deserialize)]
struct RawMstEntry {
    p: usize,
    #[serde(with = "serde_bytes")]
    k: Vec<u8>,
    v: Cid,
    #[serde(default)]
    t: Option<Cid>,
}

#[derive(Deserialize)]
struct RawMstNode {
    #[serde(default)]
    l: Option<Cid>,
    e: Vec<RawMstEntry>,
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

fn decode_mst_node(bytes: &[u8]) -> Result<DecodedNode, AtprotoError> {
    let raw: RawMstNode = serde_ipld_dagcbor::from_slice(bytes)
        .map_err(|e| AtprotoError::Internal(format!("invalid MST node: {e}")))?;

    let mut entries: Vec<DecodedEntry> = Vec::with_capacity(raw.e.len());
    for entry in raw.e {
        let prev_key = entries.last().map(|e| e.key.as_bytes()).unwrap_or(&[]);
        if entry.p > prev_key.len() {
            return Err(AtprotoError::Internal(
                "MST prefix length exceeds previous key".into(),
            ));
        }

        let full_len = entry
            .p
            .checked_add(entry.k.len())
            .ok_or_else(|| AtprotoError::Internal("MST key length overflow".into()))?;
        if full_len > DECODE_MST_KEY_MAX_BYTES {
            return Err(AtprotoError::Internal(format!(
                "MST key length {full_len} exceeds limit of {DECODE_MST_KEY_MAX_BYTES} bytes"
            )));
        }

        let mut full_key = Vec::with_capacity(full_len);
        full_key.extend_from_slice(&prev_key[..entry.p]);
        full_key.extend_from_slice(&entry.k);
        let key = String::from_utf8(full_key)
            .map_err(|_| AtprotoError::Internal("MST key is not valid UTF-8".into()))?;
        entries.push(DecodedEntry {
            key,
            value: entry.v,
            right: entry.t,
        });
    }

    Ok(DecodedNode {
        left: raw.l,
        entries,
    })
}

/// Decodes an MST from `root` and its block map back into sorted `(key ->
/// value_cid)` entries.
pub fn read_tree(
    root: Cid,
    blocks: &BTreeMap<Cid, Vec<u8>>,
) -> Result<BTreeMap<String, Cid>, AtprotoError> {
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
) -> Result<(), AtprotoError> {
    if depth > MAX_MST_DEPTH {
        return Err(AtprotoError::Internal(format!(
            "MST depth exceeds maximum of {MAX_MST_DEPTH}"
        )));
    }

    if !visited.insert(cid) {
        return Err(AtprotoError::Internal(format!(
            "cyclic or duplicate MST node {cid}"
        )));
    }

    let bytes = blocks
        .get(&cid)
        .ok_or_else(|| AtprotoError::Internal(format!("missing MST node block {cid}")))?;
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

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::*;

    fn lookup_in_proof(
        root: Cid,
        target: &str,
        blocks: &BTreeMap<Cid, Vec<u8>>,
    ) -> Result<Option<Cid>, Cid> {
        let mut current = Some(root);
        while let Some(cid) = current {
            let bytes = blocks.get(&cid).ok_or(cid)?;
            let node = decode_mst_node(bytes).unwrap();
            let mut next = node.left;
            for entry in node.entries {
                match target.cmp(entry.key.as_str()) {
                    Ordering::Equal => return Ok(Some(entry.value)),
                    Ordering::Less => break,
                    Ordering::Greater => next = entry.right,
                }
            }

            current = next;
        }

        Ok(None)
    }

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
            records.insert(key, dag_cbor_cid(&block));
        }

        let tree = build(&records).unwrap();
        assert!(
            tree.nodes.len() > 1,
            "64 keys should span multiple MST nodes"
        );

        let block_map: BTreeMap<Cid, Vec<u8>> = tree.nodes.into_iter().collect();
        let recovered = read_tree(tree.root, &block_map).unwrap();
        assert_eq!(recovered, records);

        // Inclusion proof chain is strictly smaller than full tree and verifies
        // target.
        let present_key = "org.tangled.track.ticket/3lubrptx57d10";
        let p = proof(&records, present_key).unwrap();
        assert_eq!(p.root, tree.root);
        assert!(!p.nodes.is_empty());
        assert!(p.nodes.len() < block_map.len());

        let p_map: BTreeMap<Cid, Vec<u8>> = p.nodes.into_iter().collect();
        assert_eq!(
            lookup_in_proof(p.root, present_key, &p_map).unwrap(),
            Some(records[present_key])
        );

        // Non-inclusion proof includes neighbor paths and deduplicates node
        // CIDs.
        let missing_key = "org.tangled.track.ticket/3lubrptx57d10a";
        let missing = proof(&records, missing_key).unwrap();
        assert_eq!(missing.root, tree.root);

        let unique_cids: HashSet<Cid> = missing.nodes.iter().map(|(c, _)| *c).collect();
        assert_eq!(unique_cids.len(), missing.nodes.len());

        // Target absence and both immediate neighbor keys verify inside the
        // proof block subset.
        let proof_map: BTreeMap<Cid, Vec<u8>> = missing.nodes.into_iter().collect();
        assert_eq!(
            lookup_in_proof(tree.root, missing_key, &proof_map).unwrap(),
            None
        );
        assert_eq!(
            lookup_in_proof(
                tree.root,
                "org.tangled.track.ticket/3lubrptx57d10",
                &proof_map
            )
            .unwrap(),
            Some(records["org.tangled.track.ticket/3lubrptx57d10"])
        );
        assert_eq!(
            lookup_in_proof(
                tree.root,
                "org.tangled.track.ticket/3lubrptx57d11",
                &proof_map
            )
            .unwrap(),
            Some(records["org.tangled.track.ticket/3lubrptx57d11"])
        );
    }
}
