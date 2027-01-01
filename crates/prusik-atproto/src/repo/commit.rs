use std::collections::BTreeMap;

use cid::Cid;
use prusik_ports::Signer;
use prusik_types::RecordCid;
use serde::Serialize;
use serde_bytes::Bytes as CborBytes;

use super::{FrameOp, OpAction, build, car, encode_cbor};
use crate::AtprotoError;

/// Signed ATProto v3 repository commit block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCommit {
    pub record_cid: RecordCid,
    pub bytes: Vec<u8>,
}

impl SignedCommit {
    pub fn cid(&self) -> Cid {
        self.record_cid.cid()
    }
}

#[derive(Serialize)]
struct CommitBlock<'a> {
    did: &'a str,
    version: u8,
    data: Cid,
    rev: &'a str,
    prev: Option<Cid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<&'a CborBytes>,
}

/// Builds and signs a canonical ATProto v3 commit block using `signer`.
fn sign_commit(
    did: &str,
    rev: &str,
    data: Cid,
    signer: &dyn Signer,
) -> Result<SignedCommit, AtprotoError> {
    let mut commit = CommitBlock {
        did,
        version: 3,
        data,
        rev,
        prev: None,
        sig: None,
    };
    let unsigned = encode_cbor(&commit)?;
    let sig = signer.sign_secp256k1(&unsigned)?;
    commit.sig = Some(CborBytes::new(&sig));
    let bytes = encode_cbor(&commit)?;
    let record_cid = RecordCid::from_dag_cbor(&bytes);

    Ok(SignedCommit { record_cid, bytes })
}

/// Computes the sorted list of ATProto repository firehose ops transforming
/// `before` into `after`.
pub fn diff(before: &BTreeMap<String, Cid>, after: &BTreeMap<String, Cid>) -> Vec<FrameOp> {
    let created_or_updated = after.iter().filter_map(|(path, cid)| {
        let prev = before.get(path).copied();

        (prev != Some(*cid)).then(|| FrameOp {
            action: if prev.is_some() {
                OpAction::Update
            } else {
                OpAction::Create
            },
            path: path.clone(),
            cid: Some(*cid),
            prev,
        })
    });

    let deleted = before
        .iter()
        .filter(|(path, _)| !after.contains_key(*path))
        .map(|(path, cid)| FrameOp {
            action: OpAction::Delete,
            path: path.clone(),
            cid: None,
            prev: Some(*cid),
        });
    let mut ops: Vec<FrameOp> = created_or_updated.chain(deleted).collect();
    ops.sort_by(|a, b| a.path.cmp(&b.path));

    ops
}

/// Result of committing a full set of repository records into an MST, signed
/// commit, and CAR v1.
#[derive(Debug, Clone)]
pub struct Committed {
    pub commit: SignedCommit,
    pub data: Cid,
    pub car: Vec<u8>,
}

/// Builds the MST over `records`, signs a v3 commit, and packages commit + MST
/// nodes + `fresh` record blocks into a CAR v1 archive.
pub fn commit_records(
    did: &str,
    rev: &str,
    records: &BTreeMap<String, Cid>,
    fresh: &[(&Cid, &[u8])],
    signer: &dyn Signer,
) -> Result<Committed, AtprotoError> {
    let tree = build(records)?;
    let commit = sign_commit(did, rev, tree.root, signer)?;
    let commit_cid = commit.cid();
    let blocks = std::iter::once((&commit_cid, commit.bytes.as_slice()))
        .chain(tree.nodes.iter().map(|(c, b)| (c, b.as_slice())))
        .chain(fresh.iter().copied());
    let car_bytes = car(commit_cid, blocks)?;

    Ok(Committed {
        commit,
        data: tree.root,
        car: car_bytes,
    })
}

#[cfg(test)]
mod tests {
    use ipld_core::ipld::Ipld;
    use k256::ecdsa::signature::Verifier;
    use k256::ecdsa::{Signature, VerifyingKey};
    use prusik_types::dag_cbor_cid;

    use super::*;
    use crate::keys::K256Signer;
    use crate::repo::{decode, decode_car, encode, read_tree};

    #[test]
    fn commit_records_and_diff() {
        let signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
        let rec1 = encode(&Ipld::String("ticket-1".into())).unwrap();
        let rec2 = encode(&Ipld::String("ticket-2".into())).unwrap();
        let (cid1, cid2) = (dag_cbor_cid(&rec1), dag_cbor_cid(&rec2));

        let records = BTreeMap::from([
            ("org.tangled.track.ticket/3lubrptx57d22".into(), cid1),
            ("org.tangled.track.ticket/3lubrptx57d23".into(), cid2),
        ]);
        let committed = commit_records(
            "did:plc:7iza6de2dwap2sbkpav7c6c6",
            "3lubrptx57d24",
            &records,
            &[(&cid1, rec1.as_slice()), (&cid2, rec2.as_slice())],
            &signer,
        )
        .unwrap();

        let Ipld::Map(mut map) = decode(&committed.commit.bytes).unwrap() else {
            panic!("map")
        };

        assert_eq!(
            (map.get("version"), map.get("prev")),
            (Some(&Ipld::Integer(3)), Some(&Ipld::Null))
        );

        let Ipld::Bytes(sig_bytes) = map.remove("sig").unwrap() else {
            panic!("bytes")
        };

        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert_eq!(sig.normalize_s(), sig, "must be low-S");

        VerifyingKey::from_sec1_bytes(&signer.public_key_compressed())
            .unwrap()
            .verify(&encode(&Ipld::Map(map)).unwrap(), &sig)
            .unwrap();

        let decoded = decode_car(&committed.car).unwrap();
        assert_eq!(decoded.roots, vec![committed.commit.cid()]);

        let block_map: BTreeMap<Cid, Vec<u8>> = decoded.blocks.into_iter().collect();
        assert_eq!(read_tree(committed.data, &block_map).unwrap(), records);

        let c3 = dag_cbor_cid(&encode(&Ipld::Integer(3)).unwrap());
        let ops = diff(
            &BTreeMap::from([
                ("a/1".into(), cid1),
                ("b/1".into(), cid2),
                ("c/1".into(), cid1),
            ]),
            &BTreeMap::from([
                ("a/1".into(), cid1),
                ("b/1".into(), c3),
                ("d/1".into(), cid2),
            ]),
        );

        assert_eq!(
            ops,
            vec![
                FrameOp {
                    action: OpAction::Update,
                    path: "b/1".into(),
                    cid: Some(c3),
                    prev: Some(cid2)
                },
                FrameOp {
                    action: OpAction::Delete,
                    path: "c/1".into(),
                    cid: None,
                    prev: Some(cid1)
                },
                FrameOp {
                    action: OpAction::Create,
                    path: "d/1".into(),
                    cid: Some(cid2),
                    prev: None
                },
            ]
        );
    }
}
