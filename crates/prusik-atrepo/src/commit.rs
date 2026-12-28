use std::collections::BTreeMap;

use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_ports::Signer;
use prusik_types::RecordCid;

use crate::{AtrepoError, FrameOp, OpAction, build, car, cid_of, encode, fields};

/// Signed ATProto v3 repository commit block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCommit {
    pub cid: Cid,
    pub record_cid: RecordCid,
    pub bytes: Vec<u8>,
}

/// Builds and signs a canonical ATProto v3 commit block using `signer`.
pub fn sign_commit(
    did: &str,
    rev: &str,
    data: Cid,
    signer: &dyn Signer,
) -> Result<SignedCommit, AtrepoError> {
    let mut commit = fields([
        ("did", Ipld::String(did.to_owned())),
        ("version", Ipld::Integer(3)),
        ("data", Ipld::Link(data)),
        ("rev", Ipld::String(rev.to_owned())),
        ("prev", Ipld::Null),
    ]);
    let unsigned = encode(&Ipld::Map(commit.clone()))?;
    let sig = signer.sign_secp256k1(&unsigned)?;
    commit.insert("sig".to_owned(), Ipld::Bytes(sig.to_vec()));
    let bytes = encode(&Ipld::Map(commit))?;
    let cid = cid_of(&bytes);
    let record_cid = RecordCid::from_dag_cbor(&bytes);
    Ok(SignedCommit {
        cid,
        record_cid,
        bytes,
    })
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
) -> Result<Committed, AtrepoError> {
    let tree = build(records)?;
    let commit = sign_commit(did, rev, tree.root, signer)?;
    let blocks = std::iter::once((&commit.cid, commit.bytes.as_slice()))
        .chain(tree.nodes.iter().map(|(c, b)| (c, b.as_slice())))
        .chain(fresh.iter().copied());
    let car_bytes = car(commit.cid, blocks)?;
    Ok(Committed {
        commit,
        data: tree.root,
        car: car_bytes,
    })
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::signature::{Signer as _, Verifier as _};
    use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
    use prusik_ports::PortError;

    use super::*;
    use crate::{decode, decode_car, read_tree};

    struct TestSigner(SigningKey);

    impl TestSigner {
        fn new(seed: u8) -> Self {
            Self(SigningKey::from_slice(&[seed; 32]).unwrap())
        }
    }

    impl Signer for TestSigner {
        fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], PortError> {
            let sig: Signature = self.0.sign(message);
            let normalized = sig.normalize_s().unwrap_or(sig);
            Ok(normalized.to_bytes().into())
        }

        fn public_key_compressed(&self) -> [u8; 33] {
            self.0
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        }
    }

    #[test]
    fn commit_records_builds_verifiable_signed_v3_commit_and_car() {
        let signer = TestSigner::new(7);
        let rec1 = encode(&Ipld::String("ticket-1".into())).unwrap();
        let cid1 = cid_of(&rec1);
        let rec2 = encode(&Ipld::String("ticket-2".into())).unwrap();
        let cid2 = cid_of(&rec2);

        let records = BTreeMap::from([
            ("org.tangled.track.ticket/3lubrptx57d22".to_owned(), cid1),
            ("org.tangled.track.ticket/3lubrptx57d23".to_owned(), cid2),
        ]);
        let committed = commit_records(
            "did:plc:7iza6de2dwap2sbkpav7c6c6",
            "3lubrptx57d24",
            &records,
            &[(&cid1, rec1.as_slice()), (&cid2, rec2.as_slice())],
            &signer,
        )
        .unwrap();

        // Verify signature on unsigned commit CBOR
        let Ipld::Map(mut commit_map) = decode(&committed.commit.bytes).unwrap() else {
            panic!("commit is map");
        };
        assert_eq!(commit_map.get("version"), Some(&Ipld::Integer(3)));
        assert_eq!(commit_map.get("prev"), Some(&Ipld::Null));
        let Ipld::Bytes(sig_bytes) = commit_map.remove("sig").unwrap() else {
            panic!("sig is bytes");
        };
        let unsigned = encode(&Ipld::Map(commit_map)).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&signer.public_key_compressed()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(sig.normalize_s().is_none(), "signature must be low-S");
        vk.verify(&unsigned, &sig).unwrap();

        // Decode CAR and reconstruct the exact MST
        let decoded = decode_car(&committed.car).unwrap();
        assert_eq!(decoded.roots, vec![committed.commit.cid]);
        let block_map: BTreeMap<Cid, Vec<u8>> = decoded.blocks.into_iter().collect();
        assert_eq!(read_tree(committed.data, &block_map).unwrap(), records);
    }

    #[test]
    fn diff_emits_sorted_create_update_delete_ops() {
        let c1 = cid_of(&encode(&Ipld::Integer(1)).unwrap());
        let c2 = cid_of(&encode(&Ipld::Integer(2)).unwrap());
        let c3 = cid_of(&encode(&Ipld::Integer(3)).unwrap());

        let before = BTreeMap::from([
            ("a/1".to_owned(), c1),
            ("b/1".to_owned(), c2),
            ("c/1".to_owned(), c1),
        ]);
        let after = BTreeMap::from([
            ("a/1".to_owned(), c1), // unchanged
            ("b/1".to_owned(), c3), // updated
            ("d/1".to_owned(), c2), // created
        ]);

        let ops = diff(&before, &after);
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0].path, "b/1");
        assert_eq!(ops[0].action, OpAction::Update);
        assert_eq!(ops[0].cid, Some(c3));
        assert_eq!(ops[0].prev, Some(c2));

        assert_eq!(ops[1].path, "c/1");
        assert_eq!(ops[1].action, OpAction::Delete);
        assert_eq!(ops[1].cid, None);
        assert_eq!(ops[1].prev, Some(c1));

        assert_eq!(ops[2].path, "d/1");
        assert_eq!(ops[2].action, OpAction::Create);
        assert_eq!(ops[2].cid, Some(c2));
        assert_eq!(ops[2].prev, None);
    }
}
