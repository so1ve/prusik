use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_ports::Signer;
use serde::{Deserialize, Serialize};
use serde_bytes::Bytes as CborBytes;

use super::encode_cbor;
use crate::AtprotoError;

/// Record operation action in an ATProto `#commit` firehose event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpAction {
    Create,
    Update,
    Delete,
}

impl OpAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Single repository operation listed inside a `#commit` firehose event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameOp {
    pub action: OpAction,
    pub path: String,
    pub cid: Option<Cid>,
    pub prev: Option<Cid>,
}

/// Single Git ref edit inside an `org.tangled.git.pushEvent` firehose frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushEventEdit {
    pub name: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// Decoded binary `subscribeRepos` frame (two concatenated DAG-CBOR objects).
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedFrame {
    pub op: i64,
    pub event_type: Option<String>,
    pub body: Ipld,
}

#[derive(Serialize)]
struct FrameHeaderRef<'a> {
    op: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<&'a str>,
}

fn framed<T: Serialize>(
    op: i64,
    event_type: Option<&str>,
    body: &T,
) -> Result<Vec<u8>, AtprotoError> {
    let mut out = encode_cbor(&FrameHeaderRef { op, t: event_type })?;
    out.extend(encode_cbor(body)?);

    Ok(out)
}

fn message<T: Serialize>(event_type: &str, body: &T) -> Result<Vec<u8>, AtprotoError> {
    framed(1, Some(event_type), body)
}

/// Parameters for encoding an ATProto `#commit` firehose frame.
#[derive(Debug, Clone, Copy)]
pub struct CommitFrameParams<'a> {
    pub seq: i64,
    pub repo: &'a str,
    pub commit: Cid,
    pub rev: &'a str,
    pub since: Option<&'a str>,
    pub blocks: &'a [u8],
    pub ops: &'a [FrameOp],
    pub prev_data: Option<Cid>,
    pub time: &'a str,
}

#[derive(Serialize)]
struct CommitOpRef<'a> {
    action: &'static str,
    path: &'a str,
    cid: Option<Cid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev: Option<Cid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommitBodyRef<'a> {
    seq: i64,
    rebase: bool,
    too_big: bool,
    repo: &'a str,
    commit: Cid,
    rev: &'a str,
    since: Option<&'a str>,
    blocks: &'a CborBytes,
    ops: Vec<CommitOpRef<'a>>,
    blobs: &'static [Cid],
    time: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_data: Option<Cid>,
}

/// Encodes an ATProto `#commit` firehose frame.
pub fn commit_frame(params: CommitFrameParams<'_>) -> Result<Vec<u8>, AtprotoError> {
    let ops = params
        .ops
        .iter()
        .map(|op| CommitOpRef {
            action: op.action.as_str(),
            path: &op.path,
            cid: op.cid,
            prev: op.prev,
        })
        .collect();

    message(
        "#commit",
        &CommitBodyRef {
            seq: params.seq,
            rebase: false,
            too_big: false,
            repo: params.repo,
            commit: params.commit,
            rev: params.rev,
            since: params.since,
            blocks: CborBytes::new(params.blocks),
            ops,
            blobs: &[],
            time: params.time,
            prev_data: params.prev_data,
        },
    )
}

/// Encodes an ATProto `#identity` firehose frame.
pub fn identity_frame(seq: i64, did: &str, time: &str) -> Result<Vec<u8>, AtprotoError> {
    #[derive(Serialize)]
    struct Identity<'a> {
        seq: i64,
        did: &'a str,
        time: &'a str,
    }

    message("#identity", &Identity { seq, did, time })
}

/// Encodes an ATProto `#account` firehose frame.
pub fn account_frame(
    seq: i64,
    did: &str,
    active: bool,
    status: Option<&str>,
    time: &str,
) -> Result<Vec<u8>, AtprotoError> {
    #[derive(Serialize)]
    struct Account<'a> {
        seq: i64,
        did: &'a str,
        time: &'a str,
        active: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<&'a str>,
    }

    message(
        "#account",
        &Account {
            seq,
            did,
            time,
            active,
            status,
        },
    )
}

/// Encodes an ATProto `#sync` firehose frame.
pub fn sync_frame(
    seq: i64,
    did: &str,
    rev: &str,
    blocks: impl AsRef<[u8]>,
    time: &str,
) -> Result<Vec<u8>, AtprotoError> {
    #[derive(Serialize)]
    struct Sync<'a> {
        seq: i64,
        did: &'a str,
        rev: &'a str,
        blocks: &'a CborBytes,
        time: &'a str,
    }

    message(
        "#sync",
        &Sync {
            seq,
            did,
            rev,
            blocks: CborBytes::new(blocks.as_ref()),
            time,
        },
    )
}

/// Encodes an ATProto `#info` firehose frame (e.g., `OutdatedCursor`).
pub fn info_frame(name: &str, message_text: &str) -> Result<Vec<u8>, AtprotoError> {
    #[derive(Serialize)]
    struct Info<'a> {
        name: &'a str,
        message: &'a str,
    }

    message(
        "#info",
        &Info {
            name,
            message: message_text,
        },
    )
}

/// Encodes an ATProto error firehose frame (`op = -1`, e.g., `FutureCursor`).
pub fn error_frame(error: &str, message_text: &str) -> Result<Vec<u8>, AtprotoError> {
    #[derive(Serialize)]
    struct ErrBody<'a> {
        error: &'a str,
        message: &'a str,
    }

    framed(
        -1,
        None,
        &ErrBody {
            error,
            message: message_text,
        },
    )
}

/// Encodes the canonical `FutureCursor` (`op = -1`) error frame when a
/// subscriber's `?cursor=` exceeds `latest`.
pub fn future_cursor_frame(cursor: i64, latest: i64) -> Result<Vec<u8>, AtprotoError> {
    error_frame(
        "FutureCursor",
        &format!("cursor {cursor} is ahead of latest sequence {latest}"),
    )
}

/// Encodes the canonical `OutdatedCursor` (`#info`) frame when a subscriber's
/// `?cursor=` is older than the earliest retained sequence `oldest`.
pub fn outdated_cursor_frame(cursor: i64, oldest: i64) -> Result<Vec<u8>, AtprotoError> {
    info_frame(
        "OutdatedCursor",
        &format!("requested cursor {cursor} is older than earliest retained sequence {oldest}"),
    )
}

/// Parameters for encoding and signing a Tangled `org.tangled.git.pushEvent`
/// firehose frame.
#[derive(Debug, Clone, Copy)]
pub struct PushEventFrameParams<'a> {
    pub seq: i64,
    pub repo: &'a str,
    pub pusher: &'a str,
    pub edits: &'a [PushEventEdit],
    pub time: &'a str,
    pub options: &'a [String],
}

#[derive(Serialize)]
struct PushEventEditRef<'a> {
    name: &'a str,
    old: Option<&'a str>,
    new: Option<&'a str>,
}

#[derive(Serialize)]
struct PushEventBodyRef<'a> {
    repo: &'a str,
    pusher: &'a str,
    edits: Vec<PushEventEditRef<'a>>,
    time: &'a str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    options: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<&'a CborBytes>,
}

/// Encodes and signs a Tangled `org.tangled.git.pushEvent` firehose frame.
///
/// The signature is computed over the unsigned payload `{repo, pusher, edits,
/// time, options?}` (excluding `seq` and `sig`), with each edit always carrying
/// `"name"`, `"old"`, and `"new"` (`Null` when absent).
pub fn push_event_frame(
    params: PushEventFrameParams<'_>,
    signer: &dyn Signer,
) -> Result<Vec<u8>, AtprotoError> {
    let mut body = PushEventBodyRef {
        repo: params.repo,
        pusher: params.pusher,
        edits: params
            .edits
            .iter()
            .map(|e| PushEventEditRef {
                name: &e.name,
                old: e.old.as_deref(),
                new: e.new.as_deref(),
            })
            .collect(),
        time: params.time,
        options: params.options,
        seq: None,
        sig: None,
    };

    let unsigned = encode_cbor(&body)?;
    let sig = signer.sign_secp256k1(&unsigned)?;

    body.seq = Some(params.seq);
    body.sig = Some(CborBytes::new(&sig));

    message("org.tangled.git.pushEvent", &body)
}

#[derive(Deserialize)]
struct FrameHeader {
    op: i64,
    #[serde(default)]
    t: Option<String>,
}

/// Decodes a binary `subscribeRepos` frame (header CBOR + body CBOR).
pub fn decode_frame(bytes: &[u8]) -> Result<DecodedFrame, AtprotoError> {
    let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(bytes);
    let header = FrameHeader::deserialize(&mut de)
        .map_err(|e| AtprotoError::Internal(format!("frame header: {e}")))?;
    let body = Ipld::deserialize(&mut de)
        .map_err(|e| AtprotoError::Internal(format!("frame body: {e}")))?;

    de.end()
        .map_err(|e| AtprotoError::Internal(format!("trailing bytes after firehose frame: {e}")))?;

    Ok(DecodedFrame {
        op: header.op,
        event_type: header.t,
        body,
    })
}

/// Rewrites the `"seq"` field inside a binary CBOR firehose frame's body map
/// (preserving the header).
pub fn stamp_frame_seq(frame_bytes: &[u8], seq: i64) -> Result<Vec<u8>, AtprotoError> {
    let mut decoded = decode_frame(frame_bytes)?;
    if let Ipld::Map(ref mut body) = decoded.body {
        body.insert("seq".to_owned(), Ipld::Integer(seq.into()));
    }

    framed(decoded.op, decoded.event_type.as_deref(), &decoded.body)
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::signature::Verifier;
    use k256::ecdsa::{Signature, VerifyingKey};
    use prusik_types::dag_cbor_cid;

    use super::*;
    use crate::keys::K256Signer;
    use crate::repo::{encode, map};

    fn str_v(s: &str) -> Ipld {
        Ipld::String(s.into())
    }

    #[test]
    fn all_firehose_frame_types_encode_decode_and_stamp_seq() {
        let signer = K256Signer::from_slice(&[42u8; 32]).unwrap();
        let cid = dag_cbor_cid(&encode(&str_v("x")).unwrap());
        let t = "2026-12-28T00:00:00Z";

        let op = FrameOp {
            action: OpAction::Create,
            path: "org.tangled.git.refs/self".into(),
            cid: Some(cid),
            prev: None,
        };

        let cp = CommitFrameParams {
            seq: 10,
            repo: "did:plc:repo",
            commit: cid,
            rev: "3lubrptx57d22",
            since: None,
            blocks: &[1, 2, 3],
            ops: &[op],
            prev_data: None,
            time: t,
        };

        let commit = decode_frame(&commit_frame(cp).unwrap()).unwrap();
        let exp_op = map([
            ("action", str_v("create")),
            ("path", str_v("org.tangled.git.refs/self")),
            ("cid", Ipld::Link(cid)),
        ]);
        assert_eq!(commit.op, 1);
        assert_eq!(commit.event_type.as_deref(), Some("#commit"));
        assert_eq!(
            commit.body,
            map([
                ("seq", Ipld::Integer(10)),
                ("rebase", Ipld::Bool(false)),
                ("tooBig", Ipld::Bool(false)),
                ("repo", str_v("did:plc:repo")),
                ("commit", Ipld::Link(cid)),
                ("rev", str_v("3lubrptx57d22")),
                ("since", Ipld::Null),
                ("blocks", Ipld::Bytes(vec![1, 2, 3])),
                ("ops", Ipld::List(vec![exp_op])),
                ("blobs", Ipld::List(vec![])),
                ("time", str_v(t)),
            ])
        );

        let frames = [
            (
                identity_frame(11, "did:plc:repo", t).unwrap(),
                1,
                Some("#identity"),
                map([
                    ("seq", Ipld::Integer(11)),
                    ("did", str_v("did:plc:repo")),
                    ("time", str_v(t)),
                ]),
            ),
            (
                account_frame(12, "did:plc:repo", false, Some("deleted"), t).unwrap(),
                1,
                Some("#account"),
                map([
                    ("seq", Ipld::Integer(12)),
                    ("did", str_v("did:plc:repo")),
                    ("time", str_v(t)),
                    ("active", Ipld::Bool(false)),
                    ("status", str_v("deleted")),
                ]),
            ),
            (
                sync_frame(13, "did:plc:repo", "3lubrptx57d22", vec![9], t).unwrap(),
                1,
                Some("#sync"),
                map([
                    ("seq", Ipld::Integer(13)),
                    ("did", str_v("did:plc:repo")),
                    ("rev", str_v("3lubrptx57d22")),
                    ("blocks", Ipld::Bytes(vec![9])),
                    ("time", str_v(t)),
                ]),
            ),
            (
                info_frame("OutdatedCursor", "cursor too old").unwrap(),
                1,
                Some("#info"),
                map([
                    ("name", str_v("OutdatedCursor")),
                    ("message", str_v("cursor too old")),
                ]),
            ),
            (
                error_frame("FutureCursor", "cursor in future").unwrap(),
                -1,
                None,
                map([
                    ("error", str_v("FutureCursor")),
                    ("message", str_v("cursor in future")),
                ]),
            ),
        ];

        for (raw, op, ev, body) in frames {
            assert_eq!(
                decode_frame(&raw).unwrap(),
                DecodedFrame {
                    op,
                    event_type: ev.map(str::to_owned),
                    body
                }
            );
        }

        let edit = PushEventEdit {
            name: "refs/heads/main".into(),
            old: None,
            new: Some("a".repeat(40)),
        };
        let pp = PushEventFrameParams {
            seq: 14,
            repo: "did:plc:repo",
            pusher: "did:plc:user",
            edits: &[edit],
            time: t,
            options: &[],
        };
        let push = decode_frame(&push_event_frame(pp, &signer).unwrap()).unwrap();
        assert_eq!(
            (push.op, push.event_type.as_deref()),
            (1, Some("org.tangled.git.pushEvent"))
        );

        let Ipld::Map(mut body) = push.body else {
            panic!("map")
        };

        assert_eq!(body.remove("seq"), Some(Ipld::Integer(14)));

        let Ipld::Bytes(sig_b) = body.remove("sig").unwrap() else {
            panic!("bytes")
        };

        let vk = VerifyingKey::from_sec1_bytes(&signer.public_key_compressed()).unwrap();
        vk.verify(
            &encode(&Ipld::Map(body.clone())).unwrap(),
            &Signature::from_slice(&sig_b).unwrap(),
        )
        .unwrap();
        assert_eq!(
            body.get("edits"),
            Some(&Ipld::List(vec![map([
                ("name", str_v("refs/heads/main")),
                ("old", Ipld::Null),
                ("new", str_v(&"a".repeat(40)))
            ])]))
        );

        let opts = ["ci.skip".to_owned()];
        let pp2 = PushEventFrameParams {
            seq: 15,
            repo: "did:plc:repo",
            pusher: "did:plc:user",
            edits: &[],
            time: t,
            options: &opts,
        };
        let Ipld::Map(ob) = decode_frame(&push_event_frame(pp2, &signer).unwrap())
            .unwrap()
            .body
        else {
            panic!("map")
        };

        assert_eq!(ob.get("options"), Some(&Ipld::List(vec![str_v("ci.skip")])));

        for (raw, exp_op, exp_t) in [
            (
                identity_frame(0, "did:plc:repo", t).unwrap(),
                1,
                Some("#identity"),
            ),
            (error_frame("FutureCursor", "ahead").unwrap(), -1, None),
        ] {
            let dec = decode_frame(&stamp_frame_seq(&raw, 42).unwrap()).unwrap();
            assert_eq!((dec.op, dec.event_type.as_deref()), (exp_op, exp_t));
            let Ipld::Map(m) = dec.body else {
                panic!("map")
            };
            assert_eq!(m.get("seq"), Some(&Ipld::Integer(42)));
        }

        assert!(stamp_frame_seq(&[0xff], 1).is_err());
    }

    #[test]
    fn decode_frame_rejects_truncations_malformed_headers_and_trailing_bytes() {
        let valid = identity_frame(7, "did:plc:repo", "2026-12-28T00:00:00Z").unwrap();
        for len in 0..valid.len() {
            assert!(decode_frame(&valid[..len]).is_err(), "len={len}");
        }

        let empty = encode(&map([])).unwrap();
        let mut trailing = valid;
        trailing.extend_from_slice(&encode(&Ipld::Integer(0)).unwrap());
        let with_body = |hdr: Ipld| [encode(&hdr).unwrap(), empty.clone()].concat();

        for bad in [
            encode(&map([("op", Ipld::Integer(1)), ("t", str_v("#identity"))])).unwrap(),
            with_body(Ipld::Integer(1)),
            with_body(map([("t", str_v("#identity"))])),
            with_body(map([("op", Ipld::Integer(1)), ("t", Ipld::Integer(42))])),
            trailing,
        ] {
            assert!(decode_frame(&bad).is_err());
        }
    }
}
