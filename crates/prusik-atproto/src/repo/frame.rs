use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_ports::Signer;
use serde::Deserialize;

use super::{encode, fields, link, map};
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

fn framed(header: &Ipld, body: &Ipld) -> Result<Vec<u8>, AtprotoError> {
    let mut out = encode(header)?;
    out.extend(encode(body)?);
    Ok(out)
}

fn message(event_type: &str, body: &Ipld) -> Result<Vec<u8>, AtprotoError> {
    framed(
        &map([
            ("op", Ipld::Integer(1)),
            ("t", Ipld::String(event_type.to_owned())),
        ]),
        body,
    )
}

fn text(value: &str) -> Ipld {
    Ipld::String(value.to_owned())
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

/// Encodes an ATProto `#commit` firehose frame.
pub fn commit_frame(params: CommitFrameParams<'_>) -> Result<Vec<u8>, AtprotoError> {
    let ops = params
        .ops
        .iter()
        .map(|op| {
            let mut op_fields = fields([
                ("action", text(op.action.as_str())),
                ("path", text(&op.path)),
                ("cid", link(op.cid)),
            ]);
            if let Some(prev) = op.prev {
                op_fields.insert("prev".to_owned(), Ipld::Link(prev));
            }
            Ipld::Map(op_fields)
        })
        .collect();

    let mut body = fields([
        ("seq", Ipld::Integer(params.seq.into())),
        ("rebase", Ipld::Bool(false)),
        ("tooBig", Ipld::Bool(false)),
        ("repo", text(params.repo)),
        ("commit", Ipld::Link(params.commit)),
        ("rev", text(params.rev)),
        ("since", params.since.map(text).unwrap_or(Ipld::Null)),
        ("blocks", Ipld::Bytes(params.blocks.to_vec())),
        ("ops", Ipld::List(ops)),
        ("blobs", Ipld::List(Vec::new())),
        ("time", text(params.time)),
    ]);
    if let Some(prev_data) = params.prev_data {
        body.insert("prevData".to_owned(), Ipld::Link(prev_data));
    }

    message("#commit", &Ipld::Map(body))
}

/// Encodes an ATProto `#identity` firehose frame.
pub fn identity_frame(seq: i64, did: &str, time: &str) -> Result<Vec<u8>, AtprotoError> {
    message(
        "#identity",
        &map([
            ("seq", Ipld::Integer(seq.into())),
            ("did", text(did)),
            ("time", text(time)),
        ]),
    )
}

/// Encodes an ATProto `#account` firehose frame.
pub fn account_frame(
    seq: i64,
    did: &str,
    active: bool,
    status: Option<&str>,
    time: &str,
) -> Result<Vec<u8>, AtprotoError> {
    let mut body = fields([
        ("seq", Ipld::Integer(seq.into())),
        ("did", text(did)),
        ("time", text(time)),
        ("active", Ipld::Bool(active)),
    ]);
    if let Some(status) = status {
        body.insert("status".to_owned(), text(status));
    }
    message("#account", &Ipld::Map(body))
}

/// Encodes an ATProto `#sync` firehose frame.
pub fn sync_frame(
    seq: i64,
    did: &str,
    rev: &str,
    blocks: Vec<u8>,
    time: &str,
) -> Result<Vec<u8>, AtprotoError> {
    message(
        "#sync",
        &map([
            ("seq", Ipld::Integer(seq.into())),
            ("did", text(did)),
            ("rev", text(rev)),
            ("blocks", Ipld::Bytes(blocks)),
            ("time", text(time)),
        ]),
    )
}

/// Encodes an ATProto `#info` firehose frame (e.g., `OutdatedCursor`).
pub fn info_frame(name: &str, message_text: &str) -> Result<Vec<u8>, AtprotoError> {
    message(
        "#info",
        &map([("name", text(name)), ("message", text(message_text))]),
    )
}

/// Encodes an ATProto error firehose frame (`op = -1`, e.g., `FutureCursor`).
pub fn error_frame(error: &str, message_text: &str) -> Result<Vec<u8>, AtprotoError> {
    framed(
        &map([("op", Ipld::Integer(-1))]),
        &map([("error", text(error)), ("message", text(message_text))]),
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

/// Encodes and signs a Tangled `org.tangled.git.pushEvent` firehose frame.
///
/// The signature is computed over the unsigned payload `{repo, pusher, edits,
/// time, options?}` (excluding `seq` and `sig`), with each edit always carrying
/// `"name"`, `"old"`, and `"new"` (`Null` when absent).
pub fn push_event_frame(
    params: PushEventFrameParams<'_>,
    signer: &dyn Signer,
) -> Result<Vec<u8>, AtprotoError> {
    let encoded_edits: Vec<Ipld> = params
        .edits
        .iter()
        .map(|edit| {
            map([
                ("name", text(&edit.name)),
                ("new", edit.new.as_deref().map(text).unwrap_or(Ipld::Null)),
                ("old", edit.old.as_deref().map(text).unwrap_or(Ipld::Null)),
            ])
        })
        .collect();

    let mut body = fields([
        ("repo", text(params.repo)),
        ("pusher", text(params.pusher)),
        ("edits", Ipld::List(encoded_edits)),
        ("time", text(params.time)),
    ]);
    if !params.options.is_empty() {
        body.insert(
            "options".to_owned(),
            Ipld::List(params.options.iter().map(|o| text(o)).collect()),
        );
    }

    let unsigned = encode(&Ipld::Map(body.clone()))?;
    let sig = signer.sign_secp256k1(&unsigned)?;
    body.insert("seq".to_owned(), Ipld::Integer(params.seq.into()));
    body.insert("sig".to_owned(), Ipld::Bytes(sig.to_vec()));

    message("org.tangled.git.pushEvent", &Ipld::Map(body))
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
        .map_err(|e| AtprotoError::Decode(format!("frame header: {e}")))?;
    let body =
        Ipld::deserialize(&mut de).map_err(|e| AtprotoError::Decode(format!("frame body: {e}")))?;
    de.end()
        .map_err(|e| AtprotoError::Decode(format!("trailing bytes after firehose frame: {e}")))?;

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
    let mut header = fields([("op", Ipld::Integer(decoded.op.into()))]);
    if let Some(event_type) = decoded.event_type {
        header.insert("t".to_owned(), Ipld::String(event_type));
    }
    framed(&Ipld::Map(header), &decoded.body)
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::signature::Verifier;
    use k256::ecdsa::{Signature, VerifyingKey};
    use prusik_types::dag_cbor_cid;

    use super::*;
    use crate::keys::K256Signer;

    fn body_map(frame: DecodedFrame) -> std::collections::BTreeMap<String, Ipld> {
        let Ipld::Map(map) = frame.body else {
            panic!("frame body must be CBOR map");
        };
        map
    }

    #[test]
    fn all_firehose_frame_types_encode_and_decode_cleanly() {
        let signer = K256Signer::from_slice(&[42u8; 32]).unwrap();
        let cid = dag_cbor_cid(&encode(&Ipld::String("x".into())).unwrap());

        let commit = decode_frame(
            &commit_frame(CommitFrameParams {
                seq: 10,
                repo: "did:plc:repo",
                commit: cid,
                rev: "3lubrptx57d22",
                since: None,
                blocks: &[1, 2, 3],
                ops: &[FrameOp {
                    action: OpAction::Create,
                    path: "org.tangled.git.refs/self".into(),
                    cid: Some(cid),
                    prev: None,
                }],
                prev_data: None,
                time: "2026-12-28T00:00:00Z",
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(commit.op, 1);
        assert_eq!(commit.event_type.as_deref(), Some("#commit"));
        let commit_body = body_map(commit);
        assert_eq!(commit_body.get("seq"), Some(&Ipld::Integer(10)));
        assert_eq!(
            commit_body.get("repo"),
            Some(&Ipld::String("did:plc:repo".into()))
        );
        assert_eq!(commit_body.get("commit"), Some(&Ipld::Link(cid)));
        assert_eq!(
            commit_body.get("rev"),
            Some(&Ipld::String("3lubrptx57d22".into()))
        );
        assert_eq!(commit_body.get("since"), Some(&Ipld::Null));
        assert_eq!(commit_body.get("blocks"), Some(&Ipld::Bytes(vec![1, 2, 3])));
        assert!(!commit_body.contains_key("prevData"));
        let Some(Ipld::List(ops)) = commit_body.get("ops") else {
            panic!("ops must be list");
        };
        assert_eq!(
            ops,
            &vec![map([
                ("action", Ipld::String("create".into())),
                ("path", Ipld::String("org.tangled.git.refs/self".into())),
                ("cid", Ipld::Link(cid)),
            ])]
        );

        let id = decode_frame(&identity_frame(11, "did:plc:repo", "2026-12-28T00:00:00Z").unwrap())
            .unwrap();
        assert_eq!(id.op, 1);
        assert_eq!(id.event_type.as_deref(), Some("#identity"));
        let id_body = body_map(id);
        assert_eq!(id_body.get("seq"), Some(&Ipld::Integer(11)));
        assert_eq!(
            id_body.get("did"),
            Some(&Ipld::String("did:plc:repo".into()))
        );
        assert_eq!(
            id_body.get("time"),
            Some(&Ipld::String("2026-12-28T00:00:00Z".into()))
        );

        let acc = decode_frame(
            &account_frame(
                12,
                "did:plc:repo",
                false,
                Some("deleted"),
                "2026-12-28T00:00:00Z",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(acc.event_type.as_deref(), Some("#account"));
        let acc_body = body_map(acc);
        assert_eq!(acc_body.get("seq"), Some(&Ipld::Integer(12)));
        assert_eq!(acc_body.get("active"), Some(&Ipld::Bool(false)));
        assert_eq!(
            acc_body.get("status"),
            Some(&Ipld::String("deleted".into()))
        );

        let sync = decode_frame(
            &sync_frame(
                13,
                "did:plc:repo",
                "3lubrptx57d22",
                vec![9],
                "2026-12-28T00:00:00Z",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(sync.event_type.as_deref(), Some("#sync"));
        let sync_body = body_map(sync);
        assert_eq!(sync_body.get("seq"), Some(&Ipld::Integer(13)));
        assert_eq!(
            sync_body.get("rev"),
            Some(&Ipld::String("3lubrptx57d22".into()))
        );
        assert_eq!(sync_body.get("blocks"), Some(&Ipld::Bytes(vec![9])));

        let info = decode_frame(&info_frame("OutdatedCursor", "cursor too old").unwrap()).unwrap();
        assert_eq!(info.op, 1);
        assert_eq!(info.event_type.as_deref(), Some("#info"));
        let info_body = body_map(info);
        assert_eq!(
            info_body.get("name"),
            Some(&Ipld::String("OutdatedCursor".into()))
        );
        assert_eq!(
            info_body.get("message"),
            Some(&Ipld::String("cursor too old".into()))
        );

        let err = decode_frame(&error_frame("FutureCursor", "cursor in future").unwrap()).unwrap();
        assert_eq!(err.op, -1);
        assert_eq!(err.event_type, None);
        let err_body = body_map(err);
        assert_eq!(
            err_body.get("error"),
            Some(&Ipld::String("FutureCursor".into()))
        );
        assert_eq!(
            err_body.get("message"),
            Some(&Ipld::String("cursor in future".into()))
        );

        let push_bytes = push_event_frame(
            PushEventFrameParams {
                seq: 14,
                repo: "did:plc:repo",
                pusher: "did:plc:user",
                edits: &[PushEventEdit {
                    name: "refs/heads/main".into(),
                    old: None,
                    new: Some("a".repeat(40)),
                }],
                time: "2026-12-28T00:00:00Z",
                options: &[],
            },
            &signer,
        )
        .unwrap();
        let push = decode_frame(&push_bytes).unwrap();
        assert_eq!(push.op, 1);
        assert_eq!(
            push.event_type.as_deref(),
            Some("org.tangled.git.pushEvent")
        );

        // Verify signature is over unsigned payload WITHOUT seq and sig, and
        // edit keeps explicit old: Null
        let mut body = body_map(push);
        assert_eq!(body.remove("seq"), Some(Ipld::Integer(14)));
        let Ipld::Bytes(sig_bytes) = body.remove("sig").unwrap() else {
            panic!("sig must be bytes");
        };
        let Ipld::List(edits) = body.get("edits").unwrap() else {
            panic!("edits must be list");
        };
        let Ipld::Map(edit0) = &edits[0] else {
            panic!("edit must be map");
        };
        assert_eq!(edit0.get("old"), Some(&Ipld::Null));
        assert_eq!(edit0.get("new"), Some(&Ipld::String("a".repeat(40))));

        let unsigned_cbor = encode(&Ipld::Map(body)).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&signer.public_key_compressed()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(&unsigned_cbor, &sig).unwrap();

        let opts = ["ci.skip".to_owned()];
        let push_with_opts = decode_frame(
            &push_event_frame(
                PushEventFrameParams {
                    seq: 15,
                    repo: "did:plc:repo",
                    pusher: "did:plc:user",
                    edits: &[],
                    time: "2026-12-28T00:00:00Z",
                    options: &opts,
                },
                &signer,
            )
            .unwrap(),
        )
        .unwrap();
        let opts_body = body_map(push_with_opts);
        assert_eq!(
            opts_body.get("options"),
            Some(&Ipld::List(vec![Ipld::String("ci.skip".into())]))
        );
    }

    #[test]
    fn decode_frame_rejects_truncated_malformed_headers_and_trailing_bytes() {
        let valid_frame = identity_frame(7, "did:plc:repo", "2026-12-28T00:00:00Z").unwrap();
        assert!(decode_frame(&valid_frame).is_ok());

        // Every strict prefix truncation of a valid frame fails cleanly.
        for len in 0..valid_frame.len() {
            assert!(
                decode_frame(&valid_frame[..len]).is_err(),
                "expected frame decode error at truncated length {len} of {}",
                valid_frame.len()
            );
        }

        // Header without body, non-map header, missing op, bad t, and trailing
        // bytes.
        let header_only = encode(&map([
            ("op", Ipld::Integer(1)),
            ("t", Ipld::String("#identity".into())),
        ]))
        .unwrap();
        assert!(decode_frame(&header_only).is_err());

        let mut non_map_header = encode(&Ipld::Integer(1)).unwrap();
        non_map_header.extend_from_slice(&encode(&map([])).unwrap());
        assert!(decode_frame(&non_map_header).is_err());

        let mut missing_op = encode(&map([("t", Ipld::String("#identity".into()))])).unwrap();
        missing_op.extend_from_slice(&encode(&map([])).unwrap());
        assert!(decode_frame(&missing_op).is_err());

        let mut bad_t = encode(&map([("op", Ipld::Integer(1)), ("t", Ipld::Integer(42))])).unwrap();
        bad_t.extend_from_slice(&encode(&map([])).unwrap());
        assert!(decode_frame(&bad_t).is_err());

        let mut trailing = valid_frame;
        trailing.extend_from_slice(&encode(&Ipld::Integer(0)).unwrap());
        assert!(decode_frame(&trailing).is_err());
    }

    #[test]
    fn stamp_frame_seq_rewrites_seq_and_preserves_header_and_fields() {
        let raw = identity_frame(0, "did:plc:repo", "2026-12-28T00:00:00Z").unwrap();
        let stamped = stamp_frame_seq(&raw, 42).unwrap();
        let decoded = decode_frame(&stamped).unwrap();
        assert_eq!(decoded.op, 1);
        assert_eq!(decoded.event_type.as_deref(), Some("#identity"));
        let body = body_map(decoded);
        assert_eq!(body.get("seq"), Some(&Ipld::Integer(42)));
        assert_eq!(body.get("did"), Some(&Ipld::String("did:plc:repo".into())));
        assert_eq!(
            body.get("time"),
            Some(&Ipld::String("2026-12-28T00:00:00Z".into()))
        );

        // Header without `t` (op = -1 error frame) stays header-compatible.
        let err_raw = error_frame("FutureCursor", "ahead").unwrap();
        let err_stamped = stamp_frame_seq(&err_raw, 9).unwrap();
        let err_decoded = decode_frame(&err_stamped).unwrap();
        assert_eq!(err_decoded.op, -1);
        assert_eq!(err_decoded.event_type, None);
        assert_eq!(body_map(err_decoded).get("seq"), Some(&Ipld::Integer(9)));

        // Malformed input returns Decode error.
        assert!(stamp_frame_seq(&[0xff], 1).is_err());
    }
}
