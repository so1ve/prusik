//! JSON RPC dispatcher for the global Public Firehose Durable Object.

use prusik_ports::PortError;
use prusik_types::{RepoDid, Tid};
use serde::{Deserialize, Serialize};

use crate::firehose::{self, DeliveredFrame, MAX_SYNC_REPLAY_BYTES, MAX_SYNC_REPLAY_FRAMES};
use crate::rpc_util::{decode_b64, encode_err, encode_ok, parse_payload};
use crate::session::SqlSession;

/// Outcome of dispatching a `FirehoseDO` JSON RPC method.
///
/// When `deliverPublicFrame` inserts a newly sequenced frame, `broadcast`
/// carries the stamped frame so the host can fan it out to live WebSocket
/// subscribers; duplicate `(repo_did, rev)` deliveries leave `broadcast =
/// None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseRpcOutcome {
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast: Option<DeliveredFrame>,
}

impl FirehoseRpcOutcome {
    fn ok<T: Serialize>(value: &T, broadcast: Option<DeliveredFrame>) -> Self {
        Self {
            envelope_json: encode_ok(value),
            broadcast,
        }
    }

    fn err(err: &PortError) -> Self {
        Self {
            envelope_json: encode_err(err),
            broadcast: None,
        }
    }
}

#[derive(Deserialize)]
struct DeliverPublicFrameReq {
    repo_did: RepoDid,
    rev: Tid,
    frame_b64: String,
}

#[derive(Deserialize)]
struct ReplayFramesReq {
    after_seq: i64,
    limit: u32,
}

const fn default_max_sync_replay_frames() -> u32 {
    MAX_SYNC_REPLAY_FRAMES
}

const fn default_max_sync_replay_bytes() -> u64 {
    MAX_SYNC_REPLAY_BYTES
}

#[derive(Deserialize)]
struct PlanSyncReplayReq {
    #[serde(default)]
    cursor: Option<i64>,
    #[serde(default = "default_max_sync_replay_frames")]
    max_frames: u32,
    #[serde(default = "default_max_sync_replay_bytes")]
    max_bytes: u64,
}

/// Dispatches a `FirehoseDO` JSON RPC method against `session`.
pub fn dispatch_firehose_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
) -> FirehoseRpcOutcome {
    match dispatch_firehose_rpc_inner(session, method, payload_json, now_secs) {
        Ok(outcome) => outcome,
        Err(err) => FirehoseRpcOutcome::err(&err),
    }
}

fn dispatch_firehose_rpc_inner<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
) -> Result<FirehoseRpcOutcome, PortError> {
    match method {
        "deliverPublicFrame" => {
            let req: DeliverPublicFrameReq = parse_payload(method, payload_json)?;
            let frame_bytes = decode_b64(&req.frame_b64)?;
            let delivered = firehose::deliver_public_frame(
                session,
                &req.repo_did,
                &req.rev,
                &frame_bytes,
                now_secs,
            )?;
            let seq = delivered.seq;
            let broadcast = if delivered.is_new {
                Some(delivered)
            } else {
                None
            };
            Ok(FirehoseRpcOutcome::ok(&seq, broadcast))
        }
        "bounds" => {
            let b = firehose::bounds(session)?;
            Ok(FirehoseRpcOutcome::ok(&b, None))
        }
        "replayFrames" => {
            let req: ReplayFramesReq = parse_payload(method, payload_json)?;
            let frames = firehose::replay_frames(session, req.after_seq, req.limit)?;
            Ok(FirehoseRpcOutcome::ok(&frames, None))
        }
        "planSyncReplayWindow" => {
            let req: PlanSyncReplayReq = parse_payload(method, payload_json)?;
            let plan = firehose::plan_sync_replay_window(
                session,
                req.cursor,
                req.max_frames,
                req.max_bytes,
            )?;
            Ok(FirehoseRpcOutcome::ok(&plan, None))
        }
        _ => Err(PortError::Unsupported(format!(
            "unknown FirehoseDO firehoseRpc method: {method}"
        ))),
    }
}
