//! Typed JSON RPC contracts ([`RpcMethod`]) and dispatcher for the global
//! Public Firehose Durable Object.

use bytes::Bytes;
use prusik_ports::PortError;
use prusik_types::{RepoDid, Tid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::firehose::{self, DeliveredFrame, FirehoseBounds};
use crate::rpc_util::{RpcMethod, encode_err, encode_ok, parse_payload, unexpected_rpc_error};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_error: Option<String>,
}

impl FirehoseRpcOutcome {
    fn ok<T: Serialize>(value: &T, broadcast: Option<DeliveredFrame>) -> Self {
        Self {
            envelope_json: encode_ok(value),
            broadcast,
            unexpected_error: None,
        }
    }

    fn err(err: &PortError) -> Self {
        Self {
            envelope_json: encode_err(err),
            broadcast: None,
            unexpected_error: unexpected_rpc_error(err),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverPublicFrameReq {
    pub repo_did: RepoDid,
    pub rev: Tid,
    #[serde(rename = "frame_b64", with = "crate::rpc_util::b64_bytes")]
    pub frame: Bytes,
}

impl RpcMethod for DeliverPublicFrameReq {
    const METHOD: &'static str = "deliverPublicFrame";
    type Response = i64;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseBoundsReq {}

impl RpcMethod for FirehoseBoundsReq {
    const METHOD: &'static str = "bounds";
    type Response = FirehoseBounds;
}

/// Dispatches a `FirehoseDO` JSON RPC method against `session`.
pub fn dispatch_firehose_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
) -> FirehoseRpcOutcome {
    match dispatch_firehose_rpc_inner(session, method, payload_json, now) {
        Ok(outcome) => outcome,
        Err(err) => FirehoseRpcOutcome::err(&err),
    }
}

fn dispatch_firehose_rpc_inner<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
) -> Result<FirehoseRpcOutcome, PortError> {
    match method {
        <DeliverPublicFrameReq as RpcMethod>::METHOD => {
            let req: DeliverPublicFrameReq = parse_payload(method, payload_json)?;
            let delivered =
                firehose::deliver_public_frame(session, &req.repo_did, &req.rev, &req.frame, now)?;
            let seq: <DeliverPublicFrameReq as RpcMethod>::Response = delivered.seq;
            let broadcast = if delivered.is_new {
                Some(delivered)
            } else {
                None
            };
            Ok(FirehoseRpcOutcome::ok(&seq, broadcast))
        }
        <FirehoseBoundsReq as RpcMethod>::METHOD => {
            let _: FirehoseBoundsReq = parse_payload(method, payload_json)?;
            let b: <FirehoseBoundsReq as RpcMethod>::Response = firehose::bounds(session)?;
            Ok(FirehoseRpcOutcome::ok(&b, None))
        }
        _ => Err(PortError::Unsupported(format!(
            "unknown FirehoseDO firehoseRpc method: {method}"
        ))),
    }
}
