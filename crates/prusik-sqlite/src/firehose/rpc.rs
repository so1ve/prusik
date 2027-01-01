//! Typed JSON RPC contracts ([`RpcMethod`]) and dispatcher for `FirehoseDO`.

use bytes::Bytes;
use prusik_ports::PortError;
use prusik_types::{RepoDid, Tid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::firehose::{self, DeliveredFrame, FirehoseBounds};
use crate::rpc_util::{RpcMethod, encode_err, encode_ok, parse_payload, unexpected_rpc_error};
use crate::session::SqlSession;

/// Outcome of dispatching a `FirehoseDO` JSON RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseRpcOutcome {
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast: Option<DeliveredFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_error: Option<String>,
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
    let res = match method {
        DeliverPublicFrameReq::METHOD => {
            parse_payload::<DeliverPublicFrameReq>(method, payload_json).and_then(|req| {
                let d = firehose::deliver_public_frame(
                    session,
                    &req.repo_did,
                    &req.rev,
                    &req.frame,
                    now,
                )?;

                Ok((encode_ok(&d.seq), d.is_new.then_some(d)))
            })
        }

        FirehoseBoundsReq::METHOD => parse_payload::<FirehoseBoundsReq>(method, payload_json)
            .and_then(|_| firehose::bounds(session))
            .map(|b| (encode_ok(&b), None)),
        _ => Err(PortError::Unsupported(format!(
            "unknown FirehoseDO firehoseRpc method: {method}"
        ))),
    };

    match res {
        Ok((envelope_json, broadcast)) => FirehoseRpcOutcome {
            envelope_json,
            broadcast,
            unexpected_error: None,
        },
        Err(err) => FirehoseRpcOutcome {
            envelope_json: encode_err(&err),
            broadcast: None,
            unexpected_error: unexpected_rpc_error(&err),
        },
    }
}
