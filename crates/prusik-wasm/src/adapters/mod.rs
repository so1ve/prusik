//! `prusik-ports` trait adapters backed by [`crate::bridge::HostBridge`].

mod object_store;
mod registry;
mod repo_meta;
mod runtime;

pub use object_store::{BridgeObjectStore, DeferredR2Stream, StreamDeferralMode};
use prusik_ports::PortError;
pub use registry::BridgeRegistryStore;
pub use repo_meta::BridgeRepoMetaStore;
pub use runtime::{
    BridgeClock, BridgeComputeOffload, BridgeEntropy, BridgeFirehoseHub, BridgeHttpClient,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::dto::RpcEnvelope;

fn encode_payload<P: Serialize>(method: &str, payload: &P) -> Result<String, PortError> {
    serde_json::to_string(payload)
        .map_err(|err| PortError::Internal(format!("failed to serialize {method} payload: {err}")))
}

fn decode_envelope<T: DeserializeOwned>(method: &str, raw: &str) -> Result<T, PortError> {
    let envelope: RpcEnvelope<T> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid RPC envelope from {method}: {err}")))?;

    envelope.into_result()
}
