//! Single stateless `prusik-ports` adapter backed by
//! [`crate::bridge::HostBridge`].

mod object_store;
mod registry;
mod repo_meta;
mod runtime;

use std::sync::Arc;

use prusik_core::KnotPorts;
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HttpClient, ObjectStore, PortError, RegistryStore, RepoMetaStore,
    Signer,
};
use prusik_types::RepoDid;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bridge::HostBridge;
use crate::dto::RpcEnvelope;

/// Concrete adapter implementing every `prusik-ports` trait over one shared
/// `Arc<dyn HostBridge>` with zero per-port wrapper allocations.
#[derive(Clone)]
pub struct BridgePorts {
    bridge: Arc<dyn HostBridge>,
}

impl BridgePorts {
    pub fn new(bridge: Arc<dyn HostBridge>) -> Self {
        Self { bridge }
    }

    pub fn has_compute_rpc(&self) -> bool {
        self.bridge.has_compute_rpc()
    }

    pub fn into_knot_ports(self: &Arc<Self>, signer: Arc<dyn Signer>) -> KnotPorts {
        KnotPorts {
            objects: Arc::clone(self) as Arc<dyn ObjectStore>,
            meta: Arc::clone(self) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(self) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(self) as Arc<dyn FirehoseHub>,
            http: Arc::clone(self) as Arc<dyn HttpClient>,
            clock: Arc::clone(self) as Arc<dyn Clock>,
            entropy: Arc::clone(self) as Arc<dyn Entropy>,
            signer,
        }
    }

    async fn call_repo<P: Serialize, R: DeserializeOwned>(
        &self,
        repo: &RepoDid,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self
            .bridge
            .repo_rpc(repo.as_str(), method, payload_json)
            .await?;

        decode_envelope(method, &raw)
    }

    async fn call_repo_empty<R: DeserializeOwned>(
        &self,
        repo: &RepoDid,
        method: &str,
    ) -> Result<R, PortError> {
        let raw = self
            .bridge
            .repo_rpc(repo.as_str(), method, "{}".to_owned())
            .await?;

        decode_envelope(method, &raw)
    }

    async fn call_registry<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.registry_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_registry_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.registry_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }

    async fn call_firehose<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.firehose_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_firehose_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.firehose_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }

    async fn call_compute<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.compute_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }
}

fn encode_payload<P: Serialize>(method: &str, payload: &P) -> Result<String, PortError> {
    serde_json::to_string(payload)
        .map_err(|err| PortError::Internal(format!("failed to serialize {method} payload: {err}")))
}

fn decode_envelope<T: DeserializeOwned>(method: &str, raw: &str) -> Result<T, PortError> {
    let envelope: RpcEnvelope<T> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid RPC envelope from {method}: {err}")))?;

    envelope.into_result()
}
