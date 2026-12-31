//! Single stateless `prusik-ports` and `prusik-sqlite` RPC transport adapter
//! backed by [`crate::bridge::HostBridge`].

mod object_store;
mod runtime;

use std::future::Future;
use std::sync::Arc;

use prusik_ports::{PortError, portable_async_trait};
use prusik_sqlite::repo::rpc::StageGitSnapshotReq;
use prusik_sqlite::rpc_util::RpcEnvelope;
use prusik_sqlite::{RegistryOp, RegistryOpTransport, RepoOp, RepoOpTransport, RpcMethod};
use prusik_types::RepoDid;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bridge::HostBridge;

/// Concrete adapter implementing `prusik-ports` runtime traits and
/// `prusik-sqlite` RPC transports over one shared `Arc<dyn HostBridge>`.
#[derive(Clone)]
pub struct BridgePorts {
    bridge: Arc<dyn HostBridge>,
}

impl BridgePorts {
    pub fn new(bridge: Arc<dyn HostBridge>) -> Self {
        Self { bridge }
    }
}

#[portable_async_trait]
impl RepoOpTransport for BridgePorts {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        call_typed_rpc(&op, |payload| {
            self.bridge.repo_rpc(repo.as_str(), O::METHOD, payload)
        })
        .await
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        call_typed_rpc(
            &StageGitSnapshotReq {
                snapshot_key: snapshot_key.to_owned(),
                include_commits,
            },
            |payload| {
                self.bridge
                    .repo_rpc(repo.as_str(), StageGitSnapshotReq::METHOD, payload)
            },
        )
        .await
    }
}

#[portable_async_trait]
impl RegistryOpTransport for BridgePorts {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        call_typed_rpc(&op, |payload| self.bridge.registry_rpc(O::METHOD, payload)).await
    }
}

fn call_rpc<P, R, Fut>(
    method: &'static str,
    payload: &P,
    send: impl FnOnce(String) -> Fut,
) -> impl Future<Output = Result<R, PortError>>
where
    P: Serialize,
    R: DeserializeOwned,
    Fut: Future<Output = Result<String, PortError>>,
{
    let fut = encode_payload(method, payload).map(send);
    async move {
        let raw = fut?.await?;

        decode_envelope(method, &raw)
    }
}

fn call_typed_rpc<R, Fut>(
    req: &R,
    send: impl FnOnce(String) -> Fut,
) -> impl Future<Output = Result<R::Response, PortError>>
where
    R: RpcMethod,
    Fut: Future<Output = Result<String, PortError>>,
{
    call_rpc(R::METHOD, req, send)
}

fn encode_payload<P: Serialize>(label: &str, payload: &P) -> Result<String, PortError> {
    serde_json::to_string(payload)
        .map_err(|err| PortError::Internal(format!("failed to serialize {label}: {err}")))
}

fn decode_json<T: DeserializeOwned>(label: &str, raw: &str) -> Result<T, PortError> {
    serde_json::from_str(raw).map_err(|err| PortError::Corrupt(format!("invalid {label}: {err}")))
}

fn decode_envelope<T: DeserializeOwned>(method: &str, raw: &str) -> Result<T, PortError> {
    let envelope: RpcEnvelope<T> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid RPC envelope from {method}: {err}")))?;

    envelope.into_result()
}
