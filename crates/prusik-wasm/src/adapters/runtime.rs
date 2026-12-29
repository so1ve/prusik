//! Runtime adapters: [`ComputeOffload`], [`FirehoseHub`], [`HttpClient`],
//! [`Clock`], and [`Entropy`].

use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    BoxFuture, ByteStream, Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy,
    FirehoseFrame, FirehoseHub, HeavyIngestRequest, HeavyReadRequest, HttpClient, HttpRequest,
    HttpResponse, PortError, PreparedPackSummary, RemoteSyncRequest, RemoteSyncSummary,
};
use prusik_types::{RepoDid, Tid};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::{decode_envelope, encode_payload};
use crate::bridge::HostBridge;
use crate::dto::{
    ComputeReadResultDto, HttpFetchRequestDto, decode_b64, deserialize_headers_json, encode_b64,
};

/// [`ComputeOffload`] adapter dispatching calls over `HostBridge::compute_rpc`.
pub struct BridgeComputeOffload<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeComputeOffload<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.compute_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> ComputeOffload for BridgeComputeOffload<B> {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.call("ingestHeavyPack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async move { self.call("runCompaction", &req).await })
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async move {
            let dto: ComputeReadResultDto = self.call("runHeavyRead", &req).await?;
            let bytes = decode_b64(&dto.body_b64)?;
            let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));

            Ok(stream)
        })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.call("runRemoteSync", &req).await })
    }
}

/// [`FirehoseHub`] adapter dispatching calls over `HostBridge::firehose_rpc`.
pub struct BridgeFirehoseHub<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeFirehoseHub<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.firehose_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.firehose_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> FirehoseHub for BridgeFirehoseHub<B> {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        Box::pin(async move {
            self.call(
                "deliverPublicFrame",
                &json!({ "repo_did": repo, "rev": rev, "frame_b64": encode_b64(&frame) }),
            )
            .await
        })
    }

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        Box::pin(async move { self.call_empty("latestSeq").await })
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        Box::pin(async move { self.call_empty("oldestSeq").await })
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        Box::pin(async move {
            self.call(
                "replayFrames",
                &json!({ "after_seq": after_seq, "limit": limit }),
            )
            .await
        })
    }
}

/// [`HttpClient`] adapter dispatching outbound requests over
/// `HostBridge::http_fetch`.
pub struct BridgeHttpClient<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeHttpClient<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> HttpClient for BridgeHttpClient<B> {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        Box::pin(async move {
            let headers: Vec<(String, String)> = req
                .headers
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_owned(), s.to_owned()))
                })
                .collect();
            let has_body = req.body.is_some();
            let body = req.body.unwrap_or_default();
            let req_dto = HttpFetchRequestDto {
                method: req.method.as_str().to_owned(),
                url: req.url.to_string(),
                headers,
                has_body,
            };
            let req_json = serde_json::to_string(&req_dto)
                .map_err(|err| PortError::Internal(format!("serialize HttpRequest: {err}")))?;
            let raw = self.bridge.http_fetch(req_json, body).await?;
            let status = StatusCode::from_u16(raw.status).map_err(|err| {
                PortError::Corrupt(format!("invalid HTTP status {}: {err}", raw.status))
            })?;
            let resp_headers = deserialize_headers_json(&raw.headers_json)?;

            Ok(HttpResponse {
                status,
                headers: resp_headers,
                body: raw.body,
            })
        })
    }
}

/// [`Clock`] adapter backed by `HostBridge::now_unix_micros`.
pub struct BridgeClock<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeClock<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> Clock for BridgeClock<B> {
    fn now_unix_micros(&self) -> u64 {
        self.bridge.now_unix_micros()
    }
}

/// [`Entropy`] adapter backed by `HostBridge::random_bytes`.
pub struct BridgeEntropy<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeEntropy<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> Entropy for BridgeEntropy<B> {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        self.bridge.random_bytes(dest)
    }
}
