//! Runtime trait implementations ([`ComputeOffload`], [`FirehoseHub`],
//! [`HttpClient`], [`NotifyRetryQueue`], [`Clock`], and [`Entropy`]) for
//! [`BridgePorts`].

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, FirehoseHub,
    HeavyIngestRequest, HttpClient, HttpRequest, HttpResponse, LocalForkRequest, NotifyRetryJob,
    NotifyRetryQueue, PortError, PreparedPackSummary, RemoteSyncRequest, RemoteSyncSummary,
    portable_async_trait,
};
use prusik_types::{RepoDid, Tid};
use serde::Serialize;

use super::{BridgePorts, encode_payload};
use crate::bridge::{platform_fill_random_bytes, platform_now_unix_micros};
use crate::dto::{HttpFetchRequestDto, deserialize_headers_json, encode_b64};

#[derive(Serialize)]
struct DeliverPublicFrameReq<'a> {
    repo_did: &'a RepoDid,
    rev: &'a Tid,
    frame_b64: String,
}

#[portable_async_trait]
impl ComputeOffload for BridgePorts {
    async fn ingest_heavy_pack(
        &self,
        req: HeavyIngestRequest,
    ) -> Result<PreparedPackSummary, PortError> {
        self.call_compute("ingestHeavyPack", &req).await
    }

    async fn run_compaction(&self, req: CompactionRequest) -> Result<CompactionSummary, PortError> {
        self.call_compute("runCompaction", &req).await
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        self.call_compute("runRemoteSync", &req).await
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        self.call_compute("runLocalFork", &req).await
    }
}

#[portable_async_trait]
impl FirehoseHub for BridgePorts {
    async fn deliver_public_frame(
        &self,
        repo: &RepoDid,
        rev: &Tid,
        frame: Bytes,
    ) -> Result<i64, PortError> {
        self.call_firehose(
            "deliverPublicFrame",
            &DeliverPublicFrameReq {
                repo_did: repo,
                rev,
                frame_b64: encode_b64(&frame),
            },
        )
        .await
    }
}

#[portable_async_trait]
impl HttpClient for BridgePorts {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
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
            max_response_bytes: req.max_response_bytes,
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
    }
}

#[portable_async_trait]
impl NotifyRetryQueue for BridgePorts {
    async fn enqueue(&self, job: NotifyRetryJob) -> Result<(), PortError> {
        let job_json = encode_payload("enqueueNotifyRetry", &job)?;

        self.bridge.enqueue_notify_retry(job_json).await
    }
}

impl Clock for BridgePorts {
    fn now_unix_micros(&self) -> u64 {
        platform_now_unix_micros()
    }
}

impl Entropy for BridgePorts {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        platform_fill_random_bytes(dest)
    }
}
