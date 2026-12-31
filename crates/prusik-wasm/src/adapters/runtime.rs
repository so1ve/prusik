//! Runtime trait implementations ([`ComputeOffload`], [`FirehoseHub`],
//! [`HttpClient`], and [`NotifyRetryQueue`]) for [`BridgePorts`].

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    CompactionRequest, ComputeOffload, FirehoseHub, HttpClient, HttpRequest, HttpResponse,
    LocalForkRequest, NotifyRetryJob, NotifyRetryQueue, OffloadedCompactionResult, PortError,
    RemoteSyncRequest, RemoteSyncSummary, portable_async_trait,
};
use prusik_sqlite::RpcMethod;
use prusik_sqlite::firehose::rpc::DeliverPublicFrameReq;
use prusik_types::{RepoDid, Tid};

use super::{BridgePorts, call_rpc, call_typed_rpc, encode_payload};
use crate::dto::{HttpFetchRequestDto, deserialize_headers_json, header_map_to_pairs};

#[portable_async_trait]
impl ComputeOffload for BridgePorts {
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        call_rpc("runCompaction", &req, |payload| {
            self.bridge.compute_rpc("runCompaction", payload)
        })
        .await
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        call_rpc("runRemoteSync", &req, |payload| {
            self.bridge.compute_rpc("runRemoteSync", payload)
        })
        .await
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        call_rpc("runLocalFork", &req, |payload| {
            self.bridge.compute_rpc("runLocalFork", payload)
        })
        .await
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
        call_typed_rpc(
            &DeliverPublicFrameReq {
                repo_did: repo.clone(),
                rev: *rev,
                frame,
            },
            |payload| {
                self.bridge
                    .firehose_rpc(DeliverPublicFrameReq::METHOD, payload)
            },
        )
        .await
    }
}

#[portable_async_trait]
impl HttpClient for BridgePorts {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        let body = req.body.unwrap_or_default();
        let req_dto = HttpFetchRequestDto {
            method: req.method.as_str().to_owned(),
            url: req.url.to_string(),
            headers: header_map_to_pairs(&req.headers),
            max_response_bytes: req.max_response_bytes,
        };
        let req_json = encode_payload("HttpRequest", &req_dto)?;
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
