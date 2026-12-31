//! Runtime trait implementations ([`ComputeOffload`], [`FirehoseHub`],
//! [`HttpClient`], and [`NotifyRetryQueue`]) for [`BridgePorts`].

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    COMPUTE_ENDPOINT_COMPACT, COMPUTE_ENDPOINT_LOCAL_FORK, COMPUTE_ENDPOINT_REMOTE_SYNC,
    CompactionRequest, ComputeOffload, FirehoseHub, HttpClient, HttpRequest, HttpResponse,
    LocalForkRequest, NotifyRetryJob, NotifyRetryQueue, OffloadedCompactionResult, PortError,
    RemoteSyncRequest, RemoteSyncSummary, portable_async_trait,
};
use prusik_sqlite::RpcMethod;
use prusik_sqlite::firehose::rpc::DeliverPublicFrameReq;
use prusik_types::{RepoDid, Tid};

use super::{BridgePorts, call_typed_rpc, decode_json, encode_payload};
use crate::dto::{HttpFetchRequestDto, deserialize_headers_json, header_map_to_pairs};

#[portable_async_trait]
impl ComputeOffload for BridgePorts {
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        let payload = encode_payload(COMPUTE_ENDPOINT_COMPACT, &req)?;
        let raw = self
            .bridge
            .compute_rpc(COMPUTE_ENDPOINT_COMPACT, req.repo_did.as_str(), payload)
            .await?;

        decode_json(COMPUTE_ENDPOINT_COMPACT, &raw)
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        let payload = encode_payload(COMPUTE_ENDPOINT_REMOTE_SYNC, &req)?;
        let raw = self
            .bridge
            .compute_rpc(COMPUTE_ENDPOINT_REMOTE_SYNC, req.repo_did.as_str(), payload)
            .await?;

        decode_json(COMPUTE_ENDPOINT_REMOTE_SYNC, &raw)
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        let payload = encode_payload(COMPUTE_ENDPOINT_LOCAL_FORK, &req)?;
        let raw = self
            .bridge
            .compute_rpc(
                COMPUTE_ENDPOINT_LOCAL_FORK,
                req.dest_repo_did.as_str(),
                payload,
            )
            .await?;

        decode_json(COMPUTE_ENDPOINT_LOCAL_FORK, &raw)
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
