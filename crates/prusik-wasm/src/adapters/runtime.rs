//! Runtime trait implementations ([`ComputeOffload`], [`FirehoseHub`],
//! [`HttpClient`], [`NotifyRetryQueue`], [`Clock`], and [`Entropy`]) for
//! [`BridgePorts`].

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    BoxFuture, Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, FirehoseHub,
    HeavyIngestRequest, HttpClient, HttpRequest, HttpResponse, NotifyRetryJob, NotifyRetryQueue,
    PortError, PreparedPackSummary, RemoteSyncRequest, RemoteSyncSummary,
};
use prusik_types::{RepoDid, Tid};
use serde_json::json;

use super::{BridgePorts, encode_payload};
use crate::bridge::{platform_fill_random_bytes, platform_now_unix_micros};
use crate::dto::{HttpFetchRequestDto, deserialize_headers_json, encode_b64};

impl ComputeOffload for BridgePorts {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.call_compute("ingestHeavyPack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async move { self.call_compute("runCompaction", &req).await })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.call_compute("runRemoteSync", &req).await })
    }
}

impl FirehoseHub for BridgePorts {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        Box::pin(async move {
            self.call_firehose(
                "deliverPublicFrame",
                &json!({ "repo_did": repo, "rev": rev, "frame_b64": encode_b64(&frame) }),
            )
            .await
        })
    }
}

impl HttpClient for BridgePorts {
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
        })
    }
}

impl NotifyRetryQueue for BridgePorts {
    fn enqueue<'a>(&'a self, job: NotifyRetryJob) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let job_json = encode_payload("enqueueNotifyRetry", &job)?;
            self.bridge.enqueue_notify_retry(job_json).await
        })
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
