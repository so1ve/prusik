//! Direct `wasm32` JavaScript `HostBridge` bindings, isolate clock/entropy
//! runtime, and concrete `prusik-ports` / `prusik-sqlite` trait impls.

use std::future::Future;
use std::ops::Range;

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    COMPUTE_ENDPOINT_COMPACT, COMPUTE_ENDPOINT_LOCAL_FORK, COMPUTE_ENDPOINT_REMOTE_SYNC, Clock,
    CompactionRequest, ComputeOffload, Entropy, FirehoseHub, HttpClient, HttpRequest, HttpResponse,
    ListPage, LocalForkRequest, NotifyRetryJob, NotifyRetryQueue, ObjectMeta, ObjectStore,
    OffloadedCompactionResult, PortError, PresignRequest, PresignedUrl, PutOptions,
    RemoteSyncRequest, RemoteSyncSummary, portable_async_trait,
};
use prusik_sqlite::firehose::rpc::DeliverPublicFrameReq;
use prusik_sqlite::repo::rpc::StageGitSnapshotReq;
use prusik_sqlite::rpc_util::RpcEnvelope;
use prusik_sqlite::{
    MAX_PORTABLE_SQL_INT, RegistryOp, RegistryOpTransport, RepoOp, RepoOpTransport, RpcMethod,
};
use prusik_types::{RepoDid, Tid};
use serde::Serialize;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::{JsCast, JsValue};

use crate::dto::{deserialize_headers_json, header_map_to_pairs};

const MAX_CRYPTO_CHUNK: usize = 65_536;

#[derive(Serialize)]
struct HttpFetchRequestDto {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_bytes: Option<u64>,
}

#[wasm_bindgen]
extern "C" {
    type JsBridge;

    #[wasm_bindgen(method, structural, catch, js_name = "r2Head")]
    fn r2_head(this: &JsBridge, key: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2Get")]
    fn r2_get(this: &JsBridge, key: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2GetRange")]
    fn r2_get_range(this: &JsBridge, key: &str, start: f64, end: f64) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2Put")]
    fn r2_put(
        this: &JsBridge,
        key: &str,
        body: &js_sys::Uint8Array,
        opts_json: &str,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2DeleteBatch")]
    fn r2_delete_batch(this: &JsBridge, keys_json: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2List")]
    fn r2_list(
        this: &JsBridge,
        prefix: &str,
        cursor: &JsValue,
        limit: u32,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "r2Presign")]
    fn r2_presign(this: &JsBridge, req_json: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "repoRpc")]
    fn repo_rpc(
        this: &JsBridge,
        repo_did: &str,
        method: &str,
        payload_json: &str,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "registryRpc")]
    fn registry_rpc(this: &JsBridge, method: &str, payload_json: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "firehoseRpc")]
    fn firehose_rpc(this: &JsBridge, method: &str, payload_json: &str) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = "httpFetch")]
    fn http_fetch(
        this: &JsBridge,
        req_json: &str,
        body: &js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, getter, js_name = "computeRpc")]
    fn compute_rpc_prop(this: &JsBridge) -> JsValue;

    #[wasm_bindgen(method, structural, catch, js_name = "computeRpc")]
    fn compute_rpc(
        this: &JsBridge,
        endpoint_path: &str,
        shard_key: &str,
        payload_json: &str,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, getter, js_name = "enqueueNotifyRetry")]
    fn enqueue_notify_retry_prop(this: &JsBridge) -> JsValue;

    #[wasm_bindgen(method, structural, catch, js_name = "enqueueNotifyRetry")]
    fn enqueue_notify_retry(this: &JsBridge, job_json: &str) -> Result<JsValue, JsValue>;

    type JsHttpFetchResponse;

    #[wasm_bindgen(method, structural, getter, catch)]
    fn status(this: &JsHttpFetchResponse) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, getter, catch, js_name = "headersJson")]
    fn headers_json(this: &JsHttpFetchResponse) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(method, structural, getter, catch)]
    fn body(this: &JsHttpFetchResponse) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_namespace = ["globalThis", "crypto"], catch, js_name = "getRandomValues")]
    fn crypto_get_random_values(buf: &js_sys::Uint8Array) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_name = "String")]
    fn js_stringify(val: &JsValue) -> Result<String, JsValue>;
}

/// Formats an arbitrary thrown JavaScript value into a readable message.
pub fn format_js_error(val: &JsValue) -> String {
    if let Some(err) = val.dyn_ref::<js_sys::Error>() {
        let msg: String = err.message().into();
        if !msg.is_empty() {
            return msg;
        }

        return err.to_string().into();
    }

    if let Some(s) = val.as_string() {
        return s;
    }

    if val.is_object()
        && let Ok(msg) = js_sys::Reflect::get(val, &JsValue::from_str("message"))
        && let Some(s) = msg.as_string()
        && !s.is_empty()
    {
        return s;
    }

    js_stringify(val).unwrap_or_else(|_| format!("{val:?}"))
}

fn js_to_port_error(val: &JsValue) -> PortError {
    if val.is_object()
        && let Ok(json_js) = js_sys::JSON::stringify(val)
        && let Some(json) = json_js.as_string()
        && let Ok(err) = serde_json::from_str::<PortError>(&json)
    {
        return err;
    }

    PortError::Internal(format_js_error(val))
}

async fn await_js(result: Result<JsValue, JsValue>) -> Result<JsValue, PortError> {
    let raw = result.map_err(|err| js_to_port_error(&err))?;
    let promise = raw
        .dyn_into::<js_sys::Promise>()
        .unwrap_or_else(|val| js_sys::Promise::resolve(&val));

    wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|err| js_to_port_error(&err))
}

async fn await_json_string(
    result: Result<JsValue, JsValue>,
    label: &str,
) -> Result<String, PortError> {
    await_js(result)
        .await?
        .as_string()
        .ok_or_else(|| PortError::Corrupt(format!("{label} must resolve to JSON string")))
}

async fn await_optional_string(
    result: Result<JsValue, JsValue>,
    label: &str,
) -> Result<Option<String>, PortError> {
    let res = await_js(result).await?;
    if res.is_null() || res.is_undefined() {
        return Ok(None);
    }

    res.as_string()
        .ok_or_else(|| PortError::Corrupt(format!("{label} must resolve to string | null")))
        .map(Some)
}

fn js_value_to_bytes(val: JsValue, label: &str) -> Result<Bytes, PortError> {
    let arr: js_sys::Uint8Array = val
        .dyn_into::<js_sys::Uint8Array>()
        .map_err(|_| PortError::Corrupt(format!("expected Uint8Array for {label}")))?;

    Ok(Bytes::from(arr.to_vec()))
}

fn encode_payload<P: Serialize>(label: &str, payload: &P) -> Result<String, PortError> {
    serde_json::to_string(payload)
        .map_err(|err| PortError::Internal(format!("failed to serialize {label}: {err}")))
}

fn decode_json<T: DeserializeOwned>(label: &str, raw: &str) -> Result<T, PortError> {
    serde_json::from_str(raw).map_err(|err| PortError::Corrupt(format!("invalid {label}: {err}")))
}

fn call_typed_rpc<R, Fut>(
    req: &R,
    send: impl FnOnce(String) -> Fut,
) -> impl Future<Output = Result<R::Response, PortError>>
where
    R: RpcMethod,
    Fut: Future<Output = Result<String, PortError>>,
{
    let fut = encode_payload(R::METHOD, req).map(send);

    async move {
        let raw = fut?.await?;
        let envelope: RpcEnvelope<R::Response> = serde_json::from_str(&raw).map_err(|err| {
            PortError::Corrupt(format!("invalid RPC envelope from {}: {err}", R::METHOD))
        })?;

        envelope.into_result()
    }
}

/// Isolate wall-clock (`Date.now()`) and CSPRNG (`crypto.getRandomValues`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformRuntime;

impl Clock for PlatformRuntime {
    fn now_unix_micros(&self) -> u64 {
        let ms = js_sys::Date::now();

        if ms.is_finite() && ms >= 0.0 {
            (ms * 1000.0) as u64
        } else {
            0
        }
    }
}

impl Entropy for PlatformRuntime {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        for chunk in dest.chunks_mut(MAX_CRYPTO_CHUNK) {
            let buf = js_sys::Uint8Array::new_with_length(chunk.len() as u32);
            crypto_get_random_values(&buf).map_err(|err| js_to_port_error(&err))?;
            buf.copy_to(chunk);
        }

        Ok(())
    }
}

/// Concrete `wasm32` adapter implementing `prusik-ports` and `prusik-sqlite`
/// RPC transport traits directly over the JS `HostBridge` object.
pub struct JsHostBridge {
    bridge: JsBridge,
}

impl JsHostBridge {
    pub fn new(bridge: JsValue) -> Result<Self, String> {
        if !bridge.is_object() {
            return Err("HostBridge must be a non-null JavaScript object".to_owned());
        }

        Ok(Self {
            bridge: bridge.unchecked_into(),
        })
    }

    pub fn has_compute_rpc(&self) -> bool {
        self.bridge.compute_rpc_prop().is_function()
    }

    pub fn has_notify_retry(&self) -> bool {
        self.bridge.enqueue_notify_retry_prop().is_function()
    }

    async fn call_compute<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        shard_key: &str,
        req: &Req,
    ) -> Result<Resp, PortError> {
        let payload = encode_payload(endpoint, req)?;
        let raw = await_json_string(
            self.bridge.compute_rpc(endpoint, shard_key, &payload),
            "computeRpc",
        )
        .await?;

        decode_json(endpoint, &raw)
    }
}

#[portable_async_trait]
impl RepoOpTransport for JsHostBridge {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        call_typed_rpc(&op, |payload| {
            await_json_string(
                self.bridge.repo_rpc(repo.as_str(), O::METHOD, &payload),
                "repoRpc",
            )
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
                await_json_string(
                    self.bridge
                        .repo_rpc(repo.as_str(), StageGitSnapshotReq::METHOD, &payload),
                    "repoRpc",
                )
            },
        )
        .await
    }
}

#[portable_async_trait]
impl RegistryOpTransport for JsHostBridge {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        call_typed_rpc(&op, |payload| {
            await_json_string(self.bridge.registry_rpc(O::METHOD, &payload), "registryRpc")
        })
        .await
    }
}

#[portable_async_trait]
impl ObjectStore for JsHostBridge {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        let Some(json) = await_optional_string(self.bridge.r2_head(key), "r2Head").await? else {
            return Ok(None);
        };

        decode_json("ObjectMeta JSON", &json).map(Some)
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        let res = await_js(self.bridge.r2_get(key)).await?;
        if res.is_null() || res.is_undefined() {
            return Ok(None);
        }

        js_value_to_bytes(res, "r2Get").map(Some)
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        if range.start > range.end {
            return Err(PortError::InvalidInput(format!(
                "invalid byte range {}..{}",
                range.start, range.end
            )));
        }

        let max_safe = MAX_PORTABLE_SQL_INT as u64;
        if range.start > max_safe || range.end > max_safe {
            return Err(PortError::InvalidInput(format!(
                "r2GetRange bounds {}..{} exceed JS safe integer range",
                range.start, range.end
            )));
        }

        let res = await_js(
            self.bridge
                .r2_get_range(key, range.start as f64, range.end as f64),
        )
        .await?;

        js_value_to_bytes(res, "r2GetRange")
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        let opts_json = encode_payload("PutOptions", &opts)?;
        let arr = js_sys::Uint8Array::from(body.as_ref());
        let _ = await_js(self.bridge.r2_put(key, &arr, &opts_json)).await?;

        Ok(())
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        if keys.is_empty() {
            return Ok(());
        }

        let keys_json = encode_payload("delete keys", &keys)?;
        let _ = await_js(self.bridge.r2_delete_batch(&keys_json)).await?;

        Ok(())
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        let cursor_js = match cursor {
            Some(c) => JsValue::from_str(c),
            None => JsValue::NULL,
        };
        let json =
            await_json_string(self.bridge.r2_list(prefix, &cursor_js, limit), "r2List").await?;

        decode_json("ListPage JSON", &json)
    }

    async fn presign(&self, req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        let req_json = encode_payload("PresignRequest", &req)?;
        let Some(json) =
            await_optional_string(self.bridge.r2_presign(&req_json), "r2Presign").await?
        else {
            return Ok(None);
        };

        decode_json("PresignedUrl JSON", &json).map(Some)
    }
}

#[portable_async_trait]
impl ComputeOffload for JsHostBridge {
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        self.call_compute(COMPUTE_ENDPOINT_COMPACT, req.repo_did.as_str(), &req)
            .await
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        self.call_compute(COMPUTE_ENDPOINT_REMOTE_SYNC, req.repo_did.as_str(), &req)
            .await
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        self.call_compute(
            COMPUTE_ENDPOINT_LOCAL_FORK,
            req.dest_repo_did.as_str(),
            &req,
        )
        .await
    }
}

#[portable_async_trait]
impl FirehoseHub for JsHostBridge {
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
                await_json_string(
                    self.bridge
                        .firehose_rpc(DeliverPublicFrameReq::METHOD, &payload),
                    "firehoseRpc",
                )
            },
        )
        .await
    }
}

#[portable_async_trait]
impl HttpClient for JsHostBridge {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        let body = req.body.unwrap_or_default();
        let req_json = encode_payload(
            "HttpRequest",
            &HttpFetchRequestDto {
                method: req.method.as_str().to_owned(),
                url: req.url.to_string(),
                headers: header_map_to_pairs(&req.headers),
                max_response_bytes: req.max_response_bytes,
            },
        )?;
        let arr = js_sys::Uint8Array::from(body.as_ref());
        let res = await_js(self.bridge.http_fetch(&req_json, &arr)).await?;
        if !res.is_object() {
            return Err(PortError::Corrupt(
                "httpFetch must resolve to { status, headersJson, body }".into(),
            ));
        }

        let resp: JsHttpFetchResponse = res.unchecked_into();
        let status_num = resp
            .status()
            .map_err(|err| js_to_port_error(&err))?
            .as_f64()
            .ok_or_else(|| {
                PortError::Corrupt("httpFetch response missing numeric status".into())
            })?;

        if !status_num.is_finite() || !(100.0..=599.0).contains(&status_num) {
            return Err(PortError::Corrupt(format!(
                "httpFetch returned invalid status {status_num}"
            )));
        }

        let headers_json = resp
            .headers_json()
            .map_err(|err| js_to_port_error(&err))?
            .as_string()
            .ok_or_else(|| {
                PortError::Corrupt("httpFetch response missing string headersJson".into())
            })?;
        let body_val = resp.body().map_err(|err| js_to_port_error(&err))?;
        let body_bytes = if body_val.is_null() || body_val.is_undefined() {
            Bytes::new()
        } else {
            js_value_to_bytes(body_val, "httpFetch.body")?
        };
        let status = StatusCode::from_u16(status_num as u16).map_err(|err| {
            PortError::Corrupt(format!("invalid HTTP status {status_num}: {err}"))
        })?;

        Ok(HttpResponse {
            status,
            headers: deserialize_headers_json(&headers_json)?,
            body: body_bytes,
        })
    }
}

#[portable_async_trait]
impl NotifyRetryQueue for JsHostBridge {
    async fn enqueue(&self, job: NotifyRetryJob) -> Result<(), PortError> {
        let job_json = encode_payload("enqueueNotifyRetry", &job)?;
        let _ = await_js(self.bridge.enqueue_notify_retry(&job_json)).await?;

        Ok(())
    }
}
