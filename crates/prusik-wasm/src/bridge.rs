//! Portable `HostBridge` trait, isolate clock/entropy primitives, and `wasm32`
//! JavaScript bridge implementation over structural `wasm-bindgen` imports.

#[cfg(any(target_arch = "wasm32", test))]
use bytes::Bytes;
use prusik_ports::PortError;
#[cfg(any(target_arch = "wasm32", test))]
use prusik_ports::{BoxFuture, MaybeSend};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue};

/// Raw HTTP response returned by `HostBridge::http_fetch`.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpFetchResponse {
    pub status: u16,
    pub headers_json: String,
    pub body: Bytes,
}

/// Low-level async bridge matching the JS `HostBridge` interface passed from
/// `worker/`.
#[cfg(any(target_arch = "wasm32", test))]
pub trait HostBridge: MaybeSend + 'static {
    fn r2_head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>>;

    fn r2_get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>>;

    fn r2_get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end: u64,
    ) -> BoxFuture<'a, Result<Bytes, PortError>>;

    fn r2_put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    fn r2_delete_batch<'a>(&'a self, keys_json: String) -> BoxFuture<'a, Result<(), PortError>>;

    fn r2_list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<String, PortError>>;

    fn r2_presign<'a>(
        &'a self,
        req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>>;

    fn repo_rpc<'a>(
        &'a self,
        repo_did: &'a str,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>>;

    fn registry_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>>;

    fn firehose_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>>;

    fn http_fetch<'a>(
        &'a self,
        req_json: String,
        body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>>;

    /// Returns `true` if this bridge provides an optional `computeRpc` handler
    /// for offloading heavy Git work to a container or external worker.
    fn has_compute_rpc(&self) -> bool {
        false
    }

    /// Dispatches an optional compute-offload RPC (`"ingestHeavyPack"`,
    /// `"runCompaction"`, or `"runRemoteSync"`).
    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        _payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let msg = format!("computeRpc({method}) is not configured on HostBridge");
        Box::pin(async move { Err(PortError::Unsupported(msg)) })
    }

    /// Returns `true` if this bridge provides an optional `enqueueNotifyRetry`
    /// handler backed by a Cloudflare Queue.
    fn has_notify_retry(&self) -> bool {
        false
    }

    /// Enqueues a serialized [`prusik_ports::NotifyRetryJob`] JSON payload for
    /// asynchronous delivery.
    fn enqueue_notify_retry<'a>(
        &'a self,
        _job_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Returns wall-clock time in Unix microseconds using `js_sys::Date::now()` on
/// `wasm32` or `std::time::SystemTime` on native test builds.
pub fn platform_now_unix_micros() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms >= 0.0 {
            (ms * 1000.0) as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }
}

/// Fills `dest` with cryptographically random bytes via
/// `globalThis.crypto.getRandomValues` (chunked at 64 KiB) on `wasm32`, or
/// OS-seeded `RandomState` entropy on native test builds.
pub fn platform_fill_random_bytes(dest: &mut [u8]) -> Result<(), PortError> {
    #[cfg(target_arch = "wasm32")]
    {
        const MAX_CHUNK: usize = 65_536;
        for chunk in dest.chunks_mut(MAX_CHUNK) {
            let buf = js_sys::Uint8Array::new_with_length(chunk.len() as u32);
            crypto_get_random_values(&buf).map_err(|err| js_to_port_error(&err))?;
            buf.copy_to(chunk);
        }
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};

        for chunk in dest.chunks_mut(8) {
            let word = RandomState::new().build_hasher().finish().to_ne_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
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
    fn compute_rpc(this: &JsBridge, method: &str, payload_json: &str) -> Result<JsValue, JsValue>;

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
}

#[cfg(target_arch = "wasm32")]
const MAX_SAFE_JS_INT: u64 = (1u64 << 53) - 1;

#[cfg(target_arch = "wasm32")]
fn js_to_port_error(val: &JsValue) -> PortError {
    if val.is_object()
        && let Ok(json_js) = js_sys::JSON::stringify(val)
        && let Some(json) = json_js.as_string()
        && let Ok(err) = serde_json::from_str::<PortError>(&json)
    {
        return err;
    }
    if let Some(err) = val.dyn_ref::<js_sys::Error>() {
        return PortError::Internal(err.message().into());
    }
    if let Some(s) = val.as_string() {
        return PortError::Internal(s);
    }

    PortError::Internal(format!("{val:?}"))
}

#[cfg(target_arch = "wasm32")]
async fn await_js(result: Result<JsValue, JsValue>) -> Result<JsValue, PortError> {
    let raw = result.map_err(|err| js_to_port_error(&err))?;
    let promise = raw
        .dyn_into::<js_sys::Promise>()
        .unwrap_or_else(|val| js_sys::Promise::resolve(&val));
    wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|err| js_to_port_error(&err))
}

#[cfg(target_arch = "wasm32")]
fn js_value_to_bytes(val: JsValue, label: &str) -> Result<Bytes, PortError> {
    let arr: js_sys::Uint8Array = val
        .dyn_into::<js_sys::Uint8Array>()
        .map_err(|_| PortError::Corrupt(format!("expected Uint8Array for {label}")))?;

    Ok(Bytes::from(arr.to_vec()))
}

/// JavaScript-backed [`HostBridge`] for `wasm32-unknown-unknown`.
#[cfg(target_arch = "wasm32")]
pub struct JsHostBridge {
    bridge: JsBridge,
}

#[cfg(target_arch = "wasm32")]
impl JsHostBridge {
    pub fn new(bridge: JsValue) -> Result<Self, String> {
        if !bridge.is_object() {
            return Err("HostBridge must be a non-null JavaScript object".to_owned());
        }

        Ok(Self {
            bridge: bridge.unchecked_into(),
        })
    }
}

#[cfg(target_arch = "wasm32")]
impl HostBridge for JsHostBridge {
    fn r2_head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.r2_head(key)).await?;
            if res.is_null() || res.is_undefined() {
                return Ok(None);
            }
            let json = res
                .as_string()
                .ok_or_else(|| PortError::Corrupt("r2Head must resolve to string | null".into()))?;

            Ok(Some(json))
        })
    }

    fn r2_get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.r2_get(key)).await?;
            if res.is_null() || res.is_undefined() {
                return Ok(None);
            }

            js_value_to_bytes(res, "r2Get").map(Some)
        })
    }

    fn r2_get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end: u64,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        Box::pin(async move {
            if start > end {
                return Err(PortError::InvalidInput(format!(
                    "invalid byte range {start}..{end}"
                )));
            }
            if start > MAX_SAFE_JS_INT || end > MAX_SAFE_JS_INT {
                return Err(PortError::InvalidInput(format!(
                    "r2GetRange bounds {start}..{end} exceed JS safe integer range"
                )));
            }
            let res = await_js(self.bridge.r2_get_range(key, start as f64, end as f64)).await?;

            js_value_to_bytes(res, "r2GetRange")
        })
    }

    fn r2_put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let arr = js_sys::Uint8Array::from(body.as_ref());
            let _ = await_js(self.bridge.r2_put(key, &arr, &opts_json)).await?;

            Ok(())
        })
    }

    fn r2_delete_batch<'a>(&'a self, keys_json: String) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _ = await_js(self.bridge.r2_delete_batch(&keys_json)).await?;

            Ok(())
        })
    }

    fn r2_list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let cursor_js = match cursor {
                Some(c) => JsValue::from_str(c),
                None => JsValue::NULL,
            };
            let res = await_js(self.bridge.r2_list(prefix, &cursor_js, limit)).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("r2List must resolve to JSON string".into()))
        })
    }

    fn r2_presign<'a>(
        &'a self,
        req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.r2_presign(&req_json)).await?;
            if res.is_null() || res.is_undefined() {
                return Ok(None);
            }
            let json = res.as_string().ok_or_else(|| {
                PortError::Corrupt("r2Presign must resolve to string | null".into())
            })?;

            Ok(Some(json))
        })
    }

    fn repo_rpc<'a>(
        &'a self,
        repo_did: &'a str,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.repo_rpc(repo_did, method, &payload_json)).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("repoRpc must resolve to JSON string".into()))
        })
    }

    fn registry_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.registry_rpc(method, &payload_json)).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("registryRpc must resolve to JSON string".into()))
        })
    }

    fn firehose_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.firehose_rpc(method, &payload_json)).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("firehoseRpc must resolve to JSON string".into()))
        })
    }

    fn http_fetch<'a>(
        &'a self,
        req_json: String,
        body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>> {
        Box::pin(async move {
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

            Ok(RawHttpFetchResponse {
                status: status_num as u16,
                headers_json,
                body: body_bytes,
            })
        })
    }

    fn has_compute_rpc(&self) -> bool {
        self.bridge.compute_rpc_prop().is_function()
    }

    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let res = await_js(self.bridge.compute_rpc(method, &payload_json)).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("computeRpc must resolve to JSON string".into()))
        })
    }

    fn has_notify_retry(&self) -> bool {
        self.bridge.enqueue_notify_retry_prop().is_function()
    }

    fn enqueue_notify_retry<'a>(
        &'a self,
        job_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _ = await_js(self.bridge.enqueue_notify_retry(&job_json)).await?;

            Ok(())
        })
    }
}
