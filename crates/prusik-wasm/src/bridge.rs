//! Portable `HostBridge` trait, isolate clock/entropy primitives, and `wasm32`
//! JavaScript bridge implementation over structural `wasm-bindgen` imports.

use bytes::Bytes;
use prusik_ports::{Clock, Entropy, MaybeSend, PortError, portable_async_trait};

#[cfg(target_arch = "wasm32")]
pub use self::js::{JsHostBridge, format_js_error};

/// Raw HTTP response returned by `HostBridge::http_fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpFetchResponse {
    pub status: u16,
    pub headers_json: String,
    pub body: Bytes,
}

/// Low-level async bridge matching the JS `HostBridge` interface passed from
/// `worker/`.
#[portable_async_trait]
pub trait HostBridge: MaybeSend + 'static {
    async fn r2_head(&self, key: &str) -> Result<Option<String>, PortError>;

    async fn r2_get(&self, key: &str) -> Result<Option<Bytes>, PortError>;

    async fn r2_get_range(&self, key: &str, start: u64, end: u64) -> Result<Bytes, PortError>;

    async fn r2_put(&self, key: &str, body: Bytes, opts_json: String) -> Result<(), PortError>;

    async fn r2_delete_batch(&self, keys_json: String) -> Result<(), PortError>;

    async fn r2_list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<String, PortError>;

    async fn r2_presign(&self, req_json: String) -> Result<Option<String>, PortError>;

    async fn repo_rpc(
        &self,
        repo_did: &str,
        method: &str,
        payload_json: String,
    ) -> Result<String, PortError>;

    async fn registry_rpc(&self, method: &str, payload_json: String) -> Result<String, PortError>;

    async fn firehose_rpc(&self, method: &str, payload_json: String) -> Result<String, PortError>;

    async fn http_fetch(
        &self,
        req_json: String,
        body: Bytes,
    ) -> Result<RawHttpFetchResponse, PortError>;

    /// Returns `true` if this bridge provides an optional `computeRpc` handler
    /// for offloading heavy Git work to a container or external worker.
    fn has_compute_rpc(&self) -> bool {
        false
    }

    /// Dispatches an optional compute-offload HTTP POST to `endpoint_path`
    /// sharded by `shard_key`.
    async fn compute_rpc(
        &self,
        endpoint_path: &str,
        _shard_key: &str,
        _payload_json: String,
    ) -> Result<String, PortError> {
        Err(PortError::Unsupported(format!(
            "computeRpc({endpoint_path}) is not configured on HostBridge"
        )))
    }

    /// Returns `true` if this bridge provides an optional `enqueueNotifyRetry`
    /// handler backed by a Cloudflare Queue.
    fn has_notify_retry(&self) -> bool {
        false
    }

    /// Enqueues a serialized [`prusik_ports::NotifyRetryJob`] JSON payload for
    /// asynchronous delivery.
    async fn enqueue_notify_retry(&self, _job_json: String) -> Result<(), PortError> {
        Ok(())
    }
}

/// Shared wall-clock and CSPRNG implementation backed by `Date.now()` and
/// `crypto.getRandomValues` on `wasm32`, or `SystemTime` / `RandomState` on
/// native test builds.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformRuntime;

impl Clock for PlatformRuntime {
    fn now_unix_micros(&self) -> u64 {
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
}

impl Entropy for PlatformRuntime {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        #[cfg(target_arch = "wasm32")]
        {
            js::fill_random_bytes(dest)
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
}

#[cfg(target_arch = "wasm32")]
mod js {
    use bytes::Bytes;
    use prusik_ports::{PortError, portable_async_trait};
    use prusik_sqlite::MAX_PORTABLE_SQL_INT;
    use wasm_bindgen::prelude::wasm_bindgen;
    use wasm_bindgen::{JsCast, JsValue};

    use super::{HostBridge, RawHttpFetchResponse};

    const MAX_CRYPTO_CHUNK: usize = 65_536;

    #[wasm_bindgen]
    extern "C" {
        type JsBridge;

        #[wasm_bindgen(method, structural, catch, js_name = "r2Head")]
        fn r2_head(this: &JsBridge, key: &str) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "r2Get")]
        fn r2_get(this: &JsBridge, key: &str) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "r2GetRange")]
        fn r2_get_range(
            this: &JsBridge,
            key: &str,
            start: f64,
            end: f64,
        ) -> Result<JsValue, JsValue>;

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
        fn registry_rpc(
            this: &JsBridge,
            method: &str,
            payload_json: &str,
        ) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "firehoseRpc")]
        fn firehose_rpc(
            this: &JsBridge,
            method: &str,
            payload_json: &str,
        ) -> Result<JsValue, JsValue>;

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

    pub(super) fn fill_random_bytes(dest: &mut [u8]) -> Result<(), PortError> {
        for chunk in dest.chunks_mut(MAX_CRYPTO_CHUNK) {
            let buf = js_sys::Uint8Array::new_with_length(chunk.len() as u32);
            crypto_get_random_values(&buf).map_err(|err| js_to_port_error(&err))?;
            buf.copy_to(chunk);
        }

        Ok(())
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
        let json = res
            .as_string()
            .ok_or_else(|| PortError::Corrupt(format!("{label} must resolve to string | null")))?;

        Ok(Some(json))
    }

    fn js_value_to_bytes(val: JsValue, label: &str) -> Result<Bytes, PortError> {
        let arr: js_sys::Uint8Array = val
            .dyn_into::<js_sys::Uint8Array>()
            .map_err(|_| PortError::Corrupt(format!("expected Uint8Array for {label}")))?;

        Ok(Bytes::from(arr.to_vec()))
    }

    /// JavaScript-backed [`HostBridge`] for `wasm32-unknown-unknown`.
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
    }

    #[portable_async_trait]
    impl HostBridge for JsHostBridge {
        async fn r2_head(&self, key: &str) -> Result<Option<String>, PortError> {
            await_optional_string(self.bridge.r2_head(key), "r2Head").await
        }

        async fn r2_get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
            let res = await_js(self.bridge.r2_get(key)).await?;
            if res.is_null() || res.is_undefined() {
                return Ok(None);
            }

            js_value_to_bytes(res, "r2Get").map(Some)
        }

        async fn r2_get_range(&self, key: &str, start: u64, end: u64) -> Result<Bytes, PortError> {
            let max_safe = MAX_PORTABLE_SQL_INT as u64;
            if start > max_safe || end > max_safe {
                return Err(PortError::InvalidInput(format!(
                    "r2GetRange bounds {start}..{end} exceed JS safe integer range"
                )));
            }
            let res = await_js(self.bridge.r2_get_range(key, start as f64, end as f64)).await?;

            js_value_to_bytes(res, "r2GetRange")
        }

        async fn r2_put(&self, key: &str, body: Bytes, opts_json: String) -> Result<(), PortError> {
            let arr = js_sys::Uint8Array::from(body.as_ref());
            let _ = await_js(self.bridge.r2_put(key, &arr, &opts_json)).await?;

            Ok(())
        }

        async fn r2_delete_batch(&self, keys_json: String) -> Result<(), PortError> {
            let _ = await_js(self.bridge.r2_delete_batch(&keys_json)).await?;

            Ok(())
        }

        async fn r2_list(
            &self,
            prefix: &str,
            cursor: Option<&str>,
            limit: u32,
        ) -> Result<String, PortError> {
            let cursor_js = match cursor {
                Some(c) => JsValue::from_str(c),
                None => JsValue::NULL,
            };

            await_json_string(self.bridge.r2_list(prefix, &cursor_js, limit), "r2List").await
        }

        async fn r2_presign(&self, req_json: String) -> Result<Option<String>, PortError> {
            await_optional_string(self.bridge.r2_presign(&req_json), "r2Presign").await
        }

        async fn repo_rpc(
            &self,
            repo_did: &str,
            method: &str,
            payload_json: String,
        ) -> Result<String, PortError> {
            await_json_string(
                self.bridge.repo_rpc(repo_did, method, &payload_json),
                "repoRpc",
            )
            .await
        }

        async fn registry_rpc(
            &self,
            method: &str,
            payload_json: String,
        ) -> Result<String, PortError> {
            await_json_string(
                self.bridge.registry_rpc(method, &payload_json),
                "registryRpc",
            )
            .await
        }

        async fn firehose_rpc(
            &self,
            method: &str,
            payload_json: String,
        ) -> Result<String, PortError> {
            await_json_string(
                self.bridge.firehose_rpc(method, &payload_json),
                "firehoseRpc",
            )
            .await
        }

        async fn http_fetch(
            &self,
            req_json: String,
            body: Bytes,
        ) -> Result<RawHttpFetchResponse, PortError> {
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
        }

        fn has_compute_rpc(&self) -> bool {
            self.bridge.compute_rpc_prop().is_function()
        }

        async fn compute_rpc(
            &self,
            endpoint_path: &str,
            shard_key: &str,
            payload_json: String,
        ) -> Result<String, PortError> {
            await_json_string(
                self.bridge
                    .compute_rpc(endpoint_path, shard_key, &payload_json),
                "computeRpc",
            )
            .await
        }

        fn has_notify_retry(&self) -> bool {
            self.bridge.enqueue_notify_retry_prop().is_function()
        }

        async fn enqueue_notify_retry(&self, job_json: String) -> Result<(), PortError> {
            let _ = await_js(self.bridge.enqueue_notify_retry(&job_json)).await?;

            Ok(())
        }
    }
}
