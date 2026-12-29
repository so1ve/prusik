//! Portable `HostBridge` trait and `wasm32` JavaScript bridge implementation.

use bytes::Bytes;
use prusik_ports::{BoxFuture, MaybeSend, PortError};
#[cfg(target_arch = "wasm32")]
use prusik_types::RecordCid;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue};

/// Raw HTTP response returned by `HostBridge::http_fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpFetchResponse {
    pub status: u16,
    pub headers_json: String,
    pub body: Bytes,
}

/// Low-level async bridge matching the JS `HostBridge` interface passed from
/// `worker/`.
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
    /// `"runCompaction"`, `"runHeavyRead"`, or `"runRemoteSync"`).
    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        _payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let msg = format!("computeRpc({method}) is not configured on HostBridge");
        Box::pin(async move { Err(PortError::Unsupported(msg)) })
    }

    fn now_unix_micros(&self) -> u64;

    fn random_bytes(&self, dest: &mut [u8]) -> Result<(), PortError>;
}

fn parse_error_code(code: &str, message: String, limit: Option<u64>) -> Result<PortError, String> {
    match code.to_ascii_lowercase().as_str() {
        "not_found" => Ok(PortError::NotFound(message)),
        "already_exists" => Ok(PortError::AlreadyExists(message)),
        "cas_conflict" => Ok(PortError::CasConflict(message)),
        "invalid_input" => Ok(PortError::InvalidInput(message)),
        "quota_exceeded" => Ok(PortError::QuotaExceeded(message)),
        "unauthorized" => Ok(PortError::Unauthorized(message)),
        "unavailable" => Ok(PortError::Unavailable(message)),
        "timeout" => Ok(PortError::Timeout(message)),
        "blocked_host" => Ok(PortError::BlockedHost(message)),
        "too_large" => Ok(PortError::TooLarge {
            limit: limit.unwrap_or(0),
        }),
        "unsupported" => Ok(PortError::Unsupported(message)),
        "corrupt" => Ok(PortError::Corrupt(message)),
        _ => Err(message),
    }
}

/// Maps a `(code, message, limit)` triple extracted from a JS error object or
/// string prefix into a typed [`PortError`].
pub fn map_error_code(code: &str, message: String, limit: Option<u64>) -> PortError {
    parse_error_code(code, message, limit).unwrap_or_else(PortError::Internal)
}

/// Parses a JS error message that may encode a [`PortError`] JSON object or a
/// `"CODE: message"` prefix.
pub fn parse_js_error_message(raw: &str) -> PortError {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(err) = serde_json::from_str::<PortError>(trimmed)
    {
        return err;
    }
    if let Some((prefix, rest)) = trimmed.split_once(':')
        && let Ok(err) = parse_error_code(prefix.trim(), rest.trim().to_owned(), None)
    {
        return err;
    }

    PortError::Internal(trimmed.to_owned())
}

#[cfg(target_arch = "wasm32")]
const MAX_SAFE_JS_INT: u64 = (1u64 << 53) - 1;

#[cfg(target_arch = "wasm32")]
fn js_to_port_error(val: &JsValue) -> PortError {
    if let Some(s) = val.as_string() {
        return parse_js_error_message(&s);
    }

    if val.is_object() {
        let code = js_sys::Reflect::get(val, &JsValue::from_str("code"))
            .ok()
            .and_then(|v| v.as_string());
        let message = js_sys::Reflect::get(val, &JsValue::from_str("message"))
            .ok()
            .and_then(|v| v.as_string());
        let limit = js_sys::Reflect::get(val, &JsValue::from_str("limit"))
            .ok()
            .and_then(|v| v.as_f64())
            .filter(|n| n.is_finite() && *n >= 0.0)
            .map(|n| n as u64);

        if let Some(code_str) = code {
            if code_str == "invalid_swap" {
                let uri = js_sys::Reflect::get(val, &JsValue::from_str("uri"))
                    .ok()
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                let current_cid = js_sys::Reflect::get(val, &JsValue::from_str("current_cid"))
                    .ok()
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                let msg = message.unwrap_or_else(|| "invalid swap".to_owned());
                return match RecordCid::parse(&current_cid) {
                    Some(cid) => PortError::InvalidSwap {
                        uri,
                        current_cid: cid,
                        message: msg,
                    },
                    None => PortError::Corrupt(format!(
                        "invalid current_cid in invalid_swap error: {current_cid}"
                    )),
                };
            }
            return map_error_code(
                &code_str,
                message.unwrap_or_else(|| code_str.clone()),
                limit,
            );
        }

        if let Some(msg) = message {
            return parse_js_error_message(&msg);
        }
    }

    PortError::Internal(format!("{val:?}"))
}

#[cfg(target_arch = "wasm32")]
fn call_method(bridge: &JsValue, name: &str, args: &js_sys::Array) -> Result<JsValue, PortError> {
    let prop = js_sys::Reflect::get(bridge, &JsValue::from_str(name))
        .map_err(|err| js_to_port_error(&err))?;
    let func = prop
        .dyn_into::<js_sys::Function>()
        .map_err(|_| PortError::Internal(format!("HostBridge.{name} is not a function")))?;
    func.apply(bridge, args)
        .map_err(|err| js_to_port_error(&err))
}

#[cfg(target_arch = "wasm32")]
async fn call_async(
    bridge: &JsValue,
    name: &str,
    args: &js_sys::Array,
) -> Result<JsValue, PortError> {
    let raw = call_method(bridge, name, args)?;
    let promise: js_sys::Promise = raw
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
    bridge: JsValue,
}

#[cfg(target_arch = "wasm32")]
impl JsHostBridge {
    pub fn new(bridge: JsValue) -> Result<Self, String> {
        if !bridge.is_object() {
            return Err("HostBridge must be a non-null JavaScript object".to_owned());
        }

        Ok(Self { bridge })
    }
}

#[cfg(target_arch = "wasm32")]
impl HostBridge for JsHostBridge {
    fn r2_head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async move {
            let args = js_sys::Array::of1(&JsValue::from_str(key));
            let res = call_async(&self.bridge, "r2Head", &args).await?;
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
            let args = js_sys::Array::of1(&JsValue::from_str(key));
            let res = call_async(&self.bridge, "r2Get", &args).await?;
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
            let args = js_sys::Array::of3(
                &JsValue::from_str(key),
                &JsValue::from_f64(start as f64),
                &JsValue::from_f64(end as f64),
            );
            let res = call_async(&self.bridge, "r2GetRange", &args).await?;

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
            let args = js_sys::Array::of3(
                &JsValue::from_str(key),
                &arr.into(),
                &JsValue::from_str(&opts_json),
            );
            let _ = call_async(&self.bridge, "r2Put", &args).await?;

            Ok(())
        })
    }

    fn r2_delete_batch<'a>(&'a self, keys_json: String) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let args = js_sys::Array::of1(&JsValue::from_str(&keys_json));
            let _ = call_async(&self.bridge, "r2DeleteBatch", &args).await?;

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
            let args = js_sys::Array::of3(
                &JsValue::from_str(prefix),
                &cursor_js,
                &JsValue::from_f64(f64::from(limit)),
            );
            let res = call_async(&self.bridge, "r2List", &args).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("r2List must resolve to JSON string".into()))
        })
    }

    fn r2_presign<'a>(
        &'a self,
        req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async move {
            let args = js_sys::Array::of1(&JsValue::from_str(&req_json));
            let res = call_async(&self.bridge, "r2Presign", &args).await?;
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
            let args = js_sys::Array::of3(
                &JsValue::from_str(repo_did),
                &JsValue::from_str(method),
                &JsValue::from_str(&payload_json),
            );
            let res = call_async(&self.bridge, "repoRpc", &args).await?;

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
            let args = js_sys::Array::of2(
                &JsValue::from_str(method),
                &JsValue::from_str(&payload_json),
            );
            let res = call_async(&self.bridge, "registryRpc", &args).await?;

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
            let args = js_sys::Array::of2(
                &JsValue::from_str(method),
                &JsValue::from_str(&payload_json),
            );
            let res = call_async(&self.bridge, "firehoseRpc", &args).await?;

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
            let args = js_sys::Array::of2(&JsValue::from_str(&req_json), &arr.into());
            let res = call_async(&self.bridge, "httpFetch", &args).await?;
            if !res.is_object() {
                return Err(PortError::Corrupt(
                    "httpFetch must resolve to { status, headersJson, body }".into(),
                ));
            }
            let status_num = js_sys::Reflect::get(&res, &JsValue::from_str("status"))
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
            let headers_json = js_sys::Reflect::get(&res, &JsValue::from_str("headersJson"))
                .map_err(|err| js_to_port_error(&err))?
                .as_string()
                .ok_or_else(|| {
                    PortError::Corrupt("httpFetch response missing string headersJson".into())
                })?;
            let body_val = js_sys::Reflect::get(&res, &JsValue::from_str("body"))
                .map_err(|err| js_to_port_error(&err))?;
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
        js_sys::Reflect::get(&self.bridge, &JsValue::from_str("computeRpc"))
            .ok()
            .is_some_and(|val| val.is_function())
    }

    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let args = js_sys::Array::of2(
                &JsValue::from_str(method),
                &JsValue::from_str(&payload_json),
            );
            let res = call_async(&self.bridge, "computeRpc", &args).await?;

            res.as_string()
                .ok_or_else(|| PortError::Corrupt("computeRpc must resolve to JSON string".into()))
        })
    }

    fn now_unix_micros(&self) -> u64 {
        let args = js_sys::Array::new();
        let Ok(val) = call_method(&self.bridge, "nowUnixMicros", &args) else {
            return 0;
        };
        if let Ok(micros) = u64::try_from(val.clone()) {
            return micros;
        }
        if let Some(n) = val.as_f64()
            && n.is_finite()
            && n >= 0.0
        {
            return n as u64;
        }

        0
    }

    fn random_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        if dest.is_empty() {
            return Ok(());
        }
        let args = js_sys::Array::of1(&JsValue::from_f64(dest.len() as f64));
        let val = call_method(&self.bridge, "randomBytes", &args)?;
        let arr: js_sys::Uint8Array = val
            .dyn_into::<js_sys::Uint8Array>()
            .map_err(|_| PortError::Corrupt("randomBytes must return Uint8Array".into()))?;
        if arr.length() as usize != dest.len() {
            return Err(PortError::Corrupt(format!(
                "randomBytes returned {} bytes, expected {}",
                arr.length(),
                dest.len()
            )));
        }
        arr.copy_to(dest);

        Ok(())
    }
}
