#![forbid(unsafe_code)]
//! WebAssembly bridge exposing `prusik-core` and `prusik-atrepo` to Cloudflare
//! Workers (`worker/`) via `wasm-bindgen --target web`.
//!
//! Compiles as both `cdylib` (for `wasm32-unknown-unknown`) and `rlib` (so
//! native unit & integration tests exercise the full bridge without a JS
//! runtime).

pub mod adapters;
pub mod bridge;
pub mod dto;

use std::sync::Arc;

use js_sys::Promise;
use prusik_atproto::{IdentityCache, K256Signer};
use prusik_core::{
    CoreBody, CoreResponse, KnotConfig, KnotService, KnotSettings, RuntimeProfile,
    StreamingReceivePackPlan, sign_space_notify_jwt,
};
use prusik_ports::{ComputeOffload, OffloadedReceivePackResult, Signer, StoredRecord};
use prusik_types::{KnotId, Nsid, RecordCid, RepoDid};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen_futures::future_to_promise;

use crate::adapters::BridgePorts;
use crate::bridge::HostBridge;
use crate::dto::{R2StreamSpec, WasmHttpRequest, serialize_headers_json};

/// Result produced by [`execute_http`] before JS object marshalling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmHttpOutcome {
    pub status: u16,
    pub headers_json: String,
    pub body: Vec<u8>,
    pub r2_stream_json: Option<String>,
}

/// Result produced by [`execute_prepare_streaming_receive_pack`] before JS
/// object marshalling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmPrepareStreamingOutcome {
    /// Pusher is authorized and a consistent `RepoGitSnapshot` has been staged
    /// in R2; ready to stream the request body to
    /// `POST /_internal/compute/receive-pack`.
    Ready(StreamingReceivePackPlan),
    /// Request was rejected before waking compute or writing to R2; return this
    /// HTTP response directly to the client.
    Rejected(WasmHttpOutcome),
}

/// Parses a 32-byte hex secp256k1 private key into a [`K256Signer`].
pub fn parse_signing_key(signing_key_hex: &str) -> Result<K256Signer, String> {
    K256Signer::from_hex(signing_key_hex).map_err(|err| format!("invalid signing_key_hex: {err}"))
}

#[cfg(target_arch = "wasm32")]
struct IsolateWallClock;

#[cfg(target_arch = "wasm32")]
impl prusik_ports::Clock for IsolateWallClock {
    fn now_unix_micros(&self) -> u64 {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms >= 0.0 {
            (ms * 1000.0) as u64
        } else {
            0
        }
    }
}

/// Returns a warm isolate-level [`IdentityCache`] keyed by PLC directory URL so
/// DID documents and handles survive across HTTP requests in Cloudflare Workers
/// without retaining any per-request JS bridge object.
#[cfg(target_arch = "wasm32")]
fn isolate_identity_cache(plc_url: &url::Url) -> Arc<IdentityCache> {
    use std::cell::RefCell;
    use std::collections::HashMap;

    const MAX_PLC_CACHES: usize = 16;

    thread_local! {
        static IDENTITY_CACHES: RefCell<HashMap<String, Arc<IdentityCache>>> =
            RefCell::new(HashMap::new());
    }

    IDENTITY_CACHES.with(|cell| {
        let mut caches = cell.borrow_mut();
        if let Some(existing) = caches.get(plc_url.as_str()) {
            return Arc::clone(existing);
        }
        if caches.len() >= MAX_PLC_CACHES {
            caches.clear();
        }
        #[allow(clippy::arc_with_non_send_sync)]
        let cache = Arc::new(IdentityCache::new(
            plc_url.clone(),
            Arc::new(IsolateWallClock),
        ));
        caches.insert(plc_url.as_str().to_owned(), Arc::clone(&cache));
        cache
    })
}

fn build_service(
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
    identities: Option<Arc<IdentityCache>>,
) -> Result<KnotService, String> {
    let settings = KnotSettings::from_json_for_profile(config_json, RuntimeProfile::Wasm)
        .map_err(|err| format!("invalid config_json: {err}"))?;
    #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
    let ports = Arc::new(BridgePorts::new(bridge));
    let enable_offload = settings.compute_offload_enabled && ports.has_compute_rpc();
    let mut knot_cfg = KnotConfig::from_settings(settings)?;
    if enable_offload {
        knot_cfg.compute_offload = Some(Arc::clone(&ports) as Arc<dyn ComputeOffload>);
    }

    #[cfg(target_arch = "wasm32")]
    let identities = match identities {
        Some(cache) => Some(cache),
        None => Some(isolate_identity_cache(&knot_cfg.plc_directory_url())),
    };

    let signer = Arc::new(parse_signing_key(signing_key_hex)?) as Arc<dyn Signer>;
    let knot_ports = ports.into_knot_ports(signer);
    let mut service = KnotService::new(knot_cfg, knot_ports)
        .map_err(|err| format!("failed to initialize KnotService: {err}"))?;
    if let Some(cache) = identities {
        service = service.with_identity_cache(cache);
    }

    Ok(service)
}

fn core_response_to_outcome(resp: CoreResponse) -> Result<WasmHttpOutcome, String> {
    let headers_json = serialize_headers_json(&resp.headers)?;
    let (body, r2_stream_json) = match resp.body {
        CoreBody::Bytes(bytes) => (bytes.to_vec(), None),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => {
            let spec = R2StreamSpec {
                key,
                offset,
                length,
            };
            let stream_json = serde_json::to_string(&spec)
                .map_err(|err| format!("failed to serialize R2StreamSpec: {err}"))?;
            (Vec::new(), Some(stream_json))
        }
    };

    Ok(WasmHttpOutcome {
        status: resp.status.as_u16(),
        headers_json,
        body,
        r2_stream_json,
    })
}

/// Pure-Rust HTTP entrypoint backing [`handle_http`] with an optional shared
/// [`IdentityCache`].
pub async fn execute_http_with_identity_cache(
    req_json: &str,
    req_body: Vec<u8>,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
    identities: Option<Arc<IdentityCache>>,
) -> Result<WasmHttpOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(req_body)?;
    let service = build_service(config_json, signing_key_hex, bridge, identities)?;
    let resp = service.handle_http(core_req).await;

    core_response_to_outcome(resp)
}

/// Pure-Rust HTTP entrypoint backing [`handle_http`].
pub async fn execute_http(
    req_json: &str,
    req_body: Vec<u8>,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<WasmHttpOutcome, String> {
    execute_http_with_identity_cache(
        req_json,
        req_body,
        config_json,
        signing_key_hex,
        bridge,
        None,
    )
    .await
}

/// Pure-Rust LSM packfile compaction runner backing [`run_repo_compaction`].
///
/// Delegates to `ComputeOffload::run_compaction` when `compute_offload_enabled`
/// is true and `HostBridge.computeRpc` is provided; otherwise executes
/// `prusik_git::compact_packs` inline inside WASM and commits via
/// `repoRpc("applyCompaction", ...)`.
pub async fn execute_run_compaction(
    repo_did: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<String, String> {
    let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
    let service = build_service(config_json, signing_key_hex, bridge, None)?;
    let summary = service
        .run_compaction(&did)
        .await
        .map_err(|err| err.to_string())?;

    serde_json::to_string(&summary)
        .map_err(|err| format!("failed to serialize CompactionSummary: {err}"))
}

/// Pure-Rust streaming receive-pack preflight backing
/// [`prepare_streaming_receive_pack`].
pub async fn execute_prepare_streaming_receive_pack(
    req_json: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<WasmPrepareStreamingOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(Vec::new())?;
    let service = build_service(config_json, signing_key_hex, bridge, None)?;
    match service.prepare_streaming_receive_pack(core_req).await {
        Ok(plan) => Ok(WasmPrepareStreamingOutcome::Ready(plan)),
        Err(resp) => Ok(WasmPrepareStreamingOutcome::Rejected(
            core_response_to_outcome(resp)?,
        )),
    }
}

/// Pure-Rust streaming receive-pack atomic commit backing
/// [`commit_streaming_receive_pack`].
pub async fn execute_commit_streaming_receive_pack(
    req_json: &str,
    offloaded_json: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<WasmHttpOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(Vec::new())?;
    let offloaded: OffloadedReceivePackResult = serde_json::from_str(offloaded_json)
        .map_err(|err| format!("invalid offloaded_json: {err}"))?;
    let service = build_service(config_json, signing_key_hex, bridge, None)?;
    let resp = service
        .commit_streaming_receive_pack(core_req, offloaded)
        .await;

    core_response_to_outcome(resp)
}

/// Pure-Rust knot Service JWT minter backing [`sign_service_jwt`].
///
/// Produces a fresh 60-second `ES256K` Service JWT (`iss = did:web:<hostname>`,
/// `aud = audience`, `lxm = lxm`, random 16-byte hex `jti`) using the host
/// bridge's clock and entropy.
pub fn execute_sign_service_jwt(
    audience: &str,
    lxm: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<String, String> {
    let settings = KnotSettings::from_json_for_profile(config_json, RuntimeProfile::Wasm)
        .map_err(|err| format!("invalid config_json: {err}"))?;
    let knot_cfg = KnotConfig::from_settings(settings)?;
    let knot_id = KnotId::from_hostname(&knot_cfg.hostname)
        .map_err(|err| format!("invalid hostname: {err}"))?;
    let lxm_nsid = Nsid::new(lxm).map_err(|err| format!("invalid lxm {lxm:?}: {err}"))?;
    let signer = parse_signing_key(signing_key_hex)?;
    let ports = BridgePorts::new(bridge);

    sign_space_notify_jwt(&signer, &knot_id, &ports, &ports, audience, &lxm_nsid)
        .map_err(|err| err.to_string())
}

/// Pure-Rust CAR v1 MST builder backing [`build_car`].
pub fn build_car_bytes(
    commit_cid: &str,
    commit_bytes: &[u8],
    records_json: &str,
    path_filter: Option<&str>,
) -> Result<Vec<u8>, String> {
    let root_cid = RecordCid::parse(commit_cid)
        .ok_or_else(|| format!("invalid dag-cbor commit_cid: {commit_cid}"))?
        .cid();
    let records: Vec<StoredRecord> =
        serde_json::from_str(records_json).map_err(|err| format!("invalid records_json: {err}"))?;

    prusik_atrepo::export_repo_car(root_cid, commit_bytes, &records, path_filter)
        .map_err(|err| format!("CAR v1 export failed: {err}"))
}

/// Pure-Rust firehose sequence stamper backing [`stamp_firehose_frame`].
pub fn stamp_firehose_frame_bytes(frame_bytes: &[u8], seq: i64) -> Result<Vec<u8>, String> {
    prusik_core::stamp_frame_seq(frame_bytes, seq)
        .map(|b| b.to_vec())
        .map_err(|err| err.message.clone())
}

/// Pure-Rust firehose `#info` frame builder backing [`make_info_frame`].
pub fn make_info_frame_bytes(name: &str, message: &str) -> Result<Vec<u8>, String> {
    prusik_atrepo::info_frame(name, message).map_err(|err| err.to_string())
}

/// Pure-Rust firehose `op = -1` error frame builder backing
/// [`make_error_frame`].
pub fn make_error_frame_bytes(error: &str, message: &str) -> Result<Vec<u8>, String> {
    prusik_atrepo::error_frame(error, message).map_err(|err| err.to_string())
}

/// Pure-Rust firehose `?cursor=` parser backing [`parse_firehose_cursor`].
pub fn parse_firehose_cursor_str(raw: Option<&str>) -> Result<Option<i64>, String> {
    prusik_core::parse_firehose_cursor(raw).map_err(|err| err.message.clone())
}

fn to_js_error(msg: &str) -> JsValue {
    js_sys::Error::new(msg).into()
}

#[cfg(target_arch = "wasm32")]
fn js_bridge_arc(bridge: JsValue) -> Result<Arc<dyn HostBridge>, JsValue> {
    #[allow(clippy::arc_with_non_send_sync)]
    let arc = Arc::new(crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?);
    Ok(arc as Arc<dyn HostBridge>)
}

#[cfg(target_arch = "wasm32")]
fn outcome_to_js(outcome: WasmHttpOutcome) -> Result<JsValue, JsValue> {
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("status"),
        &JsValue::from_f64(f64::from(outcome.status)),
    )?;
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("headersJson"),
        &JsValue::from_str(&outcome.headers_json),
    )?;
    let body_arr = js_sys::Uint8Array::from(outcome.body.as_slice());
    js_sys::Reflect::set(&obj, &JsValue::from_str("body"), &body_arr.into())?;
    if let Some(stream_json) = outcome.r2_stream_json {
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("r2StreamJson"),
            &JsValue::from_str(&stream_json),
        )?;
    }

    Ok(obj.into())
}

/// Handles any inbound Tangled 1.0 HTTP request (XRPC, Git Smart HTTP, Git LFS,
/// ATProto PDS) against a JS `HostBridge`.
///
/// Resolves to `{ status: number, headersJson: string, body: Uint8Array,
/// r2StreamJson?: string }`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn handle_http(
    req_json: String,
    req_body: Vec<u8>,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Promise {
    #[cfg(target_arch = "wasm32")]
    {
        future_to_promise(async move {
            let js_bridge = js_bridge_arc(bridge)?;
            let outcome = execute_http(
                &req_json,
                req_body,
                &config_json,
                &signing_key_hex,
                js_bridge,
            )
            .await
            .map_err(|err| to_js_error(&err))?;

            outcome_to_js(outcome)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (req_json, req_body, config_json, signing_key_hex, bridge);
        future_to_promise(async {
            Err(JsValue::from_str(
                "handle_http JS entrypoint is only supported on wasm32",
            ))
        })
    }
}

/// Runs LSM packfile compaction and reachability GC for `repo_did` (either via
/// `ComputeOffload` when enabled or inline in WASM), resolving to a JSON
/// `CompactionSummary`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn run_repo_compaction(
    repo_did: String,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Promise {
    #[cfg(target_arch = "wasm32")]
    {
        future_to_promise(async move {
            let js_bridge = js_bridge_arc(bridge)?;
            let summary_json =
                execute_run_compaction(&repo_did, &config_json, &signing_key_hex, js_bridge)
                    .await
                    .map_err(|err| to_js_error(&err))?;

            Ok(JsValue::from_str(&summary_json))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (repo_did, config_json, signing_key_hex, bridge);
        future_to_promise(async {
            Err(JsValue::from_str(
                "run_repo_compaction JS entrypoint is only supported on wasm32",
            ))
        })
    }
}

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push authorization, exports `RepoGitSnapshot` from `RepoDO`, and stages it
/// to R2 at `staging/snapshots/<repo_did>/<tid>.json`.
///
/// Resolves to either:
/// - `{ ok: true, planJson: string }` (JSON-encoded
///   `StreamingReceivePackPlan`), or
/// - `{ ok: false, response: { status, headersJson, body } }` (when rejected).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn prepare_streaming_receive_pack(
    req_json: String,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Promise {
    #[cfg(target_arch = "wasm32")]
    {
        future_to_promise(async move {
            let js_bridge = js_bridge_arc(bridge)?;
            let outcome = execute_prepare_streaming_receive_pack(
                &req_json,
                &config_json,
                &signing_key_hex,
                js_bridge,
            )
            .await
            .map_err(|err| to_js_error(&err))?;
            let obj = js_sys::Object::new();
            match outcome {
                WasmPrepareStreamingOutcome::Ready(plan) => {
                    let plan_json = serde_json::to_string(&plan)
                        .map_err(|err| to_js_error(&format!("failed to serialize plan: {err}")))?;
                    js_sys::Reflect::set(&obj, &JsValue::from_str("ok"), &JsValue::TRUE)?;
                    js_sys::Reflect::set(
                        &obj,
                        &JsValue::from_str("planJson"),
                        &JsValue::from_str(&plan_json),
                    )?;
                }
                WasmPrepareStreamingOutcome::Rejected(resp) => {
                    js_sys::Reflect::set(&obj, &JsValue::from_str("ok"), &JsValue::FALSE)?;
                    js_sys::Reflect::set(
                        &obj,
                        &JsValue::from_str("response"),
                        &outcome_to_js(resp)?,
                    )?;
                }
            }

            Ok(obj.into())
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (req_json, config_json, signing_key_hex, bridge);
        future_to_promise(async {
            Err(JsValue::from_str(
                "prepare_streaming_receive_pack JS entrypoint is only supported on wasm32",
            ))
        })
    }
}

/// Atomically commits an offloaded streaming `git-receive-pack` result
/// (`OffloadedReceivePackResult` JSON) into `RepoDO` after re-verifying push
/// authorization, ref ACLs, and storage quota.
///
/// Resolves to `{ status: number, headersJson: string, body: Uint8Array }`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn commit_streaming_receive_pack(
    req_json: String,
    offloaded_json: String,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Promise {
    #[cfg(target_arch = "wasm32")]
    {
        future_to_promise(async move {
            let js_bridge = js_bridge_arc(bridge)?;
            let outcome = execute_commit_streaming_receive_pack(
                &req_json,
                &offloaded_json,
                &config_json,
                &signing_key_hex,
                js_bridge,
            )
            .await
            .map_err(|err| to_js_error(&err))?;

            outcome_to_js(outcome)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            req_json,
            offloaded_json,
            config_json,
            signing_key_hex,
            bridge,
        );
        future_to_promise(async {
            Err(JsValue::from_str(
                "commit_streaming_receive_pack JS entrypoint is only supported on wasm32",
            ))
        })
    }
}

/// Mints a fresh 60-second knot-signed ATProto Service JWT (`ES256K`) for
/// outbound service-to-service XRPC retries (such as `NOTIFY_QUEUE`).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn sign_service_jwt(
    audience: String,
    lxm: String,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Result<String, JsValue> {
    #[cfg(target_arch = "wasm32")]
    {
        let js_bridge = js_bridge_arc(bridge)?;
        execute_sign_service_jwt(&audience, &lxm, &config_json, &signing_key_hex, js_bridge)
            .map_err(|err| to_js_error(&err))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (audience, lxm, config_json, signing_key_hex, bridge);
        Err(JsValue::from_str(
            "sign_service_jwt JS entrypoint is only supported on wasm32",
        ))
    }
}

/// Encodes a full repository CAR v1 export (or single-record MST inclusion
/// proof when `path_filter` is `Some`) from stored commit and record blocks.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn build_car(
    commit_cid: String,
    commit_bytes: Vec<u8>,
    records_json: String,
    path_filter: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    build_car_bytes(
        &commit_cid,
        &commit_bytes,
        &records_json,
        path_filter.as_deref(),
    )
    .map_err(|err| to_js_error(&err))
}

/// Rewrites the `"seq"` field inside a binary CBOR ATProto Firehose frame.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn stamp_firehose_frame(frame_bytes: Vec<u8>, seq: i64) -> Result<Vec<u8>, JsValue> {
    stamp_firehose_frame_bytes(&frame_bytes, seq).map_err(|err| to_js_error(&err))
}

/// Encodes a binary CBOR ATProto Firehose `#info` frame (e.g.
/// `OutdatedCursor`).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn make_info_frame(name: String, message: String) -> Result<Vec<u8>, JsValue> {
    make_info_frame_bytes(&name, &message).map_err(|err| to_js_error(&err))
}

/// Encodes a binary CBOR ATProto Firehose `op = -1` error frame (e.g.
/// `FutureCursor`).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn make_error_frame(error: String, message: String) -> Result<Vec<u8>, JsValue> {
    make_error_frame_bytes(&error, &message).map_err(|err| to_js_error(&err))
}

/// Validates and parses an optional `?cursor=` query parameter for
/// `com.atproto.sync.subscribeRepos`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
    parse_firehose_cursor_str(raw.as_deref()).map_err(|err| to_js_error(&err))
}

#[cfg(test)]
mod tests;
