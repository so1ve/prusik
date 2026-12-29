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

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use cid::Cid;
use http::{HeaderValue, Method, StatusCode, header};
use js_sys::Promise;
use prusik_atproto::K256Signer;
use prusik_core::{CoreRequest, KnotService, StreamingReceivePackPlan};
use prusik_ports::{ComputeOffload, OffloadedReceivePackResult};
use prusik_types::{RecordCid, RepoDid, decode_hex};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen_futures::future_to_promise;

use crate::adapters::{
    BridgeClock, BridgeComputeOffload, BridgeEntropy, BridgeFirehoseHub, BridgeHttpClient,
    BridgeObjectStore, BridgeRegistryStore, BridgeRepoMetaStore, StreamDeferralMode,
};
use crate::bridge::HostBridge;
use crate::dto::{
    CarRecordInput, R2StreamSpec, WasmHttpRequest, WasmKnotConfig, decode_b64,
    serialize_headers_json,
};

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

/// Parses a 32-byte lowercase/uppercase hex secp256k1 private key into a
/// [`K256Signer`].
pub fn parse_signing_key(signing_key_hex: &str) -> Result<K256Signer, String> {
    let trimmed = signing_key_hex.trim();
    let raw = decode_hex(trimmed)
        .ok_or_else(|| "signing_key_hex must be valid hexadecimal".to_owned())?;
    if raw.len() != 32 {
        return Err(format!(
            "signing_key_hex must decode to 32 bytes, got {}",
            raw.len()
        ));
    }
    K256Signer::from_slice(&raw).map_err(|err| format!("invalid secp256k1 signing key: {err}"))
}

fn is_lfs_object_path(path: &str) -> bool {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    matches!(
        segs.as_slice(),
        [_, "info", "lfs", "objects", oid] | [_, _, "info", "lfs", "objects", oid]
            if !oid.is_empty() && *oid != "batch"
    )
}

fn deferral_mode_for_request(req: &CoreRequest) -> StreamDeferralMode {
    if req.method != Method::GET {
        return StreamDeferralMode::None;
    }
    if req.path == "/xrpc/com.atproto.sync.getBlob" {
        return StreamDeferralMode::AtprotoBlob;
    }
    if is_lfs_object_path(&req.path) {
        return StreamDeferralMode::LfsObject;
    }
    StreamDeferralMode::None
}

type BridgeService<B> = KnotService<
    BridgeObjectStore<B>,
    BridgeRepoMetaStore<B>,
    BridgeRegistryStore<B>,
    BridgeFirehoseHub<B>,
    BridgeHttpClient<B>,
    BridgeClock<B>,
    BridgeEntropy<B>,
    K256Signer,
>;

fn build_service<B: HostBridge>(
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
    deferral_mode: StreamDeferralMode,
) -> Result<(BridgeService<B>, Arc<BridgeObjectStore<B>>), String> {
    let wasm_cfg: WasmKnotConfig =
        serde_json::from_str(config_json).map_err(|err| format!("invalid config_json: {err}"))?;
    let enable_offload = wasm_cfg.compute_offload_enabled && bridge.has_compute_rpc();
    let mut knot_cfg = wasm_cfg.into_knot_config()?;
    if enable_offload {
        knot_cfg.compute_offload = Some(
            Arc::new(BridgeComputeOffload::new(Arc::clone(&bridge))) as Arc<dyn ComputeOffload>
        );
    }
    let signer = Arc::new(parse_signing_key(signing_key_hex)?);

    let objects = Arc::new(BridgeObjectStore::new(Arc::clone(&bridge), deferral_mode));
    let meta = Arc::new(BridgeRepoMetaStore::new(Arc::clone(&bridge)));
    let registry = Arc::new(BridgeRegistryStore::new(Arc::clone(&bridge)));
    let firehose = Arc::new(BridgeFirehoseHub::new(Arc::clone(&bridge)));
    let http = Arc::new(BridgeHttpClient::new(Arc::clone(&bridge)));
    let clock = Arc::new(BridgeClock::new(Arc::clone(&bridge)));
    let entropy = Arc::new(BridgeEntropy::new(bridge));

    let service = KnotService::new(
        knot_cfg,
        Arc::clone(&objects),
        meta,
        registry,
        firehose,
        http,
        clock,
        entropy,
        signer,
    )
    .map_err(|err| format!("failed to initialize KnotService: {err}"))?;

    Ok((service, objects))
}

/// Pure-Rust HTTP entrypoint backing [`handle_http`].
pub async fn execute_http<B: HostBridge>(
    req_json: &str,
    req_body: Vec<u8>,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
) -> Result<WasmHttpOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(req_body)?;
    let mode = deferral_mode_for_request(&core_req);

    let (service, objects) = build_service(config_json, signing_key_hex, bridge, mode)?;
    let mut resp = service.handle_http(core_req).await;

    let mut r2_stream_json = None;
    if let Some(deferred) = objects.take_deferred_stream()
        && matches!(resp.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT)
    {
        if let Some(size) = deferred.override_content_length {
            resp.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(size));
        }
        resp.body = Bytes::new();
        r2_stream_json = Some(
            serde_json::to_string(&deferred.spec)
                .map_err(|err| format!("failed to serialize R2StreamSpec: {err}"))?,
        );
    }

    let headers_json = serialize_headers_json(&resp.headers)?;
    Ok(WasmHttpOutcome {
        status: resp.status.as_u16(),
        headers_json,
        body: resp.body.to_vec(),
        r2_stream_json,
    })
}

/// Pure-Rust outbox flush backing [`flush_repo_outbox`].
pub async fn execute_flush_outbox<B: HostBridge>(
    repo_did: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
) -> Result<u32, String> {
    let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
    let (service, _) = build_service(
        config_json,
        signing_key_hex,
        bridge,
        StreamDeferralMode::None,
    )?;
    let delivered = service
        .flush_outbox(&did)
        .await
        .map_err(|err| err.to_string())?;
    Ok(u32::try_from(delivered).unwrap_or(u32::MAX))
}

/// Pure-Rust LSM packfile compaction runner backing [`run_repo_compaction`].
///
/// Delegates to `ComputeOffload::run_compaction` when `compute_offload_enabled`
/// is true and `HostBridge.computeRpc` is provided; otherwise executes
/// `prusik_git::compact_packs` inline inside WASM and commits via
/// `repoRpc("applyCompaction", ...)`.
pub async fn execute_run_compaction<B: HostBridge>(
    repo_did: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
) -> Result<String, String> {
    let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
    let (service, _) = build_service(
        config_json,
        signing_key_hex,
        bridge,
        StreamDeferralMode::None,
    )?;
    let summary = service
        .run_compaction(&did)
        .await
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&summary)
        .map_err(|err| format!("failed to serialize CompactionSummary: {err}"))
}

/// Pure-Rust streaming receive-pack preflight backing
/// [`prepare_streaming_receive_pack`].
pub async fn execute_prepare_streaming_receive_pack<B: HostBridge>(
    req_json: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
) -> Result<WasmPrepareStreamingOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(Vec::new())?;
    let (service, _) = build_service(
        config_json,
        signing_key_hex,
        bridge,
        StreamDeferralMode::None,
    )?;
    match service.prepare_streaming_receive_pack(core_req).await {
        Ok(plan) => Ok(WasmPrepareStreamingOutcome::Ready(plan)),
        Err(resp) => {
            let headers_json = serialize_headers_json(&resp.headers)?;
            Ok(WasmPrepareStreamingOutcome::Rejected(WasmHttpOutcome {
                status: resp.status.as_u16(),
                headers_json,
                body: resp.body.to_vec(),
                r2_stream_json: None,
            }))
        }
    }
}

/// Pure-Rust streaming receive-pack atomic commit backing
/// [`commit_streaming_receive_pack`].
pub async fn execute_commit_streaming_receive_pack<B: HostBridge>(
    req_json: &str,
    offloaded_json: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<B>,
) -> Result<WasmHttpOutcome, String> {
    let wasm_req: WasmHttpRequest =
        serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;
    let core_req = wasm_req.into_core_request(Vec::new())?;
    let offloaded: OffloadedReceivePackResult = serde_json::from_str(offloaded_json)
        .map_err(|err| format!("invalid offloaded_json: {err}"))?;
    let (service, _) = build_service(
        config_json,
        signing_key_hex,
        bridge,
        StreamDeferralMode::None,
    )?;
    let resp = service
        .commit_streaming_receive_pack(core_req, offloaded)
        .await;
    let headers_json = serialize_headers_json(&resp.headers)?;
    Ok(WasmHttpOutcome {
        status: resp.status.as_u16(),
        headers_json,
        body: resp.body.to_vec(),
        r2_stream_json: None,
    })
}

/// Pure-Rust CAR v1 MST builder backing [`build_car`].
pub fn build_car_bytes(
    commit_cid: &str,
    commit_bytes: Vec<u8>,
    records_json: &str,
    path_filter: Option<&str>,
) -> Result<Vec<u8>, String> {
    let root_record_cid = RecordCid::parse(commit_cid)
        .ok_or_else(|| format!("invalid dag-cbor commit_cid: {commit_cid}"))?;
    let root_cid = root_record_cid.cid();

    let records: Vec<CarRecordInput> =
        serde_json::from_str(records_json).map_err(|err| format!("invalid records_json: {err}"))?;

    let mut record_cids: BTreeMap<String, Cid> = BTreeMap::new();
    let mut record_bodies: BTreeMap<String, (Cid, Bytes)> = BTreeMap::new();
    for rec in records {
        let rec_cid = RecordCid::parse(&rec.cid)
            .ok_or_else(|| {
                format!(
                    "invalid record cid {:?}: must be dag-cbor sha2-256",
                    rec.cid
                )
            })?
            .cid();
        let body = decode_b64(&rec.body_b64).map_err(|err| err.to_string())?;
        let key = format!("{}/{}", rec.collection, rec.rkey);
        record_cids.insert(key.clone(), rec_cid);
        record_bodies.insert(key, (rec_cid, body));
    }

    let filter = path_filter.filter(|s| !s.is_empty());
    let tree = match filter {
        Some(target) => prusik_atrepo::proof(&record_cids, target)
            .map_err(|err| format!("MST proof build failed: {err}"))?,
        None => {
            prusik_atrepo::build(&record_cids).map_err(|err| format!("MST build failed: {err}"))?
        }
    };

    let mut blocks: Vec<(Cid, Vec<u8>)> =
        Vec::with_capacity(1 + tree.nodes.len() + record_bodies.len());
    blocks.push((root_cid, commit_bytes));
    blocks.extend(tree.nodes);

    match filter {
        Some(target) => {
            if let Some((cid, body)) = record_bodies.get(target) {
                blocks.push((*cid, body.to_vec()));
            }
        }
        None => {
            for (_, (cid, body)) in record_bodies {
                blocks.push((cid, body.to_vec()));
            }
        }
    }

    prusik_atrepo::car(root_cid, blocks.iter().map(|(c, b)| (c, b.as_slice())))
        .map_err(|err| format!("CAR v1 encoding failed: {err}"))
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
            let js_bridge = Arc::new(
                crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?,
            );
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

/// Flushes pending public firehose outbox frames for `repo_did` to the global
/// `FirehoseDO`, returning the count of delivered frames.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn flush_repo_outbox(
    repo_did: String,
    config_json: String,
    signing_key_hex: String,
    bridge: JsValue,
) -> Promise {
    #[cfg(target_arch = "wasm32")]
    {
        future_to_promise(async move {
            let js_bridge = Arc::new(
                crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?,
            );
            let count = execute_flush_outbox(&repo_did, &config_json, &signing_key_hex, js_bridge)
                .await
                .map_err(|err| to_js_error(&err))?;
            Ok(JsValue::from_f64(f64::from(count)))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (repo_did, config_json, signing_key_hex, bridge);
        future_to_promise(async {
            Err(JsValue::from_str(
                "flush_repo_outbox JS entrypoint is only supported on wasm32",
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
            let js_bridge = Arc::new(
                crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?,
            );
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
            let js_bridge = Arc::new(
                crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?,
            );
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
            let js_bridge = Arc::new(
                crate::bridge::JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?,
            );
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
        commit_bytes,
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

/// Re-export [`R2StreamSpec`] for native callers and tests.
pub type StreamSpec = R2StreamSpec;

#[cfg(test)]
mod tests;
