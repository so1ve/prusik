//! Cloudflare Worker HTTP, config, JWT, and per-repository maintenance
//! `wasm-bindgen` entrypoints.

use std::sync::Arc;

use prusik_ports::OffloadedReceivePackResult;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::{JsObj, f64_from_i64, f64_from_u64, js_err};
use crate::bridge::{HostBridge, JsHostBridge};
use crate::runtime::{
    WasmBody, WasmComputePost, WasmHttpOutcome, build_service, core_response_to_outcome,
    parse_core_request, parse_knot_settings_env_json, receive_pack_plan_to_post,
    run_repo_maintenance_tick_bridge, sign_knot_jwt,
};

fn js_bridge_arc(bridge: JsValue) -> Result<Arc<dyn HostBridge>, JsValue> {
    #[allow(clippy::arc_with_non_send_sync)]
    let arc = Arc::new(JsHostBridge::new(bridge).map_err(js_err)?);

    Ok(arc as Arc<dyn HostBridge>)
}

fn headers_pairs_to_js(headers: &[(String, String)]) -> js_sys::Array {
    let arr = js_sys::Array::new_with_length(headers.len() as u32);
    for (idx, (k, v)) in headers.iter().enumerate() {
        let pair = js_sys::Array::new_with_length(2);
        pair.set(0, JsValue::from_str(k));
        pair.set(1, JsValue::from_str(v));
        arr.set(idx as u32, pair.into());
    }
    arr
}

fn compute_post_to_js(post: &WasmComputePost, include_body: bool) -> Result<JsValue, JsValue> {
    let mut obj = JsObj::new()
        .set("endpoint", post.endpoint)?
        .set("repoDid", post.repo_did.as_str())?
        .set("snapshotKey", post.snapshot_key.as_str())?
        .set("headers", headers_pairs_to_js(&post.headers))?;
    if include_body {
        obj = obj.set("body", js_sys::Uint8Array::from(post.body.as_slice()))?;
    }
    Ok(obj.into_js())
}

fn outcome_to_js(outcome: WasmHttpOutcome) -> Result<JsValue, JsValue> {
    let mut obj = JsObj::new()
        .set("status", f64::from(outcome.status))?
        .set("headers", headers_pairs_to_js(&outcome.headers))?;

    obj = match outcome.body {
        WasmBody::Bytes(bytes) => obj.set("body", js_sys::Uint8Array::from(bytes.as_slice()))?,
        WasmBody::ObjectRange {
            key,
            offset,
            length,
        } => {
            let offset_f64 = offset
                .map(|v| f64_from_u64(v, "r2Stream.offset"))
                .transpose()?;
            let length_f64 = length
                .map(|v| f64_from_u64(v, "r2Stream.length"))
                .transpose()?;
            let spec = JsObj::new()
                .set("key", key)?
                .set_opt("offset", offset_f64)?
                .set_opt("length", length_f64)?
                .into_js();
            obj.set("body", js_sys::Uint8Array::new_with_length(0))?
                .set("r2Stream", spec)?
        }
        WasmBody::ComputeStream(post) => obj
            .set("body", js_sys::Uint8Array::new_with_length(0))?
            .set("computeStream", compute_post_to_js(&post, true)?)?,
        WasmBody::GitPackStream(spec) => {
            let pack = JsObj::new()
                .set("key", spec.key.as_str())?
                .set("prefix", js_sys::Uint8Array::from(spec.prefix_bytes()))?
                .set(
                    "maxChunkBytes",
                    f64_from_u64(spec.max_chunk_bytes() as u64, "maxChunkBytes")?,
                )?
                .set("trailer", js_sys::Uint8Array::from(spec.trailer_bytes()))?
                .into_js();
            obj.set("body", js_sys::Uint8Array::new_with_length(0))?
                .set("gitPackStream", pack)?
        }
    };

    Ok(obj.into_js())
}

/// Parses a JSON object of `PRUSIK_*` environment variables using
/// `KnotSettings::from_env_map(..., RuntimeProfile::Wasm)` and returns
/// canonical `KnotSettings` JSON alongside `computeOffloadThresholdBytes`.
#[wasm_bindgen(js_name = parseKnotSettingsEnv, unchecked_return_type = "ParsedKnotSettings")]
pub fn parse_knot_settings_env(env_json: &str) -> Result<JsValue, JsValue> {
    let (config_json, threshold) = parse_knot_settings_env_json(env_json).map_err(js_err)?;

    Ok(JsObj::new()
        .set("configJson", config_json)?
        .set(
            "computeOffloadThresholdBytes",
            f64_from_u64(threshold, "computeOffloadThresholdBytes")?,
        )?
        .into_js())
}

/// Handles any inbound Tangled 1.0 HTTP request (XRPC, Git Smart HTTP, Git LFS,
/// ATProto PDS) against a JS `HostBridge`.
#[wasm_bindgen(js_name = handleHttp, unchecked_return_type = "WasmHttpResponse")]
pub async fn handle_http(
    req_json: String,
    req_body: Vec<u8>,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let core_req = parse_core_request(&req_json, req_body).map_err(js_err)?;
    let service =
        build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?).map_err(js_err)?;
    let outcome = core_response_to_outcome(service.handle_http(core_req).await).map_err(js_err)?;

    outcome_to_js(outcome)
}

/// Runs one unified per-repository background maintenance tick (public outbox
/// retry flush, due LSM packfile compaction, expired retired packfile GC, and
/// due unverified/unreferenced Git LFS sweeps) for `repo_did`, resolving to a
/// JSON `MaintenanceTickOutcome`.
#[wasm_bindgen(js_name = runRepoMaintenanceTick, unchecked_return_type = "MaintenanceTickOutcomeDto")]
pub async fn run_repo_maintenance_tick(
    repo_did: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let outcome = run_repo_maintenance_tick_bridge(
        &repo_did,
        &config_json,
        &signing_key_hex,
        js_bridge_arc(bridge)?,
    )
    .await
    .map_err(js_err)?;

    let next_due_at = match outcome.next_due_at {
        Some(ts) => JsValue::from_f64(f64_from_i64(ts.get(), "next_due_at")?),
        None => JsValue::NULL,
    };

    Ok(JsObj::new()
        .set(
            "outbox_flushed",
            f64_from_u64(outcome.outbox_flushed as u64, "outbox_flushed")?,
        )?
        .set("compaction_ran", outcome.compaction_ran)?
        .set(
            "retired_packs_deleted",
            f64_from_u64(outcome.retired_packs_deleted, "retired_packs_deleted")?,
        )?
        .set(
            "lfs_unverified_deleted",
            f64_from_u64(outcome.lfs_unverified_deleted, "lfs_unverified_deleted")?,
        )?
        .set(
            "lfs_unreferenced_deleted",
            f64_from_u64(outcome.lfs_unreferenced_deleted, "lfs_unreferenced_deleted")?,
        )?
        .set("mirror_synced", outcome.mirror_synced)?
        .set("next_due_at", next_due_at)?
        .into_js())
}

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push authorization, exports `RepoGitSnapshot` from `RepoDO`, and stages it
/// to R2 at `staging/snapshots/<repo_did>/<tid>.ndjson.gz`.
#[wasm_bindgen(js_name = prepareStreamingReceivePack, unchecked_return_type = "PrepareStreamingResult")]
pub async fn prepare_streaming_receive_pack(
    req_json: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let core_req = parse_core_request(&req_json, Vec::new()).map_err(js_err)?;
    let service =
        build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?).map_err(js_err)?;

    let obj =
        match prusik_core::transport::transfer::prepare_streaming_receive_pack(&service, core_req)
            .await
        {
            Ok(plan) => {
                let post = receive_pack_plan_to_post(&plan);
                JsObj::new()
                    .set("ok", true)?
                    .set("plan", compute_post_to_js(&post, false)?)?
            }
            Err(resp) => {
                let outcome = core_response_to_outcome(resp).map_err(js_err)?;
                JsObj::new()
                    .set("ok", false)?
                    .set("response", outcome_to_js(outcome)?)?
            }
        };

    Ok(obj.into_js())
}

/// Atomically commits an offloaded streaming `git-receive-pack` result
/// (`OffloadedReceivePackResult` JSON) into `RepoDO` after re-verifying push
/// authorization, ref ACLs, and storage quota.
#[wasm_bindgen(js_name = commitStreamingReceivePack, unchecked_return_type = "WasmHttpResponse")]
pub async fn commit_streaming_receive_pack(
    req_json: String,
    offloaded_json: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let core_req = parse_core_request(&req_json, Vec::new()).map_err(js_err)?;
    let offloaded: OffloadedReceivePackResult = serde_json::from_str(&offloaded_json)
        .map_err(|err| js_err(format!("invalid offloaded_json: {err}")))?;
    let service =
        build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?).map_err(js_err)?;
    let resp = prusik_core::transport::transfer::commit_streaming_receive_pack(
        &service, core_req, offloaded,
    )
    .await;
    let outcome = core_response_to_outcome(resp).map_err(js_err)?;

    outcome_to_js(outcome)
}

/// Mints a fresh 60-second knot-signed ATProto Service JWT (`ES256K`) for
/// outbound service-to-service XRPC retries (such as `NOTIFY_QUEUE`).
#[wasm_bindgen(js_name = signServiceJwt)]
pub fn sign_service_jwt(
    hostname: &str,
    signing_key_hex: &str,
    audience: &str,
    lxm: &str,
) -> Result<String, JsValue> {
    sign_knot_jwt(hostname, signing_key_hex, audience, lxm).map_err(js_err)
}

/// Validates and parses an optional `?cursor=` query parameter for
/// `com.atproto.sync.subscribeRepos`.
#[wasm_bindgen(js_name = parseFirehoseCursor)]
pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
    prusik_core::store::firehose::parse_firehose_cursor(raw.as_deref())
        .map_err(|err| js_err(err.message()))
}

/// Classifies an HTTP `(method, path)` pair against `prusik-core`'s canonical
/// route table (backend ownership, large-body upload limits, and streaming
/// `git-receive-pack` eligibility).
#[wasm_bindgen(js_name = classifyHttpRoute, unchecked_return_type = "HttpRouteClass")]
pub fn classify_http_route(method: &str, path: &str) -> Result<JsValue, JsValue> {
    let parsed_method = http::Method::from_bytes(method.as_bytes())
        .or_else(|_| http::Method::from_bytes(method.to_ascii_uppercase().as_bytes()))
        .unwrap_or(http::Method::GET);
    let class = prusik_core::transport::classify_http_route(&parsed_method, path);

    Ok(JsObj::new()
        .set("kind", class.kind.as_str())?
        .set("isLargeBody", class.is_large_body)?
        .set("isReceivePack", class.is_receive_pack)?
        .into_js())
}
