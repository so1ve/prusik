//! Cloudflare Worker HTTP, config, JWT, and per-repository maintenance
//! `wasm-bindgen` entrypoints.

use std::sync::Arc;

use prusik_ports::OffloadedReceivePackResult;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::{JsObj, js_err};
use crate::bridge::{HostBridge, JsHostBridge};
use crate::runtime::{
    WasmBody, WasmHttpOutcome, build_service, core_response_to_outcome, parse_core_request,
    parse_knot_settings_env_json, run_repo_maintenance_tick_bridge, sign_knot_jwt,
};

fn js_bridge_arc(bridge: JsValue) -> Result<Arc<dyn HostBridge>, JsValue> {
    #[allow(clippy::arc_with_non_send_sync)]
    let arc = Arc::new(JsHostBridge::new(bridge).map_err(js_err)?);

    Ok(arc as Arc<dyn HostBridge>)
}

fn outcome_to_js(outcome: WasmHttpOutcome) -> Result<JsValue, JsValue> {
    let mut obj = JsObj::new()
        .set("status", f64::from(outcome.status))?
        .set("headersJson", outcome.headers_json)?;

    obj = match outcome.body {
        WasmBody::Bytes(bytes) => obj.set("body", js_sys::Uint8Array::from(bytes.as_slice()))?,
        WasmBody::ObjectRange(json) => obj
            .set("body", js_sys::Uint8Array::new_with_length(0))?
            .set("r2StreamJson", json)?,
        WasmBody::ComputeStream(json) => obj
            .set("body", js_sys::Uint8Array::new_with_length(0))?
            .set("computeStreamJson", json)?,
        WasmBody::GitPackStream(json) => obj
            .set("body", js_sys::Uint8Array::new_with_length(0))?
            .set("gitPackStreamJson", json)?,
    };

    Ok(obj.into_js())
}

/// Parses a JSON object of `PRUSIK_*` environment variables using
/// `KnotSettings::from_env_map(..., RuntimeProfile::Wasm)` and returns
/// canonical `KnotSettings` JSON.
#[wasm_bindgen]
pub fn parse_knot_settings_env(env_json: &str) -> Result<String, JsValue> {
    parse_knot_settings_env_json(env_json).map_err(js_err)
}

/// Handles any inbound Tangled 1.0 HTTP request (XRPC, Git Smart HTTP, Git LFS,
/// ATProto PDS) against a JS `HostBridge`.
#[wasm_bindgen(unchecked_return_type = "WasmHttpResponse")]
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
#[wasm_bindgen]
pub async fn run_repo_maintenance_tick(
    repo_did: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<String, JsValue> {
    run_repo_maintenance_tick_bridge(
        &repo_did,
        &config_json,
        &signing_key_hex,
        js_bridge_arc(bridge)?,
    )
    .await
    .map_err(js_err)
}

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push authorization, exports `RepoGitSnapshot` from `RepoDO`, and stages it
/// to R2 at `staging/snapshots/<repo_did>/<tid>.ndjson.gz`.
#[wasm_bindgen(unchecked_return_type = "RawPrepareStreamingResult")]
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
                let plan_json = serde_json::to_string(&plan)
                    .map_err(|err| js_err(format!("failed to serialize plan: {err}")))?;
                JsObj::new().set("ok", true)?.set("planJson", plan_json)?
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
#[wasm_bindgen(unchecked_return_type = "WasmHttpResponse")]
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
#[wasm_bindgen]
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
#[wasm_bindgen]
pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
    prusik_core::store::firehose::parse_firehose_cursor(raw.as_deref())
        .map_err(|err| js_err(err.message()))
}
