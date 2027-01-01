//! Cloudflare Worker HTTP, config, JWT, SSRF, and per-repository maintenance
//! `wasm-bindgen` entrypoints.

use std::collections::BTreeMap;

use prusik_core::{
    ComputeStreamSpec, CoreBody, CoreResponse, KnotSettings, RECEIVE_PACK_REQUEST_MIME,
    RuntimeProfile, UPLOAD_PACK_REQUEST_MIME,
};
use prusik_ports::{
    COMPUTE_ENDPOINT_ARCHIVE, COMPUTE_ENDPOINT_RECEIVE_PACK, COMPUTE_ENDPOINT_UPLOAD_PACK,
    OffloadedReceivePackResult, PortError,
};
use prusik_types::{KnotId, RepoDid};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::{JsObj, f64_from_i64, f64_from_u64, js_err, js_port_err};
use crate::bridge::PlatformRuntime;
use crate::dto::header_map_to_pairs;
use crate::runtime::{
    build_compute_git_headers, build_service, parse_core_request, parse_signing_key,
};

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

fn compute_post_to_js(
    endpoint: &str,
    repo_did: &str,
    snapshot_key: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<JsValue, JsValue> {
    let obj = JsObj::new()
        .set("endpoint", endpoint)?
        .set("repoDid", repo_did)?
        .set("snapshotKey", snapshot_key)?
        .set("headers", headers_pairs_to_js(headers))?
        .set_opt("body", body.map(js_sys::Uint8Array::from))?;

    Ok(obj.into_js())
}

fn core_response_to_js(resp: CoreResponse) -> Result<JsValue, JsValue> {
    let headers = header_map_to_pairs(&resp.headers);
    let obj = JsObj::new()
        .set("status", f64::from(resp.status.as_u16()))?
        .set("headers", headers_pairs_to_js(&headers))?;

    let obj = match resp.body {
        CoreBody::Bytes(bytes) => obj.set("body", js_sys::Uint8Array::from(bytes.as_ref()))?,
        CoreBody::ObjectRange {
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
        CoreBody::ComputeStream(spec) => {
            let post = match *spec {
                ComputeStreamSpec::UploadPack {
                    repo_did,
                    object_format,
                    snapshot_key,
                    request_body,
                } => {
                    let hdrs = build_compute_git_headers(
                        UPLOAD_PACK_REQUEST_MIME,
                        &repo_did,
                        object_format,
                        &snapshot_key,
                    );

                    compute_post_to_js(
                        COMPUTE_ENDPOINT_UPLOAD_PACK,
                        repo_did.as_str(),
                        &snapshot_key,
                        &hdrs,
                        Some(&request_body),
                    )?
                }
                ComputeStreamSpec::Archive(req) => {
                    let body = serde_json::to_vec(&req).map_err(|err| {
                        js_err(format!("failed to serialize ArchiveComputeRequest: {err}"))
                    })?;

                    compute_post_to_js(
                        COMPUTE_ENDPOINT_ARCHIVE,
                        req.repo_did.as_str(),
                        &req.snapshot_key,
                        &[("content-type".to_owned(), "application/json".to_owned())],
                        Some(&body),
                    )?
                }
            };

            obj.set("body", js_sys::Uint8Array::new_with_length(0))?
                .set("computeStream", post)?
        }
        CoreBody::GitPackStream(spec) => {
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
    let env_map: BTreeMap<String, String> =
        serde_json::from_str(env_json).map_err(|err| js_err(format!("invalid env_json: {err}")))?;
    let settings = KnotSettings::from_env_map(&env_map, RuntimeProfile::Wasm).map_err(js_err)?;
    let threshold = settings.compute_offload_threshold_bytes;
    let config_json = serde_json::to_string(&settings)
        .map_err(|err| js_err(format!("failed to serialize KnotSettings: {err}")))?;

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
    let service = build_service(&config_json, &signing_key_hex, bridge).map_err(js_err)?;

    core_response_to_js(service.handle_http(core_req).await)
}

/// Runs one unified per-repository background maintenance tick for `repo_did`.
#[wasm_bindgen(js_name = runRepoMaintenanceTick, unchecked_return_type = "MaintenanceTickOutcomeDto")]
pub async fn run_repo_maintenance_tick(
    repo_did: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let did = RepoDid::new(&repo_did).map_err(|err| js_err(format!("invalid repo_did: {err}")))?;
    let service = build_service(&config_json, &signing_key_hex, bridge).map_err(js_err)?;
    let outcome = prusik_core::run_repo_maintenance_tick(&service, &did)
        .await
        .map_err(js_err)?;

    let next_due_at = match outcome.next_due_at {
        Some(ts) => JsValue::from_f64(f64_from_i64(ts.get(), "next_due_at")?),
        None => JsValue::NULL,
    };

    Ok(JsObj::new()
        .set(
            "outbox_flushed",
            f64_from_u64(outcome.outbox_flushed, "outbox_flushed")?,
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
/// push authorization, and stages `RepoGitSnapshot` to R2.
#[wasm_bindgen(js_name = prepareStreamingReceivePack, unchecked_return_type = "PrepareStreamingResult")]
pub async fn prepare_streaming_receive_pack(
    req_json: String,
    config_json: String,
    signing_key_hex: String,
    #[wasm_bindgen(unchecked_param_type = "HostBridge")] bridge: JsValue,
) -> Result<JsValue, JsValue> {
    let core_req = parse_core_request(&req_json, Vec::new()).map_err(js_err)?;
    let service = build_service(&config_json, &signing_key_hex, bridge).map_err(js_err)?;

    let obj = match prusik_core::prepare_streaming_receive_pack(&service, core_req).await {
        Ok(plan) => {
            let hdrs = build_compute_git_headers(
                RECEIVE_PACK_REQUEST_MIME,
                &plan.repo_did,
                plan.object_format,
                &plan.snapshot_key,
            );
            let post = compute_post_to_js(
                COMPUTE_ENDPOINT_RECEIVE_PACK,
                plan.repo_did.as_str(),
                &plan.snapshot_key,
                &hdrs,
                None,
            )?;

            JsObj::new().set("ok", true)?.set("plan", post)?
        }
        Err(resp) => JsObj::new()
            .set("ok", false)?
            .set("response", core_response_to_js(resp)?)?,
    };

    Ok(obj.into_js())
}

/// Atomically commits an offloaded streaming `git-receive-pack` result into
/// `RepoDO` after re-verifying push authorization, ref ACLs, and storage quota.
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
    let service = build_service(&config_json, &signing_key_hex, bridge).map_err(js_err)?;
    let resp = prusik_core::commit_streaming_receive_pack(&service, core_req, offloaded).await;

    core_response_to_js(resp)
}

/// Mints a fresh 60-second knot-signed ATProto Service JWT (`ES256K`) for
/// outbound service-to-service XRPC retries.
#[wasm_bindgen(js_name = signServiceJwt)]
pub fn sign_service_jwt(
    hostname: &str,
    signing_key_hex: &str,
    audience: &str,
    lxm: &str,
) -> Result<String, JsValue> {
    let knot_id = KnotId::from_hostname(hostname)
        .map_err(|err| js_err(format!("invalid hostname: {err}")))?;
    let signer = parse_signing_key(signing_key_hex).map_err(js_err)?;

    prusik_protocol::xrpc::sign_knot_service_jwt(
        &signer,
        &knot_id,
        &PlatformRuntime,
        &PlatformRuntime,
        audience,
        lxm,
    )
    .map_err(js_err)
}

/// Validates and parses an optional `?cursor=` query parameter for
/// `com.atproto.sync.subscribeRepos`.
#[wasm_bindgen(js_name = parseFirehoseCursor)]
pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
    prusik_core::parse_firehose_cursor(raw.as_deref()).map_err(|err| js_err(err.message()))
}

/// Classifies an HTTP `(method, path)` pair against `prusik-core`'s canonical
/// route table.
#[wasm_bindgen(js_name = classifyHttpRoute, unchecked_return_type = "HttpRouteClass")]
pub fn classify_http_route(method: &str, path: &str) -> Result<JsValue, JsValue> {
    let parsed_method = http::Method::from_bytes(method.as_bytes())
        .or_else(|_| http::Method::from_bytes(method.to_ascii_uppercase().as_bytes()))
        .unwrap_or(http::Method::GET);
    let class = prusik_core::classify_http_route(&parsed_method, path);

    Ok(JsObj::new()
        .set("kind", class.kind.as_str())?
        .set("isLargeBody", class.is_large_body)?
        .set("isReceivePack", class.is_receive_pack)?
        .into_js())
}

/// Validates an outbound HTTP/HTTPS URL against `prusik-ports`'s canonical
/// SSRF host and IP blocklist, throwing a structured `portErrorJson` error on
/// violation.
#[wasm_bindgen(js_name = assertAllowedOutboundUrl)]
pub fn assert_allowed_outbound_url(raw_url: &str, allow_loopback: bool) -> Result<(), JsValue> {
    let url = url::Url::parse(raw_url).map_err(|_| {
        js_port_err(&PortError::InvalidInput(format!(
            "invalid outbound URL: {raw_url}"
        )))
    })?;

    prusik_ports::ssrf::validate_outbound_url(&url, allow_loopback).map_err(|err| js_port_err(&err))
}
