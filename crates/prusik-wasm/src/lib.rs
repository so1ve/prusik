#![forbid(unsafe_code)]
//! WebAssembly bridge exposing `prusik-core` and `prusik-atrepo` to Cloudflare
//! Workers (`worker/`) via `wasm-bindgen --target web`.
//!
//! Compiles as both `cdylib` (for `wasm32-unknown-unknown`) and `rlib` (so
//! native unit tests exercise boundary marshalling without a JS runtime).

#[cfg(any(target_arch = "wasm32", test))]
mod adapters;
#[cfg(any(target_arch = "wasm32", test))]
mod bridge;
#[cfg(any(target_arch = "wasm32", test))]
mod dto;

#[cfg(any(target_arch = "wasm32", test))]
mod core_runtime {
    #[cfg(target_arch = "wasm32")]
    use std::cell::RefCell;
    #[cfg(target_arch = "wasm32")]
    use std::collections::HashMap;
    use std::sync::Arc;

    #[cfg(target_arch = "wasm32")]
    use prusik_atproto::IdentityCache;
    use prusik_atproto::K256Signer;
    use prusik_core::{
        CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotService, KnotSettings, RuntimeProfile,
    };
    use prusik_ports::{
        Clock, ComputeOffload, Entropy, NotifyRetryQueue, PortError, Signer, StoredRecord,
    };
    use prusik_types::{KnotId, RecordCid, RepoDid};

    use crate::adapters::BridgePorts;
    use crate::bridge::{HostBridge, platform_fill_random_bytes, platform_now_unix_micros};
    use crate::dto::{R2StreamSpec, WasmHttpRequest, serialize_headers_json};

    #[cfg(target_arch = "wasm32")]
    const MAX_ISOLATE_CACHES: usize = 16;

    /// Result produced by HTTP handlers before JS object marshalling.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WasmHttpOutcome {
        pub status: u16,
        pub headers_json: String,
        pub body: Vec<u8>,
        pub r2_stream_json: Option<String>,
        pub compute_stream_json: Option<String>,
    }

    pub struct IsolateWallClock;

    impl Clock for IsolateWallClock {
        fn now_unix_micros(&self) -> u64 {
            platform_now_unix_micros()
        }
    }

    pub struct IsolateEntropy;

    impl Entropy for IsolateEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
            platform_fill_random_bytes(dest)
        }
    }

    pub fn parse_signing_key(signing_key_hex: &str) -> Result<K256Signer, String> {
        K256Signer::from_hex(signing_key_hex)
            .map_err(|err| format!("invalid signing_key_hex: {err}"))
    }

    fn parse_config_and_signer(
        config_json: &str,
        signing_key_hex: &str,
    ) -> Result<(KnotConfig, Arc<dyn Signer>), String> {
        let settings = KnotSettings::from_json_for_profile(config_json, RuntimeProfile::Wasm)
            .map_err(|err| format!("invalid config_json: {err}"))?;
        let knot_cfg = KnotConfig::from_settings(settings)?;
        let signer = Arc::new(parse_signing_key(signing_key_hex)?) as Arc<dyn Signer>;

        Ok((knot_cfg, signer))
    }

    /// Returns a warm isolate-level [`IdentityCache`] keyed by PLC directory
    /// URL so DID documents and handles survive across HTTP requests in
    /// Cloudflare Workers without retaining any per-request JS bridge object.
    #[cfg(target_arch = "wasm32")]
    fn isolate_identity_cache(plc_url: &url::Url) -> Arc<IdentityCache> {
        thread_local! {
            static IDENTITY_CACHES: RefCell<HashMap<String, Arc<IdentityCache>>> =
                RefCell::new(HashMap::new());
        }

        IDENTITY_CACHES.with(|cell| {
            let mut caches = cell.borrow_mut();
            if let Some(existing) = caches.get(plc_url.as_str()) {
                return Arc::clone(existing);
            }
            if caches.len() >= MAX_ISOLATE_CACHES {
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

    /// Caches parsed `(KnotConfig, Arc<dyn Signer>)` per `(config_json,
    /// signing_key_hex)` in isolate-local state so repeated requests skip JSON
    /// deserialization and secp256k1 key derivation without retaining any
    /// per-request JS bridge object.
    #[cfg(target_arch = "wasm32")]
    fn isolate_config_and_signer(
        config_json: &str,
        signing_key_hex: &str,
    ) -> Result<(KnotConfig, Arc<dyn Signer>), String> {
        type ConfigEntry = (String, String, KnotConfig, Arc<dyn Signer>);

        thread_local! {
            static CONFIG_CACHE: RefCell<Vec<ConfigEntry>> = const { RefCell::new(Vec::new()) };
        }

        CONFIG_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if let Some((_, _, cfg, signer)) = cache
                .iter()
                .find(|(raw_cfg, raw_key, ..)| raw_cfg == config_json && raw_key == signing_key_hex)
            {
                return Ok((cfg.clone(), Arc::clone(signer)));
            }

            let (cfg, signer) = parse_config_and_signer(config_json, signing_key_hex)?;
            if cache.len() >= MAX_ISOLATE_CACHES {
                cache.clear();
            }
            cache.push((
                config_json.to_owned(),
                signing_key_hex.to_owned(),
                cfg.clone(),
                Arc::clone(&signer),
            ));

            Ok((cfg, signer))
        })
    }

    pub fn parse_core_request(req_json: &str, body: Vec<u8>) -> Result<CoreRequest, String> {
        let wasm_req: WasmHttpRequest =
            serde_json::from_str(req_json).map_err(|err| format!("invalid req_json: {err}"))?;

        wasm_req.into_core_request(body)
    }

    pub fn build_service(
        config_json: &str,
        signing_key_hex: &str,
        bridge: Arc<dyn HostBridge>,
    ) -> Result<KnotService, String> {
        #[cfg(target_arch = "wasm32")]
        let (mut knot_cfg, signer) = isolate_config_and_signer(config_json, signing_key_hex)?;
        #[cfg(not(target_arch = "wasm32"))]
        let (mut knot_cfg, signer) = parse_config_and_signer(config_json, signing_key_hex)?;

        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let ports = Arc::new(BridgePorts::new(bridge));
        if knot_cfg.compute_offload_enabled && ports.has_compute_rpc() {
            knot_cfg.compute_offload = Some(Arc::clone(&ports) as Arc<dyn ComputeOffload>);
        }
        if ports.has_notify_retry() {
            knot_cfg.notify_retry = Some(Arc::clone(&ports) as Arc<dyn NotifyRetryQueue>);
        }

        #[cfg(target_arch = "wasm32")]
        let plc_url = knot_cfg.plc_directory_url();

        let knot_ports = ports.into_knot_ports(signer);
        let service = KnotService::new(knot_cfg, knot_ports)
            .map_err(|err| format!("failed to initialize KnotService: {err}"))?;

        #[cfg(target_arch = "wasm32")]
        let service = service.with_identity_cache(isolate_identity_cache(&plc_url));

        Ok(service)
    }

    pub fn core_response_to_outcome(resp: CoreResponse) -> Result<WasmHttpOutcome, String> {
        let headers_json = serialize_headers_json(&resp.headers)?;
        let (body, r2_stream_json, compute_stream_json) = match resp.body {
            CoreBody::Bytes(bytes) => (bytes.to_vec(), None, None),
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
                (Vec::new(), Some(stream_json), None)
            }
            CoreBody::ComputeStream(spec) => {
                let stream_json = serde_json::to_string(spec.as_ref())
                    .map_err(|err| format!("failed to serialize ComputeStreamSpec: {err}"))?;
                (Vec::new(), None, Some(stream_json))
            }
        };

        Ok(WasmHttpOutcome {
            status: resp.status.as_u16(),
            headers_json,
            body,
            r2_stream_json,
            compute_stream_json,
        })
    }

    pub async fn handle_http_bridge(
        req_json: &str,
        req_body: Vec<u8>,
        config_json: &str,
        signing_key_hex: &str,
        bridge: Arc<dyn HostBridge>,
    ) -> Result<WasmHttpOutcome, String> {
        let core_req = parse_core_request(req_json, req_body)?;
        let service = build_service(config_json, signing_key_hex, bridge)?;
        let resp = service.handle_http(core_req).await;

        core_response_to_outcome(resp)
    }

    pub async fn run_lfs_gc_bridge(
        repo_did: &str,
        config_json: &str,
        signing_key_hex: &str,
        bridge: Arc<dyn HostBridge>,
    ) -> Result<String, String> {
        let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
        let service = build_service(config_json, signing_key_hex, bridge)?;
        let outcome = prusik_core::domain::lfs::sweep_unreferenced_lfs(&service, &did)
            .await
            .map_err(|err| err.to_string())?;

        serde_json::to_string(&outcome)
            .map_err(|err| format!("failed to serialize LfsSweepOutcome: {err}"))
    }

    pub async fn run_unverified_lfs_sweep_bridge(
        repo_did: &str,
        config_json: &str,
        signing_key_hex: &str,
        bridge: Arc<dyn HostBridge>,
    ) -> Result<String, String> {
        let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
        let service = build_service(config_json, signing_key_hex, bridge)?;
        let outcome = prusik_core::domain::lfs::sweep_unverified_lfs(&service, &did)
            .await
            .map_err(|err| err.to_string())?;

        serde_json::to_string(&outcome)
            .map_err(|err| format!("failed to serialize LfsSweepOutcome: {err}"))
    }

    pub fn sign_knot_jwt(
        hostname: &str,
        signing_key_hex: &str,
        audience: &str,
        lxm: &str,
    ) -> Result<String, String> {
        let knot_id =
            KnotId::from_hostname(hostname).map_err(|err| format!("invalid hostname: {err}"))?;
        let signer = parse_signing_key(signing_key_hex)?;

        prusik_protocol::xrpc::sign_knot_service_jwt(
            &signer,
            &knot_id,
            &IsolateWallClock,
            &IsolateEntropy,
            audience,
            lxm,
        )
        .map_err(|err| err.to_string())
    }

    pub fn build_car_bytes(
        commit_cid: &str,
        commit_bytes: &[u8],
        records_json: &str,
        path_filter: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let root_cid = RecordCid::parse(commit_cid)
            .ok_or_else(|| format!("invalid dag-cbor commit_cid: {commit_cid}"))?
            .cid();
        let records: Vec<StoredRecord> = serde_json::from_str(records_json)
            .map_err(|err| format!("invalid records_json: {err}"))?;

        prusik_atrepo::export_repo_car(root_cid, commit_bytes, &records, path_filter)
            .map_err(|err| format!("CAR v1 export failed: {err}"))
    }
}

#[cfg(target_arch = "wasm32")]
#[allow(clippy::needless_pass_by_value)]
mod wasm_exports {
    use std::sync::Arc;

    use prusik_ports::OffloadedReceivePackResult;
    use prusik_types::RepoDid;
    use wasm_bindgen::JsValue;
    use wasm_bindgen::prelude::wasm_bindgen;

    use crate::bridge::{HostBridge, JsHostBridge};
    use crate::core_runtime::{
        WasmHttpOutcome, build_car_bytes, build_service, core_response_to_outcome,
        handle_http_bridge, parse_core_request, run_lfs_gc_bridge, run_unverified_lfs_sweep_bridge,
        sign_knot_jwt,
    };

    fn to_js_error(msg: &str) -> JsValue {
        js_sys::Error::new(msg).into()
    }

    fn js_bridge_arc(bridge: JsValue) -> Result<Arc<dyn HostBridge>, JsValue> {
        #[allow(clippy::arc_with_non_send_sync)]
        let arc = Arc::new(JsHostBridge::new(bridge).map_err(|err| to_js_error(&err))?);

        Ok(arc as Arc<dyn HostBridge>)
    }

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
        if let Some(stream_json) = outcome.compute_stream_json {
            js_sys::Reflect::set(
                &obj,
                &JsValue::from_str("computeStreamJson"),
                &JsValue::from_str(&stream_json),
            )?;
        }

        Ok(obj.into())
    }

    /// Handles any inbound Tangled 1.0 HTTP request (XRPC, Git Smart HTTP, Git
    /// LFS, ATProto PDS) against a JS `HostBridge`.
    ///
    /// Resolves to `{ status: number, headersJson: string, body: Uint8Array,
    /// r2StreamJson?: string, computeStreamJson?: string }`.
    #[wasm_bindgen]
    pub async fn handle_http(
        req_json: String,
        req_body: Vec<u8>,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<JsValue, JsValue> {
        let outcome = handle_http_bridge(
            &req_json,
            req_body,
            &config_json,
            &signing_key_hex,
            js_bridge_arc(bridge)?,
        )
        .await
        .map_err(|err| to_js_error(&err))?;

        outcome_to_js(outcome)
    }

    /// Runs LSM packfile compaction and reachability GC for `repo_did` (either
    /// via `ComputeOffload` when enabled or inline in WASM), resolving to a
    /// JSON `CompactionSummary`.
    #[wasm_bindgen]
    pub async fn run_repo_compaction(
        repo_did: String,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<String, JsValue> {
        let did = RepoDid::new(&repo_did)
            .map_err(|err| to_js_error(&format!("invalid repo_did: {err}")))?;
        let service = build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?)
            .map_err(|err| to_js_error(&err))?;
        let summary = prusik_core::domain::compute::run_compaction(&service, &did)
            .await
            .map_err(|err| to_js_error(&err.to_string()))?;

        serde_json::to_string(&summary)
            .map_err(|err| to_js_error(&format!("failed to serialize CompactionSummary: {err}")))
    }

    /// Garbage-collects verified LFS objects older than the GC grace period
    /// that are no longer referenced by any live Git ref, resolving to a JSON
    /// `LfsSweepOutcome` (`{ deleted, next_due_at? }`).
    #[wasm_bindgen]
    pub async fn run_lfs_gc(
        repo_did: String,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<String, JsValue> {
        run_lfs_gc_bridge(
            &repo_did,
            &config_json,
            &signing_key_hex,
            js_bridge_arc(bridge)?,
        )
        .await
        .map_err(|err| to_js_error(&err))
    }

    /// Deletes abandoned unverified LFS blobs older than the unverified grace
    /// period that are not recorded in `lfs_objects`, resolving to a JSON
    /// `LfsSweepOutcome` (`{ deleted, next_due_at? }`).
    #[wasm_bindgen]
    pub async fn run_unverified_lfs_sweep(
        repo_did: String,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<String, JsValue> {
        run_unverified_lfs_sweep_bridge(
            &repo_did,
            &config_json,
            &signing_key_hex,
            js_bridge_arc(bridge)?,
        )
        .await
        .map_err(|err| to_js_error(&err))
    }

    /// Authenticates a streaming `POST /{repo}/git-receive-pack` request,
    /// verifies push authorization, exports `RepoGitSnapshot` from `RepoDO`,
    /// and stages it to R2 at `staging/snapshots/<repo_did>/<tid>.json`.
    ///
    /// Resolves to either:
    /// - `{ ok: true, planJson: string }` (JSON-encoded
    ///   `StreamingReceivePackPlan`), or
    /// - `{ ok: false, response: { status, headersJson, body } }` (when
    ///   rejected).
    #[wasm_bindgen]
    pub async fn prepare_streaming_receive_pack(
        req_json: String,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<JsValue, JsValue> {
        let core_req =
            parse_core_request(&req_json, Vec::new()).map_err(|err| to_js_error(&err))?;
        let service = build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?)
            .map_err(|err| to_js_error(&err))?;
        let obj = js_sys::Object::new();
        match prusik_core::transport::transfer::prepare_streaming_receive_pack(&service, core_req)
            .await
        {
            Ok(plan) => {
                let plan_json = serde_json::to_string(&plan)
                    .map_err(|err| to_js_error(&format!("failed to serialize plan: {err}")))?;
                js_sys::Reflect::set(&obj, &JsValue::from_str("ok"), &JsValue::TRUE)?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("planJson"),
                    &JsValue::from_str(&plan_json),
                )?;
            }
            Err(resp) => {
                let outcome = core_response_to_outcome(resp).map_err(|err| to_js_error(&err))?;
                js_sys::Reflect::set(&obj, &JsValue::from_str("ok"), &JsValue::FALSE)?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("response"),
                    &outcome_to_js(outcome)?,
                )?;
            }
        }

        Ok(obj.into())
    }

    /// Atomically commits an offloaded streaming `git-receive-pack` result
    /// (`OffloadedReceivePackResult` JSON) into `RepoDO` after re-verifying
    /// push authorization, ref ACLs, and storage quota.
    ///
    /// Resolves to `{ status: number, headersJson: string, body: Uint8Array }`.
    #[wasm_bindgen]
    pub async fn commit_streaming_receive_pack(
        req_json: String,
        offloaded_json: String,
        config_json: String,
        signing_key_hex: String,
        bridge: JsValue,
    ) -> Result<JsValue, JsValue> {
        let core_req =
            parse_core_request(&req_json, Vec::new()).map_err(|err| to_js_error(&err))?;
        let offloaded: OffloadedReceivePackResult = serde_json::from_str(&offloaded_json)
            .map_err(|err| to_js_error(&format!("invalid offloaded_json: {err}")))?;
        let service = build_service(&config_json, &signing_key_hex, js_bridge_arc(bridge)?)
            .map_err(|err| to_js_error(&err))?;
        let resp = prusik_core::transport::transfer::commit_streaming_receive_pack(
            &service, core_req, offloaded,
        )
        .await;
        let outcome = core_response_to_outcome(resp).map_err(|err| to_js_error(&err))?;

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
        sign_knot_jwt(hostname, signing_key_hex, audience, lxm).map_err(|err| to_js_error(&err))
    }

    /// Encodes a full repository CAR v1 export (or single-record MST inclusion
    /// proof when `path_filter` is `Some`) from stored commit and record
    /// blocks.
    #[wasm_bindgen]
    pub fn build_car(
        commit_cid: &str,
        commit_bytes: &[u8],
        records_json: &str,
        path_filter: Option<String>,
    ) -> Result<Vec<u8>, JsValue> {
        build_car_bytes(
            commit_cid,
            commit_bytes,
            records_json,
            path_filter.as_deref(),
        )
        .map_err(|err| to_js_error(&err))
    }

    /// Rewrites the `"seq"` field inside a binary CBOR ATProto Firehose frame.
    #[wasm_bindgen]
    pub fn stamp_firehose_frame(frame_bytes: &[u8], seq: i64) -> Result<Vec<u8>, JsValue> {
        prusik_core::store::firehose::stamp_frame_seq(frame_bytes, seq)
            .map(|b| b.to_vec())
            .map_err(|err| to_js_error(err.message()))
    }

    /// Encodes a binary CBOR ATProto Firehose `#info` frame (e.g.
    /// `OutdatedCursor`).
    #[wasm_bindgen]
    pub fn make_info_frame(name: &str, message: &str) -> Result<Vec<u8>, JsValue> {
        prusik_atrepo::info_frame(name, message).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Encodes a binary CBOR ATProto Firehose `op = -1` error frame (e.g.
    /// `FutureCursor`).
    #[wasm_bindgen]
    pub fn make_error_frame(error: &str, message: &str) -> Result<Vec<u8>, JsValue> {
        prusik_atrepo::error_frame(error, message).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Validates and parses an optional `?cursor=` query parameter for
    /// `com.atproto.sync.subscribeRepos`.
    #[wasm_bindgen]
    pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
        prusik_core::store::firehose::parse_firehose_cursor(raw.as_deref())
            .map_err(|err| to_js_error(err.message()))
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_exports::*;

#[cfg(test)]
mod tests;
