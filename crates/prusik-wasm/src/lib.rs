#![forbid(unsafe_code)]
//! WebAssembly bridge exposing `prusik-core` and `prusik-sqlite` to Cloudflare
//! Workers (`worker/`) via `wasm-bindgen --target web`.
//!
//! Compiles as both `cdylib` (for `wasm32-unknown-unknown`) and `rlib` (so
//! native unit tests exercise boundary marshalling without a JS runtime).

pub mod adapters;
pub mod bridge;
pub mod do_bridge;
pub mod dto;

pub mod core_runtime {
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
    use prusik_ports::{Clock, ComputeOffload, Entropy, NotifyRetryQueue, PortError, Signer};
    use prusik_types::{KnotId, RepoDid};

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
        pub git_pack_stream_json: Option<String>,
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
        if ports.has_compute_rpc() {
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
        let (body, r2_stream_json, compute_stream_json, git_pack_stream_json) = match resp.body {
            CoreBody::Bytes(bytes) => (bytes.to_vec(), None, None, None),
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
                (Vec::new(), Some(stream_json), None, None)
            }
            CoreBody::ComputeStream(spec) => {
                let stream_json = serde_json::to_string(spec.as_ref())
                    .map_err(|err| format!("failed to serialize ComputeStreamSpec: {err}"))?;
                (Vec::new(), None, Some(stream_json), None)
            }
            CoreBody::GitPackStream(spec) => {
                let stream_json = serde_json::to_string(spec.as_ref())
                    .map_err(|err| format!("failed to serialize GitPackStreamSpec: {err}"))?;
                (Vec::new(), None, None, Some(stream_json))
            }
        };

        Ok(WasmHttpOutcome {
            status: resp.status.as_u16(),
            headers_json,
            body,
            r2_stream_json,
            compute_stream_json,
            git_pack_stream_json,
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
}

#[cfg(target_arch = "wasm32")]
#[allow(clippy::needless_pass_by_value)]
mod wasm_exports {
    use std::sync::Arc;

    use prusik_ports::OffloadedReceivePackResult;
    use prusik_sqlite::firehose::ReplayPlan;
    use prusik_types::RepoDid;
    use wasm_bindgen::JsValue;
    use wasm_bindgen::prelude::wasm_bindgen;

    use crate::bridge::{HostBridge, JsHostBridge};
    use crate::core_runtime::{
        WasmHttpOutcome, build_service, core_response_to_outcome, handle_http_bridge,
        parse_core_request, run_lfs_gc_bridge, run_unverified_lfs_sweep_bridge, sign_knot_jwt,
    };
    use crate::do_bridge::{
        JsSqlHost, firehose_bounds_bridge, firehose_deliver_bridge, firehose_plan_replay_bridge,
        firehose_replay_batch_bridge, firehose_rpc_bridge, js_f64_to_i64, js_f64_to_u64,
        migrate_firehose_bridge, migrate_registry_bridge, migrate_repo_bridge, registry_rpc_bridge,
        repo_alarm_rpc_bridge, repo_clear_staged_bridge, repo_preflight_push_bridge,
        repo_rpc_bridge, safe_i64_to_f64, safe_u64_to_f64,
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
        if let Some(stream_json) = outcome.git_pack_stream_json {
            js_sys::Reflect::set(
                &obj,
                &JsValue::from_str("gitPackStreamJson"),
                &JsValue::from_str(&stream_json),
            )?;
        }

        Ok(obj.into())
    }

    /// Handles any inbound Tangled 1.0 HTTP request (XRPC, Git Smart HTTP, Git
    /// LFS, ATProto PDS) against a JS `HostBridge`.
    ///
    /// Resolves to `{ status: number, headersJson: string, body: Uint8Array,
    /// r2StreamJson?: string, computeStreamJson?: string,
    /// gitPackStreamJson?: string }`.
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
    /// and stages it to R2 at `staging/snapshots/<repo_did>/<tid>.ndjson.gz`.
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

    /// Validates and parses an optional `?cursor=` query parameter for
    /// `com.atproto.sync.subscribeRepos`.
    #[wasm_bindgen]
    pub fn parse_firehose_cursor(raw: Option<String>) -> Result<Option<i64>, JsValue> {
        prusik_core::store::firehose::parse_firehose_cursor(raw.as_deref())
            .map_err(|err| to_js_error(err.message()))
    }

    fn js_sql_host(sql_host: JsValue) -> Result<JsSqlHost, JsValue> {
        JsSqlHost::new(sql_host).map_err(|err| to_js_error(&err))
    }

    /// Runs `RepoDO` schema migrations (`sql/repo/`) and initializes/clears
    /// transient staged pack index tables.
    #[wasm_bindgen]
    pub fn do_migrate_repo(sql_host: JsValue, now_secs: f64) -> Result<(), JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;

        migrate_repo_bridge(&host, now).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Runs `RegistryDO` schema migrations (`sql/registry/`).
    #[wasm_bindgen]
    pub fn do_migrate_registry(sql_host: JsValue, now_secs: f64) -> Result<(), JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;

        migrate_registry_bridge(&host, now).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Runs `FirehoseDO` schema migrations (`sql/firehose/`).
    #[wasm_bindgen]
    pub fn do_migrate_firehose(sql_host: JsValue, now_secs: f64) -> Result<(), JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;

        migrate_firehose_bridge(&host, now).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Dispatches a `RepoDO` JSON RPC method against a Durable Object
    /// `SqlHost`.
    ///
    /// Returns `{ envelopeJson: string, scheduleNextAlarm: boolean,
    /// clearAlarms: boolean, scheduleUnreferencedLfsDelaySecs?: number,
    /// scheduleUnverifiedLfs: boolean, failedImportJson?: string }`.
    #[wasm_bindgen]
    pub fn do_repo_rpc(
        sql_host: JsValue,
        method: String,
        payload_json: String,
        now_secs: f64,
        now_micros: f64,
        stage_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let host = js_sql_host(sql_host)?;
        let now_s = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;
        let now_us = js_f64_to_u64(now_micros, "now_micros").map_err(|err| to_js_error(&err))?;

        let outcome = repo_rpc_bridge(
            &host,
            &method,
            &payload_json,
            now_s,
            now_us,
            stage_id.as_deref(),
        );

        let obj = js_sys::Object::new();
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("envelopeJson"),
            &JsValue::from_str(&outcome.envelope_json),
        )?;
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("scheduleNextAlarm"),
            &JsValue::from_bool(outcome.alarm_hints.schedule_next_alarm),
        )?;
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("clearAlarms"),
            &JsValue::from_bool(outcome.alarm_hints.clear_alarms),
        )?;
        if let Some(delay_secs) = outcome.alarm_hints.schedule_unreferenced_lfs_delay_secs {
            let delay_f64 = safe_u64_to_f64(delay_secs, "scheduleUnreferencedLfsDelaySecs")
                .map_err(|err| to_js_error(&err))?;
            js_sys::Reflect::set(
                &obj,
                &JsValue::from_str("scheduleUnreferencedLfsDelaySecs"),
                &JsValue::from_f64(delay_f64),
            )?;
        }
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("scheduleUnverifiedLfs"),
            &JsValue::from_bool(outcome.alarm_hints.schedule_unverified_lfs),
        )?;
        if let Some(failed_import) = outcome.failed_import {
            let failed_json = serde_json::to_string(&failed_import)
                .map_err(|err| to_js_error(&format!("failed to serialize failedImport: {err}")))?;
            js_sys::Reflect::set(
                &obj,
                &JsValue::from_str("failedImportJson"),
                &JsValue::from_str(&failed_json),
            )?;
        }

        Ok(obj.into())
    }

    /// Validates a staged `commitPush` payload before streaming its out-of-band
    /// pack index from R2, returning an `RpcEnvelope` JSON string
    /// (`{"ok":"<pack_id>"}` or `{"err":...}`).
    #[wasm_bindgen]
    pub fn do_repo_preflight_push(
        sql_host: JsValue,
        payload_json: String,
    ) -> Result<String, JsValue> {
        let host = js_sql_host(sql_host)?;

        Ok(repo_preflight_push_bridge(&host, &payload_json))
    }

    /// Deletes all staged pack index rows belonging to `stage_id`.
    #[wasm_bindgen]
    pub fn do_repo_clear_staged(sql_host: JsValue, stage_id: String) -> Result<(), JsValue> {
        let host = js_sql_host(sql_host)?;

        repo_clear_staged_bridge(&host, &stage_id).map_err(|err| to_js_error(&err.to_string()))
    }

    /// Dispatches a `RepoDO` alarm/maintenance SQL RPC method and returns an
    /// `RpcEnvelope` JSON string.
    #[wasm_bindgen]
    pub fn do_repo_alarm_rpc(
        sql_host: JsValue,
        method: String,
        payload_json: String,
        now_secs: f64,
    ) -> Result<String, JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;

        Ok(repo_alarm_rpc_bridge(&host, &method, &payload_json, now))
    }

    /// Dispatches a `RegistryDO` JSON RPC method and returns an `RpcEnvelope`
    /// JSON string.
    #[wasm_bindgen]
    pub fn do_registry_rpc(
        sql_host: JsValue,
        method: String,
        payload_json: String,
        now_secs: f64,
        now_micros: f64,
    ) -> Result<String, JsValue> {
        let host = js_sql_host(sql_host)?;
        let now_s = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;
        let now_us = js_f64_to_u64(now_micros, "now_micros").map_err(|err| to_js_error(&err))?;

        Ok(registry_rpc_bridge(
            &host,
            &method,
            &payload_json,
            now_s,
            now_us,
        ))
    }

    /// Idempotently sequences, stamps, stores, and retains a public firehose
    /// frame, returning `{ seq: number, isNew: boolean, frameBytes: Uint8Array
    /// }`.
    #[wasm_bindgen]
    pub fn do_firehose_deliver(
        sql_host: JsValue,
        repo_did: String,
        rev: String,
        frame_bytes: Vec<u8>,
        now_secs: f64,
    ) -> Result<JsValue, JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;
        let delivered = firehose_deliver_bridge(&host, &repo_did, &rev, &frame_bytes, now)
            .map_err(|err| to_js_error(&err.to_string()))?;

        let seq_f64 = safe_i64_to_f64(delivered.seq, "seq").map_err(|err| to_js_error(&err))?;
        let obj = js_sys::Object::new();
        js_sys::Reflect::set(&obj, &JsValue::from_str("seq"), &JsValue::from_f64(seq_f64))?;
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("isNew"),
            &JsValue::from_bool(delivered.is_new),
        )?;
        let bytes = js_sys::Uint8Array::from(delivered.frame_bytes.as_ref());
        js_sys::Reflect::set(&obj, &JsValue::from_str("frameBytes"), &bytes.into())?;

        Ok(obj.into())
    }

    /// Dispatches a `FirehoseDO` JSON RPC method and returns
    /// `{ envelopeJson: string, broadcastSeq?: number, broadcastFrame?:
    /// Uint8Array }`.
    #[wasm_bindgen]
    pub fn do_firehose_rpc(
        sql_host: JsValue,
        method: String,
        payload_json: String,
        now_secs: f64,
    ) -> Result<JsValue, JsValue> {
        let host = js_sql_host(sql_host)?;
        let now = js_f64_to_i64(now_secs, "now_secs").map_err(|err| to_js_error(&err))?;
        let outcome = firehose_rpc_bridge(&host, &method, &payload_json, now);

        let obj = js_sys::Object::new();
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("envelopeJson"),
            &JsValue::from_str(&outcome.envelope_json),
        )?;
        if let Some(delivered) = outcome.broadcast {
            let seq_f64 =
                safe_i64_to_f64(delivered.seq, "broadcastSeq").map_err(|err| to_js_error(&err))?;
            js_sys::Reflect::set(
                &obj,
                &JsValue::from_str("broadcastSeq"),
                &JsValue::from_f64(seq_f64),
            )?;
            let frame = js_sys::Uint8Array::from(delivered.frame_bytes.as_ref());
            js_sys::Reflect::set(&obj, &JsValue::from_str("broadcastFrame"), &frame.into())?;
        }

        Ok(obj.into())
    }

    /// Plans a bounded synchronous replay window for a
    /// `com.atproto.sync.subscribeRepos` subscriber.
    ///
    /// Returns `{ kind: "live" | "future_cursor" | "replay", latestSeq?:
    /// number, infoFrame?: Uint8Array, errorFrame?: Uint8Array, afterSeq?:
    /// number, truncated?: boolean }`.
    #[wasm_bindgen]
    pub fn do_firehose_plan_replay(
        sql_host: JsValue,
        cursor: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        let host = js_sql_host(sql_host)?;
        let parsed_cursor = match cursor {
            Some(c) => Some(js_f64_to_i64(c, "cursor").map_err(|err| to_js_error(&err))?),
            None => None,
        };
        let plan = firehose_plan_replay_bridge(&host, parsed_cursor)
            .map_err(|err| to_js_error(&err.to_string()))?;

        let obj = js_sys::Object::new();
        match plan {
            ReplayPlan::Live { latest_seq } => {
                let latest_f64 =
                    safe_i64_to_f64(latest_seq, "latestSeq").map_err(|err| to_js_error(&err))?;
                js_sys::Reflect::set(&obj, &JsValue::from_str("kind"), &JsValue::from_str("live"))?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("latestSeq"),
                    &JsValue::from_f64(latest_f64),
                )?;
            }
            ReplayPlan::FutureCursor {
                latest_seq,
                error_frame,
            } => {
                let latest_f64 =
                    safe_i64_to_f64(latest_seq, "latestSeq").map_err(|err| to_js_error(&err))?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("kind"),
                    &JsValue::from_str("future_cursor"),
                )?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("latestSeq"),
                    &JsValue::from_f64(latest_f64),
                )?;
                let err_arr = js_sys::Uint8Array::from(error_frame.as_ref());
                js_sys::Reflect::set(&obj, &JsValue::from_str("errorFrame"), &err_arr.into())?;
            }
            ReplayPlan::Replay {
                after_seq,
                info_frame,
                truncated,
            } => {
                let after_f64 =
                    safe_i64_to_f64(after_seq, "afterSeq").map_err(|err| to_js_error(&err))?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("kind"),
                    &JsValue::from_str("replay"),
                )?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("afterSeq"),
                    &JsValue::from_f64(after_f64),
                )?;
                js_sys::Reflect::set(
                    &obj,
                    &JsValue::from_str("truncated"),
                    &JsValue::from_bool(truncated),
                )?;
                if let Some(info) = info_frame {
                    let info_arr = js_sys::Uint8Array::from(info.as_ref());
                    js_sys::Reflect::set(&obj, &JsValue::from_str("infoFrame"), &info_arr.into())?;
                }
            }
        }

        Ok(obj.into())
    }

    /// Loads up to `limit` retained firehose frames strictly after `after_seq`,
    /// returning a JS Array of `{ seq: number, frameBytes: Uint8Array }`.
    #[wasm_bindgen]
    pub fn do_firehose_replay_batch(
        sql_host: JsValue,
        after_seq: f64,
        limit: u32,
    ) -> Result<JsValue, JsValue> {
        let host = js_sql_host(sql_host)?;
        let after = js_f64_to_i64(after_seq, "after_seq").map_err(|err| to_js_error(&err))?;
        let frames = firehose_replay_batch_bridge(&host, after, limit)
            .map_err(|err| to_js_error(&err.to_string()))?;

        let arr = js_sys::Array::new_with_length(frames.len() as u32);
        for (idx, frame) in frames.into_iter().enumerate() {
            let seq_f64 = safe_i64_to_f64(frame.seq, "seq").map_err(|err| to_js_error(&err))?;
            let item = js_sys::Object::new();
            js_sys::Reflect::set(
                &item,
                &JsValue::from_str("seq"),
                &JsValue::from_f64(seq_f64),
            )?;
            let bytes = js_sys::Uint8Array::from(frame.bytes.as_ref());
            js_sys::Reflect::set(&item, &JsValue::from_str("frameBytes"), &bytes.into())?;
            arr.set(idx as u32, item.into());
        }

        Ok(arr.into())
    }

    /// Returns JSON `{"oldest_seq":...,"latest_seq":...}` for the public
    /// firehose log.
    #[wasm_bindgen]
    pub fn do_firehose_bounds(sql_host: JsValue) -> Result<String, JsValue> {
        let host = js_sql_host(sql_host)?;
        let b = firehose_bounds_bridge(&host).map_err(|err| to_js_error(&err.to_string()))?;

        serde_json::to_string(&b)
            .map_err(|err| to_js_error(&format!("failed to serialize FirehoseBounds: {err}")))
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_exports::*;

#[cfg(test)]
mod tests;
