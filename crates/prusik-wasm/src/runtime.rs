//! Isolate-cached `KnotService` construction and request/header helpers for
//! `wasm32` Worker exports.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use prusik_atproto::{IdentityCache, K256Signer};
use prusik_core::{CoreRequest, KnotConfig, KnotPorts, KnotService, KnotSettings, RuntimeProfile};
use prusik_ports::{
    COMPUTE_HEADER_OBJECT_FORMAT, COMPUTE_HEADER_REPO_DID, COMPUTE_HEADER_SNAPSHOT_KEY, Clock,
    ComputeOffload, Entropy, FirehoseHub, HttpClient, NotifyRetryQueue, ObjectStore, RegistryStore,
    RepoMetaStore, Signer,
};
use prusik_sqlite::{RegistryStoreClient, RepoStoreClient};
use prusik_types::{ObjectFormat, RepoDid};
use wasm_bindgen::JsValue;

use crate::bridge::{JsHostBridge, PlatformRuntime};
use crate::dto::WasmHttpRequest;

const MAX_ISOLATE_CACHES: usize = 16;

pub fn build_compute_git_headers(
    content_type: &str,
    repo_did: &RepoDid,
    object_format: ObjectFormat,
    snapshot_key: &str,
) -> Vec<(String, String)> {
    vec![
        ("content-type".to_owned(), content_type.to_owned()),
        (
            COMPUTE_HEADER_REPO_DID.to_owned(),
            repo_did.as_str().to_owned(),
        ),
        (
            COMPUTE_HEADER_OBJECT_FORMAT.to_owned(),
            object_format.as_str().to_owned(),
        ),
        (
            COMPUTE_HEADER_SNAPSHOT_KEY.to_owned(),
            snapshot_key.to_owned(),
        ),
    ]
}

pub fn parse_signing_key(signing_key_hex: &str) -> Result<K256Signer, String> {
    K256Signer::from_hex(signing_key_hex).map_err(|err| format!("invalid signing_key_hex: {err}"))
}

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
            Arc::new(PlatformRuntime),
        ));
        caches.insert(plc_url.as_str().to_owned(), Arc::clone(&cache));

        cache
    })
}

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

        let settings = KnotSettings::from_json_for_profile(config_json, RuntimeProfile::Wasm)
            .map_err(|err| format!("invalid config_json: {err}"))?;
        let cfg = KnotConfig::from_settings(settings)?;
        let signer = Arc::new(parse_signing_key(signing_key_hex)?) as Arc<dyn Signer>;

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
    bridge: JsValue,
) -> Result<KnotService, String> {
    let (mut knot_cfg, signer) = isolate_config_and_signer(config_json, signing_key_hex)?;
    let host = JsHostBridge::new(bridge)?;
    let has_compute = host.has_compute_rpc();
    let has_notify = host.has_notify_retry();

    #[allow(clippy::arc_with_non_send_sync)]
    let (ports, knot_ports) = {
        let ports = Arc::new(host);
        let runtime = Arc::new(PlatformRuntime);
        let knot_ports = KnotPorts {
            objects: Arc::clone(&ports) as Arc<dyn ObjectStore>,
            meta: Arc::new(RepoStoreClient::new(Arc::clone(&ports))) as Arc<dyn RepoMetaStore>,
            registry: Arc::new(RegistryStoreClient::new(Arc::clone(&ports)))
                as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&ports) as Arc<dyn FirehoseHub>,
            http: Arc::clone(&ports) as Arc<dyn HttpClient>,
            clock: Arc::clone(&runtime) as Arc<dyn Clock>,
            entropy: runtime as Arc<dyn Entropy>,
            signer,
        };

        (ports, knot_ports)
    };

    if has_compute {
        knot_cfg.compute_offload = Some(Arc::clone(&ports) as Arc<dyn ComputeOffload>);
    }
    if has_notify {
        knot_cfg.notify_retry = Some(ports as Arc<dyn NotifyRetryQueue>);
    }

    let plc_url = knot_cfg.plc_directory_url();
    let service = KnotService::new(knot_cfg, knot_ports)
        .map_err(|err| format!("failed to initialize KnotService: {err}"))?;

    Ok(service.with_identity_cache(isolate_identity_cache(&plc_url)))
}
