//! Portable service/cache orchestration and HTTP/maintenance entrypoints shared
//! between `wasm32` exports and native unit tests.

#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;
use std::collections::BTreeMap;
#[cfg(target_arch = "wasm32")]
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(target_arch = "wasm32")]
use prusik_atproto::IdentityCache;
use prusik_atproto::K256Signer;
use prusik_core::transport::transfer::UPLOAD_PACK_REQUEST_MIME;
#[cfg(target_arch = "wasm32")]
use prusik_core::transport::transfer::{RECEIVE_PACK_REQUEST_MIME, StreamingReceivePackPlan};
use prusik_core::{
    ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, GitPackStreamSpec, KnotConfig,
    KnotPorts, KnotService, KnotSettings, MaintenanceTickOutcome, RuntimeProfile,
};
#[cfg(target_arch = "wasm32")]
use prusik_ports::COMPUTE_ENDPOINT_RECEIVE_PACK;
use prusik_ports::{
    COMPUTE_ENDPOINT_ARCHIVE, COMPUTE_ENDPOINT_UPLOAD_PACK, COMPUTE_HEADER_OBJECT_FORMAT,
    COMPUTE_HEADER_REPO_DID, COMPUTE_HEADER_SNAPSHOT_KEY, Clock, ComputeOffload, Entropy,
    FirehoseHub, HttpClient, NotifyRetryQueue, ObjectStore, RegistryStore, RepoMetaStore, Signer,
};
use prusik_sqlite::{RegistryStoreClient, RepoStoreClient};
use prusik_types::{KnotId, ObjectFormat, RepoDid};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, PlatformRuntime};
use crate::dto::{WasmHttpRequest, header_map_to_pairs};

#[cfg(target_arch = "wasm32")]
const MAX_ISOLATE_CACHES: usize = 16;

/// Ready-to-dispatch HTTP POST descriptor for stateless `/_internal/compute/*`
/// requests so the JS Worker shell needs zero endpoint or header hardcoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmComputePost {
    pub endpoint: &'static str,
    pub repo_did: String,
    pub snapshot_key: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Typed mutually-exclusive response payload returned from `prusik-core`
/// before JS marshalling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmBody {
    Bytes(Vec<u8>),
    ObjectRange {
        key: String,
        offset: Option<u64>,
        length: Option<u64>,
    },
    ComputeStream(WasmComputePost),
    GitPackStream(Box<GitPackStreamSpec>),
}

fn build_compute_git_headers(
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

#[cfg(target_arch = "wasm32")]
pub fn receive_pack_plan_to_post(plan: &StreamingReceivePackPlan) -> WasmComputePost {
    WasmComputePost {
        endpoint: COMPUTE_ENDPOINT_RECEIVE_PACK,
        repo_did: plan.repo_did.as_str().to_owned(),
        snapshot_key: plan.snapshot_key.clone(),
        headers: build_compute_git_headers(
            RECEIVE_PACK_REQUEST_MIME,
            &plan.repo_did,
            plan.object_format,
            &plan.snapshot_key,
        ),
        body: Vec::new(),
    }
}

/// Result produced by HTTP handlers before JS object marshalling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmHttpOutcome {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: WasmBody,
}

pub fn parse_signing_key(signing_key_hex: &str) -> Result<K256Signer, String> {
    K256Signer::from_hex(signing_key_hex).map_err(|err| format!("invalid signing_key_hex: {err}"))
}

/// Parses a JSON object of `PRUSIK_*` environment variables into canonical
/// [`KnotSettings`] JSON and its resolved `compute_offload_threshold_bytes`
/// for [`RuntimeProfile::Wasm`].
pub fn parse_knot_settings_env_json(env_json: &str) -> Result<(String, u64), String> {
    let env_map: BTreeMap<String, String> =
        serde_json::from_str(env_json).map_err(|err| format!("invalid env_json: {err}"))?;
    let settings = KnotSettings::from_env_map(&env_map, RuntimeProfile::Wasm)?;
    let threshold = settings.compute_offload_threshold_bytes;
    let json = serde_json::to_string(&settings)
        .map_err(|err| format!("failed to serialize KnotSettings: {err}"))?;

    Ok((json, threshold))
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

/// Returns a warm isolate-level [`IdentityCache`] keyed by PLC directory URL
/// so DID documents and handles survive across HTTP requests in Cloudflare
/// Workers without retaining any per-request JS bridge object.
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
            Arc::new(PlatformRuntime),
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

    let has_compute = bridge.has_compute_rpc();
    let has_notify = bridge.has_notify_retry();
    #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
    let (ports, knot_ports) = {
        let ports = Arc::new(BridgePorts::new(bridge));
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

    #[cfg(target_arch = "wasm32")]
    let plc_url = knot_cfg.plc_directory_url();

    let service = KnotService::new(knot_cfg, knot_ports)
        .map_err(|err| format!("failed to initialize KnotService: {err}"))?;

    #[cfg(target_arch = "wasm32")]
    let service = service.with_identity_cache(isolate_identity_cache(&plc_url));

    Ok(service)
}

pub fn core_response_to_outcome(resp: CoreResponse) -> Result<WasmHttpOutcome, String> {
    let headers = header_map_to_pairs(&resp.headers);
    let body = match resp.body {
        CoreBody::Bytes(bytes) => WasmBody::Bytes(bytes.to_vec()),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => WasmBody::ObjectRange {
            key,
            offset,
            length,
        },
        CoreBody::ComputeStream(spec) => {
            let post = match *spec {
                ComputeStreamSpec::UploadPack {
                    repo_did,
                    object_format,
                    snapshot_key,
                    request_body,
                } => {
                    let headers = build_compute_git_headers(
                        UPLOAD_PACK_REQUEST_MIME,
                        &repo_did,
                        object_format,
                        &snapshot_key,
                    );
                    WasmComputePost {
                        endpoint: COMPUTE_ENDPOINT_UPLOAD_PACK,
                        repo_did: repo_did.as_str().to_owned(),
                        snapshot_key,
                        headers,
                        body: request_body.to_vec(),
                    }
                }
                ComputeStreamSpec::Archive(req) => {
                    let body = serde_json::to_vec(&req).map_err(|err| {
                        format!("failed to serialize ArchiveComputeRequest: {err}")
                    })?;
                    WasmComputePost {
                        endpoint: COMPUTE_ENDPOINT_ARCHIVE,
                        repo_did: req.repo_did.as_str().to_owned(),
                        snapshot_key: req.snapshot_key,
                        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                        body,
                    }
                }
            };
            WasmBody::ComputeStream(post)
        }
        CoreBody::GitPackStream(spec) => WasmBody::GitPackStream(spec),
    };

    Ok(WasmHttpOutcome {
        status: resp.status.as_u16(),
        headers,
        body,
    })
}

pub async fn run_repo_maintenance_tick_bridge(
    repo_did: &str,
    config_json: &str,
    signing_key_hex: &str,
    bridge: Arc<dyn HostBridge>,
) -> Result<MaintenanceTickOutcome, String> {
    let did = RepoDid::new(repo_did).map_err(|err| format!("invalid repo_did: {err}"))?;
    let service = build_service(config_json, signing_key_hex, bridge)?;

    prusik_core::run_repo_maintenance_tick(&service, &did)
        .await
        .map_err(|err| err.to_string())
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
        &PlatformRuntime,
        &PlatformRuntime,
        audience,
        lxm,
    )
    .map_err(|err| err.to_string())
}
