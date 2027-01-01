use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use prusik_ports::{HttpClient, HttpRequest, Signer};
use prusik_types::{AccountDid, RepoDid};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::AtprotoError;
use crate::keys::{did_key_secp256k1, multikey_secp256k1};
use crate::resolve::document_url;

pub const DEFAULT_PLC_DIRECTORY: &str = "https://plc.directory";
pub const ATPROTO_METHOD: &str = "atproto";
pub const KNOT_HOME_SERVICE: &str = "tangled_knot";
pub const KNOT_HOME_TYPE: &str = "TangledKnot";
pub const TANGLED_INDEXER_SERVICE: &str = "tangled_indexer";
pub const TANGLED_INDEXER_TYPE: &str = "TangledIndexer";
pub const TANGLED_SPINDLE_SERVICE: &str = "tangled_spindle";
pub const TANGLED_SPINDLE_TYPE: &str = "TangledSpindle";
pub const ATPROTO_PDS_SERVICE: &str = "atproto_pds";
pub const PDS_SERVICE_TYPE: &str = "AtprotoPersonalDataServer";

const PLC_OP_TYPE: &str = "plc_operation";
const DID_PLC_PREFIX: &str = "did:plc:";
const DID_SUFFIX_LEN: usize = 24;
const PLC_MAX_OPERATION_BYTES: usize = 7500;

#[derive(Serialize)]
struct PlcService {
    r#type: &'static str,
    endpoint: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlcOperation {
    #[serde(rename = "type")]
    op_type: &'static str,
    rotation_keys: Vec<String>,
    verification_methods: BTreeMap<&'static str, String>,
    also_known_as: Vec<String>,
    services: BTreeMap<&'static str, PlcService>,
    prev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

/// Signed PLC genesis operation paired with its deterministically derived
/// `did:plc:...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRepoDid {
    pub did: RepoDid,
    pub operation: Value,
}

/// Builds and signs a Tangled 1.0 PLC genesis operation and derives its
/// `did:plc:<24>`.
pub fn prepare_repo_did(
    signer: &dyn Signer,
    knot_service_url: &Url,
    mint_nonce: &[u8; 16],
) -> Result<PreparedRepoDid, AtprotoError> {
    let tag = base32::RFC4648_LOWER_NOPAD.encode(mint_nonce);
    let base = knot_service_url.as_str().trim_end_matches('/');
    let knot_key = did_key_secp256k1(&signer.public_key_compressed());

    let mut op = PlcOperation {
        op_type: PLC_OP_TYPE,
        rotation_keys: vec![knot_key.clone()],
        verification_methods: BTreeMap::from([(ATPROTO_METHOD, knot_key)]),
        also_known_as: Vec::new(),
        services: BTreeMap::from([
            (
                KNOT_HOME_SERVICE,
                PlcService {
                    r#type: KNOT_HOME_TYPE,
                    endpoint: format!("{base}/repo/{tag}"),
                },
            ),
            (
                ATPROTO_PDS_SERVICE,
                PlcService {
                    r#type: PDS_SERVICE_TYPE,
                    endpoint: base.to_owned(),
                },
            ),
        ]),
        prev: None,
        sig: None,
    };

    let unsigned =
        serde_ipld_dagcbor::to_vec(&op).map_err(|e| AtprotoError::Internal(e.to_string()))?;
    let sig = signer.sign_secp256k1(&unsigned)?;
    op.sig = Some(URL_SAFE_NO_PAD.encode(sig));

    let signed =
        serde_ipld_dagcbor::to_vec(&op).map_err(|e| AtprotoError::Internal(e.to_string()))?;
    if signed.len() > PLC_MAX_OPERATION_BYTES {
        return Err(AtprotoError::Internal(format!(
            "encoded PLC operation is {} bytes, exceeding {PLC_MAX_OPERATION_BYTES}-byte limit",
            signed.len()
        )));
    }

    let did = derive_did_plc(&signed)?;
    let operation = serde_json::to_value(op).map_err(|e| AtprotoError::Internal(e.to_string()))?;

    Ok(PreparedRepoDid { did, operation })
}

fn derive_did_plc(signed_cbor: &[u8]) -> Result<RepoDid, AtprotoError> {
    let digest = Sha256::digest(signed_cbor);
    let encoded = base32::RFC4648_LOWER_NOPAD.encode(&digest);
    let suffix: String = encoded.chars().take(DID_SUFFIX_LEN).collect();

    Ok(RepoDid::new(format!("{DID_PLC_PREFIX}{suffix}"))?)
}

/// Submits a signed PLC operation to the configured PLC directory (`POST
/// {plc}/{did}`).
pub async fn submit_plc_operation(
    http: &dyn HttpClient,
    plc_directory: &Url,
    did: &RepoDid,
    operation: &Value,
) -> Result<(), AtprotoError> {
    let url = document_url(&AccountDid::from(did), plc_directory)?;
    let body = serde_json::to_vec(operation).map_err(|e| AtprotoError::Internal(e.to_string()))?;
    let mut req = HttpRequest::post(url, Bytes::from(body));
    req.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let resp = http.execute(req).await?;

    if resp.status.is_success() {
        Ok(())
    } else {
        Err(AtprotoError::UpstreamStatus {
            context: format!("PLC submission for {did}"),
            status: resp.status.as_u16(),
        })
    }
}

/// Builds a Tangled 1.0 W3C DID document for any DID (`KnotId` or `RepoDid`)
/// hosted on `service_url`.
pub fn did_document(did: &str, public_key_compressed: &[u8; 33], service_url: &Url) -> Value {
    let base = service_url.as_str().trim_end_matches('/');

    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
            "https://w3id.org/security/suites/secp256k1-2019/v1"
        ],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#{ATPROTO_METHOD}"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey_secp256k1(public_key_compressed)
        }],
        "service": [{
            "id": format!("#{KNOT_HOME_SERVICE}"),
            "type": KNOT_HOME_TYPE,
            "serviceEndpoint": base
        }, {
            "id": format!("#{ATPROTO_PDS_SERVICE}"),
            "type": PDS_SERVICE_TYPE,
            "serviceEndpoint": base
        }]
    })
}

#[cfg(test)]
mod tests {
    use prusik_testutil::{MockHttpClient, ok_bytes_response, status_response};

    use super::*;
    use crate::keys::{K256Signer, verify_secp256k1};

    #[test]
    fn plc_genesis_did_document_and_submission() {
        let signer = K256Signer::from_slice(&[5u8; 32]).unwrap();
        let url = Url::parse("https://knot.oyster.cafe/").unwrap();
        let prepared = prepare_repo_did(&signer, &url, &[0x42u8; 16]).unwrap();
        assert_eq!(
            prepared,
            prepare_repo_did(
                &signer,
                &Url::parse("https://knot.oyster.cafe").unwrap(),
                &[0x42u8; 16]
            )
            .unwrap()
        );

        let suffix = prepared.did.as_str().strip_prefix("did:plc:").unwrap();
        assert_eq!(suffix.len(), 24);
        assert!(
            suffix
                .chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
        );
        assert_ne!(
            prepared.did,
            prepare_repo_did(&signer, &url, &[0x43u8; 16]).unwrap().did
        );

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(prepared.operation["sig"].as_str().unwrap())
            .unwrap();
        let mut unsigned = prepared.operation.clone();
        unsigned.as_object_mut().unwrap().remove("sig");
        verify_secp256k1(
            &signer.public_key_compressed(),
            &serde_ipld_dagcbor::to_vec(&unsigned).unwrap(),
            &sig_bytes,
        )
        .unwrap();
        assert_eq!(prepared.operation["type"], "plc_operation");
        assert_eq!(prepared.operation["prev"], Value::Null);
        assert_eq!(
            prepared.operation["services"]["atproto_pds"]["endpoint"],
            "https://knot.oyster.cafe"
        );

        let doc = did_document(
            "did:web:knot.example.com",
            &signer.public_key_compressed(),
            &Url::parse("https://knot.example.com/").unwrap(),
        );
        assert_eq!(doc["id"], "did:web:knot.example.com");
        assert_eq!(
            doc["verificationMethod"][0]["publicKeyMultibase"],
            signer.multikey()
        );
        assert_eq!(
            doc["service"],
            json!([
                { "id": "#tangled_knot", "type": "TangledKnot", "serviceEndpoint": "https://knot.example.com" },
                { "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://knot.example.com" }
            ])
        );

        let plc = Url::parse("https://plc.directory").unwrap();
        let http = MockHttpClient::with_handler(|_| Ok(ok_bytes_response(&[][..])));
        futures::executor::block_on(submit_plc_operation(
            &http,
            &plc,
            &prepared.did,
            &prepared.operation,
        ))
        .unwrap();
        let req = &http.recorded_requests()[0];
        assert_eq!(
            (&req.method, req.url.as_str()),
            (
                &http::Method::POST,
                format!("https://plc.directory/{}", prepared.did).as_str()
            )
        );
        assert_eq!(
            serde_json::from_slice::<Value>(req.body.as_deref().unwrap()).unwrap(),
            prepared.operation
        );

        for (status, transient) in [
            (http::StatusCode::SERVICE_UNAVAILABLE, true),
            (http::StatusCode::BAD_REQUEST, false),
        ] {
            let m = MockHttpClient::with_handler(move |_| Ok(status_response(status)));
            let err = futures::executor::block_on(submit_plc_operation(
                &m,
                &plc,
                &prepared.did,
                &prepared.operation,
            ))
            .unwrap_err();
            assert_eq!(err.is_transient(), transient);
        }
    }
}
