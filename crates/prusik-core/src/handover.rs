//! Tangled 1.0 repository handover & foster shadow endpoints
//! (`org.tangled.temp.server.*`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{StatusCode, header};
use prusik_atproto::{KeyCodec, multikey_secp256k1, verify_secp256k1};
use prusik_atrepo::{Ipld, decode_car, encode as encode_cbor, json_to_ipld};
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HandoverRecord, HostedRepo, HttpClient, HttpRequest, ObjectStore,
    PortError, PutOptions, RecordCommitTx, RecordWrite, RecordWriteKind, RegistryStore,
    RepoMetaStore, Signer, StoredBlobMeta, SwapCondition,
};
use prusik_social::{
    ManifestMeta, ManifestRecord, RefsRecord, blob_object_key, git_refs_collection,
    manifest_collection, validate_upload_blob,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, HandoverPhase, KnotId, ObjectFormat, RecordBody,
    RecordCollection, RecordRkey, RepoDid, RepoName, RepoRkey, UnixSeconds, Visibility, WireError,
    lowercase_hex,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::governance::url_is_https_or_loopback;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

pub(crate) const HANDOVER_REPO_NSID: &str = "org.tangled.temp.server.handoverRepo";
pub(crate) const CANCEL_HANDOVER_NSID: &str = "org.tangled.temp.server.cancelHandover";
pub(crate) const REPAIR_HANDOVER_NSID: &str = "org.tangled.temp.server.repairHandover";
pub(crate) const ACK_HANDOVER_NSID: &str = "org.tangled.temp.server.ackHandover";
pub(crate) const SEED_REPO_NSID: &str = "org.tangled.temp.server.seedRepo";
pub(crate) const FOSTER_UPLOAD_BLOB_NSID: &str = "org.tangled.temp.server.uploadBlob";
pub(crate) const REMINT_SHADOW_NSID: &str = "org.tangled.temp.server.reMintShadow";

pub(crate) const HANDOVER_ACK_CONTEXT: &str = "org.tangled.temp.handover.ack.v1";
const MAX_SEED_RECORDS: usize = 200;

#[derive(Deserialize)]
struct HandoverInput {
    #[serde(rename = "repoDid")]
    repo_did: RepoDid,
    #[serde(rename = "fosterUrl")]
    foster_url: String,
}

#[derive(Deserialize)]
struct CancelHandoverInput {
    #[serde(rename = "repoDid")]
    repo_did: RepoDid,
}

#[derive(Deserialize)]
struct RepairHandoverInput {
    #[serde(default)]
    repo: Option<RepoDid>,
}

#[derive(Deserialize)]
struct AckHandoverInput {
    context: String,
    #[serde(rename = "repoDid")]
    repo_did: RepoDid,
    records: usize,
    #[serde(rename = "ackedAt")]
    acked_at: i64,
    signature: String,
    #[serde(default)]
    superseded: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct FosterDescribeOut {
    did: KnotId,
    #[serde(default)]
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct SeedRecordIn {
    collection: String,
    rkey: String,
    #[serde(alias = "value")]
    record: Value,
}

#[derive(Deserialize)]
struct SeedDeleteIn {
    collection: String,
    rkey: String,
}

#[derive(Deserialize)]
struct SeedRepoInput {
    #[serde(rename = "repoDid")]
    repo_did: RepoDid,
    manifest: Value,
    #[serde(default)]
    records: Vec<SeedRecordIn>,
    #[serde(default)]
    deletes: Vec<SeedDeleteIn>,
    #[serde(rename = "objectFormat", default)]
    object_format: Option<ObjectFormat>,
}

#[derive(Deserialize)]
struct ReMintShadowInput {
    #[serde(rename = "repoDid")]
    repo_did: RepoDid,
    #[serde(rename = "objectFormat", default)]
    _object_format: Option<ObjectFormat>,
}

/// Encodes the canonical DAG-CBOR signing payload for
/// `org.tangled.temp.server.ackHandover`.
pub(crate) fn encode_handover_ack_cbor(
    context: &str,
    repo_did: &RepoDid,
    records: usize,
    acked_at: i64,
    superseded: Option<&[String]>,
) -> CoreResult<Vec<u8>> {
    let mut map: BTreeMap<String, Ipld> = BTreeMap::new();
    map.insert("context".to_owned(), Ipld::String(context.to_owned()));
    map.insert(
        "repoDid".to_owned(),
        Ipld::String(repo_did.as_str().to_owned()),
    );
    map.insert("records".to_owned(), Ipld::Integer(records as i128));
    map.insert("ackedAt".to_owned(), Ipld::Integer(i128::from(acked_at)));
    if let Some(items) = superseded
        && !items.is_empty()
    {
        let list = items
            .iter()
            .map(|s| Ipld::String(s.clone()))
            .collect::<Vec<_>>();
        map.insert("superseded".to_owned(), Ipld::List(list));
    }
    encode_cbor(&Ipld::Map(map))
        .map_err(|e| CoreError::new(WireError::internal(format!("handover CBOR encode: {e}"))))
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    // -----------------------------------------------------------------------
    // Origin handover endpoints
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.temp.server.handoverRepo`
    pub(crate) async fn handle_handover_repo(&self, req: &CoreRequest) -> CoreResponse {
        match self.handover_repo_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn handover_repo_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, HANDOVER_REPO_NSID)
            .await?;

        let input: HandoverInput = parse_json_body(&req.body)?;
        let foster_url = Url::parse(&input.foster_url).map_err(|_| {
            CoreError::new(WireError::invalid_request("fosterUrl is not a valid URL"))
        })?;
        if !url_is_https_or_loopback(&foster_url) {
            return Err(CoreError::new(WireError::invalid_request(
                "fosterUrl must be https, or http on loopback",
            )));
        }
        let foster_base = foster_url.as_str().trim_end_matches('/').to_owned();

        let hosted = self
            .registry
            .get_repo(&input.repo_did)
            .await?
            .ok_or_else(|| {
                CoreError::new(WireError::repo_not_found(
                    "repository not found on this knot",
                ))
            })?;
        if hosted.visibility != Visibility::Public {
            return Err(CoreError::new(WireError::invalid_request(
                "only public repos can be handed over",
            )));
        }

        if let Some(existing) = self.meta.get_handover(&hosted.did).await? {
            if existing.phase == HandoverPhase::Completed {
                return Ok(CoreResponse::ok_json(&json!({
                    "repoDid": hosted.did.as_str(),
                    "state": "done",
                })));
            }
            if existing.phase.is_active() {
                return Err(CoreError::new(WireError::handover_conflict(
                    "a handover for this repo is already running on this knot",
                )));
            }
        }

        // Verify foster knot advertises `knot-foster`.
        let describe_url = Url::parse(&format!("{foster_base}/xrpc/org.tangled.knot.describeKnot"))
            .map_err(|_| CoreError::new(WireError::invalid_request("invalid foster URL")))?;
        let describe_resp = self
            .http
            .execute(HttpRequest::get(describe_url))
            .await
            .map_err(|e| CoreError::new(WireError::bad_gateway(e.to_string())))?;
        if !describe_resp.status.is_success() {
            return Err(CoreError::new(WireError::bad_gateway(format!(
                "foster describeKnot returned HTTP {}",
                describe_resp.status
            ))));
        }
        let foster_desc: FosterDescribeOut =
            serde_json::from_slice(&describe_resp.body).map_err(|e| {
                CoreError::new(WireError::bad_gateway(format!(
                    "malformed foster describeKnot response: {e}"
                )))
            })?;
        if !foster_desc.capabilities.iter().any(|c| c == "knot-foster") {
            return Err(CoreError::new(WireError::invalid_request(
                "target foster knot does not advertise knot-foster capability",
            )));
        }

        let now = self.now_unix_seconds();
        let token_hash = lowercase_hex(&Sha256::digest(
            format!("{}:{}:{}", hosted.did, foster_desc.did, now.get()).as_bytes(),
        ));
        let mut record = HandoverRecord {
            repo: hosted.did.clone(),
            target_knot: foster_desc.did,
            target_url: foster_base.clone(),
            phase: HandoverPhase::Pending,
            token_hash,
            updated_at: now,
        };
        self.meta.put_handover(&hosted.did, record.clone()).await?;

        // Drive handover transfer + signed ackHandover.
        let acked = self
            .drive_handover_transfer(&hosted, &foster_base, now)
            .await;
        match acked {
            Ok(()) => {
                record.phase = HandoverPhase::Completed;
                record.updated_at = self.now_unix_seconds();
                self.meta.put_handover(&hosted.did, record).await?;
                Ok(CoreResponse::ok_json(&json!({
                    "repoDid": hosted.did.as_str(),
                    "state": "done",
                })))
            }
            Err(_) => Ok(CoreResponse::ok_json(&json!({
                "repoDid": hosted.did.as_str(),
                "state": "running",
            }))),
        }
    }

    async fn drive_handover_transfer(
        &self,
        hosted: &HostedRepo,
        foster_base: &str,
        now: UnixSeconds,
    ) -> CoreResult<()> {
        // Attempt to pull foster's repository CAR if present (401/404 means
        // settled empty).
        let mut transferred_records = 0usize;
        if let Ok(car_url) = Url::parse(&format!(
            "{foster_base}/xrpc/com.atproto.sync.getRepo?did={}",
            hosted.did
        )) && let Ok(resp) = self.http.execute(HttpRequest::get(car_url)).await
            && resp.status.is_success()
            && let Ok(decoded) = decode_car(&resp.body)
        {
            // Count non-commit record blocks transferred (best-effort count).
            transferred_records = decoded.blocks.len().saturating_sub(1);
        }

        let cbor_bytes = encode_handover_ack_cbor(
            HANDOVER_ACK_CONTEXT,
            &hosted.did,
            transferred_records,
            now.get(),
            None,
        )?;
        let sig = self.signer.sign_secp256k1(&cbor_bytes)?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);

        let ack_url = Url::parse(&format!("{foster_base}/xrpc/{ACK_HANDOVER_NSID}"))
            .map_err(|_| CoreError::new(WireError::invalid_request("invalid foster ack URL")))?;
        let ack_body = serde_json::to_vec(&json!({
            "context": HANDOVER_ACK_CONTEXT,
            "repoDid": hosted.did.as_str(),
            "records": transferred_records,
            "ackedAt": now.get(),
            "signature": sig_b64,
        }))
        .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;

        let mut req = HttpRequest::post(ack_url, Bytes::from(ack_body));
        req.headers.insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        let resp = self
            .http
            .execute(req)
            .await
            .map_err(|e| CoreError::new(WireError::bad_gateway(e.to_string())))?;
        if !resp.status.is_success() {
            return Err(CoreError::new(WireError::bad_gateway(format!(
                "foster ackHandover returned HTTP {}",
                resp.status
            ))));
        }
        Ok(())
    }

    /// `POST /xrpc/org.tangled.temp.server.cancelHandover`
    pub(crate) async fn handle_cancel_handover(&self, req: &CoreRequest) -> CoreResponse {
        match self.cancel_handover_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn cancel_handover_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, CANCEL_HANDOVER_NSID)
            .await?;

        let input: CancelHandoverInput = parse_json_body(&req.body)?;
        let hosted = self
            .registry
            .get_repo(&input.repo_did)
            .await?
            .ok_or_else(|| {
                CoreError::new(WireError::repo_not_found(
                    "repository not found on this knot",
                ))
            })?;

        let Some(mut record) = self.meta.get_handover(&hosted.did).await? else {
            return Err(CoreError::new(WireError::not_found(
                "no handover job exists for this repository",
            )));
        };
        if record.phase == HandoverPhase::None {
            return Err(CoreError::new(WireError::not_found(
                "no handover job exists for this repository",
            )));
        }

        record.phase = HandoverPhase::Cancelled;
        record.updated_at = self.now_unix_seconds();
        self.meta.put_handover(&hosted.did, record).await?;

        Ok(CoreResponse::ok_json(&json!({
            "repoDid": hosted.did.as_str(),
        })))
    }

    /// `POST /xrpc/org.tangled.temp.server.repairHandover`
    pub(crate) async fn handle_repair_handover(&self, req: &CoreRequest) -> CoreResponse {
        match self.repair_handover_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn repair_handover_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, REPAIR_HANDOVER_NSID)
            .await?;

        let input: RepairHandoverInput = if req.body.is_empty() {
            RepairHandoverInput { repo: None }
        } else {
            parse_json_body(&req.body)?
        };

        let Some(repo_did) = input.repo else {
            // Sweep all pending handovers best-effort.
            let repos = self.list_all_hosted_repos().await?;
            let now = self.now_unix_seconds();
            for repo in repos {
                if let Ok(Some(mut rec)) = self.meta.get_handover(&repo.did).await
                    && rec.phase == HandoverPhase::Pending
                    && self
                        .drive_handover_transfer(&repo, &rec.target_url, now)
                        .await
                        .is_ok()
                {
                    rec.phase = HandoverPhase::Completed;
                    rec.updated_at = now;
                    let _ = self.meta.put_handover(&repo.did, rec).await;
                }
            }
            return Ok(CoreResponse::ok_json(&json!({ "sweeping": true })));
        };

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;
        let records = self.meta.all_records(&hosted.did).await?.len();
        if let Ok(Some(mut rec)) = self.meta.get_handover(&hosted.did).await
            && rec.phase == HandoverPhase::Pending
            && self
                .drive_handover_transfer(&hosted, &rec.target_url, self.now_unix_seconds())
                .await
                .is_ok()
        {
            rec.phase = HandoverPhase::Completed;
            rec.updated_at = self.now_unix_seconds();
            let _ = self.meta.put_handover(&hosted.did, rec).await;
        }
        Ok(CoreResponse::ok_json(&json!({
            "repo": hosted.did.as_str(),
            "records": records,
        })))
    }

    // -----------------------------------------------------------------------
    // Foster endpoints
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.temp.server.ackHandover`
    ///
    /// Unauthenticated: verifies the origin knot's `#atproto` secp256k1
    /// signature over the canonical DAG-CBOR encoding of
    /// `{ context, repoDid, records, ackedAt, superseded? }`.
    pub(crate) async fn handle_ack_handover(&self, req: &CoreRequest) -> CoreResponse {
        match self.ack_handover_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn ack_handover_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: AckHandoverInput = parse_json_body(&req.body)?;
        if input.context != HANDOVER_ACK_CONTEXT {
            return Err(CoreError::new(WireError::invalid_request(
                "unexpected handover ack context",
            )));
        }
        if input.acked_at < 0 {
            return Err(CoreError::new(WireError::invalid_request(
                "ackedAt must be non-negative",
            )));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&input.signature)
            .ok()
            .filter(|b| b.len() == 64)
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(
                    "signature must be 64-byte unpadded base64url secp256k1",
                ))
            })?;

        let hosted = self
            .registry
            .get_repo(&input.repo_did)
            .await?
            .ok_or_else(|| {
                CoreError::new(WireError::repo_not_found(
                    "repository not found on this knot",
                ))
            })?;

        let existing = self.meta.get_handover(&hosted.did).await?;
        if let Some(prev) = &existing
            && matches!(prev.phase, HandoverPhase::Acked | HandoverPhase::Completed)
            && prev.updated_at.get() >= input.acked_at
        {
            return Ok(CoreResponse::ok_json(&json!({})));
        }

        let cbor_bytes = encode_handover_ack_cbor(
            &input.context,
            &hosted.did,
            input.records,
            input.acked_at,
            input.superseded.as_deref(),
        )?;

        // Resolve origin signing key from the repo DID document (or its
        // `#tangled_knot` host DID).
        let origin_identity = self
            .identities
            .resolve(&self.http, &AccountDid::from(&hosted.did))
            .await
            .map_err(|_| {
                CoreError::new(WireError::forbidden(
                    "could not resolve origin knot signing key for handover ack",
                ))
            })?;

        let mut verified = origin_identity.signing_key.codec == KeyCodec::Secp256k1
            && verify_secp256k1(&origin_identity.signing_key.bytes, &cbor_bytes, &sig_bytes)
                .is_ok();

        let mut origin_knot = self.knot_id.clone();
        let mut origin_url = self.config.service_url.as_str().to_owned();
        if let Some(knot_ep) = origin_identity.knot_endpoint.as_ref() {
            origin_url = knot_ep.as_str().trim_end_matches('/').to_owned();
            if let Some(host) = knot_ep.host_str()
                && let Ok(kid) = KnotId::from_hostname(host)
            {
                origin_knot = kid.clone();
                if !verified
                    && let Ok(knot_id_doc) = self
                        .identities
                        .resolve(&self.http, &AccountDid::new(kid.as_str())?)
                        .await
                {
                    verified = knot_id_doc.signing_key.codec == KeyCodec::Secp256k1
                        && verify_secp256k1(
                            &knot_id_doc.signing_key.bytes,
                            &cbor_bytes,
                            &sig_bytes,
                        )
                        .is_ok();
                }
            }
        }

        if !verified {
            return Err(CoreError::new(WireError::forbidden(
                "invalid handover ack signature",
            )));
        }

        let token_hash = lowercase_hex(&Sha256::digest(&sig_bytes));
        self.meta
            .put_handover(
                &hosted.did,
                HandoverRecord {
                    repo: hosted.did.clone(),
                    target_knot: origin_knot,
                    target_url: origin_url,
                    phase: HandoverPhase::Acked,
                    token_hash,
                    updated_at: UnixSeconds::new(input.acked_at),
                },
            )
            .await?;

        Ok(CoreResponse::ok_json(&json!({})))
    }

    /// `POST /xrpc/org.tangled.temp.server.seedRepo`
    pub(crate) async fn handle_foster_seed_repo(&self, req: &CoreRequest) -> CoreResponse {
        match self.foster_seed_repo_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn ensure_shadow_not_retired(&self, repo_did: &RepoDid) -> CoreResult<()> {
        match self.meta.get_handover(repo_did).await {
            Ok(Some(existing))
                if matches!(
                    existing.phase,
                    HandoverPhase::Acked | HandoverPhase::Completed
                ) =>
            {
                Err(CoreError::new(WireError::handover_conflict(
                    "shadow repository was retired by handover ack and no longer accepts writes",
                )))
            }
            Ok(_) | Err(PortError::NotFound(_) | PortError::Unsupported(_)) => Ok(()),
            Err(err) => Err(CoreError::from(err)),
        }
    }

    async fn foster_seed_repo_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, SEED_REPO_NSID)
            .await?;

        let input: SeedRepoInput = parse_json_body(&req.body)?;
        if input.records.len() > MAX_SEED_RECORDS {
            return Err(CoreError::new(WireError::invalid_request(format!(
                "seedRepo accepts at most {MAX_SEED_RECORDS} records per request"
            ))));
        }

        self.ensure_shadow_not_retired(&input.repo_did).await?;

        let owner_str = input
            .manifest
            .get("declaration")
            .and_then(|d| d.get("owner"))
            .and_then(Value::as_str)
            .or_else(|| input.manifest.get("owner").and_then(Value::as_str))
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(
                    "seedRepo manifest missing owner DID",
                ))
            })?;
        let name_str = input
            .manifest
            .get("declaration")
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .or_else(|| input.manifest.get("name").and_then(Value::as_str))
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(
                    "seedRepo manifest missing repo name",
                ))
            })?;

        let owner = AccountDid::new(owner_str)?;
        let repo_name = RepoName::new(name_str)?;
        let rkey = RepoRkey::from_repo_name(&repo_name)?;
        let default_branch = BranchName::new("main")?;
        let now = self.now_unix_seconds();

        let exists = self.registry.get_repo(&input.repo_did).await?.is_some();
        if !exists {
            let hosted = HostedRepo {
                did: input.repo_did.clone(),
                owner: owner.clone(),
                rkey,
                name: repo_name.clone(),
                object_format: input
                    .object_format
                    .unwrap_or(self.config.default_object_format),
                visibility: Visibility::Public,
                contribution_policy: ContributionPolicy::Anyone,
                default_branch: default_branch.clone(),
                description: input
                    .manifest
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                created_at_secs: now.get(),
            };
            self.registry.register_repo(hosted.clone()).await?;
            self.meta.create_repo(hosted).await?;
        }

        let mut writes = Vec::new();
        if !exists {
            let manifest = ManifestRecord::new(
                owner.clone(),
                repo_name,
                ManifestMeta {
                    contribution_policy: Some(ContributionPolicy::Anyone),
                    visibility: Some(Visibility::Public),
                    ..ManifestMeta::default()
                },
                now,
                owner,
            )?;
            let manifest_body = manifest.body()?;
            writes.push(RecordWrite {
                collection: manifest_collection(),
                rkey: RecordRkey::self_key(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put {
                    cid: manifest_body.cid(),
                    body: Bytes::from(manifest_body.into_bytes()),
                },
                social: None,
            });
            let refs_body = RefsRecord::new(default_branch, Vec::new()).to_record_body()?;
            writes.push(RecordWrite {
                collection: git_refs_collection(),
                rkey: RecordRkey::self_key(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put {
                    cid: refs_body.cid(),
                    body: Bytes::from(refs_body.into_bytes()),
                },
                social: None,
            });
        }

        let mut results = Vec::with_capacity(input.records.len());
        for rec in input.records {
            let col = RecordCollection::new(&rec.collection)?;
            let rk = RecordRkey::new(&rec.rkey)?;
            let ipld = json_to_ipld(&rec.record).map_err(|e| {
                CoreError::new(WireError::invalid_request(format!(
                    "failed to convert seeded record: {e}"
                )))
            })?;
            let encoded = encode_cbor(&ipld).map_err(|e| {
                CoreError::new(WireError::invalid_request(format!(
                    "failed to encode seeded record: {e}"
                )))
            })?;
            let body = RecordBody::new(encoded)
                .map_err(|e| CoreError::new(WireError::invalid_request(e.to_string())))?;
            let cid = body.cid();
            results.push(json!({
                "uri": format!("at://{}/{col}/{rk}", input.repo_did),
                "cid": cid.to_string(),
            }));
            writes.push(RecordWrite {
                collection: col,
                rkey: rk,
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put {
                    cid,
                    body: Bytes::from(body.into_bytes()),
                },
                social: None,
            });
        }

        for del in input.deletes {
            let col = RecordCollection::new(&del.collection)?;
            let rk = RecordRkey::new(&del.rkey)?;
            writes.push(RecordWrite {
                collection: col,
                rkey: rk,
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Delete,
                social: None,
            });
        }

        if !writes.is_empty() {
            let prepared = self
                .prepare_at_commit(&input.repo_did, Visibility::Public, &writes)
                .await?;
            self.meta
                .commit_records(
                    &input.repo_did,
                    RecordCommitTx {
                        writes,
                        at_commit: prepared.signed,
                        outbox: prepared.outbox.clone(),
                    },
                )
                .await?;
            if let Some(outbox) = prepared.outbox.as_ref() {
                self.try_deliver_public_outbox(outbox).await;
            }
        }

        let key = multikey_secp256k1(&self.signer.public_key_compressed());
        Ok(CoreResponse::ok_json(&json!({
            "did": input.repo_did.as_str(),
            "key": key,
            "results": results,
        })))
    }

    /// `POST /xrpc/org.tangled.temp.server.uploadBlob?repoDid=<did>`
    pub(crate) async fn handle_foster_upload_blob(&self, req: &CoreRequest) -> CoreResponse {
        match self.foster_upload_blob_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn foster_upload_blob_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, FOSTER_UPLOAD_BLOB_NSID)
            .await?;

        let raw_did = req
            .query_param("repoDid")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request("missing repoDid parameter"))
            })?;
        let repo_did = RepoDid::new(&raw_did)?;
        self.ensure_shadow_not_retired(&repo_did).await?;
        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        self.enforce_storage_quota(&hosted, req.body.len() as u64)
            .await?;

        let content_type_hint = req.header_str(&header::CONTENT_TYPE);
        let claimed = validate_upload_blob(&req.body, content_type_hint)?;
        let key = blob_object_key(&repo_did, claimed.cid);

        match self
            .objects
            .put(
                &key,
                req.body.clone(),
                PutOptions {
                    content_type: Some(claimed.mime_type.clone()),
                    cache_control: None,
                    if_not_exists: true,
                },
            )
            .await
        {
            Ok(()) | Err(PortError::AlreadyExists(_)) => {}
            Err(PortError::QuotaExceeded(msg)) => {
                return Err(CoreError::new(WireError::named(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BlobStoreFull",
                    msg,
                )));
            }
            Err(err) => return Err(CoreError::from(err)),
        }

        let head = self.meta.head(&repo_did).await?;
        self.meta
            .register_blob(
                &repo_did,
                StoredBlobMeta {
                    cid: claimed.cid,
                    mime_type: claimed.mime_type.clone(),
                    size: claimed.size,
                    rev: head.map(|h| h.head.rev),
                    created_at_secs: self.clock.now_unix_seconds(),
                },
            )
            .await?;
        self.sync_repo_storage_bytes(&repo_did).await;

        Ok(CoreResponse::ok_json(&json!({ "blob": claimed })))
    }

    /// `POST /xrpc/org.tangled.temp.server.reMintShadow`
    pub(crate) async fn handle_foster_remint_shadow(&self, req: &CoreRequest) -> CoreResponse {
        match self.foster_remint_shadow_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn foster_remint_shadow_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let _admin = self
            .authenticate_admin_jwt_or_basic(req, REMINT_SHADOW_NSID)
            .await?;

        let input: ReMintShadowInput = parse_json_body(&req.body)?;
        self.ensure_shadow_not_retired(&input.repo_did).await?;
        let hosted = self
            .registry
            .get_repo(&input.repo_did)
            .await?
            .ok_or_else(|| {
                CoreError::new(WireError::repo_not_found(
                    "repository not found on this knot",
                ))
            })?;

        let prepared = self
            .prepare_at_commit(&hosted.did, hosted.visibility, &[])
            .await?;
        let res = self
            .meta
            .commit_records(
                &hosted.did,
                RecordCommitTx {
                    writes: Vec::new(),
                    at_commit: prepared.signed,
                    outbox: prepared.outbox.clone(),
                },
            )
            .await?;

        if hosted.visibility == Visibility::Public
            && let Some(outbox) = prepared.outbox.as_ref()
        {
            self.try_deliver_public_outbox(outbox).await;
        }

        let key = multikey_secp256k1(&self.signer.public_key_compressed());
        Ok(CoreResponse::ok_json(&json!({
            "did": hosted.did.as_str(),
            "key": key,
            "cid": res.head.cid.to_string(),
            "rev": res.head.rev.as_str(),
        })))
    }
}
