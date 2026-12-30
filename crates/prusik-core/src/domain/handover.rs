//! Pure HTTP-free domain logic for Tangled 1.0 repository handover and foster
//! shadow operations (`org.tangled.temp.server.*`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use prusik_atproto::{KeyCodec, multikey_secp256k1, verify_secp256k1};
use prusik_atrepo::{decode_car, encode as encode_cbor, json_to_ipld};
use prusik_ports::{HandoverRecord, HostedRepo, PortError, RecordVersionWrite, SwapCondition};
use prusik_protocol::xrpc::types::{
    AckHandoverInput, EmptyObject, RepairHandoverInput, RepairHandoverOut, SyncGetRepoParams,
};
use prusik_protocol::xrpc::{AckHandover, DescribeKnot, SyncGetRepo, XrpcAuth};
use prusik_social::{
    GIT_REFS_COLLECTION, MANIFEST_COLLECTION, ManifestMeta, ManifestRecord, RefsRecord, SELF_RKEY,
    git_refs_collection, is_versioned_social_collection, manifest_collection,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, HandoverPhase, KnotId, ObjectFormat, RecordBody,
    RecordCollection, RecordRkey, RepoDid, RepoName, RepoRkey, UnixSeconds, Visibility, WireError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::KnotService;
use crate::domain::social::{UploadBlobOut, upload_and_register_blob};
use crate::domain::spaces;
use crate::http_types::{CoreResult, url_is_https_or_loopback};
use crate::store::commit;

const HANDOVER_ACK_CONTEXT: &str = "org.tangled.temp.handover.ack.v1";
const MAX_SEED_RECORDS: usize = 200;

/// Request payload for `org.tangled.temp.server.handoverRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoverInput {
    pub repo_did: RepoDid,
    pub foster_url: String,
}

/// Response payload for `org.tangled.temp.server.handoverRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoverRepoOut {
    pub repo_did: RepoDid,
    pub state: &'static str,
}

/// Request payload for `org.tangled.temp.server.cancelHandover`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelHandoverInput {
    pub repo_did: RepoDid,
}

/// Response payload for `org.tangled.temp.server.cancelHandover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelHandoverOut {
    pub repo_did: RepoDid,
}

/// Seeded record entry inside [`SeedRepoInput`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SeedRecordIn {
    pub collection: String,
    pub rkey: String,
    #[serde(alias = "value")]
    pub record: Value,
}

/// Seeded record deletion entry inside [`SeedRepoInput`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SeedDeleteIn {
    pub collection: String,
    pub rkey: String,
}

/// Request payload for `org.tangled.temp.server.seedRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedRepoInput {
    pub repo_did: RepoDid,
    pub manifest: Value,
    #[serde(default)]
    pub records: Vec<SeedRecordIn>,
    #[serde(default)]
    pub deletes: Vec<SeedDeleteIn>,
    #[serde(default)]
    pub object_format: Option<ObjectFormat>,
}

/// Single seeded record outcome returned in [`SeedRepoOut`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeedResultOut {
    pub uri: String,
    pub cid: String,
}

/// Response payload for `org.tangled.temp.server.seedRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeedRepoOut {
    pub did: RepoDid,
    pub key: String,
    pub results: Vec<SeedResultOut>,
}

/// Request payload for `org.tangled.temp.server.reMintShadow`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReMintShadowInput {
    pub repo_did: RepoDid,
}

/// Response payload for `org.tangled.temp.server.reMintShadow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReMintShadowOut {
    pub did: RepoDid,
    pub key: String,
    pub cid: String,
    pub rev: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HandoverAckPayload<'a> {
    acked_at: i64,
    context: &'a str,
    records: usize,
    repo_did: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    superseded: Option<&'a [String]>,
}

/// Encodes the canonical DAG-CBOR signing payload for
/// `org.tangled.temp.server.ackHandover`.
fn encode_handover_ack_cbor(
    context: &str,
    repo_did: &RepoDid,
    records: usize,
    acked_at: i64,
    superseded: Option<&[String]>,
) -> CoreResult<Vec<u8>> {
    serde_ipld_dagcbor::to_vec(&HandoverAckPayload {
        acked_at,
        context,
        records,
        repo_did: repo_did.as_str(),
        superseded: superseded.filter(|items| !items.is_empty()),
    })
    .map_err(|err| WireError::internal(format!("dag-cbor encode failed: {err}")))
}

/// Initiates a repository handover from an origin knot to a foster knot
/// advertising the `knot-foster` capability
/// (`org.tangled.temp.server.handoverRepo`).
pub async fn handover_repo(svc: &KnotService, input: HandoverInput) -> CoreResult<HandoverRepoOut> {
    let foster_url = Url::parse(&input.foster_url)
        .map_err(|_| WireError::invalid_request("fosterUrl is not a valid URL"))?;
    if !url_is_https_or_loopback(&foster_url) {
        return Err(WireError::invalid_request(
            "fosterUrl must be https, or http on loopback",
        ));
    }
    let foster_base = foster_url.as_str().trim_end_matches('/').to_owned();
    let foster_client = svc
        .xrpc(foster_url)
        .map_err(|_| WireError::invalid_request("fosterUrl is not a valid URL"))?;

    let hosted = svc
        .registry
        .get_repo(&input.repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    if hosted.visibility != Visibility::Public {
        return Err(WireError::invalid_request(
            "only public repos can be handed over",
        ));
    }

    if let Some(existing) = svc.meta.get_handover(&hosted.did).await? {
        if existing.phase == HandoverPhase::Completed {
            return Ok(HandoverRepoOut {
                repo_did: hosted.did,
                state: "done",
            });
        }
        if existing.phase.is_active() {
            return Err(WireError::handover_conflict(
                "a handover for this repo is already running on this knot",
            ));
        }
    }

    // Verify foster knot advertises `knot-foster`.
    let foster_desc = foster_client
        .query::<DescribeKnot>(&(), XrpcAuth::None)
        .await
        .map_err(|err| WireError::bad_gateway(err.to_string()))?;
    if !foster_desc.capabilities.iter().any(|c| c == "knot-foster") {
        return Err(WireError::invalid_request(
            "target foster knot does not advertise knot-foster capability",
        ));
    }

    let now = svc.now_unix_seconds();
    let mut record = HandoverRecord {
        repo: hosted.did.clone(),
        target_knot: foster_desc.did,
        target_url: foster_base.clone(),
        phase: HandoverPhase::Pending,
        updated_at: now,
    };
    svc.meta.put_handover(&hosted.did, record.clone()).await?;

    // Drive handover transfer + signed ackHandover.
    match drive_handover_transfer(svc, &hosted, &foster_base, now).await {
        Ok(()) => {
            record.phase = HandoverPhase::Completed;
            record.updated_at = svc.now_unix_seconds();
            svc.meta.put_handover(&hosted.did, record).await?;
            Ok(HandoverRepoOut {
                repo_did: hosted.did,
                state: "done",
            })
        }
        Err(err) => {
            tracing::warn!(
                repo = %hosted.did,
                foster = %foster_base,
                error = %err,
                "handover transfer did not finish immediately; leaving handover running"
            );
            Ok(HandoverRepoOut {
                repo_did: hosted.did,
                state: "running",
            })
        }
    }
}

async fn drive_handover_transfer(
    svc: &KnotService,
    hosted: &HostedRepo,
    foster_base: &str,
    now: UnixSeconds,
) -> CoreResult<()> {
    let foster_url =
        Url::parse(foster_base).map_err(|_| WireError::invalid_request("invalid foster URL"))?;
    let client = svc
        .xrpc(foster_url)
        .map_err(|_| WireError::invalid_request("invalid foster URL"))?;

    // Attempt to pull foster's repository CAR if present (401/404 means
    // settled empty).
    let mut transferred_records = 0usize;
    let sync_params = SyncGetRepoParams {
        did: hosted.did.clone(),
        since: None,
    };
    if let Ok(resp) = client
        .query_raw::<SyncGetRepo>(&sync_params, XrpcAuth::None)
        .await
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
    let sig = svc.signer.sign_secp256k1(&cbor_bytes)?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);

    let ack_input = AckHandoverInput {
        context: HANDOVER_ACK_CONTEXT.to_owned(),
        repo_did: hosted.did.clone(),
        records: transferred_records,
        acked_at: now.get(),
        signature: sig_b64,
        superseded: None,
    };
    client
        .call_raw::<AckHandover>(&ack_input, XrpcAuth::None)
        .await
        .map_err(|err| WireError::bad_gateway(err.to_string()))?;

    Ok(())
}

/// Cancels an active or recorded handover job
/// (`org.tangled.temp.server.cancelHandover`).
pub async fn cancel_handover(
    svc: &KnotService,
    input: CancelHandoverInput,
) -> CoreResult<CancelHandoverOut> {
    let hosted = svc
        .registry
        .get_repo(&input.repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    let Some(mut record) = svc.meta.get_handover(&hosted.did).await? else {
        return Err(WireError::not_found(
            "no handover job exists for this repository",
        ));
    };
    if record.phase == HandoverPhase::None {
        return Err(WireError::not_found(
            "no handover job exists for this repository",
        ));
    }

    record.phase = HandoverPhase::Cancelled;
    record.updated_at = svc.now_unix_seconds();
    svc.meta.put_handover(&hosted.did, record).await?;

    Ok(CancelHandoverOut {
        repo_did: hosted.did,
    })
}

/// Retries pending handover transfers for either a single repository or across
/// all hosted repositories (`org.tangled.temp.server.repairHandover`).
pub async fn repair_handover(
    svc: &KnotService,
    input: RepairHandoverInput,
) -> CoreResult<RepairHandoverOut> {
    let Some(repo_did) = input.repo else {
        // Sweep all pending handovers best-effort.
        let repos = svc.list_all_hosted_repos().await?;
        let now = svc.now_unix_seconds();
        for repo in repos {
            match svc.meta.get_handover(&repo.did).await {
                Ok(Some(mut rec)) if rec.phase == HandoverPhase::Pending => {
                    match drive_handover_transfer(svc, &repo, &rec.target_url, now).await {
                        Ok(()) => {
                            rec.phase = HandoverPhase::Completed;
                            rec.updated_at = now;
                            svc.meta.put_handover(&repo.did, rec).await?;
                        }
                        Err(err) => {
                            tracing::warn!(
                                repo = %repo.did,
                                error = %err,
                                "repairHandover sweep transfer failed"
                            );
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "failed to load handover state during repairHandover sweep"
                    );
                }
            }
        }
        return Ok(RepairHandoverOut::Sweep { sweeping: true });
    };

    let hosted = svc
        .registry
        .get_repo(&repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    let records = svc.meta.list_record_cids(&hosted.did).await?.len();
    if let Some(mut rec) = svc.meta.get_handover(&hosted.did).await?
        && rec.phase == HandoverPhase::Pending
    {
        match drive_handover_transfer(svc, &hosted, &rec.target_url, svc.now_unix_seconds()).await {
            Ok(()) => {
                rec.phase = HandoverPhase::Completed;
                rec.updated_at = svc.now_unix_seconds();
                svc.meta.put_handover(&hosted.did, rec).await?;
            }
            Err(err) => {
                tracing::warn!(
                    repo = %hosted.did,
                    error = %err,
                    "repairHandover transfer failed"
                );
            }
        }
    }

    Ok(RepairHandoverOut::Repo {
        repo: hosted.did.as_str().to_owned(),
        records,
    })
}

/// Verifies an origin knot's `#atproto` secp256k1 signature over the canonical
/// DAG-CBOR acknowledgement payload and retires the foster shadow repository
/// (`org.tangled.temp.server.ackHandover`).
pub async fn ack_handover(svc: &KnotService, input: AckHandoverInput) -> CoreResult<EmptyObject> {
    if input.context != HANDOVER_ACK_CONTEXT {
        return Err(WireError::invalid_request(
            "unexpected handover ack context",
        ));
    }
    if input.acked_at < 0 {
        return Err(WireError::invalid_request("ackedAt must be non-negative"));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(&input.signature)
        .ok()
        .filter(|b| b.len() == 64)
        .ok_or_else(|| {
            WireError::invalid_request("signature must be 64-byte unpadded base64url secp256k1")
        })?;

    let hosted = svc
        .registry
        .get_repo(&input.repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    let existing = svc.meta.get_handover(&hosted.did).await?;
    if let Some(prev) = &existing
        && matches!(prev.phase, HandoverPhase::Acked | HandoverPhase::Completed)
        && prev.updated_at.get() >= input.acked_at
    {
        return Ok(EmptyObject {});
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
    let origin_identity = svc
        .identities
        .resolve(svc.http.as_ref(), &AccountDid::from(&hosted.did))
        .await
        .map_err(|_| {
            WireError::forbidden("could not resolve origin knot signing key for handover ack")
        })?;

    let mut verified = origin_identity.signing_key.codec == KeyCodec::Secp256k1
        && verify_secp256k1(&origin_identity.signing_key.bytes, &cbor_bytes, &sig_bytes).is_ok();

    let mut origin_knot = svc.knot_id.clone();
    let mut origin_url = svc.config.service_url.as_str().to_owned();
    if let Some(knot_ep) = origin_identity.knot_endpoint.as_ref() {
        origin_url = knot_ep.as_str().trim_end_matches('/').to_owned();
        if let Some(host) = knot_ep.host_str()
            && let Ok(kid) = KnotId::from_hostname(host)
        {
            origin_knot = kid.clone();
            if !verified
                && let Ok(knot_id_doc) = svc
                    .identities
                    .resolve(svc.http.as_ref(), &AccountDid::new(kid.as_str())?)
                    .await
            {
                verified = knot_id_doc.signing_key.codec == KeyCodec::Secp256k1
                    && verify_secp256k1(&knot_id_doc.signing_key.bytes, &cbor_bytes, &sig_bytes)
                        .is_ok();
            }
        }
    }

    if !verified {
        return Err(WireError::forbidden("invalid handover ack signature"));
    }

    svc.meta
        .put_handover(
            &hosted.did,
            HandoverRecord {
                repo: hosted.did.clone(),
                target_knot: origin_knot,
                target_url: origin_url,
                phase: HandoverPhase::Acked,
                updated_at: UnixSeconds::new(input.acked_at),
            },
        )
        .await?;

    Ok(EmptyObject {})
}

async fn ensure_shadow_not_retired(svc: &KnotService, repo_did: &RepoDid) -> CoreResult<()> {
    match svc.meta.get_handover(repo_did).await {
        Ok(Some(existing))
            if matches!(
                existing.phase,
                HandoverPhase::Acked | HandoverPhase::Completed
            ) =>
        {
            Err(WireError::handover_conflict(
                "shadow repository was retired by handover ack and no longer accepts writes",
            ))
        }
        Ok(_) | Err(PortError::NotFound(_)) => Ok(()),
        Err(err) => Err(WireError::from(err)),
    }
}

/// Seeds or updates a foster shadow repository with manifest, records, and
/// deletions (`org.tangled.temp.server.seedRepo`).
pub async fn foster_seed_repo(
    svc: &KnotService,
    _actor: &AccountDid,
    input: SeedRepoInput,
) -> CoreResult<SeedRepoOut> {
    if input.records.len() > MAX_SEED_RECORDS {
        return Err(WireError::invalid_request(format!(
            "seedRepo accepts at most {MAX_SEED_RECORDS} records per request"
        )));
    }

    ensure_shadow_not_retired(svc, &input.repo_did).await?;

    let owner_str = input
        .manifest
        .get("declaration")
        .and_then(|d| d.get("owner"))
        .and_then(Value::as_str)
        .or_else(|| input.manifest.get("owner").and_then(Value::as_str))
        .ok_or_else(|| WireError::invalid_request("seedRepo manifest missing owner DID"))?;
    let name_str = input
        .manifest
        .get("declaration")
        .and_then(|d| d.get("name"))
        .and_then(Value::as_str)
        .or_else(|| input.manifest.get("name").and_then(Value::as_str))
        .ok_or_else(|| WireError::invalid_request("seedRepo manifest missing repo name"))?;

    let owner = AccountDid::new(owner_str)?;
    let repo_name = RepoName::new(name_str)?;
    let rkey = RepoRkey::from_repo_name(&repo_name)?;
    let default_branch = BranchName::new("main")?;
    let now = svc.now_unix_seconds();
    let now_rfc3339 = now.to_rfc3339_utc();

    let exists = svc.registry.get_repo(&input.repo_did).await?.is_some();
    if !exists {
        let hosted = HostedRepo {
            did: input.repo_did.clone(),
            owner: owner.clone(),
            rkey,
            name: repo_name.clone(),
            object_format: input
                .object_format
                .unwrap_or(svc.config.default_object_format),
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
        svc.registry.register_repo(hosted.clone()).await?;
        svc.meta.create_repo(hosted).await?;
    }

    let has_input_manifest = input
        .records
        .iter()
        .any(|r| r.collection == MANIFEST_COLLECTION && r.rkey == SELF_RKEY);
    let has_input_refs = input
        .records
        .iter()
        .any(|r| r.collection == GIT_REFS_COLLECTION && r.rkey == SELF_RKEY);

    let mut writes = Vec::new();
    if !exists {
        if !has_input_manifest {
            let manifest = ManifestRecord::new(
                owner.clone(),
                repo_name,
                ManifestMeta {
                    contribution_policy: Some(ContributionPolicy::Anyone),
                    visibility: Some(Visibility::Public),
                    ..ManifestMeta::default()
                },
                now,
                owner.clone(),
            )?;
            let manifest_body = manifest.body()?;
            writes.push(commit::put_record_write(
                manifest_collection(),
                RecordRkey::self_key(),
                SwapCondition::Any,
                manifest_body.cid(),
                Bytes::from(manifest_body.into_bytes()),
            ));
        }
        if !has_input_refs {
            let refs_body = RefsRecord::new(default_branch, Vec::new()).to_record_body()?;
            writes.push(commit::put_record_write(
                git_refs_collection(),
                RecordRkey::self_key(),
                SwapCondition::Any,
                refs_body.cid(),
                Bytes::from(refs_body.into_bytes()),
            ));
        }
    }

    let mut results = Vec::with_capacity(input.records.len());
    for rec in input.records {
        let col = RecordCollection::new(&rec.collection)?;
        let rk = RecordRkey::new(&rec.rkey)?;
        let per_record_version = if is_versioned_social_collection(col.as_str()) {
            let editor = rec
                .record
                .get("x-tngl-editor")
                .or_else(|| rec.record.get("author"))
                .and_then(Value::as_str)
                .and_then(|s| AccountDid::new(s).ok())
                .unwrap_or_else(|| owner.clone());
            let created_at = rec
                .record
                .get("createdAt")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| now_rfc3339.clone());
            Some(RecordVersionWrite {
                change_id: String::new(),
                editor,
                created_at,
            })
        } else {
            None
        };
        let ipld = json_to_ipld(&rec.record).map_err(|e| {
            WireError::invalid_request(format!("failed to convert seeded record: {e}"))
        })?;
        let encoded = encode_cbor(&ipld).map_err(|e| {
            WireError::invalid_request(format!("failed to encode seeded record: {e}"))
        })?;
        let body =
            RecordBody::new(encoded).map_err(|e| WireError::invalid_request(e.to_string()))?;
        let cid = body.cid();
        results.push(SeedResultOut {
            uri: format!("at://{}/{col}/{rk}", input.repo_did),
            cid: cid.to_string(),
        });
        let mut write = commit::put_record_write(
            col,
            rk,
            SwapCondition::Any,
            cid,
            Bytes::from(body.into_bytes()),
        );
        write.version = per_record_version;
        writes.push(write);
    }

    for del in input.deletes {
        let col = RecordCollection::new(&del.collection)?;
        let rk = RecordRkey::new(&del.rkey)?;
        writes.push(commit::delete_record_write(col, rk, SwapCondition::Any));
    }

    if !writes.is_empty() {
        spaces::commit_records_and_notify(
            svc,
            &input.repo_did,
            Visibility::Public,
            writes,
            Some((&owner, now)),
            None,
            false,
        )
        .await?;
    }

    let key = multikey_secp256k1(&svc.signer.public_key_compressed());
    Ok(SeedRepoOut {
        did: input.repo_did,
        key,
        results,
    })
}

/// Uploads and registers an ATProto blob into a foster shadow repository
/// (`org.tangled.temp.server.uploadBlob`).
pub async fn foster_upload_blob(
    svc: &KnotService,
    repo_did: &RepoDid,
    body: Bytes,
    content_type_hint: Option<&str>,
) -> CoreResult<UploadBlobOut> {
    ensure_shadow_not_retired(svc, repo_did).await?;
    let hosted = svc
        .registry
        .get_repo(repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    upload_and_register_blob(svc, &hosted, body, content_type_hint).await
}

/// Re-mints an empty signed commit on a live foster shadow repository
/// (`org.tangled.temp.server.reMintShadow`).
pub async fn foster_remint_shadow(
    svc: &KnotService,
    input: ReMintShadowInput,
) -> CoreResult<ReMintShadowOut> {
    ensure_shadow_not_retired(svc, &input.repo_did).await?;
    let hosted = svc
        .registry
        .get_repo(&input.repo_did)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    let committed = spaces::commit_records_and_notify(
        svc,
        &hosted.did,
        hosted.visibility,
        Vec::new(),
        None,
        None,
        false,
    )
    .await?;

    let key = multikey_secp256k1(&svc.signer.public_key_compressed());
    Ok(ReMintShadowOut {
        did: hosted.did,
        key,
        cid: committed.result.head.cid.to_string(),
        rev: committed.result.head.rev.as_str().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use futures::executor::block_on;
    use http::{HeaderMap, StatusCode};
    use prusik_atproto::{K256Signer, did_document};
    use prusik_ports::{
        Clock, FirehoseHub, HttpClient, HttpResponse, ObjectStore, RegistryStore, RepoMetaStore,
        Signer, portable_async_trait,
    };
    use prusik_protocol::xrpc::types::{DescribeKnotContact, DescribeKnotLinks, DescribeKnotOut};
    use prusik_testutil::{
        ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
        ok_bytes_response,
    };
    use prusik_types::Tid;

    use super::*;
    use crate::{KnotConfig, KnotPorts};

    struct NoopFirehose;

    #[portable_async_trait]
    impl FirehoseHub for NoopFirehose {
        async fn deliver_public_frame(
            &self,
            _repo: &RepoDid,
            _rev: &Tid,
            _frame: Bytes,
        ) -> Result<i64, PortError> {
            Ok(1)
        }
    }

    fn build_service(
        hostname: &str,
        signer: Arc<K256Signer>,
        http: Arc<MockHttpClient>,
    ) -> KnotService {
        let clock = Arc::new(ManualClock::new(1_780_500_000_000_000));
        let mut cfg = KnotConfig::new(
            hostname,
            Url::parse(&format!("https://{hostname}")).unwrap(),
        );
        cfg.plc_url = "https://plc.directory".to_owned();
        KnotService::new(
            cfg,
            KnotPorts {
                objects: Arc::new(MemObjectStore::new()) as Arc<dyn ObjectStore>,
                meta: Arc::new(MemRepoMetaStore::with_clock(
                    Arc::clone(&clock) as Arc<dyn Clock>
                )) as Arc<dyn RepoMetaStore>,
                registry: Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>))
                    as Arc<dyn RegistryStore>,
                firehose: Arc::new(NoopFirehose) as Arc<dyn FirehoseHub>,
                http: http as Arc<dyn HttpClient>,
                clock: clock as Arc<dyn Clock>,
                entropy: Arc::new(SeededEntropy::new(17)),
                signer: signer as Arc<dyn Signer>,
            },
        )
        .unwrap()
    }

    #[test]
    fn handover_uses_xrpc_client_and_foster_verifies_signed_ack() {
        let origin_signer = Arc::new(K256Signer::from_slice(&[21u8; 32]).unwrap());
        let foster_signer = Arc::new(K256Signer::from_slice(&[22u8; 32]).unwrap());
        let origin_http = Arc::new(MockHttpClient::new());
        let foster_http = Arc::new(MockHttpClient::new());

        let origin = build_service(
            "origin.example.com",
            Arc::clone(&origin_signer),
            Arc::clone(&origin_http),
        );
        let foster = build_service(
            "foster.example.com",
            foster_signer,
            Arc::clone(&foster_http),
        );

        let owner = AccountDid::new("did:plc:owner1234567890abcdefghi").unwrap();
        let repo_did = RepoDid::new("did:plc:horepo1234567890abcdefgh").unwrap();
        let repo_name = RepoName::new("ho-demo").unwrap();
        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner: owner.clone(),
            rkey: RepoRkey::from_repo_name(&repo_name).unwrap(),
            name: repo_name,
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1_780_500_000,
        };

        let captured_ack = Arc::new(Mutex::new(None::<AckHandoverInput>));
        let captured_ack_clone = Arc::clone(&captured_ack);
        let desc_bytes = Bytes::from(
            serde_json::to_vec(&DescribeKnotOut {
                did: KnotId::from_hostname("foster.example.com").unwrap(),
                version: "v0.1.0".to_owned(),
                capabilities: vec!["tangled1.0".to_owned(), "knot-foster".to_owned()],
                links: DescribeKnotLinks::default(),
                contact: DescribeKnotContact::default(),
            })
            .unwrap(),
        );
        origin_http.set_handler(move |req| match req.url.path() {
            "/xrpc/org.tangled.knot.describeKnot" => {
                Some(Ok(ok_bytes_response(desc_bytes.clone())))
            }
            "/xrpc/com.atproto.sync.getRepo" => Some(Ok(HttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: HeaderMap::new(),
                body: Bytes::new(),
            })),
            "/xrpc/org.tangled.temp.server.ackHandover" => {
                let parsed: AckHandoverInput =
                    serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                *captured_ack_clone.lock().unwrap() = Some(parsed);
                Some(Ok(ok_bytes_response(Bytes::from_static(b"{}"))))
            }
            _ => None,
        });

        let repo_doc_bytes = Bytes::from(
            serde_json::to_vec(&did_document(
                repo_did.as_str(),
                &origin_signer.public_key_compressed(),
                &Url::parse("https://origin.example.com").unwrap(),
            ))
            .unwrap(),
        );
        foster_http.set_handler(move |req| {
            if req.url.host_str() == Some("plc.directory") {
                return Some(Ok(ok_bytes_response(repo_doc_bytes.clone())));
            }
            None
        });

        block_on(async {
            origin.registry.register_repo(hosted.clone()).await.unwrap();
            origin.meta.create_repo(hosted.clone()).await.unwrap();
            foster.registry.register_repo(hosted.clone()).await.unwrap();
            foster.meta.create_repo(hosted).await.unwrap();

            let out = handover_repo(
                &origin,
                HandoverInput {
                    repo_did: repo_did.clone(),
                    foster_url: "https://foster.example.com".to_owned(),
                },
            )
            .await
            .unwrap();
            assert_eq!(out.state, "done");
            assert_eq!(out.repo_did, repo_did);

            let ack = captured_ack.lock().unwrap().take().unwrap();
            assert!(ack.superseded.is_none());
            assert_eq!(ack_handover(&foster, ack).await.unwrap(), EmptyObject {});
            assert_eq!(
                foster
                    .meta
                    .get_handover(&repo_did)
                    .await
                    .unwrap()
                    .unwrap()
                    .phase,
                HandoverPhase::Acked
            );
        });
    }
}
