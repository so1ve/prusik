//! Pure HTTP-free domain logic for repository lifecycle (`createRepo`,
//! `deleteRepo`, `setDefaultBranch`, `deleteBranch`), Git auth probes
//! (`receivePack`, `uploadPack`), and forks/imports ([`imports`]).

pub mod imports;

use std::collections::BTreeSet;

use bytes::Bytes;
use http::StatusCode;
use prusik_atproto::{KeyCodec, multikey_secp256k1, prepare_repo_did, submit_plc_operation};
use prusik_atrepo::account_frame;
use prusik_ports::{
    HostedRepo, KeyReservation, PortError, RefUpdate, RemoteSyncAuth, RepoPatch, SwapCondition,
};
use prusik_protocol::xrpc::types::{EmptyObject, GetRecordParams};
use prusik_protocol::xrpc::{
    GetRecord, REPO_DECLARATION_COLLECTION, UploadPackProbe, XrpcAuth, XrpcEndpoint, XrpcError,
};
use prusik_social::{
    IndexerAllowRecord, IndexerBlocksRecord, ManifestMeta, ManifestRecord, ManifestSource,
    RefsRecord, git_refs_collection, indexer_allow_collection, indexer_blocks_collection,
    manifest_collection,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, RecordRkey, RefTransition, RepoDid, RepoName,
    RepoRkey, Visibility, WireError,
};
use serde::{Deserialize, Serialize};
use url::Url;

use self::imports::{
    PreparedSource, execute_prepared_source, resolve_source_object_format,
    validate_and_prepare_source,
};
use crate::KnotService;
use crate::access::policy;
use crate::domain::spaces;
use crate::http_types::CoreResult;
use crate::store::commit::{self, RefsPushCommit};

/// Request payload for `org.tangled.repo.createRepo`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRepoInput {
    pub name: String,
    #[serde(default)]
    pub did: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub spindle: Option<AccountDid>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub website: Option<Url>,
    #[serde(default)]
    pub topics: Option<Vec<String>>,
    #[serde(default)]
    pub source: Option<ManifestSource>,
    #[serde(default)]
    pub retry_import: Option<bool>,
    #[serde(default)]
    pub private: Option<bool>,
}

/// Response payload for `org.tangled.repo.createRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateRepoOut {
    pub did: RepoDid,
    pub key: String,
}

/// Request payload for `org.tangled.repo.deleteRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeleteRepoInput {
    pub repo: RepoDid,
    #[serde(default)]
    pub force: Option<bool>,
}

/// Request payload for `org.tangled.git.setDefaultBranch`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SetDefaultBranchInput {
    pub repo: RepoDid,
    pub branch: String,
}

/// Response payload for `org.tangled.git.setDefaultBranch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetDefaultBranchOut {
    pub uri: String,
    pub cid: String,
}

/// Request payload for `org.tangled.git.deleteBranch`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeleteBranchInput {
    pub repo: RepoDid,
    pub branch: String,
}

/// Request payload for `org.tangled.git.receivePack` and
/// `org.tangled.git.uploadPack` auth probes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GitAuthProbeInput {
    pub repo: RepoDid,
}

/// Creates a hosted repository (or retries an authenticated private remote
/// import when `input.retry_import == Some(true)`)
/// (`org.tangled.repo.createRepo`).
pub async fn create_repo(
    svc: &KnotService,
    actor: &AccountDid,
    input: CreateRepoInput,
) -> CoreResult<CreateRepoOut> {
    policy::require_can_create_repo(svc, actor).await?;

    let repo_name = RepoName::new(&input.name)?;
    let rkey = RepoRkey::from_repo_name(&repo_name)?;
    let default_branch = match input.default_branch.as_deref() {
        None | Some("") => BranchName::new("main")?,
        Some(b) => BranchName::new(b)?,
    };
    let visibility = if input.private.unwrap_or(false) {
        Visibility::Private
    } else {
        Visibility::Public
    };
    let retry_import = input.retry_import.unwrap_or(false);

    let (mut prepared_source, sanitized_source) = match &input.source {
        Some(src) => {
            let (plan, stored) = validate_and_prepare_source(svc, src, visibility, actor).await?;
            (Some(plan), stored)
        }
        None => (None, None),
    };

    if retry_import {
        let Some(plan) = prepared_source else {
            return Err(WireError::invalid_request(
                "retrying a private import needs a source url with fresh credentials",
            ));
        };
        let is_auth_remote = matches!(
            &plan,
            PreparedSource::RemoteGit { auth, .. } if !matches!(auth, RemoteSyncAuth::None)
        );
        if !is_auth_remote {
            return Err(WireError::invalid_request(
                "retrying a private import needs a source url with fresh credentials",
            ));
        }
        let existing = svc
            .registry
            .get_repo_by_name(actor, rkey.as_str())
            .await?
            .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
        execute_prepared_source(svc, &existing, plan).await?;
        let key = multikey_secp256k1(&svc.signer.public_key_compressed());

        return Ok(CreateRepoOut {
            did: existing.did,
            key,
        });
    }

    let default_contribution_policy = match visibility {
        Visibility::Public => ContributionPolicy::Anyone,
        Visibility::Private => ContributionPolicy::Collaborators,
    };
    let manifest_meta = ManifestMeta {
        spindle: input.spindle,
        description: input.description.clone(),
        website: input.website,
        topics: input.topics,
        source: sanitized_source,
        contribution_policy: Some(default_contribution_policy),
        visibility: Some(visibility),
    };
    manifest_meta.validate()?;

    if svc
        .registry
        .get_repo_by_name(actor, rkey.as_str())
        .await?
        .is_some()
    {
        return Err(WireError::conflict(format!(
            "repository {actor}/{repo_name} already exists on this knot"
        )));
    }

    let now = svc.now_unix_seconds();
    let explicit_did = match input.did.as_deref() {
        Some(explicit) if !explicit.is_empty() => {
            let did = RepoDid::new(explicit)?;
            if did.as_str() == svc.knot_id.as_str() {
                return Err(WireError::invalid_request(
                    "repo mustn't be knot's own identity",
                ));
            }
            if svc.registry.is_deleted(&did).await? {
                return Err(WireError::conflict("repository DID was previously deleted"));
            }
            if svc.registry.get_repo(&did).await?.is_some() {
                return Err(WireError::conflict("repository DID already exists"));
            }
            let Some(reservation) = svc.registry.get_reservation(&did, now).await? else {
                return Err(WireError::reservation_not_found(
                    "no active key reservation held by caller for this repo DID",
                ));
            };
            if reservation.owner != *actor {
                return Err(WireError::reservation_not_found(
                    "no active key reservation held by caller for this repo DID",
                ));
            }
            let identity = svc
                .identities
                .refresh(svc.http.as_ref(), &AccountDid::from(&did))
                .await
                .map_err(|err| {
                    WireError::invalid_request(format!(
                        "failed to verify reserved repo DID document: {err}"
                    ))
                })?;
            if identity.signing_key.codec != KeyCodec::Secp256k1
                || identity.signing_key.bytes != svc.signer.public_key_compressed()
            {
                return Err(WireError::invalid_request(
                    "reserved repo DID #atproto key does not match this knot's signing key",
                ));
            }
            let pds = identity.pds()?;
            if pds.as_str().trim_end_matches('/')
                != svc.config.service_url.as_str().trim_end_matches('/')
            {
                return Err(WireError::invalid_request(
                    "reserved repo DID #atproto_pds does not point to this knot",
                ));
            }
            Some(did)
        }
        _ => None,
    };

    let object_format = match prepared_source.as_mut() {
        Some(plan) => resolve_source_object_format(svc, plan).await,
        None => svc.config.default_object_format,
    };

    let (repo_did, consumed_reservation) = match explicit_did {
        Some(did) => {
            let Some(reservation) = svc.registry.take_reservation(&did, actor, now).await? else {
                return Err(WireError::reservation_not_found(
                    "no active key reservation held by caller for this repo DID",
                ));
            };
            (did, Some(reservation))
        }
        None => {
            let mut nonce = [0u8; 16];
            svc.entropy.fill_bytes(&mut nonce)?;
            let prepared = prepare_repo_did(svc.signer.as_ref(), &svc.config.service_url, &nonce)?;

            if let Some(plc_url) = svc.config.plc_submission_url() {
                submit_plc_operation(
                    svc.http.as_ref(),
                    &plc_url,
                    &prepared.did,
                    &prepared.operation,
                )
                .await?;
            }
            (prepared.did, None)
        }
    };

    let hosted = HostedRepo {
        did: repo_did.clone(),
        owner: actor.clone(),
        rkey: rkey.clone(),
        name: repo_name.clone(),
        object_format,
        visibility,
        contribution_policy: default_contribution_policy,
        default_branch: default_branch.clone(),
        description: input.description,
        created_at_secs: now.get(),
    };

    if let Err(err) = svc.registry.register_repo(hosted.clone()).await {
        restore_reservation_best_effort(svc, consumed_reservation, now).await;
        return Err(WireError::from(err));
    }
    if let Err(err) = svc.meta.create_repo(hosted.clone()).await {
        rollback_uncommitted_repo(svc, &repo_did, false, consumed_reservation, now).await;
        return Err(WireError::from(err));
    }

    let init_res: CoreResult<()> = async {
        let manifest_record =
            ManifestRecord::new(actor.clone(), repo_name, manifest_meta, now, actor.clone())?;
        let manifest_body = manifest_record.body()?;
        let refs_record = RefsRecord::new(default_branch, Vec::new());
        let refs_body = refs_record.to_record_body()?;

        let mut writes = vec![
            commit::put_record_write(
                manifest_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                manifest_body.cid(),
                Bytes::from(manifest_body.into_bytes()),
            ),
            commit::put_record_write(
                git_refs_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                refs_body.cid(),
                Bytes::from(refs_body.into_bytes()),
            ),
        ];

        if visibility == Visibility::Private {
            let blocks_body = IndexerBlocksRecord::empty(now, actor.clone()).body()?;
            writes.push(commit::put_record_write(
                indexer_blocks_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                blocks_body.cid(),
                Bytes::from(blocks_body.into_bytes()),
            ));

            let mut seen_indexers = BTreeSet::new();
            for indexer in &svc.config.trusted_indexers {
                if !seen_indexers.insert(indexer.clone()) {
                    continue;
                }
                let Ok(rkey) = IndexerAllowRecord::rkey_for_indexer(indexer) else {
                    tracing::warn!(
                        indexer = %indexer,
                        "skipping trusted indexer whose DID cannot be encoded as an ATProto rkey"
                    );
                    continue;
                };
                let allow_body =
                    IndexerAllowRecord::default_for_seeding(now, actor.clone()).body()?;
                writes.push(commit::put_record_write(
                    indexer_allow_collection(),
                    rkey,
                    SwapCondition::MustNotExist,
                    allow_body.cid(),
                    Bytes::from(allow_body.into_bytes()),
                ));
            }
        }

        spaces::commit_records_and_notify(
            svc,
            &repo_did,
            visibility,
            writes,
            Some((actor, now)),
            None,
            visibility == Visibility::Public,
        )
        .await?;

        Ok(())
    }
    .await;

    if let Err(err) = init_res {
        rollback_uncommitted_repo(svc, &repo_did, true, consumed_reservation, now).await;
        return Err(err);
    }

    if let Some(plan) = prepared_source {
        execute_prepared_source(svc, &hosted, plan).await?;
    }

    let key = multikey_secp256k1(&svc.signer.public_key_compressed());
    Ok(CreateRepoOut { did: repo_did, key })
}

/// Deletes a hosted repository, enforcing owner/admin permissions, PDS
/// declaration absence checks (unless `force`), object-store cleanup, and
/// public tombstone / private `notifySpaceDeleted` notifications
/// (`org.tangled.repo.deleteRepo`).
pub async fn delete_repo(
    svc: &KnotService,
    actor: &AccountDid,
    hosted: &HostedRepo,
    force: bool,
) -> CoreResult<EmptyObject> {
    let is_admin = svc.is_admin(actor);
    policy::ensure_not_blocked(svc, actor).await?;
    let is_owner = actor == &hosted.owner;
    if force && !is_admin {
        return Err(WireError::forbidden(
            "only knot administrators may force-delete a repository",
        ));
    }
    if !is_owner && !is_admin {
        return Err(WireError::forbidden(
            "only the repository owner or a knot administrator may delete this repository",
        ));
    }

    if !force && hosted.visibility == Visibility::Public {
        ensure_owner_pds_declaration_absent(svc, hosted).await?;
    }

    let prev_rev = svc
        .meta
        .head(&hosted.did)
        .await
        .ok()
        .flatten()
        .map(|h| h.head.rev);
    let (active_space_leases, max_lease_version) = if hosted.visibility == Visibility::Private {
        spaces::snapshot_space_deletion_state(svc, &hosted.did).await
    } else {
        (Vec::new(), 0)
    };

    if let Err(err) = svc.registry.update_repo_storage_bytes(&hosted.did, 0).await {
        tracing::warn!(
            repo = %hosted.did,
            error = %err,
            "failed to zero repo storage bytes before deleting registry entry"
        );
    }
    svc.registry.delete_repo(&hosted.did).await?;

    match svc.meta.delete_repo(&hosted.did).await {
        Ok(()) | Err(PortError::NotFound(_)) => {}
        Err(err) => return Err(WireError::from(err)),
    }

    // Best-effort cleanup of stored packs, ATProto blobs, LFS objects, and
    // temporary staging artifacts after metadata and registry removal so a
    // transient object-store error never leaves a hollow live repository.
    for prefix in [
        format!("packs/{}/", hosted.did),
        format!("blobs/{}/", hosted.did),
        format!("lfs/{}/", hosted.did),
        format!("staging/packs/{}/", hosted.did),
        format!("staging/snapshots/{}/", hosted.did),
        format!("staging/indexes/{}/", hosted.did),
    ] {
        if let Err(err) = delete_object_prefix(svc, &prefix).await {
            tracing::warn!(
                repo = %hosted.did,
                prefix = %prefix,
                error = %err,
                "failed to clean up repository objects during deleteRepo"
            );
        }
    }

    if hosted.visibility == Visibility::Private {
        spaces::deliver_space_deleted_notices(
            svc,
            &hosted.did,
            active_space_leases,
            max_lease_version,
        )
        .await;
    } else {
        let time = svc.now_rfc3339();
        let rev = svc.next_tid_after(prev_rev);
        commit::deliver_public_frame_best_effort(
            svc,
            &hosted.did,
            &rev,
            "account(deleted)",
            account_frame(0, hosted.did.as_str(), false, Some("deleted"), &time),
        )
        .await;
    }

    Ok(EmptyObject {})
}

async fn restore_reservation_best_effort(
    svc: &KnotService,
    reservation: Option<KeyReservation>,
    now: prusik_types::UnixSeconds,
) {
    let Some(reservation) = reservation else {
        return;
    };
    if let Err(err) = svc.registry.put_reservation(reservation, now).await {
        tracing::warn!(
            error = %err,
            "failed to restore key reservation after createRepo rollback"
        );
    }
}

async fn rollback_uncommitted_repo(
    svc: &KnotService,
    repo_did: &RepoDid,
    rollback_meta: bool,
    consumed_reservation: Option<KeyReservation>,
    now: prusik_types::UnixSeconds,
) {
    if rollback_meta {
        match svc.meta.delete_repo(repo_did).await {
            Ok(()) | Err(PortError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "failed to roll back repo metadata after createRepo error"
                );
            }
        }
    }
    if let Err(err) = svc.registry.unregister_repo(repo_did).await {
        tracing::warn!(
            repo = %repo_did,
            error = %err,
            "failed to unregister repo from registry after createRepo error"
        );
    }
    restore_reservation_best_effort(svc, consumed_reservation, now).await;
}

async fn ensure_owner_pds_declaration_absent(
    svc: &KnotService,
    repo: &HostedRepo,
) -> CoreResult<()> {
    let Ok(identity) = svc.identities.resolve(svc.http.as_ref(), &repo.owner).await else {
        // If owner DID cannot be resolved, allow deletion rather than wedging
        // permanently.
        return Ok(());
    };
    let Some(pds) = identity.pds.as_ref() else {
        return Ok(());
    };
    let client = match svc.xrpc(pds.clone()) {
        Ok(client) => client,
        Err(XrpcError::InvalidUrl(_)) => return Ok(()),
        Err(XrpcError::Transport(err)) => return Err(WireError::from(err)),
        Err(XrpcError::Http { .. } | XrpcError::Serialize(_) | XrpcError::Decode(_)) => {
            return Ok(());
        }
    };
    let params = GetRecordParams {
        repo: repo.owner.as_str().to_owned(),
        collection: REPO_DECLARATION_COLLECTION.to_owned(),
        rkey: repo.rkey.as_str().to_owned(),
        cid: None,
    };
    match client.query_raw::<GetRecord>(&params, XrpcAuth::None).await {
        Ok(_) => Err(WireError::conflict(
            "repository declaration still exists on owner's PDS; delete it first or use force",
        )),
        Err(XrpcError::Transport(err)) => Err(WireError::from(err)),
        Err(XrpcError::Http { status, .. })
            if status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND =>
        {
            Ok(())
        }
        Err(err @ XrpcError::Http { .. }) => Err(WireError::upstream_unavailable(format!(
            "failed to check repository declaration on owner's PDS: {err}"
        ))),
        Err(XrpcError::InvalidUrl(_) | XrpcError::Serialize(_) | XrpcError::Decode(_)) => Ok(()),
    }
}

async fn delete_object_prefix(svc: &KnotService, prefix: &str) -> CoreResult<()> {
    let mut cursor: Option<String> = None;
    loop {
        let page = svc.objects.list(prefix, cursor.as_deref(), 500).await?;
        if !page.objects.is_empty() {
            let keys: Vec<String> = page.objects.into_iter().map(|o| o.key).collect();
            svc.objects.delete_batch(&keys).await?;
        }
        match page.next_cursor {
            Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
            _ => break,
        }
    }
    Ok(())
}

/// Updates the default branch of `hosted` and commits the updated
/// `org.tangled.git.refs/self` record (`org.tangled.git.setDefaultBranch`).
pub async fn set_default_branch(
    svc: &KnotService,
    actor: &AccountDid,
    hosted: &HostedRepo,
    branch: &str,
) -> CoreResult<SetDefaultBranchOut> {
    let branch = BranchName::new(branch)?;
    policy::ensure_not_blocked(svc, actor).await?;
    if actor != &hosted.owner {
        return Err(WireError::forbidden(
            "only the repository owner can change the default branch",
        ));
    }

    let mut snapshot = svc.meta.list_refs(&hosted.did).await?;
    let has_branches = snapshot.refs.keys().any(|r| r.is_head());
    if has_branches && !snapshot.refs.contains_key(&branch.head_ref()) {
        return Err(WireError::not_found(format!(
            "branch {branch} does not exist"
        )));
    }

    snapshot.default_branch = branch.clone();
    let committed = spaces::commit_refs_push_and_notify(
        svc,
        &hosted.did,
        hosted.visibility,
        RefsPushCommit {
            next_refs: snapshot,
            ref_updates: Vec::new(),
            new_default_branch: Some(branch.clone()),
            pack: None,
            objects: Vec::new(),
            commits: Vec::new(),
            index_key: None,
        },
    )
    .await?;

    let patch = RepoPatch {
        default_branch: Some(branch),
        ..RepoPatch::default()
    };
    svc.registry.update_repo(&hosted.did, patch).await?;

    Ok(SetDefaultBranchOut {
        uri: format!("at://{}/org.tangled.git.refs/self", hosted.did),
        cid: committed.refs_cid.to_string(),
    })
}

/// Deletes a non-default branch from `hosted`, committing the updated refs and
/// emitting a public `pushEvent` when applicable
/// (`org.tangled.git.deleteBranch`).
pub async fn delete_branch(
    svc: &KnotService,
    actor: &AccountDid,
    hosted: &HostedRepo,
    branch: &str,
) -> CoreResult<EmptyObject> {
    let branch = BranchName::new(branch)?;
    if !policy::can_push_repo(svc, hosted, actor).await? {
        return Err(WireError::forbidden(
            "only repository owners or collaborators can delete branches",
        ));
    }

    let mut snapshot = svc.meta.list_refs(&hosted.did).await?;
    if branch == snapshot.default_branch {
        return Err(WireError::invalid_request(
            "cannot delete the repository's default branch",
        ));
    }
    let ref_name = branch.head_ref();
    let Some(old_oid) = snapshot.refs.remove(&ref_name) else {
        return Err(WireError::not_found(format!(
            "branch {branch} does not exist"
        )));
    };

    let ref_update = RefUpdate {
        name: ref_name,
        transition: RefTransition::Delete { old: old_oid },
    };
    spaces::commit_refs_push_and_notify(
        svc,
        &hosted.did,
        hosted.visibility,
        RefsPushCommit {
            next_refs: snapshot,
            ref_updates: vec![ref_update.clone()],
            new_default_branch: None,
            pack: None,
            objects: Vec::new(),
            commits: Vec::new(),
            index_key: None,
        },
    )
    .await?;

    commit::emit_push_event_best_effort(
        svc,
        &hosted.did,
        hosted.visibility,
        actor,
        &[ref_update],
        &[],
    )
    .await;

    Ok(EmptyObject {})
}

/// Authorizes an `org.tangled.git.receivePack` auth probe for `actor` on
/// `hosted`.
pub async fn authorize_receive_pack_probe(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
) -> CoreResult<EmptyObject> {
    if !policy::can_push_repo(svc, hosted, actor).await? {
        return Err(WireError::forbidden(
            "actor is not authorized to push to this repository",
        ));
    }

    Ok(EmptyObject {})
}

/// Authorizes an `org.tangled.git.uploadPack` auth probe for `actor` on
/// `hosted`.
pub async fn authorize_upload_pack_probe(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
) -> CoreResult<EmptyObject> {
    if !policy::can_read_repo_for_method(svc, hosted, Some(actor), Some(UploadPackProbe::NSID))
        .await?
    {
        return Err(WireError::repo_not_found(
            "repository not found on this knot",
        ));
    }

    Ok(EmptyObject {})
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::executor::block_on;
    use http::{HeaderMap, StatusCode};
    use prusik_atproto::{K256Signer, did_document};
    use prusik_ports::{
        Clock, FirehoseHub, HttpClient, HttpResponse, ObjectStore, RegistryStore, RepoMetaStore,
        Signer, portable_async_trait,
    };
    use prusik_testutil::{
        ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
        ok_bytes_response,
    };
    use prusik_types::{ObjectFormat, Tid};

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

    #[test]
    fn delete_repo_pds_declaration_check_uses_xrpc_client_semantics() {
        let clock = Arc::new(ManualClock::new(1_780_500_000_000_000));
        let owner = AccountDid::new("did:plc:owner1234567890abcdefghi").unwrap();
        let owner_signer = K256Signer::from_slice(&[2u8; 32]).unwrap();
        let owner_did_doc = did_document(
            owner.as_str(),
            &owner_signer.public_key_compressed(),
            &Url::parse("https://pds.example.com").unwrap(),
        );
        let owner_did_bytes = Bytes::from(serde_json::to_vec(&owner_did_doc).unwrap());

        let http = Arc::new(MockHttpClient::new());
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_clone = Arc::clone(&mode);
        let owner_doc_clone = owner_did_bytes.clone();
        http.set_handler(move |req| {
            if req.url.host_str() == Some("plc.directory") {
                return Some(Ok(ok_bytes_response(owner_doc_clone.clone())));
            }
            if req.url.host_str() == Some("pds.example.com")
                && req.url.path() == "/xrpc/com.atproto.repo.getRecord"
            {
                return match mode_clone.load(Ordering::SeqCst) {
                    0 => Some(Ok(ok_bytes_response(Bytes::from_static(
                        b"{\"uri\":\"at://x\",\"value\":{}}",
                    )))),
                    1 => Some(Ok(HttpResponse {
                        status: StatusCode::BAD_REQUEST,
                        headers: HeaderMap::new(),
                        body: Bytes::from_static(b"{\"error\":\"RecordNotFound\"}"),
                    })),
                    _ => Some(Err(PortError::Timeout("pds timed out".to_owned()))),
                };
            }
            None
        });

        let mut cfg = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        cfg.plc_url = "https://plc.directory".to_owned();
        let svc = KnotService::new(
            cfg,
            KnotPorts {
                objects: Arc::new(MemObjectStore::new()) as Arc<dyn ObjectStore>,
                meta: Arc::new(MemRepoMetaStore::with_clock(
                    Arc::clone(&clock) as Arc<dyn Clock>
                )) as Arc<dyn RepoMetaStore>,
                registry: Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>))
                    as Arc<dyn RegistryStore>,
                firehose: Arc::new(NoopFirehose) as Arc<dyn FirehoseHub>,
                http: Arc::clone(&http) as Arc<dyn HttpClient>,
                clock: clock as Arc<dyn Clock>,
                entropy: Arc::new(SeededEntropy::new(13)),
                signer: Arc::new(K256Signer::from_slice(&[7u8; 32]).unwrap()) as Arc<dyn Signer>,
            },
        )
        .unwrap();

        block_on(async {
            let repo_did = RepoDid::new("did:plc:pubrepo1234567890abcdefg").unwrap();
            let repo_name = RepoName::new("demo").unwrap();
            let hosted = HostedRepo {
                did: repo_did,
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
            svc.registry.register_repo(hosted.clone()).await.unwrap();
            svc.meta.create_repo(hosted.clone()).await.unwrap();

            // 2xx from PDS -> 409 Conflict
            mode.store(0, Ordering::SeqCst);
            let err_conflict = delete_repo(&svc, &owner, &hosted, false).await.unwrap_err();
            assert_eq!(err_conflict.status(), StatusCode::CONFLICT);

            // Transport error from PDS -> propagated via
            // WireError::from(PortError)
            mode.store(2, Ordering::SeqCst);
            let err_timeout = delete_repo(&svc, &owner, &hosted, false).await.unwrap_err();
            assert_eq!(err_timeout.status(), StatusCode::SERVICE_UNAVAILABLE);

            // Non-2xx (400 RecordNotFound) -> proceeds with delete
            mode.store(1, Ordering::SeqCst);
            let deleted = delete_repo(&svc, &owner, &hosted, false).await.unwrap();
            assert_eq!(deleted, EmptyObject {});
            assert!(svc.registry.get_repo(&hosted.did).await.unwrap().is_none());
        });
    }
}
