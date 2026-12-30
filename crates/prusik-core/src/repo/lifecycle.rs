//! Repository lifecycle endpoints, storage quota accounting, and Git auth
//! probes.

use std::collections::BTreeSet;

use bytes::Bytes;
use prusik_atproto::{KeyCodec, multikey_secp256k1, prepare_repo_did, submit_plc_operation};
use prusik_atrepo::account_frame;
use prusik_ports::{
    HostedRepo, HttpRequest, PortError, RefSnapshot, RefUpdate, RemoteSyncAuth, RepoPatch,
    SwapCondition,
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
use serde::Deserialize;
use url::Url;

use crate::KnotService;
use crate::atproto::commit::{RefsPushCommit, put_record_write};
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::git::compute::sync_repo_storage_bytes;
use crate::git::imports::PreparedSource;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

const CREATE_REPO_NSID: &str = "org.tangled.repo.createRepo";
const DELETE_REPO_NSID: &str = "org.tangled.repo.deleteRepo";
const SET_DEFAULT_BRANCH_NSID: &str = "org.tangled.git.setDefaultBranch";
const DELETE_BRANCH_NSID: &str = "org.tangled.git.deleteBranch";
const RECEIVE_PACK_NSID: &str = "org.tangled.git.receivePack";
const UPLOAD_PACK_NSID: &str = "org.tangled.git.uploadPack";

#[derive(Deserialize)]
struct CreateRepoInput {
    name: String,
    #[serde(default)]
    did: Option<String>,
    #[serde(rename = "defaultBranch", default)]
    default_branch: Option<String>,
    #[serde(default)]
    spindle: Option<AccountDid>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    website: Option<Url>,
    #[serde(default)]
    topics: Option<Vec<String>>,
    #[serde(default)]
    source: Option<ManifestSource>,
    #[serde(rename = "retryImport", default)]
    retry_import: Option<bool>,
    #[serde(default)]
    private: Option<bool>,
}

#[derive(Deserialize)]
struct DeleteRepoInput {
    repo: String,
    #[serde(default)]
    force: Option<bool>,
}

#[derive(Deserialize)]
struct SetDefaultBranchInput {
    repo: String,
    branch: String,
}

#[derive(Deserialize)]
struct DeleteBranchInput {
    repo: String,
    branch: String,
}

#[derive(Deserialize)]
struct GitAuthProbeInput {
    repo: String,
}

impl KnotService {
    // -----------------------------------------------------------------------
    // Storage quota enforcement & usage sync
    // -----------------------------------------------------------------------

    /// Enforces configured per-repository and per-owner storage byte quotas
    /// before accepting incoming pack, LFS, or blob writes.
    pub(crate) async fn enforce_storage_quota(
        &self,
        repo: &HostedRepo,
        incoming_bytes: u64,
    ) -> CoreResult<()> {
        let quota = self.config.storage_quota;
        if quota.max_repo_bytes.is_none() && quota.max_owner_bytes.is_none() {
            return Ok(());
        }
        if quota.max_repo_bytes.is_some() {
            let current = self.meta.storage_usage(&repo.did).await?;
            let projected = current.total_bytes().saturating_add(incoming_bytes);
            if !quota.allows_repo_bytes(projected) {
                return Err(CoreError::new(WireError::quota_exceeded(format!(
                    "repository storage quota exceeded ({projected} bytes)"
                ))));
            }
        }
        if quota.max_owner_bytes.is_some() {
            let current_owner = self.registry.owner_storage_bytes(&repo.owner).await?;
            let projected = current_owner.saturating_add(incoming_bytes);
            if !quota.allows_owner_bytes(projected) {
                return Err(CoreError::new(WireError::quota_exceeded(format!(
                    "owner storage quota exceeded ({projected} bytes)"
                ))));
            }
        }
        Ok(())
    }

    /// Best-effort sync of a repository's exact `StorageUsage::total_bytes`
    /// into [`prusik_ports::RegistryStore::update_repo_storage_bytes`].
    pub(crate) async fn sync_repo_storage_bytes(&self, repo: &RepoDid) {
        sync_repo_storage_bytes(self.meta.as_ref(), self.registry.as_ref(), repo).await;
    }

    /// `POST /xrpc/org.tangled.repo.createRepo` (`SingleUse` JWT, `aud =
    /// knot`).
    pub(crate) async fn create_repo(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[CREATE_REPO_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.require_can_create_repo(&auth.issuer).await?;

        let input: CreateRepoInput = parse_json_body(&req.body)?;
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
                let (plan, stored) = self
                    .validate_and_prepare_source(src, visibility, &auth.issuer)
                    .await?;
                (Some(plan), stored)
            }
            None => (None, None),
        };

        if retry_import {
            let Some(plan) = prepared_source else {
                return Err(CoreError::new(WireError::invalid_request(
                    "retrying a private import needs a source url with fresh credentials",
                )));
            };
            let is_auth_remote = matches!(
                &plan,
                PreparedSource::RemoteGit { auth, .. } if !matches!(auth, RemoteSyncAuth::None)
            );
            if !is_auth_remote {
                return Err(CoreError::new(WireError::invalid_request(
                    "retrying a private import needs a source url with fresh credentials",
                )));
            }
            let existing = self
                .registry
                .get_repo_by_name(&auth.issuer, rkey.as_str())
                .await?
                .ok_or_else(|| {
                    CoreError::new(WireError::repo_not_found(
                        "repository not found on this knot",
                    ))
                })?;
            self.execute_prepared_source(&existing, plan).await?;
            let key = multikey_secp256k1(&self.signer.public_key_compressed());
            return Ok(CoreResponse::ok_json(&serde_json::json!({
                "did": existing.did.as_str(),
                "key": key,
            })));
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

        if self
            .registry
            .get_repo_by_name(&auth.issuer, rkey.as_str())
            .await?
            .is_some()
        {
            return Err(CoreError::new(WireError::conflict(format!(
                "repository {}/{} already exists on this knot",
                auth.issuer, repo_name
            ))));
        }

        let now = self.now_unix_seconds();
        let explicit_did = match input.did.as_deref() {
            Some(explicit) if !explicit.is_empty() => {
                let did = RepoDid::new(explicit)?;
                if did.as_str() == self.knot_id.as_str() {
                    return Err(CoreError::new(WireError::invalid_request(
                        "repo mustn't be knot's own identity",
                    )));
                }
                if self.registry.is_deleted(&did).await? {
                    return Err(CoreError::new(WireError::conflict(
                        "repository DID was previously deleted",
                    )));
                }
                if self.registry.get_repo(&did).await?.is_some() {
                    return Err(CoreError::new(WireError::conflict(
                        "repository DID already exists",
                    )));
                }
                let Some(reservation) = self.registry.get_reservation(&did, now).await? else {
                    return Err(CoreError::new(WireError::reservation_not_found(
                        "no active key reservation held by caller for this repo DID",
                    )));
                };
                if reservation.owner != auth.issuer {
                    return Err(CoreError::new(WireError::reservation_not_found(
                        "no active key reservation held by caller for this repo DID",
                    )));
                }
                let identity = self
                    .identities
                    .refresh(self.http.as_ref(), &AccountDid::from(&did))
                    .await
                    .map_err(|err| {
                        CoreError::new(WireError::invalid_request(format!(
                            "failed to verify reserved repo DID document: {err}"
                        )))
                    })?;
                if identity.signing_key.codec != KeyCodec::Secp256k1
                    || identity.signing_key.bytes != self.signer.public_key_compressed()
                {
                    return Err(CoreError::new(WireError::invalid_request(
                        "reserved repo DID #atproto key does not match this knot's signing key",
                    )));
                }
                let pds = identity.pds()?;
                if pds.as_str().trim_end_matches('/')
                    != self.config.service_url.as_str().trim_end_matches('/')
                {
                    return Err(CoreError::new(WireError::invalid_request(
                        "reserved repo DID #atproto_pds does not point to this knot",
                    )));
                }
                Some(did)
            }
            _ => None,
        };

        let object_format = match prepared_source.as_mut() {
            Some(plan) => self.resolve_source_object_format(plan).await,
            None => self.config.default_object_format,
        };

        let repo_did = match explicit_did {
            Some(did) => {
                if self
                    .registry
                    .take_reservation(&did, &auth.issuer, now)
                    .await?
                    .is_none()
                {
                    return Err(CoreError::new(WireError::reservation_not_found(
                        "no active key reservation held by caller for this repo DID",
                    )));
                }
                did
            }
            None => {
                let mut nonce = [0u8; 16];
                self.entropy.fill_bytes(&mut nonce)?;
                let prepared =
                    prepare_repo_did(self.signer.as_ref(), &self.config.service_url, &nonce)?;

                if let Some(plc_url) = self.config.plc_submission_url() {
                    submit_plc_operation(
                        self.http.as_ref(),
                        &plc_url,
                        &prepared.did,
                        &prepared.operation,
                    )
                    .await?;
                }
                prepared.did
            }
        };

        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner: auth.issuer.clone(),
            rkey: rkey.clone(),
            name: repo_name.clone(),
            object_format,
            visibility,
            contribution_policy: default_contribution_policy,
            default_branch: default_branch.clone(),
            description: input.description,
            created_at_secs: now.get(),
        };

        self.registry.register_repo(hosted.clone()).await?;
        if let Err(err) = self.meta.create_repo(hosted.clone()).await {
            if let Err(rollback_err) = self.registry.delete_repo(&repo_did).await {
                tracing::warn!(
                    repo = %repo_did,
                    error = %rollback_err,
                    "failed to roll back registry entry after meta.create_repo error"
                );
            }
            return Err(CoreError::from(err));
        }

        let manifest_record = ManifestRecord::new(
            auth.issuer.clone(),
            repo_name,
            manifest_meta,
            now,
            auth.issuer.clone(),
        )?;
        let manifest_body = manifest_record.body()?;
        let refs_record = RefsRecord::new(default_branch, Vec::new());
        let refs_body = refs_record.to_record_body()?;

        let mut writes = vec![
            put_record_write(
                manifest_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                manifest_body.cid(),
                Bytes::from(manifest_body.into_bytes()),
            ),
            put_record_write(
                git_refs_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                refs_body.cid(),
                Bytes::from(refs_body.into_bytes()),
            ),
        ];

        if visibility == Visibility::Private {
            let blocks_body = IndexerBlocksRecord::empty(now, auth.issuer.clone()).body()?;
            writes.push(put_record_write(
                indexer_blocks_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                blocks_body.cid(),
                Bytes::from(blocks_body.into_bytes()),
            ));

            let mut seen_indexers = BTreeSet::new();
            for indexer in &self.config.trusted_indexers {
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
                    IndexerAllowRecord::default_for_seeding(now, auth.issuer.clone()).body()?;
                writes.push(put_record_write(
                    indexer_allow_collection(),
                    rkey,
                    SwapCondition::MustNotExist,
                    allow_body.cid(),
                    Bytes::from(allow_body.into_bytes()),
                ));
            }
        }

        self.commit_records_and_notify(
            &repo_did,
            visibility,
            writes,
            Some((&auth.issuer, now)),
            visibility == Visibility::Public,
        )
        .await?;

        if let Some(plan) = prepared_source {
            self.execute_prepared_source(&hosted, plan).await?;
        }

        let key = multikey_secp256k1(&self.signer.public_key_compressed());
        Ok(CoreResponse::ok_json(&serde_json::json!({
            "did": repo_did.as_str(),
            "key": key,
        })))
    }

    /// `POST /xrpc/org.tangled.repo.deleteRepo` (`SingleUse` JWT, `aud = knot |
    /// repo`).
    pub(crate) async fn delete_repo(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: DeleteRepoInput = parse_json_body(&req.body)?;
        let repo_did = RepoDid::new(&input.repo)?;
        let force = input.force.unwrap_or(false);

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[DELETE_REPO_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        let Some(hosted) = self.registry.get_repo(&repo_did).await? else {
            // Idempotent delete: already absent -> 200 {} per #4 §4.
            return Ok(CoreResponse::ok_json(&serde_json::json!({})));
        };

        let is_admin = self.is_admin(&auth.issuer);
        self.ensure_not_blocked(&auth.issuer).await?;
        let is_owner = auth.issuer == hosted.owner;
        if force && !is_admin {
            return Err(CoreError::new(WireError::forbidden(
                "only knot administrators may force-delete a repository",
            )));
        }
        if !is_owner && !is_admin {
            return Err(CoreError::new(WireError::forbidden(
                "only the repository owner or a knot administrator may delete this repository",
            )));
        }

        if !force && hosted.visibility == Visibility::Public {
            self.ensure_owner_pds_declaration_absent(&hosted).await?;
        }

        // Clean up stored packs, ATProto blobs, and LFS objects for this repo.
        for prefix in [
            format!("packs/{}/", hosted.did),
            format!("blobs/{}/", hosted.did),
            format!("lfs/{}/", hosted.did),
        ] {
            self.delete_object_prefix(&prefix).await?;
        }

        let prev_rev = self
            .meta
            .head(&hosted.did)
            .await
            .ok()
            .flatten()
            .map(|h| h.head.rev);
        let (active_space_leases, max_lease_version) = if hosted.visibility == Visibility::Private {
            self.snapshot_space_deletion_state(&hosted.did).await
        } else {
            (Vec::new(), 0)
        };
        match self.meta.delete_repo(&hosted.did).await {
            Ok(()) | Err(PortError::NotFound(_)) => {}
            Err(err) => return Err(CoreError::from(err)),
        }
        if let Err(err) = self
            .registry
            .update_repo_storage_bytes(&hosted.did, 0)
            .await
        {
            tracing::warn!(
                repo = %hosted.did,
                error = %err,
                "failed to zero repo storage bytes before deleting registry entry"
            );
        }
        self.registry.delete_repo(&hosted.did).await?;

        if hosted.visibility == Visibility::Private {
            self.deliver_space_deleted_notices(&hosted.did, active_space_leases, max_lease_version)
                .await;
        } else {
            let time = self.now_rfc3339();
            let rev = self.next_tid_after(prev_rev);
            self.deliver_public_frame_best_effort(
                &hosted.did,
                &rev,
                "account(deleted)",
                account_frame(0, hosted.did.as_str(), false, Some("deleted"), &time),
            )
            .await;
        }

        Ok(CoreResponse::ok_json(&serde_json::json!({})))
    }

    async fn ensure_owner_pds_declaration_absent(&self, repo: &HostedRepo) -> CoreResult<()> {
        let Ok(identity) = self
            .identities
            .resolve(self.http.as_ref(), &repo.owner)
            .await
        else {
            // If owner DID cannot be resolved, allow deletion rather than
            // wedging permanently.
            return Ok(());
        };
        let Some(pds) = identity.pds.as_ref() else {
            return Ok(());
        };
        let base = pds.as_str().trim_end_matches('/');
        let query = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("repo", repo.owner.as_str());
            serializer.append_pair("collection", "org.tangled.repo.declaration");
            serializer.append_pair("rkey", repo.rkey.as_str());
            serializer.finish()
        };
        let Ok(url) = Url::parse(&format!("{base}/xrpc/com.atproto.repo.getRecord?{query}")) else {
            return Ok(());
        };
        let resp = self.http.execute(HttpRequest::get(url)).await?;
        if resp.status.is_success() {
            return Err(CoreError::new(WireError::conflict(
                "repository declaration still exists on owner's PDS; delete it first or use force",
            )));
        }
        Ok(())
    }

    async fn delete_object_prefix(&self, prefix: &str) -> CoreResult<()> {
        let mut cursor: Option<String> = None;
        loop {
            let page = self.objects.list(prefix, cursor.as_deref(), 500).await?;
            if !page.objects.is_empty() {
                let keys: Vec<String> = page.objects.into_iter().map(|o| o.key).collect();
                self.objects.delete_batch(&keys).await?;
            }
            match page.next_cursor {
                Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(())
    }

    /// `POST /xrpc/org.tangled.git.setDefaultBranch` (`SingleUse` JWT, `aud =
    /// repo`).
    pub(crate) async fn set_default_branch(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: SetDefaultBranchInput = parse_json_body(&req.body)?;
        let repo_did = RepoDid::new(&input.repo)?;
        let branch = BranchName::new(&input.branch)?;

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::RepoOnly(&repo_did),
                &[SET_DEFAULT_BRANCH_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        self.ensure_not_blocked(&auth.issuer).await?;
        if auth.issuer != hosted.owner {
            return Err(CoreError::new(WireError::forbidden(
                "only the repository owner can change the default branch",
            )));
        }

        let mut snapshot = self.meta.list_refs(&repo_did).await?;
        let has_branches = snapshot.refs.keys().any(|r| r.is_head());
        if has_branches && !snapshot.refs.contains_key(&branch.head_ref()) {
            return Err(CoreError::new(WireError::not_found(format!(
                "branch {branch} does not exist"
            ))));
        }

        snapshot.default_branch = branch.clone();
        let refs_cid = self
            .commit_refs_push(
                &repo_did,
                hosted.visibility,
                RefsPushCommit {
                    next_refs: snapshot,
                    ref_updates: Vec::new(),
                    new_default_branch: Some(branch.clone()),
                    pack: None,
                    objects: Vec::new(),
                    commits: Vec::new(),
                },
            )
            .await?;

        let patch = RepoPatch {
            default_branch: Some(branch),
            ..RepoPatch::default()
        };
        self.registry.update_repo(&repo_did, patch).await?;

        Ok(CoreResponse::ok_json(&serde_json::json!({
            "uri": format!("at://{repo_did}/org.tangled.git.refs/self"),
            "cid": refs_cid.to_string(),
        })))
    }

    /// `POST /xrpc/org.tangled.git.deleteBranch` (`SingleUse` JWT, `aud = knot
    /// | repo`).
    pub(crate) async fn delete_branch(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: DeleteBranchInput = parse_json_body(&req.body)?;
        let repo_did = RepoDid::new(&input.repo)?;
        let branch = BranchName::new(&input.branch)?;

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[DELETE_BRANCH_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        if !self.can_push_repo(&hosted, &auth.issuer).await? {
            return Err(CoreError::new(WireError::forbidden(
                "only repository owners or collaborators can delete branches",
            )));
        }

        let mut snapshot = self.meta.list_refs(&repo_did).await?;
        if branch == snapshot.default_branch {
            return Err(CoreError::new(WireError::invalid_request(
                "cannot delete the repository's default branch",
            )));
        }
        let ref_name = branch.head_ref();
        let Some(old_oid) = snapshot.refs.remove(&ref_name) else {
            return Err(CoreError::new(WireError::not_found(format!(
                "branch {branch} does not exist"
            ))));
        };

        let ref_update = RefUpdate {
            name: ref_name,
            transition: RefTransition::Delete { old: old_oid },
        };
        self.commit_refs_push(
            &repo_did,
            hosted.visibility,
            RefsPushCommit {
                next_refs: snapshot,
                ref_updates: vec![ref_update.clone()],
                new_default_branch: None,
                pack: None,
                objects: Vec::new(),
                commits: Vec::new(),
            },
        )
        .await?;

        self.emit_push_event_best_effort(
            &repo_did,
            hosted.visibility,
            &auth.issuer,
            &[ref_update],
            &[],
        )
        .await;

        Ok(CoreResponse::ok_json(&serde_json::json!({})))
    }

    /// `POST /xrpc/org.tangled.git.receivePack` & `POST
    /// /xrpc/org.tangled.git.uploadPack` (`SingleUse` JWT auth probe endpoints
    /// per #4 §5).
    pub(crate) async fn git_auth_probe(
        &self,
        req: &CoreRequest,
        is_receive: bool,
    ) -> CoreResult<CoreResponse> {
        let input: GitAuthProbeInput = parse_json_body(&req.body)?;
        let repo_did = RepoDid::new(&input.repo)?;
        let allowed_lxm: &[&str] = if is_receive {
            &[RECEIVE_PACK_NSID]
        } else {
            &[UPLOAD_PACK_NSID, RECEIVE_PACK_NSID]
        };

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                allowed_lxm,
                ReplayMode::SingleUse,
            )
            .await?;

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        if is_receive {
            if !self.can_push_repo(&hosted, &auth.issuer).await? {
                return Err(CoreError::new(WireError::forbidden(
                    "actor is not authorized to push to this repository",
                )));
            }
        } else if !self
            .can_read_repo_for_method(&hosted, Some(&auth.issuer), Some(UPLOAD_PACK_NSID))
            .await?
        {
            return Err(CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            )));
        }

        Ok(CoreResponse::ok_json(&serde_json::json!({})))
    }
}

/// Applies `ref_updates` in-memory to a [`RefSnapshot`] to compute the
/// post-push ref state.
pub fn apply_ref_updates_preview(snapshot: &RefSnapshot, updates: &[RefUpdate]) -> RefSnapshot {
    let mut next = snapshot.clone();
    for upd in updates {
        match upd.transition {
            RefTransition::Create { new } | RefTransition::Advance { new, .. } => {
                next.refs.insert(upd.name.clone(), new);
            }
            RefTransition::Delete { .. } => {
                next.refs.remove(&upd.name);
            }
        }
    }
    next
}
