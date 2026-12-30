//! ATProto PDS Repo (`com.atproto.repo.*`), blob upload, social record writes,
//! and `org.tangled.review.submitPatch` endpoints.

use http::{StatusCode, header};
use prusik_atproto::{did_document, extract_auth_jwt, knot_did_document, parse_service_jwt};
use prusik_atrepo::{decode as decode_cbor, ipld_to_json};
use prusik_ports::{
    HostedRepo, ListRecordsQuery, PortError, PushCommitTx, PutOptions, RecordCommitTx, RefUpdate,
    RepoPatch, SocialStanding, StoredBlobMeta,
};
use prusik_social::{
    COLLABORATOR_COLLECTION, CREATE_RECORD_NSID, DELETE_RECORD_NSID, INDEXER_ALLOW_COLLECTION,
    INDEXER_BLOCKS_COLLECTION, PUT_RECORD_NSID, PreparedRecordWrite, SUBMIT_PATCH_NSID,
    SubmitPatchInput, UPLOAD_BLOB_NSID, WriteRecordInput, blob_object_key, plan_create_record,
    plan_delete_record, plan_put_record, plan_submit_patch, validate_upload_blob,
};
use prusik_types::{
    AccountDid, ContributionPolicy, RecordCid, RecordCollection, RecordRkey, RefTransition,
    RepoDid, RepoRole, ServiceDid, Visibility, WireError,
};
use serde_json::json;

use super::sync::{atproto_repo_not_found, parse_u32_clamped};
use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

const REPO_LIST_DEFAULT: u32 = 50;
const REPO_LIST_MAX: u32 = 100;

fn atproto_record_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::BAD_REQUEST,
        "RecordNotFound",
        "record not found",
    ))
}

impl KnotService {
    /// Resolves effective repository social standing by elevating configured
    /// knot administrators and blending knot-wide member/blocklist state from
    /// [`RegistryStore`].
    async fn resolve_social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> CoreResult<SocialStanding> {
        let mut standing = self.meta.social_standing(repo, actor).await?;
        if self.is_admin(actor) {
            standing.blocked = false;
            if matches!(standing.role, RepoRole::Stranger | RepoRole::Member) {
                standing.role = RepoRole::KnotAdmin { is_member: true };
            }
        } else {
            if self.registry.is_blocked(actor).await? {
                standing.blocked = true;
            }
            if standing.role == RepoRole::Stranger && self.registry.is_member(actor).await? {
                standing.role = RepoRole::Member;
            }
        }
        Ok(standing)
    }

    /// Validates, stores, and registers an uploaded ATProto blob for `hosted`,
    /// enforcing storage quotas and updating owner byte accounting.
    pub(crate) async fn upload_and_register_blob(
        &self,
        hosted: &HostedRepo,
        req: &CoreRequest,
    ) -> CoreResult<CoreResponse> {
        self.enforce_storage_quota(hosted, req.body.len() as u64)
            .await?;

        let content_type_hint = req.header_str(&header::CONTENT_TYPE);
        let claimed = validate_upload_blob(&req.body, content_type_hint)?;
        let key = blob_object_key(&hosted.did, claimed.cid);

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

        let head = self.meta.head(&hosted.did).await?;
        self.meta
            .register_blob(
                &hosted.did,
                StoredBlobMeta {
                    cid: claimed.cid,
                    mime_type: claimed.mime_type.clone(),
                    size: claimed.size,
                    rev: head.map(|h| h.head.rev),
                    created_at_secs: self.clock.now_unix_seconds(),
                },
            )
            .await?;
        self.sync_repo_storage_bytes(&hosted.did).await;

        Ok(CoreResponse::ok_json(&json!({ "blob": claimed })))
    }

    // -----------------------------------------------------------------------
    // com.atproto.repo.* (read)
    // -----------------------------------------------------------------------

    /// `GET /xrpc/com.atproto.repo.getRecord?repo=...&collection=...&rkey=...&
    /// cid?`
    pub(crate) async fn repo_get_record(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.getRecord")
            .await?;
        let col_raw = req
            .query_param("collection")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request("missing collection parameter"))
            })?;
        let rkey_raw = req
            .query_param("rkey")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing rkey parameter")))?;
        let collection = RecordCollection::new(&col_raw)?;
        let rkey = RecordRkey::new(&rkey_raw)?;

        let stored = self
            .meta
            .record(&repo.did, &collection, &rkey)
            .await?
            .ok_or_else(atproto_record_not_found)?;

        if let Some(want_cid_raw) = req.query_param("cid").filter(|s| !s.is_empty()) {
            let want_cid = RecordCid::parse(&want_cid_raw).ok_or_else(|| {
                CoreError::new(WireError::invalid_request("invalid cid parameter"))
            })?;
            if stored.cid != want_cid {
                return Err(atproto_record_not_found());
            }
        }

        let ipld = decode_cbor(&stored.body)?;
        let value = ipld_to_json(&ipld);

        let resp = CoreResponse::ok_json(&json!({
            "uri": format!("at://{}/{collection}/{rkey}", repo.did),
            "cid": stored.cid.to_string(),
            "value": value,
        }));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.repo.listRecords?repo=...&collection=...&limit?&
    /// cursor?&reverse?`
    pub(crate) async fn repo_list_records(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.listRecords")
            .await?;
        let col_raw = req
            .query_param("collection")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request("missing collection parameter"))
            })?;
        let collection = RecordCollection::new(&col_raw)?;
        let limit = parse_u32_clamped(
            req.query_param("limit").as_deref(),
            REPO_LIST_DEFAULT,
            REPO_LIST_MAX,
        )?;
        let cursor = req.query_param("cursor").filter(|s| !s.is_empty());
        let reverse = req
            .query_param("reverse")
            .is_some_and(|v| v == "true" || v == "1");

        let mut rows = self
            .meta
            .list_records(
                &repo.did,
                ListRecordsQuery {
                    collection: collection.clone(),
                    limit: limit.saturating_add(1),
                    cursor,
                    reverse,
                },
            )
            .await?;

        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);

        let mut records = Vec::with_capacity(rows.len());
        let mut last_rkey: Option<String> = None;
        for row in rows {
            let ipld = decode_cbor(&row.body)?;
            let value = ipld_to_json(&ipld);
            last_rkey = Some(row.rkey.as_str().to_owned());
            records.push(json!({
                "uri": format!("at://{}/{}/{}", repo.did, row.collection, row.rkey),
                "cid": row.cid.to_string(),
                "value": value,
            }));
        }

        let mut out = json!({ "records": records });
        if has_more && let Some(cursor_rkey) = last_rkey {
            out["cursor"] = json!(cursor_rkey);
        }
        let resp = CoreResponse::ok_json(&out);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.repo.describeRepo?repo=...`
    pub(crate) async fn repo_describe_repo(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let raw = req
            .query_param("repo")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing repo parameter")))?;

        if self.is_knot_subject(&raw) {
            let did_doc = knot_did_document(
                &self.knot_id,
                &self.signer.public_key_compressed(),
                &self.config.service_url,
            );
            return Ok(CoreResponse::ok_json(&json!({
                "did": self.knot_id.as_str(),
                "handle": self.config.hostname,
                "handleIsCorrect": false,
                "collections": [],
                "didDoc": did_doc,
            })));
        }

        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.describeRepo")
            .await?;
        let mut collections = self.meta.collections(&repo.did).await?;
        collections.sort();
        let col_names: Vec<&str> = collections.iter().map(RecordCollection::as_str).collect();
        let did_doc = did_document(
            repo.did.as_str(),
            &self.signer.public_key_compressed(),
            &self.config.service_url,
        );
        let resp = CoreResponse::ok_json(&json!({
            "did": repo.did.as_str(),
            "handle": "handle.invalid",
            "handleIsCorrect": false,
            "collections": col_names,
            "didDoc": did_doc,
        }));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    // -----------------------------------------------------------------------
    // com.atproto.repo.{createRecord,putRecord,deleteRecord,uploadBlob} +
    // submitPatch
    // -----------------------------------------------------------------------

    pub(crate) async fn social_record_write(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResult<CoreResponse> {
        let input: WriteRecordInput = parse_json_body(&req.body)?;
        let repo_did = input.repo.clone();
        let collection_str = input.collection.clone();

        // Knot-level governance records (`org.tangled.knot.member`,
        // `org.tangled.knot.block`) target the knot's own DID.
        if repo_did.as_str() == self.knot_id.as_str() {
            return self.handle_knot_governance_record(req, nsid, input).await;
        }

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[nsid],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self
            .registry
            .get_repo(&repo_did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        // Private repositories must never accept social writes from
        // unauthorized outsiders, leased indexers, or spindles.
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), true)
            .await?;

        // Refuse adding a blocked account as a repository collaborator.
        if collection_str == COLLABORATOR_COLLECTION && nsid == CREATE_RECORD_NSID {
            let subj_raw = input.rkey.as_deref().filter(|s| !s.is_empty()).or_else(|| {
                input
                    .record
                    .as_ref()
                    .and_then(|v| v.get("subject"))
                    .and_then(serde_json::Value::as_str)
            });
            if let Some(raw) = subj_raw
                && let Ok(subject) = AccountDid::new(raw)
                && self.is_account_blocked(&subject).await?
            {
                return Err(CoreError::new(WireError::blocked(
                    "blocked accounts cannot be added as collaborators",
                )));
            }
        }

        let now = self.now_unix_seconds();
        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;
        let prepared_write = match nsid {
            CREATE_RECORD_NSID => {
                plan_create_record(
                    input,
                    &auth.issuer,
                    standing,
                    now,
                    || self.next_tid(),
                    self.meta.as_ref(),
                    self.objects.as_ref(),
                )
                .await?
            }
            PUT_RECORD_NSID => {
                plan_put_record(
                    input,
                    &auth.issuer,
                    standing,
                    now,
                    self.meta.as_ref(),
                    self.objects.as_ref(),
                )
                .await?
            }
            DELETE_RECORD_NSID => {
                plan_delete_record(input, &auth.issuer, standing, self.meta.as_ref()).await?
            }
            _ => {
                return Err(CoreError::new(WireError::not_found(
                    "unknown record write procedure",
                )));
            }
        };

        // Verify `#tangled_indexer` on the resolved indexer DID document
        // (`knot2`'s `require_listening`) only after all local authorization,
        // schema, blocklist, and CAS checks have passed.
        if collection_str == INDEXER_ALLOW_COLLECTION
            && matches!(nsid, CREATE_RECORD_NSID | PUT_RECORD_NSID)
        {
            let target_rkey = match &prepared_write {
                PreparedRecordWrite::Write(plan) => plan.address.rkey().as_str(),
                PreparedRecordWrite::NoOpExisting { address, .. } => address.rkey().as_str(),
            };
            let indexer_did = ServiceDid::new(target_rkey)?;
            self.require_indexer_listening(&indexer_did).await?;
        }

        match prepared_write {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                Ok(CoreResponse::ok_json(&json!({
                    "uri": address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                })))
            }
            PreparedRecordWrite::Write(plan) => {
                let publish = plan
                    .manifest_effects
                    .as_ref()
                    .is_some_and(|effects| effects.publish);
                let post_visibility = if publish {
                    Visibility::Public
                } else {
                    hosted.visibility
                };

                let writes = vec![plan.write];
                let prepared_commit = self
                    .prepare_at_commit(&repo_did, post_visibility, &writes)
                    .await?;

                let result = self
                    .meta
                    .commit_records(
                        &repo_did,
                        RecordCommitTx {
                            writes,
                            at_commit: prepared_commit.signed,
                            outbox: prepared_commit.notify.outbox.clone(),
                        },
                    )
                    .await?;

                if let Some(effects) = plan.manifest_effects
                    && (effects.policy.is_some()
                        || effects.publish
                        || effects.description.is_some())
                {
                    let patch = RepoPatch {
                        contribution_policy: effects.policy,
                        visibility: effects.publish.then_some(Visibility::Public),
                        description: effects.description,
                        ..RepoPatch::default()
                    };
                    self.meta.update_repo(&repo_did, patch.clone()).await?;
                    self.registry.update_repo(&repo_did, patch).await?;
                }

                if hosted.visibility == Visibility::Private
                    && (publish
                        || matches!(
                            collection_str.as_str(),
                            INDEXER_ALLOW_COLLECTION | INDEXER_BLOCKS_COLLECTION
                        ))
                    && let Err(err) = self.advance_lease_version(0).await
                {
                    tracing::warn!(
                        repo = %repo_did,
                        collection = collection_str.as_str(),
                        publish,
                        error = %err,
                        "failed to advance knot lease_version after private space policy change"
                    );
                }

                if publish {
                    self.emit_public_repo_onboarding(
                        &repo_did,
                        prepared_commit.notify.rev,
                        prepared_commit.notify.car_bytes,
                        prepared_commit.notify.outbox.as_ref(),
                    )
                    .await;
                } else {
                    self.deliver_commit_notifications(
                        &repo_did,
                        post_visibility,
                        &prepared_commit.notify,
                    )
                    .await;
                }

                if nsid == DELETE_RECORD_NSID {
                    if collection_str == COLLABORATOR_COLLECTION {
                        Ok(CoreResponse::ok_json(&json!({})))
                    } else {
                        Ok(CoreResponse::ok_json(&json!({
                            "commit": {
                                "cid": result.head.cid.to_string(),
                                "rev": result.head.rev.as_str(),
                            }
                        })))
                    }
                } else {
                    let cid = plan.cid.ok_or_else(|| {
                        CoreError::new(WireError::internal("missing cid on put/create write"))
                    })?;
                    Ok(CoreResponse::ok_json(&json!({
                        "uri": plan.address.at_uri(&repo_did).as_str(),
                        "cid": cid.to_string(),
                        "commit": {
                            "cid": result.head.cid.to_string(),
                            "rev": result.head.rev.as_str(),
                        },
                        "validationStatus": "valid",
                    })))
                }
            }
        }
    }

    /// `POST /xrpc/com.atproto.repo.uploadBlob` (`SingleUse` JWT, `aud = repo`,
    /// contributor).
    pub(crate) async fn repo_upload_blob(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth_hdr = req.header_str(&header::AUTHORIZATION).ok_or_else(|| {
            CoreError::new(WireError::auth_required("missing Authorization header"))
        })?;
        let token = extract_auth_jwt(auth_hdr, false).ok_or_else(|| {
            CoreError::new(WireError::auth_required("invalid Authorization header"))
        })?;
        let parsed_jwt = parse_service_jwt(&token)
            .map_err(|err| CoreError::new(WireError::auth_required(err.to_string())))?;
        let repo_did = match req.query_param("repo").filter(|s| !s.is_empty()) {
            Some(raw) => RepoDid::new(&raw)?,
            None => parsed_jwt
                .audience_repo()
                .map_err(|err| CoreError::new(WireError::auth_required(err.to_string())))?,
        };

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::RepoOnly(&repo_did),
                &[UPLOAD_BLOB_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self
            .registry
            .get_repo(&repo_did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), true)
            .await?;

        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;
        let allowed = !standing.blocked
            && (auth.issuer == hosted.owner
                || self.is_admin(&auth.issuer)
                || standing.role.can_push()
                || (hosted.visibility == Visibility::Public
                    && (standing.contribution_policy == ContributionPolicy::Anyone
                        || standing.contribution_policy.allows(standing.role))));
        if !allowed {
            return Err(CoreError::new(WireError::forbidden(
                "actor is not permitted to upload blobs to this repository",
            )));
        }

        self.upload_and_register_blob(&hosted, req).await
    }

    /// `POST /xrpc/org.tangled.review.submitPatch` (`SingleUse` JWT, `aud =
    /// knot | repo`).
    pub(crate) async fn submit_patch(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: SubmitPatchInput = parse_json_body(&req.body)?;
        let repo_did = input.repo.clone();

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[SUBMIT_PATCH_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), false)
            .await?;

        let now = self.now_unix_seconds();
        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;

        // Validate ACL, ticket authority, commit existence, ancestry,
        // sourceBranch, and keep-ref plan first so unauthorized callers never
        // probe Git objects.
        let prepared =
            plan_submit_patch(input, &auth.issuer, standing, now, self.meta.as_ref()).await?;

        match prepared {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                Ok(CoreResponse::ok_json(&json!({
                    "uri": address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                })))
            }
            PreparedRecordWrite::Write(plan) => {
                let current_refs = self.meta.list_refs(&repo_did).await?;
                let mut ref_updates: Vec<RefUpdate> = Vec::with_capacity(plan.keep_refs.len());
                for (keep_ref, oid) in plan.keep_refs {
                    match current_refs.refs.get(&keep_ref).copied() {
                        Some(existing) if existing == oid => {}
                        Some(existing) => ref_updates.push(RefUpdate {
                            name: keep_ref,
                            transition: RefTransition::Advance {
                                old: existing,
                                new: oid,
                            },
                        }),
                        None => ref_updates.push(RefUpdate {
                            name: keep_ref,
                            transition: RefTransition::Create { new: oid },
                        }),
                    }
                }

                let writes = vec![plan.write];
                let prepared_commit = self
                    .prepare_at_commit(&repo_did, hosted.visibility, &writes)
                    .await?;

                let result = self
                    .meta
                    .commit_push(
                        &repo_did,
                        PushCommitTx {
                            ref_updates,
                            new_default_branch: None,
                            pack: None,
                            objects: Vec::new(),
                            commits: Vec::new(),
                            record_writes: writes,
                            at_commit: Some(prepared_commit.signed),
                            outbox: prepared_commit.notify.outbox.clone(),
                        },
                    )
                    .await?;

                self.deliver_commit_notifications(
                    &repo_did,
                    hosted.visibility,
                    &prepared_commit.notify,
                )
                .await;

                let cid = plan.cid.ok_or_else(|| {
                    CoreError::new(WireError::internal("missing patch record cid"))
                })?;
                let mut out = json!({
                    "uri": plan.address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                });
                if let Some(head) = result.commit_head {
                    out["commit"] = json!({
                        "cid": head.cid.to_string(),
                        "rev": head.rev.as_str(),
                    });
                }
                Ok(CoreResponse::ok_json(&out))
            }
        }
    }
}
