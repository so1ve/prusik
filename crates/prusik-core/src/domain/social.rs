//! Pure HTTP-free domain logic for Tangled 1.0 social records, ATProto blob
//! uploads, record version history, and patch submissions.

use std::collections::BTreeSet;

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    HostedRepo, ListRecordVersionsQuery, ListRecordsQuery, PortError, PushCommitTx, PutOptions,
    RecordWriteKind, RefUpdate, RepoPatch, StoredBlobMeta, SwapCondition,
};
use prusik_protocol::xrpc::NotFoundStyle;
use prusik_protocol::xrpc::types::{CommitMeta, CreateRecordOut, DeleteRecordOut, EmptyObject};
use prusik_social::{
    COLLABORATOR_COLLECTION, ClaimedBlob, INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION,
    PreparedRecordWrite, SocialActor, SubmitPatchInput, TICKET_COLLECTION, WriteRecordInput,
    blob_object_key, decode_indexer_blocks, indexer_allow_collection, indexer_blocks_collection,
    is_versioned_social_collection, plan_create_record, plan_delete_record, plan_put_record,
    plan_submit_patch, validate_upload_blob,
};
use prusik_types::{
    AccountDid, AtUri, ContributionPolicy, RecordAddress, RecordCollection, RecordRkey,
    RefTransition, RepoDid, ServiceDid, Visibility, WireError,
};
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::KnotService;
use crate::access::policy;
use crate::domain::spaces;
use crate::http_types::CoreResult;
use crate::store::commit;

pub const RECORD_VERSIONS_DEFAULT: u32 = 100;
pub const RECORD_VERSIONS_MAX: u32 = 500;
const MAX_TICKET_CREATE_RETRIES: usize = 3;

/// Response payload for `com.atproto.repo.uploadBlob` and
/// `org.tangled.temp.server.uploadBlob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UploadBlobOut {
    pub blob: ClaimedBlob,
}

/// Single historical version entry returned by
/// `org.tangled.repo.listRecordVersions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordVersionEntry {
    pub change_id: String,
    pub editor: AccountDid,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

/// Paginated response payload for `org.tangled.repo.listRecordVersions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListRecordVersionsOut {
    pub uri: String,
    pub total: usize,
    pub versions: Vec<RecordVersionEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// ATProto repository record mutation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordWriteOp {
    Create,
    Put,
    Delete,
}

/// Wire response produced by [`write_repo_record`] and [`submit_patch`],
/// preserving `x-tngl-change`, `commit`, `validationStatus`, and `{}` on
/// collaborator deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordWriteOutcome {
    Created(CreateRecordOut),
    Deleted(DeleteRecordOut),
    Empty,
}

impl Serialize for RecordWriteOutcome {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Created(out) => out.serialize(serializer),
            Self::Deleted(out) => out.serialize(serializer),
            Self::Empty => EmptyObject {}.serialize(serializer),
        }
    }
}

/// Parses an AT-URI of the form `at://<repo>/<collection>/<rkey>`.
pub fn parse_record_at_uri(raw: &str) -> CoreResult<(RepoDid, RecordCollection, RecordRkey)> {
    let uri = AtUri::new(raw)?;
    let (repo, addr) = RecordAddress::parse_at_uri(&uri).map_err(|_| {
        WireError::invalid_request("uri must have the form at://<repo>/<collection>/<rkey>")
    })?;

    Ok((repo, addr.collection().clone(), addr.rkey().clone()))
}

/// Parses the optional `cursor` integer offset for
/// `org.tangled.repo.listRecordVersions`.
pub fn parse_versions_offset(raw: Option<&str>) -> CoreResult<usize> {
    match raw {
        None | Some("") => Ok(0),
        Some(s) => s
            .parse::<usize>()
            .map_err(|_| WireError::invalid_request("cursor must be an integer")),
    }
}

/// Parses the optional `order` (`asc` | `desc`) parameter for
/// `org.tangled.repo.listRecordVersions`, returning `true` for descending
/// (newest-first) order.
pub fn parse_versions_order(raw: Option<&str>) -> CoreResult<bool> {
    match raw {
        None | Some("") | Some("asc") => Ok(false),
        Some("desc") => Ok(true),
        Some(_) => Err(WireError::invalid_request("order must be 'asc' or 'desc'")),
    }
}

/// Validates, stores, and registers an uploaded ATProto blob for `hosted`,
/// enforcing storage quotas and syncing repository byte accounting.
pub async fn upload_and_register_blob(
    svc: &KnotService,
    hosted: &HostedRepo,
    body: Bytes,
    content_type_hint: Option<&str>,
) -> CoreResult<UploadBlobOut> {
    svc.enforce_storage_quota(hosted, body.len() as u64).await?;

    let claimed = validate_upload_blob(&body, content_type_hint)?;
    let key = blob_object_key(&hosted.did, claimed.cid);

    match svc
        .objects
        .put(
            &key,
            body,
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
            return Err(WireError::named(
                StatusCode::SERVICE_UNAVAILABLE,
                "BlobStoreFull",
                msg,
            ));
        }
        Err(err) => return Err(WireError::from(err)),
    }

    let head = svc.meta.head(&hosted.did).await?;
    svc.meta
        .register_blob(
            &hosted.did,
            StoredBlobMeta {
                cid: claimed.cid,
                mime_type: claimed.mime_type.clone(),
                size: claimed.size,
                rev: head.map(|h| h.head.rev),
                created_at_secs: svc.clock.now_unix_seconds(),
            },
        )
        .await?;
    svc.sync_repo_storage_bytes(&hosted.did).await;

    Ok(UploadBlobOut { blob: claimed })
}

/// Authorizes `actor` for `com.atproto.repo.uploadBlob` on `hosted` and
/// persists the uploaded blob via [`upload_and_register_blob`].
pub async fn upload_blob(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    body: Bytes,
    content_type_hint: Option<&str>,
) -> CoreResult<UploadBlobOut> {
    policy::ensure_not_blocked(svc, actor).await?;
    policy::require_xrpc_member_read(svc, hosted, Some(actor), NotFoundStyle::AtprotoRepo400)
        .await?;

    let standing = policy::resolve_social_standing(svc, &hosted.did, actor).await?;
    let allowed = !standing.blocked
        && (actor == &hosted.owner
            || svc.is_admin(actor)
            || standing.role.can_push()
            || (hosted.visibility == Visibility::Public
                && (standing.contribution_policy == ContributionPolicy::Anyone
                    || standing.contribution_policy.allows(standing.role))));
    if !allowed {
        return Err(WireError::forbidden(
            "actor is not permitted to upload blobs to this repository",
        ));
    }

    upload_and_register_blob(svc, hosted, body, content_type_hint).await
}

/// Lists historical versions for a versioned Tangled social record
/// (`org.tangled.repo.listRecordVersions`), returning `404 NotFound` when no
/// versions exist.
pub async fn list_record_versions(
    svc: &KnotService,
    repo: &HostedRepo,
    uri: &str,
    query: ListRecordVersionsQuery,
) -> CoreResult<ListRecordVersionsOut> {
    if !is_versioned_social_collection(query.collection.as_str()) {
        return Err(WireError::invalid_request(format!(
            "{} isn't a collection this knot keeps version chains for",
            query.collection
        )));
    }

    let canonical_uri = format!(
        "at://{}/{}/{}",
        repo.did.as_str(),
        query.collection.as_str(),
        query.rkey.as_str()
    );
    let limit = query.limit;
    let offset = query.offset;

    let page = svc.meta.list_record_versions(&repo.did, query).await?;

    if !uri.is_empty() && uri != canonical_uri {
        tracing::debug!(
            raw_uri = %uri,
            canonical_uri = %canonical_uri,
            "canonicalized record version URI"
        );
    }

    if page.total == 0 {
        return Err(WireError::not_found(format!(
            "no record at {canonical_uri}"
        )));
    }

    let cursor = offset
        .checked_add(limit as usize)
        .filter(|&end| end < page.total)
        .map(|end| end.to_string());

    let versions = page
        .versions
        .into_iter()
        .map(|v| RecordVersionEntry {
            change_id: v.change_id,
            editor: v.editor,
            created_at: v.created_at,
            cid: v.cid.map(|c| c.to_string()),
        })
        .collect();

    Ok(ListRecordVersionsOut {
        uri: canonical_uri,
        total: page.total,
        versions,
        cursor,
    })
}

/// Validates, authorizes, commits, and notifies a repository social record
/// create, put, or delete mutation
/// (`com.atproto.repo.{createRecord,putRecord,deleteRecord}`).
pub async fn write_repo_record(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    op: RecordWriteOp,
    input: WriteRecordInput,
) -> CoreResult<RecordWriteOutcome> {
    policy::ensure_not_blocked(svc, actor).await?;
    // Private repositories must never accept social writes from unauthorized
    // outsiders, leased indexers, or spindles.
    policy::require_xrpc_member_read(svc, hosted, Some(actor), NotFoundStyle::AtprotoRepo400)
        .await?;

    let collection_str = input.collection.clone();

    // Refuse adding a blocked account as a repository collaborator.
    if collection_str == COLLABORATOR_COLLECTION && op == RecordWriteOp::Create {
        let subj_raw = input.rkey.as_deref().filter(|s| !s.is_empty()).or_else(|| {
            input
                .record
                .as_ref()
                .and_then(|v| v.get("subject"))
                .and_then(Value::as_str)
        });
        if let Some(raw) = subj_raw
            && let Ok(subject) = AccountDid::new(raw)
            && policy::is_account_blocked(svc, &subject).await?
        {
            return Err(WireError::blocked(
                "blocked accounts cannot be added as collaborators",
            ));
        }
    }

    let now = svc.now_unix_seconds();
    let standing = policy::resolve_social_standing(svc, &hosted.did, actor).await?;
    let retry_ticket_swap =
        op == RecordWriteOp::Create && collection_str == TICKET_COLLECTION && input.rkey.is_none();
    let max_attempts = if retry_ticket_swap {
        1 + MAX_TICKET_CREATE_RETRIES
    } else {
        1
    };

    let mut remaining_input = Some(input);
    for attempt in 0..max_attempts {
        let attempt_input = if attempt + 1 < max_attempts {
            remaining_input
                .as_ref()
                .expect("write input present before final attempt")
                .clone()
        } else {
            remaining_input
                .take()
                .expect("write input present on final attempt")
        };

        let social_actor = SocialActor {
            did: actor,
            standing,
        };
        let prepared_write = match op {
            RecordWriteOp::Create => {
                plan_create_record(
                    hosted,
                    attempt_input,
                    social_actor,
                    now,
                    || svc.next_tid(),
                    svc.meta.as_ref(),
                    svc.objects.as_ref(),
                )
                .await?
            }
            RecordWriteOp::Put => {
                plan_put_record(
                    hosted,
                    attempt_input,
                    social_actor,
                    now,
                    svc.meta.as_ref(),
                    svc.objects.as_ref(),
                )
                .await?
            }
            RecordWriteOp::Delete => {
                plan_delete_record(hosted, attempt_input, social_actor, svc.meta.as_ref()).await?
            }
        };

        // Verify `#tangled_indexer` on the resolved indexer DID document
        // (`knot2`'s `require_listening`) only after all local authorization,
        // schema, blocklist, and CAS checks have passed.
        if collection_str == INDEXER_ALLOW_COLLECTION
            && matches!(op, RecordWriteOp::Create | RecordWriteOp::Put)
        {
            let target_rkey = match &prepared_write {
                PreparedRecordWrite::Write(plan) => plan.address.rkey().as_str(),
                PreparedRecordWrite::NoOpExisting { address, .. } => address.rkey().as_str(),
            };
            let indexer_did = ServiceDid::new(target_rkey)?;
            policy::require_indexer_listening(svc, &indexer_did).await?;
        }

        match prepared_write {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                return Ok(RecordWriteOutcome::Created(CreateRecordOut {
                    uri: address.at_uri(&hosted.did).as_str().to_owned(),
                    cid: cid.to_string(),
                    commit: None,
                    validation_status: Some("valid".to_owned()),
                    change_id: None,
                }));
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
                let repo_patch = plan.manifest_effects.and_then(|effects| {
                    (effects.policy.is_some() || effects.publish || effects.description.is_some())
                        .then_some(RepoPatch {
                            contribution_policy: effects.policy,
                            visibility: effects.publish.then_some(Visibility::Public),
                            description: effects.description,
                            ..RepoPatch::default()
                        })
                });

                let is_lease_policy_change = hosted.visibility == Visibility::Private
                    && (publish
                        || matches!(
                            collection_str.as_str(),
                            INDEXER_ALLOW_COLLECTION | INDEXER_BLOCKS_COLLECTION
                        ));
                let mut affected_indexers = BTreeSet::new();
                let mut max_lease_ver = 0u64;
                if is_lease_policy_change {
                    match svc.meta.list_leases(&hosted.did).await {
                        Ok(leases) => {
                            for lease in leases {
                                max_lease_ver = max_lease_ver.max(lease.lease_version);
                                if lease.expires_at > now {
                                    affected_indexers.insert(lease.indexer);
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                repo = %hosted.did,
                                error = %err,
                                "failed to snapshot leases before private space policy change"
                            );
                        }
                    }

                    if collection_str == INDEXER_ALLOW_COLLECTION
                        && let Ok(indexer) = ServiceDid::new(plan.address.rkey().as_str())
                    {
                        affected_indexers.insert(indexer);
                    }
                    if collection_str == INDEXER_BLOCKS_COLLECTION {
                        affected_indexers.extend(svc.config.trusted_indexers.iter().cloned());
                        match policy::blocked_indexers_for_repo(svc, &hosted.did).await {
                            Ok(prev_blocked) => affected_indexers.extend(prev_blocked),
                            Err(err) => {
                                tracing::warn!(
                                    repo = %hosted.did,
                                    error = %err,
                                    "failed to read previous blocked indexers before blocks update"
                                );
                            }
                        }
                        if let RecordWriteKind::Put { body, .. } = &plan.write.kind
                            && let Ok(new_blocked) = decode_indexer_blocks(body)
                        {
                            affected_indexers.extend(new_blocked);
                        }
                    }
                }

                let mut writes = Vec::new();
                if hosted.visibility == Visibility::Private && publish {
                    let allow_col = indexer_allow_collection();
                    let mut cursor: Option<String> = None;
                    loop {
                        let page = svc
                            .meta
                            .list_records(
                                &hosted.did,
                                ListRecordsQuery {
                                    collection: allow_col.clone(),
                                    limit: 100,
                                    cursor: cursor.clone(),
                                    reverse: true,
                                },
                            )
                            .await?;
                        let page_len = page.len();
                        let mut next_cursor: Option<String> = None;
                        for rec in page {
                            let rkey_str = rec.rkey.as_str().to_owned();
                            if let Ok(indexer) = ServiceDid::new(&rkey_str) {
                                affected_indexers.insert(indexer);
                            }
                            writes.push(commit::delete_record_write(
                                allow_col.clone(),
                                rec.rkey,
                                SwapCondition::Any,
                            ));
                            next_cursor = Some(rkey_str);
                        }
                        if page_len < 100 {
                            break;
                        }
                        match next_cursor {
                            Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
                            _ => break,
                        }
                    }

                    let blocks_col = indexer_blocks_collection();
                    if svc
                        .meta
                        .record(&hosted.did, &blocks_col, &RecordRkey::self_key())
                        .await?
                        .is_some()
                    {
                        writes.push(commit::delete_record_write(
                            blocks_col,
                            RecordRkey::self_key(),
                            SwapCondition::Any,
                        ));
                    }
                }
                writes.push(plan.write);

                let committed = match spaces::commit_records_and_notify(
                    svc,
                    &hosted.did,
                    post_visibility,
                    writes,
                    Some((actor, now)),
                    repo_patch,
                    publish,
                )
                .await
                {
                    Ok(committed) => committed,
                    Err(err)
                        if retry_ticket_swap
                            && attempt + 1 < max_attempts
                            && err.code() == "InvalidSwap" =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                };

                if is_lease_policy_change {
                    spaces::notify_policy_lease_change(
                        svc,
                        &hosted.did,
                        &affected_indexers,
                        max_lease_ver,
                    )
                    .await;
                }

                if op == RecordWriteOp::Delete {
                    if collection_str == COLLABORATOR_COLLECTION {
                        return Ok(RecordWriteOutcome::Empty);
                    }
                    return Ok(RecordWriteOutcome::Deleted(DeleteRecordOut {
                        commit: Some(CommitMeta {
                            cid: committed.head.cid.to_string(),
                            rev: committed.head.rev.as_str().to_owned(),
                        }),
                        change_id: committed.last_change_id,
                    }));
                }

                let cid = plan
                    .cid
                    .ok_or_else(|| WireError::internal("missing cid on put/create write"))?;

                return Ok(RecordWriteOutcome::Created(CreateRecordOut {
                    uri: plan.address.at_uri(&hosted.did).as_str().to_owned(),
                    cid: cid.to_string(),
                    commit: Some(CommitMeta {
                        cid: committed.head.cid.to_string(),
                        rev: committed.head.rev.as_str().to_owned(),
                    }),
                    validation_status: Some("valid".to_owned()),
                    change_id: committed.last_change_id,
                }));
            }
        }
    }

    unreachable!("write_repo_record loop always executes at least once and returns")
}

/// Validates and atomically submits a review patch record together with its
/// `refs/tngl/keep/*` Git keep-ref pins (`org.tangled.review.submitPatch`).
pub async fn submit_patch(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    input: SubmitPatchInput,
) -> CoreResult<RecordWriteOutcome> {
    policy::ensure_not_blocked(svc, actor).await?;
    policy::require_xrpc_member_read(svc, hosted, Some(actor), NotFoundStyle::Repo404).await?;

    let now = svc.now_unix_seconds();
    let standing = policy::resolve_social_standing(svc, &hosted.did, actor).await?;

    // Validate ACL, ticket authority, commit existence, ancestry,
    // sourceBranch, and keep-ref plan first so unauthorized callers never
    // probe Git objects.
    let prepared = plan_submit_patch(
        hosted,
        input,
        SocialActor {
            did: actor,
            standing,
        },
        now,
        svc.meta.as_ref(),
    )
    .await?;

    match prepared {
        PreparedRecordWrite::NoOpExisting { address, cid } => {
            Ok(RecordWriteOutcome::Created(CreateRecordOut {
                uri: address.at_uri(&hosted.did).as_str().to_owned(),
                cid: cid.to_string(),
                commit: None,
                validation_status: Some("valid".to_owned()),
                change_id: None,
            }))
        }
        PreparedRecordWrite::Write(plan) => {
            let current_refs = svc.meta.list_refs(&hosted.did).await?;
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

            let mut writes = vec![plan.write];
            let prepared_commit = commit::prepare_at_commit(
                svc,
                &hosted.did,
                hosted.visibility,
                &mut writes,
                Some((actor, now)),
            )
            .await?;
            let change_id = prepared_commit.last_change_id;
            let head = prepared_commit.signed.head.clone();

            svc.meta
                .commit_push(
                    &hosted.did,
                    PushCommitTx {
                        ref_updates,
                        new_default_branch: None,
                        pack: None,
                        record_writes: writes,
                        at_commit: Some(prepared_commit.signed),
                        outbox: Some(prepared_commit.notify.outbox.clone()),
                    },
                )
                .await?;

            if hosted.visibility == Visibility::Public {
                commit::deliver_public_commit(svc, &hosted.did, &prepared_commit.notify, false)
                    .await;
            } else {
                spaces::notify_private_write(svc, &hosted.did, &prepared_commit.notify).await;
            }

            let cid = plan
                .cid
                .ok_or_else(|| WireError::internal("missing patch record cid"))?;

            Ok(RecordWriteOutcome::Created(CreateRecordOut {
                uri: plan.address.at_uri(&hosted.did).as_str().to_owned(),
                cid: cid.to_string(),
                commit: Some(CommitMeta {
                    cid: head.cid.to_string(),
                    rev: head.rev.as_str().to_owned(),
                }),
                validation_status: Some("valid".to_owned()),
                change_id,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_version_parsers_and_outcome_wire_shapes() {
        let (repo, col, rkey) = parse_record_at_uri(
            "at://did:plc:repo1234567890abcdefghij/org.tangled.track.ticket/3lubrptx57d22",
        )
        .unwrap();
        assert_eq!(repo.as_str(), "did:plc:repo1234567890abcdefghij");
        assert_eq!(col.as_str(), "org.tangled.track.ticket");
        assert_eq!(rkey.as_str(), "3lubrptx57d22");
        assert!(parse_record_at_uri("not-an-at-uri").is_err());

        assert_eq!(parse_versions_offset(None).unwrap(), 0);
        assert_eq!(parse_versions_offset(Some("")).unwrap(), 0);
        assert_eq!(parse_versions_offset(Some("25")).unwrap(), 25);
        assert!(parse_versions_offset(Some("-1")).is_err());

        assert!(!parse_versions_order(None).unwrap());
        assert!(!parse_versions_order(Some("asc")).unwrap());
        assert!(parse_versions_order(Some("desc")).unwrap());
        assert!(parse_versions_order(Some("sideways")).is_err());

        assert_eq!(
            serde_json::to_string(&RecordWriteOutcome::Empty).unwrap(),
            "{}"
        );
        let created_json: Value =
            serde_json::to_value(RecordWriteOutcome::Created(CreateRecordOut {
                uri: "at://did:plc:repo1234567890abcdefghij/org.tangled.track.ticket/1".to_owned(),
                cid: "bafy123".to_owned(),
                commit: Some(CommitMeta {
                    cid: "bafy456".to_owned(),
                    rev: "3abc".to_owned(),
                }),
                validation_status: Some("valid".to_owned()),
                change_id: Some("deadbeef".to_owned()),
            }))
            .unwrap();
        assert_eq!(created_json["x-tngl-change"], "deadbeef");
        assert_eq!(created_json["validationStatus"], "valid");
        assert_eq!(created_json["commit"]["rev"], "3abc");

        let deleted_json: Value =
            serde_json::to_value(RecordWriteOutcome::Deleted(DeleteRecordOut {
                commit: Some(CommitMeta {
                    cid: "bafy789".to_owned(),
                    rev: "3def".to_owned(),
                }),
                change_id: Some("cafebabe".to_owned()),
            }))
            .unwrap();
        assert_eq!(deleted_json["x-tngl-change"], "cafebabe");
        assert_eq!(deleted_json["commit"]["cid"], "bafy789");
    }
}
