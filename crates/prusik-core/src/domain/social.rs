//! Pure HTTP-free domain logic for Tangled 1.0 social records, ATProto blob
//! uploads, record version history, and patch submissions.

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    CommitHead, HostedRepo, ListRecordVersionsQuery, PortError, PutOptions, RefUpdate, RepoPatch,
    SocialStanding, StoredBlobMeta,
};
use prusik_protocol::xrpc::NotFoundStyle;
use prusik_protocol::xrpc::types::{CommitMeta, CreateRecordOut, DeleteRecordOut, EmptyObject};
use prusik_types::{
    AccountDid, AtUri, RecordAddress, RecordCid, RecordCollection, RecordRkey, RefTransition,
    RepoDid, ServiceDid, UnixSeconds, Visibility, WireError,
};
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::KnotService;
use crate::access::policy;
use crate::domain::spaces;
use crate::http_types::CoreResult;
use crate::social::acl::contributes;
use crate::social::{
    COLLABORATOR_COLLECTION, ClaimedBlob, INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION,
    PreparedRecordWrite, SocialActor, SubmitPatchInput, TICKET_COLLECTION, WriteRecordInput,
    blob_object_key, plan_create_record, plan_delete_record, plan_put_record, plan_submit_patch,
    validate_upload_blob,
};
use crate::store::commit::CommitOptions;
use crate::store::publish;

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

impl RecordWriteOutcome {
    fn no_op(repo: &RepoDid, address: &RecordAddress, cid: RecordCid) -> Self {
        Self::Created(CreateRecordOut {
            uri: address.at_uri(repo).as_str().to_owned(),
            cid: cid.to_string(),
            commit: None,
            validation_status: Some("valid".to_owned()),
            change_id: None,
        })
    }

    fn committed(
        repo: &RepoDid,
        address: &RecordAddress,
        cid: RecordCid,
        head: &CommitHead,
        change_id: Option<String>,
    ) -> Self {
        Self::Created(CreateRecordOut {
            uri: address.at_uri(repo).as_str().to_owned(),
            cid: cid.to_string(),
            commit: Some(CommitMeta {
                cid: head.cid.to_string(),
                rev: head.rev.as_str().to_owned(),
            }),
            validation_status: Some("valid".to_owned()),
            change_id,
        })
    }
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
pub fn parse_versions_newest_first(raw: Option<&str>) -> CoreResult<bool> {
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
                created_at_secs: svc.now_unix_seconds(),
            },
        )
        .await?;
    svc.sync_repo_storage_bytes(&hosted.did).await;

    Ok(UploadBlobOut { blob: claimed })
}

/// Authorizes `actor` (already verified as non-blocked at the XRPC boundary)
/// for `com.atproto.repo.uploadBlob` on `hosted` and persists the uploaded blob
/// via [`upload_and_register_blob`].
pub async fn upload_blob(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    body: Bytes,
    content_type_hint: Option<&str>,
) -> CoreResult<UploadBlobOut> {
    let standing =
        policy::resolve_member_write_standing(svc, hosted, actor, NotFoundStyle::AtprotoRepo400)
            .await?;
    let allowed = !standing.blocked
        && (actor == &hosted.owner
            || svc.is_admin(actor)
            || standing.role.can_push()
            || (hosted.visibility == Visibility::Public && contributes(&standing)));
    if !allowed {
        return Err(WireError::forbidden(
            "actor is not permitted to upload blobs to this repository",
        ));
    }

    upload_and_register_blob(svc, hosted, body, content_type_hint).await
}

/// Lists historical versions for a validated versioned Tangled social record
/// (`org.tangled.repo.listRecordVersions`), returning `404 NotFound` when no
/// versions exist.
pub async fn list_record_versions(
    svc: &KnotService,
    repo: &HostedRepo,
    query: ListRecordVersionsQuery,
) -> CoreResult<ListRecordVersionsOut> {
    let canonical_uri = format!(
        "at://{}/{}/{}",
        repo.did.as_str(),
        query.collection.as_str(),
        query.rkey.as_str()
    );
    let limit = query.limit;
    let offset = query.offset;

    let page = svc.meta.list_record_versions(&repo.did, query).await?;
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
/// create, put, or delete mutation for a non-blocked caller verified at the
/// XRPC boundary (`com.atproto.repo.{createRecord,putRecord,deleteRecord}`).
pub async fn write_repo_record(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    op: RecordWriteOp,
    input: WriteRecordInput,
) -> CoreResult<RecordWriteOutcome> {
    let standing =
        policy::resolve_member_write_standing(svc, hosted, actor, NotFoundStyle::AtprotoRepo400)
            .await?;

    // Refuse adding a blocked account as a repository collaborator.
    if input.collection == COLLABORATOR_COLLECTION && op == RecordWriteOp::Create {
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
    let retry_ticket_swap = op == RecordWriteOp::Create
        && input.collection == TICKET_COLLECTION
        && input.rkey.is_none();

    if retry_ticket_swap {
        for _ in 0..MAX_TICKET_CREATE_RETRIES {
            match try_write_repo_record_once(svc, hosted, actor, standing, now, op, input.clone())
                .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(err) if err.code() == "InvalidSwap" => continue,
                Err(err) => return Err(err),
            }
        }
    }

    try_write_repo_record_once(svc, hosted, actor, standing, now, op, input).await
}

async fn try_write_repo_record_once(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    op: RecordWriteOp,
    input: WriteRecordInput,
) -> CoreResult<RecordWriteOutcome> {
    let collection_str = input.collection.clone();
    let social_actor = SocialActor {
        did: actor,
        standing,
    };
    let prepared_write = match op {
        RecordWriteOp::Create => {
            plan_create_record(
                hosted,
                input,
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
                input,
                social_actor,
                now,
                svc.meta.as_ref(),
                svc.objects.as_ref(),
            )
            .await?
        }
        RecordWriteOp::Delete => {
            plan_delete_record(hosted, input, social_actor, svc.meta.as_ref()).await?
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
            Ok(RecordWriteOutcome::no_op(&hosted.did, &address, cid))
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

            let mut lease_policy_snapshot = if hosted.visibility == Visibility::Private
                && (publish
                    || matches!(
                        collection_str.as_str(),
                        INDEXER_ALLOW_COLLECTION | INDEXER_BLOCKS_COLLECTION
                    )) {
                Some(
                    spaces::prepare_lease_policy_change(
                        svc,
                        &hosted.did,
                        collection_str.as_str(),
                        plan.address.rkey().as_str(),
                        &plan.write.kind,
                        now,
                    )
                    .await,
                )
            } else {
                None
            };

            let mut writes = if hosted.visibility == Visibility::Private && publish {
                let affected = &mut lease_policy_snapshot
                    .as_mut()
                    .expect("publish on private repo captures lease snapshot")
                    .affected_indexers;
                spaces::build_publish_cleanup_writes(svc, &hosted.did, affected).await?
            } else {
                Vec::new()
            };
            writes.push(plan.write);

            let committed = publish::commit_records_and_notify(
                svc,
                &hosted.did,
                post_visibility,
                writes,
                CommitOptions {
                    version_stamp: Some((actor, now)),
                    repo_patch,
                    onboarding: publish,
                },
            )
            .await?;

            if let Some(snapshot) = lease_policy_snapshot {
                publish::notify_policy_lease_change(
                    svc,
                    &hosted.did,
                    &snapshot.affected_indexers,
                    snapshot.max_lease_version,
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

            Ok(RecordWriteOutcome::committed(
                &hosted.did,
                &plan.address,
                cid,
                &committed.head,
                committed.last_change_id,
            ))
        }
    }
}

/// Validates and atomically submits a review patch record together with its
/// `refs/tngl/keep/*` Git keep-ref pins for a non-blocked caller verified at
/// the XRPC boundary (`org.tangled.review.submitPatch`).
pub async fn submit_patch(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    input: SubmitPatchInput,
) -> CoreResult<RecordWriteOutcome> {
    let standing =
        policy::resolve_member_write_standing(svc, hosted, actor, NotFoundStyle::Repo404).await?;
    let now = svc.now_unix_seconds();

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
            Ok(RecordWriteOutcome::no_op(&hosted.did, &address, cid))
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

            let committed = publish::commit_push_and_notify(
                svc,
                &hosted.did,
                hosted.visibility,
                vec![plan.write],
                ref_updates,
                Some((actor, now)),
            )
            .await?;

            let cid = plan
                .cid
                .ok_or_else(|| WireError::internal("missing patch record cid"))?;

            Ok(RecordWriteOutcome::committed(
                &hosted.did,
                &plan.address,
                cid,
                &committed.head,
                committed.last_change_id,
            ))
        }
    }
}
