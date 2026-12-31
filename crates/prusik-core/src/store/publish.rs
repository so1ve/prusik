//! Outbound private-space webhook delivery and unified commit+notify
//! combinators shared across all domain modules without circular imports.

use std::collections::BTreeSet;

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    HttpResponse, NotifyRetryJob, PortError, PushCommitTx, RecordWrite, RefUpdate, SpaceLease,
};
use prusik_protocol::xrpc::types::{
    BytesValue, NotifyLeaseChangedInput, NotifySpaceDeletedInput, NotifyWriteInput, NotifyWriteOp,
};
use prusik_protocol::xrpc::{
    NotifyLeaseChanged, NotifySpaceDeleted, NotifyWrite, XrpcClient, XrpcEndpoint, XrpcError,
};
use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds, Visibility};

use super::commit::{
    self, CommitNotification, CommitOptions, CommittedPush, CommittedRecords, RefsPushCommit,
};
use crate::KnotService;
use crate::access::policy;
use crate::http_types::CoreResult;

/// Maximum inline payload size (64 KiB) before degrading private-space
/// `notifyWrite` notices to bare notifications.
const MAX_INLINE_NOTIFY_BYTES: usize = 64 * 1024;

/// Target metadata for a best-effort outbound XRPC webhook notification.
#[derive(Clone, Copy)]
pub struct NotifyTarget<'a> {
    pub audience: &'a ServiceDid,
    pub endpoint: &'a str,
    pub repo_did: &'a RepoDid,
    pub rev: Option<&'a str>,
}

/// Snapshot of private-space lease and spindle state captured before
/// repository deletion so [`deliver_space_deleted_notices`] can notify indexers
/// and the repository's spindle after storage and registry cleanup finish.
#[derive(Debug, Default)]
pub struct SpaceDeletionState {
    pub active_leases: Vec<SpaceLease>,
    pub max_lease_version: u64,
    pub spindle: Option<ServiceDid>,
}

fn is_retryable_notify_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

async fn notify_endpoints_for_service(svc: &KnotService, service: &ServiceDid) -> Vec<String> {
    match svc.registry.list_notify_targets(service.as_str()).await {
        Ok(targets) => targets.into_iter().map(|t| t.endpoint).collect(),
        Err(err) => {
            tracing::warn!(
                indexer = %service,
                error = %err,
                "failed to list notify targets for indexer"
            );
            Vec::new()
        }
    }
}

async fn enqueue_notify_retry_best_effort(svc: &KnotService, job: NotifyRetryJob) {
    let Some(queue) = &svc.config.notify_retry else {
        return;
    };
    let url = job.url.clone();
    let lxm = job.lxm.clone();
    let repo_did = job.repo_did.clone();
    if let Err(err) = queue.enqueue(job).await {
        tracing::warn!(
            repo = %repo_did,
            url = %url,
            lxm = %lxm,
            error = %err,
            "failed to enqueue private-space notify retry job"
        );
    }
}

/// Posts a pre-serialized JSON XRPC payload signed with a knot service JWT to
/// `target`, enqueueing a [`NotifyRetryJob`] on retryable transport/HTTP
/// failures.
pub async fn post_notify_xrpc_best_effort<E: XrpcEndpoint>(
    svc: &KnotService,
    client: &XrpcClient<'_>,
    target: NotifyTarget<'_>,
    body_json: String,
) -> Option<HttpResponse> {
    let target_url = client.endpoint_url::<E>(None);
    match client
        .post_json_raw::<E>(
            Bytes::copy_from_slice(body_json.as_bytes()),
            svc.knot_jwt_auth(target.audience.as_str()),
        )
        .await
    {
        Ok(resp) => Some(resp),
        Err(err) => {
            let retryable = match &err {
                XrpcError::Http { status, .. } => {
                    tracing::warn!(
                        repo = %target.repo_did,
                        audience = %target.audience,
                        endpoint = %target.endpoint,
                        lxm = E::NSID,
                        status = status.as_u16(),
                        "outbound notify webhook returned non-success status"
                    );
                    is_retryable_notify_status(*status)
                }
                XrpcError::Transport(port_err) => {
                    tracing::warn!(
                        repo = %target.repo_did,
                        audience = %target.audience,
                        endpoint = %target.endpoint,
                        lxm = E::NSID,
                        error = %port_err,
                        "best-effort outbound notify webhook delivery failed"
                    );
                    !matches!(
                        port_err,
                        PortError::BlockedHost(_) | PortError::InvalidInput(_)
                    )
                }
                _ => {
                    tracing::warn!(
                        repo = %target.repo_did,
                        audience = %target.audience,
                        endpoint = %target.endpoint,
                        lxm = E::NSID,
                        error = %err,
                        "failed to sign outbound notify webhook request"
                    );
                    false
                }
            };
            if retryable {
                enqueue_notify_retry_best_effort(
                    svc,
                    NotifyRetryJob {
                        audience: target.audience.clone(),
                        url: target_url.as_str().to_owned(),
                        lxm: E::NSID.to_owned(),
                        body_json,
                        repo_did: target.repo_did.clone(),
                        rev: target.rev.map(str::to_owned),
                    },
                )
                .await;
            }
            None
        }
    }
}

/// Parses `target.endpoint` into an [`XrpcClient`] and delivers `body_json`
/// best-effort via [`post_notify_xrpc_best_effort`].
pub async fn deliver_notify_webhook_best_effort<E: XrpcEndpoint>(
    svc: &KnotService,
    target: NotifyTarget<'_>,
    body_json: &str,
) {
    let Some(client) = svc.xrpc_from_str(target.endpoint, E::NSID) else {
        return;
    };
    let _ = post_notify_xrpc_best_effort::<E>(svc, &client, target, body_json.to_owned()).await;
}

struct SpaceDelivery<'a> {
    repo: &'a RepoDid,
    leases: &'a [SpaceLease],
    blocked: Option<&'a BTreeSet<ServiceDid>>,
    spindle: Option<&'a ServiceDid>,
    rev: Option<&'a str>,
    indexer_body: &'a str,
    spindle_body: &'a str,
}

async fn deliver_to_leases_and_spindle<E: XrpcEndpoint>(
    svc: &KnotService,
    delivery: SpaceDelivery<'_>,
) {
    for lease in delivery.leases {
        if delivery
            .blocked
            .is_some_and(|set| set.contains(&lease.indexer))
        {
            continue;
        }
        for endpoint in notify_endpoints_for_service(svc, &lease.indexer).await {
            deliver_notify_webhook_best_effort::<E>(
                svc,
                NotifyTarget {
                    audience: &lease.indexer,
                    endpoint: &endpoint,
                    repo_did: delivery.repo,
                    rev: delivery.rev,
                },
                delivery.indexer_body,
            )
            .await;
        }
    }

    if let Some(spindle) = delivery.spindle
        && let Some(spindle_url) = policy::resolve_spindle_endpoint(svc, spindle).await
    {
        deliver_notify_webhook_best_effort::<E>(
            svc,
            NotifyTarget {
                audience: spindle,
                endpoint: spindle_url.as_str(),
                repo_did: delivery.repo,
                rev: delivery.rev,
            },
            delivery.spindle_body,
        )
        .await;
    }
}

/// Best-effort outbound `org.tangled.space.notifyWrite` delivery for private
/// repositories to all actively leased, non-blocked indexers (inline CAR
/// blocks <= 64 KiB) and the repository's configured spindle (bare notice).
///
/// Strictly never touches [`prusik_ports::FirehoseHub`].
pub async fn notify_private_write(svc: &KnotService, repo: &RepoDid, notify: &CommitNotification) {
    let now = svc.now_unix_seconds();
    let leases = match svc.meta.list_leases(repo).await {
        Ok(leases) => leases,
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to list repo leases for notifyWrite"
            );
            Vec::new()
        }
    };
    if leases.iter().any(|l| l.expires_at <= now) {
        policy::prune_expired_leases_best_effort(svc, repo, now).await;
    }
    let active_leases: Vec<SpaceLease> =
        leases.into_iter().filter(|l| l.expires_at > now).collect();
    let spindle = match policy::repo_spindle_did(svc, repo).await {
        Ok(spindle) => spindle,
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to read repo spindle for notifyWrite"
            );
            None
        }
    };
    if active_leases.is_empty() && spindle.is_none() {
        return;
    }

    let wire_ops: Vec<NotifyWriteOp> = notify
        .ops
        .iter()
        .filter_map(|op| {
            let (collection, rkey) = op.path.split_once('/')?;
            Some(NotifyWriteOp {
                action: op.action.as_str().to_owned(),
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                cid: op.cid.map(|c| c.to_string()),
                prev: op.prev.map(|c| c.to_string()),
            })
        })
        .collect();

    let mut payload = NotifyWriteInput {
        space: repo.clone(),
        rev: notify.rev.as_str().to_owned(),
        prev_rev: notify.prev_rev.map(|prev| prev.as_str().to_owned()),
        ops: wire_ops,
        blocks: None,
    };
    let Ok(bare_json) = serde_json::to_string(&payload) else {
        return;
    };

    let inline_json = if !active_leases.is_empty()
        && !notify.car_bytes.is_empty()
        && notify.car_bytes.len() < MAX_INLINE_NOTIFY_BYTES
    {
        payload.blocks = Some(BytesValue::new(notify.car_bytes.clone()));
        match serde_json::to_string(&payload) {
            Ok(s) if s.len() <= MAX_INLINE_NOTIFY_BYTES => Some(s),
            _ => None,
        }
    } else {
        None
    };
    let indexer_body = inline_json.as_deref().unwrap_or(bare_json.as_str());
    let blocked = if active_leases.is_empty() {
        None
    } else {
        Some(
            policy::blocked_indexers_for_repo(svc, repo)
                .await
                .unwrap_or_default(),
        )
    };

    deliver_to_leases_and_spindle::<NotifyWrite>(
        svc,
        SpaceDelivery {
            repo,
            leases: &active_leases,
            blocked: blocked.as_ref(),
            spindle: spindle.as_ref(),
            rev: Some(notify.rev.as_str()),
            indexer_body,
            spindle_body: &bare_json,
        },
    )
    .await;
}

/// Best-effort outbound `org.tangled.knot.notifyLeaseChanged` delivery to
/// `indexer` for `repo` at monotonic lease `version`.
pub async fn notify_lease_changed(
    svc: &KnotService,
    indexer: &ServiceDid,
    repo: &RepoDid,
    version: u64,
) {
    let endpoints = notify_endpoints_for_service(svc, indexer).await;
    if endpoints.is_empty() {
        return;
    }
    let Ok(body_json) = serde_json::to_string(&NotifyLeaseChangedInput {
        spaces: vec![repo.clone()],
        version,
    }) else {
        return;
    };
    for endpoint in endpoints {
        deliver_notify_webhook_best_effort::<NotifyLeaseChanged>(
            svc,
            NotifyTarget {
                audience: indexer,
                endpoint: &endpoint,
                repo_did: repo,
                rev: None,
            },
            &body_json,
        )
        .await;
    }
}

/// Advances the knot-wide monotonic `lease_version` after a private-space
/// visibility or indexer policy mutation and pushes best-effort
/// `org.tangled.knot.notifyLeaseChanged` notices to every affected indexer.
pub async fn notify_policy_lease_change(
    svc: &KnotService,
    repo: &RepoDid,
    affected_indexers: &BTreeSet<ServiceDid>,
    max_lease_version: u64,
) {
    let version = policy::advance_lease_version_best_effort(
        svc,
        repo,
        max_lease_version,
        "private space policy change",
    )
    .await;
    for indexer in affected_indexers {
        notify_lease_changed(svc, indexer, repo, version).await;
    }
}

/// Captures a private space's active leases, maximum lease version, and
/// configured spindle before repository deletion so
/// [`deliver_space_deleted_notices`] can notify indexers and the spindle after
/// storage and registry cleanup finish.
pub async fn snapshot_space_deletion_state(
    svc: &KnotService,
    repo: &RepoDid,
) -> SpaceDeletionState {
    let now = svc.now_unix_seconds();
    let (active_leases, max_lease_version) = match svc.meta.list_leases(repo).await {
        Ok(leases) => {
            let max_ver = leases.iter().map(|l| l.lease_version).max().unwrap_or(0);
            let active = leases.into_iter().filter(|l| l.expires_at > now).collect();
            (active, max_ver)
        }
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to list repo leases before deleting private space"
            );
            (Vec::new(), 0)
        }
    };
    let spindle = match policy::repo_spindle_did(svc, repo).await {
        Ok(spindle) => spindle,
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to read repo spindle before deleting private space"
            );
            None
        }
    };
    SpaceDeletionState {
        active_leases,
        max_lease_version,
        spindle,
    }
}

/// Advances the knot-wide monotonic `lease_version` and delivers best-effort
/// `org.tangled.space.notifySpaceDeleted` notices to all previously active
/// leased indexers and the repository's configured spindle.
pub async fn deliver_space_deleted_notices(
    svc: &KnotService,
    repo: &RepoDid,
    state: SpaceDeletionState,
) {
    let version = policy::advance_lease_version_best_effort(
        svc,
        repo,
        state.max_lease_version,
        "space deleted",
    )
    .await;
    if state.active_leases.is_empty() && state.spindle.is_none() {
        return;
    }
    let Ok(body_json) = serde_json::to_string(&NotifySpaceDeletedInput {
        space: repo.clone(),
        version,
    }) else {
        return;
    };

    deliver_to_leases_and_spindle::<NotifySpaceDeleted>(
        svc,
        SpaceDelivery {
            repo,
            leases: &state.active_leases,
            blocked: None,
            spindle: state.spindle.as_ref(),
            rev: None,
            indexer_body: &body_json,
            spindle_body: &body_json,
        },
    )
    .await;
}

/// Atomically commits `writes` to `repo`, optionally applies `opts.repo_patch`,
/// and delivers either public firehose/onboarding frames or private-space
/// `org.tangled.space.notifyWrite` webhooks.
pub async fn commit_records_and_notify(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    writes: Vec<RecordWrite>,
    opts: CommitOptions<'_>,
) -> CoreResult<CommittedRecords> {
    let committed = commit::commit_records(svc, repo, visibility, writes, opts).await?;
    if committed.visibility == Visibility::Private {
        notify_private_write(svc, repo, &committed.notify).await;
    }
    Ok(committed)
}

/// Atomically commits a Git ref/pack update + `org.tangled.git.refs/self`
/// record and delivers either public outbox frames or private-space
/// `org.tangled.space.notifyWrite` webhooks.
pub async fn commit_refs_push_and_notify(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    push: RefsPushCommit,
) -> CoreResult<CommittedPush> {
    let committed = commit::commit_refs_push(svc, repo, visibility, push).await?;
    if committed.visibility == Visibility::Private {
        notify_private_write(svc, repo, &committed.notify).await;
    }
    Ok(committed)
}

/// Atomically commits custom ATProto `writes` alongside Git `ref_updates`
/// (such as review patch records + `refs/tngl/keep/*` pins) and delivers
/// either public outbox frames or private-space `notifyWrite` webhooks.
pub async fn commit_push_and_notify(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    mut writes: Vec<RecordWrite>,
    ref_updates: Vec<RefUpdate>,
    version_stamp: Option<(&AccountDid, UnixSeconds)>,
) -> CoreResult<CommittedRecords> {
    let prepared =
        commit::prepare_at_commit(svc, repo, visibility, &mut writes, version_stamp).await?;
    let head = prepared.signed.head.clone();

    svc.meta
        .commit_push(
            repo,
            PushCommitTx {
                ref_updates,
                new_default_branch: None,
                pack: None,
                record_writes: writes,
                at_commit: Some(prepared.signed),
                outbox: Some(prepared.notify.outbox.clone()),
                reflog: None,
            },
        )
        .await?;

    if visibility == Visibility::Public {
        commit::deliver_public_commit(svc, repo, &prepared.notify, false).await;
    } else {
        notify_private_write(svc, repo, &prepared.notify).await;
    }

    Ok(CommittedRecords {
        head,
        visibility,
        notify: prepared.notify,
        last_change_id: prepared.last_change_id,
    })
}
