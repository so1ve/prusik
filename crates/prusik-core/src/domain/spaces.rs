//! Pure domain logic for private spaces, indexer read leases, outbound notify
//! webhooks via [`prusik_protocol::xrpc::XrpcClient`], and Layer-3
//! commit+notify combinators (`org.tangled.space.*`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use cid::Cid;
use http::StatusCode;
use prusik_ports::{
    HostedRepo, NotifyRegistration, NotifyRetryJob, PortError, RecordWrite, RefUpdate, RepoPatch,
    SpaceLease,
};
use prusik_protocol::xrpc::types::{
    BytesValue, ConfirmNotifyInput, NotifyEventInput, NotifyEventOutput, NotifyLeaseChangedInput,
    NotifySpaceDeletedInput, NotifyWriteInput, NotifyWriteOp, PushEventPayload,
};
use prusik_protocol::xrpc::{
    ConfirmNotify, ListSpaces, NotifyEvent, NotifyLeaseChanged, NotifySpaceDeleted, NotifyWrite,
    XrpcEndpoint, XrpcError,
};
use prusik_social::indexer_allow_collection;
use prusik_types::{
    AccountDid, RecordRkey, RepoDid, ServiceDid, Tid, UnixSeconds, Visibility, WireError,
    lowercase_hex,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::access::policy::{self, MAX_LEASE_TTL_SECS, MIN_LEASE_TTL_SECS};
use crate::http_types::{CoreResult, url_is_https_or_loopback};
use crate::store::commit::{
    self, CommitNotification, CommittedPush, CommittedRecords, RefsPushCommit,
};

pub const SPACES_DEFAULT: usize = 50;
pub const SPACES_MAX: usize = 1_000;
pub const TARGET_SPACES_MAX: usize = 100;
pub const OPS_DEFAULT: usize = 100;
pub const OPS_MAX: usize = 1_000;
/// Maximum serialized JSON payload size (8 KiB) for outbound spindle
/// `org.tangled.event.notifyEvent` push notifications.
pub const MAX_SPINDLE_EVENT_BYTES: usize = 8 * 1024;
/// Maximum UTF-8 scalar values echoed from a spindle `ci.message` onto
/// `git-receive-pack` sideband channel 2.
pub const MAX_SPINDLE_MESSAGE_CHARS: usize = 1_000;

const EXPORT_FRAME_WINDOW: usize = 5_000;
/// Minimum elapsed seconds before an active lease with unchanged TTL is
/// rewritten on `refreshLease` (matches `knot2`'s 1-hour renewal throttle).
const LEASE_RENEW_AFTER_SECS: i64 = 3_600;
/// Maximum registered notify endpoints per indexer service.
const MAX_NOTIFY_ENDPOINTS_PER_INDEXER: usize = 16;
/// Maximum inline payload size (64 KiB) before degrading to bare write notices.
const MAX_INLINE_NOTIFY_BYTES: usize = 64 * 1024;
const MAX_NOTIFY_ENDPOINT_BYTES: usize = 2048;
const MAX_NOTIFY_TOKEN_BYTES: usize = 128;

/// Query selection for `org.tangled.space.listSpaces`: either paginated scan or
/// an explicit set of target space DIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpacesSelection {
    Page {
        limit: usize,
        cursor: Option<RepoDid>,
    },
    Targeted(BTreeSet<RepoDid>),
}

/// Single space entry inside `org.tangled.space.listSpaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceView {
    pub uri: RepoDid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_seconds: Option<u64>,
}

/// Response payload for `org.tangled.space.listSpaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpacesPage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub spaces: Vec<SpaceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<RepoDid>,
}

struct SpaceCandidate {
    expires_at: Option<UnixSeconds>,
}

/// Single repository operation entry inside `org.tangled.space.listRepoOps`.
///
/// Intentionally keeps `cid` and `prev` serialized as JSON `null` when `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpEntry {
    pub rev: String,
    pub action: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
    pub prev: Option<String>,
}

/// Paginated response payload for `org.tangled.space.listRepoOps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpsPage {
    pub ops: Vec<OpEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Request payload for `org.tangled.space.refreshLease`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshLeaseInput {
    pub repo: RepoDid,
    #[serde(default)]
    pub indexer: Option<ServiceDid>,
}

/// Active lease view returned inside `org.tangled.space.refreshLease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseView {
    pub indexer: ServiceDid,
    pub expires_at: String,
    pub lease_seconds: u64,
}

/// Response payload for `org.tangled.space.refreshLease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefreshLeaseOut {
    pub leases: Vec<LeaseView>,
}

/// Request payload for `org.tangled.space.registerNotify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterNotifyInput {
    pub endpoint: String,
    pub token: String,
}

/// Response payload for `org.tangled.space.registerNotify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisterNotifyOut {
    pub created: bool,
}

/// Parses decoded query key/value pairs for `org.tangled.space.listSpaces`
/// into a validated [`SpacesSelection`].
pub fn parse_spaces_selection(pairs: &[(String, String)]) -> CoreResult<SpacesSelection> {
    let mut limit: Option<usize> = None;
    let mut cursor: Option<RepoDid> = None;
    let mut spaces = BTreeSet::new();
    let mut space_count = 0usize;

    for (key, value) in pairs {
        match key.as_str() {
            "limit" => {
                if limit.is_some() {
                    return Err(WireError::invalid_request("duplicate limit parameter"));
                }
                let parsed: usize = value
                    .parse()
                    .map_err(|_| WireError::invalid_request("limit must be a positive integer"))?;
                if parsed == 0 || parsed > SPACES_MAX {
                    return Err(WireError::invalid_request(format!(
                        "limit must be between 1 and {SPACES_MAX}"
                    )));
                }
                limit = Some(parsed);
            }
            "cursor" => {
                if cursor.is_some() {
                    return Err(WireError::invalid_request("duplicate cursor parameter"));
                }
                cursor = Some(RepoDid::new(value.as_str())?);
            }
            "spaces" => {
                space_count += 1;
                if space_count > TARGET_SPACES_MAX {
                    return Err(WireError::invalid_request(format!(
                        "at most {TARGET_SPACES_MAX} spaces may be requested"
                    )));
                }
                spaces.insert(RepoDid::new(value.as_str())?);
            }
            _ => {}
        }
    }

    if spaces.is_empty() {
        Ok(SpacesSelection::Page {
            limit: limit.unwrap_or(SPACES_DEFAULT),
            cursor,
        })
    } else {
        if limit.is_some() || cursor.is_some() {
            return Err(WireError::invalid_request(
                "spaces cannot be combined with limit or cursor",
            ));
        }

        Ok(SpacesSelection::Targeted(spaces))
    }
}

fn remaining_lease_seconds(expires_at: UnixSeconds, now: UnixSeconds) -> u64 {
    expires_at.get().saturating_sub(now.get()).max(0) as u64
}

fn since_too_old_err() -> WireError {
    WireError::since_too_old(
        "this knot no longer holds operations back to `since`, fetch the whole repo instead",
    )
}

fn is_retryable_notify_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

#[derive(Deserialize)]
struct CommitFrameOp {
    action: String,
    path: String,
    #[serde(default)]
    cid: Option<Cid>,
    #[serde(default)]
    prev: Option<Cid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitFrameBody {
    #[serde(default)]
    prev_data: Option<Cid>,
    #[serde(default)]
    since: Option<String>,
    ops: Vec<CommitFrameOp>,
}

fn extract_frame_ops(rev: &Tid, frame: &[u8]) -> Option<(Vec<OpEntry>, bool)> {
    let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(frame);
    let _header = IgnoredAny::deserialize(&mut de).ok()?;
    let body = CommitFrameBody::deserialize(&mut de).ok()?;
    de.end().ok()?;

    let has_prev = body.prev_data.is_some() || body.since.is_some();
    let entries = body
        .ops
        .into_iter()
        .filter_map(|op| {
            let (collection, rkey) = op.path.split_once('/')?;
            Some(OpEntry {
                rev: rev.as_str().to_owned(),
                action: op.action,
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                cid: op.cid.map(|c| c.to_string()),
                prev: op.prev.map(|c| c.to_string()),
            })
        })
        .collect();

    Some((entries, has_prev))
}

/// Lists private spaces visible to `caller` (either as an authorized indexer
/// with active leases + monotonic knot-wide `version`, or as a human member /
/// collaborator / knot admin) (`org.tangled.space.listSpaces`).
pub async fn list_spaces(
    svc: &KnotService,
    caller: &AccountDid,
    selection: SpacesSelection,
) -> CoreResult<SpacesPage> {
    match &selection {
        SpacesSelection::Page { limit, .. } => {
            if *limit == 0 || *limit > SPACES_MAX {
                return Err(WireError::invalid_request(format!(
                    "limit must be between 1 and {SPACES_MAX}"
                )));
            }
        }
        SpacesSelection::Targeted(set) => {
            if set.len() > TARGET_SPACES_MAX {
                return Err(WireError::invalid_request(format!(
                    "at most {TARGET_SPACES_MAX} spaces may be requested"
                )));
            }
        }
    }

    let now = svc.now_unix_seconds();
    let caller_service = ServiceDid::from(caller);
    let is_trusted_indexer = svc.config.trusted_indexers.contains(&caller_service);

    let limit = match &selection {
        SpacesSelection::Page { limit, .. } => *limit,
        SpacesSelection::Targeted(_) => TARGET_SPACES_MAX,
    };
    let matches_selection = |did: &RepoDid| match &selection {
        SpacesSelection::Page { cursor, .. } => cursor.as_ref().is_none_or(|c| did > c),
        SpacesSelection::Targeted(set) => set.contains(did),
    };

    let mut candidates: BTreeMap<RepoDid, SpaceCandidate> = BTreeMap::new();
    let mut max_version = 0u64;

    let is_indexer = if is_trusted_indexer {
        let private_repos: Vec<HostedRepo> = match &selection {
            SpacesSelection::Page { .. } => svc
                .list_all_hosted_repos()
                .await?
                .into_iter()
                .filter(|r| r.visibility == Visibility::Private && matches_selection(&r.did))
                .collect(),
            SpacesSelection::Targeted(set) => {
                futures::future::try_join_all(set.iter().map(|did| svc.registry.get_repo(did)))
                    .await?
                    .into_iter()
                    .flatten()
                    .filter(|r| r.visibility == Visibility::Private)
                    .collect()
            }
        };

        let caller_ref = &caller_service;
        let checks = futures::future::try_join_all(private_repos.iter().map(|repo| async move {
            let (leases, allowed) = futures::try_join!(
                async {
                    svc.meta
                        .list_leases(&repo.did)
                        .await
                        .map_err(WireError::from)
                },
                policy::is_indexer_allowed_on_repo_for_method(
                    svc,
                    &repo.did,
                    caller_ref,
                    Some(ListSpaces::NSID),
                ),
            )?;

            Ok::<_, WireError>((repo, leases, allowed))
        }))
        .await?;

        for (repo, leases, allowed) in checks {
            let mut has_expired = false;
            for lease in leases {
                max_version = max_version.max(lease.lease_version);
                if lease.expires_at <= now {
                    has_expired = true;
                } else if lease.indexer == caller_service && allowed {
                    candidates.insert(
                        repo.did.clone(),
                        SpaceCandidate {
                            expires_at: Some(lease.expires_at),
                        },
                    );
                }
            }
            if has_expired {
                policy::prune_expired_leases_best_effort(svc, &repo.did, now).await;
            }
        }
        true
    } else {
        // Single registry scan: determine whether caller is a listed indexer on
        // any private repo while carrying forward the allow-list state so
        // selected repos need no second registry or allow scan.
        let all_private: Vec<HostedRepo> = svc
            .list_all_hosted_repos()
            .await?
            .into_iter()
            .filter(|r| r.visibility == Visibility::Private)
            .collect();

        let allow_col = indexer_allow_collection();
        let allow_rkey = RecordRkey::new(caller_service.as_str()).ok();
        let caller_ref = &caller_service;
        let allow_col_ref = &allow_col;
        let allow_rkey_ref = allow_rkey.as_ref();

        let listed_checks =
            futures::future::try_join_all(all_private.into_iter().map(|repo| async move {
                let Some(rkey) = allow_rkey_ref else {
                    return Ok::<_, WireError>((repo, false, None));
                };
                let (blocked_set, allow_rec) =
                    futures::try_join!(policy::blocked_indexers_for_repo(svc, &repo.did), async {
                        svc.meta
                            .record(&repo.did, allow_col_ref, rkey)
                            .await
                            .map_err(WireError::from)
                    },)?;

                Ok((repo, blocked_set.contains(caller_ref), allow_rec))
            }))
            .await?;

        let listed = listed_checks
            .iter()
            .any(|(_, blocked, allow_rec)| !blocked && allow_rec.is_some());

        let selected: Vec<_> = listed_checks
            .into_iter()
            .filter(|(repo, ..)| matches_selection(&repo.did))
            .collect();

        if listed {
            let lease_checks = futures::future::try_join_all(selected.into_iter().map(
                |(repo, blocked, allow_rec)| async move {
                    let allowed = !blocked
                        && policy::indexer_allow_permits_method(
                            svc,
                            caller_ref,
                            allow_rec.as_ref(),
                            Some(ListSpaces::NSID),
                        );
                    let leases = svc.meta.list_leases(&repo.did).await?;

                    Ok::<_, WireError>((repo, leases, allowed))
                },
            ))
            .await?;

            for (repo, leases, allowed) in lease_checks {
                let mut has_expired = false;
                for lease in leases {
                    max_version = max_version.max(lease.lease_version);
                    if lease.expires_at <= now {
                        has_expired = true;
                    } else if lease.indexer == caller_service && allowed {
                        candidates.insert(
                            repo.did.clone(),
                            SpaceCandidate {
                                expires_at: Some(lease.expires_at),
                            },
                        );
                    }
                }
                if has_expired {
                    policy::prune_expired_leases_best_effort(svc, &repo.did, now).await;
                }
            }
        } else {
            let member_checks =
                futures::future::try_join_all(selected.into_iter().map(|(repo, ..)| async move {
                    let can_read =
                        policy::can_read_repo_as_member(svc, &repo, Some(caller)).await?;

                    Ok::<_, WireError>((repo, can_read))
                }))
                .await?;

            for (repo, can_read) in member_checks {
                if can_read {
                    candidates.insert(repo.did, SpaceCandidate { expires_at: None });
                }
            }
        }
        listed
    };

    let has_more = candidates.len() > limit;
    let page_spaces = futures::future::try_join_all(candidates.into_iter().take(limit).map(
        |(did, candidate)| async move {
            let head = svc.meta.head(&did).await?;
            let rev = head.map(|h| h.head.rev.as_str().to_owned());

            Ok::<_, WireError>(SpaceView {
                uri: did,
                rev,
                expires_at: candidate.expires_at.map(UnixSeconds::to_rfc3339_utc),
                lease_seconds: candidate
                    .expires_at
                    .map(|e| remaining_lease_seconds(e, now)),
            })
        },
    ))
    .await?;

    let next_cursor = if has_more {
        page_spaces.last().map(|s| s.uri.clone())
    } else {
        None
    };

    // Read the persistent knot-wide lease_version so absent, deleted, expired,
    // or post-reset listings never return `version: 0` while concurrent reads
    // across isolates always observe one monotonic value.
    let version = if is_indexer {
        Some(policy::current_lease_version(svc, max_version).await?)
    } else {
        None
    };

    Ok(SpacesPage {
        version,
        spaces: page_spaces,
        cursor: next_cursor,
    })
}

/// Lists retained repository operations after `cursor` (or `since`) for
/// `org.tangled.space.listRepoOps`, enforcing retention-window `SinceTooOld`
/// checks and synthesizing current records for public repositories.
pub async fn list_repo_ops(
    svc: &KnotService,
    repo: &HostedRepo,
    since: Option<&Tid>,
    cursor: Option<&Tid>,
    limit: usize,
) -> CoreResult<OpsPage> {
    if limit == 0 || limit > OPS_MAX {
        return Err(WireError::invalid_request(format!(
            "limit must be between 1 and {OPS_MAX}"
        )));
    }

    let after = cursor.or(since);
    // Fetch up to EXPORT_FRAME_WINDOW + 1 frames to detect window overflow.
    let fetch_limit = (EXPORT_FRAME_WINDOW + 1) as u32;
    let private_page = match svc
        .meta
        .list_private_ops(&repo.did, after, fetch_limit)
        .await
    {
        Ok(page) => page,
        Err(PortError::InvalidInput(msg))
            if msg.contains("SinceTooOld") || msg.contains("since") =>
        {
            return Err(since_too_old_err());
        }
        Err(err) => return Err(WireError::from(err)),
    };

    if private_page.ops.len() > EXPORT_FRAME_WINDOW {
        return Err(since_too_old_err());
    }

    // If the earliest retained frame has a `prev` pointer and `after` is
    // strictly older than our earliest retained commit, the retention window
    // was truncated past `since`.
    if let Some(since_tid) = after
        && let Ok(earliest_page) = svc.meta.list_private_ops(&repo.did, None, 1).await
        && let Some(earliest) = earliest_page.ops.first()
        && *since_tid < earliest.rev
        && extract_frame_ops(&earliest.rev, &earliest.frame).is_some_and(|(_, has_prev)| has_prev)
    {
        return Err(since_too_old_err());
    }

    let mut ops = Vec::new();
    let mut next_cursor: Option<String> = None;

    if !private_page.ops.is_empty() {
        let total_frames = private_page.ops.len();
        for (idx, frame) in private_page.ops.into_iter().enumerate() {
            if let Some((frame_ops, _)) = extract_frame_ops(&frame.rev, &frame.frame) {
                ops.extend(frame_ops);
            }
            if ops.len() >= limit {
                if idx + 1 < total_frames || private_page.next_cursor.is_some() {
                    next_cursor = Some(frame.rev.as_str().to_owned());
                }
                break;
            }
        }
        return Ok(OpsPage {
            ops,
            cursor: next_cursor,
        });
    }

    // Fallback for public repositories (whose commit frames go to the public
    // firehose rather than `private_ops`): synthesize create ops from current
    // records when `after` is absent or older than `head`.
    if repo.visibility == Visibility::Public
        && let Some(head) = svc.meta.head(&repo.did).await?
        && after.is_none_or(|a| head.head.rev > *a)
    {
        let records = svc.meta.list_record_cids(&repo.did).await?;
        for rec in records.into_iter().take(limit) {
            ops.push(OpEntry {
                rev: head.head.rev.as_str().to_owned(),
                action: "create".to_owned(),
                collection: rec.collection.as_str().to_owned(),
                rkey: rec.rkey.as_str().to_owned(),
                cid: Some(rec.cid.to_string()),
                prev: None,
            });
        }
    }

    Ok(OpsPage { ops, cursor: None })
}

/// Grants or renews private-space read leases on `repo` for allowed indexers
/// (`org.tangled.space.refreshLease`), enforcing the 1-hour renewal throttle
/// and delivering `org.tangled.knot.notifyLeaseChanged` for newly granted
/// leases.
pub async fn refresh_lease(
    svc: &KnotService,
    repo: &HostedRepo,
    caller: &AccountDid,
    target_indexer: Option<&ServiceDid>,
) -> CoreResult<RefreshLeaseOut> {
    policy::ensure_not_blocked(svc, caller).await?;

    // Caller must read the repo as a member and must not be its named spindle.
    let spindle = policy::repo_spindle(svc, &repo.did).await?;
    let is_spindle = spindle
        .as_deref()
        .is_some_and(|s| policy::matches_spindle(s, caller));
    if is_spindle || !policy::can_read_repo_as_member(svc, repo, Some(caller)).await? {
        return Err(WireError::repo_not_found(
            "repository not found on this knot",
        ));
    }

    if repo.visibility == Visibility::Public {
        return Err(WireError::invalid_request(
            "public repos don't have leases because every indexer can read them",
        ));
    }

    let allowed = policy::allowed_indexers_for_repo(svc, &repo.did).await?;
    let chosen: Vec<(ServiceDid, u64)> = match target_indexer {
        None => allowed,
        Some(target) => {
            let Some(entry) = allowed.into_iter().find(|(did, _)| did == target) else {
                return Err(WireError::invalid_request(format!(
                    "{target} isn't an indexer this repo allows"
                )));
            };
            vec![entry]
        }
    };

    let now = svc.now_unix_seconds();
    let existing = svc.meta.list_leases(&repo.did).await?;
    let mut prev_version = existing.iter().map(|l| l.lease_version).max().unwrap_or(0);

    let mut views = Vec::with_capacity(chosen.len());
    let mut newly_granted: Vec<(ServiceDid, u64)> = Vec::new();

    for (indexer, ttl_secs) in chosen {
        let clamped_ttl = ttl_secs.clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
        let active_existing = existing
            .iter()
            .find(|l| l.indexer == indexer && l.expires_at > now);

        if let Some(current) = active_existing {
            let prev_renewed_at = current
                .expires_at
                .get()
                .saturating_sub(current.lease_seconds as i64);
            if current.lease_seconds == clamped_ttl
                && now.get() < prev_renewed_at.saturating_add(LEASE_RENEW_AFTER_SECS)
            {
                views.push(LeaseView {
                    indexer: current.indexer.clone(),
                    expires_at: current.expires_at.to_rfc3339_utc(),
                    lease_seconds: remaining_lease_seconds(current.expires_at, now),
                });
                continue;
            }
        }

        let expires_at = now.saturating_add_secs(clamped_ttl as i64);
        let was_active = active_existing.is_some();

        let next_version = policy::advance_lease_version(svc, prev_version).await?;
        let persisted = svc
            .meta
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: indexer.clone(),
                    expires_at,
                    lease_seconds: clamped_ttl,
                    lease_version: next_version,
                },
            )
            .await?;
        prev_version = persisted.lease_version;

        if !was_active {
            newly_granted.push((indexer, persisted.lease_version));
        }

        views.push(LeaseView {
            indexer: persisted.indexer,
            expires_at: persisted.expires_at.to_rfc3339_utc(),
            lease_seconds: remaining_lease_seconds(persisted.expires_at, now),
        });
    }

    if existing.iter().any(|l| l.expires_at <= now) {
        policy::prune_expired_leases_best_effort(svc, &repo.did, now).await;
    }

    for (indexer, version) in newly_granted {
        notify_lease_changed(svc, &indexer, &repo.did, version).await;
    }

    Ok(RefreshLeaseOut { leases: views })
}

/// Validates, confirms via `org.tangled.space.confirmNotify`, and persists an
/// indexer webhook endpoint (`org.tangled.space.registerNotify`).
pub async fn register_notify(
    svc: &KnotService,
    caller: &AccountDid,
    input: RegisterNotifyInput,
) -> CoreResult<RegisterNotifyOut> {
    let service = ServiceDid::from(caller);
    if !policy::is_listed_indexer(svc, &service).await? {
        return Err(WireError::forbidden(
            "only listed indexers can register for notices",
        ));
    }

    if input.endpoint.len() > MAX_NOTIFY_ENDPOINT_BYTES
        || input.token.len() > MAX_NOTIFY_TOKEN_BYTES
    {
        return Err(WireError::invalid_request(
            "the notify endpoint or token is too long",
        ));
    }

    let token_bytes = URL_SAFE_NO_PAD
        .decode(&input.token)
        .ok()
        .filter(|b| b.len() >= 16)
        .ok_or_else(|| {
            WireError::invalid_request(
                "the notify token must be at least 16 bytes in unpadded base64url",
            )
        })?;
    let token_hash = lowercase_hex(&Sha256::digest(&token_bytes));

    let endpoint_url = Url::parse(&input.endpoint)
        .map_err(|_| WireError::invalid_request("invalid notify endpoint URL"))?;
    if !url_is_https_or_loopback(&endpoint_url)
        || endpoint_url.query().is_some()
        || endpoint_url.fragment().is_some()
        || !endpoint_url.username().is_empty()
        || endpoint_url.password().is_some()
    {
        return Err(WireError::invalid_request(
            "notify endpoint must be an https URL (or loopback http) without query, fragment, or credentials",
        ));
    }
    let normalized_endpoint = endpoint_url.as_str().trim_end_matches('/').to_owned();

    let existing = svc.registry.list_notify_targets(service.as_str()).await?;
    if let Some(found) = existing
        .iter()
        .find(|r| r.endpoint.trim_end_matches('/') == normalized_endpoint)
    {
        if found.token_hash.as_deref() == Some(token_hash.as_str()) {
            return Ok(RegisterNotifyOut { created: false });
        }
    } else if existing.len() >= MAX_NOTIFY_ENDPOINTS_PER_INDEXER {
        return Err(WireError::conflict(format!(
            "this indexer already has {MAX_NOTIFY_ENDPOINTS_PER_INDEXER} notify endpoints"
        )));
    }

    // Perform confirmNotify handshake with knot-signed Service JWT.
    let mut challenge_bytes = [0u8; 32];
    svc.entropy.fill_bytes(&mut challenge_bytes)?;
    let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);

    let confirm_err = || WireError::invalid_request("the endpoint didn't confirm the notify token");
    let client = svc.xrpc(endpoint_url).map_err(|_| confirm_err())?;
    let confirmed = client
        .call::<ConfirmNotify>(
            &ConfirmNotifyInput {
                token: input.token,
                challenge: challenge.clone(),
            },
            svc.knot_jwt_auth(service.as_str()),
        )
        .await
        .map_err(|_| confirm_err())?;
    if confirmed.challenge != challenge {
        return Err(confirm_err());
    }

    let created = svc
        .registry
        .register_notify(NotifyRegistration {
            service,
            endpoint: normalized_endpoint,
            token_hash: Some(token_hash),
            registered_at: svc.now_unix_seconds(),
        })
        .await?;

    Ok(RegisterNotifyOut { created })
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

async fn deliver_notify_webhook_best_effort<E: XrpcEndpoint>(
    svc: &KnotService,
    indexer: &ServiceDid,
    endpoint: &str,
    repo_did: &RepoDid,
    rev: Option<&str>,
    body_json: &str,
) {
    let base_url = match Url::parse(endpoint) {
        Ok(url) => url,
        Err(err) => {
            tracing::warn!(
                indexer = %indexer,
                endpoint = %endpoint,
                lxm = E::NSID,
                error = %err,
                "skipping invalid private-space notify endpoint URL"
            );
            return;
        }
    };
    let client = match svc.xrpc(base_url) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(
                indexer = %indexer,
                endpoint = %endpoint,
                lxm = E::NSID,
                error = %err,
                "skipping invalid private-space notify endpoint URL"
            );
            return;
        }
    };
    let target_url = client.endpoint_url::<E>(None);

    let retryable = match client
        .post_json_raw::<E>(
            Bytes::copy_from_slice(body_json.as_bytes()),
            svc.knot_jwt_auth(indexer.as_str()),
        )
        .await
    {
        Ok(_) => false,
        Err(XrpcError::Http { status, .. }) => {
            tracing::warn!(
                indexer = %indexer,
                endpoint = %endpoint,
                lxm = E::NSID,
                status = status.as_u16(),
                "private-space notify webhook returned non-success status"
            );
            is_retryable_notify_status(status)
        }
        Err(XrpcError::Transport(err)) => {
            tracing::warn!(
                indexer = %indexer,
                endpoint = %endpoint,
                lxm = E::NSID,
                error = %err,
                "best-effort private-space notify webhook delivery failed"
            );
            !matches!(err, PortError::BlockedHost(_) | PortError::InvalidInput(_))
        }
        Err(err) => {
            tracing::warn!(
                indexer = %indexer,
                endpoint = %endpoint,
                lxm = E::NSID,
                error = %err,
                "failed to sign private-space notify webhook request"
            );
            false
        }
    };

    if retryable {
        enqueue_notify_retry_best_effort(
            svc,
            NotifyRetryJob {
                audience: indexer.clone(),
                url: target_url.as_str().to_owned(),
                lxm: E::NSID.to_owned(),
                body_json: body_json.to_owned(),
                repo_did: repo_did.clone(),
                rev: rev.map(str::to_owned),
            },
        )
        .await;
    }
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

fn cap_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Best-effort outbound `org.tangled.event.notifyEvent` delivery to a
/// repository's configured Spindle for public branch/tag updates, returning
/// optional progress lines from `ci.message` to echo on `git-receive-pack`
/// sideband channel 2.
pub async fn notify_spindle_push_best_effort(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    updates: &[RefUpdate],
    push_options: &[String],
) -> Vec<String> {
    let spindle = match policy::repo_spindle_did(svc, &repo.did).await {
        Ok(Some(spindle)) => spindle,
        Ok(None) => return Vec::new(),
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                error = %err,
                "failed to read repo spindle for notifyEvent"
            );
            return Vec::new();
        }
    };
    let public_updates: Vec<&RefUpdate> = updates
        .iter()
        .filter(|upd| upd.name.is_head() || upd.name.is_tag())
        .collect();
    if public_updates.is_empty() {
        return Vec::new();
    }
    let Some(spindle_endpoint) = policy::resolve_spindle_endpoint(svc, &spindle).await else {
        return Vec::new();
    };
    let endpoint_str = spindle_endpoint.as_str().to_owned();
    let client = match svc.xrpc(spindle_endpoint) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                endpoint = %endpoint_str,
                error = %err,
                "skipping invalid spindle endpoint URL for notifyEvent"
            );
            return Vec::new();
        }
    };
    let target_url = client.endpoint_url::<NotifyEvent>(None);
    let null = repo.object_format.null_oid();
    let mut progress_messages = Vec::new();

    for upd in public_updates {
        let mut payload = NotifyEventInput {
            repo: repo.did.clone(),
            event: PushEventPayload {
                kind: PushEventPayload::TYPE.to_owned(),
                repo: repo.did.clone(),
                ref_name: upd.name.as_str().to_owned(),
                old_sha: upd.transition.old_oid().unwrap_or(null).to_hex(),
                new_sha: upd.transition.new_oid().unwrap_or(null).to_hex(),
                actor: pusher.clone(),
                push_options: push_options.to_vec(),
            },
        };
        let mut body_json = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    repo = %repo.did,
                    spindle = %spindle,
                    ref_name = %upd.name,
                    error = %err,
                    "failed to serialize spindle notifyEvent payload"
                );
                continue;
            }
        };
        if body_json.len() > MAX_SPINDLE_EVENT_BYTES && !payload.event.push_options.is_empty() {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                ref_name = %upd.name,
                bytes = body_json.len(),
                "spindle notifyEvent payload exceeds byte limit; dropping pushOptions"
            );
            payload.event.push_options.clear();
            match serde_json::to_string(&payload) {
                Ok(s) => body_json = s,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        spindle = %spindle,
                        ref_name = %upd.name,
                        error = %err,
                        "failed to re-serialize spindle notifyEvent payload without pushOptions"
                    );
                    continue;
                }
            }
        }
        if body_json.len() > MAX_SPINDLE_EVENT_BYTES {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                ref_name = %upd.name,
                bytes = body_json.len(),
                "skipping oversized spindle notifyEvent payload"
            );
            continue;
        }

        let retryable = match client
            .post_json_raw::<NotifyEvent>(
                Bytes::copy_from_slice(body_json.as_bytes()),
                svc.knot_jwt_auth(spindle.as_str()),
            )
            .await
        {
            Ok(resp) => {
                if !resp.body.iter().all(u8::is_ascii_whitespace) {
                    match serde_json::from_slice::<NotifyEventOutput>(&resp.body) {
                        Ok(out) => {
                            if let Some(msg) = out.ci.and_then(|c| c.message) {
                                let capped = cap_chars(&msg, MAX_SPINDLE_MESSAGE_CHARS);
                                if !capped.trim().is_empty() {
                                    for line in capped.lines() {
                                        progress_messages.push(line.to_owned());
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            tracing::debug!(
                                repo = %repo.did,
                                spindle = %spindle,
                                error = %err,
                                "ignoring malformed JSON response from spindle notifyEvent"
                            );
                        }
                    }
                }
                false
            }
            Err(XrpcError::Http { status, .. }) => {
                tracing::warn!(
                    repo = %repo.did,
                    spindle = %spindle,
                    endpoint = %endpoint_str,
                    lxm = NotifyEvent::NSID,
                    status = status.as_u16(),
                    "spindle notifyEvent returned non-success status"
                );
                is_retryable_notify_status(status)
            }
            Err(XrpcError::Transport(err)) => {
                tracing::warn!(
                    repo = %repo.did,
                    spindle = %spindle,
                    endpoint = %endpoint_str,
                    lxm = NotifyEvent::NSID,
                    error = %err,
                    "best-effort spindle notifyEvent delivery failed"
                );
                !matches!(err, PortError::BlockedHost(_) | PortError::InvalidInput(_))
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo.did,
                    spindle = %spindle,
                    endpoint = %endpoint_str,
                    lxm = NotifyEvent::NSID,
                    error = %err,
                    "failed to sign spindle notifyEvent request"
                );
                false
            }
        };

        if retryable {
            enqueue_notify_retry_best_effort(
                svc,
                NotifyRetryJob {
                    audience: spindle.clone(),
                    url: target_url.as_str().to_owned(),
                    lxm: NotifyEvent::NSID.to_owned(),
                    body_json,
                    repo_did: repo.did.clone(),
                    rev: None,
                },
            )
            .await;
        }
    }

    progress_messages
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

    if !active_leases.is_empty() {
        let inline_json =
            if !notify.car_bytes.is_empty() && notify.car_bytes.len() < MAX_INLINE_NOTIFY_BYTES {
                payload.blocks = Some(BytesValue::new(notify.car_bytes.clone()));
                match serde_json::to_string(&payload) {
                    Ok(s) if s.len() <= MAX_INLINE_NOTIFY_BYTES => Some(s),
                    _ => None,
                }
            } else {
                None
            };
        let indexer_body = inline_json.as_deref().unwrap_or(bare_json.as_str());

        let blocked = policy::blocked_indexers_for_repo(svc, repo)
            .await
            .unwrap_or_default();

        for lease in active_leases {
            if blocked.contains(&lease.indexer) {
                continue;
            }
            for endpoint in notify_endpoints_for_service(svc, &lease.indexer).await {
                deliver_notify_webhook_best_effort::<NotifyWrite>(
                    svc,
                    &lease.indexer,
                    &endpoint,
                    repo,
                    Some(notify.rev.as_str()),
                    indexer_body,
                )
                .await;
            }
        }
    }

    if let Some(spindle) = spindle
        && let Some(spindle_url) = policy::resolve_spindle_endpoint(svc, &spindle).await
    {
        deliver_notify_webhook_best_effort::<NotifyWrite>(
            svc,
            &spindle,
            spindle_url.as_str(),
            repo,
            Some(notify.rev.as_str()),
            &bare_json,
        )
        .await;
    }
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
            svc, indexer, &endpoint, repo, None, &body_json,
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
    for lease in state.active_leases {
        for endpoint in notify_endpoints_for_service(svc, &lease.indexer).await {
            deliver_notify_webhook_best_effort::<NotifySpaceDeleted>(
                svc,
                &lease.indexer,
                &endpoint,
                repo,
                None,
                &body_json,
            )
            .await;
        }
    }
    if let Some(spindle) = state.spindle
        && let Some(spindle_url) = policy::resolve_spindle_endpoint(svc, &spindle).await
    {
        deliver_notify_webhook_best_effort::<NotifySpaceDeleted>(
            svc,
            &spindle,
            spindle_url.as_str(),
            repo,
            None,
            &body_json,
        )
        .await;
    }
}

/// Atomically commits `writes` to `repo`, optionally applies `repo_patch`, and
/// delivers either public firehose/onboarding frames or private-space
/// `org.tangled.space.notifyWrite` webhooks.
pub async fn commit_records_and_notify(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    writes: Vec<RecordWrite>,
    version_stamp: Option<(&AccountDid, UnixSeconds)>,
    repo_patch: Option<RepoPatch>,
    onboarding: bool,
) -> CoreResult<CommittedRecords> {
    let committed = commit::commit_records(
        svc,
        repo,
        visibility,
        writes,
        version_stamp,
        repo_patch,
        onboarding,
    )
    .await?;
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
