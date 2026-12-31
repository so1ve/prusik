//! Pure leaf domain logic for private spaces, indexer read leases, webhook
//! registration (`org.tangled.space.*`), and private-space publish/policy
//! transitions.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cid::Cid;
use prusik_ports::{
    HostedRepo, ListRecordsQuery, NotifyRegistration, PortError, RecordWrite, RecordWriteKind,
    SpaceLease, SwapCondition,
};
use prusik_protocol::xrpc::types::ConfirmNotifyInput;
use prusik_protocol::xrpc::{ConfirmNotify, ListSpaces, XrpcEndpoint};
use prusik_types::{
    AccountDid, RecordRkey, RepoDid, ServiceDid, Tid, UnixSeconds, Visibility, WireError,
    lowercase_hex,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::access::policy;
use crate::http_types::{CoreResult, url_is_https_or_loopback};
use crate::social::{
    INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION, MAX_INDEXER_TTL_SECS,
    MIN_INDEXER_TTL_SECS, decode_indexer_blocks, indexer_allow_collection,
    indexer_blocks_collection,
};
use crate::store::{commit, publish};

pub const SPACES_DEFAULT: usize = 50;
pub const SPACES_MAX: usize = 1_000;
pub const TARGET_SPACES_MAX: usize = 100;
pub const OPS_DEFAULT: usize = 100;
pub const OPS_MAX: usize = 1_000;

/// Minimum elapsed seconds before an active lease with unchanged TTL is
/// rewritten on `refreshLease` (matches `knot2`'s 1-hour renewal throttle).
const LEASE_RENEW_AFTER_SECS: i64 = 3_600;
/// Maximum registered notify endpoints per indexer service.
const MAX_NOTIFY_ENDPOINTS_PER_INDEXER: usize = 16;
const MAX_NOTIFY_ENDPOINT_BYTES: usize = 2048;
const MAX_NOTIFY_TOKEN_BYTES: usize = 128;

/// Query selection for `org.tangled.space.listSpaces`: either paginated scan or
/// an explicit set of target space DIDs (validated by
/// [`parse_spaces_selection`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpacesSelection {
    Page {
        limit: usize,
        cursor: Option<RepoDid>,
    },
    Targeted(BTreeSet<RepoDid>),
}

impl SpacesSelection {
    fn limit(&self) -> usize {
        match self {
            Self::Page { limit, .. } => *limit,
            Self::Targeted(_) => TARGET_SPACES_MAX,
        }
    }

    fn matches(&self, did: &RepoDid) -> bool {
        match self {
            Self::Page { cursor, .. } => cursor.as_ref().is_none_or(|c| did > c),
            Self::Targeted(set) => set.contains(did),
        }
    }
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

/// Private-space lease state captured before committing a visibility or indexer
/// allow/blocks policy mutation so post-commit `notifyLeaseChanged` notices
/// reach every affected indexer.
pub struct LeasePolicyChangeSnapshot {
    pub affected_indexers: BTreeSet<ServiceDid>,
    pub max_lease_version: u64,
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

/// Snapshots active leases and affected indexers prior to a private-space
/// visibility (`publish`) or indexer allow/blocks mutation.
pub async fn prepare_lease_policy_change(
    svc: &KnotService,
    repo: &RepoDid,
    collection: &str,
    target_rkey: &str,
    write_kind: &RecordWriteKind,
    now: UnixSeconds,
) -> LeasePolicyChangeSnapshot {
    let mut affected_indexers = BTreeSet::new();
    let mut max_lease_version = 0u64;

    match svc.meta.list_leases(repo).await {
        Ok(leases) => {
            for lease in leases {
                max_lease_version = max_lease_version.max(lease.lease_version);
                if lease.expires_at > now {
                    affected_indexers.insert(lease.indexer);
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to snapshot leases before private space policy change"
            );
        }
    }

    if collection == INDEXER_ALLOW_COLLECTION
        && let Ok(indexer) = ServiceDid::new(target_rkey)
    {
        affected_indexers.insert(indexer);
    }
    if collection == INDEXER_BLOCKS_COLLECTION {
        affected_indexers.extend(svc.config.trusted_indexers.iter().cloned());
        match policy::blocked_indexers_for_repo(svc, repo).await {
            Ok(prev_blocked) => affected_indexers.extend(prev_blocked),
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "failed to read previous blocked indexers before blocks update"
                );
            }
        }
        if let RecordWriteKind::Put { body, .. } = write_kind
            && let Ok(new_blocked) = decode_indexer_blocks(body)
        {
            affected_indexers.extend(new_blocked);
        }
    }

    LeasePolicyChangeSnapshot {
        affected_indexers,
        max_lease_version,
    }
}

/// Builds delete writes removing all `org.tangled.space.indexer.allow` pages
/// and `org.tangled.space.indexer.blocks/self` when publishing a private
/// repository, recording any deleted allow-list indexers in
/// `affected_indexers`.
pub async fn build_publish_cleanup_writes(
    svc: &KnotService,
    repo: &RepoDid,
    affected_indexers: &mut BTreeSet<ServiceDid>,
) -> CoreResult<Vec<RecordWrite>> {
    let mut writes = Vec::new();
    let allow_col = indexer_allow_collection();
    let mut cursor: Option<String> = None;
    loop {
        let page = svc
            .meta
            .list_records(
                repo,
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
        .record(repo, &blocks_col, &RecordRkey::self_key())
        .await?
        .is_some()
    {
        writes.push(commit::delete_record_write(
            blocks_col,
            RecordRkey::self_key(),
            SwapCondition::Any,
        ));
    }

    Ok(writes)
}

fn remaining_lease_seconds(expires_at: UnixSeconds, now: UnixSeconds) -> u64 {
    expires_at.get().saturating_sub(now.get()).max(0) as u64
}

fn since_too_old_err() -> WireError {
    WireError::since_too_old(
        "this knot no longer holds operations back to `since`, fetch the whole repo instead",
    )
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

async fn collect_indexer_space_candidates(
    svc: &KnotService,
    caller_service: &ServiceDid,
    now: UnixSeconds,
    checks: Vec<(RepoDid, Vec<SpaceLease>, bool)>,
    candidates: &mut BTreeMap<RepoDid, SpaceCandidate>,
    max_version: &mut u64,
) {
    for (repo_did, leases, allowed) in checks {
        let mut has_expired = false;
        for lease in leases {
            *max_version = (*max_version).max(lease.lease_version);
            if lease.expires_at <= now {
                has_expired = true;
            } else if &lease.indexer == caller_service && allowed {
                candidates.insert(
                    repo_did.clone(),
                    SpaceCandidate {
                        expires_at: Some(lease.expires_at),
                    },
                );
            }
        }
        if has_expired {
            policy::prune_expired_leases_best_effort(svc, &repo_did, now).await;
        }
    }
}

async fn collect_trusted_indexer_spaces(
    svc: &KnotService,
    caller_service: &ServiceDid,
    selection: &SpacesSelection,
    now: UnixSeconds,
    candidates: &mut BTreeMap<RepoDid, SpaceCandidate>,
    max_version: &mut u64,
) -> CoreResult<()> {
    let private_repos: Vec<HostedRepo> = match selection {
        SpacesSelection::Page { .. } => svc
            .list_all_hosted_repos()
            .await?
            .into_iter()
            .filter(|r| r.visibility == Visibility::Private && selection.matches(&r.did))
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

    let checks = futures::future::try_join_all(private_repos.into_iter().map(|repo| async move {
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
                caller_service,
                Some(ListSpaces::NSID),
            ),
        )?;

        Ok::<_, WireError>((repo.did, leases, allowed))
    }))
    .await?;

    collect_indexer_space_candidates(svc, caller_service, now, checks, candidates, max_version)
        .await;
    Ok(())
}

/// Single registry scan for non-trusted callers: determines whether `caller` is
/// a listed indexer on any private repo while carrying forward the allow-list
/// state so selected repos need no second registry or allow scan.
async fn collect_untrusted_caller_spaces(
    svc: &KnotService,
    caller: &AccountDid,
    caller_service: &ServiceDid,
    selection: &SpacesSelection,
    now: UnixSeconds,
    candidates: &mut BTreeMap<RepoDid, SpaceCandidate>,
    max_version: &mut u64,
) -> CoreResult<bool> {
    let all_private: Vec<HostedRepo> = svc
        .list_all_hosted_repos()
        .await?
        .into_iter()
        .filter(|r| r.visibility == Visibility::Private)
        .collect();

    let allow_col = indexer_allow_collection();
    let allow_rkey = RecordRkey::new(caller_service.as_str()).ok();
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
                })?;

            Ok((repo, blocked_set.contains(caller_service), allow_rec))
        }))
        .await?;

    let listed = listed_checks
        .iter()
        .any(|(_, blocked, allow_rec)| !blocked && allow_rec.is_some());

    let selected: Vec<_> = listed_checks
        .into_iter()
        .filter(|(repo, ..)| selection.matches(&repo.did))
        .collect();

    if listed {
        let lease_checks = futures::future::try_join_all(selected.into_iter().map(
            |(repo, blocked, allow_rec)| async move {
                let allowed = !blocked
                    && policy::indexer_allow_permits_method(
                        svc,
                        caller_service,
                        allow_rec.as_ref(),
                        Some(ListSpaces::NSID),
                    );
                let leases = svc.meta.list_leases(&repo.did).await?;

                Ok::<_, WireError>((repo.did, leases, allowed))
            },
        ))
        .await?;

        collect_indexer_space_candidates(
            svc,
            caller_service,
            now,
            lease_checks,
            candidates,
            max_version,
        )
        .await;
    } else {
        let member_checks =
            futures::future::try_join_all(selected.into_iter().map(|(repo, ..)| async move {
                let can_read = policy::can_read_repo_as_member(svc, &repo, Some(caller)).await?;

                Ok::<_, WireError>((repo, can_read))
            }))
            .await?;

        for (repo, can_read) in member_checks {
            if can_read {
                candidates.insert(repo.did, SpaceCandidate { expires_at: None });
            }
        }
    }

    Ok(listed)
}

/// Lists private spaces visible to `caller` (either as an authorized indexer
/// with active leases + monotonic knot-wide `version`, or as a human member /
/// collaborator / knot admin) (`org.tangled.space.listSpaces`).
pub async fn list_spaces(
    svc: &KnotService,
    caller: &AccountDid,
    selection: SpacesSelection,
) -> CoreResult<SpacesPage> {
    let now = svc.now_unix_seconds();
    let caller_service = ServiceDid::from(caller);
    let limit = selection.limit();

    let mut candidates: BTreeMap<RepoDid, SpaceCandidate> = BTreeMap::new();
    let mut max_version = 0u64;

    let is_indexer = if svc.config.trusted_indexers.contains(&caller_service) {
        collect_trusted_indexer_spaces(
            svc,
            &caller_service,
            &selection,
            now,
            &mut candidates,
            &mut max_version,
        )
        .await?;
        true
    } else {
        collect_untrusted_caller_spaces(
            svc,
            caller,
            &caller_service,
            &selection,
            now,
            &mut candidates,
            &mut max_version,
        )
        .await?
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
    since: Option<Tid>,
    cursor: Option<Tid>,
    limit: usize,
) -> CoreResult<OpsPage> {
    let after = cursor.or(since);

    // If the earliest retained frame has a `prev` pointer and `after` is
    // strictly older than our earliest retained commit, the retention window
    // was truncated past `since`.
    if let Some(since_tid) = after {
        let earliest_page = svc.meta.list_private_ops(&repo.did, None, 1).await?;
        if let Some(earliest) = earliest_page.ops.first()
            && since_tid < earliest.rev
            && extract_frame_ops(&earliest.rev, &earliest.frame)
                .is_some_and(|(_, has_prev)| has_prev)
        {
            return Err(since_too_old_err());
        }
    }

    let mut ops = Vec::new();
    let mut page_after = after;
    let mut saw_private_frames = false;

    loop {
        let page_limit = limit.saturating_sub(ops.len()).max(1) as u32;
        let page = match svc
            .meta
            .list_private_ops(&repo.did, page_after, page_limit)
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

        if page.ops.is_empty() {
            break;
        }
        saw_private_frames = true;

        let total_frames = page.ops.len();
        let has_more_pages = page.next_cursor.is_some();
        for (idx, frame) in page.ops.into_iter().enumerate() {
            if let Some((frame_ops, _)) = extract_frame_ops(&frame.rev, &frame.frame) {
                ops.extend(frame_ops);
            }
            if ops.len() >= limit {
                let next_cursor = if idx + 1 < total_frames || has_more_pages {
                    Some(frame.rev.as_str().to_owned())
                } else {
                    None
                };
                return Ok(OpsPage {
                    ops,
                    cursor: next_cursor,
                });
            }
        }

        match page.next_cursor {
            Some(next) if page_after != Some(next) => page_after = Some(next),
            _ => break,
        }
    }

    if saw_private_frames {
        return Ok(OpsPage { ops, cursor: None });
    }

    // Fallback for public repositories (whose commit frames go to the public
    // firehose rather than `private_ops`): synthesize create ops from current
    // records when `after` is absent or older than `head`.
    if repo.visibility == Visibility::Public
        && let Some(head) = svc.meta.head(&repo.did).await?
        && after.is_none_or(|a| head.head.rev > a)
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
    // Caller must read the repo as a member and must not be its named spindle
    // (already verified as non-blocked by the XRPC boundary).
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
        let clamped_ttl = ttl_secs.clamp(MIN_INDEXER_TTL_SECS, MAX_INDEXER_TTL_SECS);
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
        publish::notify_lease_changed(svc, &indexer, &repo.did, version).await;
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
