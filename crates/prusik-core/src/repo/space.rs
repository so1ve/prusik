//! Private spaces, indexer read leases, and outbound notify webhook delivery
//! (`org.tangled.space.*`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{StatusCode, header};
use prusik_atproto::mint_service_jwt;
use prusik_atrepo::{FrameOp, Ipld, decode_frame};
use prusik_ports::{
    Clock, Entropy, HostedRepo, HttpRequest, NotifyRegistration, NotifyRetryJob, PortError, Signer,
    SpaceLease,
};
use prusik_social::indexer_allow_collection;
use prusik_types::{
    KnotId, Nsid, RecordRkey, RepoDid, ServiceDid, Tid, UnixSeconds, Visibility, WireError,
    lowercase_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::http_types::{
    CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body, url_is_https_or_loopback,
};

pub const LIST_SPACES_NSID: &str = "org.tangled.space.listSpaces";
pub const LIST_REPO_OPS_NSID: &str = "org.tangled.space.listRepoOps";
pub const REFRESH_LEASE_NSID: &str = "org.tangled.space.refreshLease";
pub const REGISTER_NOTIFY_NSID: &str = "org.tangled.space.registerNotify";
const CONFIRM_NOTIFY_NSID: &str = "org.tangled.space.confirmNotify";
const NOTIFY_WRITE_NSID: &str = "org.tangled.space.notifyWrite";
const NOTIFY_LEASE_CHANGED_NSID: &str = "org.tangled.knot.notifyLeaseChanged";
const NOTIFY_SPACE_DELETED_NSID: &str = "org.tangled.space.notifySpaceDeleted";

const SPACES_DEFAULT: usize = 50;
const SPACES_MAX: usize = 1_000;
const TARGET_SPACES_MAX: usize = 100;
const OPS_DEFAULT: usize = 100;
const OPS_MAX: usize = 1_000;
const EXPORT_FRAME_WINDOW: usize = 5_000;

/// Default read lease duration: 3 days (259,200 seconds).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 3 * 24 * 60 * 60;
/// Minimum allowed lease TTL: 1 day.
pub const MIN_LEASE_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum allowed lease TTL: 30 days.
pub const MAX_LEASE_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// Minimum elapsed seconds before an active lease with unchanged TTL is
/// rewritten on `refreshLease` (matches `knot2`'s 1-hour renewal throttle).
const LEASE_RENEW_AFTER_SECS: i64 = 3_600;
/// Maximum registered notify endpoints per indexer service.
const MAX_NOTIFY_ENDPOINTS_PER_INDEXER: usize = 16;
/// Maximum inline payload size (64 KiB) before degrading to bare write notices.
const MAX_INLINE_NOTIFY_BYTES: usize = 64 * 1024;
const MAX_NOTIFY_ENDPOINT_BYTES: usize = 2048;
const MAX_NOTIFY_TOKEN_BYTES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshLeaseInput {
    repo: RepoDid,
    #[serde(default)]
    indexer: Option<ServiceDid>,
}

#[derive(Serialize)]
struct LeaseView {
    indexer: ServiceDid,
    #[serde(rename = "expiresAt")]
    expires_at: String,
    #[serde(rename = "leaseSeconds")]
    lease_seconds: u64,
}

#[derive(Serialize)]
struct SpaceView {
    uri: RepoDid,
    #[serde(skip_serializing_if = "Option::is_none")]
    rev: Option<String>,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(rename = "leaseSeconds", skip_serializing_if = "Option::is_none")]
    lease_seconds: Option<u64>,
}

#[derive(Serialize)]
struct SpacesPage {
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u64>,
    spaces: Vec<SpaceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<RepoDid>,
}

struct SpaceCandidate {
    expires_at: Option<UnixSeconds>,
}

#[derive(Serialize)]
struct OpEntry {
    rev: String,
    action: String,
    collection: String,
    rkey: String,
    cid: Option<String>,
    prev: Option<String>,
}

#[derive(Serialize)]
struct OpsPage {
    ops: Vec<OpEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterNotifyInput {
    endpoint: String,
    token: String,
}

#[derive(Deserialize)]
struct ConfirmNotifyOutput {
    challenge: String,
}

enum SpacesSelection {
    Page {
        limit: usize,
        cursor: Option<RepoDid>,
    },
    Targeted(BTreeSet<RepoDid>),
}

fn parse_list_spaces_query(req: &CoreRequest) -> CoreResult<SpacesSelection> {
    let mut limit: Option<usize> = None;
    let mut cursor: Option<RepoDid> = None;
    let mut spaces = BTreeSet::new();
    let mut space_count = 0usize;

    for (key, value) in req.query_pairs() {
        match key.as_str() {
            "limit" => {
                if limit.is_some() {
                    return Err(CoreError::new(WireError::invalid_request(
                        "duplicate limit parameter",
                    )));
                }
                let parsed: usize = value.parse().map_err(|_| {
                    CoreError::new(WireError::invalid_request(
                        "limit must be a positive integer",
                    ))
                })?;
                if parsed == 0 || parsed > SPACES_MAX {
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "limit must be between 1 and {SPACES_MAX}"
                    ))));
                }
                limit = Some(parsed);
            }
            "cursor" => {
                if cursor.is_some() {
                    return Err(CoreError::new(WireError::invalid_request(
                        "duplicate cursor parameter",
                    )));
                }
                cursor = Some(RepoDid::new(&value)?);
            }
            "spaces" => {
                space_count += 1;
                if space_count > TARGET_SPACES_MAX {
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "at most {TARGET_SPACES_MAX} spaces may be requested"
                    ))));
                }
                spaces.insert(RepoDid::new(&value)?);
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
            return Err(CoreError::new(WireError::invalid_request(
                "spaces cannot be combined with limit or cursor",
            )));
        }
        Ok(SpacesSelection::Targeted(spaces))
    }
}

fn remaining_lease_seconds(expires_at: UnixSeconds, now: UnixSeconds) -> u64 {
    expires_at.get().saturating_sub(now.get()).max(0) as u64
}

fn space_not_found_err() -> CoreError {
    CoreError::new(WireError::space_not_found(
        "no such space, or you can't read it",
    ))
}

fn since_too_old_err() -> CoreError {
    CoreError::new(WireError::since_too_old(
        "this knot no longer holds operations back to `since`, fetch the whole repo instead",
    ))
}

fn is_retryable_notify_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

fn extract_frame_ops(rev: &Tid, frame: &[u8]) -> Option<(Vec<OpEntry>, bool)> {
    let decoded = decode_frame(frame).ok()?;
    let Ipld::Map(body) = decoded.body else {
        return None;
    };
    let has_prev = body
        .get("prevData")
        .is_some_and(|v| !matches!(v, Ipld::Null))
        || body.get("since").is_some_and(|v| !matches!(v, Ipld::Null));
    let Ipld::List(raw_ops) = body.get("ops")? else {
        return Some((Vec::new(), has_prev));
    };
    let mut entries = Vec::with_capacity(raw_ops.len());
    for item in raw_ops {
        let Ipld::Map(op) = item else {
            continue;
        };
        let Some(Ipld::String(action)) = op.get("action") else {
            continue;
        };
        let Some(Ipld::String(path)) = op.get("path") else {
            continue;
        };
        let Some((collection, rkey)) = path.split_once('/') else {
            continue;
        };
        let cid = match op.get("cid") {
            Some(Ipld::Link(c)) => Some(c.to_string()),
            Some(Ipld::String(s)) => Some(s.clone()),
            _ => None,
        };
        let prev = match op.get("prev") {
            Some(Ipld::Link(c)) => Some(c.to_string()),
            Some(Ipld::String(s)) => Some(s.clone()),
            _ => None,
        };
        entries.push(OpEntry {
            rev: rev.as_str().to_owned(),
            action: action.clone(),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
            cid,
            prev,
        });
    }
    Some((entries, has_prev))
}

/// Mints a short-lived (60s) knot-signed ATProto Service JWT (`iss = knot_did`,
/// `aud = audience`, `lxm = lxm`, fresh 16-byte random hex `jti`) for outbound
/// service-to-service XRPC calls such as private-space notify webhooks.
pub fn sign_space_notify_jwt(
    signer: &dyn Signer,
    knot_did: &KnotId,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
    audience: &str,
    lxm: &Nsid,
) -> CoreResult<String> {
    if audience.trim().is_empty() {
        return Err(CoreError::new(WireError::invalid_request(
            "audience must not be empty",
        )));
    }
    let now = clock.now_unix_seconds();
    let mut nonce = [0u8; 16];
    entropy.fill_bytes(&mut nonce)?;
    let jti = lowercase_hex(&nonce);
    let jwt = mint_service_jwt(
        signer,
        knot_did.as_str(),
        audience,
        lxm.as_str(),
        &jti,
        now,
        now.saturating_add(60),
    )?;
    Ok(jwt.as_str().to_owned())
}

impl KnotService {
    fn next_lease_version_floor(&self, repo_prev_version: u64) -> u64 {
        repo_prev_version
            .saturating_add(1)
            .max(self.clock.now_unix_micros())
            .max(1)
    }

    /// Atomically advances and persists the knot-wide monotonic `lease_version`
    /// in [`RegistryStore`] (`max(current + 1, repo_prev + 1, now_micros, 1)`).
    pub(crate) async fn advance_lease_version(&self, repo_prev_version: u64) -> CoreResult<u64> {
        let min_version = self.next_lease_version_floor(repo_prev_version);
        Ok(self.registry.advance_lease_version(min_version).await?)
    }

    /// Best-effort wrapper over [`Self::advance_lease_version`] returning the
    /// persisted monotonic version (or the computed floor on transient error).
    pub(crate) async fn advance_lease_version_best_effort(
        &self,
        repo: &RepoDid,
        repo_prev_version: u64,
        context: &'static str,
    ) -> u64 {
        match self.advance_lease_version(repo_prev_version).await {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    context,
                    error = %err,
                    "failed to advance knot lease_version"
                );
                self.next_lease_version_floor(repo_prev_version)
            }
        }
    }

    /// Reads the persisted knot-wide `lease_version` without advancing it on
    /// steady-state reads, preventing cross-isolate clock skew from causing
    /// `StaleListing` regressions.
    async fn current_lease_version(&self, observed_max: u64) -> CoreResult<u64> {
        let initial_floor = observed_max.max(self.clock.now_unix_micros()).max(1);
        Ok(self
            .registry
            .current_lease_version(observed_max, initial_floor)
            .await?)
    }

    pub(crate) async fn list_all_hosted_repos(&self) -> CoreResult<Vec<HostedRepo>> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.registry.list_repos(cursor.as_deref(), 500).await?;
            let empty = page.repos.is_empty();
            all.extend(page.repos);
            match page.next_cursor {
                Some(next) if !empty && Some(&next) != cursor.as_ref() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }

    async fn prune_expired_leases_best_effort(&self, repo: &RepoDid, now: UnixSeconds) {
        match self.meta.revoke_expired_leases(repo, now).await {
            Ok(revoked) if revoked > 0 => {
                self.advance_lease_version_best_effort(repo, 0, "pruned expired leases")
                    .await;
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "failed to revoke expired space leases"
                );
            }
        }
    }

    pub(crate) async fn has_active_lease(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
    ) -> CoreResult<bool> {
        let now = self.now_unix_seconds();
        let leases = self.meta.list_leases(repo).await?;
        if leases.iter().any(|lease| lease.expires_at <= now) {
            self.prune_expired_leases_best_effort(repo, now).await;
        }
        Ok(leases
            .iter()
            .any(|lease| &lease.indexer == service && lease.expires_at > now))
    }

    /// `GET /xrpc/org.tangled.space.listSpaces`
    pub(crate) async fn list_spaces(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let selection = parse_list_spaces_query(req)?;
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[LIST_SPACES_NSID],
                ReplayMode::ReusableUntilExpiry,
            )
            .await?;

        let now = self.now_unix_seconds();
        let caller_service = ServiceDid::from(&auth.issuer);
        let is_trusted_indexer = self.config.trusted_indexers.contains(&caller_service);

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
        let is_indexer: bool;

        if is_trusted_indexer {
            is_indexer = true;
            let private_repos: Vec<HostedRepo> = match &selection {
                SpacesSelection::Page { .. } => self
                    .list_all_hosted_repos()
                    .await?
                    .into_iter()
                    .filter(|r| r.visibility == Visibility::Private && matches_selection(&r.did))
                    .collect(),
                SpacesSelection::Targeted(set) => {
                    futures::future::try_join_all(set.iter().map(|did| self.registry.get_repo(did)))
                        .await?
                        .into_iter()
                        .flatten()
                        .filter(|r| r.visibility == Visibility::Private)
                        .collect()
                }
            };

            let caller_ref = &caller_service;
            let checks =
                futures::future::try_join_all(private_repos.iter().map(|repo| async move {
                    let (leases, allowed) = futures::try_join!(
                        async {
                            self.meta
                                .list_leases(&repo.did)
                                .await
                                .map_err(CoreError::from)
                        },
                        self.is_indexer_allowed_on_repo_for_method(
                            &repo.did,
                            caller_ref,
                            Some(LIST_SPACES_NSID),
                        ),
                    )?;
                    Ok::<_, CoreError>((repo, leases, allowed))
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
                    self.prune_expired_leases_best_effort(&repo.did, now).await;
                }
            }
        } else {
            // Single registry scan: determine whether caller is a listed
            // indexer on any private repo while carrying forward the allow-list
            // state so selected repos need no second registry or allow scan.
            let all_private: Vec<HostedRepo> = self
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
                        return Ok::<_, CoreError>((repo, false, None));
                    };
                    let (blocked, allow_rec) = futures::try_join!(
                        self.is_indexer_blocked_on_repo(&repo.did, caller_ref),
                        async {
                            self.meta
                                .record(&repo.did, allow_col_ref, rkey)
                                .await
                                .map_err(CoreError::from)
                        },
                    )?;
                    Ok((repo, blocked, allow_rec))
                }))
                .await?;

            is_indexer = listed_checks
                .iter()
                .any(|(_, blocked, allow_rec)| !blocked && allow_rec.is_some());

            let selected: Vec<_> = listed_checks
                .into_iter()
                .filter(|(repo, ..)| matches_selection(&repo.did))
                .collect();

            if is_indexer {
                let lease_checks = futures::future::try_join_all(selected.into_iter().map(
                    |(repo, blocked, allow_rec)| async move {
                        let allowed = !blocked
                            && self.indexer_allow_permits_method(
                                caller_ref,
                                allow_rec.as_ref(),
                                Some(LIST_SPACES_NSID),
                            );
                        let leases = self.meta.list_leases(&repo.did).await?;
                        Ok::<_, CoreError>((repo, leases, allowed))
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
                        self.prune_expired_leases_best_effort(&repo.did, now).await;
                    }
                }
            } else {
                let issuer = &auth.issuer;
                let member_checks = futures::future::try_join_all(selected.into_iter().map(
                    |(repo, ..)| async move {
                        let can_read = self.can_read_repo_as_member(&repo, Some(issuer)).await?;
                        Ok::<_, CoreError>((repo, can_read))
                    },
                ))
                .await?;

                for (repo, can_read) in member_checks {
                    if can_read {
                        candidates.insert(repo.did, SpaceCandidate { expires_at: None });
                    }
                }
            }
        }

        let has_more = candidates.len() > limit;
        let page_spaces = futures::future::try_join_all(candidates.into_iter().take(limit).map(
            |(did, candidate)| async move {
                let head = self.meta.head(&did).await?;
                let rev = head.map(|h| h.head.rev.as_str().to_owned());
                Ok::<_, CoreError>(SpaceView {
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

        // Read the persistent knot-wide lease_version so absent, deleted,
        // expired, or post-reset listings never return `version: 0` while
        // concurrent reads across isolates always observe one monotonic value.
        let version = if is_indexer {
            Some(self.current_lease_version(max_version).await?)
        } else {
            None
        };

        let out = SpacesPage {
            version,
            spaces: page_spaces,
            cursor: next_cursor,
        };
        Ok(CoreResponse::ok_json(&out))
    }

    /// `GET /xrpc/org.tangled.space.listRepoOps`
    pub(crate) async fn list_repo_ops(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let space_raw = req
            .query_param("space")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing space parameter")))?;
        let space_did = RepoDid::new(&space_raw)?;

        let since = req
            .query_param("since")
            .filter(|s| !s.is_empty())
            .map(|s| Tid::new(&s))
            .transpose()?;
        let cursor = req
            .query_param("cursor")
            .filter(|s| !s.is_empty())
            .map(|s| Tid::new(&s))
            .transpose()?;
        let limit = match req.query_param("limit").as_deref() {
            None | Some("") => OPS_DEFAULT,
            Some(raw) => {
                let parsed: usize = raw.parse().map_err(|_| {
                    CoreError::new(WireError::invalid_request(
                        "limit must be a positive integer",
                    ))
                })?;
                if parsed == 0 || parsed > OPS_MAX {
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "limit must be between 1 and {OPS_MAX}"
                    ))));
                }
                parsed
            }
        };

        // Authenticate BEFORE consulting the registry so an invalid Bearer
        // token returns the same 401 whether `space_did` is an existing
        // private repo or does not exist at all.
        let (actor, verified_link) = self
            .authenticate_reader_for_repo(req, &space_did, LIST_REPO_OPS_NSID)
            .await?;

        let hosted = self
            .registry
            .get_repo(&space_did)
            .await?
            .ok_or_else(space_not_found_err)?;

        let allowed = self
            .can_read_repo_for_method(&hosted, actor.as_ref(), Some(LIST_REPO_OPS_NSID))
            .await?;
        if !allowed {
            return Err(space_not_found_err());
        }

        let after = cursor.or(since);
        let page = self
            .collect_space_ops(&hosted, after.as_ref(), limit)
            .await?;

        Ok(CoreResponse::ok_json(&page).with_verified_link(verified_link.as_ref()))
    }

    async fn collect_space_ops(
        &self,
        repo: &HostedRepo,
        after: Option<&Tid>,
        limit: usize,
    ) -> CoreResult<OpsPage> {
        // Fetch up to EXPORT_FRAME_WINDOW + 1 frames to detect window overflow.
        let fetch_limit = (EXPORT_FRAME_WINDOW + 1) as u32;
        let private_page = match self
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
            Err(err) => return Err(CoreError::from(err)),
        };

        if private_page.ops.len() > EXPORT_FRAME_WINDOW {
            return Err(since_too_old_err());
        }

        // If the earliest retained frame has a `prev` pointer and `after` is
        // strictly older than our earliest retained commit, the retention
        // window was truncated past `since`.
        if let Some(since_tid) = after
            && let Ok(earliest_page) = self.meta.list_private_ops(&repo.did, None, 1).await
            && let Some(earliest) = earliest_page.ops.first()
            && *since_tid < earliest.rev
            && extract_frame_ops(&earliest.rev, &earliest.frame)
                .is_some_and(|(_, has_prev)| has_prev)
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

        // Fallback for public repositories (whose commit frames go to the
        // public firehose rather than `private_ops`): synthesize create ops
        // from current records when `after` is absent or older than `head`.
        if repo.visibility == Visibility::Public
            && let Some(head) = self.meta.head(&repo.did).await?
            && after.is_none_or(|a| head.head.rev > *a)
        {
            let records = self.meta.list_record_cids(&repo.did).await?;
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

    /// `POST /xrpc/org.tangled.space.refreshLease`
    pub(crate) async fn refresh_lease(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: RefreshLeaseInput = parse_json_body(&req.body)?;
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&input.repo),
                &[REFRESH_LEASE_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self.registry.get_repo(&input.repo).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        // Caller must read the repo and must not be its named spindle.
        let spindle = self.repo_spindle(&hosted.did).await?;
        let is_spindle = spindle.as_deref().is_some_and(|s| {
            s == auth.issuer.as_str() || s.starts_with(&format!("{}#", auth.issuer))
        });
        if is_spindle
            || !self
                .can_read_repo_as_member(&hosted, Some(&auth.issuer))
                .await?
        {
            return Err(CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            )));
        }

        if hosted.visibility == Visibility::Public {
            return Err(CoreError::new(WireError::invalid_request(
                "public repos don't have leases because every indexer can read them",
            )));
        }

        let allowed = self.allowed_indexers_for_repo(&hosted.did).await?;
        let chosen: Vec<(ServiceDid, u64)> = match input.indexer {
            None => allowed,
            Some(target) => match allowed.into_iter().find(|(did, _)| did == &target) {
                Some(entry) => vec![entry],
                None => {
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "{target} isn't an indexer this repo allows"
                    ))));
                }
            },
        };

        let now = self.now_unix_seconds();
        let existing = self.meta.list_leases(&hosted.did).await?;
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

            let next_version = self.advance_lease_version(prev_version).await?;
            let persisted = self
                .meta
                .upsert_lease(
                    &hosted.did,
                    SpaceLease {
                        indexer: indexer.clone(),
                        expires_at,
                        lease_seconds: clamped_ttl,
                        notify_url: None,
                        lease_version: next_version,
                    },
                )
                .await?;
            prev_version = persisted.lease_version;

            if !was_active {
                newly_granted.push((indexer.clone(), persisted.lease_version));
            }

            views.push(LeaseView {
                indexer: persisted.indexer,
                expires_at: persisted.expires_at.to_rfc3339_utc(),
                lease_seconds: remaining_lease_seconds(persisted.expires_at, now),
            });
        }

        if existing.iter().any(|l| l.expires_at <= now) {
            self.prune_expired_leases_best_effort(&hosted.did, now)
                .await;
        }

        for (indexer, version) in newly_granted {
            self.notify_lease_changed(&indexer, &hosted.did, version)
                .await;
        }

        Ok(CoreResponse::ok_json(&json!({ "leases": views })))
    }

    /// `POST /xrpc/org.tangled.space.registerNotify`
    pub(crate) async fn register_notify(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[REGISTER_NOTIFY_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        let service = ServiceDid::from(&auth.issuer);
        if !self.is_listed_indexer(&service).await? {
            return Err(CoreError::new(WireError::forbidden(
                "only listed indexers can register for notices",
            )));
        }

        let input: RegisterNotifyInput = parse_json_body(&req.body)?;
        if input.endpoint.len() > MAX_NOTIFY_ENDPOINT_BYTES
            || input.token.len() > MAX_NOTIFY_TOKEN_BYTES
        {
            return Err(CoreError::new(WireError::invalid_request(
                "the notify endpoint or token is too long",
            )));
        }

        let token_bytes = URL_SAFE_NO_PAD
            .decode(&input.token)
            .ok()
            .filter(|b| b.len() >= 16)
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(
                    "the notify token must be at least 16 bytes in unpadded base64url",
                ))
            })?;
        let token_hash = lowercase_hex(&Sha256::digest(&token_bytes));

        let endpoint_url = Url::parse(&input.endpoint).map_err(|_| {
            CoreError::new(WireError::invalid_request("invalid notify endpoint URL"))
        })?;
        if !url_is_https_or_loopback(&endpoint_url)
            || endpoint_url.query().is_some()
            || endpoint_url.fragment().is_some()
            || !endpoint_url.username().is_empty()
            || endpoint_url.password().is_some()
        {
            return Err(CoreError::new(WireError::invalid_request(
                "notify endpoint must be an https URL (or loopback http) without query, fragment, or credentials",
            )));
        }
        let normalized_endpoint = endpoint_url.as_str().trim_end_matches('/').to_owned();

        let existing = self.registry.list_notify_targets(Some(&service)).await?;
        if let Some(found) = existing
            .iter()
            .find(|r| r.endpoint.trim_end_matches('/') == normalized_endpoint)
        {
            if found.token_hash.as_deref() == Some(token_hash.as_str()) {
                return Ok(CoreResponse::ok_json(&json!({ "created": false })));
            }
        } else if existing.len() >= MAX_NOTIFY_ENDPOINTS_PER_INDEXER {
            return Err(CoreError::new(WireError::conflict(format!(
                "this indexer already has {MAX_NOTIFY_ENDPOINTS_PER_INDEXER} notify endpoints"
            ))));
        }

        // Perform confirmNotify handshake with knot-signed Service JWT.
        let mut challenge_bytes = [0u8; 32];
        self.entropy.fill_bytes(&mut challenge_bytes)?;
        let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);

        let confirm_url = Url::parse(&format!("{normalized_endpoint}/xrpc/{CONFIRM_NOTIFY_NSID}"))
            .map_err(|_| CoreError::new(WireError::invalid_request("invalid confirmNotify URL")))?;
        let confirm_body = serde_json::to_vec(&json!({
            "token": input.token,
            "challenge": challenge,
        }))
        .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;

        let confirm_req = self.build_knot_signed_post(
            &service,
            confirm_url,
            CONFIRM_NOTIFY_NSID,
            Bytes::from(confirm_body),
        )?;
        let confirm_resp = self.http.execute(confirm_req).await.map_err(|_| {
            CoreError::new(WireError::invalid_request(
                "the endpoint didn't confirm the notify token",
            ))
        })?;

        if !confirm_resp.status.is_success() {
            return Err(CoreError::new(WireError::invalid_request(
                "the endpoint didn't confirm the notify token",
            )));
        }
        let confirmed: ConfirmNotifyOutput =
            serde_json::from_slice(&confirm_resp.body).map_err(|_| {
                CoreError::new(WireError::invalid_request(
                    "the endpoint didn't confirm the notify token",
                ))
            })?;
        if confirmed.challenge != challenge {
            return Err(CoreError::new(WireError::invalid_request(
                "the endpoint didn't confirm the notify token",
            )));
        }

        let created = self
            .registry
            .register_notify(NotifyRegistration {
                service,
                endpoint: normalized_endpoint,
                token_hash: Some(token_hash),
                registered_at: self.now_unix_seconds(),
            })
            .await?;

        Ok(CoreResponse::ok_json(&json!({ "created": created })))
    }

    fn build_knot_signed_post(
        &self,
        audience: &ServiceDid,
        url: Url,
        lxm: &str,
        body: Bytes,
    ) -> CoreResult<HttpRequest> {
        let lxm_nsid = Nsid::new(lxm)?;
        let jwt = self.sign_service_jwt(audience.as_str(), &lxm_nsid)?;

        let mut req = HttpRequest::post(url, body);
        req.headers.insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        if let Ok(auth_val) = http::HeaderValue::from_str(&format!("Bearer {jwt}")) {
            req.headers.insert(header::AUTHORIZATION, auth_val);
        }
        Ok(req)
    }

    async fn notify_endpoints_for_service(&self, service: &ServiceDid) -> Vec<String> {
        match self.registry.list_notify_targets(Some(service)).await {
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

    async fn enqueue_notify_retry_best_effort(&self, job: NotifyRetryJob) {
        let Some(queue) = &self.config.notify_retry else {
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

    async fn deliver_notify_webhook_best_effort(
        &self,
        indexer: &ServiceDid,
        endpoint: &str,
        lxm: &'static str,
        repo_did: &RepoDid,
        rev: Option<&str>,
        body_json: &str,
    ) {
        let base = endpoint.trim_end_matches('/');
        let url = match Url::parse(&format!("{base}/xrpc/{lxm}")) {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(
                    indexer = %indexer,
                    endpoint = %endpoint,
                    lxm,
                    error = %err,
                    "skipping invalid private-space notify endpoint URL"
                );
                return;
            }
        };
        let req = match self.build_knot_signed_post(
            indexer,
            url.clone(),
            lxm,
            Bytes::copy_from_slice(body_json.as_bytes()),
        ) {
            Ok(req) => req,
            Err(err) => {
                tracing::warn!(
                    indexer = %indexer,
                    endpoint = %endpoint,
                    lxm,
                    error = %err,
                    "failed to sign private-space notify webhook request"
                );
                return;
            }
        };

        let retryable = match self.http.execute(req).await {
            Ok(resp) if resp.status.is_success() => false,
            Ok(resp) => {
                tracing::warn!(
                    indexer = %indexer,
                    endpoint = %endpoint,
                    lxm,
                    status = resp.status.as_u16(),
                    "private-space notify webhook returned non-success status"
                );
                is_retryable_notify_status(resp.status)
            }
            Err(err) => {
                tracing::warn!(
                    indexer = %indexer,
                    endpoint = %endpoint,
                    lxm,
                    error = %err,
                    "best-effort private-space notify webhook delivery failed"
                );
                !matches!(err, PortError::BlockedHost(_) | PortError::InvalidInput(_))
            }
        };

        if retryable {
            self.enqueue_notify_retry_best_effort(NotifyRetryJob {
                audience: indexer.clone(),
                url: url.as_str().to_owned(),
                lxm: lxm.to_owned(),
                body_json: body_json.to_owned(),
                repo_did: repo_did.clone(),
                rev: rev.map(str::to_owned),
            })
            .await;
        }
    }

    /// Best-effort outbound `org.tangled.space.notifyWrite` delivery for
    /// private repositories to all actively leased indexers.
    ///
    /// Strictly NEVER touches [`prusik_ports::FirehoseHub`].
    pub(crate) async fn notify_private_write(
        &self,
        repo: &RepoDid,
        rev: Tid,
        prev_rev: Option<Tid>,
        ops: &[FrameOp],
        car_bytes: &[u8],
    ) {
        let now = self.now_unix_seconds();
        let leases = match self.meta.list_leases(repo).await {
            Ok(leases) => leases,
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "failed to list repo leases for notifyWrite"
                );
                return;
            }
        };
        if leases.iter().any(|l| l.expires_at <= now) {
            self.prune_expired_leases_best_effort(repo, now).await;
        }
        let active_leases: Vec<SpaceLease> =
            leases.into_iter().filter(|l| l.expires_at > now).collect();
        if active_leases.is_empty() {
            return;
        }

        let wire_ops: Vec<Value> = ops
            .iter()
            .filter_map(|op| {
                let (collection, rkey) = op.path.split_once('/')?;
                let mut entry = json!({
                    "action": op.action.as_str(),
                    "collection": collection,
                    "rkey": rkey,
                });
                if let Some(cid) = op.cid {
                    entry["cid"] = json!(cid.to_string());
                }
                if let Some(prev) = op.prev {
                    entry["prev"] = json!(prev.to_string());
                }
                Some(entry)
            })
            .collect();

        let mut body_val = json!({
            "space": repo.as_str(),
            "rev": rev.as_str(),
            "ops": wire_ops,
        });
        if let Some(prev) = prev_rev {
            body_val["prevRev"] = json!(prev.as_str());
        }
        let Ok(bare_json) = serde_json::to_string(&body_val) else {
            return;
        };
        let body_json = if !car_bytes.is_empty() && car_bytes.len() < MAX_INLINE_NOTIFY_BYTES {
            let mut full = body_val;
            full["blocks"] = json!({ "$bytes": STANDARD_NO_PAD.encode(car_bytes) });
            match serde_json::to_string(&full) {
                Ok(s) if s.len() <= MAX_INLINE_NOTIFY_BYTES => s,
                _ => bare_json,
            }
        } else {
            bare_json
        };

        let blocked = self
            .blocked_indexers_for_repo(repo)
            .await
            .unwrap_or_default();

        for lease in active_leases {
            if blocked.contains(&lease.indexer) {
                continue;
            }
            for endpoint in self.notify_endpoints_for_service(&lease.indexer).await {
                self.deliver_notify_webhook_best_effort(
                    &lease.indexer,
                    &endpoint,
                    NOTIFY_WRITE_NSID,
                    repo,
                    Some(rev.as_str()),
                    &body_json,
                )
                .await;
            }
        }
    }

    async fn notify_lease_changed(&self, indexer: &ServiceDid, space: &RepoDid, version: u64) {
        let endpoints = self.notify_endpoints_for_service(indexer).await;
        if endpoints.is_empty() {
            return;
        }
        let Ok(body_json) = serde_json::to_string(&json!({
            "spaces": [space],
            "version": version,
        })) else {
            return;
        };
        for endpoint in endpoints {
            self.deliver_notify_webhook_best_effort(
                indexer,
                &endpoint,
                NOTIFY_LEASE_CHANGED_NSID,
                space,
                None,
                &body_json,
            )
            .await;
        }
    }

    pub(crate) async fn snapshot_space_deletion_state(
        &self,
        repo: &RepoDid,
    ) -> (Vec<SpaceLease>, u64) {
        let now = self.now_unix_seconds();
        match self.meta.list_leases(repo).await {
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
        }
    }

    pub(crate) async fn deliver_space_deleted_notices(
        &self,
        repo: &RepoDid,
        active_leases: Vec<SpaceLease>,
        max_lease_version: u64,
    ) {
        let version = self
            .advance_lease_version_best_effort(repo, max_lease_version, "space deleted")
            .await;
        if active_leases.is_empty() {
            return;
        }
        let Ok(body_json) = serde_json::to_string(&json!({
            "space": repo.as_str(),
            "version": version,
        })) else {
            return;
        };
        for lease in active_leases {
            for endpoint in self.notify_endpoints_for_service(&lease.indexer).await {
                self.deliver_notify_webhook_best_effort(
                    &lease.indexer,
                    &endpoint,
                    NOTIFY_SPACE_DELETED_NSID,
                    repo,
                    None,
                    &body_json,
                )
                .await;
            }
        }
    }
}
