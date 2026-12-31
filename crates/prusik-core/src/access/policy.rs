//! Acyclic repository, account, spindle, and indexer access-control policies
//! and space lease version/expiry management.

use std::collections::{BTreeMap, BTreeSet};

use prusik_atproto::AtprotoError;
use prusik_ports::{HostedRepo, ListRecordsQuery, SocialStanding, StoredRecord};
use prusik_protocol::xrpc::{AccessFlags, EndpointSpec, NotFoundStyle, is_spindle_read};
use prusik_social::{
    MAX_INDEXER_TTL_SECS, MIN_INDEXER_TTL_SECS, decode_indexer_blocks, indexer_allow_collection,
    indexer_blocks_collection, manifest_collection,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, RecordRkey, RepoDid, RepoRole, ServiceDid, UnixSeconds,
    Visibility, WireError,
};
use serde::Deserialize;
use url::Url;

use super::jwt::masked_not_found;
use crate::KnotService;
use crate::http_types::CoreResult;

/// Default read lease duration: 3 days (259,200 seconds).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 3 * 24 * 60 * 60;

/// Returns `true` when `spindle` (either a bare DID or a `did#fragment`
/// service identifier) refers to `actor`.
pub fn matches_spindle(spindle: &str, actor: &AccountDid) -> bool {
    spindle
        .strip_prefix(actor.as_str())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('#'))
}

pub async fn is_account_blocked(svc: &KnotService, actor: &AccountDid) -> CoreResult<bool> {
    if svc.is_admin(actor) {
        return Ok(false);
    }

    Ok(svc.registry.is_blocked(actor).await?)
}

pub async fn is_account_member(svc: &KnotService, actor: &AccountDid) -> CoreResult<bool> {
    if svc.is_admin(actor) {
        return Ok(true);
    }

    Ok(svc.registry.is_member(actor).await?)
}

pub async fn ensure_not_blocked(svc: &KnotService, actor: &AccountDid) -> CoreResult<()> {
    if is_account_blocked(svc, actor).await? {
        return Err(WireError::blocked("account is blocked on this knot"));
    }

    Ok(())
}

pub async fn require_can_create_repo(svc: &KnotService, actor: &AccountDid) -> CoreResult<()> {
    ensure_not_blocked(svc, actor).await?;
    if svc.config.admission == AdmissionPolicy::Closed
        && !svc.is_admin(actor)
        && !is_account_member(svc, actor).await?
    {
        return Err(WireError::forbidden(
            "repository creation is restricted to knot members on this knot",
        ));
    }

    Ok(())
}

#[derive(Deserialize)]
struct ManifestSpindle {
    #[serde(default)]
    spindle: Option<String>,
}

#[derive(Deserialize)]
struct IndexerAllowTtl {
    #[serde(default)]
    ttl: Option<u64>,
}

#[derive(Deserialize)]
struct IndexerAllowLxm {
    #[serde(default)]
    lxm: Option<Vec<String>>,
}

/// Reads the `spindle` DID configured in a repository's `manifest/self` CBOR
/// record, if present.
pub async fn repo_spindle(svc: &KnotService, repo: &RepoDid) -> CoreResult<Option<String>> {
    let Some(rec) = svc
        .meta
        .record(repo, &manifest_collection(), &RecordRkey::self_key())
        .await?
    else {
        return Ok(None);
    };
    let Ok(manifest) = serde_ipld_dagcbor::from_slice::<ManifestSpindle>(&rec.body) else {
        return Ok(None);
    };
    Ok(manifest.spindle.filter(|s| !s.is_empty()))
}

/// Reads the repository's configured spindle DID from `manifest/self`,
/// stripping any optional `#fragment` and ignoring malformed strings as
/// `None`.
pub async fn repo_spindle_did(svc: &KnotService, repo: &RepoDid) -> CoreResult<Option<ServiceDid>> {
    let Some(raw) = repo_spindle(svc, repo).await? else {
        return Ok(None);
    };
    let did_part = raw.split('#').next().unwrap_or(raw.as_str());
    Ok(ServiceDid::new(did_part).ok())
}

/// Resolves `spindle`'s `#tangled_spindle` service endpoint URL via
/// [`KnotService::identities`], logging a warning on resolution failure or a
/// missing `#tangled_spindle` service.
pub async fn resolve_spindle_endpoint(svc: &KnotService, spindle: &ServiceDid) -> Option<Url> {
    let account_did = AccountDid::from(spindle);
    let identity = match svc
        .identities
        .resolve(svc.http.as_ref(), &account_did)
        .await
    {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(
                spindle = %spindle,
                error = %err,
                "failed to resolve spindle DID document"
            );
            return None;
        }
    };
    if identity.spindle_endpoint.is_none() {
        tracing::warn!(
            spindle = %spindle,
            "spindle DID document does not publish a #tangled_spindle service endpoint"
        );
    }
    identity.spindle_endpoint
}

/// Reads the set of blocked indexer DIDs stored in
/// `org.tangled.space.indexer.blocks/self` for `repo`.
pub async fn blocked_indexers_for_repo(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<BTreeSet<ServiceDid>> {
    let Some(rec) = svc
        .meta
        .record(repo, &indexer_blocks_collection(), &RecordRkey::self_key())
        .await?
    else {
        return Ok(BTreeSet::new());
    };
    let blocked = decode_indexer_blocks(&rec.body).unwrap_or_default();

    Ok(blocked.into_iter().collect())
}

/// Verifies that `indexer`'s DID document publishes a `#tangled_indexer`
/// (`TangledIndexer`) service endpoint (`knot2`'s `require_listening`).
pub async fn require_indexer_listening(svc: &KnotService, indexer: &ServiceDid) -> CoreResult<()> {
    let account_did = AccountDid::from(indexer);
    let map_err = |err: AtprotoError| {
        if err.is_transient() {
            WireError::upstream_unavailable(format!(
                "failed to resolve indexer DID {indexer}: {err}"
            ))
        } else {
            WireError::invalid_request(format!(
                "indexer {indexer} DID document could not be resolved: {err}"
            ))
        }
    };

    let identity = svc
        .identities
        .resolve(svc.http.as_ref(), &account_did)
        .await
        .map_err(map_err)?;
    if identity.indexer_endpoint.is_some() {
        return Ok(());
    }

    let refreshed = svc
        .identities
        .refresh(svc.http.as_ref(), &account_did)
        .await
        .map_err(map_err)?;
    if refreshed.indexer_endpoint.is_some() {
        Ok(())
    } else {
        Err(WireError::invalid_request(format!(
            "indexer {indexer} does not publish a #tangled_indexer service endpoint"
        )))
    }
}

/// Returns all allowed `(ServiceDid, ttl_secs)` indexers for `repo` (combining
/// `config.trusted_indexers` and any `org.tangled.space.indexer.allow` records
/// stored on `repo`, excluding indexers blocked in
/// `org.tangled.space.indexer.blocks/self`).
pub async fn allowed_indexers_for_repo(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<Vec<(ServiceDid, u64)>> {
    let (blocked, records) = futures::try_join!(blocked_indexers_for_repo(svc, repo), async {
        svc.meta
            .list_records(
                repo,
                ListRecordsQuery {
                    collection: indexer_allow_collection(),
                    limit: 100,
                    cursor: None,
                    reverse: false,
                },
            )
            .await
            .map_err(WireError::from)
    })?;
    let mut map: BTreeMap<ServiceDid, u64> = BTreeMap::new();
    for did in &svc.config.trusted_indexers {
        if !blocked.contains(did) {
            map.insert(did.clone(), DEFAULT_LEASE_TTL_SECS);
        }
    }
    for rec in records {
        let Ok(did) = ServiceDid::new(rec.rkey.as_str()) else {
            continue;
        };
        if blocked.contains(&did) {
            continue;
        }
        let mut ttl = DEFAULT_LEASE_TTL_SECS;
        if let Ok(allow) = serde_ipld_dagcbor::from_slice::<IndexerAllowTtl>(&rec.body)
            && let Some(secs) = allow.ttl
        {
            ttl = secs.clamp(MIN_INDEXER_TTL_SECS, MAX_INDEXER_TTL_SECS);
        }
        map.insert(did, ttl);
    }

    Ok(map.into_iter().collect())
}

/// Evaluates an already-loaded `org.tangled.space.indexer.allow` record
/// against `method` and `config.trusted_indexers` (assuming the caller has
/// already verified the indexer is not blocked on the repo).
pub fn indexer_allow_permits_method(
    svc: &KnotService,
    service: &ServiceDid,
    allow_rec: Option<&StoredRecord>,
    method: Option<&str>,
) -> bool {
    if let Some(rec) = allow_rec {
        let Ok(allow) = serde_ipld_dagcbor::from_slice::<IndexerAllowLxm>(&rec.body) else {
            return false;
        };
        if let Some(items) = allow.lxm {
            return match method {
                Some(nsid) => items.iter().any(|s| s == nsid),
                None => !items.is_empty(),
            };
        }
        return svc.config.trusted_indexers.contains(service);
    }
    svc.config.trusted_indexers.contains(service)
}

/// Checks whether `service` is allowed as an indexer on `repo` for optional
/// method `method`.
///
/// Indexers listed in `org.tangled.space.indexer.blocks/self` are always
/// rejected. When the repository carries an explicit
/// `org.tangled.space.indexer.allow` record for `service`, its `lxm` list is
/// enforced whenever `method` is `Some`. Configured `trusted_indexers` without
/// an explicit allow record retain default read access unless blocked.
pub async fn is_indexer_allowed_on_repo_for_method(
    svc: &KnotService,
    repo: &RepoDid,
    service: &ServiceDid,
    method: Option<&str>,
) -> CoreResult<bool> {
    let allow_rkey = RecordRkey::new(service.as_str()).ok();
    let (blocked, allow_rec) = futures::try_join!(blocked_indexers_for_repo(svc, repo), async {
        match allow_rkey.as_ref() {
            Some(rkey) => svc
                .meta
                .record(repo, &indexer_allow_collection(), rkey)
                .await
                .map_err(WireError::from),
            None => Ok(None),
        }
    })?;
    if blocked.contains(service) {
        return Ok(false);
    }

    Ok(indexer_allow_permits_method(
        svc,
        service,
        allow_rec.as_ref(),
        method,
    ))
}

/// Returns `true` when `service` is either a configured trusted indexer or
/// explicitly allowed (and not blocked) on at least one hosted private
/// repository.
pub async fn is_listed_indexer(svc: &KnotService, service: &ServiceDid) -> CoreResult<bool> {
    if svc.config.trusted_indexers.contains(service) {
        return Ok(true);
    }
    let Ok(rkey) = RecordRkey::new(service.as_str()) else {
        return Ok(false);
    };
    let allow_col = indexer_allow_collection();
    for repo in svc.list_all_hosted_repos().await? {
        if repo.visibility == Visibility::Private
            && !blocked_indexers_for_repo(svc, &repo.did)
                .await?
                .contains(service)
            && svc
                .meta
                .record(&repo.did, &allow_col, &rkey)
                .await?
                .is_some()
        {
            return Ok(true);
        }
    }

    Ok(false)
}

fn next_lease_version_floor(svc: &KnotService, repo_prev_version: u64) -> u64 {
    repo_prev_version
        .saturating_add(1)
        .max(svc.clock.now_unix_micros())
        .max(1)
}

/// Atomically advances and persists the knot-wide monotonic `lease_version` in
/// [`prusik_ports::RegistryStore`] (`max(current + 1, repo_prev + 1,
/// now_micros, 1)`).
pub async fn advance_lease_version(svc: &KnotService, repo_prev_version: u64) -> CoreResult<u64> {
    let min_version = next_lease_version_floor(svc, repo_prev_version);
    Ok(svc.registry.advance_lease_version(min_version).await?)
}

/// Best-effort wrapper over [`advance_lease_version`] returning the persisted
/// monotonic version (or the computed floor on transient error).
pub async fn advance_lease_version_best_effort(
    svc: &KnotService,
    repo: &RepoDid,
    repo_prev_version: u64,
    context: &'static str,
) -> u64 {
    match advance_lease_version(svc, repo_prev_version).await {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                context,
                error = %err,
                "failed to advance knot lease_version"
            );
            next_lease_version_floor(svc, repo_prev_version)
        }
    }
}

/// Reads the persisted knot-wide `lease_version` without advancing it on
/// steady-state reads, preventing cross-isolate clock skew from causing
/// `StaleListing` regressions.
pub async fn current_lease_version(svc: &KnotService, observed_max: u64) -> CoreResult<u64> {
    let initial_floor = observed_max.max(svc.clock.now_unix_micros()).max(1);
    Ok(svc
        .registry
        .current_lease_version(observed_max, initial_floor)
        .await?)
}

/// Best-effort revocation of expired space leases on `repo`, advancing the
/// knot-wide monotonic `lease_version` whenever one or more leases were
/// removed.
pub async fn prune_expired_leases_best_effort(svc: &KnotService, repo: &RepoDid, now: UnixSeconds) {
    match svc.meta.revoke_expired_leases(repo, now).await {
        Ok(revoked) if revoked > 0 => {
            advance_lease_version_best_effort(svc, repo, 0, "pruned expired leases").await;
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

/// Returns `true` when `service` holds an unexpired private-space read lease on
/// `repo`, pruning expired leases on the repository best-effort.
pub async fn has_active_lease(
    svc: &KnotService,
    repo: &RepoDid,
    service: &ServiceDid,
) -> CoreResult<bool> {
    let now = svc.now_unix_seconds();
    let leases = svc.meta.list_leases(repo).await?;
    if leases.iter().any(|lease| lease.expires_at <= now) {
        prune_expired_leases_best_effort(svc, repo, now).await;
    }

    Ok(leases
        .iter()
        .any(|lease| &lease.indexer == service && lease.expires_at > now))
}

/// Checks whether `actor` can read `repo` as a human member/owner/admin or
/// collaborator (excluding leased indexers and spindles).
pub async fn can_read_repo_as_member(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
) -> CoreResult<bool> {
    if repo.visibility == Visibility::Public {
        return Ok(true);
    }
    let Some(actor) = actor else {
        return Ok(false);
    };
    if svc.is_admin(actor) {
        return Ok(true);
    }
    if is_account_blocked(svc, actor).await? {
        return Ok(false);
    }
    if actor == &repo.owner {
        return Ok(true);
    }
    let standing = svc.meta.social_standing(&repo.did, actor).await?;

    Ok(!standing.blocked && standing.role.can_push())
}

async fn can_read_repo_inner(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
    method: Option<&str>,
    check_spindle: bool,
) -> CoreResult<bool> {
    if repo.visibility == Visibility::Public {
        return Ok(true);
    }
    let Some(actor) = actor else {
        return Ok(false);
    };
    if svc.is_admin(actor) {
        return Ok(true);
    }
    if is_account_blocked(svc, actor).await? {
        return Ok(false);
    }
    if actor == &repo.owner {
        return Ok(true);
    }

    let standing = svc.meta.social_standing(&repo.did, actor).await?;
    if !standing.blocked && standing.role.can_push() {
        return Ok(true);
    }

    let service = ServiceDid::from(actor);

    let (spindle, indexer_allowed, active_lease) = futures::try_join!(
        async {
            if check_spindle {
                repo_spindle(svc, &repo.did).await
            } else {
                Ok(None)
            }
        },
        is_indexer_allowed_on_repo_for_method(svc, &repo.did, &service, method),
        has_active_lease(svc, &repo.did, &service),
    )?;

    if let Some(spindle) = spindle
        && matches_spindle(&spindle, actor)
    {
        return Ok(true);
    }

    Ok(indexer_allowed && active_lease)
}

/// Checks whether `actor` is allowed to read `repo` for `method` (public repos
/// are readable by anyone; private repos allow owner, non-blocked collaborator,
/// knot admin, named spindle on [`AccessFlags::SPINDLE_READ`] methods, or an
/// actively leased listed indexer permitted for `method`).
pub async fn can_read_repo_for_method(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
    method: Option<&str>,
) -> CoreResult<bool> {
    let check_spindle = method.is_some_and(is_spindle_read);

    can_read_repo_inner(svc, repo, actor, method, check_spindle).await
}

/// Enforces member-level read visibility for XRPC mutations and token/link
/// minting, ensuring leased indexers and named spindles can never write to or
/// mint links for private repositories. Masks private repos according to
/// `not_found`.
pub async fn require_xrpc_member_read(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
    not_found: NotFoundStyle,
) -> CoreResult<()> {
    if can_read_repo_as_member(svc, repo, actor).await? {
        return Ok(());
    }

    Err(masked_not_found(not_found))
}

/// Enforces read visibility for an XRPC endpoint `spec`, honoring
/// [`AccessFlags::SPINDLE_READ`], per-repo `org.tangled.space.indexer.allow`
/// `lxm` restrictions, and masking private repos per `spec.not_found`.
pub async fn require_xrpc_read_for_spec(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
    spec: &EndpointSpec,
) -> CoreResult<()> {
    let check_spindle = spec.flags.contains(AccessFlags::SPINDLE_READ);
    if can_read_repo_inner(svc, repo, actor, Some(spec.nsid), check_spindle).await? {
        return Ok(());
    }

    Err(masked_not_found(spec.not_found))
}

/// Checks whether `actor` has Git push / collaborator write authority
/// (non-blocked owner or collaborator).
pub async fn can_push_repo(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: &AccountDid,
) -> CoreResult<bool> {
    if is_account_blocked(svc, actor).await? {
        return Ok(false);
    }
    if actor == &repo.owner {
        return Ok(true);
    }
    let standing = svc.meta.social_standing(&repo.did, actor).await?;

    Ok(!standing.blocked && standing.role.can_push())
}

/// Resolves effective repository social standing for an actor already verified
/// as non-blocked at the request boundary, enforcing private-repo member-read
/// masking with a single `social_standing` lookup and zero redundant
/// `registry.is_blocked` calls.
pub async fn resolve_member_write_standing(
    svc: &KnotService,
    hosted: &HostedRepo,
    actor: &AccountDid,
    not_found: NotFoundStyle,
) -> CoreResult<SocialStanding> {
    let mut standing = svc.meta.social_standing(&hosted.did, actor).await?;
    if svc.is_admin(actor) {
        standing.blocked = false;
        if matches!(standing.role, RepoRole::Stranger | RepoRole::Member) {
            standing.role = RepoRole::KnotAdmin;
        }
        return Ok(standing);
    }

    if hosted.visibility == Visibility::Private
        && actor != &hosted.owner
        && (standing.blocked || !standing.role.can_push())
    {
        return Err(masked_not_found(not_found));
    }

    if standing.role == RepoRole::Stranger && svc.registry.is_member(actor).await? {
        standing.role = RepoRole::Member;
    }

    Ok(standing)
}
