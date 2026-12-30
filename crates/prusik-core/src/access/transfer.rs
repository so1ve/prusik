//! Pure domain repository resolution and caller authorization for Git Smart
//! HTTP and Git LFS transfers.

use std::borrow::Cow;

use http::{StatusCode, header};
use prusik_atproto::extract_auth_jwt;
use prusik_ports::HostedRepo;
use prusik_protocol::ssh::{
    SshGatewayClaims, is_ssh_gateway_auth_header, verify_ssh_gateway_token,
};
use prusik_protocol::xrpc::{
    NotFoundStyle, ReceivePackProbe, ReplayMode, UploadPackProbe, XrpcEndpoint,
};
use prusik_types::{AccountDid, ClonePath, Handle, RepoDid, Visibility, WireError};

use super::jwt::{
    AudienceScope, AuthScheme, authenticate_optional, authenticate_required, masked_not_found,
};
use super::{links, policy};
use crate::KnotService;
use crate::http_types::{CoreRequest, CoreResult};

/// Resolved Git/LFS route target recording whether DID-addressed repo audience
/// is permitted.
#[derive(Debug, Clone)]
pub struct ResolvedGitTarget {
    pub repo: HostedRepo,
    /// `true` for `/{did}/...`, `false` for `/{owner}/{name}/...`.
    pub allow_repo_audience: bool,
    /// Canonical path prefix used in LFS fallback hrefs (e.g. `did:plc:...` or
    /// `owner/name`).
    pub route_prefix: String,
}

impl ResolvedGitTarget {
    pub fn audience(&self) -> AudienceScope<'_> {
        if self.allow_repo_audience {
            AudienceScope::KnotOrRepo(&self.repo.did)
        } else {
            AudienceScope::KnotOnly
        }
    }
}

/// Source of caller authentication for a Git Smart HTTP or Git LFS transfer.
#[derive(Debug, Clone, Copy)]
pub enum TransferAuth<'a> {
    /// Authenticate from the HTTP `Authorization` header (Bearer JWT, Basic
    /// JWT, `mintLink`, `PrusikSsh` gateway token, or anonymous).
    Http,
    /// Trusted in-process SSH session whose caller identity (if any) was
    /// already verified by `prusik-ssh`.
    InProcessSsh(Option<&'a AccountDid>),
}

/// Pure domain authorization failure for Git Smart HTTP and Git LFS transfers,
/// mapped onto Git or LFS HTTP responses by the transport layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferAuthError {
    Unauthorized(Cow<'static, str>),
    NotFound,
    ForbiddenWrite,
    Wire(WireError),
}

enum TransferActor {
    Anonymous,
    /// Authenticated via SSH session, `PrusikSsh` gateway token, or `mintLink`
    /// git read link (member-only ACLs, never leased indexers or spindles).
    Member(AccountDid),
    /// Authenticated via ATProto Service JWT (may be a member, spindle, or
    /// actively leased indexer).
    Jwt(AccountDid),
}

/// Resolves a Git Smart HTTP or LFS route prefix:
/// - `/{did}/...` (`seg2 == None`): exact `RepoDid` (`.git` is not stripped);
///   repo DID audience is allowed.
/// - `/{owner}/{name}/...` (`seg2 == Some(name)`): `owner` is `AccountDid` or
///   `Handle`; `name` strips optional `.git`; repo DID audience is disallowed.
pub async fn resolve_git_route_repo(
    svc: &KnotService,
    seg1: &str,
    seg2: Option<&str>,
) -> CoreResult<ResolvedGitTarget> {
    let repo_not_found = || masked_not_found(NotFoundStyle::Repo404);

    match seg2 {
        None => {
            let did = RepoDid::new(seg1).map_err(|_| repo_not_found())?;
            let repo = svc
                .registry
                .get_repo(&did)
                .await?
                .ok_or_else(repo_not_found)?;

            Ok(ResolvedGitTarget {
                route_prefix: repo.did.as_str().to_owned(),
                repo,
                allow_repo_audience: true,
            })
        }
        Some(raw_name) => {
            let owner = if let Ok(did) = AccountDid::new(seg1) {
                did
            } else if let Ok(handle) = Handle::new(seg1) {
                svc.identities
                    .resolve_handle(svc.http.as_ref(), &handle)
                    .await
                    .map_err(|_| repo_not_found())?
                    .did
            } else {
                return Err(repo_not_found());
            };

            let clone_path = ClonePath::parse(raw_name).ok_or_else(repo_not_found)?;
            let mut found = None;
            for name in clone_path.names() {
                if let Some(repo) = svc.registry.get_repo_by_name(&owner, name.as_str()).await? {
                    found = Some(repo);
                    break;
                }
            }
            if found.is_none() {
                for rkey in clone_path.rkeys() {
                    if let Some(repo) = svc.registry.get_repo_by_name(&owner, rkey.as_str()).await?
                    {
                        found = Some(repo);
                        break;
                    }
                }
            }
            let repo = found.ok_or_else(repo_not_found)?;

            Ok(ResolvedGitTarget {
                route_prefix: format!("{seg1}/{raw_name}"),
                repo,
                allow_repo_audience: false,
            })
        }
    }
}

async fn authenticate_transfer_actor(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    auth: TransferAuth<'_>,
    allowed_lxm: &[&str],
    required: bool,
    allow_git_link: bool,
) -> Result<TransferActor, TransferAuthError> {
    if let TransferAuth::InProcessSsh(actor) = auth {
        return match actor {
            Some(sub) => Ok(TransferActor::Member(sub.clone())),
            None if required => Err(TransferAuthError::Unauthorized(Cow::Borrowed(
                "authentication required",
            ))),
            None => Ok(TransferActor::Anonymous),
        };
    }

    if let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
        && is_ssh_gateway_auth_header(auth_hdr)
    {
        let Some(secret) = svc.ssh_gateway_secret() else {
            return Err(TransferAuthError::Unauthorized(Cow::Borrowed(
                "SSH gateway authentication is not configured",
            )));
        };
        let now = svc.clock.now_unix_seconds();
        let Ok(SshGatewayClaims::Transfer { sub, .. }) =
            verify_ssh_gateway_token(secret, auth_hdr, now)
        else {
            return Err(TransferAuthError::Unauthorized(Cow::Borrowed(
                "invalid SSH gateway authorization token",
            )));
        };

        return Ok(TransferActor::Member(sub));
    }

    if !required
        && allow_git_link
        && let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
        && let Some(token) = extract_auth_jwt(auth_hdr, true)
        && let Some(member) = links::verify_git_link(svc, &target.repo.did, &token)
    {
        return Ok(TransferActor::Member(member));
    }

    let verified = if required {
        authenticate_required(
            svc,
            req,
            AuthScheme::BearerOrBasic,
            target.audience(),
            allowed_lxm,
            ReplayMode::ReusableUntilExpiry,
        )
        .await
        .map(Some)
    } else {
        authenticate_optional(
            svc,
            req,
            AuthScheme::BearerOrBasic,
            target.audience(),
            allowed_lxm,
            ReplayMode::ReusableUntilExpiry,
        )
        .await
    };

    match verified {
        Ok(Some(v)) => Ok(TransferActor::Jwt(v.issuer)),
        Ok(None) => Ok(TransferActor::Anonymous),
        Err(err) => Err(if err.status() == StatusCode::UNAUTHORIZED {
            TransferAuthError::Unauthorized(Cow::Owned(err.message().to_owned()))
        } else {
            TransferAuthError::Wire(err)
        }),
    }
}

/// Authorizes a Git Smart HTTP or Git LFS read request, optionally accepting
/// `PrusikSsh` internal transfer tokens or short-lived `mintLink` git tokens
/// when `allow_git_link` is `true`.
pub async fn authorize_transfer_read(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    auth: TransferAuth<'_>,
    allow_git_link: bool,
) -> Result<Option<AccountDid>, TransferAuthError> {
    let actor = authenticate_transfer_actor(
        svc,
        req,
        target,
        auth,
        &[UploadPackProbe::NSID, ReceivePackProbe::NSID],
        false,
        allow_git_link,
    )
    .await?;

    let (allowed, resolved) = match actor {
        TransferActor::Anonymous => (
            policy::can_read_repo_for_method(svc, &target.repo, None, Some(UploadPackProbe::NSID))
                .await,
            None,
        ),
        TransferActor::Member(did) => (
            policy::can_read_repo_as_member(svc, &target.repo, Some(&did)).await,
            Some(did),
        ),
        TransferActor::Jwt(did) => (
            policy::can_read_repo_for_method(
                svc,
                &target.repo,
                Some(&did),
                Some(UploadPackProbe::NSID),
            )
            .await,
            Some(did),
        ),
    };

    match allowed {
        Ok(true) => Ok(resolved),
        Ok(false) => Err(if resolved.is_none() {
            TransferAuthError::Unauthorized(Cow::Borrowed(
                "authentication required for private repository",
            ))
        } else {
            TransferAuthError::NotFound
        }),
        Err(err) => Err(TransferAuthError::Wire(err)),
    }
}

/// Authorizes a Git Smart HTTP or Git LFS write request.
pub async fn authorize_transfer_write(
    svc: &KnotService,
    req: &CoreRequest,
    target: &ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> Result<AccountDid, TransferAuthError> {
    let actor = match authenticate_transfer_actor(
        svc,
        req,
        target,
        auth,
        &[ReceivePackProbe::NSID],
        true,
        false,
    )
    .await?
    {
        TransferActor::Member(did) | TransferActor::Jwt(did) => did,
        TransferActor::Anonymous => {
            return Err(TransferAuthError::Unauthorized(Cow::Borrowed(
                "authentication required",
            )));
        }
    };

    match policy::can_push_repo(svc, &target.repo, &actor).await {
        Ok(true) => Ok(actor),
        Ok(false) => {
            if target.repo.visibility == Visibility::Private
                && !matches!(
                    policy::can_read_repo_as_member(svc, &target.repo, Some(&actor)).await,
                    Ok(true)
                )
            {
                return Err(TransferAuthError::NotFound);
            }

            Err(TransferAuthError::ForbiddenWrite)
        }
        Err(err) => Err(TransferAuthError::Wire(err)),
    }
}
