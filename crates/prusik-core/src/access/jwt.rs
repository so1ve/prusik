//! Service JWT verification, JTI replay enforcement, admin Basic/JWT
//! authentication, and XRPC repository lookup / reader authorization.

use http::{StatusCode, header};
use prusik_atproto::{
    AtprotoError, CLOCK_SKEW_SECS, ParsedServiceJwt, VerifiedServiceJwt, extract_auth_jwt,
    parse_basic_auth, parse_service_jwt,
};
use prusik_ports::HostedRepo;
use prusik_protocol::xrpc::{AudiencePolicy, EndpointSpec, NotFoundStyle, ReplayMode};
use prusik_types::{AccountDid, RepoDid, WireError, constant_time_eq};

use super::links::{self, VerifiedLink};
use super::policy;
use crate::KnotService;
use crate::http_types::{CoreRequest, CoreResult};

/// Allowed `Authorization` header credential formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// XRPC endpoints accept `Bearer <jwt>` only.
    BearerOnly,
    /// Git Smart HTTP & LFS accept `Bearer <jwt>` OR `Basic
    /// base64("<user>:<jwt>")`.
    BearerOrBasic,
}

/// Permitted JWT `aud` values for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudienceScope<'a> {
    /// Only the knot's own DID (`did:web:<hostname>`).
    KnotOnly,
    /// Only the target repository's DID.
    RepoOnly(&'a RepoDid),
    /// Either the knot DID or the target repository's DID.
    KnotOrRepo(&'a RepoDid),
}

/// Returns the canonical masked `NotFound` error for `style`.
pub fn masked_not_found(style: NotFoundStyle) -> WireError {
    match style {
        NotFoundStyle::Repo404 | NotFoundStyle::None => {
            WireError::repo_not_found("repository not found on this knot")
        }
        NotFoundStyle::AtprotoRepo400 => WireError::named(
            StatusCode::BAD_REQUEST,
            "RepoNotFound",
            "repository not found on this knot",
        ),
        NotFoundStyle::Space400 => {
            WireError::space_not_found("no such space, or you can't read it")
        }
    }
}

/// Resolves the permitted JWT `aud` scope from `spec.audience` and optional
/// target repository DID.
///
/// Returns an internal error if called in violation of `spec.audience`.
pub fn audience_for_spec<'a>(
    spec: &EndpointSpec,
    repo: Option<&'a RepoDid>,
) -> CoreResult<AudienceScope<'a>> {
    match (spec.audience, repo) {
        (AudiencePolicy::KnotOnly, _) => Ok(AudienceScope::KnotOnly),
        (AudiencePolicy::RepoOnly, Some(did)) => Ok(AudienceScope::RepoOnly(did)),
        (AudiencePolicy::KnotOrRepo, Some(did)) => Ok(AudienceScope::KnotOrRepo(did)),
        (AudiencePolicy::RepoOnly | AudiencePolicy::KnotOrRepo, None) => {
            Err(WireError::internal(format!(
                "endpoint {} requires a repository DID for audience verification",
                spec.nsid
            )))
        }
        (AudiencePolicy::None, _) => Err(WireError::internal(format!(
            "endpoint {} does not specify a JWT audience policy",
            spec.nsid
        ))),
    }
}

async fn verify_auth_header(
    svc: &KnotService,
    auth_hdr: &str,
    scheme: AuthScheme,
    audience: AudienceScope<'_>,
    allowed_methods: &[&str],
    replay: ReplayMode,
) -> CoreResult<VerifiedServiceJwt> {
    let allow_basic = matches!(scheme, AuthScheme::BearerOrBasic);
    let token = extract_auth_jwt(auth_hdr, allow_basic)
        .ok_or_else(|| WireError::auth_required("invalid Authorization header"))?;
    let parsed =
        parse_service_jwt(&token).map_err(|err| AtprotoError::from(err).into_auth_wire_error())?;

    verify_parsed_jwt(svc, parsed, audience, allowed_methods, replay).await
}

/// Validates claims, verifies signature (with one key-rotation DID refresh
/// fallback), and enforces single-use JTI replay protection on an already
/// parsed Service JWT.
pub async fn verify_parsed_jwt(
    svc: &KnotService,
    parsed: ParsedServiceJwt,
    audience: AudienceScope<'_>,
    allowed_methods: &[&str],
    replay: ReplayMode,
) -> CoreResult<VerifiedServiceJwt> {
    let knot_did = svc.knot_id.as_str();
    let expected_audiences: Vec<&str> = match &audience {
        AudienceScope::KnotOnly => vec![knot_did],
        AudienceScope::RepoOnly(repo) => vec![repo.as_str()],
        AudienceScope::KnotOrRepo(repo) => vec![knot_did, repo.as_str()],
    };

    let now = svc.identities.now_unix_seconds();
    let (jti, lxm) = parsed
        .check_claims(&expected_audiences, allowed_methods, now)
        .map_err(|err| AtprotoError::from(err).into_auth_wire_error())?;

    let identity = svc
        .identities
        .resolve(svc.http.as_ref(), &parsed.claims.iss)
        .await
        .map_err(|err| err.into_auth_wire_error())?;
    if parsed.verify_signature(&identity.signing_key).is_err() {
        let refreshed = svc
            .identities
            .refresh(svc.http.as_ref(), &parsed.claims.iss)
            .await
            .map_err(|err| err.into_auth_wire_error())?;
        parsed
            .verify_signature(&refreshed.signing_key)
            .map_err(|err| AtprotoError::from(err).into_auth_wire_error())?;
    }

    let verified = VerifiedServiceJwt {
        issuer: parsed.claims.iss,
        aud_did: parsed.claims.aud_did,
        lxm,
        jti,
        exp: parsed.claims.exp,
    };

    if replay == ReplayMode::SingleUse {
        let expires_secs = verified.exp.saturating_add(CLOCK_SKEW_SECS).max(0) as u64;
        let expires_micros = expires_secs.saturating_mul(1_000_000);
        let admitted = if verified.aud_did == knot_did {
            svc.registry
                .admit_knot_jti(&verified.issuer, &verified.jti, expires_micros)
                .await?
        } else {
            let repo_aud = RepoDid::new(&verified.aud_did)
                .map_err(|e| WireError::auth_required(e.to_string()))?;
            svc.meta
                .admit_jti(&repo_aud, &verified.issuer, &verified.jti, expires_micros)
                .await?
        };
        if !admitted {
            return Err(WireError::auth_required("replayed service JWT jti"));
        }
    }

    Ok(verified)
}

pub async fn authenticate_optional(
    svc: &KnotService,
    req: &CoreRequest,
    scheme: AuthScheme,
    audience: AudienceScope<'_>,
    allowed_methods: &[&str],
    replay: ReplayMode,
) -> CoreResult<Option<VerifiedServiceJwt>> {
    let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION) else {
        return Ok(None);
    };
    let verified =
        verify_auth_header(svc, auth_hdr, scheme, audience, allowed_methods, replay).await?;

    Ok(Some(verified))
}

pub async fn authenticate_required(
    svc: &KnotService,
    req: &CoreRequest,
    scheme: AuthScheme,
    audience: AudienceScope<'_>,
    allowed_methods: &[&str],
    replay: ReplayMode,
) -> CoreResult<VerifiedServiceJwt> {
    let auth_hdr = req
        .header_str(&header::AUTHORIZATION)
        .ok_or_else(|| WireError::auth_required("missing Authorization header"))?;

    verify_auth_header(svc, auth_hdr, scheme, audience, allowed_methods, replay).await
}

/// Validates an already-parsed Service JWT against `spec`'s audience, NSID,
/// and replay policy.
pub async fn verify_parsed_jwt_for_spec(
    svc: &KnotService,
    parsed: ParsedServiceJwt,
    spec: &EndpointSpec,
    repo: Option<&RepoDid>,
) -> CoreResult<VerifiedServiceJwt> {
    let audience = audience_for_spec(spec, repo)?;

    verify_parsed_jwt(svc, parsed, audience, &[spec.nsid], spec.replay).await
}

/// Authenticates a required Bearer Service JWT against `spec`'s audience, NSID,
/// and replay policy.
pub async fn authenticate_for_spec(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    repo: Option<&RepoDid>,
) -> CoreResult<VerifiedServiceJwt> {
    let audience = audience_for_spec(spec, repo)?;

    authenticate_required(
        svc,
        req,
        AuthScheme::BearerOnly,
        audience,
        &[spec.nsid],
        spec.replay,
    )
    .await
}

fn verify_admin_basic(svc: &KnotService, req: &CoreRequest) -> CoreResult<()> {
    let Some(secret) = svc
        .config
        .admin_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(WireError::auth_required(
            "admin secret credentials are not enabled on this knot",
        ));
    };
    let auth_hdr = req
        .header_str(&header::AUTHORIZATION)
        .ok_or_else(|| WireError::auth_required("missing Authorization header"))?;
    let (user, pass) = parse_basic_auth(auth_hdr)
        .ok_or_else(|| WireError::auth_required("invalid admin creds"))?;
    if user == "admin" && constant_time_eq(pass.as_bytes(), secret.as_bytes()) {
        Ok(())
    } else {
        Err(WireError::auth_required("invalid admin creds"))
    }
}

/// Authenticates an admin caller via either HTTP Basic (`admin:<secret>`) or a
/// `SingleUse` knot-scoped Bearer Service JWT from a configured knot
/// administrator.
pub async fn authenticate_admin_jwt_or_basic(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
) -> CoreResult<AccountDid> {
    if let Some(hdr) = req.header_str(&header::AUTHORIZATION)
        && hdr
            .trim()
            .split_once(' ')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
    {
        verify_admin_basic(svc, req)?;
        if let Some(first) = svc.config.admins.first() {
            return Ok(first.clone());
        }

        return Ok(AccountDid::new(svc.knot_id.as_str())?);
    }

    let auth = authenticate_required(
        svc,
        req,
        AuthScheme::BearerOnly,
        AudienceScope::KnotOnly,
        &[spec.nsid],
        ReplayMode::SingleUse,
    )
    .await?;
    if !svc.is_admin(&auth.issuer) {
        return Err(WireError::forbidden(
            "only a knot administrator may perform this action",
        ));
    }

    Ok(auth.issuer)
}

/// Resolves a repository from an XRPC `repo`, `did`, or `space` parameter
/// (`did:plc:...` or `owner/rkey`), masking missing repos per `style`.
pub async fn lookup_repo_xrpc(
    svc: &KnotService,
    raw: &str,
    style: NotFoundStyle,
) -> CoreResult<HostedRepo> {
    if let Some((owner_raw, rkey_raw)) = raw.split_once('/') {
        let owner = AccountDid::new(owner_raw)
            .map_err(|_| WireError::invalid_request("invalid repo owner DID"))?;

        return svc
            .registry
            .get_repo_by_name(&owner, rkey_raw)
            .await?
            .ok_or_else(|| masked_not_found(style));
    }

    let did =
        RepoDid::new(raw).map_err(|_| WireError::invalid_request("invalid repo DID parameter"))?;

    svc.registry
        .get_repo(&did)
        .await?
        .ok_or_else(|| masked_not_found(style))
}

/// Authenticates an XRPC read caller via either `Authorization: Bearer` JWT or
/// a `?token=<tangled-link+jwt>` read link (invalid link degrades to anonymous
/// per `knot2`).
pub async fn authenticate_reader_for_spec(
    svc: &KnotService,
    req: &CoreRequest,
    repo_did: &RepoDid,
    spec: &EndpointSpec,
) -> CoreResult<(Option<AccountDid>, Option<VerifiedLink>)> {
    if req.has_authorization() {
        let auth = authenticate_for_spec(svc, req, spec, Some(repo_did)).await?;

        return Ok((Some(auth.issuer), None));
    }
    if let Some(link) = links::verify_xrpc_link(svc, req, repo_did, spec.nsid) {
        let member = link.member.clone();

        return Ok((Some(member), Some(link)));
    }

    Ok((None, None))
}

/// Resolves a repository from `spec.repo_param`, authenticates the caller
/// (Bearer JWT or `mintLink` token), and enforces XRPC read ACLs for `spec`.
pub async fn resolve_readable_xrpc_repo(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
) -> CoreResult<(HostedRepo, Option<AccountDid>, Option<VerifiedLink>)> {
    let param_name = spec.repo_param.ok_or_else(|| {
        WireError::internal(format!(
            "endpoint {} does not declare a repo query parameter",
            spec.nsid
        ))
    })?;
    let raw = req
        .query_param(param_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WireError::invalid_request(format!("missing {param_name} parameter")))?;
    let hosted = lookup_repo_xrpc(svc, &raw, spec.not_found).await?;
    let (actor, verified_link) = authenticate_reader_for_spec(svc, req, &hosted.did, spec).await?;
    policy::require_xrpc_read_for_spec(svc, &hosted, actor.as_ref(), spec).await?;

    Ok((hosted, actor, verified_link))
}
