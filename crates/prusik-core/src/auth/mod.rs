//! Service JWT authentication, JTI replay enforcement, route repo resolution,
//! and ACL checks.

pub mod credentials;
pub mod ssh_auth;

use http::{StatusCode, header};
use prusik_atproto::{
    AtprotoError, CLOCK_SKEW_SECS, ParsedServiceJwt, VerifiedServiceJwt, extract_auth_jwt,
    parse_basic_auth, parse_service_jwt,
};
use prusik_ports::HostedRepo;
use prusik_types::{
    AccountDid, AdmissionPolicy, ClonePath, Handle, RepoDid, ServiceDid, Visibility, WireError,
    constant_time_eq,
};

use self::credentials::VerifiedLink;
use self::ssh_auth::{SshGatewayClaims, is_ssh_gateway_auth_header, verify_ssh_gateway_token};
use crate::KnotService;
use crate::git::lfs::{BATCH_MEDIA_TYPE, LfsError};
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult};

const RECEIVE_PACK_NSID: &str = "org.tangled.git.receivePack";
const UPLOAD_PACK_NSID: &str = "org.tangled.git.uploadPack";

/// Exact read methods a repository's named spindle is authorized to call on a
/// private repository (matching `knot2`'s `SPINDLE_READS`).
const SPINDLE_READS: &[&str] = &[
    UPLOAD_PACK_NSID,
    "com.atproto.repo.getRecord",
    "com.atproto.repo.listRecords",
    "com.atproto.sync.getLatestCommit",
    "com.atproto.sync.getRepoStatus",
    "org.tangled.git.getArchive",
    "org.tangled.git.getBlame",
    "org.tangled.git.getBlob",
    "org.tangled.git.getBranch",
    "org.tangled.git.getDiff",
    "org.tangled.git.getEntry",
    "org.tangled.git.getTag",
    "org.tangled.git.getTree",
    "org.tangled.git.listBranches",
    "org.tangled.git.listCommits",
    "org.tangled.git.listLanguages",
    "org.tangled.git.listRefs",
    "org.tangled.git.listTags",
    "org.tangled.repo.listRecordVersions",
    "org.tangled.space.listRepoOps",
];

/// Transfer protocol surface sharing Git Smart HTTP and Git LFS auth checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferSurface {
    Git,
    Lfs,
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

impl TransferSurface {
    fn unauthorized(self, message: &str) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::git_unauthorized(message),
            Self::Lfs => CoreResponse::lfs_unauthorized(message),
        }
    }

    fn not_found(self) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::wire_error(&WireError::repo_not_found(
                "repository not found on this knot",
            )),
            Self::Lfs => CoreResponse::lfs_error(&LfsError::NotFound),
        }
    }

    fn forbidden_write(self) -> CoreResponse {
        match self {
            Self::Git => CoreResponse::wire_error(&WireError::forbidden(
                "not authorized to push to this repository",
            )),
            Self::Lfs => CoreResponse::bytes(
                StatusCode::FORBIDDEN,
                BATCH_MEDIA_TYPE,
                serde_json::to_vec(&serde_json::json!({
                    "message": "not authorized to upload LFS objects to this repository"
                }))
                .unwrap_or_default(),
            ),
        }
    }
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

/// JTI replay retention semantics for an authenticated request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMode {
    /// Mutating XRPC endpoints: `(iss, aud, jti)` is admitted at most once
    /// until `exp + 60s`.
    SingleUse,
    /// Authenticated XRPC reads, Git Smart HTTP, and Git LFS: reusable until
    /// token expiry.
    ReusableUntilExpiry,
}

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
#[derive(Debug, Clone)]
pub enum AudienceScope<'a> {
    /// Only the knot's own DID (`did:web:<hostname>`).
    KnotOnly,
    /// Only the target repository's DID.
    RepoOnly(&'a RepoDid),
    /// Either the knot DID or the target repository's DID.
    KnotOrRepo(&'a RepoDid),
}

/// Resolved Git/LFS route target recording whether DID-addressed repo audience
/// is permitted.
#[derive(Debug, Clone)]
pub struct ResolvedGitTarget {
    pub repo: HostedRepo,
    /// `true` for `/{did}/...`, `false` for `/{owner}/{name}/...` (per #4 §2).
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

impl KnotService {
    pub(crate) fn ssh_gateway_secret(&self) -> Option<&str> {
        self.config
            .ssh_gateway_secret
            .as_deref()
            .filter(|s| !s.is_empty())
    }

    pub(crate) fn is_admin(&self, actor: &AccountDid) -> bool {
        self.config.admins.iter().any(|admin| admin == actor)
    }

    pub(crate) async fn is_account_blocked(&self, actor: &AccountDid) -> CoreResult<bool> {
        if self.is_admin(actor) {
            return Ok(false);
        }
        Ok(self.registry.is_blocked(actor).await?)
    }

    pub(crate) async fn is_account_member(&self, actor: &AccountDid) -> CoreResult<bool> {
        if self.is_admin(actor) {
            return Ok(true);
        }
        Ok(self.registry.is_member(actor).await?)
    }

    pub(crate) async fn ensure_not_blocked(&self, actor: &AccountDid) -> CoreResult<()> {
        if self.is_account_blocked(actor).await? {
            return Err(CoreError::new(WireError::blocked(
                "account is blocked on this knot",
            )));
        }
        Ok(())
    }

    pub(crate) async fn require_can_create_repo(&self, actor: &AccountDid) -> CoreResult<()> {
        self.ensure_not_blocked(actor).await?;
        if self.config.admission == AdmissionPolicy::Closed
            && !self.is_admin(actor)
            && !self.is_account_member(actor).await?
        {
            return Err(CoreError::new(WireError::forbidden(
                "repository creation is restricted to knot members on this knot",
            )));
        }
        Ok(())
    }

    /// Verifies HTTP Basic admin credentials (`Basic admin:<secret>`) using
    /// constant-time secret comparison.
    pub(crate) fn verify_admin_basic(&self, req: &CoreRequest) -> CoreResult<()> {
        let Some(secret) = self
            .config
            .admin_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(CoreError::new(WireError::auth_required(
                "admin secret credentials are not enabled on this knot",
            )));
        };
        let auth_hdr = req.header_str(&header::AUTHORIZATION).ok_or_else(|| {
            CoreError::new(WireError::auth_required("missing Authorization header"))
        })?;
        let (user, pass) = parse_basic_auth(auth_hdr)
            .ok_or_else(|| CoreError::new(WireError::auth_required("invalid admin creds")))?;
        if user == "admin" && constant_time_eq(pass.as_bytes(), secret.as_bytes()) {
            Ok(())
        } else {
            Err(CoreError::new(WireError::auth_required(
                "invalid admin creds",
            )))
        }
    }

    /// Authenticates an admin caller via either HTTP Basic (`admin:<secret>`)
    /// or a SingleUse Bearer Service JWT from a configured knot administrator.
    pub(crate) async fn authenticate_admin_jwt_or_basic(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResult<AccountDid> {
        if let Some(hdr) = req.header_str(&header::AUTHORIZATION)
            && hdr
                .trim()
                .split_once(' ')
                .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        {
            self.verify_admin_basic(req)?;
            if let Some(first) = self.config.admins.first() {
                return Ok(first.clone());
            }
            return Ok(AccountDid::new(self.knot_id.as_str())?);
        }

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[nsid],
                ReplayMode::SingleUse,
            )
            .await?;
        if !self.is_admin(&auth.issuer) {
            return Err(CoreError::new(WireError::forbidden(
                "only a knot administrator may perform this action",
            )));
        }
        Ok(auth.issuer)
    }

    /// Authenticates an XRPC read caller via either `Authorization: Bearer` JWT
    /// or a `?token=<tangled-link+jwt>` read link (invalid link degrades to
    /// anonymous per `knot2`).
    pub(crate) async fn authenticate_reader_for_repo(
        &self,
        req: &CoreRequest,
        repo_did: &RepoDid,
        nsid: &str,
    ) -> CoreResult<(Option<AccountDid>, Option<VerifiedLink>)> {
        if req.has_authorization() {
            let auth = self
                .authenticate_required(
                    req,
                    AuthScheme::BearerOnly,
                    AudienceScope::KnotOrRepo(repo_did),
                    &[nsid],
                    ReplayMode::ReusableUntilExpiry,
                )
                .await?;
            return Ok((Some(auth.issuer), None));
        }
        if let Some(link) = self.verify_xrpc_link(req, repo_did, nsid) {
            let member = link.member.clone();
            return Ok((Some(member), Some(link)));
        }
        Ok((None, None))
    }

    /// Resolves a repository from query parameter `param_name`, authenticates
    /// the caller (Bearer JWT or `mintLink` token), and enforces XRPC read ACLs
    /// for `nsid`.
    pub(crate) async fn resolve_readable_xrpc_repo(
        &self,
        req: &CoreRequest,
        param_name: &str,
        nsid: &str,
        atproto_400: bool,
    ) -> CoreResult<(HostedRepo, Option<AccountDid>, Option<VerifiedLink>)> {
        let raw = req
            .query_param(param_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(format!(
                    "missing {param_name} parameter"
                )))
            })?;
        let hosted = self.lookup_repo_xrpc(&raw, atproto_400).await?;
        let (actor, verified_link) = self
            .authenticate_reader_for_repo(req, &hosted.did, nsid)
            .await?;
        self.require_xrpc_read_for_method(&hosted, actor.as_ref(), Some(nsid), atproto_400)
            .await?;
        Ok((hosted, actor, verified_link))
    }

    pub(crate) async fn authenticate_optional(
        &self,
        req: &CoreRequest,
        scheme: AuthScheme,
        audience: AudienceScope<'_>,
        allowed_methods: &[&str],
        replay: ReplayMode,
    ) -> CoreResult<Option<VerifiedServiceJwt>> {
        let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION) else {
            return Ok(None);
        };
        let verified = self
            .verify_auth_header(auth_hdr, scheme, audience, allowed_methods, replay)
            .await?;
        Ok(Some(verified))
    }

    pub(crate) async fn authenticate_required(
        &self,
        req: &CoreRequest,
        scheme: AuthScheme,
        audience: AudienceScope<'_>,
        allowed_methods: &[&str],
        replay: ReplayMode,
    ) -> CoreResult<VerifiedServiceJwt> {
        let auth_hdr = req.header_str(&header::AUTHORIZATION).ok_or_else(|| {
            CoreError::new(WireError::auth_required("missing Authorization header"))
        })?;
        self.verify_auth_header(auth_hdr, scheme, audience, allowed_methods, replay)
            .await
    }

    async fn verify_auth_header(
        &self,
        auth_hdr: &str,
        scheme: AuthScheme,
        audience: AudienceScope<'_>,
        allowed_methods: &[&str],
        replay: ReplayMode,
    ) -> CoreResult<VerifiedServiceJwt> {
        let allow_basic = matches!(scheme, AuthScheme::BearerOrBasic);
        let token = extract_auth_jwt(auth_hdr, allow_basic).ok_or_else(|| {
            CoreError::new(WireError::auth_required("invalid Authorization header"))
        })?;
        let parsed = parse_service_jwt(&token)
            .map_err(|err| CoreError::new(AtprotoError::from(err).into_auth_wire_error()))?;
        self.verify_parsed_jwt(parsed, audience, allowed_methods, replay)
            .await
    }

    /// Validates claims, verifies signature (with one key-rotation DID refresh
    /// fallback), and enforces single-use JTI replay protection on an already
    /// parsed Service JWT.
    pub(crate) async fn verify_parsed_jwt(
        &self,
        parsed: ParsedServiceJwt,
        audience: AudienceScope<'_>,
        allowed_methods: &[&str],
        replay: ReplayMode,
    ) -> CoreResult<VerifiedServiceJwt> {
        let knot_did = self.knot_id.as_str();
        let expected_audiences: Vec<&str> = match &audience {
            AudienceScope::KnotOnly => vec![knot_did],
            AudienceScope::RepoOnly(repo) => vec![repo.as_str()],
            AudienceScope::KnotOrRepo(repo) => vec![knot_did, repo.as_str()],
        };

        let now = self.identities.now_unix_seconds();
        let (jti, lxm) = parsed
            .check_claims(&expected_audiences, allowed_methods, now)
            .map_err(|err| CoreError::new(AtprotoError::from(err).into_auth_wire_error()))?;

        let identity = self
            .identities
            .resolve(self.http.as_ref(), &parsed.claims.iss)
            .await
            .map_err(|err| CoreError::new(err.into_auth_wire_error()))?;
        if parsed.verify_signature(&identity.signing_key).is_err() {
            let refreshed = self
                .identities
                .refresh(self.http.as_ref(), &parsed.claims.iss)
                .await
                .map_err(|err| CoreError::new(err.into_auth_wire_error()))?;
            parsed
                .verify_signature(&refreshed.signing_key)
                .map_err(|err| CoreError::new(AtprotoError::from(err).into_auth_wire_error()))?;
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
                self.registry
                    .admit_knot_jti(&verified.issuer, &verified.jti, expires_micros)
                    .await?
            } else {
                let repo_aud = RepoDid::new(&verified.aud_did)
                    .map_err(|e| CoreError::new(WireError::auth_required(e.to_string())))?;
                self.meta
                    .admit_jti(&repo_aud, &verified.issuer, &verified.jti, expires_micros)
                    .await?
            };
            if !admitted {
                return Err(CoreError::new(WireError::auth_required(
                    "replayed service JWT jti",
                )));
            }
        }

        Ok(verified)
    }

    /// Resolves a repository from an XRPC `repo` or `did` parameter
    /// (`did:plc:...` or `owner/rkey`).
    pub(crate) async fn lookup_repo_xrpc(
        &self,
        raw: &str,
        atproto_400: bool,
    ) -> CoreResult<HostedRepo> {
        let not_found = || Self::masked_repo_not_found(atproto_400);

        if let Some((owner_raw, rkey_raw)) = raw.split_once('/') {
            let owner = AccountDid::new(owner_raw).map_err(|_| {
                CoreError::new(WireError::invalid_request("invalid repo owner DID"))
            })?;
            return self
                .registry
                .get_repo_by_name(&owner, rkey_raw)
                .await?
                .ok_or_else(not_found);
        }

        let did = RepoDid::new(raw).map_err(|_| {
            CoreError::new(WireError::invalid_request("invalid repo DID parameter"))
        })?;
        self.registry.get_repo(&did).await?.ok_or_else(not_found)
    }

    /// Resolves a Git Smart HTTP or LFS route prefix:
    /// - `/{did}/...` (`seg2 == None`): exact `RepoDid` (`.git` NOT stripped);
    ///   repo DID audience allowed.
    /// - `/{owner}/{name}/...` (`seg2 == Some(name)`): `owner` is `AccountDid`
    ///   or `Handle`; `name` strips optional `.git`; repo DID audience
    ///   FORBIDDEN per #4 §2.
    pub(crate) async fn resolve_git_route_repo(
        &self,
        seg1: &str,
        seg2: Option<&str>,
    ) -> CoreResult<ResolvedGitTarget> {
        let repo_not_found = || {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        };

        match seg2 {
            None => {
                // Exact RepoDid — `.git` is NOT stripped per #4 §5.
                let did = RepoDid::new(seg1).map_err(|_| repo_not_found())?;
                let repo = self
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
                    self.identities
                        .resolve_handle(self.http.as_ref(), &handle)
                        .await
                        .map_err(|_| repo_not_found())?
                        .did
                } else {
                    return Err(repo_not_found());
                };

                let clone_path = ClonePath::parse(raw_name).ok_or_else(repo_not_found)?;
                let mut found = None;
                for name in clone_path.names() {
                    if let Some(repo) = self
                        .registry
                        .get_repo_by_name(&owner, name.as_str())
                        .await?
                    {
                        found = Some(repo);
                        break;
                    }
                }
                if found.is_none() {
                    for rkey in clone_path.rkeys() {
                        if let Some(repo) = self
                            .registry
                            .get_repo_by_name(&owner, rkey.as_str())
                            .await?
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

    /// Checks whether `actor` can read `repo` as a human member/owner/admin or
    /// collaborator (excluding leased indexers and spindles).
    pub(crate) async fn can_read_repo_as_member(
        &self,
        repo: &HostedRepo,
        actor: Option<&AccountDid>,
    ) -> CoreResult<bool> {
        if repo.visibility == Visibility::Public {
            return Ok(true);
        }
        let Some(actor) = actor else {
            return Ok(false);
        };
        if self.is_admin(actor) {
            return Ok(true);
        }
        if self.is_account_blocked(actor).await? {
            return Ok(false);
        }
        if actor == &repo.owner {
            return Ok(true);
        }
        let standing = self.meta.social_standing(&repo.did, actor).await?;
        Ok(!standing.blocked && standing.role.can_push())
    }

    fn masked_repo_not_found(atproto_400: bool) -> CoreError {
        if atproto_400 {
            CoreError::new(WireError::named(
                StatusCode::BAD_REQUEST,
                "RepoNotFound",
                "repository not found on this knot",
            ))
        } else {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        }
    }

    /// Checks whether `actor` is allowed to read `repo` for `lxm` (public repos
    /// are readable by anyone; private repos allow owner, non-blocked
    /// collaborator, knot admin, named spindle, or an actively leased listed
    /// indexer permitted for `lxm`).
    pub(crate) async fn can_read_repo_for_method(
        &self,
        repo: &HostedRepo,
        actor: Option<&AccountDid>,
        lxm: Option<&str>,
    ) -> CoreResult<bool> {
        if repo.visibility == Visibility::Public {
            return Ok(true);
        }
        let Some(actor) = actor else {
            return Ok(false);
        };
        if self.is_admin(actor) {
            return Ok(true);
        }
        if self.is_account_blocked(actor).await? {
            return Ok(false);
        }
        if actor == &repo.owner {
            return Ok(true);
        }

        let service = ServiceDid::from(actor);
        let check_spindle = lxm.is_some_and(|method| SPINDLE_READS.contains(&method));

        let (standing, spindle, indexer_allowed, active_lease) = futures::try_join!(
            async {
                self.meta
                    .social_standing(&repo.did, actor)
                    .await
                    .map_err(CoreError::from)
            },
            async {
                if check_spindle {
                    self.repo_spindle(&repo.did).await
                } else {
                    Ok(None)
                }
            },
            self.is_indexer_allowed_on_repo_for_method(&repo.did, &service, lxm),
            self.has_active_lease(&repo.did, &service),
        )?;

        if !standing.blocked && standing.role.can_push() {
            return Ok(true);
        }
        if let Some(spindle) = spindle
            && (spindle == actor.as_str() || spindle.starts_with(&format!("{actor}#")))
        {
            return Ok(true);
        }
        Ok(indexer_allowed && active_lease)
    }

    /// Enforces read visibility for XRPC read endpoints, honoring per-repo
    /// `org.tangled.space.indexer.allow` `lxm` restrictions and masking private
    /// repos as `RepoNotFound`.
    pub(crate) async fn require_xrpc_read_for_method(
        &self,
        repo: &HostedRepo,
        actor: Option<&AccountDid>,
        lxm: Option<&str>,
        atproto_400: bool,
    ) -> CoreResult<()> {
        if self.can_read_repo_for_method(repo, actor, lxm).await? {
            return Ok(());
        }
        Err(Self::masked_repo_not_found(atproto_400))
    }

    /// Enforces member-level read visibility for XRPC mutations and token/link
    /// minting, ensuring leased indexers and named spindles can never write to
    /// or mint links for private repositories. Masks private repos as
    /// `RepoNotFound`.
    pub(crate) async fn require_xrpc_member_read(
        &self,
        repo: &HostedRepo,
        actor: Option<&AccountDid>,
        atproto_400: bool,
    ) -> CoreResult<()> {
        if self.can_read_repo_as_member(repo, actor).await? {
            return Ok(());
        }
        Err(Self::masked_repo_not_found(atproto_400))
    }

    /// Checks whether `actor` has Git push / collaborator write authority
    /// (non-blocked owner or collaborator).
    pub(crate) async fn can_push_repo(
        &self,
        repo: &HostedRepo,
        actor: &AccountDid,
    ) -> CoreResult<bool> {
        if self.is_account_blocked(actor).await? {
            return Ok(false);
        }
        if actor == &repo.owner {
            return Ok(true);
        }
        let standing = self.meta.social_standing(&repo.did, actor).await?;
        Ok(!standing.blocked && standing.role.can_push())
    }

    async fn authenticate_transfer_actor(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
        surface: TransferSurface,
        auth: TransferAuth<'_>,
        allowed_lxm: &[&str],
        required: bool,
    ) -> Result<TransferActor, CoreResponse> {
        if let TransferAuth::InProcessSsh(actor) = auth {
            return match actor {
                Some(sub) => Ok(TransferActor::Member(sub.clone())),
                None if required => Err(surface.unauthorized("authentication required")),
                None => Ok(TransferActor::Anonymous),
            };
        }

        if let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
            && is_ssh_gateway_auth_header(auth_hdr)
        {
            let Some(secret) = self.ssh_gateway_secret() else {
                return Err(surface.unauthorized("SSH gateway authentication is not configured"));
            };
            let now = self.clock.now_unix_seconds();
            let Some(SshGatewayClaims::Transfer { sub, .. }) =
                verify_ssh_gateway_token(secret, auth_hdr, now)
            else {
                return Err(surface.unauthorized("invalid SSH gateway authorization token"));
            };
            return Ok(TransferActor::Member(sub));
        }

        if !required
            && surface == TransferSurface::Git
            && let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
            && let Some(token) = extract_auth_jwt(auth_hdr, true)
            && let Some(member) = self.verify_git_link(&token, &target.repo.did)
        {
            return Ok(TransferActor::Member(member));
        }

        let verified = if required {
            self.authenticate_required(
                req,
                AuthScheme::BearerOrBasic,
                target.audience(),
                allowed_lxm,
                ReplayMode::ReusableUntilExpiry,
            )
            .await
            .map(Some)
        } else {
            self.authenticate_optional(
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
                surface.unauthorized(err.message())
            } else {
                CoreResponse::core_error(err)
            }),
        }
    }

    /// Authorizes a Git Smart HTTP or Git LFS read request, optionally
    /// accepting `PrusikSsh` internal transfer tokens or short-lived
    /// `mintLink` git tokens when `surface` is [`TransferSurface::Git`].
    pub(crate) async fn authorize_transfer_read(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
        surface: TransferSurface,
        auth: TransferAuth<'_>,
    ) -> Result<Option<AccountDid>, CoreResponse> {
        let actor = self
            .authenticate_transfer_actor(
                req,
                target,
                surface,
                auth,
                &[UPLOAD_PACK_NSID, RECEIVE_PACK_NSID],
                false,
            )
            .await?;

        let (allowed, resolved) = match actor {
            TransferActor::Anonymous => (
                self.can_read_repo_for_method(&target.repo, None, Some(UPLOAD_PACK_NSID))
                    .await,
                None,
            ),
            TransferActor::Member(did) => (
                self.can_read_repo_as_member(&target.repo, Some(&did)).await,
                Some(did),
            ),
            TransferActor::Jwt(did) => (
                self.can_read_repo_for_method(&target.repo, Some(&did), Some(UPLOAD_PACK_NSID))
                    .await,
                Some(did),
            ),
        };

        match allowed {
            Ok(true) => Ok(resolved),
            Ok(false) => Err(if resolved.is_none() {
                surface.unauthorized("authentication required for private repository")
            } else {
                surface.not_found()
            }),
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }

    /// Authorizes a Git Smart HTTP or Git LFS write request.
    pub(crate) async fn authorize_transfer_write(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
        surface: TransferSurface,
        auth: TransferAuth<'_>,
    ) -> Result<AccountDid, CoreResponse> {
        let actor = match self
            .authenticate_transfer_actor(req, target, surface, auth, &[RECEIVE_PACK_NSID], true)
            .await?
        {
            TransferActor::Member(did) | TransferActor::Jwt(did) => did,
            TransferActor::Anonymous => {
                return Err(surface.unauthorized("authentication required"));
            }
        };

        match self.can_push_repo(&target.repo, &actor).await {
            Ok(true) => Ok(actor),
            Ok(false) => {
                if target.repo.visibility == Visibility::Private
                    && !matches!(
                        self.can_read_repo_as_member(&target.repo, Some(&actor))
                            .await,
                        Ok(true)
                    )
                {
                    return Err(surface.not_found());
                }
                Err(surface.forbidden_write())
            }
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }
}
