//! Internal SSH gateway repository-access lookup (`resolve_ssh_repo_access` and
//! `GET /_internal/ssh/repo-access`) using [`prusik_protocol::ssh`].

use http::{Method, StatusCode, header};
use prusik_ports::ListRecordsQuery;
use prusik_protocol::ssh::{SshGatewayClaims, SshRepoAccessResponse, verify_ssh_gateway_token};
use prusik_protocol::xrpc::XrpcQuery;
use prusik_social::collaborator_collection;
use prusik_types::{AccountDid, RepoDid, WireError};

use crate::KnotService;
use crate::access::{policy, transfer};
use crate::http_types::{CoreRequest, CoreResponse, CoreResult};

const COLLABORATOR_PAGE_LIMIT: u32 = 100;

#[derive(XrpcQuery)]
#[query(decode_only)]
struct RepoAccessQuery {
    seg1: String,
    seg2: Option<String>,
}

/// Lists all active, non-blocked collaborator account DIDs recorded in
/// `org.tangled.graph.collaborator` for `repo_did` (excluding `owner`).
async fn active_repo_collaborators(
    svc: &KnotService,
    repo_did: &RepoDid,
    owner: &AccountDid,
) -> CoreResult<Vec<AccountDid>> {
    let col = collaborator_collection();
    let mut collaborators = Vec::new();
    let mut cursor: Option<String> = None;

    loop {
        let page = svc
            .meta
            .list_records(
                repo_did,
                ListRecordsQuery {
                    collection: col.clone(),
                    limit: COLLABORATOR_PAGE_LIMIT,
                    cursor: cursor.clone(),
                    reverse: true,
                },
            )
            .await?;
        let page_len = page.len();
        let next_cursor = page.last().map(|rec| rec.rkey.as_str().to_owned());

        for rec in page {
            if let Ok(did) = AccountDid::new(rec.rkey.as_str())
                && &did != owner
                && !policy::is_account_blocked(svc, &did).await?
            {
                collaborators.push(did);
            }
        }

        if page_len < COLLABORATOR_PAGE_LIMIT as usize || next_cursor == cursor {
            break;
        }
        cursor = next_cursor;
    }

    Ok(collaborators)
}

/// Resolves repository visibility, owner, and active non-blocked collaborators
/// for SSH offered-key (`git@`) authentication using the exact same path rules
/// as Git Smart HTTP (`seg1` alone as `RepoDid`, or `seg1` + `seg2` as
/// `owner/name`).
///
/// Returns `Ok(None)` when the repository does not exist on this knot.
pub async fn resolve_ssh_repo_access(
    svc: &KnotService,
    seg1: &str,
    seg2: Option<&str>,
) -> CoreResult<Option<SshRepoAccessResponse>> {
    let target = match transfer::resolve_git_route_repo(svc, seg1, seg2).await {
        Ok(target) => target,
        Err(err) if err.status() == StatusCode::NOT_FOUND => return Ok(None),
        Err(err) => return Err(err),
    };
    let collaborators =
        active_repo_collaborators(svc, &target.repo.did, &target.repo.owner).await?;

    Ok(Some(SshRepoAccessResponse {
        repo_did: target.repo.did,
        visibility: target.repo.visibility,
        owner: target.repo.owner,
        collaborators,
    }))
}

/// `GET /_internal/ssh/repo-access?seg1=<...>[&seg2=<...>]`
pub(crate) async fn handle_repo_access(svc: &KnotService, req: &CoreRequest) -> CoreResponse {
    let Some(secret) = svc.ssh_gateway_secret() else {
        return CoreResponse::wire_error(&WireError::not_found(
            "SSH gateway internal endpoints are disabled",
        ));
    };
    if req.method != Method::GET {
        return CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED);
    }

    let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION) else {
        return CoreResponse::wire_error(&WireError::auth_required(
            "missing SSH gateway Authorization header",
        ));
    };
    let now = svc.clock.now_unix_seconds();
    let Ok(SshGatewayClaims::RepoAccess { .. }) = verify_ssh_gateway_token(secret, auth_hdr, now)
    else {
        return CoreResponse::wire_error(&WireError::auth_required(
            "invalid SSH gateway authorization token",
        ));
    };

    let q: RepoAccessQuery = match req.parse_query() {
        Ok(q) => q,
        Err(err) => return CoreResponse::wire_error(&err),
    };

    let resp = match resolve_ssh_repo_access(svc, &q.seg1, q.seg2.as_deref()).await {
        Ok(Some(resp)) => resp,
        Ok(None) => {
            return CoreResponse::wire_error(&WireError::repo_not_found(
                "repository not found on this knot",
            ));
        }
        Err(err) => return CoreResponse::wire_error(&err),
    };

    CoreResponse::ok_json(&resp).with_static_header(header::CACHE_CONTROL, "no-store")
}
