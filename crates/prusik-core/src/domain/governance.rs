//! Pure HTTP-free domain logic for knot governance (invite codes, membership,
//! account blocklists with collaborator cascade removal) and repository
//! credentials (`reserveKey`, `mintToken`, `mintLink`).

use prusik_atproto::{multikey_secp256k1, sign_es256k_jwt};
use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, PortError,
    SwapCondition,
};
use prusik_protocol::xrpc::types::{
    CreateInviteCodeInput, CreateInviteCodeOut, CreateRecordOut, EmptyObject, KnotBlockRecord,
    KnotMemberRecord,
};
use prusik_protocol::xrpc::{
    CreateRecord, DeleteRecord, KNOT_BLOCK_COLLECTION, KNOT_MEMBER_COLLECTION, NotFoundStyle,
    XrpcEndpoint, is_git_linkable, is_xrpc_linkable,
};
use prusik_social::{WriteRecordInput, collaborator_collection};
use prusik_types::{
    AccountDid, Nsid, RecordBody, RecordRkey, RepoDid, RepoRkey, ServiceDid, WireError,
    lowercase_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::KnotService;
use crate::access::{links, policy};
use crate::domain::spaces;
use crate::http_types::CoreResult;
use crate::store::commit;

const INVITE_TTL_SECS: i64 = 2 * 24 * 60 * 60;
const INVITE_REDIRECT_BASE: &str = "https://tangled.org/invite";
const MAX_INVITE_CODE_LEN: usize = 128;

const RESERVATION_TTL_SECS: i64 = 3_600;
const MAX_MINT_TOKEN_LIFETIME_SECS: i64 = 60;

const SPINDLE_REPO_READS: &[&str] = &[
    "org.tangled.ci.getPipeline",
    "org.tangled.ci.getWorkflowDefinition",
    "org.tangled.ci.listWorkflowDefinitions",
    "org.tangled.ci.queryPipelines",
    "org.tangled.ci.subscribePipelineLogs",
];

const SPINDLE_REPO_PUSH_METHODS: &[&str] = &[
    "org.tangled.ci.approvePipeline",
    "org.tangled.ci.cancelPipeline",
    "org.tangled.ci.retryPipeline",
    "org.tangled.event.notifyEvent",
    "org.tangled.secret.addSecret",
    "org.tangled.secret.listSecrets",
    "org.tangled.secret.removeSecret",
    "org.tangled.webhook.createWebhook",
    "org.tangled.webhook.deleteWebhook",
    "org.tangled.webhook.listWebhookDeliveries",
    "org.tangled.webhook.listWebhooks",
    "org.tangled.webhook.retryWebhookDelivery",
    "org.tangled.webhook.updateWebhook",
];

/// Request payload for `org.tangled.temp.server.redeemInviteCode`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RedeemInviteInput {
    pub code: String,
}

/// Knot-level governance mutation kind (`org.tangled.knot.{member,block}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnotGovernanceOp {
    Create,
    Delete,
}

/// Wire response produced by [`apply_knot_governance_record`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum KnotGovernanceOutcome {
    Created(CreateRecordOut),
    Deleted(EmptyObject),
}

/// Request payload for `org.tangled.repo.reserveKey`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReserveKeyInput {
    pub repo: RepoDid,
    #[serde(default)]
    pub rkey: Option<String>,
}

/// Response payload for `org.tangled.repo.reserveKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReserveKeyOut {
    pub repo: RepoDid,
    pub key: String,
}

/// Request payload for `org.tangled.repo.mintToken`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MintTokenInput {
    pub repo: RepoDid,
    pub aud: String,
    pub lxm: Nsid,
    pub exp: i64,
}

/// Response payload for `org.tangled.repo.mintToken`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MintTokenOut {
    pub token: String,
}

/// Request payload for `org.tangled.repo.mintLink`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MintLinkInput {
    pub repo: RepoDid,
    pub method: Nsid,
    #[serde(default)]
    pub params: Map<String, Value>,
    #[serde(default)]
    pub download: Option<String>,
}

/// Response payload for `org.tangled.repo.mintLink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MintLinkOut {
    pub url: String,
    pub expires_at: String,
}

#[derive(Serialize)]
struct MintTokenAct<'a> {
    sub: &'a str,
}

#[derive(Serialize)]
struct MintTokenJwtClaims<'a> {
    iss: &'a str,
    aud: &'a str,
    lxm: &'a str,
    iat: i64,
    exp: i64,
    jti: &'a str,
    act: MintTokenAct<'a>,
}

fn is_valid_invite_code(code: &str) -> bool {
    (1..=MAX_INVITE_CODE_LEN).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Parses a target service audience string of the form `did:...` or
/// `did:...#fragment`.
pub fn parse_did_service(raw: &str) -> CoreResult<(ServiceDid, Option<String>)> {
    match raw.split_once('#') {
        Some((did_part, fragment)) => {
            if fragment.is_empty()
                || !fragment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(WireError::invalid_request("invalid audience DID fragment"));
            }
            let did = ServiceDid::new(did_part)?;

            Ok((did, Some(fragment.to_owned())))
        }
        None => Ok((ServiceDid::new(raw)?, None)),
    }
}

/// Validates whether `method` is eligible for `org.tangled.repo.mintLink`
/// (either a Git read link or a linkable XRPC read method) before caller
/// authentication.
pub fn validate_mint_link_method(method: &str) -> CoreResult<()> {
    if is_git_linkable(method) || is_xrpc_linkable(method) {
        Ok(())
    } else {
        Err(WireError::invalid_request(format!(
            "{method} isn't a method a link can open"
        )))
    }
}

/// Builds the Tangled invite redemption redirect URL for `GET /invite/<code>`,
/// returning `None` when `code` is syntactically invalid.
pub fn invite_redirect_url(svc: &KnotService, code: &str) -> Option<String> {
    if !is_valid_invite_code(code) {
        return None;
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("knot", &svc.config.hostname)
        .append_pair("code", code)
        .finish();
    Some(format!("{INVITE_REDIRECT_BASE}?{query}"))
}

/// Generates and stores a new single- or multi-use invite code
/// (`org.tangled.temp.server.createInviteCode`), emitting both `url` and `uri`
/// in the response payload.
pub async fn create_invite_code(
    svc: &KnotService,
    actor: &AccountDid,
    input: CreateInviteCodeInput,
) -> CoreResult<CreateInviteCodeOut> {
    let max_uses = input.max_uses.unwrap_or(1).max(1);

    let mut raw = [0u8; 16];
    svc.entropy.fill_bytes(&mut raw)?;
    let code = lowercase_hex(&raw);
    let now = svc.now_unix_seconds();
    let expires_at = now.saturating_add_secs(INVITE_TTL_SECS);

    svc.registry
        .create_invite_code(InviteCodeRecord {
            code: code.clone(),
            created_by: actor.clone(),
            created_at: now,
            expires_at: Some(expires_at),
            max_uses,
            uses: 0,
            revoked: false,
        })
        .await?;

    let invite_url = format!("https://{}/invite/{code}", svc.config.hostname);

    Ok(CreateInviteCodeOut {
        code,
        url: Some(invite_url.clone()),
        uri: Some(invite_url),
        expires_at: Some(expires_at.to_rfc3339_utc()),
    })
}

/// Redeems an invite code for `actor`, granting knot membership idempotently
/// (`org.tangled.temp.server.redeemInviteCode`).
pub async fn redeem_invite_code(
    svc: &KnotService,
    actor: &AccountDid,
    input: RedeemInviteInput,
) -> CoreResult<EmptyObject> {
    policy::ensure_not_blocked(svc, actor).await?;

    let now = svc.now_unix_seconds();
    let redeemed = svc
        .registry
        .redeem_invite_code(&input.code, actor, now)
        .await
        .map_err(|err| match err {
            PortError::NotFound(_) | PortError::InvalidInput(_) => WireError::invite_not_found(
                "this invite code is unknown, already spent, or expired",
            ),
            other => WireError::from(other),
        })?;

    // Ensure idempotent membership even if a custom store only consumes `uses`
    // inside `redeem_invite_code`.
    if !policy::is_account_member(svc, actor).await? {
        match svc
            .registry
            .add_member(MemberRecord {
                did: actor.clone(),
                invited_by: Some(redeemed.created_by),
                created_at: now,
            })
            .await
        {
            Ok(()) | Err(PortError::AlreadyExists(_)) => {}
            Err(err) => return Err(WireError::from(err)),
        }
    }

    Ok(EmptyObject {})
}

/// Applies a knot-level membership or account blocklist mutation
/// (`org.tangled.knot.member` / `org.tangled.knot.block`), cascading
/// collaborator removal across hosted repositories when blocking an account.
pub async fn apply_knot_governance_record(
    svc: &KnotService,
    op: KnotGovernanceOp,
    input: WriteRecordInput,
) -> CoreResult<KnotGovernanceOutcome> {
    let now = svc.now_unix_seconds();
    let subject_raw = input
        .rkey
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            input
                .record
                .as_ref()
                .and_then(|v| v.get("subject").or_else(|| v.get("did")))
                .and_then(Value::as_str)
        })
        .ok_or_else(|| {
            WireError::invalid_request("missing subject DID rkey for knot governance record")
        })?;
    let subject = AccountDid::new(subject_raw)?;

    match (input.collection.as_str(), op) {
        (KNOT_MEMBER_COLLECTION, KnotGovernanceOp::Create) => {
            if svc.is_admin(&subject) {
                return Err(WireError::invalid_grant(
                    "a knot admin is already a member, so a member grant can't name them",
                ));
            }
            let invited_by = svc
                .config
                .admins
                .first()
                .cloned()
                .or_else(|| AccountDid::new(svc.knot_id.as_str()).ok());
            svc.registry
                .add_member(MemberRecord {
                    did: subject.clone(),
                    invited_by,
                    created_at: now,
                })
                .await?;
            let record = KnotMemberRecord {
                kind: KNOT_MEMBER_COLLECTION.to_owned(),
                subject: subject.clone(),
                created_at: Some(now.to_rfc3339_utc()),
            };
            let body =
                RecordBody::from_cbor(&record).map_err(|e| WireError::internal(e.to_string()))?;

            Ok(KnotGovernanceOutcome::Created(CreateRecordOut {
                uri: format!("at://{}/{KNOT_MEMBER_COLLECTION}/{subject}", svc.knot_id),
                cid: body.cid().to_string(),
                commit: None,
                validation_status: Some("valid".to_owned()),
                change_id: None,
            }))
        }
        (KNOT_MEMBER_COLLECTION, KnotGovernanceOp::Delete) => {
            svc.registry.remove_member(&subject).await?;

            Ok(KnotGovernanceOutcome::Deleted(EmptyObject {}))
        }
        (KNOT_BLOCK_COLLECTION, KnotGovernanceOp::Create) => {
            if svc.is_admin(&subject) {
                return Err(WireError::forbidden("admin cannot be banned"));
            }
            let reason = input
                .record
                .as_ref()
                .and_then(|v| v.get("reason"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            svc.registry
                .block_account(BlockRecord {
                    did: subject.clone(),
                    reason: reason.clone(),
                    created_at: now,
                })
                .await?;

            // Cascade collaborator removal across all hosted repos.
            cascade_remove_collaborator(svc, &subject).await;

            let record = KnotBlockRecord {
                kind: KNOT_BLOCK_COLLECTION.to_owned(),
                subject: subject.clone(),
                reason: reason.filter(|r| !r.is_empty()),
                created_at: Some(now.to_rfc3339_utc()),
            };
            let body =
                RecordBody::from_cbor(&record).map_err(|e| WireError::internal(e.to_string()))?;

            Ok(KnotGovernanceOutcome::Created(CreateRecordOut {
                uri: format!("at://{}/{KNOT_BLOCK_COLLECTION}/{subject}", svc.knot_id),
                cid: body.cid().to_string(),
                commit: None,
                validation_status: Some("valid".to_owned()),
                change_id: None,
            }))
        }
        (KNOT_BLOCK_COLLECTION, KnotGovernanceOp::Delete) => {
            svc.registry.unblock_account(&subject).await?;

            Ok(KnotGovernanceOutcome::Deleted(EmptyObject {}))
        }
        _ => {
            let op_nsid = match op {
                KnotGovernanceOp::Create => CreateRecord::NSID,
                KnotGovernanceOp::Delete => DeleteRecord::NSID,
            };

            Err(WireError::invalid_request(format!(
                "unsupported knot governance operation {op_nsid} on {}",
                input.collection
            )))
        }
    }
}

async fn cascade_remove_collaborator(svc: &KnotService, subject: &AccountDid) {
    let Ok(rkey) = RecordRkey::new(subject.as_str()) else {
        return;
    };
    let col = collaborator_collection();
    let repos = match svc.list_all_hosted_repos().await {
        Ok(repos) => repos,
        Err(err) => {
            tracing::warn!(
                subject = %subject,
                error = %err,
                "failed to list hosted repos for collaborator cascade removal"
            );
            return;
        }
    };
    for repo in repos {
        match svc.meta.record(&repo.did, &col, &rkey).await {
            Ok(Some(_)) => {}
            Ok(None) => continue,
            Err(err) => {
                tracing::warn!(
                    repo = %repo.did,
                    subject = %subject,
                    error = %err,
                    "failed to inspect collaborator record during cascade removal"
                );
                continue;
            }
        }
        let writes = vec![commit::delete_record_write(
            col.clone(),
            rkey.clone(),
            SwapCondition::Any,
        )];
        if let Err(err) = spaces::commit_records_and_notify(
            svc,
            &repo.did,
            repo.visibility,
            writes,
            None,
            None,
            false,
        )
        .await
        {
            tracing::warn!(
                repo = %repo.did,
                subject = %subject,
                error = %err,
                "failed to commit collaborator cascade removal"
            );
        }
    }
}

/// Reserves this knot's signing key for a pre-allocated repository DID
/// (`org.tangled.repo.reserveKey`).
pub async fn reserve_key(
    svc: &KnotService,
    actor: &AccountDid,
    input: ReserveKeyInput,
) -> CoreResult<ReserveKeyOut> {
    policy::require_can_create_repo(svc, actor).await?;

    if input.repo.as_str() == svc.knot_id.as_str() {
        return Err(WireError::invalid_request(
            "repo mustn't be knot's own identity",
        ));
    }
    if svc.registry.get_repo(&input.repo).await?.is_some() {
        return Err(WireError::conflict(
            "that repo DID is already hosted on this knot",
        ));
    }
    if svc.registry.is_deleted(&input.repo).await? {
        return Err(WireError::conflict("repository DID was previously deleted"));
    }

    let now = svc.now_unix_seconds();
    if let Some(existing) = svc.registry.get_reservation(&input.repo, now).await?
        && existing.owner != *actor
    {
        return Err(WireError::conflict(
            "that repo DID is reserved by another account",
        ));
    }

    let rkey = match input.rkey.as_deref() {
        Some(raw) if !raw.is_empty() => RepoRkey::new(raw)?,
        _ => RepoRkey::new("reserved")?,
    };
    let key = multikey_secp256k1(&svc.signer.public_key_compressed());
    let reservation = KeyReservation {
        repo_did: input.repo.clone(),
        owner: actor.clone(),
        rkey,
        signing_key_multibase: key.clone(),
        expires_at: now.saturating_add_secs(RESERVATION_TTL_SECS),
    };
    svc.registry
        .put_reservation(reservation, now)
        .await
        .map_err(|err| match err {
            PortError::AlreadyExists(msg) => WireError::conflict(msg),
            other => WireError::from(other),
        })?;

    Ok(ReserveKeyOut {
        repo: input.repo,
        key,
    })
}

/// Mints a short-lived delegated repository-signed `ES256K` Service JWT
/// targeting the repository's named spindle or an allowed indexer
/// (`org.tangled.repo.mintToken`).
pub async fn mint_token(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: &AccountDid,
    input: MintTokenInput,
) -> CoreResult<MintTokenOut> {
    let (aud_did, _fragment) = parse_did_service(&input.aud)?;

    policy::ensure_not_blocked(svc, actor).await?;
    policy::require_xrpc_member_read(svc, repo, Some(actor), NotFoundStyle::Repo404).await?;

    let method_str = input.lxm.as_str();
    let is_spindle_read = SPINDLE_REPO_READS.contains(&method_str);
    let is_spindle_push = SPINDLE_REPO_PUSH_METHODS.contains(&method_str);

    if !is_spindle_read && !policy::can_push_repo(svc, repo, actor).await? {
        return Err(WireError::forbidden(
            "minting this repo token requires push access",
        ));
    }

    if is_spindle_read || is_spindle_push {
        let spindle = policy::repo_spindle(svc, &repo.did).await?;
        let matches_spindle = spindle
            .as_deref()
            .is_some_and(|named| named == input.aud || named == aud_did.as_str());
        if !matches_spindle {
            return Err(WireError::forbidden(
                "this token only goes to the spindle this repo names",
            ));
        }
    } else if !policy::is_indexer_allowed_on_repo_for_method(svc, &repo.did, &aud_did, None).await?
    {
        return Err(WireError::forbidden(
            "this token only goes to an indexer this repo allows",
        ));
    }

    let now = svc.clock.now_unix_seconds();
    if input.exp <= now {
        return Err(WireError::invalid_request(
            "token exp must be in the future",
        ));
    }
    let expires_at = input
        .exp
        .min(now.saturating_add(MAX_MINT_TOKEN_LIFETIME_SECS));

    let mut nonce = [0u8; 16];
    svc.entropy.fill_bytes(&mut nonce)?;
    let jti = lowercase_hex(&nonce);

    let claims = MintTokenJwtClaims {
        iss: repo.did.as_str(),
        aud: &input.aud,
        lxm: method_str,
        iat: now,
        exp: expires_at,
        jti: &jti,
        act: MintTokenAct {
            sub: actor.as_str(),
        },
    };
    let token = sign_es256k_jwt(svc.signer.as_ref(), "JWT", &claims)?;

    Ok(MintTokenOut { token })
}

/// Mints a short-lived signed read link URL (`tangled-link+jwt`) for an
/// authorized repository member (`org.tangled.repo.mintLink`).
pub async fn mint_link(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: &AccountDid,
    input: MintLinkInput,
) -> CoreResult<MintLinkOut> {
    validate_mint_link_method(input.method.as_str())?;
    policy::ensure_not_blocked(svc, actor).await?;
    policy::require_xrpc_member_read(svc, repo, Some(actor), NotFoundStyle::Repo404).await?;

    let minted = links::mint_read_link(
        svc,
        &repo.did,
        actor,
        &input.method,
        input.params,
        input.download.as_deref(),
    )?;

    Ok(MintLinkOut {
        url: minted.url,
        expires_at: minted.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures::executor::block_on;
    use prusik_atproto::{K256Signer, parse_service_jwt};
    use prusik_ports::{
        Clock, FirehoseHub, HttpClient, ObjectStore, PortError, RegistryStore, RepoMetaStore,
        Signer, portable_async_trait,
    };
    use prusik_testutil::{
        ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
    };
    use prusik_types::{BranchName, ContributionPolicy, ObjectFormat, RepoName, Tid, Visibility};
    use url::Url;

    use super::*;
    use crate::{KnotConfig, KnotPorts};

    struct NoopFirehose;

    #[portable_async_trait]
    impl FirehoseHub for NoopFirehose {
        async fn deliver_public_frame(
            &self,
            _repo: &RepoDid,
            _rev: &Tid,
            _frame: bytes::Bytes,
        ) -> Result<i64, PortError> {
            Ok(1)
        }
    }

    fn test_service(admin: AccountDid) -> KnotService {
        let clock = Arc::new(ManualClock::new(1_780_500_000_000_000));
        let mut cfg = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        cfg.plc_url = "local".to_owned();
        cfg.admins = vec![admin];
        KnotService::new(
            cfg,
            KnotPorts {
                objects: Arc::new(MemObjectStore::new()) as Arc<dyn ObjectStore>,
                meta: Arc::new(MemRepoMetaStore::with_clock(
                    Arc::clone(&clock) as Arc<dyn Clock>
                )) as Arc<dyn RepoMetaStore>,
                registry: Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>))
                    as Arc<dyn RegistryStore>,
                firehose: Arc::new(NoopFirehose) as Arc<dyn FirehoseHub>,
                http: Arc::new(MockHttpClient::new()) as Arc<dyn HttpClient>,
                clock: clock as Arc<dyn Clock>,
                entropy: Arc::new(SeededEntropy::new(11)),
                signer: Arc::new(K256Signer::from_slice(&[5u8; 32]).unwrap()) as Arc<dyn Signer>,
            },
        )
        .unwrap()
    }

    #[test]
    fn invites_governance_cbor_and_typed_credentials_roundtrip() {
        let admin = AccountDid::new("did:plc:admin1234567890abcdefghi").unwrap();
        let member = AccountDid::new("did:plc:member1234567890abcdefgh").unwrap();
        let svc = test_service(admin.clone());

        assert_eq!(
            invite_redirect_url(&svc, "abc-123_Z").as_deref(),
            Some("https://tangled.org/invite?knot=knot.example.com&code=abc-123_Z")
        );
        assert!(invite_redirect_url(&svc, "../bad").is_none());

        assert!(validate_mint_link_method("org.tangled.git.getBlob").is_ok());
        assert!(validate_mint_link_method("org.tangled.git.uploadPack").is_ok());
        assert!(validate_mint_link_method("org.tangled.repo.createRepo").is_err());

        block_on(async {
            let invite =
                create_invite_code(&svc, &admin, CreateInviteCodeInput { max_uses: Some(2) })
                    .await
                    .unwrap();
            assert_eq!(invite.url, invite.uri);
            assert!(invite.url.as_deref().unwrap().contains(&invite.code));

            assert_eq!(
                redeem_invite_code(&svc, &member, RedeemInviteInput { code: invite.code })
                    .await
                    .unwrap(),
                EmptyObject {}
            );
            assert!(svc.registry.is_member(&member).await.unwrap());

            let block_out = apply_knot_governance_record(
                &svc,
                KnotGovernanceOp::Create,
                WriteRecordInput {
                    repo: RepoDid::new(svc.knot_id.as_str()).unwrap(),
                    collection: KNOT_BLOCK_COLLECTION.to_owned(),
                    rkey: Some(member.as_str().to_owned()),
                    record: None,
                    swap_record: None,
                    swap_commit: None,
                },
            )
            .await
            .unwrap();
            assert!(matches!(block_out, KnotGovernanceOutcome::Created(_)));
            assert!(svc.registry.is_blocked(&member).await.unwrap());

            let unblock_out = apply_knot_governance_record(
                &svc,
                KnotGovernanceOp::Delete,
                WriteRecordInput {
                    repo: RepoDid::new(svc.knot_id.as_str()).unwrap(),
                    collection: KNOT_BLOCK_COLLECTION.to_owned(),
                    rkey: Some(member.as_str().to_owned()),
                    record: None,
                    swap_record: None,
                    swap_commit: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(serde_json::to_string(&unblock_out).unwrap(), "{}");
            assert!(!svc.registry.is_blocked(&member).await.unwrap());

            // mint_token uses typed MintTokenJwtClaims and clamps exp to +60s
            let repo_did = RepoDid::new("did:plc:repo1234567890abcdefghij").unwrap();
            let repo_name = RepoName::new("demo").unwrap();
            let hosted = HostedRepo {
                did: repo_did.clone(),
                owner: admin.clone(),
                rkey: RepoRkey::from_repo_name(&repo_name).unwrap(),
                name: repo_name,
                object_format: ObjectFormat::Sha1,
                visibility: Visibility::Public,
                contribution_policy: ContributionPolicy::Anyone,
                default_branch: BranchName::new("main").unwrap(),
                description: None,
                created_at_secs: 1_780_500_000,
            };
            svc.registry.register_repo(hosted.clone()).await.unwrap();
            svc.meta.create_repo(hosted.clone()).await.unwrap();

            let indexer = ServiceDid::new("did:web:indexer.example.com").unwrap();
            let mut cfg_svc = svc;
            cfg_svc.config.trusted_indexers.push(indexer.clone());
            let minted = mint_token(
                &cfg_svc,
                &hosted,
                &admin,
                MintTokenInput {
                    repo: repo_did.clone(),
                    aud: indexer.as_str().to_owned(),
                    lxm: Nsid::new("org.tangled.space.refreshLease").unwrap(),
                    exp: 1_780_500_500,
                },
            )
            .await
            .unwrap();
            let parsed = parse_service_jwt(&minted.token).unwrap();
            assert_eq!(parsed.claims.iss.as_str(), repo_did.as_str());
            assert_eq!(parsed.claims.exp, 1_780_500_060);
        });
    }
}
