//! Knot governance: invite codes, membership & blocklist records, and
//! repository spindle / indexer allow-list lookups.

use std::collections::{BTreeMap, BTreeSet};

use http::{StatusCode, header};
use prusik_atrepo::{Ipld, decode as decode_cbor};
use prusik_ports::{
    BlockRecord, InviteCodeRecord, MemberRecord, PortError, RecordCommitTx, RecordWrite,
    RecordWriteKind, SwapCondition,
};
use prusik_social::{
    CREATE_RECORD_NSID, DELETE_RECORD_NSID, WriteRecordInput, collaborator_collection,
    decode_indexer_blocks, indexer_allow_collection, indexer_blocks_collection,
    manifest_collection,
};
use prusik_types::{
    AccountDid, RecordBody, RecordRkey, RepoDid, ServiceDid, Visibility, WireError, lowercase_hex,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::space::{DEFAULT_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS, MIN_LEASE_TTL_SECS};
use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

pub const CREATE_INVITE_CODE_NSID: &str = "org.tangled.temp.server.createInviteCode";
pub const REDEEM_INVITE_CODE_NSID: &str = "org.tangled.temp.server.redeemInviteCode";
pub const KNOT_MEMBER_COLLECTION: &str = "org.tangled.knot.member";
pub const KNOT_BLOCK_COLLECTION: &str = "org.tangled.knot.block";

const INVITE_TTL_SECS: i64 = 2 * 24 * 60 * 60;
const INVITE_REDIRECT_BASE: &str = "https://tangled.org/invite";
const MAX_INVITE_CODE_LEN: usize = 128;

fn is_valid_invite_code(code: &str) -> bool {
    (1..=MAX_INVITE_CODE_LEN).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Deserialize)]
struct CreateInviteInput {
    #[serde(rename = "maxUses", default)]
    max_uses: Option<u32>,
}

#[derive(Deserialize)]
struct RedeemInviteInput {
    code: String,
}

impl KnotService {
    /// Reads the `spindle` DID configured in a repository's manifest record, if
    /// present.
    pub(crate) async fn repo_spindle(&self, repo: &RepoDid) -> CoreResult<Option<String>> {
        let Some(rec) = self
            .meta
            .record(repo, &manifest_collection(), &RecordRkey::self_key())
            .await?
        else {
            return Ok(None);
        };
        let Ok(Ipld::Map(map)) = decode_cbor(&rec.body) else {
            return Ok(None);
        };
        match map.get("spindle") {
            Some(Ipld::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
            _ => Ok(None),
        }
    }

    /// Reads the set of blocked indexer DIDs stored in
    /// `org.tangled.space.indexer.blocks/self` for `repo`.
    pub(crate) async fn blocked_indexers_for_repo(
        &self,
        repo: &RepoDid,
    ) -> CoreResult<BTreeSet<ServiceDid>> {
        let Some(rec) = self
            .meta
            .record(repo, &indexer_blocks_collection(), &RecordRkey::self_key())
            .await?
        else {
            return Ok(BTreeSet::new());
        };
        let blocked = decode_indexer_blocks(&rec.body).unwrap_or_default();
        Ok(blocked.into_iter().collect())
    }

    /// Returns `true` if `service` is listed in `repo`'s
    /// `org.tangled.space.indexer.blocks/self` record.
    pub(crate) async fn is_indexer_blocked_on_repo(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
    ) -> CoreResult<bool> {
        Ok(self
            .blocked_indexers_for_repo(repo)
            .await?
            .contains(service))
    }

    /// Verifies that `indexer`'s DID document publishes a `#tangled_indexer`
    /// (`TangledIndexer`) service endpoint (`knot2`'s `require_listening`).
    pub(crate) async fn require_indexer_listening(&self, indexer: &ServiceDid) -> CoreResult<()> {
        let account_did = AccountDid::from(indexer);
        let map_err = |err: prusik_atproto::AtprotoError| {
            if err.is_transient() {
                CoreError::new(WireError::upstream_unavailable(format!(
                    "failed to resolve indexer DID {indexer}: {err}"
                )))
            } else {
                CoreError::new(WireError::invalid_request(format!(
                    "indexer {indexer} DID document could not be resolved: {err}"
                )))
            }
        };

        let identity = self
            .identities
            .resolve(self.http.as_ref(), &account_did)
            .await
            .map_err(map_err)?;
        if identity.indexer_endpoint.is_some() {
            return Ok(());
        }

        let refreshed = self
            .identities
            .refresh(self.http.as_ref(), &account_did)
            .await
            .map_err(map_err)?;
        if refreshed.indexer_endpoint.is_some() {
            Ok(())
        } else {
            Err(CoreError::new(WireError::invalid_request(format!(
                "indexer {indexer} does not publish a #tangled_indexer service endpoint"
            ))))
        }
    }

    /// Returns all allowed `(ServiceDid, ttl_secs)` indexers for `repo`
    /// (combining `config.trusted_indexers` and any
    /// `org.tangled.space.indexer.allow` records stored on `repo`, excluding
    /// indexers blocked in `org.tangled.space.indexer.blocks/self`).
    pub(crate) async fn allowed_indexers_for_repo(
        &self,
        repo: &RepoDid,
    ) -> CoreResult<Vec<(ServiceDid, u64)>> {
        let (blocked, records) = futures::try_join!(self.blocked_indexers_for_repo(repo), async {
            self.meta
                .list_records(
                    repo,
                    prusik_ports::ListRecordsQuery {
                        collection: indexer_allow_collection(),
                        limit: 100,
                        cursor: None,
                        reverse: false,
                    },
                )
                .await
                .map_err(CoreError::from)
        })?;
        let mut map: BTreeMap<ServiceDid, u64> = BTreeMap::new();
        for did in &self.config.trusted_indexers {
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
            if let Ok(Ipld::Map(fields)) = decode_cbor(&rec.body)
                && let Some(Ipld::Integer(v)) = fields.get("ttl")
                && let Ok(secs) = u64::try_from(*v)
            {
                ttl = secs.clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
            }
            map.insert(did, ttl);
        }
        Ok(map.into_iter().collect())
    }

    /// Checks whether `service` is allowed as an indexer on `repo` for optional
    /// method `lxm`.
    ///
    /// Indexers listed in `org.tangled.space.indexer.blocks/self` are always
    /// rejected. When the repository carries an explicit
    /// `org.tangled.space.indexer.allow` record for `service`, its `lxm` list
    /// is enforced whenever `lxm` is `Some`. Configured `trusted_indexers`
    /// without an explicit allow record (such as pre-seeding private repos)
    /// retain default read access unless blocked.
    pub(crate) async fn is_indexer_allowed_on_repo_for_method(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
        lxm: Option<&str>,
    ) -> CoreResult<bool> {
        let allow_rkey = RecordRkey::new(service.as_str()).ok();
        let (blocked, allow_rec) =
            futures::try_join!(self.is_indexer_blocked_on_repo(repo, service), async {
                match allow_rkey.as_ref() {
                    Some(rkey) => self
                        .meta
                        .record(repo, &indexer_allow_collection(), rkey)
                        .await
                        .map_err(CoreError::from),
                    None => Ok(None),
                }
            })?;
        if blocked {
            return Ok(false);
        }
        if let Some(rec) = allow_rec {
            let Ok(Ipld::Map(fields)) = decode_cbor(&rec.body) else {
                return Ok(false);
            };
            if let Some(Ipld::List(items)) = fields.get("lxm") {
                return Ok(match lxm {
                    Some(method) => items
                        .iter()
                        .any(|item| matches!(item, Ipld::String(s) if s == method)),
                    None => !items.is_empty(),
                });
            }
            return Ok(self.config.trusted_indexers.contains(service));
        }
        Ok(self.config.trusted_indexers.contains(service))
    }

    pub(crate) async fn is_indexer_allowed_on_repo(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
    ) -> CoreResult<bool> {
        self.is_indexer_allowed_on_repo_for_method(repo, service, None)
            .await
    }

    pub(crate) async fn is_listed_indexer(&self, service: &ServiceDid) -> CoreResult<bool> {
        if self.config.trusted_indexers.contains(service) {
            return Ok(true);
        }
        let Ok(rkey) = RecordRkey::new(service.as_str()) else {
            return Ok(false);
        };
        let allow_col = indexer_allow_collection();
        for repo in self.list_all_hosted_repos().await? {
            if repo.visibility == Visibility::Private
                && !self.is_indexer_blocked_on_repo(&repo.did, service).await?
                && self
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

    // -----------------------------------------------------------------------
    // Invite codes (`GET /invite/<code>`, `createInviteCode` /
    // `redeemInviteCode`)
    // -----------------------------------------------------------------------

    /// `GET /invite/<code>` — redirects to Tangled's invite redemption page
    /// (`https://tangled.org/invite?knot=<hostname>&code=<code>`).
    pub(crate) fn handle_invite_redirect(&self, code: &str) -> CoreResponse {
        if !is_valid_invite_code(code) {
            return CoreResponse::wire_error(&WireError::invalid_request("invalid invite code"));
        }

        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("knot", &self.config.hostname)
            .append_pair("code", code)
            .finish();
        let location = format!("{INVITE_REDIRECT_BASE}?{query}");

        CoreResponse::empty(StatusCode::FOUND)
            .with_header(header::LOCATION, &location)
            .with_static_header(header::CACHE_CONTROL, "no-store")
    }

    /// `POST /xrpc/org.tangled.temp.server.createInviteCode`
    pub(crate) async fn create_invite_code(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let admin = self
            .authenticate_admin_jwt_or_basic(req, CREATE_INVITE_CODE_NSID)
            .await?;

        let max_uses = if req.body.is_empty() {
            1
        } else {
            let input: CreateInviteInput = parse_json_body(&req.body)?;
            input.max_uses.unwrap_or(1).max(1)
        };

        let mut raw = [0u8; 16];
        self.entropy.fill_bytes(&mut raw)?;
        let code = lowercase_hex(&raw);
        let now = self.now_unix_seconds();
        let expires_at = now.saturating_add_secs(INVITE_TTL_SECS);

        self.registry
            .create_invite_code(InviteCodeRecord {
                code: code.clone(),
                created_by: admin,
                created_at: now,
                expires_at: Some(expires_at),
                max_uses,
                uses: 0,
                revoked: false,
            })
            .await?;

        let invite_url = format!("https://{}/invite/{code}", self.config.hostname);
        let expires_str = prusik_reads::format_rfc3339(expires_at, 0);
        Ok(CoreResponse::ok_json(&json!({
            "code": code,
            "url": invite_url,
            "uri": invite_url,
            "expiresAt": expires_str,
        })))
    }

    /// `POST /xrpc/org.tangled.temp.server.redeemInviteCode`
    pub(crate) async fn redeem_invite_code(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[REDEEM_INVITE_CODE_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let input: RedeemInviteInput = parse_json_body(&req.body)?;
        let now = self.now_unix_seconds();

        let redeemed = self
            .registry
            .redeem_invite_code(&input.code, &auth.issuer, now)
            .await
            .map_err(|err| match err {
                PortError::NotFound(_) | PortError::InvalidInput(_) => {
                    CoreError::new(WireError::invite_not_found(
                        "this invite code is unknown, already spent, or expired",
                    ))
                }
                other => CoreError::from(other),
            })?;

        // Ensure idempotent membership even if a custom store only consumes
        // `uses` inside `redeem_invite_code`.
        if !self.is_account_member(&auth.issuer).await? {
            match self
                .registry
                .add_member(MemberRecord {
                    did: auth.issuer,
                    invited_by: Some(redeemed.created_by),
                    created_at: now,
                })
                .await
            {
                Ok(()) | Err(PortError::AlreadyExists(_)) => {}
                Err(err) => return Err(CoreError::from(err)),
            }
        }

        Ok(CoreResponse::ok_json(&json!({})))
    }

    // -----------------------------------------------------------------------
    // Knot-level governance records (`org.tangled.knot.member` & `block`)
    // -----------------------------------------------------------------------

    pub(crate) async fn handle_knot_governance_record(
        &self,
        req: &CoreRequest,
        nsid: &str,
        input: WriteRecordInput,
    ) -> CoreResult<CoreResponse> {
        let admin = self.authenticate_admin_jwt_or_basic(req, nsid).await?;
        let now = self.now_unix_seconds();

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
                CoreError::new(WireError::invalid_request(
                    "missing subject DID rkey for knot governance record",
                ))
            })?;
        let subject = AccountDid::new(subject_raw)?;

        match (input.collection.as_str(), nsid) {
            (KNOT_MEMBER_COLLECTION, CREATE_RECORD_NSID) => {
                if self.is_admin(&subject) {
                    return Err(CoreError::new(WireError::invalid_grant(
                        "a knot admin is already a member, so a member grant can't name them",
                    )));
                }
                self.registry
                    .add_member(MemberRecord {
                        did: subject.clone(),
                        invited_by: Some(admin),
                        created_at: now,
                    })
                    .await?;
                let body = RecordBody::from_cbor(&json!({
                    "$type": KNOT_MEMBER_COLLECTION,
                    "subject": subject.as_str(),
                    "createdAt": prusik_reads::format_rfc3339(now, 0),
                }))
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;
                Ok(CoreResponse::ok_json(&json!({
                    "uri": format!("at://{}/{KNOT_MEMBER_COLLECTION}/{subject}", self.knot_id),
                    "cid": body.cid().to_string(),
                    "validationStatus": "valid",
                })))
            }
            (KNOT_MEMBER_COLLECTION, DELETE_RECORD_NSID) => {
                self.registry.remove_member(&subject).await?;
                Ok(CoreResponse::ok_json(&json!({})))
            }
            (KNOT_BLOCK_COLLECTION, CREATE_RECORD_NSID) => {
                if self.is_admin(&subject) {
                    return Err(CoreError::new(WireError::forbidden(
                        "admin cannot be banned",
                    )));
                }
                let reason = input
                    .record
                    .as_ref()
                    .and_then(|v| v.get("reason"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.registry
                    .block_account(BlockRecord {
                        did: subject.clone(),
                        reason,
                        created_at: now,
                    })
                    .await?;

                // Cascade collaborator removal across all hosted repos.
                self.cascade_remove_collaborator(&subject).await;

                let body = RecordBody::from_cbor(&json!({
                    "$type": KNOT_BLOCK_COLLECTION,
                    "subject": subject.as_str(),
                    "createdAt": prusik_reads::format_rfc3339(now, 0),
                }))
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;
                Ok(CoreResponse::ok_json(&json!({
                    "uri": format!("at://{}/{KNOT_BLOCK_COLLECTION}/{subject}", self.knot_id),
                    "cid": body.cid().to_string(),
                    "validationStatus": "valid",
                })))
            }
            (KNOT_BLOCK_COLLECTION, DELETE_RECORD_NSID) => {
                self.registry.unblock_account(&subject).await?;
                Ok(CoreResponse::ok_json(&json!({})))
            }
            _ => Err(CoreError::new(WireError::invalid_request(format!(
                "unsupported knot governance operation {nsid} on {}",
                input.collection
            )))),
        }
    }

    async fn cascade_remove_collaborator(&self, subject: &AccountDid) {
        let Ok(rkey) = RecordRkey::new(subject.as_str()) else {
            return;
        };
        let col = collaborator_collection();
        let repos = match self.list_all_hosted_repos().await {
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
            match self.meta.record(&repo.did, &col, &rkey).await {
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
            let writes = vec![RecordWrite {
                collection: col.clone(),
                rkey: rkey.clone(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Delete,
                social: None,
                version: None,
            }];
            let prepared = match self
                .prepare_at_commit(&repo.did, repo.visibility, &writes)
                .await
            {
                Ok(prepared) => prepared,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        subject = %subject,
                        error = %err,
                        "failed to prepare commit for collaborator cascade removal"
                    );
                    continue;
                }
            };
            if let Err(err) = self
                .meta
                .commit_records(
                    &repo.did,
                    RecordCommitTx {
                        writes,
                        at_commit: prepared.signed,
                        outbox: prepared.notify.outbox.clone(),
                    },
                )
                .await
            {
                tracing::warn!(
                    repo = %repo.did,
                    subject = %subject,
                    error = %err,
                    "failed to commit collaborator cascade removal"
                );
                continue;
            }
            if repo.visibility == Visibility::Public
                && let Some(outbox) = prepared.notify.outbox.as_ref()
            {
                self.try_deliver_public_outbox(outbox).await;
            }
        }
    }
}
