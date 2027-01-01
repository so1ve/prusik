//! Single-source-of-truth executable registry operation contracts
//! ([`RegistryOp`]), JSON RPC DTOs, dispatcher, and shared [`RegistryStore`]
//! client ([`RegistryStoreClient`]).

use std::ops::Deref;
use std::sync::Arc;

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MaybeSend, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::rpc_util::{
    AdmitJtiReq, RpcMethod, encode_err, encode_ok, parse_payload, unexpected_rpc_error,
};
use crate::session::{
    JtiTable, SqlExt, SqlParam, SqlSession, admit_jti_in_table, clamping_u64, impl_from_row,
    paginate_page, sat_i64,
};

impl_from_row!(KeyReservation {
    repo_did,
    owner,
    expires_at,
});

impl_from_row!(NotifyRegistration {
    service,
    endpoint,
    token_hash,
    registered_at,
});

/// Outcome of dispatching a `RegistryDO` JSON RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRpcOutcome {
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_error: Option<String>,
}

/// Runtime context supplied to [`RegistryOp::execute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryExecCtx {
    pub now: UnixSeconds,
    pub now_micros: u64,
}

/// Executable knot-registry SQLite + JSON RPC operation contract.
pub trait RegistryOp:
    RpcMethod<Response: Serialize + Send + 'static> + DeserializeOwned + Send + 'static
{
    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        ctx: RegistryExecCtx,
    ) -> Result<Self::Response, PortError>;
}

/// Single-method execution transport backing [`RegistryStoreClient`].
#[portable_async_trait]
pub trait RegistryOpTransport: MaybeSend + 'static {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError>;
}

#[portable_async_trait]
impl<T: RegistryOpTransport> RegistryOpTransport for Arc<T> {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        (**self).exec_registry(op).await
    }
}

/// Shared [`RegistryStore`] adapter delegating every port method through one
/// [`RegistryOpTransport`].
#[derive(Debug, Clone, Default)]
pub struct RegistryStoreClient<T>(pub T);

impl<T> RegistryStoreClient<T> {
    pub const fn new(transport: T) -> Self {
        Self(transport)
    }

    pub const fn transport(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for RegistryStoreClient<T> {
    fn from(transport: T) -> Self {
        Self(transport)
    }
}

impl<T> Deref for RegistryStoreClient<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const SELECT_REPO_COLS: &str = "did, owner, rkey, name, object_format, visibility, \
    contribution_policy, default_branch, description, created_at";

fn select_repo<S: SqlSession + ?Sized>(
    session: &S,
    did: &RepoDid,
) -> Result<Option<HostedRepo>, PortError> {
    session.fetch_opt(
        &format!("SELECT {SELECT_REPO_COLS} FROM repos WHERE did = ?"),
        &[SqlParam::Text(did.as_str())],
    )
}

fn dispatch_registry_op<O: RegistryOp, S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    ctx: RegistryExecCtx,
) -> RegistryRpcOutcome {
    match parse_payload::<O>(method, payload_json).and_then(|op| op.execute(session, ctx)) {
        Ok(val) => RegistryRpcOutcome {
            envelope_json: encode_ok(&val),
            unexpected_error: None,
        },
        Err(err) => RegistryRpcOutcome {
            envelope_json: encode_err(&err),
            unexpected_error: unexpected_rpc_error(&err),
        },
    }
}

macro_rules! define_registry_ops {
    ($(
        $fn_name:ident ( $($arg:ident : $arg_ty:ty),* $(,)? ) -> $resp:ty
        => $req_ty:ident ($method:literal) $req_def:tt
        build $build:expr;
        exec |$req:pat_param, $s:ident, $ctx:pat_param| $body:block
    )+) => {
        $( define_registry_ops!(@def_req $req_ty $req_def); )+

        $(
            impl RpcMethod for $req_ty {
                const METHOD: &'static str = $method;
                type Response = $resp;
            }

            impl RegistryOp for $req_ty {
                fn execute<S: SqlSession + ?Sized>(
                    self,
                    $s: &S,
                    $ctx: RegistryExecCtx,
                ) -> Result<Self::Response, PortError> {
                    let $req = self;
                    $body
                }
            }
        )+

        #[portable_async_trait]
        impl<T: RegistryOpTransport> RegistryStore for RegistryStoreClient<T> {
            $(
                async fn $fn_name(&self, $($arg: $arg_ty),*) -> Result<$resp, PortError> {
                    self.0.exec_registry($build).await
                }
            )+
        }

        /// Dispatches a `RegistryDO` JSON RPC method against `session`.
        pub fn dispatch_registry_rpc<S: SqlSession + ?Sized>(
            session: &S,
            method: &str,
            payload_json: &str,
            now: UnixSeconds,
            now_micros: u64,
        ) -> RegistryRpcOutcome {
            let ctx = RegistryExecCtx { now, now_micros };

            match method {
                $(
                    <$req_ty as RpcMethod>::METHOD => {
                        dispatch_registry_op::<$req_ty, _>(session, method, payload_json, ctx)
                    }
                )+
                _ => {
                    let err = PortError::Unsupported(format!(
                        "unknown RegistryDO registryRpc method: {method}"
                    ));

                    RegistryRpcOutcome {
                        envelope_json: encode_err(&err),
                        unexpected_error: unexpected_rpc_error(&err),
                    }
                }
            }
        }
    };
    (@def_req $req_ty:ident existing) => {};
    (@def_req $req_ty:ident ( $inner:ty )) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $req_ty(pub $inner);
    };
    (@def_req $req_ty:ident { $( $(#[$fmeta:meta])* $f:ident : $fty:ty ),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $req_ty {
            $( $(#[$fmeta])* pub $f: $fty, )*
        }
    };
}

define_registry_ops! {
    get_repo(did: &RepoDid) -> Option<HostedRepo>
    => GetRepoReq("getRepo") { did: RepoDid }
    build GetRepoReq { did: did.clone() };
    exec |req, s, _| { select_repo(s, &req.did) }

    get_repo_by_name(owner: &AccountDid, name_or_rkey: &str) -> Option<HostedRepo>
    => GetRepoByNameReq("getRepoByName") { owner: AccountDid, name_or_rkey: String }
    build GetRepoByNameReq { owner: owner.clone(), name_or_rkey: name_or_rkey.to_owned() };
    exec |req, s, _| {
        let n = SqlParam::Text(&req.name_or_rkey);

        s.fetch_opt(
            &format!(
                "SELECT {SELECT_REPO_COLS} FROM repos \
                 WHERE owner = ? AND (rkey = ? OR lower(rkey) = lower(?) OR name = ?) \
                 ORDER BY CASE WHEN rkey = ? THEN 0 WHEN lower(rkey) = lower(?) THEN 1 ELSE 2 END \
                 LIMIT 1"
            ),
            &[SqlParam::Text(req.owner.as_str()), n, n, n, n, n],
        )
    }

    list_repos(cursor: Option<&str>, limit: u32) -> RepoListPage
    => ListReposReq("listRepos") { #[serde(default)] cursor: Option<String>, limit: u32 }
    build ListReposReq { cursor: cursor.map(str::to_owned), limit };
    exec |req, s, _| {
        let limit_usize = req.limit.max(1) as usize;
        let cp = SqlParam::from(req.cursor.as_deref());
        let rows = s.fetch_all::<HostedRepo>(
            &format!("SELECT {SELECT_REPO_COLS} FROM repos WHERE (? IS NULL OR did > ?) ORDER BY did ASC LIMIT ?"),
            &[cp, cp, SqlParam::Int(i64::from(req.limit.max(1)) + 1)],
        )?;

        let (repos, next_cursor) = paginate_page(rows, limit_usize, |r| r.did.as_str().to_owned());

        Ok(RepoListPage { repos, next_cursor })
    }

    register_repo(repo: HostedRepo) -> ()
    => RegisterRepoReq("registerRepo") (HostedRepo)
    build RegisterRepoReq(repo);
    exec |req, s, _| {
        let repo = &req.0;

        s.transaction(|tx| {
            if tx.fetch_one::<bool>(
                "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?)",
                &[SqlParam::Text(repo.did.as_str())],
            )? {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} was deleted and cannot be reused",
                    repo.did
                )));
            }

            tx.exec(
                &format!("INSERT INTO repos ({SELECT_REPO_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
                &[
                    SqlParam::Text(repo.did.as_str()),
                    SqlParam::Text(repo.owner.as_str()),
                    SqlParam::Text(repo.rkey.as_str()),
                    SqlParam::Text(repo.name.as_str()),
                    SqlParam::Text(repo.object_format.as_str()),
                    SqlParam::Text(repo.visibility.as_str()),
                    SqlParam::Text(repo.contribution_policy.as_str()),
                    SqlParam::Text(repo.default_branch.as_str()),
                    SqlParam::from(repo.description.as_deref()),
                    SqlParam::from(repo.created_at_secs),
                ],
            )
        })
    }

    update_repo(did: &RepoDid, patch: RepoPatch) -> HostedRepo
    => UpdateRepoReq("updateRepo") { did: RepoDid, patch: RepoPatch }
    build UpdateRepoReq { did: did.clone(), patch };
    exec |req, s, _| {
        s.transaction(|tx| {
            let mut cur = select_repo(tx, &req.did)?
                .ok_or_else(|| PortError::NotFound(req.did.as_str().to_owned()))?;
            cur.apply_patch(req.patch);

            tx.exec(
                "UPDATE repos SET name = ?, rkey = ?, default_branch = ?, visibility = ?, \
                 contribution_policy = ?, description = ? WHERE did = ?",
                &[
                    SqlParam::Text(cur.name.as_str()),
                    SqlParam::Text(cur.rkey.as_str()),
                    SqlParam::Text(cur.default_branch.as_str()),
                    SqlParam::Text(cur.visibility.as_str()),
                    SqlParam::Text(cur.contribution_policy.as_str()),
                    SqlParam::from(cur.description.as_deref()),
                    SqlParam::Text(req.did.as_str()),
                ],
            )?;

            Ok(cur)
        })
    }

    delete_repo(did: &RepoDid) -> ()
    => DeleteRepoReq("deleteRepo") { did: RepoDid }
    build DeleteRepoReq { did: did.clone() };
    exec |req, s, ctx| {
        s.transaction(|tx| {
            if tx
                .fetch_opt::<i64>(
                    "DELETE FROM repos WHERE did = ? RETURNING 1",
                    &[SqlParam::Text(req.did.as_str())],
                )?
                .is_some()
            {
                tx.exec(
                    "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?, ?)",
                    &[SqlParam::Text(req.did.as_str()), SqlParam::from(ctx.now)],
                )?;
            }

            tx.exec(
                "DELETE FROM repo_storage_usage WHERE repo_did = ?",
                &[SqlParam::Text(req.did.as_str())],
            )
        })
    }

    unregister_repo(did: &RepoDid) -> ()
    => UnregisterRepoReq("unregisterRepo") { did: RepoDid }
    build UnregisterRepoReq { did: did.clone() };
    exec |req, s, _| {
        s.transaction(|tx| {
            tx.exec("DELETE FROM repos WHERE did = ?", &[SqlParam::Text(req.did.as_str())])?;

            tx.exec(
                "DELETE FROM repo_storage_usage WHERE repo_did = ?",
                &[SqlParam::Text(req.did.as_str())],
            )
        })
    }

    is_deleted(did: &RepoDid) -> bool
    => IsDeletedReq("isDeleted") { did: RepoDid }
    build IsDeletedReq { did: did.clone() };
    exec |req, s, _| {
        s.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?)",
            &[SqlParam::Text(req.did.as_str())],
        )
    }

    admit_knot_jti(issuer: &AccountDid, jti: &str, expires_micros: u64) -> bool
    => KnotAdmitJtiReq("admitKnotJti") (AdmitJtiReq)
    build KnotAdmitJtiReq(AdmitJtiReq {
        issuer: issuer.clone(),
        jti: jti.to_owned(),
        expires_micros,
    });
    exec |req, s, ctx| {
        s.transaction(|tx| {
            admit_jti_in_table(tx, JtiTable::Knot, &req.0.issuer, &req.0.jti, req.0.expires_micros, ctx.now_micros)
        })
    }

    create_invite_code(record: InviteCodeRecord) -> ()
    => InviteCodeRecord("createInviteCode") existing
    build record;
    exec |rec, s, _| {
        s.exec(
            "INSERT INTO invite_codes (code, created_by, created_at, expires_at, max_uses, uses, revoked) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlParam::Text(&rec.code),
                SqlParam::Text(rec.created_by.as_str()),
                SqlParam::from(rec.created_at),
                SqlParam::from(rec.expires_at),
                SqlParam::Int(i64::from(rec.max_uses)),
                SqlParam::Int(i64::from(rec.uses)),
                SqlParam::from(rec.revoked),
            ],
        )
    }

    redeem_invite_code(code: &str, redeemed_by: &AccountDid, now: UnixSeconds) -> ()
    => RedeemInviteCodeReq("redeemInviteCode") { code: String, redeemed_by: AccountDid, now: UnixSeconds }
    build RedeemInviteCodeReq { code: code.to_owned(), redeemed_by: redeemed_by.clone(), now };
    exec |req, s, _| {
        s.transaction(|tx| {
            let Some(created_by) = tx.fetch_opt::<String>(
                "UPDATE invite_codes SET uses = uses + 1 \
                 WHERE code = ? AND revoked = 0 AND uses < max_uses \
                   AND (expires_at IS NULL OR expires_at > ?) \
                 RETURNING created_by",
                &[SqlParam::Text(&req.code), SqlParam::from(req.now)],
            )? else {
                return Err(PortError::NotFound(
                    "invite code not found, expired, revoked, or exhausted".to_owned(),
                ));
            };

            tx.exec(
                "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
                &[
                    SqlParam::Text(req.redeemed_by.as_str()),
                    SqlParam::Text(&created_by),
                    SqlParam::from(req.now),
                ],
            )
        })
    }

    add_member(member: MemberRecord) -> ()
    => MemberRecord("addMember") existing
    build member;
    exec |m, s, _| {
        s.exec(
            "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
            &[
                SqlParam::Text(m.did.as_str()),
                SqlParam::from(m.invited_by.as_ref().map(AccountDid::as_str)),
                SqlParam::from(m.created_at),
            ],
        )
    }

    remove_member(did: &AccountDid) -> ()
    => RemoveMemberReq("removeMember") { did: AccountDid }
    build RemoveMemberReq { did: did.clone() };
    exec |req, s, _| {
        s.exec("DELETE FROM members WHERE did = ?", &[SqlParam::Text(req.did.as_str())])
    }

    is_member(did: &AccountDid) -> bool
    => IsMemberReq("isMember") { did: AccountDid }
    build IsMemberReq { did: did.clone() };
    exec |req, s, _| {
        s.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM members WHERE did = ?)",
            &[SqlParam::Text(req.did.as_str())],
        )
    }

    block_account(record: BlockRecord) -> ()
    => BlockRecord("blockAccount") existing
    build record;
    exec |rec, s, _| {
        s.exec(
            "INSERT OR REPLACE INTO blocked_accounts (did, reason, created_at) VALUES (?, ?, ?)",
            &[
                SqlParam::Text(rec.did.as_str()),
                SqlParam::from(rec.reason.as_deref()),
                SqlParam::from(rec.created_at),
            ],
        )
    }

    unblock_account(did: &AccountDid) -> ()
    => UnblockAccountReq("unblockAccount") { did: AccountDid }
    build UnblockAccountReq { did: did.clone() };
    exec |req, s, _| {
        s.exec("DELETE FROM blocked_accounts WHERE did = ?", &[SqlParam::Text(req.did.as_str())])
    }

    is_blocked(did: &AccountDid) -> bool
    => IsBlockedReq("isBlocked") { did: AccountDid }
    build IsBlockedReq { did: did.clone() };
    exec |req, s, _| {
        s.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM blocked_accounts WHERE did = ?)",
            &[SqlParam::Text(req.did.as_str())],
        )
    }

    put_reservation(reservation: KeyReservation, now: UnixSeconds) -> ()
    => PutReservationReq("putReservation") { reservation: KeyReservation, now: UnixSeconds }
    build PutReservationReq { reservation, now };
    exec |req, s, _| {
        let r = &req.reservation;

        s.transaction(|tx| {
            tx.exec("DELETE FROM key_reservations WHERE expires_at <= ?", &[SqlParam::from(req.now)])?;

            if let Some(existing) = tx.fetch_opt::<String>(
                "SELECT owner FROM key_reservations WHERE repo_did = ?",
                &[SqlParam::Text(r.repo_did.as_str())],
            )? && existing != r.owner.as_str()
            {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} is already reserved",
                    r.repo_did
                )));
            }

            tx.exec(
                "INSERT OR REPLACE INTO key_reservations (repo_did, owner, rkey, signing_key_multibase, expires_at) \
                 VALUES (?, ?, '', '', ?)",
                &[
                    SqlParam::Text(r.repo_did.as_str()),
                    SqlParam::Text(r.owner.as_str()),
                    SqlParam::from(r.expires_at),
                ],
            )
        })
    }

    take_reservation(repo_did: &RepoDid, owner: &AccountDid, now: UnixSeconds) -> Option<KeyReservation>
    => TakeReservationReq("takeReservation") { repo_did: RepoDid, owner: AccountDid, now: UnixSeconds }
    build TakeReservationReq { repo_did: repo_did.clone(), owner: owner.clone(), now };
    exec |req, s, _| {
        s.fetch_opt(
            "DELETE FROM key_reservations WHERE repo_did = ? AND owner = ? AND expires_at > ? \
             RETURNING repo_did, owner, expires_at",
            &[
                SqlParam::Text(req.repo_did.as_str()),
                SqlParam::Text(req.owner.as_str()),
                SqlParam::from(req.now),
            ],
        )
    }

    get_reservation(repo_did: &RepoDid, now: UnixSeconds) -> Option<KeyReservation>
    => GetReservationReq("getReservation") { repo_did: RepoDid, now: UnixSeconds }
    build GetReservationReq { repo_did: repo_did.clone(), now };
    exec |req, s, _| {
        s.fetch_opt(
            "SELECT repo_did, owner, expires_at FROM key_reservations WHERE repo_did = ? AND expires_at > ?",
            &[SqlParam::Text(req.repo_did.as_str()), SqlParam::from(req.now)],
        )
    }

    register_notify(registration: NotifyRegistration) -> bool
    => NotifyRegistration("registerNotify") existing
    build registration;
    exec |reg, s, _| {
        Ok(s.fetch_opt::<i64>(
            "INSERT INTO notify_targets (service, endpoint, token_hash, registered_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(service, endpoint) DO UPDATE SET \
                 token_hash = excluded.token_hash, registered_at = excluded.registered_at \
             WHERE notify_targets.token_hash IS NOT excluded.token_hash \
             RETURNING 1",
            &[
                SqlParam::Text(reg.service.as_str()),
                SqlParam::Text(&reg.endpoint),
                SqlParam::from(reg.token_hash.as_deref()),
                SqlParam::from(reg.registered_at),
            ],
        )?
        .is_some())
    }

    list_notify_targets(service: &str) -> Vec<NotifyRegistration>
    => ListNotifyTargetsReq("listNotifyTargets") { service: String }
    build ListNotifyTargetsReq { service: service.to_owned() };
    exec |req, s, _| {
        s.fetch_all(
            "SELECT service, endpoint, token_hash, registered_at FROM notify_targets \
             WHERE service = ? ORDER BY registered_at ASC, endpoint ASC",
            &[SqlParam::Text(&req.service)],
        )
    }

    owner_storage_bytes(owner: &AccountDid) -> u64
    => OwnerReq("ownerStorageBytes") { owner: AccountDid }
    build OwnerReq { owner: owner.clone() };
    exec |req, s, _| {
        s.fetch_one::<i64>(
            "SELECT COALESCE(SUM(u.total_bytes), 0) FROM repos r \
             JOIN repo_storage_usage u ON u.repo_did = r.did WHERE r.owner = ?",
            &[SqlParam::Text(req.owner.as_str())],
        )
        .map(clamping_u64)
    }

    update_repo_storage_bytes(repo: &RepoDid, total_bytes: u64) -> ()
    => UpdateRepoStorageReq("updateRepoStorageBytes") { repo_did: RepoDid, total_bytes: u64 }
    build UpdateRepoStorageReq { repo_did: repo.clone(), total_bytes };
    exec |req, s, ctx| {
        s.exec(
            "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?, ?, ?)",
            &[
                SqlParam::Text(req.repo_did.as_str()),
                SqlParam::Int(sat_i64(req.total_bytes)),
                SqlParam::from(ctx.now),
            ],
        )
    }

    current_lease_version(min_floor: u64, initial_floor: u64) -> u64
    => CurrentLeaseVersionReq("currentLeaseVersion") { min_floor: u64, initial_floor: u64 }
    build CurrentLeaseVersionReq { min_floor, initial_floor };
    exec |req, s, _| {
        if let Some(raw) = s.fetch_opt::<i64>("SELECT version FROM knot_lease_version WHERE id = 1", &[])? {
            let current = raw.max(1) as u64;
            if current >= req.min_floor {
                return Ok(current);
            }
        }

        let init_v = req.initial_floor.max(req.min_floor).max(1);
        let out = s.fetch_one::<i64>(
            "INSERT INTO knot_lease_version (id, version) VALUES (1, ?) \
             ON CONFLICT(id) DO UPDATE SET version = MAX(1, knot_lease_version.version, ?) \
             RETURNING version",
            &[SqlParam::Int(sat_i64(init_v)), SqlParam::Int(sat_i64(req.min_floor))],
        )?;

        Ok(out.max(1) as u64)
    }

    advance_lease_version(min_version: u64) -> u64
    => AdvanceLeaseVersionReq("advanceLeaseVersion") { min_version: u64 }
    build AdvanceLeaseVersionReq { min_version };
    exec |req, s, _| {
        let out = s.fetch_one::<i64>(
            "INSERT INTO knot_lease_version (id, version) VALUES (1, ?) \
             ON CONFLICT(id) DO UPDATE SET version = MAX(MAX(0, knot_lease_version.version) + 1, excluded.version) \
             RETURNING version",
            &[SqlParam::Int(sat_i64(req.min_version.max(1)))],
        )?;

        Ok(out.max(1) as u64)
    }
}
