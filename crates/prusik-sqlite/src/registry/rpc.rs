//! Typed executable registry operation contracts ([`RegistryOp`]), JSON RPC
//! DTOs ([`RpcMethod`]), and declarative dispatcher for `RegistryDO` and native
//! SQLite registry transports.

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use super::client::{RegistryOpTransport, RegistryStoreClient};
use crate::registry;
pub use crate::rpc_util::AdmitJtiReq;
use crate::rpc_util::{RpcMethod, encode_err, encode_result, parse_payload};
use crate::session::SqlSession;

/// Runtime context supplied to [`RegistryOp::execute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryExecCtx {
    pub now: UnixSeconds,
    pub now_micros: u64,
}

/// Executable knot-registry SQLite + JSON RPC operation contract shared across
/// native SQLite stores, Durable Object dispatch, and remote RPC clients.
pub trait RegistryOp:
    RpcMethod<Response: Serialize + Send + 'static> + DeserializeOwned + Send + 'static
{
    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        ctx: RegistryExecCtx,
    ) -> Result<Self::Response, PortError>;
}

macro_rules! define_did_reqs {
    ($($name:ident($did:ty)),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
            pub struct $name {
                pub did: $did,
            }
        )+
    };
}

macro_rules! impl_registry_ops {
    ($(
        $ty:ty => ($method:literal, $resp:ty) |$req:pat_param, $session:ident, $ctx:pat_param| $body:expr
    ),+ $(,)?) => {
        $(
            impl RpcMethod for $ty {
                const METHOD: &'static str = $method;
                type Response = $resp;
            }

            impl RegistryOp for $ty {
                fn execute<S: SqlSession + ?Sized>(
                    self,
                    $session: &S,
                    $ctx: RegistryExecCtx,
                ) -> Result<Self::Response, PortError> {
                    let $req = self;
                    $body
                }
            }
        )+
    };
}

define_did_reqs!(
    GetRepoReq(RepoDid),
    DeleteRepoReq(RepoDid),
    UnregisterRepoReq(RepoDid),
    IsDeletedReq(RepoDid),
    RemoveMemberReq(AccountDid),
    IsMemberReq(AccountDid),
    UnblockAccountReq(AccountDid),
    IsBlockedReq(AccountDid),
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegisterRepoReq(pub HostedRepo);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KnotAdmitJtiReq(pub AdmitJtiReq);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRepoByNameReq {
    pub owner: AccountDid,
    pub name_or_rkey: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReposReq {
    #[serde(default)]
    pub cursor: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRepoReq {
    pub did: RepoDid,
    pub patch: RepoPatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemInviteCodeReq {
    pub code: String,
    pub redeemed_by: AccountDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutReservationReq {
    pub reservation: KeyReservation,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeReservationReq {
    pub repo_did: RepoDid,
    pub owner: AccountDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetReservationReq {
    pub repo_did: RepoDid,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListNotifyTargetsReq {
    pub service: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerReq {
    pub owner: AccountDid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRepoStorageReq {
    pub repo_did: RepoDid,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentLeaseVersionReq {
    pub min_floor: u64,
    pub initial_floor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceLeaseVersionReq {
    pub min_version: u64,
}

impl_registry_ops!(
    GetRepoReq => ("getRepo", Option<HostedRepo>) |req, session, _| {
        registry::get_repo(session, &req.did)
    },
    GetRepoByNameReq => ("getRepoByName", Option<HostedRepo>) |req, session, _| {
        registry::get_repo_by_name(session, &req.owner, &req.name_or_rkey)
    },
    ListReposReq => ("listRepos", RepoListPage) |req, session, _| {
        registry::list_repos(session, req.cursor.as_deref(), req.limit)
    },
    RegisterRepoReq => ("registerRepo", ()) |req, session, _| {
        registry::register_repo(session, &req.0)
    },
    UpdateRepoReq => ("updateRepo", HostedRepo) |req, session, _| {
        registry::update_repo(session, &req.did, req.patch)
    },
    DeleteRepoReq => ("deleteRepo", ()) |req, session, ctx| {
        registry::delete_repo(session, &req.did, ctx.now)
    },
    UnregisterRepoReq => ("unregisterRepo", ()) |req, session, _| {
        registry::unregister_repo(session, &req.did)
    },
    IsDeletedReq => ("isDeleted", bool) |req, session, _| {
        registry::is_deleted(session, &req.did)
    },
    KnotAdmitJtiReq => ("admitKnotJti", bool) |req, session, ctx| {
        registry::admit_knot_jti(
            session,
            &req.0.issuer,
            &req.0.jti,
            req.0.expires_micros,
            ctx.now_micros,
        )
    },
    InviteCodeRecord => ("createInviteCode", ()) |record, session, _| {
        registry::create_invite_code(session, &record)
    },
    RedeemInviteCodeReq => ("redeemInviteCode", ()) |req, session, _| {
        registry::redeem_invite_code(session, &req.code, &req.redeemed_by, req.now)
    },
    MemberRecord => ("addMember", ()) |member, session, _| {
        registry::add_member(session, &member)
    },
    RemoveMemberReq => ("removeMember", ()) |req, session, _| {
        registry::remove_member(session, &req.did)
    },
    IsMemberReq => ("isMember", bool) |req, session, _| {
        registry::is_member(session, &req.did)
    },
    BlockRecord => ("blockAccount", ()) |record, session, _| {
        registry::block_account(session, &record)
    },
    UnblockAccountReq => ("unblockAccount", ()) |req, session, _| {
        registry::unblock_account(session, &req.did)
    },
    IsBlockedReq => ("isBlocked", bool) |req, session, _| {
        registry::is_blocked(session, &req.did)
    },
    PutReservationReq => ("putReservation", ()) |req, session, _| {
        registry::put_reservation(session, &req.reservation, req.now)
    },
    TakeReservationReq => ("takeReservation", Option<KeyReservation>) |req, session, _| {
        registry::take_reservation(session, &req.repo_did, &req.owner, req.now)
    },
    GetReservationReq => ("getReservation", Option<KeyReservation>) |req, session, _| {
        registry::get_reservation(session, &req.repo_did, req.now)
    },
    NotifyRegistration => ("registerNotify", bool) |reg, session, _| {
        registry::register_notify(session, &reg)
    },
    ListNotifyTargetsReq => ("listNotifyTargets", Vec<NotifyRegistration>) |req, session, _| {
        registry::list_notify_targets(session, &req.service)
    },
    OwnerReq => ("ownerStorageBytes", u64) |req, session, _| {
        registry::owner_storage_bytes(session, &req.owner)
    },
    UpdateRepoStorageReq => ("updateRepoStorageBytes", ()) |req, session, ctx| {
        registry::update_repo_storage_bytes(session, &req.repo_did, req.total_bytes, ctx.now)
    },
    CurrentLeaseVersionReq => ("currentLeaseVersion", u64) |req, session, _| {
        registry::current_lease_version(session, req.min_floor, req.initial_floor)
    },
    AdvanceLeaseVersionReq => ("advanceLeaseVersion", u64) |req, session, _| {
        registry::advance_lease_version(session, req.min_version)
    },
);

fn dispatch_registry_op<O: RegistryOp, S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    ctx: RegistryExecCtx,
) -> String {
    let res = parse_payload::<O>(method, payload_json).and_then(|op| op.execute(session, ctx));
    encode_result(&res)
}

macro_rules! dispatch_registry_ops {
    ($session:expr, $method:expr, $payload:expr, $ctx:expr, [ $($op:ty),+ $(,)? ]) => {
        match $method {
            $(
                <$op as RpcMethod>::METHOD => {
                    dispatch_registry_op::<$op, _>($session, $method, $payload, $ctx)
                }
            )+
            _ => encode_err(&PortError::Unsupported(format!(
                "unknown RegistryDO registryRpc method: {}",
                $method
            ))),
        }
    };
}

/// Dispatches a `RegistryDO` JSON RPC method against `session` and returns a
/// JSON-encoded `RpcEnvelope` (`{"ok":...}` or `{"err":...}`).
pub fn dispatch_registry_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
    now_micros: u64,
) -> String {
    let ctx = RegistryExecCtx { now, now_micros };
    dispatch_registry_ops!(
        session,
        method,
        payload_json,
        ctx,
        [
            GetRepoReq,
            GetRepoByNameReq,
            ListReposReq,
            RegisterRepoReq,
            UpdateRepoReq,
            DeleteRepoReq,
            UnregisterRepoReq,
            IsDeletedReq,
            KnotAdmitJtiReq,
            InviteCodeRecord,
            RedeemInviteCodeReq,
            MemberRecord,
            RemoveMemberReq,
            IsMemberReq,
            BlockRecord,
            UnblockAccountReq,
            IsBlockedReq,
            PutReservationReq,
            TakeReservationReq,
            GetReservationReq,
            NotifyRegistration,
            ListNotifyTargetsReq,
            OwnerReq,
            UpdateRepoStorageReq,
            CurrentLeaseVersionReq,
            AdvanceLeaseVersionReq,
        ]
    )
}
