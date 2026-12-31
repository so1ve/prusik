//! JSON RPC dispatcher for the global Registry Durable Object.

use std::borrow::Cow;

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::registry;
use crate::rpc_util::{encode_err, encode_result, parse_payload};
use crate::session::SqlSession;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidReq<T> {
    pub did: T,
}

pub type RepoDidReq = DidReq<RepoDid>;
pub type AccountDidReq = DidReq<AccountDid>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRepoByNameReq<'a> {
    pub owner: Cow<'a, AccountDid>,
    pub name_or_rkey: Cow<'a, str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReposReq<'a> {
    #[serde(default)]
    pub cursor: Option<Cow<'a, str>>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRepoReq<'a> {
    pub did: Cow<'a, RepoDid>,
    pub patch: RepoPatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitKnotJtiReq<'a> {
    pub issuer: Cow<'a, AccountDid>,
    pub jti: Cow<'a, str>,
    pub expires_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemInviteCodeReq<'a> {
    pub code: Cow<'a, str>,
    pub redeemed_by: Cow<'a, AccountDid>,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutReservationReq {
    pub reservation: KeyReservation,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeReservationReq<'a> {
    pub repo_did: Cow<'a, RepoDid>,
    pub owner: Cow<'a, AccountDid>,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetReservationReq<'a> {
    pub repo_did: Cow<'a, RepoDid>,
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListNotifyTargetsReq<'a> {
    pub service: Cow<'a, str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerReq<'a> {
    pub owner: Cow<'a, AccountDid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRepoStorageReq<'a> {
    pub repo_did: Cow<'a, RepoDid>,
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

/// Dispatches a `RegistryDO` JSON RPC method against `session` and returns a
/// JSON-encoded `RpcEnvelope` (`{"ok":...}` or `{"err":...}`).
pub fn dispatch_registry_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
    now_micros: u64,
) -> String {
    match method {
        "getRepo" => encode_result(
            &parse_payload::<RepoDidReq>(method, payload_json)
                .and_then(|req| registry::get_repo(session, &req.did)),
        ),
        "getRepoByName" => encode_result(
            &parse_payload::<GetRepoByNameReq<'static>>(method, payload_json)
                .and_then(|req| registry::get_repo_by_name(session, &req.owner, &req.name_or_rkey)),
        ),
        "listRepos" => encode_result(
            &parse_payload::<ListReposReq<'static>>(method, payload_json)
                .and_then(|req| registry::list_repos(session, req.cursor.as_deref(), req.limit)),
        ),
        "registerRepo" => encode_result(
            &parse_payload::<HostedRepo>(method, payload_json)
                .and_then(|repo| registry::register_repo(session, &repo)),
        ),
        "updateRepo" => encode_result(
            &parse_payload::<UpdateRepoReq<'static>>(method, payload_json)
                .and_then(|req| registry::update_repo(session, &req.did, req.patch)),
        ),
        "deleteRepo" => encode_result(
            &parse_payload::<RepoDidReq>(method, payload_json)
                .and_then(|req| registry::delete_repo(session, &req.did, now_secs)),
        ),
        "unregisterRepo" => encode_result(
            &parse_payload::<RepoDidReq>(method, payload_json)
                .and_then(|req| registry::unregister_repo(session, &req.did)),
        ),
        "isDeleted" => encode_result(
            &parse_payload::<RepoDidReq>(method, payload_json)
                .and_then(|req| registry::is_deleted(session, &req.did)),
        ),
        "admitKnotJti" => encode_result(
            &parse_payload::<AdmitKnotJtiReq<'static>>(method, payload_json).and_then(|req| {
                registry::admit_knot_jti(
                    session,
                    &req.issuer,
                    &req.jti,
                    req.expires_micros,
                    now_micros,
                )
            }),
        ),
        "createInviteCode" => encode_result(
            &parse_payload::<InviteCodeRecord>(method, payload_json)
                .and_then(|record| registry::create_invite_code(session, &record)),
        ),
        "redeemInviteCode" => encode_result(
            &parse_payload::<RedeemInviteCodeReq<'static>>(method, payload_json).and_then(|req| {
                registry::redeem_invite_code(session, &req.code, &req.redeemed_by, req.now)
            }),
        ),
        "addMember" => encode_result(
            &parse_payload::<MemberRecord>(method, payload_json)
                .and_then(|member| registry::add_member(session, &member)),
        ),
        "removeMember" => encode_result(
            &parse_payload::<AccountDidReq>(method, payload_json)
                .and_then(|req| registry::remove_member(session, &req.did)),
        ),
        "isMember" => encode_result(
            &parse_payload::<AccountDidReq>(method, payload_json)
                .and_then(|req| registry::is_member(session, &req.did)),
        ),
        "blockAccount" => encode_result(
            &parse_payload::<BlockRecord>(method, payload_json)
                .and_then(|record| registry::block_account(session, &record)),
        ),
        "unblockAccount" => encode_result(
            &parse_payload::<AccountDidReq>(method, payload_json)
                .and_then(|req| registry::unblock_account(session, &req.did)),
        ),
        "isBlocked" => encode_result(
            &parse_payload::<AccountDidReq>(method, payload_json)
                .and_then(|req| registry::is_blocked(session, &req.did)),
        ),
        "putReservation" => encode_result(
            &parse_payload::<PutReservationReq>(method, payload_json)
                .and_then(|req| registry::put_reservation(session, &req.reservation, req.now)),
        ),
        "takeReservation" => encode_result(
            &parse_payload::<TakeReservationReq<'static>>(method, payload_json).and_then(|req| {
                registry::take_reservation(session, &req.repo_did, &req.owner, req.now)
            }),
        ),
        "getReservation" => encode_result(
            &parse_payload::<GetReservationReq<'static>>(method, payload_json)
                .and_then(|req| registry::get_reservation(session, &req.repo_did, req.now)),
        ),
        "registerNotify" => encode_result(
            &parse_payload::<NotifyRegistration>(method, payload_json)
                .and_then(|reg| registry::register_notify(session, &reg)),
        ),
        "listNotifyTargets" => encode_result(
            &parse_payload::<ListNotifyTargetsReq<'static>>(method, payload_json)
                .and_then(|req| registry::list_notify_targets(session, &req.service)),
        ),
        "ownerStorageBytes" => encode_result(
            &parse_payload::<OwnerReq<'static>>(method, payload_json)
                .and_then(|req| registry::owner_storage_bytes(session, &req.owner)),
        ),
        "updateRepoStorageBytes" => encode_result(
            &parse_payload::<UpdateRepoStorageReq<'static>>(method, payload_json).and_then(|req| {
                registry::update_repo_storage_bytes(
                    session,
                    &req.repo_did,
                    req.total_bytes,
                    now_secs,
                )
            }),
        ),
        "currentLeaseVersion" => encode_result(
            &parse_payload::<CurrentLeaseVersionReq>(method, payload_json).and_then(|req| {
                registry::current_lease_version(session, req.min_floor, req.initial_floor)
            }),
        ),
        "advanceLeaseVersion" => encode_result(
            &parse_payload::<AdvanceLeaseVersionReq>(method, payload_json)
                .and_then(|req| registry::advance_lease_version(session, req.min_version)),
        ),
        _ => encode_err(&PortError::Unsupported(format!(
            "unknown RegistryDO registryRpc method: {method}"
        ))),
    }
}
