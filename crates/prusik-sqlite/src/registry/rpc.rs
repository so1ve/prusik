//! JSON RPC dispatcher for the global Registry Durable Object.

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};
use serde::Deserialize;

use crate::registry;
use crate::rpc_util::{encode_err, encode_result, parse_payload};
use crate::session::SqlSession;

#[derive(Deserialize)]
struct RepoDidReq {
    did: RepoDid,
}

#[derive(Deserialize)]
struct AccountDidReq {
    did: AccountDid,
}

#[derive(Deserialize)]
struct GetRepoByNameReq {
    owner: AccountDid,
    name_or_rkey: String,
}

#[derive(Deserialize)]
struct ListReposReq {
    #[serde(default)]
    cursor: Option<String>,
    limit: u32,
}

#[derive(Deserialize)]
struct UpdateRepoReq {
    did: RepoDid,
    patch: RepoPatch,
}

#[derive(Deserialize)]
struct AdmitKnotJtiReq {
    issuer: AccountDid,
    jti: String,
    expires_micros: u64,
}

#[derive(Deserialize)]
struct RedeemInviteCodeReq {
    code: String,
    redeemed_by: AccountDid,
    now: UnixSeconds,
}

#[derive(Deserialize)]
struct PutReservationReq {
    reservation: KeyReservation,
    now: UnixSeconds,
}

#[derive(Deserialize)]
struct TakeReservationReq {
    repo_did: RepoDid,
    owner: AccountDid,
    now: UnixSeconds,
}

#[derive(Deserialize)]
struct GetReservationReq {
    repo_did: RepoDid,
    now: UnixSeconds,
}

#[derive(Deserialize)]
struct ListNotifyTargetsReq {
    service: String,
}

#[derive(Deserialize)]
struct OwnerReq {
    owner: AccountDid,
}

#[derive(Deserialize)]
struct UpdateRepoStorageReq {
    repo_did: RepoDid,
    total_bytes: u64,
}

#[derive(Deserialize)]
struct CurrentLeaseVersionReq {
    min_floor: u64,
    initial_floor: u64,
}

#[derive(Deserialize)]
struct AdvanceLeaseVersionReq {
    min_version: u64,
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
            &parse_payload::<GetRepoByNameReq>(method, payload_json)
                .and_then(|req| registry::get_repo_by_name(session, &req.owner, &req.name_or_rkey)),
        ),
        "listRepos" => encode_result(
            &parse_payload::<ListReposReq>(method, payload_json)
                .and_then(|req| registry::list_repos(session, req.cursor.as_deref(), req.limit)),
        ),
        "registerRepo" => encode_result(
            &parse_payload::<HostedRepo>(method, payload_json)
                .and_then(|repo| registry::register_repo(session, &repo)),
        ),
        "updateRepo" => encode_result(
            &parse_payload::<UpdateRepoReq>(method, payload_json)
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
            &parse_payload::<AdmitKnotJtiReq>(method, payload_json).and_then(|req| {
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
            &parse_payload::<RedeemInviteCodeReq>(method, payload_json).and_then(|req| {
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
            &parse_payload::<TakeReservationReq>(method, payload_json).and_then(|req| {
                registry::take_reservation(session, &req.repo_did, &req.owner, req.now)
            }),
        ),
        "getReservation" => encode_result(
            &parse_payload::<GetReservationReq>(method, payload_json)
                .and_then(|req| registry::get_reservation(session, &req.repo_did, req.now)),
        ),
        "registerNotify" => encode_result(
            &parse_payload::<NotifyRegistration>(method, payload_json)
                .and_then(|reg| registry::register_notify(session, &reg)),
        ),
        "listNotifyTargets" => encode_result(
            &parse_payload::<ListNotifyTargetsReq>(method, payload_json)
                .and_then(|req| registry::list_notify_targets(session, &req.service)),
        ),
        "ownerStorageBytes" => encode_result(
            &parse_payload::<OwnerReq>(method, payload_json)
                .and_then(|req| registry::owner_storage_bytes(session, &req.owner)),
        ),
        "updateRepoStorageBytes" => encode_result(
            &parse_payload::<UpdateRepoStorageReq>(method, payload_json).and_then(|req| {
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
