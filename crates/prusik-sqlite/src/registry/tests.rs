use std::sync::{Arc, Mutex};

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_types::{AccountDid, RepoDid, RepoName, RepoRkey, ServiceDid, UnixSeconds, Visibility};
use serde_json::json;

use super::rpc::{
    CurrentLeaseVersionReq, GetRepoReq, KnotAdmitJtiReq, RegisterRepoReq, RegistryExecCtx,
    RegistryOp, RegistryOpTransport, RegistryStoreClient, UpdateRepoStorageReq,
    dispatch_registry_rpc,
};
use crate::migrations::REGISTRY_MIGRATIONS;
use crate::registry;
use crate::rpc_util::{AdmitJtiReq, RpcMethod};
use crate::rusqlite_session::{RusqliteSession as ConnSession, open_sqlite};
use crate::session::MAX_PORTABLE_SQL_INT;
use crate::test_support::{RusqliteSession, block_on, decode_err, decode_ok, sample_repo};

const NOW_SECS: i64 = 1_700_000_000;
const NOW: UnixSeconds = UnixSeconds::new(NOW_SECS);
const NOW_MICROS: u64 = 1_700_000_000_000_000;

fn setup_registry() -> RusqliteSession {
    let session = RusqliteSession::in_memory(false);
    registry::migrate_registry(&session, NOW).unwrap();
    session
}

fn call(session: &RusqliteSession, method: &str, payload: &impl serde::Serialize) -> String {
    dispatch_registry_rpc(
        session,
        method,
        &serde_json::to_string(payload).unwrap(),
        NOW,
        NOW_MICROS,
    )
    .envelope_json
}

fn call_typed<M: RpcMethod>(session: &RusqliteSession, req: &M) -> M::Response {
    decode_ok(&call(session, M::METHOD, req))
}

#[test]
fn registry_repo_crud_tombstones_unregister_unique_and_pagination() {
    let session = setup_registry();
    let owner = AccountDid::new("did:plc:owner0000000000000000001").unwrap();
    let r1 = sample_repo(
        "did:plc:repo00000000000000000001",
        owner.as_str(),
        "AlphaKey",
        "alpha-name",
    );
    let r2 = sample_repo(
        "did:plc:repo00000000000000000002",
        owner.as_str(),
        "beta",
        "beta-name",
    );
    let r3 = sample_repo(
        "did:plc:repo00000000000000000003",
        owner.as_str(),
        "gamma",
        "gamma",
    );

    call_typed(&session, &RegisterRepoReq(r1.clone()));
    decode_ok::<()>(&call(&session, "registerRepo", &r2));
    decode_ok::<()>(&call(&session, "registerRepo", &r3));

    // Duplicate DID and duplicate (owner, rkey) both map to AlreadyExists.
    assert!(matches!(
        decode_err(&call(&session, "registerRepo", &r1)),
        PortError::AlreadyExists(_)
    ));
    let dup_rkey = sample_repo(
        "did:plc:repo00000000000000000099",
        owner.as_str(),
        "AlphaKey",
        "other",
    );
    assert!(matches!(
        decode_err(&call(&session, "registerRepo", &dup_rkey)),
        PortError::AlreadyExists(_)
    ));

    // getRepo & getRepoByName (exact rkey > case-insensitive rkey > exact name)
    let got = call_typed(
        &session,
        &GetRepoReq {
            did: r1.did.clone(),
        },
    );
    assert_eq!(got, Some(r1.clone()));

    let by_ci_rkey: Option<HostedRepo> = decode_ok(&call(
        &session,
        "getRepoByName",
        &json!({ "owner": owner, "name_or_rkey": "alphakey" }),
    ));
    assert_eq!(by_ci_rkey.unwrap().did, r1.did);

    let by_name: Option<HostedRepo> = decode_ok(&call(
        &session,
        "getRepoByName",
        &json!({ "owner": owner, "name_or_rkey": "beta-name" }),
    ));
    assert_eq!(by_name.unwrap().did, r2.did);

    // listRepos cursor pagination
    let p1: RepoListPage = decode_ok(&call(
        &session,
        "listRepos",
        &json!({ "cursor": null, "limit": 2 }),
    ));
    assert_eq!(p1.repos.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some(r2.did.as_str()));
    let p2: RepoListPage = decode_ok(&call(
        &session,
        "listRepos",
        &json!({ "cursor": p1.next_cursor, "limit": 2 }),
    ));
    assert_eq!(p2.repos.len(), 1);
    assert_eq!(p2.repos[0].did, r3.did);
    assert_eq!(p2.next_cursor, None);

    // updateRepo
    let updated: HostedRepo = decode_ok(&call(
        &session,
        "updateRepo",
        &json!({
            "did": r1.did,
            "patch": RepoPatch {
                name: Some(RepoName::new("renamed").unwrap()),
                rkey: Some(RepoRkey::new("renamed-key").unwrap()),
                visibility: Some(Visibility::Private),
                description: Some(None),
                ..RepoPatch::default()
            }
        }),
    ));
    assert_eq!(updated.name.as_str(), "renamed");
    assert_eq!(updated.description, None);

    // Owner storage bytes across repos & cleanup on deleteRepo.
    decode_ok::<()>(&call(
        &session,
        "updateRepoStorageBytes",
        &UpdateRepoStorageReq {
            repo_did: r1.did.clone(),
            total_bytes: 1000,
        },
    ));
    decode_ok::<()>(&call(
        &session,
        "updateRepoStorageBytes",
        &json!({ "repo_did": r2.did, "total_bytes": 2500 }),
    ));
    let total: u64 = decode_ok(&call(
        &session,
        "ownerStorageBytes",
        &json!({ "owner": owner }),
    ));
    assert_eq!(total, 3500);

    // deleteRepo inserts tombstone and removes storage usage.
    decode_ok::<()>(&call(&session, "deleteRepo", &json!({ "did": r1.did })));
    assert!(decode_ok::<bool>(&call(
        &session,
        "isDeleted",
        &json!({ "did": r1.did })
    )));
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "ownerStorageBytes",
            &json!({ "owner": owner })
        )),
        2500
    );
    assert!(matches!(
        decode_err(&call(&session, "registerRepo", &r1)),
        PortError::AlreadyExists(_)
    ));

    // unregisterRepo removes entry WITHOUT tombstone -> DID can be reused.
    decode_ok::<()>(&call(&session, "unregisterRepo", &json!({ "did": r2.did })));
    assert!(!decode_ok::<bool>(&call(
        &session,
        "isDeleted",
        &json!({ "did": r2.did })
    )));
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "ownerStorageBytes",
            &json!({ "owner": owner })
        )),
        0
    );
    decode_ok::<()>(&call(&session, "registerRepo", &r2));
}

#[test]
fn registry_governance_invites_reservations_notify_jti_and_lease_version() {
    let session = setup_registry();
    let admin = AccountDid::new("did:plc:admin0000000000000000001").unwrap();
    let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
    let bob = AccountDid::new("did:plc:bob000000000000000000001").unwrap();

    // Invite code creation & atomic redemption (single use + expiration +
    // revocation).
    let invite = InviteCodeRecord {
        code: "INV-1".to_owned(),
        created_by: admin.clone(),
        created_at: UnixSeconds::new(NOW_SECS),
        expires_at: Some(UnixSeconds::new(NOW_SECS + 100)),
        max_uses: 1,
        uses: 0,
        revoked: false,
    };
    decode_ok::<()>(&call(&session, "createInviteCode", &invite));
    decode_ok::<()>(&call(
        &session,
        "redeemInviteCode",
        &json!({ "code": "INV-1", "redeemed_by": alice, "now": NOW_SECS + 10 }),
    ));
    assert!(decode_ok::<bool>(&call(
        &session,
        "isMember",
        &json!({ "did": alice })
    )));

    // Second redemption fails because uses == max_uses.
    assert!(matches!(
        decode_err(&call(
            &session,
            "redeemInviteCode",
            &json!({ "code": "INV-1", "redeemed_by": bob, "now": NOW_SECS + 20 }),
        )),
        PortError::NotFound(_)
    ));

    // Expired invite code rejected.
    decode_ok::<()>(&call(
        &session,
        "createInviteCode",
        &InviteCodeRecord {
            code: "INV-EXP".to_owned(),
            created_by: admin.clone(),
            created_at: UnixSeconds::new(NOW_SECS),
            expires_at: Some(UnixSeconds::new(NOW_SECS + 5)),
            max_uses: 5,
            uses: 0,
            revoked: false,
        },
    ));
    assert!(matches!(
        decode_err(&call(
            &session,
            "redeemInviteCode",
            &json!({ "code": "INV-EXP", "redeemed_by": bob, "now": NOW_SECS + 5 }),
        )),
        PortError::NotFound(_)
    ));

    // Members & blocklist CRUD.
    decode_ok::<()>(&call(
        &session,
        "addMember",
        &MemberRecord {
            did: bob.clone(),
            invited_by: Some(admin.clone()),
            created_at: UnixSeconds::new(NOW_SECS),
        },
    ));
    assert!(decode_ok::<bool>(&call(
        &session,
        "isMember",
        &json!({ "did": bob })
    )));
    decode_ok::<()>(&call(&session, "removeMember", &json!({ "did": bob })));
    assert!(!decode_ok::<bool>(&call(
        &session,
        "isMember",
        &json!({ "did": bob })
    )));

    decode_ok::<()>(&call(
        &session,
        "blockAccount",
        &BlockRecord {
            did: bob.clone(),
            reason: Some("spam".to_owned()),
            created_at: UnixSeconds::new(NOW_SECS),
        },
    ));
    assert!(decode_ok::<bool>(&call(
        &session,
        "isBlocked",
        &json!({ "did": bob })
    )));
    decode_ok::<()>(&call(&session, "unblockAccount", &json!({ "did": bob })));
    assert!(!decode_ok::<bool>(&call(
        &session,
        "isBlocked",
        &json!({ "did": bob })
    )));

    // Key reservations: put, renew by same owner, reject different owner, get,
    // take.
    let repo_did = RepoDid::new("did:plc:reserved0000000000000001").unwrap();
    let res_alice = KeyReservation {
        repo_did: repo_did.clone(),
        owner: alice.clone(),
        expires_at: UnixSeconds::new(NOW_SECS + 60),
    };
    decode_ok::<()>(&call(
        &session,
        "putReservation",
        &json!({ "reservation": res_alice, "now": NOW_SECS }),
    ));
    // Different owner rejected while active.
    assert!(matches!(
        decode_err(&call(
            &session,
            "putReservation",
            &json!({
                "reservation": KeyReservation {
                    repo_did: repo_did.clone(),
                    owner: bob.clone(),
                    expires_at: UnixSeconds::new(NOW_SECS + 120),
                },
                "now": NOW_SECS + 10
            }),
        )),
        PortError::AlreadyExists(_)
    ));
    // getReservation returns active reservation, hides expired ones.
    let fetched: Option<KeyReservation> = decode_ok(&call(
        &session,
        "getReservation",
        &json!({ "repo_did": repo_did, "now": NOW_SECS + 10 }),
    ));
    assert_eq!(fetched, Some(res_alice.clone()));
    assert_eq!(
        decode_ok::<Option<KeyReservation>>(&call(
            &session,
            "getReservation",
            &json!({ "repo_did": repo_did, "now": NOW_SECS + 60 }),
        )),
        None
    );
    // takeReservation with wrong owner returns None; right owner atomically
    // consumes it.
    assert_eq!(
        decode_ok::<Option<KeyReservation>>(&call(
            &session,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": bob, "now": NOW_SECS + 10 }),
        )),
        None
    );
    assert_eq!(
        decode_ok::<Option<KeyReservation>>(&call(
            &session,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": alice, "now": NOW_SECS + 10 }),
        )),
        Some(res_alice)
    );
    assert_eq!(
        decode_ok::<Option<KeyReservation>>(&call(
            &session,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": alice, "now": NOW_SECS + 10 }),
        )),
        None
    );

    // Notify targets: registerNotify detects changed vs unchanged;
    // listNotifyTargets(&str).
    let svc = ServiceDid::new("did:web:appview.example.test").unwrap();
    let reg = NotifyRegistration {
        service: svc.clone(),
        endpoint: "https://appview.example.test/xrpc/notify".to_owned(),
        token_hash: Some("hash-a".to_owned()),
        registered_at: UnixSeconds::new(NOW_SECS),
    };
    assert!(decode_ok::<bool>(&call(&session, "registerNotify", &reg)));
    assert!(!decode_ok::<bool>(&call(&session, "registerNotify", &reg)));
    let reg_updated = NotifyRegistration {
        token_hash: Some("hash-b".to_owned()),
        ..reg
    };
    assert!(decode_ok::<bool>(&call(
        &session,
        "registerNotify",
        &reg_updated
    )));
    let targets: Vec<NotifyRegistration> = decode_ok(&call(
        &session,
        "listNotifyTargets",
        &json!({ "service": svc.as_str() }),
    ));
    assert_eq!(targets, vec![reg_updated]);

    // Knot JTI admission & replay protection (typed KnotAdmitJtiReq over shared
    // AdmitJtiReq).
    let knot_jti = KnotAdmitJtiReq(AdmitJtiReq {
        issuer: admin,
        jti: "knot-jti-1".to_owned(),
        expires_micros: NOW_MICROS + 1000,
    });
    assert!(call_typed(&session, &knot_jti));
    assert!(!call_typed(&session, &knot_jti));

    // Lease version counter: init, raise floor, advance monotonically, and
    // clamp huge u64 floors to MAX_PORTABLE_SQL_INT.
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "currentLeaseVersion",
            &CurrentLeaseVersionReq {
                min_floor: 1,
                initial_floor: 5,
            },
        )),
        5
    );
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "currentLeaseVersion",
            &CurrentLeaseVersionReq {
                min_floor: 8,
                initial_floor: 1,
            },
        )),
        8
    );
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "advanceLeaseVersion",
            &json!({ "min_version": 1 }),
        )),
        9
    );
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "advanceLeaseVersion",
            &json!({ "min_version": 20 }),
        )),
        20
    );
    assert_eq!(
        decode_ok::<u64>(&call(
            &session,
            "currentLeaseVersion",
            &CurrentLeaseVersionReq {
                min_floor: u64::MAX,
                initial_floor: u64::MAX,
            },
        )),
        MAX_PORTABLE_SQL_INT as u64
    );

    // Unknown method returns Unsupported.
    assert!(matches!(
        decode_err(&call(&session, "unknownRegistryMethod", &json!({}))),
        PortError::Unsupported(_)
    ));
}

struct InMemRegistryTransport {
    conn: Mutex<rusqlite::Connection>,
}

impl InMemRegistryTransport {
    fn new() -> Self {
        let conn = open_sqlite(None, REGISTRY_MIGRATIONS, false, NOW).unwrap();
        Self {
            conn: Mutex::new(conn),
        }
    }
}

#[portable_async_trait]
impl RegistryOpTransport for InMemRegistryTransport {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        let conn = self.conn.lock().unwrap();
        op.execute(
            &ConnSession::new(&conn),
            RegistryExecCtx {
                now: NOW,
                now_micros: NOW_MICROS,
            },
        )
    }
}

#[test]
fn registry_store_client_executes_ops_over_in_memory_transport() {
    let transport = Arc::new(InMemRegistryTransport::new());
    let client = RegistryStoreClient::new(transport);
    let owner = AccountDid::new("did:plc:owner0000000000000000009").unwrap();
    let repo = sample_repo(
        "did:plc:regclient000000000000001",
        owner.as_str(),
        "demo",
        "demo",
    );

    block_on(client.register_repo(repo.clone())).unwrap();
    assert_eq!(
        block_on(client.get_repo(&repo.did)).unwrap(),
        Some(repo.clone())
    );
    assert_eq!(
        block_on(client.get_repo_by_name(&owner, "demo")).unwrap(),
        Some(repo.clone())
    );
    block_on(client.update_repo_storage_bytes(&repo.did, 4096)).unwrap();
    assert_eq!(block_on(client.owner_storage_bytes(&owner)).unwrap(), 4096);
    assert!(block_on(client.admit_knot_jti(&owner, "k-1", NOW_MICROS + 1000)).unwrap());
    assert!(!block_on(client.admit_knot_jti(&owner, "k-1", NOW_MICROS + 1000)).unwrap());
    assert_eq!(block_on(client.current_lease_version(1, 3)).unwrap(), 3);
    assert_eq!(block_on(client.advance_lease_version(1)).unwrap(), 4);

    block_on(client.delete_repo(&repo.did)).unwrap();
    assert!(block_on(client.is_deleted(&repo.did)).unwrap());
    assert_eq!(block_on(client.get_repo(&repo.did)).unwrap(), None);
}
