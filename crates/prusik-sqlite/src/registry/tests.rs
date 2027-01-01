use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, RepoName, RepoRkey, ServiceDid, UnixSeconds, Visibility};
use serde_json::json;

use super::rpc::{
    CurrentLeaseVersionReq, GetRepoReq, KnotAdmitJtiReq, RegisterRepoReq, UpdateRepoStorageReq,
    dispatch_registry_rpc,
};
use crate::registry;
use crate::rpc_util::{AdmitJtiReq, RpcMethod};
use crate::session::MAX_PORTABLE_SQL_INT;
use crate::test_support::{RusqliteSession, decode_err, decode_ok, sample_repo};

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

fn call_ok<T: serde::de::DeserializeOwned>(
    session: &RusqliteSession,
    method: &str,
    payload: &impl serde::Serialize,
) -> T {
    decode_ok(&call(session, method, payload))
}

fn call_typed<M: RpcMethod>(session: &RusqliteSession, req: &M) -> M::Response {
    decode_ok(&call(session, M::METHOD, req))
}

#[test]
fn registry_repo_crud_tombstones_unregister_unique_and_pagination() {
    let s = setup_registry();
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

    call_typed(&s, &RegisterRepoReq(r1.clone()));
    call_ok::<()>(&s, "registerRepo", &r2);
    call_ok::<()>(&s, "registerRepo", &r3);

    // Duplicate DID & duplicate (owner, rkey) both reject with AlreadyExists.
    let dup_rkey = sample_repo(
        "did:plc:repo00000000000000000099",
        owner.as_str(),
        "AlphaKey",
        "other",
    );

    for dup in [&r1, &dup_rkey] {
        assert!(matches!(
            decode_err(&call(&s, "registerRepo", dup)),
            PortError::AlreadyExists(_)
        ));
    }

    assert_eq!(
        call_typed(
            &s,
            &GetRepoReq {
                did: r1.did.clone()
            }
        ),
        Some(r1.clone())
    );

    for (needle, expected) in [("alphakey", &r1.did), ("beta-name", &r2.did)] {
        let got: Option<HostedRepo> = call_ok(
            &s,
            "getRepoByName",
            &json!({ "owner": owner, "name_or_rkey": needle }),
        );
        assert_eq!(got.unwrap().did, *expected);
    }

    let p1: RepoListPage = call_ok(&s, "listRepos", &json!({ "cursor": null, "limit": 2 }));
    assert_eq!(p1.repos.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some(r2.did.as_str()));

    let p2: RepoListPage = call_ok(
        &s,
        "listRepos",
        &json!({ "cursor": p1.next_cursor, "limit": 2 }),
    );
    assert_eq!(p2.repos.len(), 1);
    assert_eq!(p2.repos[0].did, r3.did);
    assert_eq!(p2.next_cursor, None);

    let updated: HostedRepo = call_ok(
        &s,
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
    );
    assert_eq!(updated.name.as_str(), "renamed");
    assert_eq!(updated.description, None);

    call_typed(
        &s,
        &UpdateRepoStorageReq {
            repo_did: r1.did.clone(),
            total_bytes: 1000,
        },
    );
    call_ok::<()>(
        &s,
        "updateRepoStorageBytes",
        &json!({ "repo_did": r2.did, "total_bytes": 2500 }),
    );

    assert_eq!(
        call_ok::<u64>(&s, "ownerStorageBytes", &json!({ "owner": owner })),
        3500
    );

    // deleteRepo tombstones DID & clears usage; re-register rejects.
    call_ok::<()>(&s, "deleteRepo", &json!({ "did": r1.did }));
    assert!(call_ok::<bool>(&s, "isDeleted", &json!({ "did": r1.did })));
    assert_eq!(
        call_ok::<u64>(&s, "ownerStorageBytes", &json!({ "owner": owner })),
        2500
    );
    assert!(matches!(
        decode_err(&call(&s, "registerRepo", &r1)),
        PortError::AlreadyExists(_)
    ));

    // unregisterRepo removes without tombstone -> DID reusable.
    call_ok::<()>(&s, "unregisterRepo", &json!({ "did": r2.did }));
    assert!(!call_ok::<bool>(&s, "isDeleted", &json!({ "did": r2.did })));
    assert_eq!(
        call_ok::<u64>(&s, "ownerStorageBytes", &json!({ "owner": owner })),
        0
    );
    call_ok::<()>(&s, "registerRepo", &r2);
}

#[test]
fn registry_governance_invites_reservations_notify_jti_and_lease_version() {
    let s = setup_registry();
    let admin = AccountDid::new("did:plc:admin0000000000000000001").unwrap();
    let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
    let bob = AccountDid::new("did:plc:bob000000000000000000001").unwrap();

    // Invite codes: redeem once, reject exhausted & expired.
    for (code, exp, max_uses) in [("INV-1", NOW_SECS + 100, 1), ("INV-EXP", NOW_SECS + 5, 5)] {
        call_ok::<()>(
            &s,
            "createInviteCode",
            &InviteCodeRecord {
                code: code.into(),
                created_by: admin.clone(),
                created_at: NOW,
                expires_at: Some(UnixSeconds::new(exp)),
                max_uses,
                uses: 0,
                revoked: false,
            },
        );
    }

    call_ok::<()>(
        &s,
        "redeemInviteCode",
        &json!({ "code": "INV-1", "redeemed_by": alice, "now": NOW_SECS + 10 }),
    );
    assert!(call_ok::<bool>(&s, "isMember", &json!({ "did": alice })));

    for (code, now) in [("INV-1", NOW_SECS + 20), ("INV-EXP", NOW_SECS + 5)] {
        assert!(matches!(
            decode_err(&call(
                &s,
                "redeemInviteCode",
                &json!({ "code": code, "redeemed_by": bob, "now": now })
            )),
            PortError::NotFound(_)
        ));
    }

    // Members & blocklist CRUD.
    call_ok::<()>(
        &s,
        "addMember",
        &MemberRecord {
            did: bob.clone(),
            invited_by: Some(admin.clone()),
            created_at: NOW,
        },
    );
    assert!(call_ok::<bool>(&s, "isMember", &json!({ "did": bob })));
    call_ok::<()>(&s, "removeMember", &json!({ "did": bob }));
    assert!(!call_ok::<bool>(&s, "isMember", &json!({ "did": bob })));

    call_ok::<()>(
        &s,
        "blockAccount",
        &BlockRecord {
            did: bob.clone(),
            reason: Some("spam".into()),
            created_at: NOW,
        },
    );
    assert!(call_ok::<bool>(&s, "isBlocked", &json!({ "did": bob })));
    call_ok::<()>(&s, "unblockAccount", &json!({ "did": bob }));
    assert!(!call_ok::<bool>(&s, "isBlocked", &json!({ "did": bob })));

    // Key reservations: put, conflict on other owner, expiry visibility, atomic
    // take.
    let repo_did = RepoDid::new("did:plc:reserved0000000000000001").unwrap();
    let res_alice = KeyReservation {
        repo_did: repo_did.clone(),
        owner: alice.clone(),
        expires_at: UnixSeconds::new(NOW_SECS + 60),
    };

    call_ok::<()>(
        &s,
        "putReservation",
        &json!({ "reservation": res_alice, "now": NOW_SECS }),
    );
    assert!(matches!(
        decode_err(&call(
            &s,
            "putReservation",
            &json!({
                "reservation": KeyReservation { repo_did: repo_did.clone(), owner: bob.clone(), expires_at: UnixSeconds::new(NOW_SECS + 120) },
                "now": NOW_SECS + 10
            })
        )),
        PortError::AlreadyExists(_)
    ));
    assert_eq!(
        call_ok::<Option<KeyReservation>>(
            &s,
            "getReservation",
            &json!({ "repo_did": repo_did, "now": NOW_SECS + 10 })
        ),
        Some(res_alice.clone())
    );
    assert_eq!(
        call_ok::<Option<KeyReservation>>(
            &s,
            "getReservation",
            &json!({ "repo_did": repo_did, "now": NOW_SECS + 60 })
        ),
        None
    );
    assert_eq!(
        call_ok::<Option<KeyReservation>>(
            &s,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": bob, "now": NOW_SECS + 10 })
        ),
        None
    );
    assert_eq!(
        call_ok::<Option<KeyReservation>>(
            &s,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": alice, "now": NOW_SECS + 10 })
        ),
        Some(res_alice)
    );
    assert_eq!(
        call_ok::<Option<KeyReservation>>(
            &s,
            "takeReservation",
            &json!({ "repo_did": repo_did, "owner": alice, "now": NOW_SECS + 10 })
        ),
        None
    );

    // Notify targets & idempotence.
    let svc = ServiceDid::new("did:web:appview.example.test").unwrap();
    let mut reg = NotifyRegistration {
        service: svc.clone(),
        endpoint: "https://appview.example.test/xrpc/notify".into(),
        token_hash: Some("hash-a".into()),
        registered_at: NOW,
    };

    assert!(call_ok::<bool>(&s, "registerNotify", &reg));
    assert!(!call_ok::<bool>(&s, "registerNotify", &reg));

    reg.token_hash = Some("hash-b".into());
    assert!(call_ok::<bool>(&s, "registerNotify", &reg));
    assert_eq!(
        call_ok::<Vec<NotifyRegistration>>(
            &s,
            "listNotifyTargets",
            &json!({ "service": svc.as_str() })
        ),
        vec![reg]
    );

    // Knot JTI replay guard.
    let jti = KnotAdmitJtiReq(AdmitJtiReq {
        issuer: admin,
        jti: "knot-jti-1".into(),
        expires_micros: NOW_MICROS + 1000,
    });

    assert!(call_typed(&s, &jti));
    assert!(!call_typed(&s, &jti));

    // Lease version monotonicity & safe-int clamping.
    assert_eq!(
        call_typed(
            &s,
            &CurrentLeaseVersionReq {
                min_floor: 1,
                initial_floor: 5
            }
        ),
        5
    );
    assert_eq!(
        call_typed(
            &s,
            &CurrentLeaseVersionReq {
                min_floor: 8,
                initial_floor: 1
            }
        ),
        8
    );
    assert_eq!(
        call_ok::<u64>(&s, "advanceLeaseVersion", &json!({ "min_version": 1 })),
        9
    );
    assert_eq!(
        call_ok::<u64>(&s, "advanceLeaseVersion", &json!({ "min_version": 20 })),
        20
    );
    assert_eq!(
        call_typed(
            &s,
            &CurrentLeaseVersionReq {
                min_floor: u64::MAX,
                initial_floor: u64::MAX
            }
        ),
        MAX_PORTABLE_SQL_INT as u64
    );

    assert!(matches!(
        decode_err(&call(&s, "unknownRegistryMethod", &json!({}))),
        PortError::Unsupported(_)
    ));
}
