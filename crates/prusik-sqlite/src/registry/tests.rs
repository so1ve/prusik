use std::borrow::Cow;

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, RepoName, RepoRkey, ServiceDid, UnixSeconds, Visibility};
use serde_json::json;

use super::rpc::{CurrentLeaseVersionReq, DidReq, UpdateRepoStorageReq, dispatch_registry_rpc};
use crate::registry;
use crate::session::MAX_PORTABLE_SQL_INT;
use crate::test_support::{RusqliteSession, decode_err, decode_ok, sample_repo};

const NOW_SECS: i64 = 1_700_000_000;
const NOW_MICROS: u64 = 1_700_000_000_000_000;

fn setup_registry() -> RusqliteSession {
    let session = RusqliteSession::in_memory(false);
    registry::migrate_registry(&session, NOW_SECS).unwrap();
    session
}

fn call(session: &RusqliteSession, method: &str, payload: &impl serde::Serialize) -> String {
    dispatch_registry_rpc(
        session,
        method,
        &serde_json::to_string(payload).unwrap(),
        NOW_SECS,
        NOW_MICROS,
    )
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

    decode_ok::<()>(&call(&session, "registerRepo", &r1));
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
    let got: Option<HostedRepo> = decode_ok(&call(&session, "getRepo", &DidReq { did: &r1.did }));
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
            repo_did: Cow::Borrowed(&r1.did),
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

    // Knot JTI admission & replay protection.
    assert!(decode_ok::<bool>(&call(
        &session,
        "admitKnotJti",
        &json!({ "issuer": admin, "jti": "knot-jti-1", "expires_micros": NOW_MICROS + 1000 }),
    )));
    assert!(!decode_ok::<bool>(&call(
        &session,
        "admitKnotJti",
        &json!({ "issuer": admin, "jti": "knot-jti-1", "expires_micros": NOW_MICROS + 1000 }),
    )));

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
