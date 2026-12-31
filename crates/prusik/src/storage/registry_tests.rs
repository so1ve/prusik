use prusik_types::{
    BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey, ServiceDid, Visibility,
};
use rusqlite::params;

use super::*;

fn mk_repo(did: &str, owner: &str, rkey: &str, name: &str) -> HostedRepo {
    HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new(owner).unwrap(),
        rkey: RepoRkey::new(rkey).unwrap(),
        name: RepoName::new(name).unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: 1000,
    }
}

#[tokio::test]
async fn registry_enforces_owner_rkey_uniqueness_and_deleted_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let reg = SqliteRegistryStore::open(dir.path()).unwrap();

    let r1 = mk_repo("did:plc:repo1", "did:plc:alice", "prusik", "Prusik");
    reg.register_repo(r1.clone()).await.unwrap();

    // Duplicate (owner, rkey) with different DID is rejected
    let dup = mk_repo("did:plc:repo2", "did:plc:alice", "prusik", "Prusik");
    assert!(matches!(
        reg.register_repo(dup).await,
        Err(PortError::AlreadyExists(_))
    ));

    // Lookup by name or rkey
    let found = reg
        .get_repo_by_name(&r1.owner, "Prusik")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.did, r1.did);

    // Update repo name & default branch
    let updated = reg
        .update_repo(
            &r1.did,
            RepoPatch {
                name: Some(RepoName::new("prusik-v2").unwrap()),
                default_branch: Some(BranchName::new("trunk").unwrap()),
                ..RepoPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name.as_str(), "prusik-v2");
    assert_eq!(updated.default_branch.as_str(), "trunk");

    // Delete records persistent tombstone and prevents DID reuse
    assert!(!reg.is_deleted(&r1.did).await.unwrap());
    reg.delete_repo(&r1.did).await.unwrap();
    assert!(reg.get_repo(&r1.did).await.unwrap().is_none());
    assert!(reg.is_deleted(&r1.did).await.unwrap());

    // Reopen from disk to confirm tombstone persists
    let reopened = SqliteRegistryStore::open(dir.path()).unwrap();
    assert!(reopened.is_deleted(&r1.did).await.unwrap());
    assert!(matches!(
        reopened.register_repo(r1.clone()).await,
        Err(PortError::AlreadyExists(_))
    ));

    // Knot JTI replay guard
    assert!(
        reopened
            .admit_knot_jti(&r1.owner, "create-1", u64::MAX / 2)
            .await
            .unwrap()
    );
    assert!(
        !reopened
            .admit_knot_jti(&r1.owner, "create-1", u64::MAX / 2)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn registry_list_repos_paginates_and_resolves_rkey_priority() {
    let reg = SqliteRegistryStore::in_memory().unwrap();
    let r1 = mk_repo("did:plc:repoa", "did:plc:alice", "alpha", "Alpha-Repo");
    let r2 = mk_repo("did:plc:repob", "did:plc:alice", "beta", "Beta-Repo");
    let r3 = mk_repo("did:plc:repoc", "did:plc:bob", "gamma", "Gamma-Repo");
    for r in [&r1, &r2, &r3] {
        reg.register_repo(r.clone()).await.unwrap();
    }

    // Case-insensitive rkey lookup
    let by_rkey = reg
        .get_repo_by_name(&r1.owner, "ALPHA")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_rkey.did, r1.did);

    // Multi-page cursor pagination
    let p1 = reg.list_repos(None, 2).await.unwrap();
    assert_eq!(p1.repos.len(), 2);
    assert_eq!(p1.repos[0].did, r1.did);
    assert_eq!(p1.repos[1].did, r2.did);
    assert_eq!(p1.next_cursor.as_deref(), Some("did:plc:repob"));

    let p2 = reg.list_repos(p1.next_cursor.as_deref(), 2).await.unwrap();
    assert_eq!(p2.repos.len(), 1);
    assert_eq!(p2.repos[0].did, r3.did);
    assert_eq!(p2.next_cursor, None);
}

#[tokio::test]
async fn invites_members_blocklist_reservations_notify_and_owner_storage() {
    let reg = SqliteRegistryStore::in_memory().unwrap();
    let admin = AccountDid::new("did:plc:admin").unwrap();
    let alice = AccountDid::new("did:plc:alice").unwrap();
    let bob = AccountDid::new("did:plc:bob").unwrap();
    let now = UnixSeconds::new(1_700_000_000);

    // 1. Invite codes + atomic redemption + expiry/exhaustion checks.
    let invite = InviteCodeRecord {
        code: "INVITE-1".into(),
        created_by: admin.clone(),
        created_at: now,
        expires_at: Some(now.saturating_add_secs(600)),
        max_uses: 1,
        uses: 0,
        revoked: false,
    };
    reg.create_invite_code(invite.clone()).await.unwrap();

    // Expired check before redemption.
    assert!(matches!(
        reg.redeem_invite_code("INVITE-1", &alice, now.saturating_add_secs(700))
            .await,
        Err(PortError::NotFound(_))
    ));
    // Valid redemption admits member & increments uses.
    reg.redeem_invite_code("INVITE-1", &alice, now.saturating_add_secs(10))
        .await
        .unwrap();
    assert!(reg.is_member(&alice).await.unwrap());
    // Exhausted invite fails.
    assert!(matches!(
        reg.redeem_invite_code("INVITE-1", &bob, now.saturating_add_secs(20))
            .await,
        Err(PortError::NotFound(_))
    ));

    // 2. Members & blocklist.
    reg.add_member(MemberRecord {
        did: bob.clone(),
        invited_by: Some(admin.clone()),
        created_at: now,
    })
    .await
    .unwrap();
    assert!(reg.is_member(&bob).await.unwrap());
    reg.remove_member(&bob).await.unwrap();
    assert!(!reg.is_member(&bob).await.unwrap());

    assert!(!reg.is_blocked(&bob).await.unwrap());
    reg.block_account(BlockRecord {
        did: bob.clone(),
        reason: Some("abuse".into()),
        created_at: now,
    })
    .await
    .unwrap();
    assert!(reg.is_blocked(&bob).await.unwrap());
    reg.unblock_account(&bob).await.unwrap();
    assert!(!reg.is_blocked(&bob).await.unwrap());

    // 3. Key reservations (conflict for other owner, atomic take, expiry).
    let repo_did = RepoDid::new("did:plc:reserved1").unwrap();
    let res_alice = KeyReservation {
        repo_did: repo_did.clone(),
        owner: alice.clone(),
        expires_at: now.saturating_add_secs(3600),
    };
    reg.put_reservation(res_alice.clone(), now).await.unwrap();
    let res_bob = KeyReservation {
        owner: bob.clone(),
        ..res_alice.clone()
    };
    assert!(matches!(
        reg.put_reservation(res_bob.clone(), now.saturating_add_secs(10))
            .await,
        Err(PortError::AlreadyExists(_))
    ));
    assert!(
        reg.get_reservation(&repo_did, now.saturating_add_secs(10))
            .await
            .unwrap()
            .is_some()
    );
    // Once past `expires_at`, another owner can claim the reservation using
    // the caller-supplied `now` timestamp (without wall-clock drift).
    let expired_now = now.saturating_add_secs(3601);
    let res_bob_after_expiry = KeyReservation {
        expires_at: expired_now.saturating_add_secs(600),
        ..res_bob
    };
    reg.put_reservation(res_bob_after_expiry, expired_now)
        .await
        .unwrap();
    // Reset back to Alice for ownership take check below.
    let reset_now = expired_now.saturating_add_secs(601);
    let res_alice_renewed = KeyReservation {
        expires_at: reset_now.saturating_add_secs(3600),
        ..res_alice
    };
    reg.put_reservation(res_alice_renewed, reset_now)
        .await
        .unwrap();
    // Wrong owner cannot take reservation.
    assert!(
        reg.take_reservation(&repo_did, &bob, reset_now.saturating_add_secs(10))
            .await
            .unwrap()
            .is_none()
    );
    // Right owner consumes reservation atomically.
    let taken = reg
        .take_reservation(&repo_did, &alice, reset_now.saturating_add_secs(10))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(taken.owner, alice);
    assert!(
        reg.get_reservation(&repo_did, reset_now.saturating_add_secs(10))
            .await
            .unwrap()
            .is_none()
    );

    // 4. Notify targets (idempotency + service filtering).
    let svc1 = ServiceDid::new("did:web:idx1.example.com").unwrap();
    let svc2 = ServiceDid::new("did:web:idx2.example.com").unwrap();
    let n1 = NotifyRegistration {
        service: svc1.clone(),
        endpoint: "https://idx1.example.com".into(),
        token_hash: Some("hash1".into()),
        registered_at: now,
    };
    assert!(reg.register_notify(n1.clone()).await.unwrap());
    assert!(!reg.register_notify(n1).await.unwrap());
    assert!(
        reg.register_notify(NotifyRegistration {
            service: svc2.clone(),
            endpoint: "https://idx2.example.com".into(),
            token_hash: None,
            registered_at: now,
        })
        .await
        .unwrap()
    );
    assert_eq!(
        reg.list_notify_targets(svc1.as_str()).await.unwrap().len(),
        1
    );
    assert_eq!(
        reg.list_notify_targets(svc2.as_str()).await.unwrap().len(),
        1
    );
    assert!(
        reg.list_notify_targets("did:web:unknown.example.com")
            .await
            .unwrap()
            .is_empty()
    );

    // 5. Owner storage byte aggregation across repos + cleanup on delete.
    let r1 = mk_repo("did:plc:stor1", alice.as_str(), "one", "one");
    let r2 = mk_repo("did:plc:stor2", alice.as_str(), "two", "two");
    reg.register_repo(r1.clone()).await.unwrap();
    reg.register_repo(r2.clone()).await.unwrap();
    reg.update_repo_storage_bytes(&r1.did, 1_500).await.unwrap();
    reg.update_repo_storage_bytes(&r2.did, 2_500).await.unwrap();
    assert_eq!(reg.owner_storage_bytes(&alice).await.unwrap(), 4_000);
    reg.delete_repo(&r1.did).await.unwrap();
    assert_eq!(reg.owner_storage_bytes(&alice).await.unwrap(), 2_500);
}

#[tokio::test]
async fn registry_persists_monotonic_lease_version_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let reg = SqliteRegistryStore::open(dir.path()).unwrap();

    // First read initializes from `initial_floor`.
    let v0 = reg
        .current_lease_version(0, 1_700_000_000_000_000)
        .await
        .unwrap();
    assert_eq!(v0, 1_700_000_000_000_000);

    // Steady-state reads ignore a higher `initial_floor` when `min_floor <=
    // current`.
    assert_eq!(
        reg.current_lease_version(0, v0 + 999_999).await.unwrap(),
        v0
    );

    // Upgrade path: higher `min_floor` raises and persists the version.
    let v_raised = reg.current_lease_version(v0 + 50, 1).await.unwrap();
    assert_eq!(v_raised, v0 + 50);

    // Monotonic advance steps by at least +1 and honors `min_version`.
    let v_step = reg.advance_lease_version(1).await.unwrap();
    assert_eq!(v_step, v_raised + 1);
    let v_jump = reg.advance_lease_version(v_step + 500).await.unwrap();
    assert_eq!(v_jump, v_step + 500);

    // Reopen from disk to confirm `knot_lease_version` persisted cleanly.
    drop(reg);
    let reopened = SqliteRegistryStore::open(dir.path()).unwrap();
    assert_eq!(reopened.current_lease_version(0, 1).await.unwrap(), v_jump);
    assert_eq!(reopened.advance_lease_version(1).await.unwrap(), v_jump + 1);
}

#[tokio::test]
async fn registry_live_v1_to_v2_migration_preserves_repos_and_enables_lease_version() {
    use prusik_sqlite::session::apply_migrations;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("registry.sqlite");
    let existing = mk_repo("did:plc:v1regrepo", "did:plc:alice", "legacy", "Legacy");

    // Seed a v1-only registry database (`0001_init.sql` only).
    {
        let conn = Connection::open(&db_path).unwrap();
        let now = SystemClock.now_unix_seconds();
        apply_migrations(&RusqliteSession::new(&conn), &[REGISTRY_MIGRATIONS[0]], now).unwrap();
        conn.execute(
            "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) \
             VALUES (?1, ?2, ?3, ?4, 'sha1', 'public', 'anyone', 'main', NULL, 1000)",
            params![
                existing.did.as_str(),
                existing.owner.as_str(),
                existing.rkey.as_str(),
                existing.name.as_str(),
            ],
        )
        .unwrap();
    }

    // Opening via `SqliteRegistryStore::open` upgrades v1 -> v2 in place.
    let reg = SqliteRegistryStore::open(dir.path()).unwrap();
    let loaded = reg.get_repo(&existing.did).await.unwrap().unwrap();
    assert_eq!(loaded.name, existing.name);

    let v1 = reg.current_lease_version(0, 42).await.unwrap();
    assert_eq!(v1, 42);
    assert_eq!(reg.advance_lease_version(1).await.unwrap(), 43);

    let conn = Connection::open(&db_path).unwrap();
    let versions: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT version FROM _schema_migrations ORDER BY version ASC")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(versions, vec![1, 2]);
}

#[tokio::test]
async fn unregister_repo_removes_entry_and_usage_without_tombstoning_did() {
    let reg = SqliteRegistryStore::in_memory().unwrap();
    let repo = mk_repo("did:plc:unreg1", "did:plc:alice", "draft", "Draft");
    reg.register_repo(repo.clone()).await.unwrap();
    reg.update_repo_storage_bytes(&repo.did, 4_096)
        .await
        .unwrap();
    assert_eq!(reg.owner_storage_bytes(&repo.owner).await.unwrap(), 4_096);

    reg.unregister_repo(&repo.did).await.unwrap();
    assert!(reg.get_repo(&repo.did).await.unwrap().is_none());
    assert!(!reg.is_deleted(&repo.did).await.unwrap());
    assert_eq!(reg.owner_storage_bytes(&repo.owner).await.unwrap(), 0);

    // Idempotent when already absent.
    reg.unregister_repo(&repo.did).await.unwrap();

    // DID remains reusable because `deleted_repos` was untouched.
    reg.register_repo(repo.clone()).await.unwrap();
    assert!(reg.get_repo(&repo.did).await.unwrap().is_some());
}
