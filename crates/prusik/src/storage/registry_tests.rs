use prusik_ports::{Clock, HostedRepo, PortError, RegistryStore};
use prusik_sqlite::RusqliteSession;
use prusik_sqlite::migrations::REGISTRY_MIGRATIONS;
use prusik_sqlite::session::apply_migrations;
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoDid, RepoName, RepoRkey,
    UnixSeconds, Visibility,
};
use rusqlite::{Connection, params};

use super::SqliteRegistryTransport;
use crate::SystemClock;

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
        created_at_secs: UnixSeconds::new(1000),
    }
}

#[tokio::test]
async fn registry_persists_repos_tombstones_and_lease_version_across_disk_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let reg = SqliteRegistryTransport::open(dir.path()).unwrap();

    let r1 = mk_repo("did:plc:repo1", "did:plc:alice", "prusik", "Prusik");
    reg.register_repo(r1.clone()).await.unwrap();
    let v_jump = reg
        .advance_lease_version(
            reg.current_lease_version(0, 1_700_000_000_000_000)
                .await
                .unwrap()
                + 500,
        )
        .await
        .unwrap();
    reg.delete_repo(&r1.did).await.unwrap();
    drop(reg);

    let reopened = SqliteRegistryTransport::open(dir.path()).unwrap();
    assert!(reopened.get_repo(&r1.did).await.unwrap().is_none());
    assert!(reopened.is_deleted(&r1.did).await.unwrap());
    assert!(matches!(
        reopened.register_repo(r1).await,
        Err(PortError::AlreadyExists(_))
    ));
    assert_eq!(reopened.current_lease_version(0, 1).await.unwrap(), v_jump);
}

#[tokio::test]
async fn registry_live_v1_to_v2_migration_preserves_repos_and_enables_lease_version() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("registry.sqlite");
    let existing = mk_repo("did:plc:v1regrepo", "did:plc:alice", "legacy", "Legacy");

    {
        let conn = Connection::open(&db_path).unwrap();
        let now = UnixSeconds::new(SystemClock.now_unix_seconds());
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

    let reg = SqliteRegistryTransport::open(dir.path()).unwrap();
    let loaded = reg.get_repo(&existing.did).await.unwrap().unwrap();
    assert_eq!(loaded.name, existing.name);
    assert_eq!(reg.current_lease_version(0, 42).await.unwrap(), 42);
    assert_eq!(reg.advance_lease_version(1).await.unwrap(), 43);
}
