use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_ports::{
    BlockRecord, Clock, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_sqlite::migrations::REGISTRY_MIGRATIONS;
use prusik_sqlite::{RusqliteSession, registry};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};
use rusqlite::Connection;

use super::sqlite_util::{open_sqlite, spawn_db};
use crate::SystemClock;

/// SQLite-backed implementation of [`RegistryStore`] for knot-wide repo
/// directory & tombstones.
#[derive(Clone)]
pub struct SqliteRegistryStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteRegistryStore {
    /// Opens `<data_dir>/registry.sqlite` (creating parent directories as
    /// needed).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| PortError::Internal(format!("create data dir {}: {e}", dir.display())))?;
        let conn = open_sqlite(
            Some(&dir.join("registry.sqlite")),
            REGISTRY_MIGRATIONS,
            false,
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an in-memory registry store for tests.
    pub fn in_memory() -> Result<Self, PortError> {
        let conn = open_sqlite(None, REGISTRY_MIGRATIONS, false)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with_db<T, F>(&self, f: F) -> Result<T, PortError>
    where
        T: Send + 'static,
        F: FnOnce(&RusqliteSession<'_>) -> Result<T, PortError> + Send + 'static,
    {
        spawn_db(Arc::clone(&self.conn), f).await
    }
}

#[portable_async_trait]
impl RegistryStore for SqliteRegistryStore {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::get_repo(s, &did)).await
    }

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError> {
        let owner = owner.clone();
        let needle = name_or_rkey.to_owned();
        self.with_db(move |s| registry::get_repo_by_name(s, &owner, &needle))
            .await
    }

    async fn list_repos(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<RepoListPage, PortError> {
        let cursor = cursor.map(str::to_owned);
        self.with_db(move |s| registry::list_repos(s, cursor.as_deref(), limit))
            .await
    }

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.with_db(move |s| registry::register_repo(s, &repo))
            .await
    }

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::update_repo(s, &did, patch))
            .await
    }

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        let did = did.clone();
        let now_secs = SystemClock.now_unix_seconds();
        self.with_db(move |s| registry::delete_repo(s, &did, now_secs))
            .await
    }

    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::unregister_repo(s, &did))
            .await
    }

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::is_deleted(s, &did)).await
    }

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        let now_micros = SystemClock.now_unix_micros();
        self.with_db(move |s| {
            registry::admit_knot_jti(s, &issuer, &jti, expires_micros, now_micros)
        })
        .await
    }

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError> {
        self.with_db(move |s| registry::create_invite_code(s, &record))
            .await
    }

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        let code = code.to_owned();
        let redeemed_by = redeemed_by.clone();
        self.with_db(move |s| registry::redeem_invite_code(s, &code, &redeemed_by, now))
            .await
    }

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError> {
        self.with_db(move |s| registry::add_member(s, &member))
            .await
    }

    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::remove_member(s, &did))
            .await
    }

    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::is_member(s, &did)).await
    }

    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError> {
        self.with_db(move |s| registry::block_account(s, &record))
            .await
    }

    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::unblock_account(s, &did))
            .await
    }

    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |s| registry::is_blocked(s, &did)).await
    }

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        self.with_db(move |s| registry::put_reservation(s, &reservation, now))
            .await
    }

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let repo_did = repo_did.clone();
        let owner = owner.clone();
        self.with_db(move |s| registry::take_reservation(s, &repo_did, &owner, now))
            .await
    }

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let repo_did = repo_did.clone();
        self.with_db(move |s| registry::get_reservation(s, &repo_did, now))
            .await
    }

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError> {
        self.with_db(move |s| registry::register_notify(s, &registration))
            .await
    }

    async fn list_notify_targets(
        &self,
        service: &str,
    ) -> Result<Vec<NotifyRegistration>, PortError> {
        let service = service.to_owned();
        self.with_db(move |s| registry::list_notify_targets(s, &service))
            .await
    }

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError> {
        let owner = owner.clone();
        self.with_db(move |s| registry::owner_storage_bytes(s, &owner))
            .await
    }

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError> {
        let repo = repo.clone();
        let now_secs = SystemClock.now_unix_seconds();
        self.with_db(move |s| registry::update_repo_storage_bytes(s, &repo, total_bytes, now_secs))
            .await
    }

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError> {
        self.with_db(move |s| registry::current_lease_version(s, min_floor, initial_floor))
            .await
    }

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError> {
        self.with_db(move |s| registry::advance_lease_version(s, min_version))
            .await
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
