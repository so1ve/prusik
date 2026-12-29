mod atproto;
mod git;
mod schema;
mod social_m3;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HostedRepo, ImportState, ListRecordsQuery, OutboxEntry,
    PackLocation, PackMeta, PortError, PrivateOpsPage, PushCommitResult, PushCommitTx,
    RecordCommitResult, RecordCommitTx, RefSnapshot, RepoGitSnapshot, RepoMetaStore, RepoPatch,
    SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCollection, RecordRkey, RepoDid, Sha256Digest, StorageUsage,
    Tid, UnixSeconds,
};
use rusqlite::Connection;

use crate::sqlite_util::spawn_db;

#[derive(Clone)]
enum StorageMode {
    Disk(PathBuf),
    Memory,
}

/// Per-repository SQLite implementation of [`GitMetaReader`] and
/// [`RepoMetaStore`].
///
/// Mirrors the Cloudflare Per-Repo Durable Object SQLite isolation model: each
/// repository gets its own SQLite database file (or isolated in-memory
/// database) guarded by an `Arc<Mutex<Connection>>` so concurrent pushes to the
/// same repository serialize cleanly on SQLite CAS while distinct repositories
/// proceed in parallel.
#[derive(Clone)]
pub struct SqliteRepoMetaStore {
    mode: StorageMode,
    conns: Arc<RwLock<HashMap<RepoDid, Arc<Mutex<Connection>>>>>,
}

impl SqliteRepoMetaStore {
    /// Opens a disk-backed per-repo SQLite store storing
    /// `<data_dir>/repos/<sanitized_did>.sqlite`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let repos_dir = data_dir.as_ref().join("repos");
        std::fs::create_dir_all(&repos_dir).map_err(|e| {
            PortError::Internal(format!(
                "failed to create repos dir {}: {e}",
                repos_dir.display()
            ))
        })?;

        Ok(Self {
            mode: StorageMode::Disk(repos_dir),
            conns: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Creates an isolated in-memory per-repo SQLite store for tests.
    pub fn in_memory() -> Self {
        Self {
            mode: StorageMode::Memory,
            conns: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn repo_path(&self, repo: &RepoDid) -> Option<PathBuf> {
        match &self.mode {
            StorageMode::Disk(dir) => {
                Some(dir.join(format!("{}.sqlite", schema::sanitize_did(repo))))
            }
            StorageMode::Memory => None,
        }
    }

    async fn get_or_open(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        {
            let map = self.conns.read().unwrap();
            if let Some(conn) = map.get(repo) {
                return Ok(Some(Arc::clone(conn)));
            }
        }

        let this = self.clone();
        let repo = repo.clone();
        tokio::task::spawn_blocking(move || this.get_or_open_blocking(&repo, create_if_missing))
            .await
            .map_err(|e| PortError::Internal(format!("blocking repo open panicked: {e}")))?
    }

    fn get_or_open_blocking(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        match &self.mode {
            StorageMode::Memory => {
                if !create_if_missing {
                    return Ok(None);
                }
                let mut map = self.conns.write().unwrap();
                if let Some(conn) = map.get(repo) {
                    return Ok(Some(Arc::clone(conn)));
                }
                let conn = schema::open_connection(None)?;
                let shared = Arc::new(Mutex::new(conn));
                map.insert(repo.clone(), Arc::clone(&shared));

                Ok(Some(shared))
            }
            StorageMode::Disk(_) => {
                let path = self.repo_path(repo).unwrap();
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let mut map = self.conns.write().unwrap();
                if let Some(conn) = map.get(repo) {
                    return Ok(Some(Arc::clone(conn)));
                }
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let conn = schema::open_connection(Some(&path))?;
                let shared = Arc::new(Mutex::new(conn));
                map.insert(repo.clone(), Arc::clone(&shared));

                Ok(Some(shared))
            }
        }
    }

    fn with_repo<'a, T, F>(&'a self, repo: &'a RepoDid, f: F) -> BoxFuture<'a, Result<T, PortError>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        Box::pin(async move {
            let Some(conn) = self.get_or_open(repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };

            spawn_db(conn, f).await
        })
    }

    fn with_repo_opt<'a, T, F>(
        &'a self,
        repo: &'a RepoDid,
        default: T,
        f: F,
    ) -> BoxFuture<'a, Result<T, PortError>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        Box::pin(async move {
            let Some(conn) = self.get_or_open(repo, false).await? else {
                return Ok(default);
            };

            spawn_db(conn, f).await
        })
    }

    /// Marks the given pack IDs as retiring with the specified grace timestamp.
    pub async fn retire_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        self.with_repo(repo, move |conn| {
            git::retire_packs(conn, &pack_ids, retiring_at_secs)
        })
        .await
    }

    /// Returns `true` if a compaction schedule row exists and is due at or
    /// before `now_secs`, atomically clearing the schedule row so the caller
    /// runs compaction once.
    pub async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, move |conn| {
            git::take_due_compaction(conn, now_secs)
        })
        .await
    }

    /// Lists packs in `PackState::Retiring` whose `retiring_at <= now_secs`,
    /// eligible for object-storage garbage collection.
    pub async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<Vec<PackMeta>, PortError> {
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            git::expired_retiring_packs(conn, now_secs)
        })
        .await
    }

    /// Permanently removes retired pack metadata rows after their backing
    /// objects have been deleted from object storage.
    pub async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        self.with_repo_opt(repo, 0, move |conn| {
            git::delete_retired_packs(conn, &pack_ids)
        })
        .await
    }

    /// Defers retired-pack cleanup to `next_retiring_at_secs` after a
    /// transient object-store deletion failure.
    pub async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        next_retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        self.with_repo_opt(repo, 0, move |conn| {
            git::defer_retiring_packs(conn, &pack_ids, next_retiring_at_secs)
        })
        .await
    }
}

impl GitMetaReader for SqliteRepoMetaStore {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::list_refs(conn, &repo_did))
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |conn| git::lookup_objects(conn, &oids))
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.with_repo(repo, |conn| git::list_packs(conn))
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        self.with_repo(repo, move |conn| git::get_commit(conn, oid))
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        self.with_repo(repo, move |conn| git::query_commits(conn, &query))
    }
}

impl RepoMetaStore for SqliteRepoMetaStore {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let conn = self.get_or_open(&repo.did, true).await?.unwrap();
            spawn_db(conn, move |conn| schema::create_repo(conn, &repo)).await
        })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        self.with_repo_opt(repo, None, |conn| schema::load_repo_meta(conn))
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| {
            schema::update_repo(conn, &repo_did, patch)
        })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            {
                let mut map = self.conns.write().unwrap();
                map.remove(repo);
            }
            if let Some(path) = self.repo_path(repo) {
                tokio::task::spawn_blocking(move || {
                    for suffix in ["", "-wal", "-shm"] {
                        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
                        if candidate.exists() {
                            let _ = std::fs::remove_file(candidate);
                        }
                    }
                })
                .await
                .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?;
            }

            Ok(())
        })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::commit_push(conn, &repo_did, tx_req))
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| {
            atproto::commit_records(conn, &repo_did, tx_req)
        })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |conn| {
            atproto::record(conn, collection, rkey)
        })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::list_records(conn, &query)
        })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), |conn| atproto::load_all_records(conn))
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), |conn| atproto::collections(conn))
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        self.with_repo_opt(repo, None, |conn| atproto::load_head(conn))
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let path_filter = path_filter.map(str::to_owned);
        self.with_repo_opt(repo, None, move |conn| {
            atproto::export_car(conn, path_filter.as_deref())
        })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| atproto::register_blob(conn, &blob))
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        self.with_repo_opt(repo, None, move |conn| atproto::get_blob_meta(conn, cid))
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let since = since.copied();
        let cursor = cursor.map(str::to_owned);
        self.with_repo(repo, move |conn| {
            atproto::list_blobs(conn, since, cursor.as_deref(), limit)
        })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        self.with_repo(repo, move |conn| {
            atproto::admit_jti(conn, &issuer, &jti, expires_micros)
        })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let repo_did = repo.clone();
        let actor = actor.clone();
        self.with_repo(repo, move |conn| {
            social_m3::social_standing(conn, &repo_did, &actor)
        })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |conn| {
            social_m3::get_social_entry(conn, collection, rkey)
        })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let collection = collection.clone();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            social_m3::list_social_entries(conn, &collection)
        })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        let since = since.copied();
        self.with_repo(repo, move |conn| {
            atproto::list_private_ops(conn, since, limit)
        })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| git::schedule_compaction(conn, delay_secs))
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::outbox_pending(conn, &repo_did, limit)
        })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let rev = *rev;
        self.with_repo(repo, move |conn| atproto::mark_outbox_delivered(conn, rev))
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        self.with_repo(repo, move |conn| social_m3::upsert_lease(conn, lease))
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        self.with_repo(repo, |conn| social_m3::list_leases(conn))
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        self.with_repo(repo, move |conn| {
            social_m3::revoke_expired_leases(conn, now)
        })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| {
            social_m3::get_import_state(conn, repo_did)
        })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| social_m3::put_import_state(conn, &state))
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| social_m3::get_handover(conn, repo_did))
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| social_m3::put_handover(conn, &record))
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        swap_tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| git::apply_compaction(conn, &swap_tx))
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        self.with_repo(repo, |conn| social_m3::storage_usage(conn))
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let oid = *oid;
        self.with_repo(repo, move |conn| {
            social_m3::record_lfs_object(conn, oid, size)
        })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let oid = *oid;
        self.with_repo(repo, move |conn| social_m3::delete_lfs_object(conn, oid))
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::export_git_snapshot(conn, &repo_did))
    }
}
