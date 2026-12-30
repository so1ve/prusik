use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use http::{StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::decode_frame;
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, Clock, CommitGraphPage, CommitGraphQuery, CommitRow,
    CompactionSwapTx, FirehoseFrame, FirehoseHub, GitMetaReader, HandoverRecord, HostedRepo,
    HttpClient, HttpRequest, HttpResponse, ImportState, InviteCodeRecord, KeyReservation,
    ListRecordsQuery, ManualClock, MemberRecord, NotifyRegistration, ObjectStore, OutboxEntry,
    PackLocation, PackMeta, PackState, PortError, PrivateOp, PrivateOpsPage, PushCommitResult,
    PushCommitTx, RecordCidEntry, RecordCommitResult, RecordCommitTx, RecordWrite, RecordWriteKind,
    RefSnapshot, RegistryStore, RepoGitSnapshot, RepoListPage, RepoMetaStore, RepoPatch,
    SeededEntropy, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta,
    StoredRecord, SwapCondition,
};
pub(super) use prusik_testutil::git_fixtures::{
    build_receive_pack_body, build_two_commit_pack, compute_object_oid, make_commit, make_tree,
};
pub(super) use prusik_testutil::{MemObjectStore as MemObjects, MockHttpClient as MockHttp};
use prusik_types::{
    AccountDid, AdmissionPolicy, BlobCid, ObjectFormat, Oid, RecordCid, RecordCollection,
    RecordRkey, RefName, RefTransition, RepoDid, RepoRole, ServiceDid, Sha256Digest, StorageUsage,
    Tid, UnixSeconds, Visibility,
};
use serde_json::{Value, json};
use url::Url;

use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotPorts, KnotService};

// ---------------------------------------------------------------------------
// Extension helpers over shared prusik-testutil::MockHttpClient
// ---------------------------------------------------------------------------

pub(super) trait MockHttpExt {
    fn set_custom<F>(&self, handler: F)
    where
        F: Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync + 'static;

    fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer);

    fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds_endpoint: &str,
        knot_endpoint: Option<&str>,
    );
}

impl MockHttpExt for MockHttp {
    fn set_custom<F>(&self, handler: F)
    where
        F: Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync + 'static,
    {
        self.set_handler(handler);
    }

    fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
    }

    fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds_endpoint: &str,
        knot_endpoint: Option<&str>,
    ) {
        self.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some(pds_endpoint),
            knot_endpoint,
        );
    }
}

// ---------------------------------------------------------------------------
// In-memory RegistryStore, RepoMetaStore, and FirehoseHub test doubles
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct MemRegistry {
    pub(super) repos: Mutex<BTreeMap<RepoDid, HostedRepo>>,
    pub(super) deleted: Mutex<HashSet<RepoDid>>,
    pub(super) jtis: Mutex<HashMap<(AccountDid, String), u64>>,
    pub(super) invites: Mutex<BTreeMap<String, InviteCodeRecord>>,
    pub(super) members: Mutex<BTreeMap<AccountDid, MemberRecord>>,
    pub(super) blocked: Mutex<BTreeMap<AccountDid, BlockRecord>>,
    pub(super) reservations: Mutex<BTreeMap<RepoDid, KeyReservation>>,
    pub(super) notify_targets: Mutex<Vec<NotifyRegistration>>,
    pub(super) repo_bytes: Mutex<BTreeMap<RepoDid, u64>>,
    pub(super) lease_version: Mutex<Option<u64>>,
    pub(super) is_blocked_calls: AtomicUsize,
    pub(super) fail_is_blocked_from_call: Mutex<Option<usize>>,
    pub(super) fail_is_member: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
}

impl MemRegistry {
    fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    fn now_micros(&self) -> Option<u64> {
        self.clock.as_ref().map(|c| c.now_unix_micros())
    }
}

impl RegistryStore for MemRegistry {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let repo = self.repos.lock().unwrap().get(did).cloned();
        Box::pin(async move { Ok(repo) })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        // Priority matches SQLite (`storage/registry.rs`):
        // 0 = exact rkey, 1 = case-insensitive rkey, 2 = exact name.
        let repo = self
            .repos
            .lock()
            .unwrap()
            .values()
            .filter(|r| &r.owner == owner)
            .filter_map(|r| {
                let rank = if r.rkey.as_str() == name_or_rkey {
                    0u8
                } else if r.rkey.as_str().eq_ignore_ascii_case(name_or_rkey) {
                    1u8
                } else if r.name.as_str() == name_or_rkey {
                    2u8
                } else {
                    return None;
                };
                Some((rank, r))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, r)| r.clone());
        Box::pin(async move { Ok(repo) })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        let limit_usize = limit.max(1) as usize;
        let mut repos: Vec<HostedRepo> = self
            .repos
            .lock()
            .unwrap()
            .values()
            .filter(|r| cursor.is_none_or(|c| r.did.as_str() > c))
            .take(limit_usize + 1)
            .cloned()
            .collect();
        let has_more = repos.len() > limit_usize;
        if has_more {
            repos.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            repos.last().map(|r| r.did.as_str().to_owned())
        } else {
            None
        };
        Box::pin(async move { Ok(RepoListPage { repos, next_cursor }) })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        let deleted = self.deleted.lock().unwrap();
        if deleted.contains(&repo.did) {
            return Box::pin(async move {
                Err(PortError::AlreadyExists(format!(
                    "repository DID {} was deleted and cannot be reused",
                    repo.did
                )))
            });
        }
        drop(deleted);

        let mut map = self.repos.lock().unwrap();
        let res = if map.contains_key(&repo.did) {
            Err(PortError::AlreadyExists(repo.did.to_string()))
        } else if map
            .values()
            .any(|existing| existing.owner == repo.owner && existing.rkey == repo.rkey)
        {
            Err(PortError::AlreadyExists(format!(
                "repository ({}, {}) already exists",
                repo.owner, repo.rkey
            )))
        } else {
            map.insert(repo.did.clone(), repo);
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get(did).cloned() {
            None => Err(PortError::NotFound(did.to_string())),
            Some(mut updated) => {
                updated.apply_patch(patch);
                let collides = map.values().any(|other| {
                    other.did != updated.did
                        && other.owner == updated.owner
                        && other.rkey == updated.rkey
                });
                if collides {
                    Err(PortError::AlreadyExists(format!(
                        "repository ({}, {}) already exists",
                        updated.owner, updated.rkey
                    )))
                } else {
                    map.insert(did.clone(), updated.clone());
                    Ok(updated)
                }
            }
        };
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        if self.repos.lock().unwrap().remove(did).is_some() {
            self.deleted.lock().unwrap().insert(did.clone());
        }
        self.repo_bytes.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let flag = self.deleted.lock().unwrap().contains(did);
        Box::pin(async move { Ok(flag) })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut jtis = self.jtis.lock().unwrap();
        if let Some(now) = self.now_micros() {
            jtis.retain(|_, exp| *exp > now);
        }
        let key = (issuer.clone(), jti.to_owned());
        let admitted = if let std::collections::hash_map::Entry::Vacant(e) = jtis.entry(key) {
            e.insert(expires_micros);
            true
        } else {
            false
        };
        Box::pin(async move { Ok(admitted) })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.invites
            .lock()
            .unwrap()
            .insert(record.code.clone(), record);
        Box::pin(async { Ok(()) })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        let mut invites = self.invites.lock().unwrap();
        let res = match invites.get_mut(code) {
            None => Err(PortError::NotFound("invite not found".into())),
            Some(rec) => {
                let expired = rec.expires_at.is_some_and(|e| e <= now);
                if rec.revoked || expired || rec.uses >= rec.max_uses {
                    Err(PortError::InvalidInput("invite invalid".into()))
                } else {
                    rec.uses += 1;
                    let out = rec.clone();
                    let mut members = self.members.lock().unwrap();
                    members
                        .entry(redeemed_by.clone())
                        .or_insert_with(|| MemberRecord {
                            did: redeemed_by.clone(),
                            invited_by: Some(out.created_by.clone()),
                            created_at: now,
                        });
                    Ok(out)
                }
            }
        };
        Box::pin(async move { res })
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        let out = self.invites.lock().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(out) })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.members
            .lock()
            .unwrap()
            .entry(member.did.clone())
            .or_insert(member);
        Box::pin(async { Ok(()) })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.members.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        if self.fail_is_member.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "registry is_member temporarily unavailable".into(),
                ))
            });
        }
        let flag = self.members.lock().unwrap().contains_key(did);
        Box::pin(async move { Ok(flag) })
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        let out = self.members.lock().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(out) })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.blocked
            .lock()
            .unwrap()
            .insert(record.did.clone(), record);
        Box::pin(async { Ok(()) })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.blocked.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let call = self.is_blocked_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(threshold) = *self.fail_is_blocked_from_call.lock().unwrap()
            && call >= threshold
        {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "registry is_blocked temporarily unavailable".into(),
                ))
            });
        }
        let flag = self.blocked.lock().unwrap().contains_key(did);
        Box::pin(async move { Ok(flag) })
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        let out = self.blocked.lock().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(out) })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        let res = if let Some(existing) = map.get(&reservation.repo_did)
            && existing.owner != reservation.owner
            && existing.expires_at > now
        {
            Err(PortError::AlreadyExists("reserved by another owner".into()))
        } else {
            map.insert(reservation.repo_did.clone(), reservation);
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        let matches = map
            .get(repo_did)
            .is_some_and(|r| &r.owner == owner && r.expires_at > now);
        let out = if matches { map.remove(repo_did) } else { None };
        Box::pin(async move { Ok(out) })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let out = self
            .reservations
            .lock()
            .unwrap()
            .get(repo_did)
            .filter(|r| r.expires_at > now)
            .cloned();
        Box::pin(async move { Ok(out) })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut targets = self.notify_targets.lock().unwrap();
        if let Some(existing) = targets
            .iter_mut()
            .find(|t| t.service == registration.service && t.endpoint == registration.endpoint)
        {
            if existing.token_hash == registration.token_hash {
                return Box::pin(async { Ok(false) });
            }
            *existing = registration;
            return Box::pin(async { Ok(true) });
        }
        targets.push(registration);
        Box::pin(async { Ok(true) })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        let out = self
            .notify_targets
            .lock()
            .unwrap()
            .iter()
            .filter(|t| service.is_none_or(|s| &t.service == s))
            .cloned()
            .collect();
        Box::pin(async move { Ok(out) })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let repos = self.repos.lock().unwrap();
        let bytes = self.repo_bytes.lock().unwrap();
        let total = repos
            .values()
            .filter(|r| &r.owner == owner)
            .fold(0u64, |acc, r| {
                acc.saturating_add(bytes.get(&r.did).copied().unwrap_or(0))
            });
        Box::pin(async move { Ok(total) })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.repo_bytes
            .lock()
            .unwrap()
            .insert(repo.clone(), total_bytes);
        Box::pin(async { Ok(()) })
    }

    fn current_lease_version<'a>(
        &'a self,
        min_floor: u64,
        initial_floor: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut guard = self.lease_version.lock().unwrap();
        let out = match *guard {
            None => {
                let init = initial_floor.max(min_floor).max(1);
                *guard = Some(init);
                init
            }
            Some(current) if current < min_floor => {
                *guard = Some(min_floor);
                min_floor
            }
            Some(current) => current,
        };
        Box::pin(async move { Ok(out) })
    }

    fn advance_lease_version<'a>(
        &'a self,
        min_version: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut guard = self.lease_version.lock().unwrap();
        let current = guard.unwrap_or(0);
        let next = current.saturating_add(1).max(min_version).max(1);
        *guard = Some(next);
        Box::pin(async move { Ok(next) })
    }
}

pub(super) type StoredVersionChain = Vec<(prusik_ports::RecordVersionEntry, Option<Bytes>)>;

pub(super) struct RepoState {
    pub(super) hosted: HostedRepo,
    pub(super) refs: BTreeMap<RefName, Oid>,
    pub(super) packs: Vec<PackMeta>,
    pub(super) objects: HashMap<Oid, PackLocation>,
    pub(super) commits: HashMap<Oid, CommitRow>,
    pub(super) records: BTreeMap<(RecordCollection, RecordRkey), StoredRecord>,
    pub(super) record_versions: BTreeMap<(RecordCollection, RecordRkey), StoredVersionChain>,
    pub(super) social: BTreeMap<(RecordCollection, RecordRkey), SocialIndexEntry>,
    pub(super) head: Option<SignedAtCommit>,
    pub(super) blobs: BTreeMap<BlobCid, StoredBlobMeta>,
    pub(super) lfs_objects: BTreeMap<Sha256Digest, u64>,
    pub(super) outbox: Vec<OutboxEntry>,
    pub(super) jtis: HashMap<(AccountDid, String), u64>,
    pub(super) leases: BTreeMap<ServiceDid, SpaceLease>,
    pub(super) lease_counter: u64,
    pub(super) import_state: Option<ImportState>,
    pub(super) handover: Option<HandoverRecord>,
    pub(super) compaction_scheduled: u32,
}

#[derive(Default)]
pub(super) struct MemMeta {
    pub(super) repos: Mutex<HashMap<RepoDid, RepoState>>,
    pub(super) all_records_calls: AtomicUsize,
    pub(super) list_record_cids_calls: AtomicUsize,
    pub(super) list_packs_calls: AtomicUsize,
    pub(super) list_pack_headers_calls: AtomicUsize,
    pub(super) fail_delete_repo: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
}

impl MemMeta {
    fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    fn now_micros(&self) -> Option<u64> {
        self.clock.as_ref().map(|c| c.now_unix_micros())
    }

    /// Validates all swap preconditions across a batch without mutating
    /// `state`, so failed transactions leave zero partial state.
    fn validate_writes(state: &RepoState, writes: &[RecordWrite]) -> Result<(), PortError> {
        let mut simulated: HashMap<(RecordCollection, RecordRkey), Option<RecordCid>> =
            HashMap::new();
        for w in writes {
            let key = (w.collection.clone(), w.rkey.clone());
            let current = match simulated.get(&key) {
                Some(v) => *v,
                None => state.records.get(&key).map(|r| r.cid),
            };
            match w.swap {
                SwapCondition::Any => {}
                SwapCondition::MustNotExist => {
                    if let Some(cur_cid) = current {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur_cid,
                            message: "record already exists".into(),
                        });
                    }
                }
                SwapCondition::Matches(expected) => match current {
                    Some(cur_cid) if cur_cid == expected => {}
                    Some(cur_cid) => {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur_cid,
                            message: "swapRecord CID mismatch".into(),
                        });
                    }
                    None => {
                        return Err(PortError::NotFound("record missing for swap".into()));
                    }
                },
            }
            match w.kind {
                RecordWriteKind::Put { cid, .. } => {
                    simulated.insert(key, Some(cid));
                }
                RecordWriteKind::Delete => {
                    simulated.insert(key, None);
                }
            }
        }
        Ok(())
    }

    fn apply_validated_writes(state: &mut RepoState, writes: Vec<RecordWrite>) {
        for w in writes {
            let key = (w.collection.clone(), w.rkey.clone());
            let (version_cid, version_body) = match w.kind {
                RecordWriteKind::Put { cid, body } => {
                    state.records.insert(
                        key.clone(),
                        StoredRecord {
                            collection: w.collection.clone(),
                            rkey: w.rkey.clone(),
                            cid,
                            body: body.clone(),
                        },
                    );
                    (Some(cid), Some(body))
                }
                RecordWriteKind::Delete => {
                    state.records.remove(&key);
                    (None, None)
                }
            };
            if let Some(version) = w.version {
                state.record_versions.entry(key.clone()).or_default().push((
                    prusik_ports::RecordVersionEntry {
                        cid: version_cid,
                        change_id: version.change_id,
                        editor: version.editor,
                        created_at: version.created_at,
                    },
                    version_body,
                ));
            }
            if let Some(meta) = w.social {
                state.social.insert(
                    key,
                    SocialIndexEntry {
                        collection: w.collection,
                        rkey: w.rkey,
                        author: meta.author,
                        parent: meta.parent,
                        erased: meta.erased,
                    },
                );
            }
        }
    }
}

impl GitMetaReader for MemMeta {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| RefSnapshot {
                default_branch: s.hosted.default_branch.clone(),
                refs: s.refs.clone(),
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| oids.iter().map(|oid| s.objects.get(oid).cloned()).collect())
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.list_packs_calls.fetch_add(1, Ordering::SeqCst);
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.packs.clone())
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.list_pack_headers_calls.fetch_add(1, Ordering::SeqCst);
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.packs
                    .iter()
                    .map(|p| PackMeta {
                        inline_bytes: None,
                        ..p.clone()
                    })
                    .collect()
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.commits.get(&oid).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        let res = (|| {
            let guard = self.repos.lock().unwrap();
            let Some(state) = guard.get(repo) else {
                return Ok(CommitGraphPage::default());
            };
            let Some(tip) = query.tip else {
                return Ok(CommitGraphPage::default());
            };
            crate::compute::walk_commit_graph_from_tip(tip, query.cursor, query.limit, |oid| {
                Ok(state.commits.get(&oid).cloned())
            })
        })();
        Box::pin(async move { res })
    }
}

impl RepoMetaStore for MemMeta {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.repos.lock().unwrap();
        let did = repo.did.clone();
        map.insert(
            did,
            RepoState {
                hosted: repo,
                refs: BTreeMap::new(),
                packs: Vec::new(),
                objects: HashMap::new(),
                commits: HashMap::new(),
                records: BTreeMap::new(),
                record_versions: BTreeMap::new(),
                social: BTreeMap::new(),
                head: None,
                blobs: BTreeMap::new(),
                lfs_objects: BTreeMap::new(),
                outbox: Vec::new(),
                jtis: HashMap::new(),
                leases: BTreeMap::new(),
                lease_counter: 0,
                import_state: None,
                handover: None,
                compaction_scheduled: 0,
            },
        );
        Box::pin(async { Ok(()) })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.hosted.clone());
        Box::pin(async move { Ok(out) })
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(state) => {
                state.hosted.apply_patch(patch);
                Ok(state.hosted.clone())
            }
        };
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        if self.fail_delete_repo.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "injected meta delete_repo failure".into(),
                ))
            });
        }
        self.repos.lock().unwrap().remove(repo);
        Box::pin(async { Ok(()) })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = (|| {
            let state = map
                .get_mut(repo)
                .ok_or_else(|| PortError::NotFound(repo.to_string()))?;

            // Validate ALL ref CAS transitions and record swaps BEFORE mutating
            // any field on `state`.
            let mut simulated_refs = state.refs.clone();
            for upd in &tx.ref_updates {
                let current = simulated_refs.get(&upd.name).copied();
                match upd.transition {
                    RefTransition::Create { new } => {
                        if current.is_some() {
                            return Err(PortError::CasConflict(format!(
                                "ref {} already exists",
                                upd.name
                            )));
                        }
                        simulated_refs.insert(upd.name.clone(), new);
                    }
                    RefTransition::Advance { old, new } => {
                        if current != Some(old) {
                            return Err(PortError::CasConflict(format!(
                                "ref {} CAS mismatch",
                                upd.name
                            )));
                        }
                        simulated_refs.insert(upd.name.clone(), new);
                    }
                    RefTransition::Delete { old } => {
                        if current != Some(old) {
                            return Err(PortError::CasConflict(format!(
                                "ref {} CAS mismatch",
                                upd.name
                            )));
                        }
                        simulated_refs.remove(&upd.name);
                    }
                }
            }
            Self::validate_writes(state, &tx.record_writes)?;

            // All checks passed: commit mutations atomically.
            state.refs = simulated_refs;
            if let Some(branch) = tx.new_default_branch {
                state.hosted.default_branch = branch;
            }
            if let Some(pack) = tx.pack {
                if let Some(existing) = state.packs.iter_mut().find(|p| p.pack_id == pack.pack_id) {
                    *existing = pack;
                } else {
                    state.packs.push(pack);
                }
            }
            for loc in tx.objects {
                state.objects.entry(loc.oid).or_insert(loc);
            }
            for row in tx.commits {
                state.commits.entry(row.oid).or_insert(row);
            }
            Self::apply_validated_writes(state, tx.record_writes);
            let commit_head = if let Some(at_commit) = tx.at_commit {
                let h = at_commit.head.clone();
                state.head = Some(at_commit);
                Some(h)
            } else {
                None
            };
            if let Some(entry) = tx.outbox {
                state.outbox.push(entry);
            }
            Ok(PushCommitResult {
                refs: RefSnapshot {
                    default_branch: state.hosted.default_branch.clone(),
                    refs: state.refs.clone(),
                },
                commit_head,
            })
        })();
        Box::pin(async move { res })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = (|| {
            let state = map
                .get_mut(repo)
                .ok_or_else(|| PortError::NotFound(repo.to_string()))?;
            Self::validate_writes(state, &tx.writes)?;
            Self::apply_validated_writes(state, tx.writes);
            let head = tx.at_commit.head.clone();
            state.head = Some(tx.at_commit);
            if let Some(entry) = tx.outbox {
                state.outbox.push(entry);
            }
            Ok(RecordCommitResult { head })
        })();
        Box::pin(async move { res })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.records.get(&(collection.clone(), rkey.clone())).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        // Matches SQLite (`storage/repo/atproto.rs`) & RepoDO:
        // - `reverse = false` (default): DESC by rkey, cursor filters `rkey <
        //   cursor`
        // - `reverse = true`:            ASC  by rkey, cursor filters `rkey >
        //   cursor`
        let mut out: Vec<StoredRecord> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.records
                    .values()
                    .filter(|r| r.collection == query.collection)
                    .filter(|r| {
                        query.cursor.as_deref().is_none_or(|cursor| {
                            if query.reverse {
                                r.rkey.as_str() > cursor
                            } else {
                                r.rkey.as_str() < cursor
                            }
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if !query.reverse {
            out.reverse();
        }
        out.truncate(query.limit as usize);
        Box::pin(async move { Ok(out) })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.all_records_calls.fetch_add(1, Ordering::SeqCst);
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.records.values().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_record_cids<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCidEntry>, PortError>> {
        self.list_record_cids_calls.fetch_add(1, Ordering::SeqCst);
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.records
                    .values()
                    .map(|rec| RecordCidEntry {
                        collection: rec.collection.clone(),
                        rkey: rec.rkey.clone(),
                        cid: rec.cid,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_record_versions<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: prusik_ports::ListRecordVersionsQuery,
    ) -> BoxFuture<'a, Result<prusik_ports::RecordVersionsPage, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| {
                s.record_versions
                    .get(&(query.collection.clone(), query.rkey.clone()))
            })
            .map(|list| {
                let total = list.len();
                let limit = query.limit as usize;
                let end = query.offset.saturating_add(limit).min(total);
                let versions = if query.offset >= total || limit == 0 {
                    Vec::new()
                } else {
                    (query.offset..end)
                        .map(|i| {
                            let idx = if query.newest_first { total - 1 - i } else { i };
                            list[idx].0.clone()
                        })
                        .collect()
                };
                prusik_ports::RecordVersionsPage { total, versions }
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn historical_record_blocks<'a>(
        &'a self,
        repo: &'a RepoDid,
        cids: &'a [RecordCid],
    ) -> BoxFuture<'a, Result<Vec<prusik_ports::HistoricalRecordBlock>, PortError>> {
        use std::collections::HashSet;

        let wanted: HashSet<RecordCid> = cids.iter().copied().collect();
        let mut seen: HashSet<RecordCid> = HashSet::new();
        let mut out = Vec::new();
        if let Some(state) = self.repos.lock().unwrap().get(repo) {
            for list in state.record_versions.values() {
                for (entry, body) in list {
                    if let (Some(cid), Some(body)) = (entry.cid, body.as_ref())
                        && wanted.contains(&cid)
                        && seen.insert(cid)
                    {
                        out.push(prusik_ports::HistoricalRecordBlock {
                            cid,
                            body: body.clone(),
                        });
                    }
                }
            }
        }
        Box::pin(async move { Ok(out) })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        let cols: Vec<RecordCollection> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let set: std::collections::BTreeSet<RecordCollection> =
                    s.records.keys().map(|(c, _)| c.clone()).collect();
                set.into_iter().collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(cols) })
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.head.clone());
        Box::pin(async move { Ok(out) })
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let res = (|| {
            let guard = self.repos.lock().unwrap();
            let Some(state) = guard.get(repo) else {
                return Ok(None);
            };
            let Some(head) = &state.head else {
                return Ok(None);
            };
            let records: Vec<StoredRecord> = state.records.values().cloned().collect();
            let car = prusik_atrepo::export_repo_car(
                head.head.cid.cid(),
                &head.commit_bytes,
                &records,
                path_filter,
            )
            .map_err(|e| PortError::Internal(e.to_string()))?;
            Ok(Some(Bytes::from(car)))
        })();
        Box::pin(async move { res })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.blobs.insert(blob.cid, blob);
        }
        Box::pin(async { Ok(()) })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.blobs.get(&cid).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let limit_usize = limit.max(1) as usize;
        let mut entries: Vec<(String, BlobCid)> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.blobs
                    .values()
                    .filter(|b| {
                        since.is_none_or(|rev| b.rev.is_some_and(|r| r > *rev))
                            && cursor.is_none_or(|c| b.cid.to_string().as_str() > c)
                    })
                    .map(|b| (b.cid.to_string(), b.cid))
                    .collect()
            })
            .unwrap_or_default();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let has_more = entries.len() > limit_usize;
        if has_more {
            entries.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            entries.last().map(|(s, _)| s.clone())
        } else {
            None
        };
        let cids = entries.into_iter().map(|(_, cid)| cid).collect();
        Box::pin(async move { Ok(BlobListPage { cids, next_cursor }) })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                if let Some(now) = self.now_micros() {
                    s.jtis.retain(|_, exp| *exp > now);
                }
                let key = (issuer.clone(), jti.to_owned());
                if let std::collections::hash_map::Entry::Vacant(e) = s.jtis.entry(key) {
                    e.insert(expires_micros);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        };
        Box::pin(async move { res })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let standing = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let role = if actor == &s.hosted.owner {
                    RepoRole::Owner
                } else {
                    let col = prusik_social::collaborator_collection();
                    let is_collab = RecordRkey::new(actor.as_str())
                        .ok()
                        .is_some_and(|rk| s.records.contains_key(&(col, rk)));
                    if is_collab {
                        RepoRole::Collaborator
                    } else {
                        RepoRole::Stranger
                    }
                };
                SocialStanding {
                    role,
                    blocked: false,
                    contribution_policy: s.hosted.contribution_policy,
                }
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(standing) })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.social.get(&(collection.clone(), rkey.clone())).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.social
                    .values()
                    .filter(|e| &e.collection == collection)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        let mut ops: Vec<PrivateOp> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.outbox
                    .iter()
                    .filter(|e| {
                        e.visibility == Visibility::Private
                            && since.is_none_or(|cursor| e.rev > *cursor)
                    })
                    .map(|e| PrivateOp {
                        rev: e.rev,
                        frame: e.frame.clone(),
                        created_at_secs: e.next_retry_at_secs,
                    })
                    .collect()
            })
            .unwrap_or_default();
        ops.sort_by_key(|op| op.rev);
        let has_more = ops.len() > limit as usize;
        ops.truncate(limit as usize);
        let next_cursor = if has_more {
            ops.last().map(|o| o.rev)
        } else {
            None
        };
        Box::pin(async move { Ok(PrivateOpsPage { ops, next_cursor }) })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        _delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.compaction_scheduled += 1;
        }
        Box::pin(async { Ok(()) })
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.outbox
                    .iter()
                    .filter(|e| !e.delivered && e.visibility == Visibility::Public)
                    .take(limit as usize)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            for e in &mut s.outbox {
                if &e.rev == rev {
                    e.delivered = true;
                }
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                let max_row_version = s
                    .leases
                    .values()
                    .map(|l| l.lease_version)
                    .max()
                    .unwrap_or(0);
                let base_version = s.lease_counter.max(max_row_version);
                let next_version = if lease.lease_version > base_version {
                    lease.lease_version
                } else {
                    base_version.saturating_add(1)
                };
                s.lease_counter = next_version;
                let updated = SpaceLease {
                    lease_version: next_version,
                    ..lease
                };
                s.leases.insert(updated.indexer.clone(), updated.clone());
                Ok(updated)
            }
        };
        Box::pin(async move { res })
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.leases.values().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut revoked = 0u64;
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            let before = s.leases.len();
            s.leases.retain(|_, l| l.expires_at > now);
            revoked = (before - s.leases.len()) as u64;
            if revoked > 0 {
                s.lease_counter = s.lease_counter.saturating_add(1);
            }
        }
        Box::pin(async move { Ok(revoked) })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.import_state.clone());
        Box::pin(async move { Ok(out) })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.import_state = Some(state);
        }
        Box::pin(async { Ok(()) })
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.handover.clone());
        Box::pin(async move { Ok(out) })
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.handover = Some(record);
        }
        Box::pin(async { Ok(()) })
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                // 1. Upsert the new consolidated pack.
                let new_pack_id = tx.new_pack.pack_id.clone();
                if let Some(existing) = s.packs.iter_mut().find(|p| p.pack_id == new_pack_id) {
                    *existing = tx.new_pack;
                } else {
                    s.packs.push(tx.new_pack);
                }

                // 2. Re-point surviving objects to the new pack.
                for loc in tx.new_objects {
                    s.objects.insert(loc.oid, loc);
                }

                // 3. Remove ONLY objects still pointing at retired packs and
                //    mark those packs retiring (preserving objects from any
                //    unretired concurrent packs).
                for retire_id in &tx.retire_pack_ids {
                    if retire_id == &new_pack_id {
                        continue;
                    }
                    s.objects.retain(|_, loc| loc.pack_id != *retire_id);
                    for p in &mut s.packs {
                        if p.pack_id == *retire_id {
                            p.state = PackState::Retiring {
                                retiring_at_secs: tx.retiring_at.get(),
                            };
                        }
                    }
                }

                // 4. Prune unreachable commits and clear pending schedule.
                s.commits.retain(|oid, _| s.objects.contains_key(oid));
                s.compaction_scheduled = 0;
                Ok(())
            }
        };
        Box::pin(async move { res })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| StorageUsage {
                pack_bytes: s
                    .packs
                    .iter()
                    .filter(|p| p.state == PackState::Active)
                    .fold(0u64, |acc, p| acc.saturating_add(p.byte_size)),
                lfs_bytes: s
                    .lfs_objects
                    .values()
                    .fold(0u64, |acc, &sz| acc.saturating_add(sz)),
                blob_bytes: s
                    .blobs
                    .values()
                    .fold(0u64, |acc, b| acc.saturating_add(b.size)),
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.lfs_objects.insert(*oid, size);
        }
        Box::pin(async { Ok(()) })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.lfs_objects.remove(oid);
        }
        Box::pin(async { Ok(()) })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| RepoGitSnapshot {
                object_format: s.hosted.object_format,
                default_branch: Some(s.hosted.default_branch.clone()),
                refs: s.refs.clone(),
                packs: s.packs.clone(),
                objects: s.objects.values().cloned().collect(),
                commits: s.commits.values().cloned().collect(),
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }
}

pub(super) struct MemFirehose {
    pub(super) seq: AtomicI64,
    pub(super) frames: Mutex<Vec<FirehoseFrame>>,
    pub(super) seen: Mutex<HashMap<(RepoDid, Tid), i64>>,
    pub(super) oldest_override: Mutex<Option<i64>>,
    pub(super) fail_delivery: AtomicBool,
}

impl Default for MemFirehose {
    fn default() -> Self {
        Self {
            seq: AtomicI64::new(0),
            frames: Mutex::new(Vec::new()),
            seen: Mutex::new(HashMap::new()),
            oldest_override: Mutex::new(None),
            fail_delivery: AtomicBool::new(false),
        }
    }
}

impl MemFirehose {
    pub(super) fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    pub(super) fn event_types(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| decode_frame(&f.bytes).ok().and_then(|d| d.event_type))
            .collect()
    }
}

impl FirehoseHub for MemFirehose {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        if self.fail_delivery.load(Ordering::SeqCst) {
            return Box::pin(async { Err(PortError::Unavailable("transient hub outage".into())) });
        }
        let mut seen = self.seen.lock().unwrap();
        let seq = if let Some(&existing) = seen.get(&(repo.clone(), *rev)) {
            existing
        } else {
            let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
            seen.insert((repo.clone(), *rev), next);
            // Store raw unstamped frame bytes verbatim (matching
            // SqliteFirehoseHub) so `subscribe_replay_frames` is tested for
            // stamping `seq` on replay.
            self.frames.lock().unwrap().push(FirehoseFrame {
                seq: next,
                repo_did: repo.clone(),
                rev: *rev,
                bytes: frame,
            });
            next
        };
        Box::pin(async move { Ok(seq) })
    }

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        let s = self.seq.load(Ordering::SeqCst);
        Box::pin(async move { Ok(s) })
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        let out = self
            .oldest_override
            .lock()
            .unwrap()
            .or_else(|| self.frames.lock().unwrap().first().map(|f| f.seq));
        Box::pin(async move { Ok(out) })
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        let out: Vec<FirehoseFrame> = self
            .frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect();
        Box::pin(async move { Ok(out) })
    }
}

pub(super) fn body_bytes(resp: &CoreResponse) -> &[u8] {
    resp.body
        .as_bytes()
        .expect("expected buffered CoreBody::Bytes response")
}

pub(super) async fn resolve_body(body: &CoreBody, objects: &dyn ObjectStore) -> Bytes {
    match body {
        CoreBody::Bytes(bytes) => bytes.clone(),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => match (*offset, *length) {
            (Some(start), Some(len)) => objects
                .get_range(key, start..start.saturating_add(len))
                .await
                .unwrap(),
            (None, None) => objects.get(key).await.unwrap().unwrap(),
            (Some(start), None) => {
                let meta = objects.head(key).await.unwrap().unwrap();
                objects.get_range(key, start..meta.size).await.unwrap()
            }
            (None, Some(len)) => objects.get_range(key, 0..len).await.unwrap(),
        },
    }
}

pub(super) struct Harness {
    pub(super) service: KnotService,
    pub(super) objects: Arc<MemObjects>,
    pub(super) firehose: Arc<MemFirehose>,
    pub(super) meta: Arc<MemMeta>,
    pub(super) registry: Arc<MemRegistry>,
    pub(super) http: Arc<MockHttp>,
    pub(super) clock: Arc<ManualClock>,
    pub(super) knot_signer: Arc<K256Signer>,
    pub(super) alice: AccountDid,
    pub(super) alice_signer: K256Signer,
    pub(super) bob: AccountDid,
    pub(super) bob_signer: K256Signer,
    pub(super) now_secs: i64,
}

impl Harness {
    pub(super) fn new() -> Self {
        Self::with_config(|_| {})
    }

    pub(super) fn with_config(configure: impl FnOnce(&mut KnotConfig)) -> Self {
        let alice = AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap();
        let alice_signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap();
        let bob_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[99u8; 32]).unwrap());

        let http = Arc::new(MockHttp::new());
        http.register_actor(alice.as_str(), "alice.example.com", &alice_signer);
        http.register_actor(bob.as_str(), "bob.example.com", &bob_signer);

        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let entropy = Arc::new(SeededEntropy::new(7));
        let objects = Arc::new(MemObjects::new());
        let meta = Arc::new(MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let firehose = Arc::new(MemFirehose::default());

        let mut config = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        config.plc_url = "local".to_owned();
        config.default_object_format = ObjectFormat::Sha1;
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];
        config.contact_email = Some("ops@example.com".to_owned());
        configure(&mut config);

        let service = KnotService::new(
            config,
            KnotPorts {
                objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
                http: Arc::clone(&http) as Arc<dyn HttpClient>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
                entropy,
                signer: Arc::clone(&knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();

        Self {
            service,
            objects,
            firehose,
            meta,
            registry,
            http,
            clock,
            knot_signer,
            alice,
            alice_signer,
            bob,
            bob_signer,
            now_secs,
        }
    }

    pub(super) async fn resolve_body(&self, body: &CoreBody) -> Bytes {
        resolve_body(body, self.objects.as_ref()).await
    }

    pub(super) fn jwt(
        &self,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        let now = self.clock.now_unix_seconds();
        mint_service_jwt(signer, iss.as_str(), aud, lxm, jti, now, now + 120)
            .unwrap()
            .to_string()
    }

    pub(super) async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        let token = self.jwt(
            &self.alice_signer,
            &self.alice,
            self.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            jti,
        );
        let body = serde_json::to_vec(&json!({
            "name": name,
            "description": "test repo",
            "private": private,
        }))
        .unwrap();
        let req = CoreRequest::post("/xrpc/org.tangled.repo.createRepo", body)
            .with_header(header::AUTHORIZATION, &format!("Bearer {token}"));
        let resp = self.service.handle_http(req).await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
        assert_eq!(
            resp.header_str(&header::CACHE_CONTROL),
            Some("no-store"),
            "authenticated responses must set Cache-Control: no-store"
        );
        let val: Value = serde_json::from_slice(body_bytes(&resp)).unwrap();
        val["did"].as_str().unwrap().to_owned()
    }
}

pub(super) fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}
