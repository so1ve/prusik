use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::executor::block_on;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::{Ipld, decode as decode_cbor, decode_car, decode_frame};
use prusik_git::{compute_object_oid, write_flush, write_pack_from_objects, write_str};
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, ByteStream, CommitGraphPage, CommitGraphQuery,
    CommitHead, CommitRow, CompactionRequest, CompactionSummary, CompactionSwapTx, ComputeOffload,
    FirehoseFrame, FirehoseHub, HandoverRecord, HeavyIngestRequest, HeavyReadRequest, HostedRepo,
    HttpClient, HttpRequest, HttpResponse, ImportState, InviteCodeRecord, KeyReservation, ListPage,
    ListRecordsQuery, ManualClock, MemberRecord, NotifyRegistration, ObjectMeta, ObjectStore,
    OffloadedReceivePackResult, OutboxEntry, PackLocation, PackMeta, PackState, PortError,
    PreparedPackSummary, PrivateOp, PrivateOpsPage, PushCommitResult, PushCommitTx, PutOptions,
    ReceivePackCapsDto, RecordCommitResult, RecordCommitTx, RecordWrite, RecordWriteKind,
    RefSnapshot, RegistryStore, RejectedRefCommand, RepoGitSnapshot, RepoListPage, RepoMetaStore,
    RepoPatch, SeededEntropy, SignedAtCommit, Signer, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BlobCid, ContributionPolicy, HandoverPhase, ObjectFormat,
    ObjectKind, Oid, RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, RepoRole,
    ServiceDid, StorageQuota, StorageUsage, Tid, UnixSeconds, Visibility,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{CoreRequest, FirehoseReplayOutcome, KnotConfig, KnotService, parse_firehose_cursor};

// ---------------------------------------------------------------------------
// Minimal in-memory test fakes for all prusik-ports traits
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemObjects(Mutex<BTreeMap<String, Bytes>>);

impl ObjectStore for MemObjects {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        let meta = self.0.lock().unwrap().get(key).map(|b| ObjectMeta {
            key: key.to_owned(),
            size: b.len() as u64,
            etag: None,
            content_type: None,
            last_modified_secs: Some(1_780_000_000),
        });
        Box::pin(async move { Ok(meta) })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let data = self.0.lock().unwrap().get(key).cloned();
        Box::pin(async move { Ok(data) })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        let res = self
            .0
            .lock()
            .unwrap()
            .get(key)
            .map(|b| b.slice(range.start as usize..range.end as usize))
            .ok_or_else(|| PortError::NotFound(key.to_owned()));
        Box::pin(async move { res })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.0.lock().unwrap();
        let res = if opts.if_not_exists && map.contains_key(key) {
            Err(PortError::AlreadyExists(key.to_owned()))
        } else {
            map.insert(key.to_owned(), body);
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.0.lock().unwrap();
        for k in keys {
            map.remove(k);
        }
        Box::pin(async { Ok(()) })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        _cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        let objects: Vec<ObjectMeta> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .take(limit as usize)
            .map(|(k, v)| ObjectMeta {
                key: k.clone(),
                size: v.len() as u64,
                etag: None,
                content_type: None,
                last_modified_secs: Some(1_780_000_000),
            })
            .collect();
        Box::pin(async move {
            Ok(ListPage {
                objects,
                next_cursor: None,
            })
        })
    }
}

#[derive(Default)]
struct MemRegistry {
    repos: Mutex<BTreeMap<RepoDid, HostedRepo>>,
    deleted: Mutex<HashSet<RepoDid>>,
    jtis: Mutex<HashSet<(AccountDid, String)>>,
    invites: Mutex<BTreeMap<String, InviteCodeRecord>>,
    members: Mutex<BTreeMap<AccountDid, MemberRecord>>,
    blocked: Mutex<BTreeMap<AccountDid, BlockRecord>>,
    reservations: Mutex<BTreeMap<RepoDid, KeyReservation>>,
    notify_targets: Mutex<Vec<NotifyRegistration>>,
    repo_bytes: Mutex<BTreeMap<RepoDid, u64>>,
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
        let repo = self
            .repos
            .lock()
            .unwrap()
            .values()
            .find(|r| {
                &r.owner == owner
                    && (r.rkey.as_str() == name_or_rkey || r.name.as_str() == name_or_rkey)
            })
            .cloned();
        Box::pin(async move { Ok(repo) })
    }

    fn list_repos<'a>(
        &'a self,
        _cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        let repos = self
            .repos
            .lock()
            .unwrap()
            .values()
            .take(limit as usize)
            .cloned()
            .collect();
        Box::pin(async move {
            Ok(RepoListPage {
                repos,
                next_cursor: None,
            })
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = if map.contains_key(&repo.did) {
            Err(PortError::AlreadyExists(repo.did.to_string()))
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
        let res = match map.get_mut(did) {
            None => Err(PortError::NotFound(did.to_string())),
            Some(repo) => {
                if let Some(branch) = patch.default_branch {
                    repo.default_branch = branch;
                }
                if let Some(vis) = patch.visibility {
                    repo.visibility = vis;
                }
                if let Some(pol) = patch.contribution_policy {
                    repo.contribution_policy = pol;
                }
                if let Some(desc) = patch.description {
                    repo.description = desc;
                }
                Ok(repo.clone())
            }
        };
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.repos.lock().unwrap().remove(did);
        self.deleted.lock().unwrap().insert(did.clone());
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
        _expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let ok = self
            .jtis
            .lock()
            .unwrap()
            .insert((issuer.clone(), jti.to_owned()));
        Box::pin(async move { Ok(ok) })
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
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.reservations.lock().unwrap();
        let res = if let Some(existing) = map.get(&reservation.repo_did)
            && existing.owner != reservation.owner
            && existing.expires_at > UnixSeconds::new(0)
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
}

struct RepoState {
    hosted: HostedRepo,
    refs: BTreeMap<RefName, Oid>,
    packs: Vec<PackMeta>,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
    records: BTreeMap<(RecordCollection, RecordRkey), StoredRecord>,
    social: BTreeMap<(RecordCollection, RecordRkey), SocialIndexEntry>,
    head: Option<SignedAtCommit>,
    blobs: BTreeMap<BlobCid, StoredBlobMeta>,
    lfs_objects: BTreeMap<String, u64>,
    outbox: Vec<OutboxEntry>,
    jtis: HashSet<(AccountDid, String)>,
    leases: BTreeMap<ServiceDid, SpaceLease>,
    import_state: Option<ImportState>,
    handover: Option<HandoverRecord>,
    compaction_scheduled: u32,
}

#[derive(Default)]
struct MemMeta {
    repos: Mutex<HashMap<RepoDid, RepoState>>,
}

impl MemMeta {
    fn apply_writes(
        state: &mut RepoState,
        writes: Vec<prusik_ports::RecordWrite>,
    ) -> Result<(), PortError> {
        for w in writes {
            let key = (w.collection.clone(), w.rkey.clone());
            match w.swap {
                SwapCondition::Any => {}
                SwapCondition::MustNotExist => {
                    if let Some(cur) = state.records.get(&key) {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur.cid,
                            message: "record already exists".into(),
                        });
                    }
                }
                SwapCondition::Matches(expected) => match state.records.get(&key) {
                    Some(cur) if cur.cid == expected => {}
                    Some(cur) => {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur.cid,
                            message: "swapRecord CID mismatch".into(),
                        });
                    }
                    None => {
                        return Err(PortError::NotFound("record missing for swap".into()));
                    }
                },
            }
            match w.kind {
                RecordWriteKind::Put { cid, body } => {
                    state.records.insert(
                        key.clone(),
                        StoredRecord {
                            collection: w.collection.clone(),
                            rkey: w.rkey.clone(),
                            cid,
                            body,
                        },
                    );
                }
                RecordWriteKind::Delete => {
                    state.records.remove(&key);
                }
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
        Ok(())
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
                social: BTreeMap::new(),
                head: None,
                blobs: BTreeMap::new(),
                lfs_objects: BTreeMap::new(),
                outbox: Vec::new(),
                jtis: HashSet::new(),
                leases: BTreeMap::new(),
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
                if let Some(b) = patch.default_branch {
                    state.hosted.default_branch = b;
                }
                if let Some(v) = patch.visibility {
                    state.hosted.visibility = v;
                }
                if let Some(p) = patch.contribution_policy {
                    state.hosted.contribution_policy = p;
                }
                if let Some(d) = patch.description {
                    state.hosted.description = d;
                }
                Ok(state.hosted.clone())
            }
        };
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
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
            for upd in &tx.ref_updates {
                let current = state.refs.get(&upd.name).copied();
                match upd.transition {
                    RefTransition::Create { .. } if current.is_some() => {
                        return Err(PortError::CasConflict(format!(
                            "ref {} already exists",
                            upd.name
                        )));
                    }
                    RefTransition::Advance { old, .. } | RefTransition::Delete { old }
                        if current != Some(old) =>
                    {
                        return Err(PortError::CasConflict(format!(
                            "ref {} CAS mismatch",
                            upd.name
                        )));
                    }
                    _ => {}
                }
            }
            for upd in tx.ref_updates {
                match upd.transition {
                    RefTransition::Create { new } | RefTransition::Advance { new, .. } => {
                        state.refs.insert(upd.name, new);
                    }
                    RefTransition::Delete { .. } => {
                        state.refs.remove(&upd.name);
                    }
                }
            }
            if let Some(branch) = tx.new_default_branch {
                state.hosted.default_branch = branch;
            }
            if let Some(pack) = tx.pack {
                state.packs.push(pack);
            }
            for loc in tx.objects {
                state.objects.entry(loc.oid).or_insert(loc);
            }
            for row in tx.commits {
                state.commits.insert(row.oid, row);
            }
            Self::apply_writes(state, tx.record_writes)?;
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
            Self::apply_writes(state, tx.writes)?;
            let head = tx.at_commit.head.clone();
            state.head = Some(tx.at_commit);
            if let Some(entry) = tx.outbox {
                state.outbox.push(entry);
            }
            Ok(RecordCommitResult { head })
        })();
        Box::pin(async move { res })
    }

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
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.packs.clone())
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
        _repo: &'a RepoDid,
        _query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        Box::pin(async { Ok(CommitGraphPage::default()) })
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
        let mut out: Vec<StoredRecord> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.records
                    .values()
                    .filter(|r| r.collection == query.collection)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if query.reverse {
            out.reverse();
        }
        if let Some(cursor) = query.cursor.as_deref() {
            out.retain(|r| {
                if query.reverse {
                    r.rkey.as_str() < cursor
                } else {
                    r.rkey.as_str() > cursor
                }
            });
        }
        out.truncate(query.limit as usize);
        Box::pin(async move { Ok(out) })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.records.values().cloned().collect())
            .unwrap_or_default();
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

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(did, s)| s.head.as_ref().map(|h| (did.clone(), h.head.clone())))
            .collect();
        Box::pin(async move { Ok(out) })
    }

    fn export_car<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Ok(None) })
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
        _since: Option<&'a Tid>,
        _cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let cids: Vec<BlobCid> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.blobs.keys().copied().take(limit as usize).collect())
            .unwrap_or_default();
        Box::pin(async move {
            Ok(BlobListPage {
                cids,
                next_cursor: None,
            })
        })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        _expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let ok = self
            .repos
            .lock()
            .unwrap()
            .get_mut(repo)
            .is_none_or(|s| s.jtis.insert((issuer.clone(), jti.to_owned())));
        Box::pin(async move { Ok(ok) })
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
                s.leases.insert(lease.indexer.clone(), lease.clone());
                Ok(lease)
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
                for p in &mut s.packs {
                    if tx.retire_pack_ids.contains(&p.pack_id) {
                        p.state = PackState::Retiring {
                            retiring_at_secs: tx.retiring_at.get(),
                        };
                    }
                }
                s.packs.push(tx.new_pack);
                s.objects.clear();
                for loc in tx.new_objects {
                    s.objects.insert(loc.oid, loc);
                }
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
        oid: &'a str,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.lfs_objects.insert(oid.to_owned(), size);
        }
        Box::pin(async { Ok(()) })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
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

struct MemFirehose {
    seq: AtomicI64,
    frames: Mutex<Vec<FirehoseFrame>>,
    seen: Mutex<HashMap<(RepoDid, Tid), i64>>,
    oldest_override: Mutex<Option<i64>>,
    fail_delivery: AtomicBool,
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
    fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    fn event_types(&self) -> Vec<String> {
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

type CustomHttpHandler =
    Box<dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync>;

struct MockHttp {
    did_docs: Mutex<HashMap<String, Vec<u8>>>,
    pds_declarations: Mutex<HashSet<String>>,
    recorded: Mutex<Vec<HttpRequest>>,
    custom: Mutex<Option<CustomHttpHandler>>,
}

impl MockHttp {
    fn new() -> Self {
        Self {
            did_docs: Mutex::new(HashMap::new()),
            pds_declarations: Mutex::new(HashSet::new()),
            recorded: Mutex::new(Vec::new()),
            custom: Mutex::new(None),
        }
    }

    fn set_custom<F>(&self, handler: F)
    where
        F: Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync + 'static,
    {
        *self.custom.lock().unwrap() = Some(Box::new(handler));
    }

    fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.register_actor_with_pds(did, handle, signer, "https://pds.example.com", None);
    }

    fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds_endpoint: &str,
        knot_endpoint: Option<&str>,
    ) {
        let mut services = vec![json!({
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds_endpoint
        })];
        if let Some(knot_ep) = knot_endpoint {
            services.push(json!({
                "id": "#tangled_knot",
                "type": "TangledKnot",
                "serviceEndpoint": knot_ep
            }));
        }
        let doc = serde_json::to_vec(&json!({
            "id": did,
            "alsoKnownAs": [format!("at://{handle}")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signer.multikey()
            }],
            "service": services
        }))
        .unwrap();
        self.did_docs.lock().unwrap().insert(did.to_owned(), doc);
    }
}

impl HttpClient for MockHttp {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        self.recorded.lock().unwrap().push(req.clone());
        if let Some(res) = self
            .custom
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|handler| handler(&req))
        {
            return Box::pin(async move { res });
        }
        let url_str = req.url.as_str().to_owned();
        let path = req.url.path().to_owned();
        let did_key = if path == "/.well-known/did.json" {
            req.url
                .host_str()
                .map(|host| format!("did:web:{host}"))
                .unwrap_or_default()
        } else {
            path.trim_start_matches('/').to_owned()
        };
        if let Some(doc) = self.did_docs.lock().unwrap().get(&did_key).cloned() {
            return Box::pin(async move {
                Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(doc),
                })
            });
        }
        if path == "/xrpc/com.atproto.repo.getRecord" {
            let exists = self.pds_declarations.lock().unwrap().contains(&url_str);
            let status = if exists {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            return Box::pin(async move {
                Ok(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                })
            });
        }
        Box::pin(async {
            Ok(HttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: HeaderMap::new(),
                body: Bytes::new(),
            })
        })
    }
}

type TestKnot = KnotService<
    MemObjects,
    MemMeta,
    MemRegistry,
    MemFirehose,
    MockHttp,
    ManualClock,
    SeededEntropy,
    K256Signer,
>;

struct Harness {
    service: TestKnot,
    firehose: Arc<MemFirehose>,
    meta: Arc<MemMeta>,
    registry: Arc<MemRegistry>,
    http: Arc<MockHttp>,
    knot_signer: Arc<K256Signer>,
    alice: AccountDid,
    alice_signer: K256Signer,
    bob: AccountDid,
    bob_signer: K256Signer,
    now_secs: i64,
}

impl Harness {
    fn new() -> Self {
        Self::with_config(|_| {})
    }

    fn with_config(configure: impl FnOnce(&mut KnotConfig)) -> Self {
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
        let objects = Arc::new(MemObjects::default());
        let meta = Arc::new(MemMeta::default());
        let registry = Arc::new(MemRegistry::default());
        let firehose = Arc::new(MemFirehose::default());

        let mut config = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        config.plc_url = "local".to_owned();
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];
        config.contact_email = Some("ops@example.com".to_owned());
        configure(&mut config);

        let service = KnotService::new(
            config,
            objects,
            Arc::clone(&meta),
            Arc::clone(&registry),
            Arc::clone(&firehose),
            Arc::clone(&http),
            clock,
            entropy,
            Arc::clone(&knot_signer),
        )
        .unwrap();

        Self {
            service,
            firehose,
            meta,
            registry,
            http,
            knot_signer,
            alice,
            alice_signer,
            bob,
            bob_signer,
            now_secs,
        }
    }

    fn jwt(
        &self,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        mint_service_jwt(
            signer,
            iss.as_str(),
            aud,
            lxm,
            jti,
            self.now_secs,
            self.now_secs + 120,
        )
        .unwrap()
        .to_string()
    }

    async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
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
        let val: Value = serde_json::from_slice(&resp.body).unwrap();
        val["did"].as_str().unwrap().to_owned()
    }
}

fn build_two_commit_pack(format: ObjectFormat) -> (Oid, Oid, Bytes) {
    let readme1 = b"# prusik\nhello\n".to_vec();
    let readme1_oid = compute_object_oid(format, ObjectKind::Blob, &readme1);
    let mut t1 = Vec::new();
    t1.extend_from_slice(b"100644 README.md\0");
    t1.extend_from_slice(readme1_oid.as_bytes());
    let t1_oid = compute_object_oid(format, ObjectKind::Tree, &t1);
    let c1 = format!(
        "tree {t1_oid}\nauthor alice <alice@example.com> 1780309800 +0000\ncommitter alice <alice@example.com> 1780309800 +0000\n\ninitial commit\n"
    )
    .into_bytes();
    let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

    let readme2 = b"# prusik\nhello tangled\n".to_vec();
    let readme2_oid = compute_object_oid(format, ObjectKind::Blob, &readme2);
    let lib_rs = b"pub fn answer() -> u32 { 42 }\n".to_vec();
    let lib_rs_oid = compute_object_oid(format, ObjectKind::Blob, &lib_rs);
    let mut t2 = Vec::new();
    t2.extend_from_slice(b"100644 README.md\0");
    t2.extend_from_slice(readme2_oid.as_bytes());
    t2.extend_from_slice(b"100644 lib.rs\0");
    t2.extend_from_slice(lib_rs_oid.as_bytes());
    let t2_oid = compute_object_oid(format, ObjectKind::Tree, &t2);
    let c2 = format!(
        "tree {t2_oid}\nparent {c1_oid}\nauthor alice <alice@example.com> 1780309860 +0000\ncommitter alice <alice@example.com> 1780309860 +0000\n\nadd lib.rs\n"
    )
    .into_bytes();
    let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

    let (pack, _) = write_pack_from_objects(
        format,
        &[
            (ObjectKind::Blob, &readme1),
            (ObjectKind::Tree, &t1),
            (ObjectKind::Commit, &c1),
            (ObjectKind::Blob, &readme2),
            (ObjectKind::Blob, &lib_rs),
            (ObjectKind::Tree, &t2),
            (ObjectKind::Commit, &c2),
        ],
    )
    .unwrap();
    (c1_oid, c2_oid, pack)
}

#[test]
fn identity_health_cors_and_single_use_jti_replay() {
    block_on(async {
        let h = Harness::new();

        // OPTIONS /xrpc/* -> 204 preflight
        let preflight = h
            .service
            .handle_http(CoreRequest::new(
                Method::OPTIONS,
                "/xrpc/org.tangled.git.getTree",
            ))
            .await;
        assert_eq!(preflight.status, StatusCode::NO_CONTENT);
        assert_eq!(
            preflight.header_str(&header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        assert_eq!(
            preflight.header_str(&header::ACCESS_CONTROL_MAX_AGE),
            Some("86400")
        );

        // /.well-known/did.json
        let did_resp = h
            .service
            .handle_http(CoreRequest::get("/.well-known/did.json"))
            .await;
        assert_eq!(did_resp.status, StatusCode::OK);
        let doc: Value = serde_json::from_slice(&did_resp.body).unwrap();
        assert_eq!(doc["id"], "did:web:knot.example.com");

        // _health, describeKnot, describeServer, resolveHandle
        let health = h
            .service
            .handle_http(CoreRequest::get("/xrpc/_health"))
            .await;
        assert_eq!(health.status, StatusCode::OK);

        let desc = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.knot.describeKnot"))
            .await;
        assert_eq!(desc.status, StatusCode::OK);
        let desc_json: Value = serde_json::from_slice(&desc.body).unwrap();
        assert_eq!(desc_json["contact"]["email"], "ops@example.com");
        assert!(
            desc_json["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "tangled1.0")
        );

        let ok_handle = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.identity.resolveHandle")
                    .with_query("handle=knot.example.com"),
            )
            .await;
        assert_eq!(ok_handle.status, StatusCode::OK);

        let bad_handle = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.identity.resolveHandle")
                    .with_query("handle=other.example"),
            )
            .await;
        assert_eq!(bad_handle.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_handle.body).unwrap()["error"],
            "HandleNotFound"
        );

        // SingleUse JTI replay rejected on createRepo
        let token = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "replay-jti-1",
        );
        let body = serde_json::to_vec(&json!({ "name": "alpha" })).unwrap();
        let req1 = CoreRequest::post("/xrpc/org.tangled.repo.createRepo", body.clone())
            .with_header(header::AUTHORIZATION, &format!("Bearer {token}"));
        assert_eq!(h.service.handle_http(req1).await.status, StatusCode::OK);

        let req2 = CoreRequest::post(
            "/xrpc/org.tangled.repo.createRepo",
            serde_json::to_vec(&json!({ "name": "beta" })).unwrap(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {token}"));
        assert_eq!(
            h.service.handle_http(req2).await.status,
            StatusCode::UNAUTHORIZED
        );
    });
}

#[test]
fn end_to_end_git_push_fetch_reads_social_submit_patch_and_delete() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("prusik", false, "create-1").await;

        // Public repo onboarding emitted #identity, #account, #commit, #sync
        let types = h.firehose.event_types();
        assert!(types.contains(&"#identity".to_owned()));
        assert!(types.contains(&"#account".to_owned()));
        assert!(types.contains(&"#commit".to_owned()));
        assert!(types.contains(&"#sync".to_owned()));

        // Homepage lists public repo
        let home = h.service.handle_http(CoreRequest::get("/")).await;
        assert_eq!(home.status, StatusCode::OK);
        assert!(std::str::from_utf8(&home.body).unwrap().contains("prusik"));

        // Missing auth on git-receive-pack info/refs -> 401 + WWW-Authenticate
        let unauth_recv = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-receive-pack"),
            )
            .await;
        assert_eq!(unauth_recv.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_recv.header_str(&header::WWW_AUTHENTICATE),
            Some("Basic realm=\"knot\"")
        );

        // Repo DID audience is FORBIDDEN on /{owner}/{name} route per #4 §2
        let repo_aud_jwt = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "git-reusable-1",
        );
        let named_with_repo_aud = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{}/prusik.git/info/refs", h.alice))
                    .with_query("service=git-receive-pack")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {repo_aud_jwt}")),
            )
            .await;
        assert_eq!(named_with_repo_aud.status, StatusCode::UNAUTHORIZED);

        // Same reusable JWT works via Basic auth on /{did}/info/refs AND on
        // /{did}/git-receive-pack!
        let basic_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("git:{repo_aud_jwt}"))
        );
        let did_advert = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-receive-pack")
                    .with_header(header::AUTHORIZATION, &basic_auth),
            )
            .await;
        assert_eq!(did_advert.status, StatusCode::OK);

        // Push 2 commits to refs/heads/main AND attempt forbidden
        // refs/tngl/evil
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status side-band-64k\n"),
        )
        .unwrap();
        write_str(&mut push_body, &format!("{null_oid} {c2} refs/tngl/evil\n")).unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);

        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &basic_auth),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);
        let report_str = String::from_utf8_lossy(&push_resp.body);
        assert!(report_str.contains("unpack ok"), "report: {report_str}");
        assert!(
            report_str.contains("ok refs/heads/main"),
            "report: {report_str}"
        );
        assert!(
            report_str.contains("ng refs/tngl/evil"),
            "report: {report_str}"
        );
        assert!(
            h.firehose
                .event_types()
                .contains(&"org.tangled.git.pushEvent".to_owned())
        );

        // Git upload-pack v2 ls-refs + fetch
        let mut ls_body = Vec::new();
        write_str(&mut ls_body, "command=ls-refs\n").unwrap();
        prusik_git::write_delim(&mut ls_body);
        write_str(&mut ls_body, "symrefs\n").unwrap();
        write_flush(&mut ls_body);
        let ls_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                ls_body,
            ))
            .await;
        assert_eq!(ls_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&ls_resp.body).contains(&format!("{c2} refs/heads/main")));

        // Git Reads XRPC: getTree, getBlob (+ 304 ETag), getDiff, getBlame,
        // getArchive (+ Range), listLanguages
        let tree_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={repo_did}&ref=main")),
            )
            .await;
        assert_eq!(tree_resp.status, StatusCode::OK);
        let tree_json: Value = serde_json::from_slice(&tree_resp.body).unwrap();
        assert_eq!(tree_json["entries"].as_array().unwrap().len(), 2);

        let blob_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(blob_resp.body.as_ref(), b"# prusik\nhello tangled\n");
        let etag = blob_resp.header_str(&header::ETAG).unwrap().to_owned();
        let not_mod = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did}&ref=main&path=README.md"))
                    .with_header(header::IF_NONE_MATCH, &etag),
            )
            .await;
        assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);

        let diff_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getDiff")
                    .with_query(format!("repo={repo_did}&base={c1}&head={c2}")),
            )
            .await;
        assert_eq!(diff_resp.status, StatusCode::OK);
        let diff_json: Value = serde_json::from_slice(&diff_resp.body).unwrap();
        assert_eq!(diff_json["stats"]["filesChanged"], 2);

        let arch_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(format!("repo={repo_did}&ref=main&prefix=prusik-main"))
                    .with_header(header::RANGE, "bytes=0-3"),
            )
            .await;
        assert_eq!(arch_resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(arch_resp.body.len(), 4);

        let lang_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listLanguages")
                    .with_query(format!("repo={repo_did}&ref=main")),
            )
            .await;
        assert_eq!(lang_resp.status, StatusCode::OK);
        let lang_json: Value = serde_json::from_slice(&lang_resp.body).unwrap();
        assert_eq!(lang_json["languages"][0]["name"], "Rust");

        // Social: uploadBlob + createRecord (ticket) + submitPatch (pins
        // refs/tngl/keep/*)
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtest".to_vec();
        let upload_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "up-1",
        );
        let up_resp = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", png.clone())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {upload_tok}")),
            )
            .await;
        assert_eq!(up_resp.status, StatusCode::OK);
        let blob_cid =
            serde_json::from_slice::<Value>(&up_resp.body).unwrap()["blob"]["ref"]["$link"]
                .as_str()
                .unwrap()
                .to_owned();

        let get_blob_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={blob_cid}")),
            )
            .await;
        assert_eq!(get_blob_sync.status, StatusCode::OK);
        assert_eq!(
            get_blob_sync.header_str(&header::CONTENT_TYPE),
            Some("image/png")
        );

        // Create ticket as bob (ContributionPolicy::Anyone)
        let ticket_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "ticket-1",
        );
        let ticket_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Add lib.rs",
                            "state": "open",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ticket_tok}")),
            )
            .await;
        assert_eq!(
            ticket_resp.status,
            StatusCode::OK,
            "body: {:?}",
            ticket_resp.body
        );
        let ticket_uri = serde_json::from_slice::<Value>(&ticket_resp.body).unwrap()["uri"]
            .as_str()
            .unwrap()
            .to_owned();
        let ticket_rkey = ticket_uri.rsplit('/').next().unwrap().to_owned();

        // submitPatch pinning BOTH base (c1) & head (c2) under refs/tngl/keep/*
        let patch_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.review.submitPatch",
            "patch-1",
        );
        let patch_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.review.submitPatch",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "patch": {
                            "ticket": ticket_rkey,
                            "base": { "oid": c1.to_hex() },
                            "head": { "oid": c2.to_hex() },
                            "sourceRepo": repo_did,
                            "sourceBranch": "main",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {patch_tok}")),
            )
            .await;
        assert_eq!(
            patch_resp.status,
            StatusCode::OK,
            "body: {:?}",
            patch_resp.body
        );

        // Verify keep-refs were pinned in RepoMetaStore AND stay hidden from
        // listRefs!
        let did_typed = RepoDid::new(&repo_did).unwrap();
        let snap = h.meta.list_refs(&did_typed).await.unwrap();
        let keep_count = snap.refs.keys().filter(|r| r.is_keep()).count();
        assert_eq!(
            keep_count, 2,
            "both base and head must be pinned as keep refs"
        );

        let public_refs = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listRefs")
                    .with_query(format!("repo={repo_did}")),
            )
            .await;
        let refs_json: Value = serde_json::from_slice(&public_refs.body).unwrap();
        assert!(
            refs_json["refs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| !r["ref"].as_str().unwrap().starts_with("refs/tngl/"))
        );

        // Verify CAR sync export decodes cleanly
        let car_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(car_resp.status, StatusCode::OK);
        assert!(!decode_car(&car_resp.body).unwrap().blocks.is_empty());

        // Delete repo (owner) -> tombstone + #account deleted + idempotent 2nd
        // delete
        let del_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.deleteRepo",
            "del-1",
        );
        let del1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok1}")),
            )
            .await;
        assert_eq!(del1.status, StatusCode::OK);

        let status = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(status.status, StatusCode::OK);
        let status_json: Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(status_json["active"], false);
        assert_eq!(status_json["status"], "deleted");

        let del_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.deleteRepo",
            "del-2",
        );
        let del2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok2}")),
            )
            .await;
        assert_eq!(del2.status, StatusCode::OK);
    });
}

#[test]
fn private_repo_never_leaks_to_firehose_listings_or_unauthenticated_reads() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("secret-proj", true, "priv-1").await;

        assert_eq!(
            h.firehose.count(),
            0,
            "private repo creation MUST NOT emit to public FirehoseHub"
        );

        // Push to private repo -> still ZERO firehose frames!
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.receivePack",
            "priv-push-1",
        );
        let push = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{priv_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(push.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            0,
            "private repo push MUST NOT emit to public FirehoseHub"
        );

        // Homepage & sync.listRepos omit private repo
        let home = h.service.handle_http(CoreRequest::get("/")).await;
        assert!(!String::from_utf8_lossy(&home.body).contains("secret-proj"));

        let list = h
            .service
            .handle_http(CoreRequest::get("/xrpc/com.atproto.sync.listRepos"))
            .await;
        assert_eq!(
            serde_json::from_slice::<Value>(&list.body).unwrap()["repos"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // Unauthenticated getTree -> 404 RepoNotFound; sync.getRepoStatus ->
        // 400 RepoNotFound
        let unauth_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did}")),
            )
            .await;
        assert_eq!(unauth_tree.status, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(&unauth_tree.body).unwrap()["error"],
            "RepoNotFound"
        );

        let unauth_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query(format!("did={priv_did}")),
            )
            .await;
        assert_eq!(unauth_sync.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&unauth_sync.body).unwrap()["error"],
            "RepoNotFound"
        );

        // Authenticated owner can read private repo with Cache-Control:
        // no-store
        let read_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.getTree",
            "priv-read-1",
        );
        let auth_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {read_tok}")),
            )
            .await;
        assert_eq!(auth_tree.status, StatusCode::OK);
        assert_eq!(
            auth_tree.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
    });
}

#[test]
fn git_lfs_batch_upload_and_range_download_flow() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("lfs-repo", false, "lfs-create").await;

        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));

        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "lfs-reusable",
        );

        // Batch upload -> fallback knot href MUST omit `authenticated`
        let batch_up = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "transfers": ["basic"],
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(batch_up.status, StatusCode::OK);
        assert_eq!(
            batch_up.header_str(&header::CONTENT_TYPE),
            Some(prusik_lfs::BATCH_MEDIA_TYPE)
        );
        let batch_json: Value = serde_json::from_slice(&batch_up.body).unwrap();
        assert!(batch_json["objects"][0].get("authenticated").is_none());

        // PUT object with Content-Length
        let put_resp = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{oid}"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
                .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
            )
            .await;
        assert_eq!(put_resp.status, StatusCode::OK);

        // GET object with Range -> 206 Partial Content
        let get_range = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=0-9"),
            )
            .await;
        assert_eq!(get_range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(get_range.body.as_ref(), b"0123456789");
    });
}

#[test]
fn firehose_replay_helper_handles_live_normal_outdated_and_future_cursors() {
    block_on(async {
        let h = Harness::new();
        let _ = h.create_repo("fh-repo", false, "fh-1").await;
        let latest = h.firehose.latest_seq().await.unwrap();
        assert!(latest >= 4);

        assert_eq!(parse_firehose_cursor(None).unwrap(), None);
        assert_eq!(parse_firehose_cursor(Some("3")).unwrap(), Some(3));
        assert!(parse_firehose_cursor(Some("-1")).is_err());
        assert!(parse_firehose_cursor(Some("abc")).is_err());

        // Live only
        assert_eq!(
            h.service.subscribe_replay_frames(None, 100).await.unwrap(),
            FirehoseReplayOutcome::LiveOnly
        );

        // Normal replay — verify every replayed frame has its CBOR body["seq"]
        // stamped!
        let replay = h
            .service
            .subscribe_replay_frames(Some(1), 100)
            .await
            .unwrap();
        match replay {
            FirehoseReplayOutcome::Replay { info_frame, frames } => {
                assert!(info_frame.is_none());
                assert_eq!(frames.len() as i64, latest - 1);
                for frame in &frames {
                    let decoded = decode_frame(&frame.bytes).unwrap();
                    let Ipld::Map(body) = decoded.body else {
                        panic!("expected CBOR map body");
                    };
                    assert_eq!(
                        body.get("seq"),
                        Some(&Ipld::Integer(i128::from(frame.seq))),
                        "replayed frame CBOR body must carry stamped seq == frame.seq"
                    );
                }
            }
            other => panic!("expected normal Replay, got {other:?}"),
        }

        // FutureCursor -> op = -1 error frame
        let future = h
            .service
            .subscribe_replay_frames(Some(latest + 10), 100)
            .await
            .unwrap();
        match future {
            FirehoseReplayOutcome::FutureCursor(bytes) => {
                let decoded = decode_frame(&bytes).unwrap();
                assert_eq!(decoded.op, -1);
            }
            other => panic!("expected FutureCursor, got {other:?}"),
        }

        // OutdatedCursor -> leading #info frame
        *h.firehose.oldest_override.lock().unwrap() = Some(10);
        h.firehose.seq.store(20, Ordering::SeqCst);
        let outdated = h
            .service
            .subscribe_replay_frames(Some(2), 100)
            .await
            .unwrap();
        match outdated {
            FirehoseReplayOutcome::Replay { info_frame, .. } => {
                let decoded = decode_frame(&info_frame.expect("OutdatedCursor info")).unwrap();
                assert_eq!(decoded.event_type.as_deref(), Some("#info"));
            }
            other => panic!("expected Replay with OutdatedCursor, got {other:?}"),
        }
    });
}

#[test]
fn set_default_branch_delete_branch_and_git_auth_probes() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("branch-ops", false, "br-create").await;

        // Push two branches: main and dev
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c1} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_str(&mut push_body, &format!("{null_oid} {c2} refs/heads/dev\n")).unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);

        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "br-push",
        );
        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // Cannot delete current default branch `main` -> 400 InvalidRequest
        let del_main_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-1",
        );
        let del_main = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main_tok}")),
            )
            .await;
        assert_eq!(del_main.status, StatusCode::BAD_REQUEST);

        // Non-owner cannot setDefaultBranch -> 403 Forbidden
        let bob_def_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "bob-def",
        );
        let bob_def = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "dev" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_def_tok}")),
            )
            .await;
        assert_eq!(bob_def.status, StatusCode::FORBIDDEN);

        // Missing branch in setDefaultBranch when branches exist -> 404
        // NotFound
        let miss_def_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "miss-def",
        );
        let miss_def = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "nope" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {miss_def_tok}")),
            )
            .await;
        assert_eq!(miss_def.status, StatusCode::NOT_FOUND);

        // Owner sets default branch to `dev` (aud = repo only)
        let set_dev_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "set-dev",
        );
        let set_dev = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "dev" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {set_dev_tok}")),
            )
            .await;
        assert_eq!(set_dev.status, StatusCode::OK);
        let set_dev_json: Value = serde_json::from_slice(&set_dev.body).unwrap();
        assert_eq!(
            set_dev_json["uri"],
            format!("at://{repo_did}/org.tangled.git.refs/self")
        );

        // Now `main` can be deleted -> 200 {}
        let del_main2_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-2",
        );
        let del_main2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main2_tok}")),
            )
            .await;
        assert_eq!(del_main2.status, StatusCode::OK);

        // Deleting already-absent branch -> 404 NotFound
        let del_main3_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-3",
        );
        let del_main3 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main3_tok}")),
            )
            .await;
        assert_eq!(del_main3.status, StatusCode::NOT_FOUND);

        // Auth probes: POST /xrpc/org.tangled.git.{receivePack,uploadPack}
        // (`SingleUse` JWT)
        let probe_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "probe-1",
        );
        let probe_req = CoreRequest::post(
            "/xrpc/org.tangled.git.receivePack",
            serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {probe_tok}"));
        assert_eq!(
            h.service.handle_http(probe_req.clone()).await.status,
            StatusCode::OK
        );
        assert_eq!(
            h.service.handle_http(probe_req).await.status,
            StatusCode::UNAUTHORIZED,
            "SingleUse JTI replay on auth probe must be rejected"
        );

        let bob_probe_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.receivePack",
            "probe-bob",
        );
        let bob_probe = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.receivePack",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_probe_tok}")),
            )
            .await;
        assert_eq!(bob_probe.status, StatusCode::FORBIDDEN);

        let up_probe_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.uploadPack",
            "probe-up-bob",
        );
        let up_probe = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.uploadPack",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {up_probe_tok}")),
            )
            .await;
        assert_eq!(up_probe.status, StatusCode::OK);
    });
}

#[test]
fn git_upload_pack_v2_fetch_object_info_gzip_and_upload_archive() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("fetch-ops", false, "fetch-create").await;
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();

        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "fetch-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // v2 fetch with gzip-encoded request body
        let mut fetch_req = Vec::new();
        write_str(&mut fetch_req, "command=fetch\n").unwrap();
        write_str(&mut fetch_req, "agent=test/1\n").unwrap();
        fetch_req.extend_from_slice(b"0001");
        write_str(&mut fetch_req, &format!("want {c2}\n")).unwrap();
        write_str(&mut fetch_req, "done\n").unwrap();
        write_flush(&mut fetch_req);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&fetch_req).unwrap();
        let gz_body = gz.finish().unwrap();

        let fetch_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-upload-pack"), gz_body)
                    .with_header(header::CONTENT_ENCODING, "gzip")
                    .with_header(http::HeaderName::from_static("git-protocol"), "version=2"),
            )
            .await;
        assert_eq!(fetch_resp.status, StatusCode::OK);
        assert!(
            fetch_resp.body.windows(4).any(|w| w == b"PACK"),
            "v2 fetch response must stream a PACK payload"
        );

        // v2 object-info
        let mut info_req = Vec::new();
        write_str(&mut info_req, "command=object-info\n").unwrap();
        info_req.extend_from_slice(b"0001");
        write_str(&mut info_req, "size\n").unwrap();
        write_str(&mut info_req, &format!("oid {c2}\n")).unwrap();
        write_flush(&mut info_req);
        let info_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                info_req,
            ))
            .await;
        assert_eq!(info_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&info_resp.body).contains(&c2.to_hex()));

        // git-upload-archive
        let mut arch_req = Vec::new();
        write_str(&mut arch_req, "argument --format=tar.gz\n").unwrap();
        write_str(&mut arch_req, "argument --prefix=snap/\n").unwrap();
        write_str(&mut arch_req, "argument main\n").unwrap();
        write_flush(&mut arch_req);
        let arch_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-archive"),
                arch_req,
            ))
            .await;
        assert_eq!(arch_resp.status, StatusCode::OK);
        assert_eq!(
            arch_resp.header_str(&header::CONTENT_TYPE),
            Some("application/x-git-upload-archive-result")
        );
        assert!(arch_resp.body.starts_with(b"0008ACK\n0000"));
    });
}

#[test]
fn pds_reads_writes_invalid_swap_private_write_isolation_and_flush_outbox() {
    block_on(async {
        let h = Harness::new();

        // describeRepo & getRepoStatus accept knot DID and knot hostname
        let knot_desc = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.describeRepo")
                    .with_query("repo=knot.example.com"),
            )
            .await;
        assert_eq!(knot_desc.status, StatusCode::OK);
        let knot_desc_json: Value = serde_json::from_slice(&knot_desc.body).unwrap();
        assert_eq!(knot_desc_json["did"], "did:web:knot.example.com");
        assert_eq!(knot_desc_json["handle"], "knot.example.com");

        let knot_status = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query("did=did:web:knot.example.com"),
            )
            .await;
        assert_eq!(knot_status.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&knot_status.body).unwrap()["active"],
            true
        );

        let repo_did = h.create_repo("pds-demo", false, "pds-create").await;
        let did_typed = RepoDid::new(&repo_did).unwrap();

        // Simulate transient FirehoseHub outage during a ticket create, then
        // flush_outbox!
        let before_count = h.firehose.count();
        h.firehose.fail_delivery.store(true, Ordering::SeqCst);

        let create_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "pds-t-1",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Initial title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            before_count,
            "outbox delivery failed transiently"
        );
        let created_json: Value = serde_json::from_slice(&created.body).unwrap();
        let ticket_cid = created_json["cid"].as_str().unwrap().to_owned();
        let ticket_rkey = created_json["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        // Restore hub -> flush_outbox delivers pending public entry, never
        // touches private entries
        h.firehose.fail_delivery.store(false, Ordering::SeqCst);
        {
            let mut guard = h.meta.repos.lock().unwrap();
            let state = guard.get_mut(&did_typed).unwrap();
            state.outbox.push(OutboxEntry {
                repo_did: did_typed.clone(),
                rev: h.service.next_tid(),
                visibility: Visibility::Private,
                frame: Bytes::from_static(b"private-never-deliver"),
                delivered: false,
                attempts: 0,
                next_retry_at_secs: 0,
            });
        }
        let flushed = h.service.flush_outbox(&did_typed).await.unwrap();
        assert_eq!(flushed, 1, "only public outbox entry should be flushed");
        assert_eq!(h.firehose.count(), before_count + 1);
        {
            let guard = h.meta.repos.lock().unwrap();
            let priv_entry = guard
                .get(&did_typed)
                .unwrap()
                .outbox
                .iter()
                .find(|e| e.visibility == Visibility::Private)
                .unwrap();
            assert!(
                !priv_entry.delivered,
                "flush_outbox must never mark private outbox rows delivered"
            );
        }

        // getRecord, listRecords, describeRepo, sync.getLatestCommit,
        // sync.getRecord, sync.getBlocks
        let get_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket&rkey={ticket_rkey}"
                )),
            )
            .await;
        assert_eq!(get_rec.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&get_rec.body).unwrap()["cid"],
            ticket_cid
        );

        let missing_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket&rkey=9999"
                )),
            )
            .await;
        assert_eq!(missing_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&missing_rec.body).unwrap()["error"],
            "RecordNotFound"
        );

        let list_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket"
                )),
            )
            .await;
        assert_eq!(list_rec.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&list_rec.body).unwrap()["records"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let latest = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getLatestCommit")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(latest.status, StatusCode::OK);
        let head_cid = serde_json::from_slice::<Value>(&latest.body).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        let proof_car = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRecord").with_query(format!(
                    "did={repo_did}&collection=org.tangled.track.ticket&rkey={ticket_rkey}"
                )),
            )
            .await;
        assert_eq!(proof_car.status, StatusCode::OK);
        assert!(!decode_car(&proof_car.body).unwrap().blocks.is_empty());

        let blocks_car = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlocks")
                    .with_query(format!("did={repo_did}&cids={head_cid},{ticket_cid}")),
            )
            .await;
        assert_eq!(blocks_car.status, StatusCode::OK);
        assert_eq!(decode_car(&blocks_car.body).unwrap().blocks.len(), 2);

        // putRecord with wrong swapRecord -> 409 InvalidSwap; with right CID ->
        // 200 OK
        let bad_put_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.putRecord",
            "pds-put-bad",
        );
        let bad_put = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": head_cid,
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Updated title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bad_put_tok}")),
            )
            .await;
        assert_eq!(bad_put.status, StatusCode::CONFLICT);
        let bad_put_json: Value = serde_json::from_slice(&bad_put.body).unwrap();
        assert_eq!(bad_put_json["error"], "InvalidSwap");
        assert_eq!(bad_put_json["cid"], ticket_cid);

        let ok_put_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.putRecord",
            "pds-put-ok",
        );
        let ok_put = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": ticket_cid,
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Updated title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ok_put_tok}")),
            )
            .await;
        assert_eq!(ok_put.status, StatusCode::OK);
        let updated_cid = serde_json::from_slice::<Value>(&ok_put.body).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        // deleteRecord: non-moderator Bob -> 403 Forbidden; owner Alice w/
        // swapRecord -> 200 {commit}
        let bob_del_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "pds-del-bob",
        );
        let bob_del = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": updated_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_del_tok}")),
            )
            .await;
        assert_eq!(bob_del.status, StatusCode::FORBIDDEN);

        let del_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "pds-del-ok",
        );
        let del_rec = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": updated_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok}")),
            )
            .await;
        assert_eq!(del_rec.status, StatusCode::OK);

        // uploadBlob + listBlobs + getBlob + 404 BlobNotFound
        let blob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "pds-blob-1",
        );
        let up_blob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.uploadBlob",
                    b"plain blob bytes".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok}"))
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(up_blob.status, StatusCode::OK);
        let blob_cid =
            serde_json::from_slice::<Value>(&up_blob.body).unwrap()["blob"]["ref"]["$link"]
                .as_str()
                .unwrap()
                .to_owned();

        let list_blobs = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.listBlobs")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(list_blobs.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&list_blobs.body).unwrap()["cids"][0],
            blob_cid
        );

        let got_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={blob_cid}")),
            )
            .await;
        assert_eq!(got_blob.status, StatusCode::OK);
        assert_eq!(got_blob.body.as_ref(), b"plain blob bytes");

        let missing_cid = BlobCid::from_bytes(b"definitely-missing");
        let missing_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={missing_cid}")),
            )
            .await;
        assert_eq!(missing_blob.status, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(&missing_blob.body).unwrap()["error"],
            "BlobNotFound"
        );

        // Private repo security: outsider Bob MUST NOT be able to createRecord
        // or uploadBlob into Alice's private repo even though default
        // contributionPolicy is Anyone!
        let priv_did = h.create_repo("priv-social", true, "priv-soc-create").await;
        let bob_priv_rec_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "com.atproto.repo.createRecord",
            "bob-priv-rec",
        );
        let bob_priv_rec = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Sneaky outsider ticket",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_priv_rec_tok}")),
            )
            .await;
        assert_eq!(bob_priv_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&bob_priv_rec.body).unwrap()["error"],
            "RepoNotFound"
        );

        let bob_priv_blob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "com.atproto.repo.uploadBlob",
            "bob-priv-blob",
        );
        let bob_priv_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", b"nope".to_vec())
                    .with_header(
                        header::AUTHORIZATION,
                        &format!("Bearer {bob_priv_blob_tok}"),
                    ),
            )
            .await;
        assert_eq!(bob_priv_blob.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&bob_priv_blob.body).unwrap()["error"],
            "RepoNotFound"
        );
    });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn native_futures_and_service_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send_fut<F: std::future::Future + Send>(_: F) {}

    assert_send_sync::<crate::DynKnotService>();
    let h = Harness::new();
    let did = RepoDid::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_send_fut(h.service.handle_http(CoreRequest::get("/xrpc/_health")));
    assert_send_fut(h.service.flush_outbox(&did));
    assert_send_fut(h.service.subscribe_replay_frames(Some(0), 10));
}

#[test]
fn git_and_lfs_hide_private_vs_missing_repo_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "oracle-create").await;
        let missing_did = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";
        let oid = prusik_types::lowercase_hex(&Sha256::digest(b"oracle-obj"));

        // 1. Anonymous requests to missing vs private repo BOTH return 401 +
        //    Basic realm="knot"
        for did in [priv_did.as_str(), missing_did] {
            let git_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-upload-pack"),
                )
                .await;
            assert_eq!(git_info.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                git_info.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );

            let lfs_batch = h
                .service
                .handle_http(CoreRequest::post(
                    format!("/{did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "download",
                        "transfers": ["basic"],
                        "objects": [{ "oid": oid, "size": 10 }],
                    }))
                    .unwrap(),
                ))
                .await;
            assert_eq!(lfs_batch.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                lfs_batch.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );

            let lfs_get = h
                .service
                .handle_http(CoreRequest::get(format!("/{did}/info/lfs/objects/{oid}")))
                .await;
            assert_eq!(lfs_get.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                lfs_get.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );
        }

        // 2. Authenticated stranger (Bob) gets 404 on BOTH missing and private
        //    repo read/write!
        for did in [priv_did.as_str(), missing_did] {
            let up_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.uploadPack",
                &format!("oracle-up-{did}"),
            );
            let git_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}")),
                )
                .await;
            assert_eq!(git_info.status, StatusCode::NOT_FOUND);

            let lfs_batch = h
                .service
                .handle_http(
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "download",
                            "transfers": ["basic"],
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}")),
                )
                .await;
            assert_eq!(lfs_batch.status, StatusCode::NOT_FOUND);

            let recv_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.receivePack",
                &format!("oracle-recv-{did}"),
            );
            let git_recv_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-receive-pack")
                        .with_header(header::AUTHORIZATION, &format!("Bearer {recv_tok}")),
                )
                .await;
            assert_eq!(git_recv_info.status, StatusCode::NOT_FOUND);

            let lfs_up = h
                .service
                .handle_http(
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "upload",
                            "transfers": ["basic"],
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {recv_tok}")),
                )
                .await;
            assert_eq!(lfs_up.status, StatusCode::NOT_FOUND);
        }
    });
}

#[test]
fn git_upload_pack_v1_no_done_waits_for_common_haves_before_sending_pack() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("v1-neg", false, "v1-create").await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();

        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "v1-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Round 1: !done + multi_ack_detailed + no-done + NO common haves ->
        // MUST be acks-only (NAK), NO PACK!
        let mut round1 = Vec::new();
        write_str(
            &mut round1,
            &format!("want {c2} multi_ack_detailed no-done side-band-64k\n"),
        )
        .unwrap();
        write_flush(&mut round1);
        let r1_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                round1,
            ))
            .await;
        assert_eq!(r1_resp.status, StatusCode::OK);
        assert_eq!(r1_resp.body.as_ref(), b"0008NAK\n");
        assert!(!r1_resp.body.windows(4).any(|w| w == b"PACK"));

        // Round 2: !done + multi_ack_detailed + no-done + common `have c1` ->
        // short-circuits with PACK!
        let mut round2 = Vec::new();
        write_str(
            &mut round2,
            &format!("want {c2} multi_ack_detailed no-done side-band-64k\n"),
        )
        .unwrap();
        write_flush(&mut round2);
        write_str(&mut round2, &format!("have {c1}\n")).unwrap();
        write_flush(&mut round2);
        let r2_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                round2,
            ))
            .await;
        assert_eq!(r2_resp.status, StatusCode::OK);
        assert!(
            r2_resp.body.windows(4).any(|w| w == b"PACK"),
            "v1 multi_ack_detailed + no-done with common haves must short-circuit to PACK"
        );
    });
}

#[test]
fn configured_knot_admin_moderates_non_owned_repo_and_uploads_blobs() {
    block_on(async {
        let mut h = Harness::new();

        // Register Carol as an additional knot admin (neither owner nor
        // collaborator on Alice's repo).
        let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();
        let carol = AccountDid::new("did:plc:caroladmin1234567890abcd").unwrap();
        h.service
            .http
            .register_actor(carol.as_str(), "carol.example.com", &carol_signer);
        h.service.config.admins.push(carol.clone());

        // Alice creates a repo and Bob opens a ticket on it
        let repo_did = h.create_repo("admin-mod", false, "adm-create").await;
        let bob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "adm-bob-ticket",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Bob's ticket",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let created_json: Value = serde_json::from_slice(&created.body).unwrap();
        let ticket_cid = created_json["cid"].as_str().unwrap().to_owned();
        let ticket_rkey = created_json["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        // Carol (knot admin, non-owner, non-collaborator) triages Bob's ticket
        // (assigns + closes)
        let carol_put_tok = h.jwt(
            &carol_signer,
            &carol,
            &repo_did,
            "com.atproto.repo.putRecord",
            "adm-carol-put",
        );
        let carol_put = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": ticket_cid,
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Bob's ticket",
                            "state": "closed",
                            "assignees": [h.alice.as_str()],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_put_tok}")),
            )
            .await;
        assert_eq!(
            carol_put.status,
            StatusCode::OK,
            "knot admin must be able to moderate non-owned repo tickets: {:?}",
            carol_put.body
        );
        let closed_cid = serde_json::from_slice::<Value>(&carol_put.body).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        // Carol erases Bob's ticket -> 200 OK
        let carol_del_tok = h.jwt(
            &carol_signer,
            &carol,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "adm-carol-del",
        );
        let carol_del = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": closed_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_del_tok}")),
            )
            .await;
        assert_eq!(carol_del.status, StatusCode::OK);

        // Carol uploads a blob to Alice's PRIVATE repo -> 200 OK
        let priv_did = h.create_repo("admin-priv", true, "adm-priv-create").await;
        let carol_blob_tok = h.jwt(
            &carol_signer,
            &carol,
            &priv_did,
            "com.atproto.repo.uploadBlob",
            "adm-carol-blob",
        );
        let carol_blob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.uploadBlob",
                    b"admin-blob-content".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_blob_tok}"))
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(
            carol_blob.status,
            StatusCode::OK,
            "knot admin must be allowed to upload blobs to private repos"
        );
    });
}

// ===========================================================================
// Milestone 3 Comprehensive Unit Tests
// ===========================================================================

fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

#[test]
fn m3_spaces_leases_list_repo_ops_and_notify_handshake() {
    block_on(async {
        let indexer_did = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_acc = AccountDid::from(&indexer_did);
        let indexer_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![indexer_did.clone()];
        });
        h.http
            .register_actor(indexer_acc.as_str(), "indexer.example.com", &indexer_signer);

        let notify_writes = Arc::new(Mutex::new(Vec::<Value>::new()));
        let lease_notices = Arc::new(Mutex::new(Vec::<Value>::new()));
        let bad_challenge = Arc::new(AtomicBool::new(false));

        let nw_clone = Arc::clone(&notify_writes);
        let ln_clone = Arc::clone(&lease_notices);
        let bc_clone = Arc::clone(&bad_challenge);
        h.http.set_custom(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let challenge = if bc_clone.load(Ordering::SeqCst) {
                    "wrong-challenge".to_owned()
                } else {
                    body["challenge"].as_str().unwrap().to_owned()
                };
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "challenge": challenge })).unwrap(),
                    ),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                nw_clone.lock().unwrap().push(body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                ln_clone.lock().unwrap().push(body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            None
        });

        let priv_did = h.create_repo("secret-space", true, "m3-sp-1").await;
        let pub_did = h.create_repo("open-repo", false, "m3-sp-2").await;
        let pub_firehose_before = h.firehose.count();

        // 1. Member listSpaces returns private repo without
        //    version/leaseSeconds
        let owner_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ls-1",
        );
        let resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {owner_tok}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(v.get("version").is_none());
        assert_eq!(v["spaces"].as_array().unwrap().len(), 1);
        assert_eq!(v["spaces"][0]["uri"], priv_did);
        assert!(v["spaces"][0].get("leaseSeconds").is_none());

        // Mixing spaces + limit -> 400 InvalidRequest
        let mix = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={priv_did}&limit=10"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {owner_tok}")),
            )
            .await;
        assert_eq!(mix.status, StatusCode::BAD_REQUEST);

        // 2. registerNotify: unlisted Bob -> 403 Forbidden
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 24]);
        let bob_reg_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-bob",
        );
        let bob_reg = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_reg_tok}")),
            )
            .await;
        assert_eq!(bob_reg.status, StatusCode::FORBIDDEN);

        // Failed confirmNotify challenge -> 400 InvalidRequest
        bad_challenge.store(true, Ordering::SeqCst);
        let idx_reg_bad = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-bad",
        );
        let bad_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_bad}")),
            )
            .await;
        assert_eq!(bad_resp.status, StatusCode::BAD_REQUEST);

        // Valid registerNotify confirm handshake -> created: true, repeat ->
        // created: false
        bad_challenge.store(false, Ordering::SeqCst);
        let idx_reg_1 = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-ok-1",
        );
        let ok1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_1}")),
            )
            .await;
        assert_eq!(ok1.status, StatusCode::OK, "body: {:?}", ok1.body);
        assert_eq!(
            serde_json::from_slice::<Value>(&ok1.body).unwrap()["created"],
            true
        );

        let idx_reg_2 = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-ok-2",
        );
        let ok2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_2}")),
            )
            .await;
        assert_eq!(ok2.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&ok2.body).unwrap()["created"],
            false
        );

        // 3. refreshLease on public repo -> 400 InvalidRequest
        let ref_pub_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.space.refreshLease",
            "rl-pub",
        );
        let rl_pub = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": pub_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ref_pub_tok}")),
            )
            .await;
        assert_eq!(rl_pub.status, StatusCode::BAD_REQUEST);

        // refreshLease on private repo -> 200 OK with 3d lease & fires
        // notifyLeaseChanged
        let ref_priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.space.refreshLease",
            "rl-priv",
        );
        let rl_priv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "indexer": indexer_did.as_str(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ref_priv_tok}")),
            )
            .await;
        assert_eq!(rl_priv.status, StatusCode::OK, "body: {:?}", rl_priv.body);
        let rl_val: Value = serde_json::from_slice(&rl_priv.body).unwrap();
        assert_eq!(rl_val["leases"][0]["indexer"], indexer_did.as_str());
        assert_eq!(rl_val["leases"][0]["leaseSeconds"], 259_200);
        assert_eq!(lease_notices.lock().unwrap().len(), 1);

        // Indexer listSpaces now returns leased space with version &
        // leaseSeconds
        let idx_ls_tok = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ls-idx",
        );
        let idx_ls = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ls_tok}")),
            )
            .await;
        assert_eq!(idx_ls.status, StatusCode::OK);
        let idx_val: Value = serde_json::from_slice(&idx_ls.body).unwrap();
        assert_eq!(idx_val["version"], 1);
        assert_eq!(idx_val["spaces"][0]["uri"], priv_did);
        assert_eq!(idx_val["spaces"][0]["leaseSeconds"], 259_200);

        // 4. Write a ticket on private repo -> triggers outbound notifyWrite,
        //    NEVER touches public firehose!
        let ticket_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "com.atproto.repo.createRecord",
            "priv-ticket-1",
        );
        let ticket_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Private issue"
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ticket_tok}")),
            )
            .await;
        assert_eq!(ticket_resp.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            pub_firehose_before,
            "private repo writes must NEVER touch public FirehoseHub"
        );
        assert_eq!(notify_writes.lock().unwrap().len(), 1);
        assert_eq!(notify_writes.lock().unwrap()[0]["space"], priv_did);

        // 5. listRepoOps: leased indexer succeeds; unauthorized stranger gets
        //    400 SpaceNotFound (no DID in message)
        let idx_ops_tok = h.jwt(
            &indexer_signer,
            &indexer_acc,
            &priv_did,
            "org.tangled.space.listRepoOps",
            "ops-idx",
        );
        let idx_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ops_tok}")),
            )
            .await;
        assert_eq!(idx_ops.status, StatusCode::OK, "body: {:?}", idx_ops.body);
        let ops_val: Value = serde_json::from_slice(&idx_ops.body).unwrap();
        assert!(
            ops_val["ops"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["collection"] == "org.tangled.track.ticket")
        );

        let anon_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}")),
            )
            .await;
        assert_eq!(anon_ops.status, StatusCode::BAD_REQUEST);
        let anon_err: Value = serde_json::from_slice(&anon_ops.body).unwrap();
        assert_eq!(anon_err["error"], "SpaceNotFound");
        assert!(!anon_err["message"].as_str().unwrap().contains(&priv_did));

        // Truncated log (earliest op has prevData) + older `since` -> 400
        // SinceTooOld
        {
            let repo_did = RepoDid::new(&priv_did).unwrap();
            let mut guard = h.meta.repos.lock().unwrap();
            let state = guard.get_mut(&repo_did).unwrap();
            // Drop the genesis op so earliest retained op has `prevData`.
            state.outbox.remove(0);
        }
        let very_old = Tid::from_parts(1, 0).unwrap();
        let old_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}&since={very_old}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ops_tok}")),
            )
            .await;
        assert_eq!(old_ops.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&old_ops.body).unwrap()["error"],
            "SinceTooOld"
        );
    });
}

#[test]
fn m3_reserve_key_and_create_repo_with_reserved_did() {
    block_on(async {
        let h = Harness::new();
        let reserved_did = "did:plc:reservedrepo1234567890ab";

        // Creating with explicit DID before reserving -> 400
        // ReservationNotFound
        let create_no_res = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "cr-no-res",
        );
        let r0 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "prealloc",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_no_res}")),
            )
            .await;
        assert_eq!(r0.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&r0.body).unwrap()["error"],
            "ReservationNotFound"
        );

        // Alice reserves key -> 200 { repo, key }
        let res_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "rk-1",
        );
        let res_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.reserveKey",
                    serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {res_tok}")),
            )
            .await;
        assert_eq!(res_resp.status, StatusCode::OK, "body: {:?}", res_resp.body);
        let res_val: Value = serde_json::from_slice(&res_resp.body).unwrap();
        assert_eq!(res_val["repo"], reserved_did);
        assert_eq!(res_val["key"], h.knot_signer.multikey());

        // Bob trying to reserve same DID -> 409 Conflict
        let bob_res_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "rk-bob",
        );
        let bob_conflict = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.reserveKey",
                    serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_res_tok}")),
            )
            .await;
        assert_eq!(bob_conflict.status, StatusCode::CONFLICT);

        // Register DID doc for `reserved_did` pointing to THIS knot's signing
        // key & PDS endpoint
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // Alice calls createRepo with `did: reserved_did` -> 200 OK & consumes
        // reservation
        let create_ok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "cr-ok-res",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "prealloc",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_ok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "body: {:?}", created.body);
        assert_eq!(
            serde_json::from_slice::<Value>(&created.body).unwrap()["did"],
            reserved_did
        );
        assert!(
            h.registry
                .get_reservation(
                    &RepoDid::new(reserved_did).unwrap(),
                    UnixSeconds::new(h.now_secs)
                )
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn m3_mint_token_with_fragment_and_mint_link_read_access() {
    block_on(async {
        let h = Harness::new();
        let spindle_did = "did:web:spindle.example.com";

        // Create private repo with configured spindle
        let create_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "mt-cr",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "minted",
                        "private": true,
                        "spindle": spindle_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let repo_did = serde_json::from_slice::<Value>(&created.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Push a commit so we can test getBlob & git-upload-pack links
        let blob_bytes = b"secret-file-body\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob_bytes);
        let mut tree_bytes = Vec::new();
        tree_bytes.extend_from_slice(b"100644 secret.txt\0");
        tree_bytes.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree_bytes);
        let commit_bytes = format!(
            "tree {tree_oid}\nauthor Alice <a@example.com> 1780000000 +0000\ncommitter Alice <a@example.com> 1780000000 +0000\n\ninit\n"
        )
        .into_bytes();
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit_bytes);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob_bytes.as_slice()),
                (ObjectKind::Tree, tree_bytes.as_slice()),
                (ObjectKind::Commit, commit_bytes.as_slice()),
            ],
        )
        .unwrap();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                commit_oid
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "mt-push",
        );
        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // 1. mintToken with `#fragment` audience targeting repo spindle
        let mint_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintToken",
            "mt-1",
        );
        let minted = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintToken",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "aud": format!("{spindle_did}#ci"),
                        "lxm": "org.tangled.ci.getPipeline",
                        "exp": h.now_secs + 300,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mint_tok}")),
            )
            .await;
        assert_eq!(minted.status, StatusCode::OK, "body: {:?}", minted.body);
        let token_str = serde_json::from_slice::<Value>(&minted.body).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let parsed = prusik_atproto::parse_service_jwt(&token_str).unwrap();
        assert_eq!(parsed.claims.iss.as_str(), repo_did);
        assert_eq!(parsed.claims.aud_raw, format!("{spindle_did}#ci"));
        assert_eq!(parsed.claims.aud_did, spindle_did);
        assert_eq!(parsed.claims.aud_fragment.as_deref(), Some("ci"));
        assert_eq!(parsed.claims.exp, h.now_secs + 60); // clamped to 60s max

        // Wrong spindle rejected with 403
        let mint_bad = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintToken",
            "mt-2",
        );
        let bad_spindle = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintToken",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "aud": "did:web:evil.example.com#ci",
                        "lxm": "org.tangled.ci.getPipeline",
                        "exp": h.now_secs + 30,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mint_bad}")),
            )
            .await;
        assert_eq!(bad_spindle.status, StatusCode::FORBIDDEN);

        // 2. mintLink for private getBlob + download filename
        let ml_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintLink",
            "ml-1",
        );
        let ml_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintLink",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "method": "org.tangled.git.getBlob",
                        "params": {
                            "repo": repo_did,
                            "ref": "main",
                            "path": "secret.txt",
                        },
                        "download": "secret.txt",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ml_tok}")),
            )
            .await;
        assert_eq!(ml_resp.status, StatusCode::OK, "body: {:?}", ml_resp.body);
        let link_url = Url::parse(
            serde_json::from_slice::<Value>(&ml_resp.body).unwrap()["url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

        // Anonymous GET using minted link URL succeeds on PRIVATE repo with
        // required security headers
        let blob_resp = h
            .service
            .handle_http(CoreRequest::get(link_url.path()).with_query(link_url.query().unwrap()))
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(blob_resp.body.as_ref(), blob_bytes);
        assert_eq!(
            blob_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
        assert_eq!(
            blob_resp.header_str(&header::REFERRER_POLICY),
            Some("no-referrer")
        );
        assert_eq!(
            blob_resp.header_str(&header::CONTENT_DISPOSITION),
            Some("attachment; filename=\"secret.txt\"")
        );

        // Tampered query param degrades link to anonymous -> 404 RepoNotFound
        let tampered_query = link_url.query().unwrap().replace("secret.txt", "other.txt");
        let tampered_resp = h
            .service
            .handle_http(CoreRequest::get(link_url.path()).with_query(tampered_query))
            .await;
        assert_eq!(tampered_resp.status, StatusCode::NOT_FOUND);

        // 3. mintLink for `org.tangled.git.uploadPack` -> Basic x-access-token
        //    works on private info/refs
        let git_ml_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintLink",
            "ml-git",
        );
        let git_ml = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintLink",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "method": "org.tangled.git.uploadPack",
                        "params": {},
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {git_ml_tok}")),
            )
            .await;
        assert_eq!(git_ml.status, StatusCode::OK);
        let git_url = Url::parse(
            serde_json::from_slice::<Value>(&git_ml.body).unwrap()["url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(git_url.username(), "x-access-token");
        let git_link_token = git_url.password().unwrap();
        let info_refs = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-upload-pack")
                    .with_header(
                        header::AUTHORIZATION,
                        &basic_header("x-access-token", git_link_token),
                    ),
            )
            .await;
        assert_eq!(info_refs.status, StatusCode::OK);
    });
}

#[test]
fn m3_invites_members_blocklist_and_closed_admission() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.legacy_admin_secret = Some("s3cr3t-admin".to_owned());
        });

        // Under Closed admission, non-member Bob cannot createRepo -> 403
        let bob_cr1 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-1",
        );
        let denied = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "bobs-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr1}")),
            )
            .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);

        // Wrong legacy Basic secret -> 401
        let bad_inv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.createInviteCode",
                    b"{}".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &basic_header("admin", "wrong")),
            )
            .await;
        assert_eq!(bad_inv.status, StatusCode::UNAUTHORIZED);

        // Valid legacy Basic admin creates invite code
        let ok_inv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.createInviteCode",
                    b"{}".to_vec(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "s3cr3t-admin"),
                ),
            )
            .await;
        assert_eq!(ok_inv.status, StatusCode::OK);
        let inv_val: Value = serde_json::from_slice(&ok_inv.body).unwrap();
        let code = inv_val["code"].as_str().unwrap().to_owned();
        assert_eq!(code.len(), 32);
        assert!(inv_val["url"].as_str().unwrap().ends_with(&code));

        // Bogus invite code -> 400 InviteNotFound
        let bob_red_bad = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-bad",
        );
        let bad_red = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": "0000" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_bad}")),
            )
            .await;
        assert_eq!(bad_red.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_red.body).unwrap()["error"],
            "InviteNotFound"
        );

        // Bob redeems valid code -> 200 {}, single-use so second attempt -> 400
        // InviteNotFound
        let bob_red_1 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-ok-1",
        );
        let red_ok = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": code })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_1}")),
            )
            .await;
        assert_eq!(red_ok.status, StatusCode::OK);

        let bob_red_2 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-ok-2",
        );
        let red_spent = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": code })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_2}")),
            )
            .await;
        assert_eq!(red_spent.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&red_spent.body).unwrap()["error"],
            "InviteNotFound"
        );

        // Bob is now a member and can createRepo!
        let bob_cr2 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-2",
        );
        let bob_created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "bobs-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr2}")),
            )
            .await;
        assert_eq!(bob_created.status, StatusCode::OK);

        // Alice creates a repo and adds Bob as collaborator
        let alice_repo = h.create_repo("team-repo", false, "team-cr").await;
        let add_collab_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &alice_repo,
            "com.atproto.repo.createRecord",
            "add-bob-collab",
        );
        let add_collab = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": alice_repo,
                        "collection": "org.tangled.graph.collaborator",
                        "rkey": h.bob.as_str(),
                        "record": {
                            "$type": "org.tangled.graph.collaborator",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {add_collab_tok}")),
            )
            .await;
        assert_eq!(add_collab.status, StatusCode::OK);

        // Granting admin as member -> 400 InvalidGrant; banning admin -> 403
        // Forbidden
        let grant_adm_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "grant-adm",
        );
        let grant_adm = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.member",
                        "rkey": h.alice.as_str(),
                        "record": {}
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {grant_adm_tok}")),
            )
            .await;
        assert_eq!(grant_adm.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&grant_adm.body).unwrap()["error"],
            "InvalidGrant"
        );

        let ban_adm_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "ban-adm",
        );
        let ban_adm = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.block",
                        "rkey": h.alice.as_str(),
                        "record": {}
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ban_adm_tok}")),
            )
            .await;
        assert_eq!(ban_adm.status, StatusCode::FORBIDDEN);

        // Admin bans Bob -> cascades collaborator removal and blocks Bob's
        // actions
        let ban_bob_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "ban-bob",
        );
        let ban_bob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.block",
                        "rkey": h.bob.as_str(),
                        "record": { "reason": "abuse" }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ban_bob_tok}")),
            )
            .await;
        assert_eq!(ban_bob.status, StatusCode::OK);

        // Collaborator record was cascaded/deleted
        assert!(
            h.meta
                .record(
                    &RepoDid::new(&alice_repo).unwrap(),
                    &prusik_social::collaborator_collection(),
                    &RecordRkey::new(h.bob.as_str()).unwrap()
                )
                .await
                .unwrap()
                .is_none()
        );

        // Blocked Bob cannot createRepo -> 403 Blocked
        let bob_cr3 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-3",
        );
        let blocked_cr = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "blocked-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr3}")),
            )
            .await;
        assert_eq!(blocked_cr.status, StatusCode::FORBIDDEN);
        assert_eq!(
            serde_json::from_slice::<Value>(&blocked_cr.body).unwrap()["error"],
            "Blocked"
        );
    });
}

#[test]
fn m3_storage_quota_enforced_across_push_lfs_and_blobs() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(256),
                max_owner_bytes: Some(512),
            };
        });
        let repo_did = h.create_repo("quota-repo", false, "q-cr").await;

        // 1. Small blob upload (20 bytes) succeeds & syncs repo storage bytes
        let blob_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "q-blob-1",
        );
        let ok_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", vec![b'a'; 20])
                    .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok1}"))
                    .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(ok_blob.status, StatusCode::OK);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 20);

        // 2. Oversized blob (300 bytes > 256 limit) -> 507 QuotaExceeded
        let blob_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "q-blob-2",
        );
        let over_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", vec![b'b'; 300])
                    .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok2}"))
                    .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(over_blob.status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            serde_json::from_slice::<Value>(&over_blob.body).unwrap()["error"],
            "QuotaExceeded"
        );

        // 3. Small LFS PUT (100 bytes) succeeds & records lfs_objects; 200-byte
        //    LFS PUT exceeds 256
        let lfs_small = vec![b'x'; 100];
        let lfs_small_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_small));
        let lfs_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "q-lfs",
        );
        let lfs_ok = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{lfs_small_oid}"),
                    lfs_small,
                )
                .with_header(header::CONTENT_LENGTH, "100")
                .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(lfs_ok.status, StatusCode::OK);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 120);

        let lfs_big = vec![b'y'; 200];
        let lfs_big_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_big));
        let lfs_over = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{lfs_big_oid}"),
                    lfs_big,
                )
                .with_header(header::CONTENT_LENGTH, "200")
                .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(lfs_over.status, StatusCode::INSUFFICIENT_STORAGE);

        // 4. Oversized git-receive-pack (> remaining quota) -> 507
        //    QuotaExceeded
        let mut big_blob = vec![0u8; 300];
        prusik_ports::Entropy::fill_bytes(&SeededEntropy::new(42), &mut big_blob).unwrap();
        let big_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let (pack, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, &big_blob)]).unwrap();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                big_oid
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_over = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(push_over.status, StatusCode::INSUFFICIENT_STORAGE);
    });
}

#[test]
fn m3_local_fork_external_import_retry_and_import_status() {
    block_on(async {
        let h = Harness::new();

        // Build a commit + pack for local fork and mock external remote server
        let readme = b"hello from upstream\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, readme);
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 README.md\0");
        tree.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = format!(
            "tree {tree_oid}\nauthor Alice <a@example.com> 1780000000 +0000\ncommitter Alice <a@example.com> 1780000000 +0000\n\ninitial\n"
        )
        .into_bytes();
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, readme.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        )
        .unwrap();

        // 1. Seed a local public repo and fork it via `sourceTangled`
        let src_did = h.create_repo("upstream", false, "fk-src").await;
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                commit_oid
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &src_did,
            "org.tangled.git.receivePack",
            "fk-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{src_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let fork_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "fk-bob",
        );
        let fork_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "my-fork",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceTangled",
                            "did": src_did,
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {fork_tok}")),
            )
            .await;
        assert_eq!(
            fork_resp.status,
            StatusCode::OK,
            "body: {:?}",
            fork_resp.body
        );
        let fork_did = serde_json::from_slice::<Value>(&fork_resp.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Forked repo has README.md & import status = "present"
        let status_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={fork_did}")),
            )
            .await;
        assert_eq!(status_resp.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&status_resp.body).unwrap()["status"],
            "present"
        );
        let blob_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(blob_resp.body.as_ref(), readme);

        // 2. Private local fork into public -> 400 InvalidRequest
        let priv_src = h.create_repo("priv-src", true, "fk-priv-src").await;
        let bad_priv_fork = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "fk-priv-bad",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.createRepo",
                        serde_json::to_vec(&json!({
                            "name": "leaked-fork",
                            "private": false,
                            "source": {
                                "$type": "org.tangled.repo.defs#sourceTangled",
                                "did": priv_src,
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bad_priv_fork}")),
                )
                .await
                .status,
            StatusCode::BAD_REQUEST
        );

        // 3. External source validation: reject query/fragment, reject ':' in
        //    Basic user, reject creds into public
        for (idx, bad_uri, priv_flag) in [
            ("1", "https://git.example.com/org/repo.git?foo=1", false),
            ("2", "https://git.example.com/org/repo.git#frag", false),
            (
                "3",
                "https://user%3Acolon:pass@git.example.com/org/repo.git",
                true,
            ),
            ("4", "https://user:pass@git.example.com/org/repo.git", false),
        ] {
            let tok = h.jwt(
                &h.alice_signer,
                &h.alice,
                h.service.knot_id().as_str(),
                "org.tangled.repo.createRepo",
                &format!("ext-bad-{idx}"),
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.createRepo",
                        serde_json::to_vec(&json!({
                            "name": format!("bad-ext-{idx}"),
                            "private": priv_flag,
                            "source": {
                                "$type": "org.tangled.repo.defs#sourceExternal",
                                "uri": bad_uri,
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(
                resp.status,
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }

        // 4. Mock external Smart HTTP v2 remote: fail first, then retryImport
        //    succeeds!
        let fail_remote = Arc::new(AtomicBool::new(true));
        let fail_flag = Arc::clone(&fail_remote);
        let remote_pack = pack.clone();
        h.http.set_custom(move |req| {
            if req.url.host_str() != Some("git.remote.example") {
                return None;
            }
            if fail_flag.load(Ordering::SeqCst) {
                return Some(Ok(HttpResponse {
                    status: StatusCode::BAD_GATEWAY,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"upstream down"),
                }));
            }
            if req.url.path().ends_with("/info/refs") {
                let mut body = Vec::new();
                write_str(&mut body, "# service=git-upload-pack\n").unwrap();
                write_flush(&mut body);
                write_str(&mut body, "version 2\n").unwrap();
                write_str(&mut body, "ls-refs=unborn\n").unwrap();
                write_str(&mut body, "fetch=shallow\n").unwrap();
                write_str(&mut body, "object-format=sha1\n").unwrap();
                write_flush(&mut body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(body),
                }));
            }
            if req.url.path().ends_with("/git-upload-pack") {
                let req_str = String::from_utf8_lossy(req.body.as_ref().unwrap());
                let mut body = Vec::new();
                if req_str.contains("command=ls-refs") {
                    write_str(
                        &mut body,
                        &format!("{commit_oid} HEAD symref-target:refs/heads/main\n"),
                    )
                    .unwrap();
                    write_str(&mut body, &format!("{commit_oid} refs/heads/main\n")).unwrap();
                    write_flush(&mut body);
                } else {
                    write_str(&mut body, "packfile\n").unwrap();
                    prusik_git::write_band_chunks(
                        &mut body,
                        prusik_git::SidebandChannel::Data,
                        &remote_pack,
                    );
                    write_flush(&mut body);
                }
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(body),
                }));
            }
            None
        });

        let imp_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "ext-imp-1",
        );
        let imp1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mirrored",
                        "private": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://gituser:secretpass@git.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {imp_tok1}")),
            )
            .await;
        assert_eq!(imp1.status, StatusCode::OK);
        let imp_did = serde_json::from_slice::<Value>(&imp1.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Owner sees status="failed" with reason; userinfo must NOT be
        // persisted in ImportState
        let st_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &imp_did,
            "org.tangled.repo.getImportStatus",
            "st-1",
        );
        let st_failed = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={imp_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {st_tok}")),
            )
            .await;
        assert_eq!(st_failed.status, StatusCode::OK);
        let st_val: Value = serde_json::from_slice(&st_failed.body).unwrap();
        assert_eq!(st_val["status"], "failed");
        assert!(st_val["reason"].as_str().is_some());
        let persisted_state = h
            .meta
            .get_import_state(&RepoDid::new(&imp_did).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!persisted_state.source_url.contains("secretpass"));

        // Now bring mock remote online and replay via `retryImport: true`
        fail_remote.store(false, Ordering::SeqCst);
        let retry_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "ext-imp-retry",
        );
        let retried = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mirrored",
                        "private": true,
                        "retryImport": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://gituser:freshpass@git.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {retry_tok}")),
            )
            .await;
        assert_eq!(retried.status, StatusCode::OK);

        let st_ok = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={imp_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {st_tok}")),
            )
            .await;
        assert_eq!(
            serde_json::from_slice::<Value>(&st_ok.body).unwrap()["status"],
            "present"
        );
    });
}

#[test]
fn m3_handover_foster_and_signed_ack() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.legacy_admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.legacy_admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin.create_repo("handover-demo", false, "ho-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Register repo DID doc on foster pointing to origin's signing key
        foster.http.register_actor_with_pds(
            &repo_did_str,
            "handover.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // 1. Seed shadow repo on foster via legacy Basic admin
        let seed_resp = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "owner": origin.alice.as_str(),
                            "name": "handover-demo",
                        },
                        "records": [{
                            "collection": "org.tangled.track.ticket",
                            "rkey": "3lubrptx57d22",
                            "value": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Seeded ticket"
                            }
                        }]
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(
            seed_resp.status,
            StatusCode::OK,
            "body: {:?}",
            seed_resp.body
        );

        // Foster uploadBlob & reMintShadow
        let f_blob = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    b"foster-blob".to_vec(),
                )
                .with_query(format!("repoDid={repo_did_str}"))
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                )
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(f_blob.status, StatusCode::OK);

        let f_remint = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(f_remint.status, StatusCode::OK);

        // 2. Foster ackHandover rejects tampered signature with 403 Forbidden
        let bad_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64]);
        let bad_ack = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": "org.tangled.temp.handover.ack.v1",
                    "repoDid": repo_did_str,
                    "records": 1,
                    "ackedAt": origin.now_secs,
                    "signature": bad_sig,
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(bad_ack.status, StatusCode::FORBIDDEN);

        // 3. Wire origin's MockHttp to capture foster ack, first failing
        //    transiently to verify Pending + 409 conflict + cancel
        let ack_payload = Arc::new(Mutex::new(Option::<Bytes>::None));
        let fail_ack = Arc::new(AtomicBool::new(true));
        let ack_cap = Arc::clone(&ack_payload);
        let fail_ack_flag = Arc::clone(&fail_ack);
        origin.http.set_custom(move |req| {
            if req.url.host_str() != Some("foster.example.com") {
                return None;
            }
            if req.url.path() == "/xrpc/org.tangled.knot.describeKnot" {
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({
                            "did": "did:web:foster.example.com",
                            "version": "v0.1.0",
                            "capabilities": ["tangled1.0", "knot-foster"],
                        }))
                        .unwrap(),
                    ),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.temp.server.ackHandover" {
                *ack_cap.lock().unwrap() = req.body.clone();
                let status = if fail_ack_flag.load(Ordering::SeqCst) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                return Some(Ok(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            None
        });

        let ho_tok1 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-1",
        );
        let ho_running = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok1}")),
            )
            .await;
        assert_eq!(ho_running.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&ho_running.body).unwrap()["state"],
            "running"
        );

        // Feed the exact origin-signed ackHandover payload directly into foster
        // -> 200 {} & Acked!
        let signed_body = ack_payload.lock().unwrap().clone().unwrap();
        let foster_ack_ok = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                signed_body.clone(),
            ))
            .await;
        assert_eq!(
            foster_ack_ok.status,
            StatusCode::OK,
            "body: {:?}",
            foster_ack_ok.body
        );
        assert_eq!(
            foster
                .meta
                .get_handover(&repo_did)
                .await
                .unwrap()
                .unwrap()
                .phase,
            HandoverPhase::Acked
        );

        // Re-delivering same ack is idempotent -> 200 {}
        let foster_ack_dup = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                signed_body,
            ))
            .await;
        assert_eq!(foster_ack_dup.status, StatusCode::OK);

        // Second handoverRepo while Pending -> 409 HandoverConflict
        let ho_tok2 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-2",
        );
        let ho_conflict = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok2}")),
            )
            .await;
        assert_eq!(ho_conflict.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(&ho_conflict.body).unwrap()["error"],
            "HandoverConflict"
        );

        // cancelHandover transitions Pending -> Cancelled
        let cancel_tok = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.cancelHandover",
            "ho-cancel",
        );
        let cancelled = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.cancelHandover",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cancel_tok}")),
            )
            .await;
        assert_eq!(cancelled.status, StatusCode::OK);
        assert_eq!(
            origin
                .meta
                .get_handover(&repo_did)
                .await
                .unwrap()
                .unwrap()
                .phase,
            HandoverPhase::Cancelled
        );

        // Retry with healthy foster -> Completed ("done")
        fail_ack.store(false, Ordering::SeqCst);
        let ho_tok3 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-3",
        );
        let ho_done = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok3}")),
            )
            .await;
        assert_eq!(ho_done.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&ho_done.body).unwrap()["state"],
            "done"
        );
    });
}

struct MockOffload {
    ingest_calls: AtomicI64,
    compact_calls: AtomicI64,
    saw_ingest_snapshot: Mutex<bool>,
    saw_ingest_staging_key: Mutex<bool>,
    saw_compact_snapshot: Mutex<bool>,
    expected_oid: Oid,
}

impl ComputeOffload for MockOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        self.ingest_calls.fetch_add(1, Ordering::SeqCst);
        *self.saw_ingest_snapshot.lock().unwrap() = req.git_snapshot.is_some();
        *self.saw_ingest_staging_key.lock().unwrap() = req.staging_key.is_some();
        let byte_size = req
            .pack_bytes
            .as_ref()
            .map(|b| b.len() as u64)
            .unwrap_or(128);
        let oid = self.expected_oid;
        let repo_did = req.repo_did;
        Box::pin(async move {
            Ok(PreparedPackSummary {
                pack_id: "offload-pack-1".into(),
                byte_size,
                object_count: 1,
                pack_key: Some(format!("packs/{repo_did}/offload-pack-1.pack")),
                objects: vec![PackLocation {
                    oid,
                    kind: ObjectKind::Commit,
                    pack_id: "offload-pack-1".into(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                commits: Vec::new(),
            })
        })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
        *self.saw_compact_snapshot.lock().unwrap() = req.git_snapshot.is_some();
        let oid = self.expected_oid;
        Box::pin(async move {
            Ok(CompactionSummary {
                new_pack_id: Some("offload-l1".into()),
                packs_merged: 1,
                packs_retired: 1,
                objects_kept: 1,
                objects_pruned: 0,
                bytes_written: 1024,
                bytes_reclaimed: 0,
                swap_tx: Some(CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "offload-l1".into(),
                        level: 1,
                        byte_size: 1024,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_780_000_000,
                    },
                    new_objects: vec![PackLocation {
                        oid,
                        kind: ObjectKind::Commit,
                        pack_id: "offload-l1".into(),
                        pack_offset: 12,
                        compressed_len: 10,
                        uncompressed_len: 20,
                        delta_base: None,
                    }],
                    retire_pack_ids: vec!["offload-pack-1".into()],
                    retiring_at: UnixSeconds::new(1_780_000_900),
                }),
            })
        })
    }

    fn run_heavy_read<'a>(
        &'a self,
        _req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }
}

struct ExpandingOffload {
    oid: Oid,
    reported_bytes: u64,
    objects: Arc<MemObjects>,
}

impl ComputeOffload for ExpandingOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        let oid = self.oid;
        let byte_size = self.reported_bytes;
        let pack_key = format!("packs/{}/expanded-p1.pack", req.repo_did);
        let objects = Arc::clone(&self.objects);
        Box::pin(async move {
            objects
                .put(
                    &pack_key,
                    Bytes::from_static(b"EXPANDED-PACK"),
                    PutOptions::default(),
                )
                .await?;
            Ok(PreparedPackSummary {
                pack_id: "expanded-p1".into(),
                byte_size,
                object_count: 1,
                pack_key: Some(pack_key),
                objects: vec![PackLocation {
                    oid,
                    kind: ObjectKind::Commit,
                    pack_id: "expanded-p1".into(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                commits: Vec::new(),
            })
        })
    }

    fn run_compaction<'a>(
        &'a self,
        _req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }

    fn run_heavy_read<'a>(
        &'a self,
        _req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }
}

#[test]
fn m3_lsm_compaction_preserves_keep_refs_and_compute_offload() {
    block_on(async {
        // Part 1: Inline LSM compaction triggers scheduling and strictly
        // preserves `refs/tngl/keep/*`
        let h = Harness::with_config(|cfg| {
            cfg.compaction_policy = prusik_git::CompactionPolicy {
                min_l0_packs: 2,
                max_l0_bytes: 32 * 1024 * 1024,
                retire_grace_secs: 900,
            };
        });
        let repo_did_str = h.create_repo("compact-repo", false, "cmp-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let mk_commit = |filename: &str, content: &[u8], msg: &str| {
            let b_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, content);
            let mut tree = Vec::new();
            tree.extend_from_slice(format!("100644 {filename}\0").as_bytes());
            tree.extend_from_slice(b_oid.as_bytes());
            let t_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
            let commit = format!(
                "tree {t_oid}\nauthor Alice <a@example.com> 1780000000 +0000\ncommitter Alice <a@example.com> 1780000000 +0000\n\n{msg}\n"
            )
            .into_bytes();
            let c_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
            let (pack, _) = write_pack_from_objects(
                ObjectFormat::Sha1,
                &[
                    (ObjectKind::Blob, content),
                    (ObjectKind::Tree, &tree),
                    (ObjectKind::Commit, &commit),
                ],
            )
            .unwrap();
            (c_oid, pack)
        };

        let (c1, pack1) = mk_commit("a.txt", b"v1", "c1");
        let (c2, pack2) = mk_commit("b.txt", b"v2", "c2");
        let (keep_c, pack_keep) = mk_commit("keep.txt", b"pinned-by-keep-ref", "keep");

        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "cmp-push",
        );
        // Push 1 (main -> c1)
        let mut body1 = Vec::new();
        write_str(
            &mut body1,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c1
            ),
        )
        .unwrap();
        write_flush(&mut body1);
        body1.extend_from_slice(&pack1);
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), body1)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Push 2 (force-replace main c1 -> c2 so c1 becomes an unreachable
        // orphan!)
        let mut body2 = Vec::new();
        write_str(
            &mut body2,
            &format!("{c1} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut body2);
        body2.extend_from_slice(&pack2);
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), body2)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Verify min_l0_packs=2 scheduled compaction automatically after push 2
        assert!(
            h.meta
                .repos
                .lock()
                .unwrap()
                .get(&repo_did)
                .unwrap()
                .compaction_scheduled
                >= 1
        );

        // Also pin `keep_c` ONLY under `refs/tngl/keep/patch-1`
        let keep_ingested = prusik_git::ingest_pack(
            &pack_keep,
            "keep-l0",
            ObjectFormat::Sha1,
            h.service.config().pack_limits,
            None,
            &[keep_c],
        )
        .await
        .unwrap();
        h.meta
            .commit_push(
                &repo_did,
                PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/tngl/keep/patch-1").unwrap(),
                        transition: RefTransition::Create { new: keep_c },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: "keep-l0".into(),
                        level: 0,
                        byte_size: keep_ingested.pack_bytes.len() as u64,
                        object_count: keep_ingested.object_count,
                        inline_bytes: Some(keep_ingested.pack_bytes),
                        state: PackState::Active,
                        created_at_secs: h.now_secs,
                    }),
                    objects: keep_ingested.objects,
                    commits: keep_ingested.commits,
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        let summary = h.service.run_compaction(&repo_did).await.unwrap();
        assert!(summary.new_pack_id.is_some());
        assert_eq!(summary.packs_retired, 3);
        assert!(
            summary.objects_pruned >= 3,
            "orphan c1 tree/blob/commit must be pruned"
        );
        assert_eq!(
            summary.objects_kept, 6,
            "c2 (3 objs) + keep_c (3 objs) must survive"
        );

        // Verify `keep_c` commit & blob survived in the compacted L1 pack,
        // orphan `c1` was pruned, and public `main` (`c2`) reads via getBlob!
        let hosted = h.registry.get_repo(&repo_did).await.unwrap().unwrap();
        let reader = h.service.pack_reader(&hosted);
        assert!(reader.read(&keep_c, 1024 * 1024).await.unwrap().is_some());
        let keep_blob_oid =
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"pinned-by-keep-ref");
        let (kind, bytes) = reader
            .read(&keep_blob_oid, 1024 * 1024)
            .await
            .unwrap()
            .expect("keep blob must survive compaction");
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(bytes.as_ref(), b"pinned-by-keep-ref");
        assert!(
            reader.read(&c1, 1024 * 1024).await.unwrap().is_none(),
            "unreachable orphan commit must be pruned"
        );

        let main_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did_str}&ref=main&path=b.txt")),
            )
            .await;
        assert_eq!(main_blob.status, StatusCode::OK);
        assert_eq!(main_blob.body.as_ref(), b"v2");

        // Part 2: ComputeOffload delegation for heavy pack ingest & compaction
        let offload = Arc::new(MockOffload {
            ingest_calls: AtomicI64::new(0),
            compact_calls: AtomicI64::new(0),
            saw_ingest_snapshot: Mutex::new(false),
            saw_ingest_staging_key: Mutex::new(false),
            saw_compact_snapshot: Mutex::new(false),
            expected_oid: c1,
        });
        let offload_clone = Arc::clone(&offload);
        let h_off = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_clone);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let off_did_str = h_off.create_repo("heavy-repo", false, "off-cr").await;
        let off_did = RepoDid::new(&off_did_str).unwrap();
        let off_tok = h_off.jwt(
            &h_off.alice_signer,
            &h_off.alice,
            &off_did_str,
            "org.tangled.git.receivePack",
            "off-push",
        );
        let mut off_body = Vec::new();
        write_str(
            &mut off_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c1
            ),
        )
        .unwrap();
        write_flush(&mut off_body);
        off_body.extend_from_slice(&pack1);
        let off_push = h_off
            .service
            .handle_http(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), off_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            )
            .await;
        assert_eq!(off_push.status, StatusCode::OK);
        assert_eq!(offload.ingest_calls.load(Ordering::SeqCst), 1);
        assert!(*offload.saw_ingest_snapshot.lock().unwrap());
        assert!(*offload.saw_ingest_staging_key.lock().unwrap());
        // Staging pack must be cleaned up immediately after ingest completes.
        assert!(
            h_off
                .service
                .objects
                .list("staging/packs/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        let off_cmp = h_off.service.run_compaction(&off_did).await.unwrap();
        assert_eq!(offload.compact_calls.load(Ordering::SeqCst), 1);
        assert!(*offload.saw_compact_snapshot.lock().unwrap());
        assert_eq!(off_cmp.new_pack_id.as_deref(), Some("offload-l1"));
        assert!(
            off_cmp.swap_tx.is_none(),
            "swap_tx must be applied and consumed by run_compaction"
        );
        let off_packs = h_off.meta.list_packs(&off_did).await.unwrap();
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-l1" && p.state == PackState::Active),
            "apply_compaction must install offload-l1 into authoritative meta"
        );
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-pack-1" && p.state != PackState::Active),
            "apply_compaction must retire old L0 pack"
        );

        // Part 3: Streaming receive-pack prepare/commit helpers (unauth rejects
        // without staging; valid commit updates refs, emits pushEvent, enforces
        // reserved ref ACLs and CAS conflict safety).
        let unauth_err = h_off
            .service
            .prepare_streaming_receive_pack(CoreRequest::post(
                format!("/{off_did_str}/git-receive-pack"),
                Vec::new(),
            ))
            .await
            .unwrap_err();
        assert_eq!(unauth_err.status, StatusCode::UNAUTHORIZED);
        assert!(
            h_off
                .service
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "unauthorized prepare must never stage a snapshot in ObjectStore"
        );

        let plan = h_off
            .service
            .prepare_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            )
            .await
            .unwrap();
        assert_eq!(plan.repo_did, off_did);
        assert!(
            plan.snapshot_key
                .starts_with(&format!("staging/snapshots/{off_did}/"))
        );
        let staged_json = h_off
            .service
            .objects
            .get(&plan.snapshot_key)
            .await
            .unwrap()
            .expect("snapshot written to ObjectStore");
        let staged_snap: RepoGitSnapshot = serde_json::from_slice(&staged_json).unwrap();
        assert_eq!(
            staged_snap
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c1)
        );

        // Unpack error produces standard Git pkt-line unpack report without
        // mutating refs.
        let unpack_err_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: Vec::new(),
                    caps: ReceivePackCapsDto {
                        report_status: true,
                        ..ReceivePackCapsDto::default()
                    },
                    push_options: Vec::new(),
                    pack: None,
                    unpack_error: Some("missing delta base".into()),
                },
            )
            .await;
        assert_eq!(unpack_err_resp.status, StatusCode::OK);
        let unpack_err_text = String::from_utf8_lossy(&unpack_err_resp.body);
        assert!(unpack_err_text.contains("unpack missing delta base"));
        assert!(unpack_err_text.contains("ng refs/heads/main unpack failed"));

        // Reserved ref ACL enforcement + successful non-atomic commit.
        let commit_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![
                        prusik_ports::RefUpdate {
                            name: RefName::new("refs/tngl/forged").unwrap(),
                            transition: RefTransition::Create { new: c2 },
                        },
                        prusik_ports::RefUpdate {
                            name: RefName::new("refs/heads/main").unwrap(),
                            transition: RefTransition::Advance { old: c1, new: c2 },
                        },
                    ],
                    rejected_commands: vec![RejectedRefCommand {
                        raw_ref: "refs/heads/bad..name".into(),
                        reason: "invalid ref name".into(),
                    }],
                    caps: ReceivePackCapsDto {
                        report_status: true,
                        ..ReceivePackCapsDto::default()
                    },
                    push_options: vec!["ci.skip".into()],
                    pack: Some(PreparedPackSummary {
                        pack_id: "stream-p1".into(),
                        byte_size: 256,
                        object_count: 1,
                        pack_key: Some(format!("packs/{off_did}/stream-p1.pack")),
                        objects: vec![PackLocation {
                            oid: c2,
                            kind: ObjectKind::Commit,
                            pack_id: "stream-p1".into(),
                            pack_offset: 12,
                            compressed_len: 20,
                            uncompressed_len: 40,
                            delta_base: None,
                        }],
                        commits: Vec::new(),
                    }),
                    unpack_error: None,
                },
            )
            .await;
        assert_eq!(commit_resp.status, StatusCode::OK);
        let commit_text = String::from_utf8_lossy(&commit_resp.body);
        assert!(commit_text.contains("unpack ok"));
        assert!(commit_text.contains("ng refs/tngl/forged ref namespace is reserved by knot"));
        assert!(commit_text.contains("ng refs/heads/bad..name invalid ref name"));
        assert!(commit_text.contains("ok refs/heads/main"));
        assert_eq!(
            h_off
                .meta
                .list_refs(&off_did)
                .await
                .unwrap()
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c2)
        );
        assert!(
            !h_off
                .meta
                .list_refs(&off_did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/tngl/forged").unwrap())
        );

        // Stale CAS commit fails cleanly and reports ng.
        let cas_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: Vec::new(),
                    caps: ReceivePackCapsDto {
                        report_status: true,
                        ..ReceivePackCapsDto::default()
                    },
                    push_options: Vec::new(),
                    pack: None,
                    unpack_error: None,
                },
            )
            .await;
        assert_eq!(cas_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&cas_resp.body).contains("ng refs/heads/main"));

        // Part 4: In-WASM gzip decompression ceiling (64 MiB cap on
        // `wasm_fast_path` with compute offload) AND post-ingest storage quota
        // check on thin-pack expansion (with uncommitted R2 pack cleanup).
        let wasm_offload = Arc::new(MockOffload {
            ingest_calls: AtomicI64::new(0),
            compact_calls: AtomicI64::new(0),
            saw_ingest_snapshot: Mutex::new(false),
            saw_ingest_staging_key: Mutex::new(false),
            saw_compact_snapshot: Mutex::new(false),
            expected_oid: c1,
        });
        let h_wasm = Harness::with_config(move |cfg| {
            cfg.pack_limits = prusik_types::PackLimits::wasm_fast_path();
            cfg.compute_offload = Some(wasm_offload);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let wasm_did_str = h_wasm.create_repo("wasm-gzip-cap", false, "wgz-cr").await;
        let wasm_tok = h_wasm.jwt(
            &h_wasm.alice_signer,
            &h_wasm.alice,
            &wasm_did_str,
            "org.tangled.git.receivePack",
            "wgz-push",
        );

        // Compress 65 MiB of zeros (~65 KiB on the wire) to prove in-WASM
        // `decode_git_request_body` stops at 64 MiB with 413 instead of
        // inflating up to `native_default()` (1 GiB).
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::fast());
        let zero_chunk = vec![0u8; 1024 * 1024];
        for _ in 0..65 {
            gz_bomb.write_all(&zero_chunk).unwrap();
        }
        let gz_bomb_bytes = gz_bomb.finish().unwrap();
        assert!(gz_bomb_bytes.len() < 1024 * 1024);

        let bomb_resp = h_wasm
            .service
            .handle_http(
                CoreRequest::post(format!("/{wasm_did_str}/git-receive-pack"), gz_bomb_bytes)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {wasm_tok}"))
                    .with_header(header::CONTENT_ENCODING, "gzip"),
            )
            .await;
        assert_eq!(bomb_resp.status, StatusCode::PAYLOAD_TOO_LARGE);

        // Post-ingest quota enforcement on expanded offloaded pack: incoming
        // raw pack fits within quota (2048 bytes), but expanded self-contained
        // pack (4096 bytes) exceeds quota -> rejected and R2 pack cleaned up!
        let quota_objects = Arc::new(MemObjects::default());
        let expanding = Arc::new(ExpandingOffload {
            oid: c1,
            reported_bytes: 4096,
            objects: Arc::clone(&quota_objects),
        });
        let h_quota = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(expanding);
            cfg.compute_offload_threshold_bytes = 1;
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2048),
                max_owner_bytes: None,
            };
        });
        // Re-wire service to share `quota_objects` with `ExpandingOffload`.
        let quota_service = KnotService::new(
            h_quota.service.config().clone(),
            Arc::clone(&quota_objects),
            Arc::clone(&h_quota.meta),
            Arc::clone(&h_quota.registry),
            Arc::clone(&h_quota.firehose),
            Arc::clone(&h_quota.http),
            Arc::clone(&h_quota.service.clock),
            Arc::new(SeededEntropy::new(99)),
            Arc::clone(&h_quota.knot_signer),
        )
        .unwrap();
        let q_create_tok = h_quota.jwt(
            &h_quota.alice_signer,
            &h_quota.alice,
            quota_service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "qexp-cr",
        );
        let q_create = quota_service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "quota-expand" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {q_create_tok}")),
            )
            .await;
        assert_eq!(q_create.status, StatusCode::OK);
        let q_did = serde_json::from_slice::<Value>(&q_create.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let q_push_tok = h_quota.jwt(
            &h_quota.alice_signer,
            &h_quota.alice,
            &q_did,
            "org.tangled.git.receivePack",
            "qexp-push",
        );
        let mut q_body = Vec::new();
        write_str(
            &mut q_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c1
            ),
        )
        .unwrap();
        write_flush(&mut q_body);
        q_body.extend_from_slice(&pack1);
        assert!(pack1.len() < 2048);

        let q_push = quota_service
            .handle_http(
                CoreRequest::post(format!("/{q_did}/git-receive-pack"), q_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {q_push_tok}")),
            )
            .await;
        assert_eq!(q_push.status, StatusCode::INSUFFICIENT_STORAGE);
        // Uncommitted expanded pack must be cleaned up from ObjectStore!
        assert!(
            quota_objects
                .head(&format!("packs/{q_did}/expanded-p1.pack"))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn m3_audit_private_repo_defaults_and_indexer_spindle_write_link_isolation() {
    block_on(async {
        let trusted_idx = ServiceDid::new("did:web:trusted-idx.example.com").unwrap();
        let trusted_acc = AccountDid::from(&trusted_idx);
        let trusted_signer = K256Signer::from_slice(&[41u8; 32]).unwrap();

        let narrow_idx = ServiceDid::new("did:web:narrow-idx.example.com").unwrap();
        let narrow_acc = AccountDid::from(&narrow_idx);
        let narrow_signer = K256Signer::from_slice(&[42u8; 32]).unwrap();

        let spindle_did = ServiceDid::new("did:web:spindle-ci.example.com").unwrap();
        let spindle_acc = AccountDid::from(&spindle_did);
        let spindle_signer = K256Signer::from_slice(&[43u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![trusted_idx.clone()];
        });
        h.http.register_actor(
            trusted_acc.as_str(),
            "trusted-idx.example.com",
            &trusted_signer,
        );
        h.http.register_actor(
            narrow_acc.as_str(),
            "narrow-idx.example.com",
            &narrow_signer,
        );
        h.http.register_actor(
            spindle_acc.as_str(),
            "spindle-ci.example.com",
            &spindle_signer,
        );

        // Create private repo naming the spindle + a public repo for contrast
        let create_priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit1-cr-priv",
        );
        let priv_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "priv-guarded",
                        "private": true,
                        "spindle": spindle_did.as_str(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_priv_tok}")),
            )
            .await;
        assert_eq!(priv_resp.status, StatusCode::OK);
        let priv_did_str = serde_json::from_slice::<Value>(&priv_resp.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        let pub_did_str = h.create_repo("pub-default", false, "audit1-cr-pub").await;
        let pub_did = RepoDid::new(&pub_did_str).unwrap();

        // 1. Private repos MUST default to ContributionPolicy::Collaborators
        //    (public repos default to Anyone).
        assert_eq!(
            h.registry
                .get_repo(&priv_did)
                .await
                .unwrap()
                .unwrap()
                .contribution_policy,
            ContributionPolicy::Collaborators
        );
        assert_eq!(
            h.registry
                .get_repo(&pub_did)
                .await
                .unwrap()
                .unwrap()
                .contribution_policy,
            ContributionPolicy::Anyone
        );
        let manifest_rec = h
            .meta
            .record(
                &priv_did,
                &RecordCollection::new("org.tangled.repo.manifest").unwrap(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        let manifest_json = prusik_atrepo::ipld_to_json(&decode_cbor(&manifest_rec.body).unwrap());
        assert_eq!(manifest_json["contributionPolicy"], "collaborators");

        // Push a commit so getTree / submitPatch have real git objects
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c2
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.git.receivePack",
            "audit1-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{priv_did_str}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Install a per-repo `org.tangled.space.indexer.allow` record for
        // `narrow_idx` permitting ONLY `org.tangled.space.listRepoOps`.
        let allow_ipld = prusik_atrepo::json_to_ipld(&json!({
            "$type": "org.tangled.space.indexer.allow",
            "lxm": ["org.tangled.space.listRepoOps"],
            "ttl": 86_400,
        }))
        .unwrap();
        let allow_cbor = prusik_atrepo::encode(&allow_ipld).unwrap();
        let allow_body = prusik_types::RecordBody::new(allow_cbor).unwrap();
        let allow_cid = allow_body.cid();
        let allow_write = RecordWrite {
            collection: RecordCollection::new("org.tangled.space.indexer.allow").unwrap(),
            rkey: RecordRkey::new(narrow_idx.as_str()).unwrap(),
            swap: SwapCondition::Any,
            kind: RecordWriteKind::Put {
                cid: allow_cid,
                body: Bytes::from(allow_body.into_bytes()),
            },
            social: None,
        };
        let prepared = h
            .service
            .prepare_at_commit(
                &priv_did,
                Visibility::Private,
                std::slice::from_ref(&allow_write),
            )
            .await
            .unwrap();
        h.meta
            .commit_records(
                &priv_did,
                RecordCommitTx {
                    writes: vec![allow_write],
                    at_commit: prepared.signed,
                    outbox: prepared.outbox,
                },
            )
            .await
            .unwrap();

        // Grant active leases for both trusted & narrow indexers
        let rl_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "audit1-rl",
        );
        let rl_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_tok}")),
            )
            .await;
        assert_eq!(rl_resp.status, StatusCode::OK, "body: {:?}", rl_resp.body);

        // 2. Neither leased trusted indexer nor named spindle may mint links,
        //    mint tokens, write social records, upload blobs, or submit patches
        //    on the private repo!
        for (label, signer, actor) in [
            ("indexer", &trusted_signer, &trusted_acc),
            ("spindle", &spindle_signer, &spindle_acc),
        ] {
            let link_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.repo.mintLink",
                &format!("audit1-ml-{label}"),
            );
            let ml = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.mintLink",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "method": "org.tangled.git.getTree",
                            "params": { "repo": priv_did_str },
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {link_tok}")),
                )
                .await;
            assert_eq!(
                ml.status,
                StatusCode::NOT_FOUND,
                "{label} must not mintLink on private repo"
            );

            let mt_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.repo.mintToken",
                &format!("audit1-mt-{label}"),
            );
            let mt = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.mintToken",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "aud": spindle_did.as_str(),
                            "lxm": "org.tangled.ci.getPipeline",
                            "exp": h.now_secs + 30,
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mt_tok}")),
                )
                .await;
            assert_eq!(
                mt.status,
                StatusCode::NOT_FOUND,
                "{label} must not mintToken on private repo"
            );

            let cr_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "com.atproto.repo.createRecord",
                &format!("audit1-cr-{label}"),
            );
            let cr = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/com.atproto.repo.createRecord",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "collection": "org.tangled.track.ticket",
                            "record": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Unauthorized write"
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {cr_tok}")),
                )
                .await;
            assert_eq!(
                cr.status,
                StatusCode::BAD_REQUEST,
                "{label} must not createRecord on private repo"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&cr.body).unwrap()["error"],
                "RepoNotFound"
            );

            let up_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "com.atproto.repo.uploadBlob",
                &format!("audit1-up-{label}"),
            );
            let up = h
                .service
                .handle_http(
                    CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", b"nope".to_vec())
                        .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}"))
                        .with_header(header::CONTENT_TYPE, "text/plain"),
                )
                .await;
            assert_eq!(
                up.status,
                StatusCode::BAD_REQUEST,
                "{label} must not uploadBlob on private repo"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&up.body).unwrap()["error"],
                "RepoNotFound"
            );

            let sp_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.review.submitPatch",
                &format!("audit1-sp-{label}"),
            );
            let sp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.review.submitPatch",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "patch": {
                                "ticket": "3lubrptx57d22",
                                "base": { "oid": c1.to_hex() },
                                "head": { "oid": c2.to_hex() },
                                "sourceRepo": priv_did_str,
                                "sourceBranch": "main",
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {sp_tok}")),
                )
                .await;
            assert_eq!(
                sp.status,
                StatusCode::NOT_FOUND,
                "{label} must not submitPatch on private repo"
            );
        }

        // 3. Per-repo `org.tangled.space.indexer.allow` `lxm` list is enforced
        //    on `narrow_idx`, while `trusted_idx` retains default read access!
        let narrow_ops_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "org.tangled.space.listRepoOps",
            "audit1-n-ops",
        );
        let narrow_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_ops_tok}")),
            )
            .await;
        assert_eq!(narrow_ops.status, StatusCode::OK);

        let narrow_tree_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "org.tangled.git.getTree",
            "audit1-n-tree",
        );
        let narrow_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_tree_tok}")),
            )
            .await;
        assert_eq!(
            narrow_tree.status,
            StatusCode::NOT_FOUND,
            "narrow indexer must be denied methods not listed in allow.lxm"
        );

        let narrow_sync_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "com.atproto.sync.getRepo",
            "audit1-n-sync",
        );
        let narrow_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_sync_tok}")),
            )
            .await;
        assert_eq!(narrow_sync.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&narrow_sync.body).unwrap()["error"],
            "RepoNotFound"
        );

        let trusted_tree_tok = h.jwt(
            &trusted_signer,
            &trusted_acc,
            &priv_did_str,
            "org.tangled.git.getTree",
            "audit1-t-tree",
        );
        let trusted_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {trusted_tree_tok}")),
            )
            .await;
        assert_eq!(
            trusted_tree.status,
            StatusCode::OK,
            "trusted indexer keeps default read access"
        );
    });
}

#[test]
fn m3_audit_list_repo_ops_hides_private_vs_missing_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "audit2-cr").await;
        let missing_did = "did:plc:missingrepo00000000000000";

        // Invalid Bearer token MUST return identical 401 for BOTH missing and
        // existing private repos!
        let bad_on_priv = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, "Bearer not.a.validjwt"),
            )
            .await;
        let bad_on_missing = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={missing_did}"))
                    .with_header(header::AUTHORIZATION, "Bearer not.a.validjwt"),
            )
            .await;
        assert_eq!(bad_on_priv.status, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_on_missing.status, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_on_priv.body, bad_on_missing.body);

        // Unauthorized valid Bearer token (Bob) MUST return identical 400
        // SpaceNotFound for both!
        let bob_priv_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "org.tangled.space.listRepoOps",
            "audit2-bob-1",
        );
        let bob_miss_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            missing_did,
            "org.tangled.space.listRepoOps",
            "audit2-bob-2",
        );
        let unauth_priv = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bob_priv_tok}")),
            )
            .await;
        let unauth_missing = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={missing_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bob_miss_tok}")),
            )
            .await;
        assert_eq!(unauth_priv.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_missing.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_priv.body, unauth_missing.body);
        assert_eq!(
            serde_json::from_slice::<Value>(&unauth_priv.body).unwrap()["error"],
            "SpaceNotFound"
        );
    });
}

#[test]
fn m3_audit_reservation_survives_did_fetch_error_and_sha256_fork_import() {
    block_on(async {
        // Part A: Transient DID fetch failure or wrong DID key MUST NOT destroy
        // the caller's reservation.
        let h = Harness::new();
        let reserved_did = "did:plc:resretry1234567890abcdef";
        let reserved_typed = RepoDid::new(reserved_did).unwrap();

        let res_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "audit3-rk",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.reserveKey",
                        serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {res_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Attempt 1: DID document not yet resolvable (transient PLC outage) ->
        // 400 InvalidRequest, reservation preserved!
        let cr_fail1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-1",
        );
        let r1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_fail1}")),
            )
            .await;
        assert_eq!(r1.status, StatusCode::BAD_REQUEST);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some(),
            "transient DID fetch failure must NOT consume the reservation"
        );

        // Attempt 2: DID doc resolves with wrong key -> 400, reservation STILL
        // preserved!
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.bob_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let cr_fail2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-2",
        );
        let r2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_fail2}")),
            )
            .await;
        assert_eq!(r2.status, StatusCode::BAD_REQUEST);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some(),
            "DID key mismatch must NOT consume the reservation"
        );

        // Attempt 3: Fix DID doc to match knot key & PDS -> retry succeeds &
        // consumes reservation!
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let cr_ok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-3",
        );
        let r3 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_ok}")),
            )
            .await;
        assert_eq!(r3.status, StatusCode::OK, "body: {:?}", r3.body);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_none()
        );

        // Part B: SHA-256 external import AND SHA-256 local fork on a default
        // SHA-1 knot preserve `ObjectFormat::Sha256` end-to-end!
        assert_eq!(h.service.config().default_object_format, ObjectFormat::Sha1);
        let (_, c2_sha256, pack_sha256) = build_two_commit_pack(ObjectFormat::Sha256);
        let fail_sha256_remote = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::clone(&fail_sha256_remote);
        let remote_pack = pack_sha256.clone();
        h.http.set_custom(move |req| {
            if req.url.host_str() != Some("sha256.remote.example") {
                return None;
            }
            if fail_flag.load(Ordering::SeqCst) {
                return Some(Ok(HttpResponse {
                    status: StatusCode::BAD_GATEWAY,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"offline"),
                }));
            }
            if req.url.path().ends_with("/info/refs") {
                let mut body = Vec::new();
                write_str(&mut body, "# service=git-upload-pack\n").unwrap();
                write_flush(&mut body);
                write_str(&mut body, "version 2\n").unwrap();
                write_str(&mut body, "ls-refs=unborn\n").unwrap();
                write_str(&mut body, "fetch=shallow\n").unwrap();
                write_str(&mut body, "object-format=sha256\n").unwrap();
                write_flush(&mut body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(body),
                }));
            }
            if req.url.path().ends_with("/git-upload-pack") {
                let req_str = String::from_utf8_lossy(req.body.as_ref().unwrap());
                let mut body = Vec::new();
                if req_str.contains("command=ls-refs") {
                    write_str(
                        &mut body,
                        &format!("{c2_sha256} HEAD symref-target:refs/heads/main\n"),
                    )
                    .unwrap();
                    write_str(&mut body, &format!("{c2_sha256} refs/heads/main\n")).unwrap();
                    write_flush(&mut body);
                } else {
                    write_str(&mut body, "packfile\n").unwrap();
                    prusik_git::write_band_chunks(
                        &mut body,
                        prusik_git::SidebandChannel::Data,
                        &remote_pack,
                    );
                    write_flush(&mut body);
                }
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(body),
                }));
            }
            None
        });

        let imp256_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-imp256",
        );
        let imp256 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "sha256-imported",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {imp256_tok}")),
            )
            .await;
        assert_eq!(imp256.status, StatusCode::OK, "body: {:?}", imp256.body);
        let imp256_did_str = serde_json::from_slice::<Value>(&imp256.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let imp256_did = RepoDid::new(&imp256_did_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&imp256_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let imp256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={imp256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(imp256_blob.status, StatusCode::OK);
        assert_eq!(imp256_blob.body.as_ref(), b"# prusik\nhello tangled\n");

        // Now local-fork the SHA-256 repo on the SAME default-SHA-1 knot ->
        // inherits ObjectFormat::Sha256 and reads back cleanly!
        let fork256_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-fork256",
        );
        let fork256 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "sha256-forked",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceTangled",
                            "did": imp256_did_str,
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {fork256_tok}")),
            )
            .await;
        assert_eq!(fork256.status, StatusCode::OK, "body: {:?}", fork256.body);
        let fork256_did_str = serde_json::from_slice::<Value>(&fork256.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let fork256_did = RepoDid::new(&fork256_did_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&fork256_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let fork256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(fork256_blob.status, StatusCode::OK);
        assert_eq!(fork256_blob.body.as_ref(), b"# prusik\nhello tangled\n");

        // Format mismatch on retryImport fails cleanly without corrupting a
        // SHA-1 destination repo.
        fail_sha256_remote.store(true, Ordering::SeqCst);
        let mm_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-mm-1",
        );
        let mm1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mismatch-target",
                        "private": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://u:p@sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mm_tok1}")),
            )
            .await;
        assert_eq!(mm1.status, StatusCode::OK);
        let mm_did = serde_json::from_slice::<Value>(&mm1.body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        fail_sha256_remote.store(false, Ordering::SeqCst);
        let mm_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-mm-2",
        );
        let mm2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mismatch-target",
                        "private": true,
                        "retryImport": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://u:p@sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mm_tok2}")),
            )
            .await;
        assert_eq!(mm2.status, StatusCode::OK);
        let mm_st_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &mm_did,
            "org.tangled.repo.getImportStatus",
            "audit3-mm-st",
        );
        let mm_st = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={mm_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mm_st_tok}")),
            )
            .await;
        let mm_val: Value = serde_json::from_slice(&mm_st.body).unwrap();
        assert_eq!(mm_val["status"], "failed");
        assert!(
            mm_val["reason"]
                .as_str()
                .unwrap()
                .contains("does not match")
        );
    });
}

#[test]
fn m3_audit_handover_empty_superseded_cbor_seed_record_alias_and_retired_shadow() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.legacy_admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.legacy_admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin
            .create_repo("handover-wire", false, "audit4-cr")
            .await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // 1. Canonical DAG-CBOR encoding MUST omit `superseded` when empty.
        let cbor_none = crate::handover::encode_handover_ack_cbor(
            crate::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            None,
        )
        .unwrap();
        let cbor_empty = crate::handover::encode_handover_ack_cbor(
            crate::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            Some(&[]),
        )
        .unwrap();
        let non_empty = vec![format!("at://{repo_did_str}/org.tangled.track.ticket/1")];
        let cbor_non_empty = crate::handover::encode_handover_ack_cbor(
            crate::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            Some(&non_empty),
        )
        .unwrap();
        assert_eq!(
            cbor_none, cbor_empty,
            "empty superseded slice must encode identically to None"
        );
        assert_ne!(cbor_none, cbor_non_empty);

        foster.http.register_actor_with_pds(
            &repo_did_str,
            "handover-wire.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // 2. seedRepo accepts knot2's `record` field (plus extra knot2 fields)
        let seed_with_record = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "declaration": {
                                "owner": origin.alice.as_str(),
                                "name": "handover-wire",
                            }
                        },
                        "records": [{
                            "collection": "org.tangled.track.ticket",
                            "rkey": "3lubrptx57d23",
                            "author": origin.alice.as_str(),
                            "createdAt": origin.now_secs,
                            "record": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Knot2 wire-schema record"
                            }
                        }]
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(
            seed_with_record.status,
            StatusCode::OK,
            "body: {:?}",
            seed_with_record.body
        );
        assert!(
            foster
                .meta
                .record(
                    &repo_did,
                    &RecordCollection::new("org.tangled.track.ticket").unwrap(),
                    &RecordRkey::new("3lubrptx57d23").unwrap(),
                )
                .await
                .unwrap()
                .is_some()
        );

        // 3. Foster ackHandover with `"superseded": []` verifies signature over
        //    canonical CBOR omitting `superseded`!
        let sig = origin.knot_signer.sign_secp256k1(&cbor_none).unwrap();
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        let ack_resp = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": crate::handover::HANDOVER_ACK_CONTEXT,
                    "repoDid": repo_did_str,
                    "records": 1,
                    "ackedAt": origin.now_secs,
                    "signature": sig_b64,
                    "superseded": [],
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(ack_resp.status, StatusCode::OK, "body: {:?}", ack_resp.body);

        // 4. Once retired (`Acked`), seedRepo / uploadBlob / reMintShadow MUST
        //    refuse writes with 409 HandoverConflict!
        let seed_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "declaration": {
                                "owner": origin.alice.as_str(),
                                "name": "handover-wire",
                            }
                        },
                        "records": []
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(seed_after_ack.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(&seed_after_ack.body).unwrap()["error"],
            "HandoverConflict"
        );

        let blob_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    b"late-blob".to_vec(),
                )
                .with_query(format!("repoDid={repo_did_str}"))
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                )
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(blob_after_ack.status, StatusCode::CONFLICT);

        let remint_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(remint_after_ack.status, StatusCode::CONFLICT);
    });
}
