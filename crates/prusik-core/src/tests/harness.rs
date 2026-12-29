use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::decode_frame;
use prusik_git::{compute_object_oid, write_pack_from_objects};
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow,
    CompactionSwapTx, FirehoseFrame, FirehoseHub, GitMetaReader, HandoverRecord, HostedRepo,
    HttpClient, HttpRequest, HttpResponse, ImportState, InviteCodeRecord, KeyReservation, ListPage,
    ListRecordsQuery, ManualClock, MemberRecord, NotifyRegistration, ObjectMeta, ObjectStore,
    OutboxEntry, PackLocation, PackMeta, PackState, PortError, PrivateOp, PrivateOpsPage,
    PushCommitResult, PushCommitTx, PutOptions, RecordCommitResult, RecordCommitTx,
    RecordWriteKind, RefSnapshot, RegistryStore, RepoGitSnapshot, RepoListPage, RepoMetaStore,
    RepoPatch, SeededEntropy, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BlobCid, ObjectFormat, ObjectKind, Oid, RecordCollection,
    RecordRkey, RefName, RefTransition, RepoDid, RepoRole, ServiceDid, Sha256Digest, StorageUsage,
    Tid, UnixSeconds, Visibility,
};
use serde_json::{Value, json};
use url::Url;

use crate::{CoreRequest, KnotConfig, KnotService};

// ---------------------------------------------------------------------------
// Minimal in-memory test fakes for all prusik-ports traits
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct MemObjects(pub(super) Mutex<BTreeMap<String, Bytes>>);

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
pub(super) struct MemRegistry {
    pub(super) repos: Mutex<BTreeMap<RepoDid, HostedRepo>>,
    pub(super) deleted: Mutex<HashSet<RepoDid>>,
    pub(super) jtis: Mutex<HashSet<(AccountDid, String)>>,
    pub(super) invites: Mutex<BTreeMap<String, InviteCodeRecord>>,
    pub(super) members: Mutex<BTreeMap<AccountDid, MemberRecord>>,
    pub(super) blocked: Mutex<BTreeMap<AccountDid, BlockRecord>>,
    pub(super) reservations: Mutex<BTreeMap<RepoDid, KeyReservation>>,
    pub(super) notify_targets: Mutex<Vec<NotifyRegistration>>,
    pub(super) repo_bytes: Mutex<BTreeMap<RepoDid, u64>>,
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

pub(super) struct RepoState {
    pub(super) hosted: HostedRepo,
    pub(super) refs: BTreeMap<RefName, Oid>,
    pub(super) packs: Vec<PackMeta>,
    pub(super) objects: HashMap<Oid, PackLocation>,
    pub(super) commits: HashMap<Oid, CommitRow>,
    pub(super) records: BTreeMap<(RecordCollection, RecordRkey), StoredRecord>,
    pub(super) social: BTreeMap<(RecordCollection, RecordRkey), SocialIndexEntry>,
    pub(super) head: Option<SignedAtCommit>,
    pub(super) blobs: BTreeMap<BlobCid, StoredBlobMeta>,
    pub(super) lfs_objects: BTreeMap<Sha256Digest, u64>,
    pub(super) outbox: Vec<OutboxEntry>,
    pub(super) jtis: HashSet<(AccountDid, String)>,
    pub(super) leases: BTreeMap<ServiceDid, SpaceLease>,
    pub(super) import_state: Option<ImportState>,
    pub(super) handover: Option<HandoverRecord>,
    pub(super) compaction_scheduled: u32,
}

#[derive(Default)]
pub(super) struct MemMeta {
    pub(super) repos: Mutex<HashMap<RepoDid, RepoState>>,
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

pub(super) type CustomHttpHandler =
    Box<dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync>;

pub(super) struct MockHttp {
    pub(super) did_docs: Mutex<HashMap<String, Vec<u8>>>,
    pub(super) pds_declarations: Mutex<HashSet<String>>,
    pub(super) recorded: Mutex<Vec<HttpRequest>>,
    pub(super) custom: Mutex<Option<CustomHttpHandler>>,
}

impl MockHttp {
    pub(super) fn new() -> Self {
        Self {
            did_docs: Mutex::new(HashMap::new()),
            pds_declarations: Mutex::new(HashSet::new()),
            recorded: Mutex::new(Vec::new()),
            custom: Mutex::new(None),
        }
    }

    pub(super) fn set_custom<F>(&self, handler: F)
    where
        F: Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync + 'static,
    {
        *self.custom.lock().unwrap() = Some(Box::new(handler));
    }

    pub(super) fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.register_actor_with_pds(did, handle, signer, "https://pds.example.com", None);
    }

    pub(super) fn register_actor_with_pds(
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

pub(super) type TestKnot = KnotService<
    MemObjects,
    MemMeta,
    MemRegistry,
    MemFirehose,
    MockHttp,
    ManualClock,
    SeededEntropy,
    K256Signer,
>;

pub(super) struct Harness {
    pub(super) service: TestKnot,
    pub(super) firehose: Arc<MemFirehose>,
    pub(super) meta: Arc<MemMeta>,
    pub(super) registry: Arc<MemRegistry>,
    pub(super) http: Arc<MockHttp>,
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

    pub(super) fn jwt(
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
        let val: Value = serde_json::from_slice(&resp.body).unwrap();
        val["did"].as_str().unwrap().to_owned()
    }
}

pub(super) fn build_two_commit_pack(format: ObjectFormat) -> (Oid, Oid, Bytes) {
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

pub(super) fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}
