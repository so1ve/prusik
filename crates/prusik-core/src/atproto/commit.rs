//! ATProto v3 repository commit signing, record version stamping, transactional
//! outbox delivery, private-space write notifications, and public onboarding
//! / pushEvent emission.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use prusik_atrepo::{
    FrameOp, PushEventEdit, account_frame, commit_frame, commit_records, diff, identity_frame,
    push_event_frame, sync_frame,
};
use prusik_ports::{
    CommitHead, CommitRow, HttpRequest, OutboxEntry, PackLocation, PackMeta, PushCommitTx,
    RecordCommitResult, RecordCommitTx, RecordVersionWrite, RecordWrite, RecordWriteKind,
    RefSnapshot, RefUpdate, SignedAtCommit, SwapCondition,
};
use prusik_social::{RefsRecord, git_refs_collection, is_versioned_social_collection};
use prusik_types::{
    AccountDid, BranchName, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid,
    UnixSeconds, Visibility, WireError, lowercase_hex,
};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::KnotService;
use crate::http_types::{CoreError, CoreResult};

/// Builds a `Put` [`RecordWrite`] with empty social/version sidecars (filled in
/// by `prepare_at_commit` when applicable).
pub fn put_record_write(
    collection: RecordCollection,
    rkey: RecordRkey,
    swap: SwapCondition,
    cid: RecordCid,
    body: Bytes,
) -> RecordWrite {
    RecordWrite {
        collection,
        rkey,
        swap,
        kind: RecordWriteKind::Put { cid, body },
        social: None,
        version: None,
    }
}

/// Builds a `Delete` [`RecordWrite`] with empty social/version sidecars.
pub fn delete_record_write(
    collection: RecordCollection,
    rkey: RecordRkey,
    swap: SwapCondition,
) -> RecordWrite {
    RecordWrite {
        collection,
        rkey,
        swap,
        kind: RecordWriteKind::Delete,
        social: None,
        version: None,
    }
}

/// Computes a deterministic 40-char lowercase hex change ID matching Tangled
/// 1.0 `ChangeId` formatting.
fn compute_record_change_id(
    repo: &RepoDid,
    collection: &str,
    rkey: &str,
    rev: &str,
    cid: Option<&RecordCid>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"prusik-change-v1\0");
    hasher.update(repo.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(collection.as_bytes());
    hasher.update(b"\0");
    hasher.update(rkey.as_bytes());
    hasher.update(b"\0");
    hasher.update(rev.as_bytes());
    hasher.update(b"\0");
    match cid {
        Some(cid) => hasher.update(cid.to_string().as_bytes()),
        None => hasher.update(b"delete"),
    }
    let digest = hasher.finalize();
    lowercase_hex(&digest[..20])
}

/// Post-commit notification payload (public outbox entry or private
/// `notifyWrite` fields).
pub struct CommitNotification {
    pub rev: Tid,
    pub prev_rev: Option<Tid>,
    pub ops: Vec<FrameOp>,
    pub car_bytes: Vec<u8>,
    pub outbox: OutboxEntry,
}

/// Prepared signed ATProto commit + post-commit notification payload (tagged
/// with repository visibility so private ops stay strictly off the public
/// firehose).
pub struct PreparedAtCommit {
    pub signed: SignedAtCommit,
    pub notify: CommitNotification,
    pub last_change_id: Option<String>,
}

/// Inputs for an atomic Git ref / pack update accompanied by an updated
/// `org.tangled.git.refs/self` ATProto record commit.
pub struct RefsPushCommit {
    pub next_refs: RefSnapshot,
    pub ref_updates: Vec<RefUpdate>,
    pub new_default_branch: Option<BranchName>,
    pub pack: Option<PackMeta>,
    pub objects: Vec<PackLocation>,
    pub commits: Vec<CommitRow>,
}

impl KnotService {
    pub(crate) fn now_unix_seconds(&self) -> UnixSeconds {
        UnixSeconds::new(self.clock.now_unix_seconds())
    }

    pub(crate) fn now_rfc3339(&self) -> String {
        self.now_unix_seconds().to_rfc3339_utc()
    }

    pub(crate) fn next_tid(&self) -> Tid {
        self.tid_clock.next(self.clock.now_unix_micros())
    }

    pub(crate) fn next_tid_after(&self, prev: Option<Tid>) -> Tid {
        let now = self.clock.now_unix_micros();
        let floor = match prev {
            Some(p) => now.max(p.timestamp_micros().saturating_add(1)),
            None => now,
        };
        self.tid_clock.next(floor)
    }

    /// Builds a signed ATProto v3 commit + CAR v1 + `#commit` outbox entry from
    /// existing repo records and a batch of [`RecordWrite`] mutations, and
    /// stamps deterministic `change_id` / [`RecordVersionWrite`] metadata onto
    /// every versioned social collection entry in `writes`.
    pub(crate) async fn prepare_at_commit(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        writes: &mut [RecordWrite],
        version_stamp: Option<(&AccountDid, UnixSeconds)>,
    ) -> CoreResult<PreparedAtCommit> {
        let existing = self.meta.list_record_cids(repo).await?;
        let prev_head = self.meta.head(repo).await?;

        let mut before: BTreeMap<String, Cid> = BTreeMap::new();
        for rec in &existing {
            let key = format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str());
            before.insert(key, rec.cid.cid());
        }

        let mut after = before.clone();
        let mut fresh_owned: Vec<(Cid, Vec<u8>)> = Vec::new();
        for w in writes.iter() {
            let key = format!("{}/{}", w.collection.as_str(), w.rkey.as_str());
            match &w.kind {
                RecordWriteKind::Put { cid, body } => {
                    after.insert(key, cid.cid());
                    fresh_owned.push((cid.cid(), body.to_vec()));
                }
                RecordWriteKind::Delete => {
                    after.remove(&key);
                }
            }
        }

        let prev_rev = prev_head.as_ref().map(|h| h.head.rev);
        let prev_data = prev_head.as_ref().map(|h| h.head.data_cid.cid());
        let rev = self.next_tid_after(prev_rev);

        let default_created_at = version_stamp.map(|(_, ts)| ts.to_rfc3339_utc());
        let mut last_change_id = None;
        for w in writes.iter_mut() {
            if !is_versioned_social_collection(w.collection.as_str()) {
                continue;
            }
            let cid = match &w.kind {
                RecordWriteKind::Put { cid, .. } => Some(cid),
                RecordWriteKind::Delete => None,
            };
            let change_id = compute_record_change_id(
                repo,
                w.collection.as_str(),
                w.rkey.as_str(),
                rev.as_str(),
                cid,
            );
            if let Some(existing_ver) = w.version.as_mut() {
                if existing_ver.change_id.is_empty() {
                    existing_ver.change_id = change_id.clone();
                }
                last_change_id = Some(existing_ver.change_id.clone());
            } else if let Some((editor, _)) = version_stamp {
                let created_at = default_created_at.clone().unwrap_or_default();
                w.version = Some(RecordVersionWrite {
                    change_id: change_id.clone(),
                    editor: editor.clone(),
                    created_at,
                });
                last_change_id = Some(change_id);
            }
        }

        let fresh_refs: Vec<(&Cid, &[u8])> = fresh_owned
            .iter()
            .map(|(cid, bytes)| (cid, bytes.as_slice()))
            .collect();
        let committed = commit_records(
            repo.as_str(),
            rev.as_str(),
            &after,
            &fresh_refs,
            self.signer.as_ref(),
        )?;

        let ops = diff(&before, &after);
        let data_cid = RecordCid::new(committed.data)
            .ok_or_else(|| CoreError::new(WireError::internal("invalid MST root CID")))?;
        let commit_cid = committed.commit.cid();
        let head = CommitHead {
            cid: committed.commit.record_cid,
            rev,
            data_cid,
        };
        let signed = SignedAtCommit {
            head,
            commit_bytes: Bytes::from(committed.commit.bytes),
        };

        let time = self.now_rfc3339();
        let frame = commit_frame(
            0,
            repo.as_str(),
            commit_cid,
            rev.as_str(),
            prev_rev.as_ref().map(Tid::as_str),
            committed.car.clone(),
            &ops,
            prev_data,
            &time,
        )?;
        let outbox = OutboxEntry {
            repo_did: repo.clone(),
            rev,
            visibility,
            frame: Bytes::from(frame),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: self.clock.now_unix_seconds(),
        };

        Ok(PreparedAtCommit {
            signed,
            notify: CommitNotification {
                rev,
                prev_rev,
                ops,
                car_bytes: committed.car,
                outbox,
            },
            last_change_id,
        })
    }

    /// Atomically commits `writes` to `repo` (stamping versioned social records
    /// when `version_stamp` is `Some`) and delivers post-commit notifications
    /// (public onboarding/firehose or private `notifyWrite`).
    pub(crate) async fn commit_records_and_notify(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        mut writes: Vec<RecordWrite>,
        version_stamp: Option<(&AccountDid, UnixSeconds)>,
        onboarding: bool,
    ) -> CoreResult<(RecordCommitResult, Option<String>)> {
        let prepared = self
            .prepare_at_commit(repo, visibility, &mut writes, version_stamp)
            .await?;
        let res = self
            .meta
            .commit_records(
                repo,
                RecordCommitTx {
                    writes,
                    at_commit: prepared.signed,
                    outbox: Some(prepared.notify.outbox.clone()),
                },
            )
            .await?;
        self.deliver_post_commit(repo, visibility, prepared.notify, onboarding)
            .await;
        Ok((res, prepared.last_change_id))
    }

    /// Builds the `org.tangled.git.refs/self` record update, signed ATProto
    /// commit, and [`PushCommitTx`] for a Git ref/pack mutation.
    pub(crate) async fn prepare_refs_push_tx(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        push: RefsPushCommit,
    ) -> CoreResult<(RecordCid, PushCommitTx, CommitNotification)> {
        let refs_record = RefsRecord::from_snapshot(&push.next_refs);
        let refs_body = refs_record.to_record_body()?;
        let refs_cid = refs_body.cid();
        let mut writes = vec![put_record_write(
            git_refs_collection(),
            RecordRkey::self_key(),
            SwapCondition::Any,
            refs_cid,
            Bytes::from(refs_body.into_bytes()),
        )];
        let prepared = self
            .prepare_at_commit(repo, visibility, &mut writes, None)
            .await?;
        let tx = PushCommitTx {
            ref_updates: push.ref_updates,
            new_default_branch: push.new_default_branch,
            pack: push.pack,
            objects: push.objects,
            commits: push.commits,
            record_writes: writes,
            at_commit: Some(prepared.signed),
            outbox: Some(prepared.notify.outbox.clone()),
        };
        Ok((refs_cid, tx, prepared.notify))
    }

    /// Commits a Git ref/pack update + `org.tangled.git.refs/self` record and
    /// delivers post-commit notifications.
    pub(crate) async fn commit_refs_push(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        push: RefsPushCommit,
    ) -> CoreResult<RecordCid> {
        let (refs_cid, tx, notify) = self.prepare_refs_push_tx(repo, visibility, push).await?;
        self.meta.commit_push(repo, tx).await?;
        self.deliver_commit_notifications(repo, visibility, &notify)
            .await;
        Ok(refs_cid)
    }

    /// Emits a signed `org.tangled.git.pushEvent` frame for public repositories
    /// (no-op for private repositories).
    pub(crate) async fn emit_push_event_best_effort(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        pusher: &AccountDid,
        updates: &[RefUpdate],
        push_options: &[String],
    ) {
        if visibility != Visibility::Public {
            return;
        }
        let edits: Vec<PushEventEdit> = updates
            .iter()
            .map(|upd| PushEventEdit {
                name: upd.name.as_str().to_owned(),
                old: upd.transition.old_oid().map(Oid::to_hex),
                new: upd.transition.new_oid().map(Oid::to_hex),
            })
            .collect();
        let push_rev = self.next_tid();
        let time = self.now_rfc3339();
        let opts_slice = (!push_options.is_empty()).then_some(push_options);
        self.deliver_public_frame_best_effort(
            repo,
            &push_rev,
            "pushEvent",
            push_event_frame(
                0,
                repo.as_str(),
                pusher.as_str(),
                &edits,
                &time,
                opts_slice,
                self.signer.as_ref(),
            ),
        )
        .await;
    }

    /// Best-effort delivery of a single public outbox frame to [`FirehoseHub`].
    ///
    /// Never delivers frames for private repositories. Leaves the entry pending
    /// in the outbox if the firehose hub fails transiently so background
    /// outbox flushers can retry idempotently.
    pub(crate) async fn try_deliver_public_outbox(&self, entry: &OutboxEntry) {
        if entry.visibility != Visibility::Public {
            return;
        }
        match self
            .firehose
            .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame.clone())
            .await
        {
            Ok(_) => {
                if let Err(err) = self
                    .meta
                    .mark_outbox_delivered(&entry.repo_did, &entry.rev)
                    .await
                {
                    tracing::warn!(
                        repo = %entry.repo_did,
                        rev = %entry.rev,
                        error = %err,
                        "failed to mark public outbox entry delivered"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %entry.repo_did,
                    rev = %entry.rev,
                    error = %err,
                    "best-effort public outbox delivery failed; will retry via outbox"
                );
            }
        }
    }

    /// Delivers post-commit notifications according to repository visibility:
    /// public repos emit to [`FirehoseHub`] via outbox; private repos deliver
    /// `notifyWrite` to actively leased indexers and never touch Firehose.
    pub(crate) async fn deliver_commit_notifications(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        notify: &CommitNotification,
    ) {
        if visibility == Visibility::Public {
            self.try_deliver_public_outbox(&notify.outbox).await;
        } else {
            self.notify_private_write(
                repo,
                notify.rev,
                notify.prev_rev,
                &notify.ops,
                &notify.car_bytes,
            )
            .await;
        }
    }

    /// Dispatches either full public onboarding (`#identity`, `#account`,
    /// `#commit`, `#sync`, crawler ping) or standard visibility-aware commit
    /// notifications.
    pub(crate) async fn deliver_post_commit(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        notify: CommitNotification,
        onboarding: bool,
    ) {
        if onboarding && visibility == Visibility::Public {
            self.emit_public_repo_onboarding(repo, notify.rev, notify.car_bytes, &notify.outbox)
                .await;
        } else {
            self.deliver_commit_notifications(repo, visibility, &notify)
                .await;
        }
    }

    /// Best-effort delivery of a standalone public firehose frame (`#identity`,
    /// `#account`, `#sync`, `pushEvent`), logging a warning on failure.
    pub(crate) async fn deliver_public_frame_best_effort(
        &self,
        repo: &RepoDid,
        rev: &Tid,
        kind: &'static str,
        frame: Result<Vec<u8>, prusik_atrepo::AtrepoError>,
    ) {
        match frame {
            Ok(bytes) => {
                if let Err(err) = self
                    .firehose
                    .deliver_public_frame(repo, rev, Bytes::from(bytes))
                    .await
                {
                    tracing::warn!(
                        repo = %repo,
                        rev = %rev,
                        frame_kind = kind,
                        error = %err,
                        "best-effort public firehose frame delivery failed"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    rev = %rev,
                    frame_kind = kind,
                    error = %err,
                    "failed to encode public firehose frame"
                );
            }
        }
    }

    /// Emits `#identity`, `#account(active=true)`, `#commit`, and `#sync`
    /// public onboarding frames for a newly created or newly published public
    /// repository.
    async fn emit_public_repo_onboarding(
        &self,
        repo: &RepoDid,
        commit_rev: Tid,
        car_bytes: Vec<u8>,
        commit_outbox: &OutboxEntry,
    ) {
        let time = self.now_rfc3339();
        let id_rev = self.next_tid();
        self.deliver_public_frame_best_effort(
            repo,
            &id_rev,
            "identity",
            identity_frame(0, repo.as_str(), &time),
        )
        .await;
        let acc_rev = self.next_tid();
        self.deliver_public_frame_best_effort(
            repo,
            &acc_rev,
            "account",
            account_frame(0, repo.as_str(), true, None, &time),
        )
        .await;
        self.try_deliver_public_outbox(commit_outbox).await;
        let sync_rev = self.next_tid();
        self.deliver_public_frame_best_effort(
            repo,
            &sync_rev,
            "sync",
            sync_frame(0, repo.as_str(), commit_rev.as_str(), car_bytes, &time),
        )
        .await;
        self.notify_crawlers_best_effort().await;
    }

    async fn notify_crawlers_best_effort(&self) {
        if self.config.crawlers.is_empty() {
            return;
        }
        let body = match serde_json::to_vec(&serde_json::json!({
            "hostname": self.config.hostname,
        })) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(error = %err, "failed to serialize requestCrawl payload");
                return;
            }
        };
        for crawler in &self.config.crawlers {
            let base = crawler.trim_end_matches('/');
            let url = match Url::parse(&format!("{base}/xrpc/com.atproto.sync.requestCrawl")) {
                Ok(url) => url,
                Err(err) => {
                    tracing::warn!(crawler = %crawler, error = %err, "ignoring invalid crawler URL");
                    continue;
                }
            };
            let mut req = HttpRequest::post(url, Bytes::from(body.clone()));
            req.headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            match self.http.execute(req).await {
                Ok(resp) if !resp.status.is_success() => {
                    tracing::warn!(
                        crawler = %crawler,
                        status = resp.status.as_u16(),
                        "crawler requestCrawl returned non-success status"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        crawler = %crawler,
                        error = %err,
                        "best-effort crawler requestCrawl notification failed"
                    );
                }
            }
        }
    }
}
