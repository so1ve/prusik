//! Acyclic ATProto v3 repository commit signing, record version stamping,
//! atomic record/push commits, and public outbox / firehose / crawler delivery.
//!
//! Private-space `notifyWrite` delivery intentionally lives in Layer 3
//! (`domain::spaces`) so [`commit_records`] and [`commit_refs_push`] return
//! [`CommittedRecords`] / [`CommittedPush`] without importing `space` or any
//! domain module.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use prusik_atrepo::{
    AtrepoError, CommitFrameParams, FrameOp, PushEventEdit, PushEventFrameParams, account_frame,
    commit_frame, commit_records as build_at_commit, diff, identity_frame, push_event_frame,
    sync_frame,
};
use prusik_ports::{
    CommitHead, CommitRow, OutboxEntry, PackLocation, PackMeta, PushCommitTx, RecordCommitResult,
    RecordCommitTx, RecordVersionWrite, RecordWrite, RecordWriteKind, RefSnapshot, RefUpdate,
    RepoPatch, SignedAtCommit, SwapCondition, decode_staged_pack_index_ndjson,
};
use prusik_protocol::xrpc::types::RequestCrawlInput;
use prusik_protocol::xrpc::{RequestCrawl, XrpcAuth};
use prusik_social::{RefsRecord, git_refs_collection, is_versioned_social_collection};
use prusik_types::{
    AccountDid, BranchName, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid,
    UnixSeconds, Visibility, WireError, lowercase_hex,
};
use sha2::{Digest, Sha256};
use url::Url;

use crate::KnotService;
use crate::http_types::CoreResult;

/// Builds a `Put` [`RecordWrite`] with empty social/version sidecars (filled in
/// by [`prepare_at_commit`] when applicable).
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
    pub index_key: Option<String>,
}

/// Result of an atomic ATProto record commit returned by [`commit_records`].
///
/// When `visibility == Visibility::Public`, public firehose/outbox delivery has
/// already been performed best-effort. When `visibility ==
/// Visibility::Private`, callers in Layer 3 (`domain::spaces`) may pass
/// `notify` to private-space webhook delivery.
pub struct CommittedRecords {
    pub result: RecordCommitResult,
    pub visibility: Visibility,
    pub notify: CommitNotification,
    pub last_change_id: Option<String>,
}

/// Result of an atomic Git ref/pack push commit returned by
/// [`commit_refs_push`].
///
/// Public outbox/firehose delivery has already run best-effort when
/// `visibility == Visibility::Public`; private repositories receive `notify`
/// for Layer 3 private-space webhook delivery.
pub struct CommittedPush {
    pub refs_cid: RecordCid,
    pub visibility: Visibility,
    pub notify: CommitNotification,
}

/// Builds a signed ATProto v3 commit + CAR v1 + `#commit` outbox entry from
/// existing repo records and a batch of [`RecordWrite`] mutations, and stamps
/// deterministic `change_id` / [`RecordVersionWrite`] metadata onto every
/// versioned social collection entry in `writes`.
pub async fn prepare_at_commit(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    writes: &mut [RecordWrite],
    version_stamp: Option<(&AccountDid, UnixSeconds)>,
) -> CoreResult<PreparedAtCommit> {
    let existing = svc.meta.list_record_cids(repo).await?;
    let prev_head = svc.meta.head(repo).await?;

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
    let rev = svc.next_tid_after(prev_rev);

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
    let committed = build_at_commit(
        repo.as_str(),
        rev.as_str(),
        &after,
        &fresh_refs,
        svc.signer.as_ref(),
    )?;

    let ops = diff(&before, &after);
    let data_cid = RecordCid::new(committed.data)
        .ok_or_else(|| WireError::internal("invalid MST root CID"))?;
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

    let time = svc.now_rfc3339();
    let frame = commit_frame(CommitFrameParams {
        seq: 0,
        repo: repo.as_str(),
        commit: commit_cid,
        rev: rev.as_str(),
        since: prev_rev.as_ref().map(Tid::as_str),
        blocks: &committed.car,
        ops: &ops,
        prev_data,
        time: &time,
    })?;
    let outbox = OutboxEntry {
        repo_did: repo.clone(),
        rev,
        visibility,
        frame: Bytes::from(frame),
        delivered: false,
        attempts: 0,
        next_retry_at_secs: svc.clock.now_unix_seconds(),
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
/// when `version_stamp` is `Some`), optionally applies `repo_patch` to both
/// [`prusik_ports::RepoMetaStore`] and [`prusik_ports::RegistryStore`], and
/// delivers public outbox/firehose frames when `visibility ==
/// Visibility::Public`.
///
/// Private repositories never emit to the public firehose; callers inspect the
/// returned [`CommittedRecords`] to deliver private-space `notifyWrite`
/// webhooks.
pub async fn commit_records(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    mut writes: Vec<RecordWrite>,
    version_stamp: Option<(&AccountDid, UnixSeconds)>,
    repo_patch: Option<RepoPatch>,
    onboarding: bool,
) -> CoreResult<CommittedRecords> {
    let prepared = prepare_at_commit(svc, repo, visibility, &mut writes, version_stamp).await?;
    let result = svc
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

    if let Some(patch) = repo_patch {
        svc.meta.update_repo(repo, patch.clone()).await?;
        svc.registry.update_repo(repo, patch).await?;
    }

    if visibility == Visibility::Public {
        deliver_public_commit(svc, repo, &prepared.notify, onboarding).await;
    }

    Ok(CommittedRecords {
        result,
        visibility,
        notify: prepared.notify,
        last_change_id: prepared.last_change_id,
    })
}

/// Builds the `org.tangled.git.refs/self` record update, signed ATProto commit,
/// and [`PushCommitTx`] for a Git ref/pack mutation.
pub async fn prepare_refs_push_tx(
    svc: &KnotService,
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
    let prepared = prepare_at_commit(svc, repo, visibility, &mut writes, None).await?;
    let tx = PushCommitTx {
        ref_updates: push.ref_updates,
        new_default_branch: push.new_default_branch,
        pack: push.pack,
        objects: push.objects,
        commits: push.commits,
        record_writes: writes,
        at_commit: Some(prepared.signed),
        outbox: Some(prepared.notify.outbox.clone()),
        index_key: push.index_key,
    };

    Ok((refs_cid, tx, prepared.notify))
}

/// Commits a Git ref/pack update + `org.tangled.git.refs/self` record and
/// delivers the public outbox frame when `visibility == Visibility::Public`.
pub async fn commit_refs_push(
    svc: &KnotService,
    repo: &RepoDid,
    visibility: Visibility,
    push: RefsPushCommit,
) -> CoreResult<CommittedPush> {
    let (refs_cid, mut tx, notify) = prepare_refs_push_tx(svc, repo, visibility, push).await?;
    if !svc.meta.supports_staged_indexes()
        && let Some(index_key) = tx.index_key.take()
    {
        let pack_id = tx
            .pack
            .as_ref()
            .map(|p| p.pack_id.as_str())
            .ok_or_else(|| {
                WireError::internal("staged pack index key present without pack metadata")
            })?;
        let bytes = svc.objects.get(&index_key).await?.ok_or_else(|| {
            WireError::not_found(format!("staged pack index object {index_key:?} not found"))
        })?;
        let (objects, commits) = decode_staged_pack_index_ndjson(pack_id, &bytes)?;
        tx.objects = objects;
        tx.commits = commits;
    }
    let _ = svc.meta.commit_push(repo, tx).await?;
    if visibility == Visibility::Public {
        deliver_public_commit(svc, repo, &notify, false).await;
    }

    Ok(CommittedPush {
        refs_cid,
        visibility,
        notify,
    })
}

/// Delivers either full public onboarding (`#identity`,
/// `#account(active=true)`, `#commit`, `#sync`, crawler ping) or the standard
/// public `#commit` outbox entry.
pub async fn deliver_public_commit(
    svc: &KnotService,
    repo: &RepoDid,
    notify: &CommitNotification,
    onboarding: bool,
) {
    if notify.outbox.visibility != Visibility::Public {
        return;
    }
    if onboarding {
        let time = svc.now_rfc3339();
        let id_rev = svc.next_tid();
        deliver_public_frame_best_effort(
            svc,
            repo,
            &id_rev,
            "identity",
            identity_frame(0, repo.as_str(), &time),
        )
        .await;
        let acc_rev = svc.next_tid();
        deliver_public_frame_best_effort(
            svc,
            repo,
            &acc_rev,
            "account",
            account_frame(0, repo.as_str(), true, None, &time),
        )
        .await;
        try_deliver_public_outbox(svc, &notify.outbox).await;
        let sync_rev = svc.next_tid();
        deliver_public_frame_best_effort(
            svc,
            repo,
            &sync_rev,
            "sync",
            sync_frame(
                0,
                repo.as_str(),
                notify.rev.as_str(),
                notify.car_bytes.clone(),
                &time,
            ),
        )
        .await;
        notify_crawlers_best_effort(svc).await;
    } else {
        try_deliver_public_outbox(svc, &notify.outbox).await;
    }
}

/// Best-effort delivery of a standalone public firehose frame (`#identity`,
/// `#account`, `#sync`, `pushEvent`), logging a warning on failure.
pub async fn deliver_public_frame_best_effort(
    svc: &KnotService,
    repo: &RepoDid,
    rev: &Tid,
    kind: &'static str,
    frame: Result<Vec<u8>, AtrepoError>,
) {
    match frame {
        Ok(bytes) => {
            if let Err(err) = svc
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

/// Best-effort delivery of a single public outbox frame to
/// [`prusik_ports::FirehoseHub`].
///
/// Never delivers frames for private repositories. Leaves the entry pending in
/// the outbox if the firehose hub fails transiently so background outbox
/// flushers can retry idempotently.
pub async fn try_deliver_public_outbox(svc: &KnotService, entry: &OutboxEntry) {
    if entry.visibility != Visibility::Public {
        return;
    }
    match svc
        .firehose
        .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame.clone())
        .await
    {
        Ok(_) => {
            if let Err(err) = svc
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

/// Emits a signed `org.tangled.git.pushEvent` frame for public repositories
/// (no-op for private repositories).
pub async fn emit_push_event_best_effort(
    svc: &KnotService,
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
    let push_rev = svc.next_tid();
    let time = svc.now_rfc3339();
    deliver_public_frame_best_effort(
        svc,
        repo,
        &push_rev,
        "pushEvent",
        push_event_frame(
            PushEventFrameParams {
                seq: 0,
                repo: repo.as_str(),
                pusher: pusher.as_str(),
                edits: &edits,
                time: &time,
                options: push_options,
            },
            svc.signer.as_ref(),
        ),
    )
    .await;
}

/// Best-effort notification to configured ATProto relay crawlers via
/// `POST /xrpc/com.atproto.sync.requestCrawl`.
pub async fn notify_crawlers_best_effort(svc: &KnotService) {
    if svc.config.crawlers.is_empty() {
        return;
    }
    let input = RequestCrawlInput {
        hostname: svc.config.hostname.clone(),
    };
    for crawler in &svc.config.crawlers {
        let base_url = match Url::parse(crawler) {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(
                    crawler = %crawler,
                    error = %err,
                    "ignoring invalid crawler URL"
                );
                continue;
            }
        };
        let client = match svc.xrpc(base_url) {
            Ok(client) => client,
            Err(err) => {
                tracing::warn!(
                    crawler = %crawler,
                    error = %err,
                    "ignoring invalid crawler base URL"
                );
                continue;
            }
        };
        if let Err(err) = client
            .call_raw::<RequestCrawl>(&input, XrpcAuth::None)
            .await
        {
            tracing::warn!(
                crawler = %crawler,
                error = %err,
                "best-effort crawler requestCrawl notification failed"
            );
        }
    }
}
