//! ATProto v3 repository commit signing, transactional outbox delivery,
//! private-space write notifications, and public onboarding frame emission.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use prusik_atrepo::{
    FrameOp, account_frame, commit_frame, commit_records, diff, identity_frame, sync_frame,
};
use prusik_ports::{
    Clock, CommitHead, Entropy, FirehoseHub, HttpClient, HttpRequest, ObjectStore, OutboxEntry,
    RecordWrite, RecordWriteKind, RegistryStore, RepoMetaStore, SignedAtCommit, Signer,
};
use prusik_types::{RecordCid, RepoDid, Tid, UnixSeconds, Visibility, WireError};
use url::Url;

use crate::KnotService;
use crate::http_types::{CoreError, CoreResult};

/// Post-commit notification payload (public outbox entry or private
/// `notifyWrite` fields).
pub struct CommitNotification {
    pub rev: Tid,
    pub prev_rev: Option<Tid>,
    pub ops: Vec<FrameOp>,
    pub car_bytes: Vec<u8>,
    pub outbox: Option<OutboxEntry>,
}

/// Prepared signed ATProto commit + post-commit notification payload (tagged
/// with repository visibility so private ops stay strictly off the public
/// firehose).
pub struct PreparedAtCommit {
    pub signed: SignedAtCommit,
    pub notify: CommitNotification,
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    pub(crate) fn now_unix_seconds(&self) -> UnixSeconds {
        UnixSeconds::new(self.clock.now_unix_seconds())
    }

    pub(crate) fn now_rfc3339(&self) -> String {
        prusik_reads::format_rfc3339(self.now_unix_seconds(), 0)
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

    /// Builds a signed ATProto v3 commit + CAR v1 + optional public `#commit`
    /// outbox entry from existing repo records and a batch of [`RecordWrite`]
    /// mutations.
    pub(crate) async fn prepare_at_commit(
        &self,
        repo: &RepoDid,
        visibility: Visibility,
        writes: &[RecordWrite],
    ) -> CoreResult<PreparedAtCommit> {
        let existing = self.meta.all_records(repo).await?;
        let prev_head = self.meta.head(repo).await?;

        let mut before: BTreeMap<String, Cid> = BTreeMap::new();
        for rec in &existing {
            let key = format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str());
            before.insert(key, rec.cid.cid());
        }

        let mut after = before.clone();
        let mut fresh_owned: Vec<(Cid, Vec<u8>)> = Vec::new();
        for w in writes {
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
        )
        .map_err(|err| {
            CoreError::new(WireError::internal(format!("ATProto commit failed: {err}")))
        })?;

        let ops = diff(&before, &after);
        let data_cid = RecordCid::new(committed.data)
            .ok_or_else(|| CoreError::new(WireError::internal("invalid MST root CID")))?;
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
            committed.commit.cid,
            rev.as_str(),
            prev_rev.as_ref().map(Tid::as_str),
            committed.car.clone(),
            &ops,
            prev_data,
            &time,
        )
        .map_err(|err| {
            CoreError::new(WireError::internal(format!(
                "commit frame encoding failed: {err}"
            )))
        })?;
        let outbox = Some(OutboxEntry {
            repo_did: repo.clone(),
            rev,
            visibility,
            frame: Bytes::from(frame),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: self.clock.now_unix_seconds(),
        });

        Ok(PreparedAtCommit {
            signed,
            notify: CommitNotification {
                rev,
                prev_rev,
                ops,
                car_bytes: committed.car,
                outbox,
            },
        })
    }

    /// Best-effort delivery of a single public outbox frame to [`FirehoseHub`].
    ///
    /// Never delivers frames for private repositories. Leaves the entry pending
    /// in the outbox if the firehose hub fails transiently so
    /// [`Self::flush_outbox`] can retry idempotently.
    pub(crate) async fn try_deliver_public_outbox(&self, entry: &OutboxEntry) {
        if entry.visibility != Visibility::Public {
            return;
        }
        if self
            .firehose
            .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame.clone())
            .await
            .is_ok()
        {
            let _ = self
                .meta
                .mark_outbox_delivered(&entry.repo_did, &entry.rev)
                .await;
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
            if let Some(outbox) = notify.outbox.as_ref() {
                self.try_deliver_public_outbox(outbox).await;
            }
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

    /// Retries delivery of all pending public outbox frames for `repo`
    /// idempotently.
    ///
    /// Returns the number of frames successfully delivered and marked complete.
    pub async fn flush_outbox(&self, repo: &RepoDid) -> CoreResult<usize> {
        let pending = self.meta.outbox_pending(repo, 256).await?;
        let mut delivered = 0usize;
        for entry in pending {
            if entry.delivered || entry.visibility != Visibility::Public {
                continue;
            }
            self.firehose
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await?;
            self.meta
                .mark_outbox_delivered(&entry.repo_did, &entry.rev)
                .await?;
            delivered += 1;
        }
        Ok(delivered)
    }

    /// Emits `#identity`, `#account(active=true)`, `#commit`, and `#sync`
    /// public onboarding frames for a newly created or newly published public
    /// repository.
    pub(crate) async fn emit_public_repo_onboarding(
        &self,
        repo: &RepoDid,
        commit_rev: Tid,
        car_bytes: Vec<u8>,
        commit_outbox: Option<&OutboxEntry>,
    ) {
        let time = self.now_rfc3339();
        let id_rev = self.next_tid();
        if let Ok(frame) = identity_frame(0, repo.as_str(), &time) {
            let _ = self
                .firehose
                .deliver_public_frame(repo, &id_rev, Bytes::from(frame))
                .await;
        }
        let acc_rev = self.next_tid();
        if let Ok(frame) = account_frame(0, repo.as_str(), true, None, &time) {
            let _ = self
                .firehose
                .deliver_public_frame(repo, &acc_rev, Bytes::from(frame))
                .await;
        }
        if let Some(outbox) = commit_outbox {
            self.try_deliver_public_outbox(outbox).await;
        }
        let sync_rev = self.next_tid();
        if let Ok(frame) = sync_frame(0, repo.as_str(), commit_rev.as_str(), car_bytes, &time) {
            let _ = self
                .firehose
                .deliver_public_frame(repo, &sync_rev, Bytes::from(frame))
                .await;
        }
        self.notify_crawlers_best_effort().await;
    }

    async fn notify_crawlers_best_effort(&self) {
        if self.config.crawlers.is_empty() {
            return;
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "hostname": self.config.hostname,
        }))
        .unwrap_or_default();
        for crawler in &self.config.crawlers {
            let base = crawler.trim_end_matches('/');
            let Ok(url) = Url::parse(&format!("{base}/xrpc/com.atproto.sync.requestCrawl")) else {
                continue;
            };
            let mut req = HttpRequest::post(url, Bytes::from(body.clone()));
            req.headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            let _ = self.http.execute(req).await;
        }
    }
}
