//! ATProto v3 repository commit signing, transactional outbox delivery,
//! private-space write notifications, and public onboarding frame emission.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use prusik_atrepo::{
    FrameOp, account_frame, commit_frame, commit_records, diff, identity_frame, sync_frame,
};
use prusik_ports::{
    CommitHead, HttpRequest, OutboxEntry, RecordWrite, RecordWriteKind, SignedAtCommit,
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

impl KnotService {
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
        let existing = self.meta.list_record_cids(repo).await?;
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
        )?;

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
        )?;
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
    pub(crate) async fn emit_public_repo_onboarding(
        &self,
        repo: &RepoDid,
        commit_rev: Tid,
        car_bytes: Vec<u8>,
        commit_outbox: Option<&OutboxEntry>,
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
        if let Some(outbox) = commit_outbox {
            self.try_deliver_public_outbox(outbox).await;
        }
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
