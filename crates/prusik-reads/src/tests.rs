use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Read as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use flate2::read::GzDecoder;
use futures::executor::block_on;
use http::StatusCode;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, HostedRepo,
    ListRecordsQuery, ManualClock, OutboxEntry, PackLocation, PackMeta, PortError, PrivateOpsPage,
    PushCommitResult, PushCommitTx, RecordCommitResult, RecordCommitTx, RefSnapshot, RepoMetaStore,
    RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ObjectFormat, ObjectKind, Oid, RecordCollection, RecordRkey,
    RefName, RepoDid, Tid, WireError,
};

use crate::*;

// ---------------------------------------------------------------------------
// In-memory GitObjectReader & MockRepoMetaStore fixtures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryObjectReader {
    objects: Mutex<HashMap<Oid, (ObjectKind, Bytes)>>,
}

impl MemoryObjectReader {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn put(&self, format: ObjectFormat, kind: ObjectKind, data: impl Into<Vec<u8>>) -> Oid {
        let data = data.into();
        let gix_kind = match kind {
            ObjectKind::Commit => gix_object::Kind::Commit,
            ObjectKind::Tree => gix_object::Kind::Tree,
            ObjectKind::Blob => gix_object::Kind::Blob,
            ObjectKind::Tag => gix_object::Kind::Tag,
        };
        let hash = gix_object::compute_hash(format.kind(), gix_kind, &data)
            .expect("hash computation succeeds");
        let oid = Oid::from(hash);
        self.objects
            .lock()
            .unwrap()
            .insert(oid, (kind, Bytes::from(data)));
        oid
    }

    fn put_blob(&self, format: ObjectFormat, data: &[u8]) -> Oid {
        self.put(format, ObjectKind::Blob, data.to_vec())
    }

    fn put_tree(&self, format: ObjectFormat, entries: &[(&str, &str, Oid)]) -> Oid {
        let mut sorted: Vec<(&str, &str, Oid)> = entries.to_vec();
        sorted.sort_by(|(mode_a, name_a, _), (mode_b, name_b, _)| {
            let is_dir_a = *mode_a == "40000" || *mode_a == "040000";
            let is_dir_b = *mode_b == "40000" || *mode_b == "040000";
            let ab = name_a.as_bytes();
            let bb = name_b.as_bytes();
            let common = ab.len().min(bb.len());
            ab[..common].cmp(&bb[..common]).then_with(|| {
                let na = ab.get(common).copied().or_else(|| is_dir_a.then_some(b'/'));
                let nb = bb.get(common).copied().or_else(|| is_dir_b.then_some(b'/'));
                na.cmp(&nb)
            })
        });
        let mut raw = Vec::new();
        for (mode, name, oid) in sorted {
            raw.extend_from_slice(mode.as_bytes());
            raw.push(b' ');
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            raw.extend_from_slice(oid.as_bytes());
        }
        self.put(format, ObjectKind::Tree, raw)
    }

    #[allow(clippy::too_many_arguments)]
    fn put_commit(
        &self,
        format: ObjectFormat,
        tree: Oid,
        parents: &[Oid],
        author_name: &str,
        author_email: &str,
        when_secs: i64,
        tz: &str,
        message: &str,
    ) -> Oid {
        let mut raw = format!("tree {}\n", tree.to_hex());
        for parent in parents {
            let _ = writeln!(raw, "parent {}", parent.to_hex());
        }
        let _ = writeln!(
            raw,
            "author {author_name} <{author_email}> {when_secs} {tz}"
        );
        let _ = writeln!(
            raw,
            "committer {author_name} <{author_email}> {when_secs} {tz}"
        );
        raw.push('\n');
        raw.push_str(message);
        self.put(format, ObjectKind::Commit, raw.into_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn put_tag(
        &self,
        format: ObjectFormat,
        target: Oid,
        target_kind: ObjectKind,
        name: &str,
        tagger: Option<(&str, &str, i64, &str)>,
        message: &str,
    ) -> Oid {
        let mut raw = format!(
            "object {}\ntype {}\ntag {}\n",
            target.to_hex(),
            target_kind.as_str(),
            name
        );
        if let Some((t_name, t_email, secs, tz)) = tagger {
            let _ = writeln!(raw, "tagger {t_name} <{t_email}> {secs} {tz}");
        }
        raw.push('\n');
        raw.push_str(message);
        self.put(format, ObjectKind::Tag, raw.into_bytes())
    }
}

impl GitObjectReader for MemoryObjectReader {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        let res = self
            .objects
            .lock()
            .unwrap()
            .get(oid)
            .map(|(k, b)| (*k, b.len() as u64));
        Box::pin(async move { Ok(res) })
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        let res = match self.objects.lock().unwrap().get(oid) {
            None => Ok(None),
            Some((k, b)) => {
                if b.len() as u64 > max_bytes {
                    Err(PortError::TooLarge { limit: max_bytes })
                } else {
                    Ok(Some((*k, b.clone())))
                }
            }
        };
        Box::pin(async move { res })
    }
}

struct MockRepoMetaStore {
    refs: Mutex<RefSnapshot>,
    commits: Mutex<HashMap<Oid, CommitRow>>,
    /// Ordered history per tip for `query_commits` fast-path simulation.
    indexed_histories: Mutex<HashMap<Oid, Vec<CommitRow>>>,
    query_commits_calls: AtomicUsize,
}

impl MockRepoMetaStore {
    fn new(default_branch: &str) -> Arc<Self> {
        Arc::new(Self {
            refs: Mutex::new(RefSnapshot {
                default_branch: BranchName::new(default_branch).unwrap(),
                refs: BTreeMap::new(),
            }),
            commits: Mutex::new(HashMap::new()),
            indexed_histories: Mutex::new(HashMap::new()),
            query_commits_calls: AtomicUsize::new(0),
        })
    }

    fn set_ref(&self, name: &str, oid: Oid) {
        self.refs
            .lock()
            .unwrap()
            .refs
            .insert(RefName::new(name).unwrap(), oid);
    }

    fn index_commit(&self, row: CommitRow) {
        self.commits.lock().unwrap().insert(row.oid, row);
    }

    fn set_indexed_history(&self, tip: Oid, history: Vec<CommitRow>) {
        for row in &history {
            self.index_commit(row.clone());
        }
        self.indexed_histories.lock().unwrap().insert(tip, history);
    }

    fn query_commits_call_count(&self) -> usize {
        self.query_commits_calls.load(Ordering::SeqCst)
    }
}

impl RepoMetaStore for MockRepoMetaStore {
    fn create_repo<'a>(&'a self, _repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(PortError::Unsupported("mock".into())) })
    }
    fn get_repo<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn update_repo<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("mock".into())) })
    }
    fn delete_repo<'a>(&'a self, _repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(PortError::Unsupported("mock".into())) })
    }
    fn commit_push<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("mock".into())) })
    }
    fn commit_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("mock".into())) })
    }
    fn list_refs<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let snap = self.refs.lock().unwrap().clone();
        Box::pin(async move { Ok(snap) })
    }
    fn lookup_objects<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let len = oids.len();
        Box::pin(async move { Ok(vec![None; len]) })
    }
    fn list_packs<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_commit<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        let row = self.commits.lock().unwrap().get(&oid).cloned();
        Box::pin(async move { Ok(row) })
    }
    fn query_commits<'a>(
        &'a self,
        _repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        self.query_commits_calls.fetch_add(1, Ordering::SeqCst);
        let page = (|| {
            let tip = query.tip?;
            let histories = self.indexed_histories.lock().unwrap();
            let full = histories.get(&tip)?;
            let start_idx = match query.cursor {
                None => 0,
                Some(after) => full.iter().position(|r| r.oid == after)? + 1,
            };
            let slice: Vec<CommitRow> = full
                .iter()
                .skip(start_idx)
                .take(query.limit as usize)
                .cloned()
                .collect();
            let has_more = start_idx + slice.len() < full.len();
            let next_cursor = has_more.then(|| slice.last().map(|c| c.oid)).flatten();
            Some(CommitGraphPage {
                commits: slice,
                next_cursor,
            })
        })()
        .unwrap_or_default();
        Box::pin(async move { Ok(page) })
    }
    fn record<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
        _rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn list_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn all_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn collections<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn head<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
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
        _repo: &'a RepoDid,
        _blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
    fn get_blob_meta<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn list_blobs<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _cursor: Option<&'a str>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        Box::pin(async { Ok(BlobListPage::default()) })
    }
    fn admit_jti<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _issuer: &'a AccountDid,
        _jti: &'a str,
        _expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async { Ok(true) })
    }
    fn social_standing<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        Box::pin(async { Ok(SocialStanding::default()) })
    }
    fn get_social_entry<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
        _rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn list_social_entries<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn list_private_ops<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        Box::pin(async { Ok(PrivateOpsPage::default()) })
    }
    fn schedule_compaction<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
    fn outbox_pending<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn mark_outbox_delivered<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
}

struct SeededRepo {
    engine: GitReadEngine<Arc<MemoryObjectReader>, Arc<MockRepoMetaStore>>,
    objects: Arc<MemoryObjectReader>,
    meta: Arc<MockRepoMetaStore>,
    c1: Oid,
    c2: Oid,
    c3: Oid,
    c4: Oid,
    hidden_commit: Oid,
    annotated_tag_oid: Oid,
    submodule_oid: Oid,
}

/// Builds a realistic 4-commit repository in either SHA-1 or SHA-256 format.
fn build_seeded_repo(format: ObjectFormat) -> SeededRepo {
    let objects = MemoryObjectReader::new();
    let meta = MockRepoMetaStore::new("main");
    let repo_did = RepoDid::new("did:plc:7iza6de2dwap2sbkpav7c6c6").unwrap();

    // Commit 1 (2026-06-01T12:30:00+02:00 = 1780309800): README.md
    let readme_v1 = objects.put_blob(format, b"# coral\n\nhello\n");
    let t1 = objects.put_tree(format, &[("100644", "README.md", readme_v1)]);
    let c1 = objects.put_commit(
        format,
        t1,
        &[],
        "nel",
        "nel@oyster.cafe",
        1_780_309_800,
        "+0200",
        "first\n\ninitial commit body\n",
    );

    // Commit 2: add src/main.rs, scripts/run.sh (executable), link ->
    // README.md, submodule + .gitmodules
    let main_rs = objects.put_blob(format, b"fn main() {\n    println!(\"hi\");\n}\n");
    let src_tree = objects.put_tree(format, &[("100644", "main.rs", main_rs)]);
    let run_sh = objects.put_blob(format, b"#!/bin/sh\necho hi\n");
    let scripts_tree = objects.put_tree(format, &[("100755", "run.sh", run_sh)]);
    let symlink_blob = objects.put_blob(format, b"README.md");
    let gitmodules = objects.put_blob(
        format,
        b"# submodule list\n[submodule \"deps/lib\"]\n\tpath = deps/lib\n\turl = \"https://example.com/lib.git\" # comment\n\tbranch = stable\n",
    );
    let sub_commit_oid = Oid::from(
        gix_object::compute_hash(format.kind(), gix_object::Kind::Commit, b"sub").unwrap(),
    );
    let deps_tree = objects.put_tree(format, &[("160000", "lib", sub_commit_oid)]);
    let t2 = objects.put_tree(
        format,
        &[
            ("100644", ".gitmodules", gitmodules),
            ("100644", "README.md", readme_v1),
            ("40000", "deps", deps_tree),
            ("120000", "doc-link", symlink_blob),
            ("40000", "scripts", scripts_tree),
            ("40000", "src", src_tree),
        ],
    );
    let c2 = objects.put_commit(
        format,
        t2,
        &[c1],
        "nel",
        "nel@oyster.cafe",
        1_780_309_860,
        "+0200",
        "add src and deps\n",
    );

    // Commit 3: add binary logo.png
    let logo_png = objects.put_blob(format, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary");
    let t3 = objects.put_tree(
        format,
        &[
            ("100644", ".gitmodules", gitmodules),
            ("100644", "README.md", readme_v1),
            ("40000", "deps", deps_tree),
            ("120000", "doc-link", symlink_blob),
            ("100644", "logo.png", logo_png),
            ("40000", "scripts", scripts_tree),
            ("40000", "src", src_tree),
        ],
    );
    let c3 = objects.put_commit(
        format,
        t3,
        &[c2],
        "nel",
        "nel@oyster.cafe",
        1_780_309_920,
        "+0200",
        "add logo\n",
    );

    // Commit 4: update README.md
    let readme_v2 = objects.put_blob(format, b"# coral\n\nhello reef\n");
    let t4 = objects.put_tree(
        format,
        &[
            ("100644", ".gitmodules", gitmodules),
            ("100644", "README.md", readme_v2),
            ("40000", "deps", deps_tree),
            ("120000", "doc-link", symlink_blob),
            ("100644", "logo.png", logo_png),
            ("40000", "scripts", scripts_tree),
            ("40000", "src", src_tree),
        ],
    );
    let c4 = objects.put_commit(
        format,
        t4,
        &[c3],
        "nel",
        "nel@oyster.cafe",
        1_780_309_980,
        "+0200",
        "update readme\n",
    );

    // Hidden commit only reachable from refs/tngl/keep/* and refs/cobs/*
    let secret_blob = objects.put_blob(format, b"top secret\n");
    let t_hidden = objects.put_tree(format, &[("100644", "secret.txt", secret_blob)]);
    let hidden_commit = objects.put_commit(
        format,
        t_hidden,
        &[c4],
        "nel",
        "nel@oyster.cafe",
        1_780_310_040,
        "+0200",
        "hidden cob commit\n",
    );

    let annotated_tag_oid = objects.put_tag(
        format,
        c3,
        ObjectKind::Commit,
        "v1.0.0",
        Some(("nel", "nel@oyster.cafe", 1_780_310_000, "+0000")),
        "release one\n",
    );

    // Public refs
    meta.set_ref("refs/heads/main", c4);
    meta.set_ref("refs/heads/feature", c2);
    meta.set_ref("refs/heads/hidden", c4); // public branch literally named "hidden"
    meta.set_ref("refs/tags/v1.0.0", annotated_tag_oid);
    meta.set_ref("refs/tags/lightweight", c3);

    // Hidden / internal refs (must NEVER leak or resolve!)
    meta.set_ref("refs/tngl/keep/patch1/head", hidden_commit);
    meta.set_ref("refs/cobs/org.tangled.track.ticket/1", hidden_commit);
    meta.set_ref("refs/hidden/secret", hidden_commit);
    meta.set_ref("refs/atproto/sync", hidden_commit);

    let engine = GitReadEngine::new(repo_did, Arc::clone(&objects), Arc::clone(&meta));
    SeededRepo {
        engine,
        objects,
        meta,
        c1,
        c2,
        c3,
        c4,
        hidden_commit,
        annotated_tag_oid,
        submodule_oid: sub_commit_oid,
    }
}

fn check_full_read_surface(format: ObjectFormat) {
    block_on(async {
        let seeded = build_seeded_repo(format);
        let engine = &seeded.engine;

        // 1. Revision resolution: HEAD, branch, tag, full OID, peeled tag,
        //    rev~N, rev^N
        assert_eq!(engine.resolve_commit(None).await.unwrap(), seeded.c4);
        assert_eq!(
            engine.resolve_commit(Some("HEAD")).await.unwrap(),
            seeded.c4
        );
        assert_eq!(
            engine.resolve_commit(Some("main")).await.unwrap(),
            seeded.c4
        );
        assert_eq!(
            engine
                .resolve_commit(Some("refs/heads/main"))
                .await
                .unwrap(),
            seeded.c4
        );
        assert_eq!(
            engine.resolve_commit(Some("v1.0.0")).await.unwrap(),
            seeded.c3
        );
        assert_eq!(
            engine
                .resolve_commit(Some("v1.0.0^{commit}"))
                .await
                .unwrap(),
            seeded.c3
        );
        assert_eq!(
            engine.resolve_commit(Some("v1.0.0~1")).await.unwrap(),
            seeded.c2
        );
        assert_eq!(
            engine.resolve_commit(Some("HEAD~2")).await.unwrap(),
            seeded.c2
        );
        assert_eq!(
            engine.resolve_commit(Some("main^1")).await.unwrap(),
            seeded.c3
        );
        assert_eq!(
            engine
                .resolve_commit(Some(&seeded.c2.to_hex()))
                .await
                .unwrap(),
            seeded.c2
        );
        // Public branch named "hidden" resolves cleanly!
        assert_eq!(
            engine.resolve_commit(Some("hidden")).await.unwrap(),
            seeded.c4
        );

        // Hidden refs and unreachable raw OIDs MUST be rejected with
        // RefNotFound!
        for forbidden in [
            "refs/tngl/keep/patch1/head",
            "refs/cobs/org.tangled.track.ticket/1",
            "refs/hidden/secret",
            "refs/atproto/sync",
            &seeded.hidden_commit.to_hex(),
        ] {
            assert_eq!(
                engine.resolve_commit(Some(forbidden)).await,
                Err(ReadsError::RefNotFound),
                "forbidden ref {forbidden} must not resolve ({format})"
            );
        }

        assert_eq!(
            engine.resolve_rev("v1.0.0^{tag}").await.unwrap(),
            seeded.annotated_tag_oid
        );
        assert_eq!(engine.resolve_rev("v1.0.0^{}").await.unwrap(), seeded.c3);
        // rev:path resolution
        let readme_oid = engine.resolve_rev("main:README.md").await.unwrap();
        assert_eq!(
            seeded.objects.header(&readme_oid).await.unwrap(),
            Some((ObjectKind::Blob, b"# coral\n\nhello reef\n".len() as u64))
        );

        // 2. get_tree: root & subdir, exact modes, sizes, and lastCommit
        //    attribution
        let tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: None,
            })
            .await
            .unwrap();
        let readme = tree.entries.iter().find(|e| e.name == "README.md").unwrap();
        assert_eq!(readme.mode, "0100644");
        assert_eq!(readme.size, b"# coral\n\nhello reef\n".len() as i64);
        assert_eq!(readme.last_commit.as_ref().unwrap().hash, seeded.c4);
        assert_eq!(
            readme.last_commit.as_ref().unwrap().author.when,
            "2026-06-01T12:33:00+02:00"
        );

        let src_dir = tree.entries.iter().find(|e| e.name == "src").unwrap();
        assert_eq!(src_dir.mode, "0040000");
        assert_eq!(src_dir.size, 0);
        assert_eq!(
            src_dir.last_commit.as_ref().unwrap().hash,
            seeded.c2,
            "src dir lastCommit should be commit 2, not HEAD"
        );
        assert_eq!(tree.last_commit.as_ref().unwrap().hash, seeded.c4);

        // Subdirectory listing
        let sub_tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: Some("src".into()),
            })
            .await
            .unwrap();
        assert_eq!(sub_tree.entries.len(), 1);
        assert_eq!(sub_tree.entries[0].name, "main.rs");
        assert_eq!(
            sub_tree.entries[0].last_commit.as_ref().unwrap().hash,
            seeded.c2
        );

        // PathNotFound on missing path or gitlink
        assert_eq!(
            engine
                .get_tree(TreeParams {
                    refspec: Some("main".into()),
                    path: Some("does-not-exist".into()),
                })
                .await,
            Err(ReadsError::PathNotFound)
        );
        assert_eq!(
            engine
                .get_tree(TreeParams {
                    refspec: Some("main".into()),
                    path: Some("deps/lib".into()),
                })
                .await,
            Err(ReadsError::PathNotFound)
        );

        // 3. list_commits: fallback pagination + path filtering
        let p1 = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(p1.commits.len(), 2);
        assert_eq!(p1.commits[0].hash, seeded.c4);
        assert_eq!(p1.commits[1].hash, seeded.c3);
        assert_eq!(p1.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        let p2 = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(2),
                cursor: p1.cursor.clone(),
            })
            .await
            .unwrap();
        assert_eq!(p2.commits.len(), 2);
        assert_eq!(p2.commits[0].hash, seeded.c2);
        assert_eq!(p2.commits[1].hash, seeded.c1);
        assert_eq!(p2.cursor, None);

        // Path-filtered log for README.md (touched in c4 and c1 only!)
        let rp1 = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: Some("README.md".into()),
                limit: Some(1),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(rp1.commits.len(), 1);
        assert_eq!(rp1.commits[0].hash, seeded.c4);
        assert!(rp1.cursor.is_some());

        let rp2 = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: Some("README.md".into()),
                limit: Some(1),
                cursor: rp1.cursor,
            })
            .await
            .unwrap();
        assert_eq!(rp2.commits.len(), 1);
        assert_eq!(rp2.commits[0].hash, seeded.c1);
        assert_eq!(rp2.cursor, None);

        // 4. list_branches & get_branch
        let branches = engine
            .list_branches(ListBranchesParams::default())
            .await
            .unwrap();
        assert_eq!(branches.total, 3);
        assert_eq!(branches.default_branch.as_ref().unwrap().as_str(), "main");
        // Hidden & main tie on time (c4) -> sorted by name asc ("hidden",
        // "main"), then "feature" (c2)
        let bnames: Vec<&str> = branches.branches.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(bnames, vec!["hidden", "main", "feature"]);

        let branch = engine
            .get_branch(GetBranchParams {
                name: "main".into(),
            })
            .await
            .unwrap();
        assert_eq!(branch.hash, seeded.c4);
        assert_eq!(branch.total_commits, 4);
        assert_eq!(
            engine
                .get_branch(GetBranchParams {
                    name: "missing".into(),
                })
                .await,
            Err(ReadsError::BranchNotFound)
        );

        // 5. list_tags & get_tag
        let tags = engine.list_tags(ListTagsParams::default()).await.unwrap();
        assert_eq!(tags.total, 2);
        let ann = tags
            .tags
            .iter()
            .find(|t| t.name.as_str() == "v1.0.0")
            .unwrap();
        assert_eq!(ann.oid, seeded.c3, "annotated tag peels to commit c3");
        assert_eq!(ann.message, "add logo\n");
        let annotation = ann.annotation.as_ref().unwrap();
        assert_eq!(annotation.message, "release one");
        assert_eq!(
            annotation.tagger.as_ref().unwrap().when,
            "2026-06-01T10:33:20Z"
        );

        let light = tags
            .tags
            .iter()
            .find(|t| t.name.as_str() == "lightweight")
            .unwrap();
        assert_eq!(light.oid, seeded.c3);
        assert!(light.annotation.is_none());

        let single_tag = engine
            .get_tag(GetTagParams {
                tag: "refs/tags/v1.0.0".into(),
            })
            .await
            .unwrap();
        assert_eq!(single_tag.name.as_str(), "v1.0.0");
        assert_eq!(
            engine
                .get_tag(GetTagParams {
                    tag: "v9.9.9".into(),
                })
                .await,
            Err(ReadsError::RefNotFound)
        );

        // 6. get_blob & get_entry (UTF-8, binary, symlink, submodule +
        //    .gitmodules)
        let blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        assert!(!blob.is_binary);
        assert!(blob.is_utf8);
        assert_eq!(blob.as_utf8(), Some("# coral\n\nhello reef\n"));
        assert!(etag_matches(&blob.etag, &blob.etag));
        assert!(etag_matches(&format!("W/{}", blob.etag), &blob.etag));

        let bin_blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "logo.png".into(),
            })
            .await
            .unwrap();
        assert!(bin_blob.is_binary);
        assert!(bin_blob.as_utf8().is_none());

        let link_blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "doc-link".into(),
            })
            .await
            .unwrap();
        assert!(link_blob.is_symlink());
        assert_eq!(link_blob.symlink_target(), Some("README.md"));

        let sub_entry = engine
            .get_entry(GetEntryParams {
                refspec: Some("main".into()),
                path: "deps/lib".into(),
            })
            .await
            .unwrap();
        assert_eq!(sub_entry.mode, "0160000");
        assert_eq!(sub_entry.oid, seeded.submodule_oid);
        assert_eq!(sub_entry.size, 0);
        let sub = sub_entry
            .submodule
            .expect("submodule parsed from .gitmodules");
        assert_eq!(sub.name, "deps/lib");
        assert_eq!(sub.url, "https://example.com/lib.git");
        assert_eq!(sub.branch.unwrap().as_str(), "stable");

        // 7. get_diff (exact Tangled 1.0 JSON shape + unified patch text)
        let diff = engine
            .get_diff(GetDiffParams {
                base: "HEAD~1".into(),
                head: "HEAD".into(),
                paths: vec![],
            })
            .await
            .unwrap();
        let diff_json = serde_json::to_value(&diff).unwrap();
        assert_eq!(diff_json["stats"]["filesChanged"], 1);
        assert_eq!(diff_json["stats"]["insertions"], 1);
        assert_eq!(diff_json["stats"]["deletions"], 1);
        assert_eq!(diff_json["diffs"][0]["lhsSrc"]["path"], "README.md");
        assert_eq!(diff_json["diffs"][0]["rhsSrc"]["path"], "README.md");
        assert_eq!(diff_json["diffs"][0]["hasSyntacticChanges"], true);
        assert_eq!(
            diff_json["diffs"][0]["hunks"][0]["novelLhs"],
            serde_json::json!([2])
        );
        assert_eq!(
            diff_json["diffs"][0]["hunks"][0]["novelRhs"],
            serde_json::json!([2])
        );
        assert_eq!(
            diff_json["diffs"][0]["hunks"][0]["lines"],
            serde_json::json!([
                { "lhs": 0, "rhs": 0 },
                { "lhs": 1, "rhs": 1 },
                { "lhs": 2 },
                { "rhs": 2 },
            ])
        );

        // Binary diff c2 -> c3 (logo.png added)
        let bin_diff = engine
            .get_diff(GetDiffParams {
                base: seeded.c2.to_hex(),
                head: seeded.c3.to_hex(),
                paths: vec![],
            })
            .await
            .unwrap();
        assert_eq!(bin_diff.diffs.len(), 1);
        assert_eq!(bin_diff.diffs[0].lhs_src.path, "");
        assert_eq!(bin_diff.diffs[0].lhs_src.oid, format.null_oid());
        assert_eq!(bin_diff.diffs[0].rhs_src.path, "logo.png");
        assert!(bin_diff.diffs[0].rhs_src.is_binary);
        assert_eq!(
            bin_diff.diffs[0].has_byte_changes,
            Some(ByteChangesOut {
                lhs: 0,
                rhs: b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary".len() as u64
            })
        );

        // Unified patch text formatting
        let patches = engine.diff_commit("HEAD", &[]).await.unwrap();
        let patch_text = format_unified_patch(&patches);
        assert!(patch_text.contains("diff --git a/README.md b/README.md"));
        assert!(patch_text.contains("-hello"));
        assert!(patch_text.contains("+hello reef"));

        // 8. get_blame (line-by-line blame across c1 and c4)
        let blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        assert_eq!(blame.commit, seeded.c4);
        assert_eq!(blame.runs.len(), 2);
        assert_eq!(
            blame.runs[0],
            BlameRunOut {
                start: 1,
                count: 2,
                commit: seeded.c1
            }
        );
        assert_eq!(
            blame.runs[1],
            BlameRunOut {
                start: 3,
                count: 1,
                commit: seeded.c4
            }
        );
        assert_eq!(blame.commits.len(), 2);
        let c1_blame = blame.commits.iter().find(|c| c.sha == seeded.c1).unwrap();
        assert_eq!(c1_blame.subject, "first");
        let c4_blame = blame.commits.iter().find(|c| c.sha == seeded.c4).unwrap();
        assert_eq!(c4_blame.subject, "update readme");
        assert_eq!(c4_blame.authored_at, "2026-06-01T12:33:00+02:00");

        // 9. get_archive: tar.gz and zip decompression verification
        let tar_gz = engine
            .get_archive(GetArchiveParams {
                refspec: "main".into(),
                prefix: "/coral//./main/".into(),
                format: ArchiveFormat::TarGz,
                max_archive_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(tar_gz.prefix.as_str(), "coral/main");
        assert_eq!(tar_gz.content_type, "application/gzip");
        assert_eq!(
            tar_gz.content_disposition,
            "attachment; filename=\"coral-main.tar.gz\""
        );
        let mut tar_archive = tar::Archive::new(GzDecoder::new(&tar_gz.bytes[..]));
        let mut tar_files: HashMap<String, (tar::EntryType, u32, Vec<u8>)> = HashMap::new();
        for entry in tar_archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry
                .path()
                .unwrap()
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string();
            let etype = entry.header().entry_type();
            let mode = entry.header().mode().unwrap();
            let mut content = Vec::new();
            if etype == tar::EntryType::Symlink {
                content = entry
                    .link_name()
                    .unwrap()
                    .unwrap()
                    .to_string_lossy()
                    .as_bytes()
                    .to_vec();
            } else {
                entry.read_to_end(&mut content).unwrap();
            }
            tar_files.insert(path, (etype, mode, content));
        }
        assert_eq!(
            tar_files["coral/main/README.md"].2,
            b"# coral\n\nhello reef\n"
        );
        assert_eq!(tar_files["coral/main/scripts/run.sh"].1, 0o755);
        assert_eq!(tar_files["coral/main/doc-link"].0, tar::EntryType::Symlink);
        assert_eq!(tar_files["coral/main/doc-link"].2, b"README.md");
        assert_eq!(
            tar_files["coral/main/deps/lib"].0,
            tar::EntryType::Directory
        );

        let zip_arch = engine
            .get_archive(GetArchiveParams {
                refspec: "main".into(),
                prefix: "coral-main".into(),
                format: ArchiveFormat::Zip,
                max_archive_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(zip_arch.content_type, "application/zip");
        assert_ne!(tar_gz.etag, zip_arch.etag);
        let mut zip_reader =
            zip::ZipArchive::new(std::io::Cursor::new(&zip_arch.bytes[..])).unwrap();
        let mut readme_zip = String::new();
        zip_reader
            .by_name("coral-main/README.md")
            .unwrap()
            .read_to_string(&mut readme_zip)
            .unwrap();
        assert_eq!(readme_zip, "# coral\n\nhello reef\n");
        let run_zip = zip_reader.by_name("coral-main/scripts/run.sh").unwrap();
        assert_eq!(run_zip.unix_mode().unwrap() & 0o777, 0o755);

        // 10. list_languages (detects Rust & Shell, skips README.md,
        //     .gitmodules, binary logo.png)
        let langs = engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        assert_eq!(langs.refspec, "main");
        assert!(langs.languages.iter().any(|l| l.name == "Rust"));
        assert!(langs.languages.iter().any(|l| l.name == "Shell"));
        assert!(!langs.languages.iter().any(|l| l.name == "Markdown"));
        assert_eq!(langs.total_files, Some(2));
        assert!(langs.total_size.unwrap() > 0);

        // 11. list_refs: only public refs, sorted lexicographically, with
        //     pagination & defaultBranch
        let refs_all = engine.list_refs(ListRefsParams::default()).await.unwrap();
        let ref_names: Vec<&str> = refs_all.refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            ref_names,
            vec![
                "refs/heads/feature",
                "refs/heads/hidden",
                "refs/heads/main",
                "refs/tags/lightweight",
                "refs/tags/v1.0.0",
            ]
        );
        assert_eq!(
            refs_all.default_branch.as_ref().unwrap().name.as_str(),
            "refs/heads/main"
        );
        assert_eq!(
            refs_all.default_branch.as_ref().unwrap().head,
            Some(seeded.c4)
        );
        assert!(refs_all.cursor.is_none());

        let refs_page1 = engine
            .list_refs(ListRefsParams {
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(refs_page1.refs.len(), 2);
        assert_eq!(refs_page1.cursor.as_deref(), Some("2"));
        let refs_page2 = engine
            .list_refs(ListRefsParams {
                limit: Some(2),
                cursor: refs_page1.cursor,
            })
            .await
            .unwrap();
        assert_eq!(refs_page2.refs.len(), 2);
        assert_eq!(refs_page2.cursor.as_deref(), Some("4"));
        let refs_page3 = engine
            .list_refs(ListRefsParams {
                limit: Some(2),
                cursor: refs_page2.cursor,
            })
            .await
            .unwrap();
        assert_eq!(refs_page3.refs.len(), 1);
        assert!(refs_page3.cursor.is_none());
    });
}

#[test]
fn full_tangled_read_surface_works_on_sha1() {
    check_full_read_surface(ObjectFormat::Sha1);
}

#[test]
fn full_tangled_read_surface_works_on_sha256() {
    check_full_read_surface(ObjectFormat::Sha256);
}

#[test]
fn list_commits_uses_meta_store_query_commits_fast_path() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let row = |oid: Oid, parents: Vec<Oid>, t: i64| CommitRow {
            oid,
            tree_oid: ObjectFormat::Sha1.empty_tree(),
            parents,
            author_time: t,
            committer_time: t,
            author_line: "nel <nel@oyster.cafe>".into(),
            summary: "s".into(),
        };
        seeded.meta.set_indexed_history(
            seeded.c4,
            vec![
                row(seeded.c4, vec![seeded.c3], 40),
                row(seeded.c3, vec![seeded.c2], 30),
                row(seeded.c2, vec![seeded.c1], 20),
                row(seeded.c1, vec![], 10),
            ],
        );

        let page1 = seeded
            .engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(seeded.meta.query_commits_call_count(), 1);
        assert_eq!(page1.commits.len(), 2);
        assert_eq!(page1.commits[0].hash, seeded.c4);
        assert_eq!(page1.commits[1].hash, seeded.c3);
        assert_eq!(page1.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        let page2 = seeded
            .engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(2),
                cursor: page1.cursor,
            })
            .await
            .unwrap();
        assert_eq!(seeded.meta.query_commits_call_count(), 2);
        assert_eq!(page2.commits.len(), 2);
        assert_eq!(page2.commits[0].hash, seeded.c2);
        assert_eq!(page2.commits[1].hash, seeded.c1);
        assert_eq!(page2.cursor, None);
    });
}

#[test]
fn size_limits_and_budgets_return_exact_tangled_errors() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let tight = ReadBudgets {
            max_blob_bytes: 8,
            max_blame_bytes: 8,
            max_archive_bytes: 256,
            max_tree_last_commit_steps: 1,
            ..ReadBudgets::default()
        };
        let engine = GitReadEngine::new(
            seeded.engine.repo().clone(),
            Arc::clone(&seeded.objects),
            Arc::clone(&seeded.meta),
        )
        .with_budgets(tight);

        // BlobTooLarge -> 413 "BlobTooLarge"
        let blob_err = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "README.md".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(blob_err, ReadsError::BlobTooLarge { limit: 8 }));
        let wire: WireError = blob_err.into();
        assert_eq!(wire.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(wire.error.as_ref(), "BlobTooLarge");

        // BlameTooLarge -> 413 "BlameTooLarge"
        let blame_err = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "README.md".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(blame_err, ReadsError::BlameTooLarge(_)));
        let wire: WireError = blame_err.into();
        assert_eq!(wire.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(wire.error.as_ref(), "BlameTooLarge");

        // ArchiveTooLarge -> 413 "ArchiveTooLarge"
        for fmt in [ArchiveFormat::TarGz, ArchiveFormat::Zip] {
            let arch_err = engine
                .get_archive(GetArchiveParams {
                    refspec: "main".into(),
                    prefix: "p".into(),
                    format: fmt,
                    max_archive_bytes: Some(256),
                })
                .await
                .unwrap_err();
            assert!(matches!(
                arch_err,
                ReadsError::ArchiveTooLarge { limit: 256 }
            ));
            let wire: WireError = arch_err.into();
            assert_eq!(wire.status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(wire.error.as_ref(), "ArchiveTooLarge");
        }

        // Tree lastCommit budget exhaustion returns partial entries gracefully
        // (never hangs/errors)
        let tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: None,
            })
            .await
            .unwrap();
        assert!(!tree.entries.is_empty());
        // With 1 step budget, HEAD (c4) attributed README.md, while older
        // entries (src) stopped cleanly.
        assert_eq!(
            tree.entries
                .iter()
                .find(|e| e.name == "README.md")
                .unwrap()
                .last_commit
                .as_ref()
                .unwrap()
                .hash,
            seeded.c4
        );
        assert!(
            tree.entries
                .iter()
                .find(|e| e.name == "src")
                .unwrap()
                .last_commit
                .is_none()
        );

        // BlameTimeout via ManualClock -> 503 "BlameTimeout"
        let clock = Arc::new(ManualClock::new(1_000_000));
        let timeout_engine = GitReadEngine::new(
            seeded.engine.repo().clone(),
            Arc::clone(&seeded.objects),
            Arc::clone(&seeded.meta),
        )
        .with_clock(clock)
        .with_budgets(ReadBudgets {
            blame_timeout_micros: Some(0),
            language_timeout_micros: Some(0),
            ..ReadBudgets::default()
        });

        let timeout_err = timeout_engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "README.md".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(timeout_err, ReadsError::BlameTimeout);
        let wire: WireError = timeout_err.into();
        assert_eq!(wire.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(wire.error.as_ref(), "BlameTimeout");

        // Languages timeout returns partial/empty result, NOT an error!
        let partial_langs = timeout_engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        assert!(partial_langs.languages.is_empty());
        assert!(partial_langs.total_size.is_none());
        assert!(partial_langs.total_files.is_none());
    });
}

#[test]
fn languages_group_tsx_fallback_typst_and_skip_vendor_and_empty_files() {
    block_on(async {
        let format = ObjectFormat::Sha256;
        let objects = MemoryObjectReader::new();
        let meta = MockRepoMetaStore::new("main");
        let repo_did = RepoDid::new("did:plc:7iza6de2dwap2sbkpav7c6c6").unwrap();

        let tsx = objects.put_blob(format, b"export const App = () => <div/>;\n");
        let typ = objects.put_blob(format, b"= Hello Typst\n");
        let empty_rs = objects.put_blob(format, b"");
        let lockfile = objects.put_blob(format, b"version = 3\n");
        let vendor_js = objects.put_blob(format, b"console.log('vendored');\n");
        let nm_tree = objects.put_tree(format, &[("100644", "dep.js", vendor_js)]);
        let root = objects.put_tree(
            format,
            &[
                ("100644", "App.tsx", tsx),
                ("100644", "Cargo.lock", lockfile),
                ("100644", "doc.typ", typ),
                ("100644", "empty.rs", empty_rs),
                ("40000", "node_modules", nm_tree),
            ],
        );
        let commit = objects.put_commit(format, root, &[], "a", "a@b", 100, "+0000", "init\n");
        meta.set_ref("refs/heads/main", commit);

        let engine = GitReadEngine::new(repo_did.clone(), Arc::clone(&objects), Arc::clone(&meta));
        let out = engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        let names: Vec<&str> = out.languages.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["TypeScript", "Typst"]);
        assert_eq!(out.total_files, Some(2));
        assert_eq!(
            out.total_size,
            Some((b"export const App = () => <div/>;\n".len() + b"= Hello Typst\n".len()) as u64)
        );

        // Blank-only repo omits totalSize and totalFiles (never NaN).
        let blank_root = objects.put_tree(format, &[("100644", "empty.rs", empty_rs)]);
        let blank_commit =
            objects.put_commit(format, blank_root, &[], "a", "a@b", 200, "+0000", "blank\n");
        meta.set_ref("refs/heads/blank", blank_commit);
        let blank_out = engine
            .list_languages(ListLanguagesParams {
                refspec: Some("blank".into()),
            })
            .await
            .unwrap();
        assert!(blank_out.languages.is_empty());
        assert!(blank_out.total_size.is_none());
        assert!(blank_out.total_files.is_none());
    });
}

#[test]
fn diff_filters_paths_and_handles_submodules_and_empty_tree() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let meta = MockRepoMetaStore::new("main");
        let repo_did = RepoDid::new("did:plc:7iza6de2dwap2sbkpav7c6c6").unwrap();

        let sub_a = Oid::from_hex(&"1".repeat(40)).unwrap();
        let sub_b = Oid::from_hex(&"2".repeat(40)).unwrap();
        let a1 = objects.put_blob(format, b"alpha\n");
        let b1 = objects.put_blob(format, b"beta\n");
        let b2 = objects.put_blob(format, b"beta2\n");
        let sub_dir1 = objects.put_tree(format, &[("100644", "x.txt", a1)]);
        let sub_dir2 = objects.put_tree(format, &[("100644", "x.txt", b2)]);

        let t1 = objects.put_tree(
            format,
            &[
                ("160000", "dep", sub_a),
                ("40000", "dir", sub_dir1),
                ("100644", "top.txt", b1),
            ],
        );
        let t2 = objects.put_tree(
            format,
            &[
                ("160000", "dep", sub_b),
                ("40000", "dir", sub_dir2),
                ("100644", "top.txt", b2),
            ],
        );
        let c1 = objects.put_commit(format, t1, &[], "a", "a@b", 10, "+0000", "c1\n");
        let c2 = objects.put_commit(format, t2, &[c1], "a", "a@b", 20, "+0000", "c2\n");
        meta.set_ref("refs/heads/main", c2);

        let engine = GitReadEngine::new(repo_did, objects, meta);

        // Directory prefix filter matches only dir/x.txt
        let filtered = engine
            .get_diff(GetDiffParams {
                base: c1.to_hex(),
                head: c2.to_hex(),
                paths: vec!["dir".into()],
            })
            .await
            .unwrap();
        assert_eq!(filtered.diffs.len(), 1);
        assert_eq!(filtered.diffs[0].rhs_src.path, "dir/x.txt");

        // Submodule diff sets isSubmodule: true
        let sub_only = engine
            .get_diff(GetDiffParams {
                base: c1.to_hex(),
                head: c2.to_hex(),
                paths: vec!["dep".into()],
            })
            .await
            .unwrap();
        assert_eq!(sub_only.diffs.len(), 1);
        assert!(sub_only.diffs[0].lhs_src.is_submodule);
        assert!(sub_only.diffs[0].rhs_src.is_submodule);
        assert!(sub_only.diffs[0].has_syntactic_changes);

        // Diff against empty tree (root commit)
        let root_patches = engine.diff_commit(&c1.to_hex(), &[]).await.unwrap();
        assert_eq!(root_patches.len(), 3);
    });
}

#[test]
fn blame_follows_merges_and_exact_renames_and_rejects_deep_tag_chains() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let meta = MockRepoMetaStore::new("main");
        let repo_did = RepoDid::new("did:plc:7iza6de2dwap2sbkpav7c6c6").unwrap();

        let v1 = objects.put_blob(format, b"line1\nline2\n");
        let t1 = objects.put_tree(format, &[("100644", "old.txt", v1)]);
        let c1 = objects.put_commit(format, t1, &[], "alice", "a@b", 10, "+0000", "orig\n");

        // Exact rename old.txt -> new.txt in c2
        let t2 = objects.put_tree(format, &[("100644", "new.txt", v1)]);
        let c2 = objects.put_commit(format, t2, &[c1], "bob", "b@b", 20, "+0000", "rename\n");

        // Append line3 in c3
        let v3 = objects.put_blob(format, b"line1\nline2\nline3\n");
        let t3 = objects.put_tree(format, &[("100644", "new.txt", v3)]);
        let c3 = objects.put_commit(format, t3, &[c2], "carol", "c@b", 30, "+0000", "append\n");
        meta.set_ref("refs/heads/main", c3);

        // Deep tag chain exceeding MAX_TAG_DEPTH
        let mut target = c1;
        let mut kind = ObjectKind::Commit;
        for i in 0..=MAX_TAG_DEPTH {
            target = objects.put_tag(format, target, kind, &format!("t{i}"), None, "nest\n");
            kind = ObjectKind::Tag;
        }
        meta.set_ref("refs/tags/too-deep", target);

        let engine = GitReadEngine::new(repo_did, objects, meta);
        let blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "new.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 2,
                    commit: c1
                },
                BlameRunOut {
                    start: 3,
                    count: 1,
                    commit: c3
                },
            ]
        );

        assert_eq!(
            engine.resolve_commit(Some("too-deep")).await,
            Err(ReadsError::RefNotFound)
        );
    });
}

#[test]
fn wire_error_mapping_and_helpers_match_tangled_contract() {
    let cases: &[(ReadsError, StatusCode, &str)] = &[
        (
            ReadsError::RepoNotFound,
            StatusCode::NOT_FOUND,
            "RepoNotFound",
        ),
        (
            ReadsError::RefNotFound,
            StatusCode::NOT_FOUND,
            "RefNotFound",
        ),
        (
            ReadsError::BranchNotFound,
            StatusCode::NOT_FOUND,
            "BranchNotFound",
        ),
        (
            ReadsError::PathNotFound,
            StatusCode::NOT_FOUND,
            "PathNotFound",
        ),
        (
            ReadsError::FileNotFound,
            StatusCode::NOT_FOUND,
            "FileNotFound",
        ),
        (
            ReadsError::EntryNotFound,
            StatusCode::NOT_FOUND,
            "EntryNotFound",
        ),
        (
            ReadsError::BlobTooLarge { limit: 10 },
            StatusCode::PAYLOAD_TOO_LARGE,
            "BlobTooLarge",
        ),
        (
            ReadsError::BlameTooLarge("big".into()),
            StatusCode::PAYLOAD_TOO_LARGE,
            "BlameTooLarge",
        ),
        (
            ReadsError::BlameTimeout,
            StatusCode::SERVICE_UNAVAILABLE,
            "BlameTimeout",
        ),
        (
            ReadsError::ArchiveTooLarge { limit: 10 },
            StatusCode::PAYLOAD_TOO_LARGE,
            "ArchiveTooLarge",
        ),
        (
            ReadsError::ArchiveError("bad".into()),
            StatusCode::BAD_REQUEST,
            "ArchiveError",
        ),
        (
            ReadsError::InvalidRequest("bad".into()),
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
        ),
    ];
    for (err, status, code) in cases {
        let wire: WireError = err.clone().into();
        assert_eq!(wire.status, *status);
        assert_eq!(wire.error.as_ref(), *code);
    }

    assert_eq!(
        content_disposition("squid-café.zip"),
        "attachment; filename=\"squid-caf-.zip\"; filename*=UTF-8''squid-caf%C3%A9.zip"
    );
    assert!(ArchivePrefix::parse_xrpc("../evil").is_err());
    assert!(ArchivePrefix::parse_xrpc("").is_err());
    assert!(ArchivePrefix::parse_xrpc("bad\\path").is_err());
    assert_eq!(
        ArchivePrefix::parse_xrpc("/kelp//./uni/").unwrap().as_str(),
        "kelp/uni"
    );
    assert_eq!(
        fold_subject("first line\nsecond line\n\nbody paragraph\n"),
        "first line second line"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn engine_futures_are_send_on_native_targets() {
    fn assert_send<T: Send>(_val: T) {}
    let seeded = build_seeded_repo(ObjectFormat::Sha1);
    let e = &seeded.engine;
    assert_send(e.get_tree(TreeParams::default()));
    assert_send(e.list_commits(ListCommitsParams::default()));
    assert_send(e.list_branches(ListBranchesParams::default()));
    assert_send(e.get_branch(GetBranchParams::default()));
    assert_send(e.list_tags(ListTagsParams::default()));
    assert_send(e.get_tag(GetTagParams::default()));
    assert_send(e.get_blob(GetBlobParams::default()));
    assert_send(e.get_entry(GetEntryParams::default()));
    assert_send(e.get_diff(GetDiffParams::default()));
    assert_send(e.get_blame(GetBlameParams::default()));
    assert_send(e.get_archive(GetArchiveParams {
        refspec: "main".into(),
        prefix: "p".into(),
        format: ArchiveFormat::TarGz,
        max_archive_bytes: None,
    }));
    assert_send(e.list_languages(ListLanguagesParams::default()));
    assert_send(e.list_refs(ListRefsParams::default()));
}

#[test]
fn read_budgets_serde_defaults_and_null_timeouts() {
    let default = ReadBudgets::default();
    let empty: ReadBudgets = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, default);

    let cleared: ReadBudgets = serde_json::from_str(
        r#"{"max_blob_bytes": 1024, "blame_timeout_micros": null, "language_timeout_micros": 99}"#,
    )
    .unwrap();
    assert_eq!(cleared.max_blob_bytes, 1024);
    assert_eq!(cleared.blame_timeout_micros, None);
    assert_eq!(cleared.language_timeout_micros, Some(99));
    assert_eq!(
        cleared.tree_last_commit_timeout_micros,
        default.tree_last_commit_timeout_micros
    );
}
