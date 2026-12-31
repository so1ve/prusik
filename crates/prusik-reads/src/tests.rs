use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use flate2::read::GzDecoder;
use futures::executor::block_on;
use gengo_language::Language;
use http::StatusCode;
use prusik_ports::{
    CommitRow, GitMetaReader, GitObjectReader, ObjectData, ObjectHeader, PortError,
    portable_async_trait,
};
use prusik_testutil::git_fixtures::{
    compute_object_oid, make_commit_with_author, make_tag, make_tree,
};
use prusik_testutil::{ManualClock, MemRepoMetaStore, MemRepoTransport};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, RefName, RepoDid, RepoPath, WireError, lowercase_hex,
};
use sha2::{Digest, Sha256};

use crate::cache::HistoryCache;
use crate::http_util::{content_disposition, fold_subject};
use crate::objects::MAX_TAG_DEPTH;
use crate::{
    ArchiveFormat, ArchivePrefix, BlameRunOut, ByteChangesOut, GetArchiveParams, GetBlameParams,
    GetBlobParams, GetBranchParams, GetDiffParams, GetEntryParams, GetTagParams, GitReadEngine,
    LanguageOut, ListBranchesParams, ListCommitsParams, ListLanguagesParams, ListRefsParams,
    ListTagsParams, ReadBudgets, ReadsError, TreeParams,
};

const TEST_REPO_DID: &str = "did:plc:7iza6de2dwap2sbkpav7c6c6";

/// In-memory `GitObjectReader` fixture with call counting, fault injection, and
/// optional header-size overrides for testing large-object bounds without
/// allocating multi-megabyte buffers.
#[derive(Default)]
struct MemoryObjectReader {
    objects: Mutex<HashMap<Oid, (ObjectKind, Bytes)>>,
    size_overrides: Mutex<HashMap<Oid, u64>>,
    fail_oids: Mutex<HashSet<Oid>>,
    header_calls: AtomicUsize,
    headers_calls: AtomicUsize,
    read_calls: AtomicUsize,
    read_batch_calls: AtomicUsize,
    prefer_whole_pack_cache_calls: AtomicUsize,
    read_oids: Mutex<Vec<Oid>>,
}

impl MemoryObjectReader {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn put(&self, format: ObjectFormat, kind: ObjectKind, data: impl Into<Vec<u8>>) -> Oid {
        let data = data.into();
        let oid = compute_object_oid(format, kind, &data);
        self.objects
            .lock()
            .unwrap()
            .insert(oid, (kind, Bytes::from(data)));
        oid
    }

    fn put_blob(&self, format: ObjectFormat, data: &[u8]) -> Oid {
        self.put(format, ObjectKind::Blob, data.to_vec())
    }

    fn put_sized_blob(&self, format: ObjectFormat, data: &[u8], reported_size: u64) -> Oid {
        let oid = self.put_blob(format, data);
        self.size_overrides
            .lock()
            .unwrap()
            .insert(oid, reported_size);
        oid
    }

    fn put_tree(&self, format: ObjectFormat, entries: &[(&str, &str, Oid)]) -> Oid {
        self.put(format, ObjectKind::Tree, make_tree(entries))
    }

    fn put_commit(
        &self,
        format: ObjectFormat,
        tree: Oid,
        parents: &[Oid],
        author: (&str, &str, i64, &str),
        message: &str,
    ) -> Oid {
        let (author_name, author_email, when_secs, tz) = author;
        let raw = make_commit_with_author(
            tree,
            parents,
            author_name,
            author_email,
            when_secs,
            tz,
            message,
        );
        self.put(format, ObjectKind::Commit, raw)
    }

    fn put_tag(
        &self,
        format: ObjectFormat,
        target: (Oid, ObjectKind),
        name: &str,
        tagger: Option<(&str, &str, i64, &str)>,
        message: &str,
    ) -> Oid {
        let raw = make_tag(target.0, target.1, name, tagger, message);
        self.put(format, ObjectKind::Tag, raw)
    }

    fn remove(&self, oid: &Oid) -> Option<(ObjectKind, Bytes)> {
        self.objects.lock().unwrap().remove(oid)
    }

    fn restore(&self, oid: Oid, obj: (ObjectKind, Bytes)) {
        self.objects.lock().unwrap().insert(oid, obj);
    }

    fn fail_on(&self, oid: Oid) {
        self.fail_oids.lock().unwrap().insert(oid);
    }

    fn clear_faults(&self) {
        self.fail_oids.lock().unwrap().clear();
    }

    fn reset_counts(&self) {
        self.header_calls.store(0, Ordering::SeqCst);
        self.headers_calls.store(0, Ordering::SeqCst);
        self.read_calls.store(0, Ordering::SeqCst);
        self.read_batch_calls.store(0, Ordering::SeqCst);
        self.prefer_whole_pack_cache_calls
            .store(0, Ordering::SeqCst);
        self.read_oids.lock().unwrap().clear();
    }

    fn header_calls(&self) -> usize {
        self.header_calls.load(Ordering::SeqCst)
    }

    fn headers_calls(&self) -> usize {
        self.headers_calls.load(Ordering::SeqCst)
    }

    fn read_calls(&self) -> usize {
        self.read_calls.load(Ordering::SeqCst)
    }

    fn read_batch_calls(&self) -> usize {
        self.read_batch_calls.load(Ordering::SeqCst)
    }

    fn prefer_whole_pack_cache_calls(&self) -> usize {
        self.prefer_whole_pack_cache_calls.load(Ordering::SeqCst)
    }

    fn read_oids(&self) -> Vec<Oid> {
        self.read_oids.lock().unwrap().clone()
    }

    fn reported_size(&self, oid: &Oid, actual: usize) -> u64 {
        self.size_overrides
            .lock()
            .unwrap()
            .get(oid)
            .copied()
            .unwrap_or(actual as u64)
    }
}

#[portable_async_trait]
impl GitObjectReader for MemoryObjectReader {
    async fn header(&self, oid: &Oid) -> Result<Option<ObjectHeader>, PortError> {
        self.header_calls.fetch_add(1, Ordering::SeqCst);
        let failed = self.fail_oids.lock().unwrap().contains(oid);
        if failed {
            Err(PortError::Unavailable(format!(
                "injected failure for {oid}"
            )))
        } else {
            let entry = self
                .objects
                .lock()
                .unwrap()
                .get(oid)
                .map(|(k, b)| (*k, b.len()));
            Ok(entry.map(|(k, len)| (k, self.reported_size(oid, len))))
        }
    }

    async fn headers(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectHeader>, PortError> {
        self.headers_calls.fetch_add(1, Ordering::SeqCst);
        let fail_oids = self.fail_oids.lock().unwrap();
        for oid in oids {
            if fail_oids.contains(oid) {
                return Err(PortError::Unavailable(format!(
                    "injected failure for {oid}"
                )));
            }
        }
        drop(fail_oids);
        let guard = self.objects.lock().unwrap();
        let overrides = self.size_overrides.lock().unwrap();
        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            if let Some((k, b)) = guard.get(&oid) {
                let len = overrides.get(&oid).copied().unwrap_or(b.len() as u64);
                out.insert(oid, (*k, len));
            }
        }
        Ok(out)
    }

    async fn read(&self, oid: &Oid, max_bytes: u64) -> Result<Option<ObjectData>, PortError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        self.read_oids.lock().unwrap().push(*oid);
        let failed = self.fail_oids.lock().unwrap().contains(oid);
        if failed {
            Err(PortError::Unavailable(format!(
                "injected failure for {oid}"
            )))
        } else {
            let entry = self.objects.lock().unwrap().get(oid).cloned();
            match entry {
                None => Ok(None),
                Some((k, b)) => {
                    let size = self.reported_size(oid, b.len());
                    if size > max_bytes {
                        Err(PortError::TooLarge { limit: max_bytes })
                    } else {
                        Ok(Some((k, b)))
                    }
                }
            }
        }
    }

    async fn read_batch(
        &self,
        oids: &[Oid],
        max_bytes: u64,
    ) -> Result<HashMap<Oid, ObjectData>, PortError> {
        self.read_batch_calls.fetch_add(1, Ordering::SeqCst);
        let fail_oids = self.fail_oids.lock().unwrap();
        for oid in oids {
            if fail_oids.contains(oid) {
                return Err(PortError::Unavailable(format!(
                    "injected failure for {oid}"
                )));
            }
        }
        drop(fail_oids);
        let guard = self.objects.lock().unwrap();
        let overrides = self.size_overrides.lock().unwrap();
        let mut recorded = self.read_oids.lock().unwrap();
        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            if out.contains_key(&oid) {
                continue;
            }
            recorded.push(oid);
            if let Some((k, b)) = guard.get(&oid) {
                let size = overrides.get(&oid).copied().unwrap_or(b.len() as u64);
                if size > max_bytes {
                    return Err(PortError::TooLarge { limit: max_bytes });
                }
                out.insert(oid, (*k, b.clone()));
            }
        }
        Ok(out)
    }

    fn prefer_whole_pack_cache(&self) {
        self.prefer_whole_pack_cache_calls
            .fetch_add(1, Ordering::SeqCst);
    }
}

/// Compact mini-repository builder for single-branch / multi-branch test
/// fixtures (languages, blame, peel, history cache).
struct MiniRepo {
    format: ObjectFormat,
    repo_did: RepoDid,
    objects: Arc<MemoryObjectReader>,
    meta: Arc<MemRepoMetaStore>,
    engine: GitReadEngine,
}

impl MiniRepo {
    fn new(format: ObjectFormat) -> Self {
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "main").into_store());
        let engine = GitReadEngine::new(
            repo_did.clone(),
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        );
        Self {
            format,
            repo_did,
            objects,
            meta,
            engine,
        }
    }

    fn engine_with_budgets(&self, budgets: ReadBudgets) -> GitReadEngine {
        GitReadEngine::new(
            self.repo_did.clone(),
            Arc::clone(&self.objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&self.meta) as Arc<dyn GitMetaReader>,
        )
        .with_budgets(budgets)
    }

    fn put_blob(&self, data: &[u8]) -> Oid {
        self.objects.put_blob(self.format, data)
    }

    fn put_tree(&self, entries: &[(&str, &str, Oid)]) -> Oid {
        self.objects.put_tree(self.format, entries)
    }

    fn commit_root(
        &self,
        branch: &str,
        root: Oid,
        parents: &[Oid],
        ts: i64,
        msg: &str,
        indexed: bool,
    ) -> Oid {
        let cid = self.objects.put_commit(
            self.format,
            root,
            parents,
            ("dev", "dev@example.com", ts, "+0000"),
            msg,
        );
        if indexed {
            self.meta.add_commit(
                &self.repo_did,
                &CommitRow {
                    oid: cid,
                    tree_oid: root,
                    parents: parents.to_vec(),
                    author_time: ts,
                    committer_time: ts,
                    author_line: "dev <dev@example.com>".into(),
                    summary: msg.trim().into(),
                },
            );
        }
        set_ref(
            &self.meta,
            &self.repo_did,
            &format!("refs/heads/{branch}"),
            cid,
        );
        cid
    }

    /// Creates a flat root tree of `(mode, name, bytes)` files, commits it to
    /// `branch`, and returns `(root_tree_oid, commit_oid, file_oids_by_name)`.
    fn commit_files(
        &self,
        branch: &str,
        files: &[(&str, &str, &[u8])],
        ts: i64,
        indexed: bool,
    ) -> (Oid, Oid, HashMap<String, Oid>) {
        let mut by_name = HashMap::with_capacity(files.len());
        let mut entries: Vec<(&str, &str, Oid)> = files
            .iter()
            .map(|&(mode, name, data)| {
                let oid = self.put_blob(data);
                by_name.insert(name.to_string(), oid);
                (mode, name, oid)
            })
            .collect();
        entries.sort_by_key(|&(_, name, _)| name);
        let root = self.put_tree(&entries);
        let commit = self.commit_root(branch, root, &[], ts, &format!("{branch}\n"), indexed);
        (root, commit, by_name)
    }
}

struct SeededRepo {
    repo_did: RepoDid,
    engine: GitReadEngine,
    objects: Arc<MemoryObjectReader>,
    meta: Arc<MemRepoMetaStore>,
    c1: Oid,
    c2: Oid,
    c3: Oid,
    c4: Oid,
    t1: Oid,
    t2: Oid,
    t3: Oid,
    t4: Oid,
    hidden_commit: Oid,
    annotated_tag_oid: Oid,
    submodule_oid: Oid,
}

impl SeededRepo {
    fn index_commits(&self) {
        let rows = [
            (self.c1, self.t1, vec![], 1_780_309_800, "first"),
            (self.c2, self.t2, vec![self.c1], 1_780_309_860, "add src"),
            (self.c3, self.t3, vec![self.c2], 1_780_309_920, "add logo"),
            (
                self.c4,
                self.t4,
                vec![self.c3],
                1_780_309_980,
                "update readme",
            ),
        ];
        for (oid, tree_oid, parents, ts, summary) in rows {
            self.meta.add_commit(
                &self.repo_did,
                &CommitRow {
                    oid,
                    tree_oid,
                    parents,
                    author_time: ts,
                    committer_time: ts,
                    author_line: "nel <nel@oyster.cafe>".into(),
                    summary: summary.into(),
                },
            );
        }
    }
}

fn set_ref(meta: &MemRepoMetaStore, repo: &RepoDid, name: &str, oid: Oid) {
    meta.set_ref(repo, &RefName::new(name).unwrap(), oid);
}

/// Builds a realistic 4-commit repository in either SHA-1 or SHA-256 format.
fn build_seeded_repo(format: ObjectFormat) -> SeededRepo {
    let objects = MemoryObjectReader::new();
    let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
    let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "main").into_store());

    // Commit 1 (2026-06-01T12:30:00+02:00 = 1780309800): README.md
    let readme_v1 = objects.put_blob(format, b"# coral\n\nhello\n");
    let t1 = objects.put_tree(format, &[("100644", "README.md", readme_v1)]);
    let c1 = objects.put_commit(
        format,
        t1,
        &[],
        ("nel", "nel@oyster.cafe", 1_780_309_800, "+0200"),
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
    let sub_commit_oid = compute_object_oid(format, ObjectKind::Commit, b"sub");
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
        ("nel", "nel@oyster.cafe", 1_780_309_860, "+0200"),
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
        ("nel", "nel@oyster.cafe", 1_780_309_920, "+0200"),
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
        ("nel", "nel@oyster.cafe", 1_780_309_980, "+0200"),
        "update readme\n",
    );

    // Hidden commit only reachable from refs/tngl/keep/* and refs/cobs/*
    let secret_blob = objects.put_blob(format, b"top secret\n");
    let t_hidden = objects.put_tree(format, &[("100644", "secret.txt", secret_blob)]);
    let hidden_commit = objects.put_commit(
        format,
        t_hidden,
        &[c4],
        ("nel", "nel@oyster.cafe", 1_780_310_040, "+0200"),
        "hidden cob commit\n",
    );

    let annotated_tag_oid = objects.put_tag(
        format,
        (c3, ObjectKind::Commit),
        "v1.0.0",
        Some(("nel", "nel@oyster.cafe", 1_780_310_000, "+0000")),
        "release one\n",
    );

    // Public refs
    set_ref(&meta, &repo_did, "refs/heads/main", c4);
    set_ref(&meta, &repo_did, "refs/heads/feature", c2);
    set_ref(&meta, &repo_did, "refs/heads/hidden", c4);
    set_ref(&meta, &repo_did, "refs/tags/v1.0.0", annotated_tag_oid);
    set_ref(&meta, &repo_did, "refs/tags/lightweight", c3);

    // Hidden / internal refs (must NEVER leak or resolve!)
    set_ref(
        &meta,
        &repo_did,
        "refs/tngl/keep/patch1/head",
        hidden_commit,
    );
    set_ref(
        &meta,
        &repo_did,
        "refs/cobs/org.tangled.track.ticket/1",
        hidden_commit,
    );
    set_ref(&meta, &repo_did, "refs/hidden/secret", hidden_commit);
    set_ref(&meta, &repo_did, "refs/atproto/sync", hidden_commit);

    let engine = GitReadEngine::new(
        repo_did.clone(),
        Arc::clone(&objects) as Arc<dyn GitObjectReader>,
        Arc::clone(&meta) as Arc<dyn GitMetaReader>,
    );
    SeededRepo {
        repo_did,
        engine,
        objects,
        meta,
        c1,
        c2,
        c3,
        c4,
        t1,
        t2,
        t3,
        t4,
        hidden_commit,
        annotated_tag_oid,
        submodule_oid: sub_commit_oid,
    }
}

#[test]
fn rev_resolution_handles_refs_peels_ancestors_and_rejects_hidden() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;

        for (spec, expected) in [
            (None, seeded.c4),
            (Some("HEAD"), seeded.c4),
            (Some("main"), seeded.c4),
            (Some("refs/heads/main"), seeded.c4),
            (Some("v1.0.0"), seeded.c3),
            (Some("v1.0.0^{commit}"), seeded.c3),
            (Some("v1.0.0~1"), seeded.c2),
            (Some("HEAD~2"), seeded.c2),
            (Some("main^1"), seeded.c3),
            (Some("hidden"), seeded.c4),
        ] {
            assert_eq!(
                engine.resolve_commit(spec).await.unwrap(),
                expected,
                "revspec {spec:?}"
            );
        }
        assert_eq!(
            engine
                .resolve_commit(Some(&seeded.c2.to_hex()))
                .await
                .unwrap(),
            seeded.c2
        );

        // Hidden refs and unreachable raw OIDs MUST be rejected with
        // RefNotFound.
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
                "forbidden ref {forbidden} must not resolve"
            );
        }
    });
}

#[test]
fn get_tree_and_list_commits_return_entries_attribution_and_paginated_logs() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;

        // get_tree: root & subdir, exact modes, sizes, and lastCommit
        // attribution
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
        assert_eq!(src_dir.last_commit.as_ref().unwrap().hash, seeded.c2);
        assert_eq!(tree.last_commit.as_ref().unwrap().hash, seeded.c4);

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

        for missing_path in ["does-not-exist", "deps/lib"] {
            assert_eq!(
                engine
                    .get_tree(TreeParams {
                        refspec: Some("main".into()),
                        path: Some(missing_path.into()),
                    })
                    .await,
                Err(ReadsError::PathNotFound)
            );
        }

        // list_commits: fallback pagination + path filtering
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
                cursor: p1.cursor,
            })
            .await
            .unwrap();
        assert_eq!(p2.commits.len(), 2);
        assert_eq!(p2.commits[0].hash, seeded.c2);
        assert_eq!(p2.commits[1].hash, seeded.c1);
        assert_eq!(p2.cursor, None);

        // Path-filtered log for README.md (touched in c4 and c1 only)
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
    });
}

#[test]
fn list_branches_tags_and_refs_return_sorted_paginated_metadata() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;

        // list_branches & get_branch
        let branches = engine
            .list_branches(ListBranchesParams::default())
            .await
            .unwrap();
        assert_eq!(branches.total, 3);
        assert_eq!(branches.default_branch.as_ref().unwrap().as_str(), "main");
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

        // list_tags & get_tag
        let tags = engine.list_tags(ListTagsParams::default()).await.unwrap();
        assert_eq!(tags.total, 2);
        let ann = tags
            .tags
            .iter()
            .find(|t| t.name.as_str() == "v1.0.0")
            .unwrap();
        assert_eq!(ann.oid, seeded.c3);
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

        // list_refs: public refs only, lexicographical order, pagination &
        // defaultBranch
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
fn get_blob_get_entry_and_get_diff_handle_text_binary_symlinks_and_submodules() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;

        // get_blob & get_entry (text, binary, symlink, submodule + .gitmodules)
        let expected_readme = b"# coral\n\nhello reef\n";
        let blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        assert_eq!(blob.bytes.as_ref(), expected_readme);
        let expected_etag = format!("\"{}\"", lowercase_hex(&Sha256::digest(expected_readme)));
        assert_eq!(blob.etag, expected_etag);

        let bin_blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "logo.png".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            bin_blob.bytes.as_ref(),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary"
        );

        let link_blob = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "doc-link".into(),
            })
            .await
            .unwrap();
        assert_eq!(link_blob.bytes.as_ref(), b"README.md");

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

        // get_diff (exact Tangled 1.0 JSON shape + binary diff)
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
        assert_eq!(bin_diff.diffs[0].lhs_src.oid, Oid::null(ObjectFormat::Sha1));
        assert_eq!(bin_diff.diffs[0].rhs_src.path, "logo.png");
        assert!(bin_diff.diffs[0].rhs_src.is_binary);
        assert_eq!(
            bin_diff.diffs[0].has_byte_changes,
            Some(ByteChangesOut {
                lhs: 0,
                rhs: b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary".len() as u64,
            })
        );
    });
}

#[test]
fn get_blame_get_archive_and_list_languages_work_on_seeded_repo() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;
        let expected_readme = b"# coral\n\nhello reef\n";

        // get_blame
        let blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        assert_eq!(blame.commit, seeded.c4);
        assert_eq!(
            blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 2,
                    commit: seeded.c1,
                },
                BlameRunOut {
                    start: 3,
                    count: 1,
                    commit: seeded.c4,
                },
            ]
        );
        assert_eq!(blame.commits.len(), 2);
        let c1_blame = blame.commits.iter().find(|c| c.sha == seeded.c1).unwrap();
        assert_eq!(c1_blame.subject, "first");
        let c4_blame = blame.commits.iter().find(|c| c.sha == seeded.c4).unwrap();
        assert_eq!(c4_blame.subject, "update readme");
        assert_eq!(c4_blame.authored_at, "2026-06-01T12:33:00+02:00");

        // get_archive: tar.gz and zip decompression verification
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
        assert_eq!(tar_files["coral/main/README.md"].2, expected_readme);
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

        // list_languages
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
    });
}

#[test]
fn sha256_object_parsing_and_reads_handle_32_byte_oids() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha256);
        let engine = &seeded.engine;
        assert_eq!(seeded.c4.to_hex().len(), 64);

        // 64-hex rev resolution, annotated tag peel, and hidden-OID rejection
        assert_eq!(
            engine
                .resolve_commit(Some(&seeded.c2.to_hex()))
                .await
                .unwrap(),
            seeded.c2
        );
        assert_eq!(
            engine.resolve_commit(Some("v1.0.0")).await.unwrap(),
            seeded.c3
        );
        assert_eq!(
            engine
                .resolve_commit(Some(&seeded.hidden_commit.to_hex()))
                .await,
            Err(ReadsError::RefNotFound)
        );

        // Tree parsing with 32-byte raw OIDs + commit cursor round-trip
        let tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: Some("src".into()),
            })
            .await
            .unwrap();
        assert_eq!(tree.entries[0].name, "main.rs");
        assert_eq!(
            tree.entries[0].last_commit.as_ref().unwrap().hash,
            seeded.c2
        );

        let commits = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(commits.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        // Diff null OID uses SHA-256 zero hash
        let bin_diff = engine
            .get_diff(GetDiffParams {
                base: seeded.c2.to_hex(),
                head: seeded.c3.to_hex(),
                paths: vec![],
            })
            .await
            .unwrap();
        assert_eq!(
            bin_diff.diffs[0].lhs_src.oid,
            Oid::null(ObjectFormat::Sha256)
        );

        // Annotated tag peel + blame + archive
        let tag = engine
            .get_tag(GetTagParams {
                tag: "v1.0.0".into(),
            })
            .await
            .unwrap();
        assert_eq!(tag.oid, seeded.c3);
        let blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        assert_eq!(blame.runs.len(), 2);
        let arch = engine
            .get_archive(GetArchiveParams {
                refspec: "main".into(),
                prefix: "sha256".into(),
                format: ArchiveFormat::Tar,
                max_archive_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(arch.commit, seeded.c4);
        assert_ne!(seeded.annotated_tag_oid, seeded.c3);
    });
}

#[test]
fn list_commits_uses_meta_store_query_commits_fast_path() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        seeded.index_commits();

        // Remove c2 and c1 from object storage during page 1 so any fallback
        // parent-object walk would fail or read beyond the returned page.
        let saved_c2 = seeded.objects.remove(&seeded.c2).unwrap();
        let saved_c1 = seeded.objects.remove(&seeded.c1).unwrap();
        seeded.objects.reset_counts();
        seeded.meta.reset_counts();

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
        assert_eq!(seeded.meta.query_commits_calls(), 1);
        assert_eq!(
            seeded.meta.prefetch_calls(),
            0,
            "fast path must not fall back to commit-graph walk"
        );
        assert_eq!(seeded.objects.read_calls(), 0);
        assert_eq!(seeded.objects.read_batch_calls(), 1);
        let page1_reads: HashSet<Oid> = seeded.objects.read_oids().into_iter().collect();
        assert_eq!(page1_reads, HashSet::from([seeded.c4, seeded.c3]));
        assert_eq!(page1.commits.len(), 2);
        assert_eq!(page1.commits[0].hash, seeded.c4);
        assert_eq!(page1.commits[1].hash, seeded.c3);
        assert_eq!(page1.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        // Restore c2/c1 for page 2 and prove c4/c3 bodies are not walked.
        seeded.objects.restore(seeded.c2, saved_c2);
        seeded.objects.restore(seeded.c1, saved_c1);
        seeded.objects.reset_counts();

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
        assert_eq!(seeded.meta.query_commits_calls(), 2);
        assert_eq!(seeded.meta.prefetch_calls(), 0);
        assert_eq!(seeded.objects.read_calls(), 0);
        assert_eq!(seeded.objects.read_batch_calls(), 1);
        let page2_reads: HashSet<Oid> = seeded.objects.read_oids().into_iter().collect();
        assert_eq!(page2_reads, HashSet::from([seeded.c2, seeded.c1]));
        assert_eq!(page2.commits.len(), 2);
        assert_eq!(page2.commits[0].hash, seeded.c2);
        assert_eq!(page2.commits[1].hash, seeded.c1);
        assert_eq!(page2.cursor, None);
    });
}

#[test]
fn batched_reads_eliminate_n_plus_one_rpcs_and_enable_pack_cache() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        seeded.index_commits();
        let engine = &seeded.engine;

        // get_blob: no redundant pre-read header() call
        seeded.objects.reset_counts();
        let _ = engine
            .get_blob(GetBlobParams {
                refspec: Some("main".into()),
                path: "README.md".into(),
            })
            .await
            .unwrap();
        // Only the commit peel checks header once; blob itself is read
        // directly.
        assert_eq!(seeded.objects.header_calls(), 1);

        // get_tree: batches entry headers in one headers() call
        seeded.objects.reset_counts();
        let _ = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: None,
            })
            .await
            .unwrap();
        assert_eq!(seeded.objects.headers_calls(), 1);
        assert_eq!(seeded.objects.header_calls(), 1);

        // list_branches: single read_batch for all branches
        seeded.objects.reset_counts();
        let _ = engine
            .list_branches(ListBranchesParams::default())
            .await
            .unwrap();
        assert_eq!(seeded.objects.read_calls(), 0);
        assert_eq!(seeded.objects.read_batch_calls(), 1);

        // list_tags: batched tag read + batched commit peel
        seeded.objects.reset_counts();
        let _ = engine.list_tags(ListTagsParams::default()).await.unwrap();
        assert_eq!(seeded.objects.read_calls(), 0);
        assert!(seeded.objects.read_batch_calls() <= 2);

        // get_branch: count_reachable_commits uses 1-RPC GitMetaReader method
        // (no prefetch_commit_graph loop and no ancestor object reads)
        let saved_c1 = seeded.objects.remove(&seeded.c1).unwrap();
        let saved_c2 = seeded.objects.remove(&seeded.c2).unwrap();
        let saved_c3 = seeded.objects.remove(&seeded.c3).unwrap();
        seeded.objects.reset_counts();
        seeded.meta.reset_counts();
        let branch = engine
            .get_branch(GetBranchParams {
                name: "main".into(),
            })
            .await
            .unwrap();
        assert_eq!(branch.total_commits, 4);
        assert_eq!(seeded.meta.prefetch_calls(), 0);
        assert_eq!(seeded.objects.read_calls(), 1); // only tip commit body
        assert_eq!(seeded.objects.read_batch_calls(), 0);
        seeded.objects.restore(seeded.c1, saved_c1);
        seeded.objects.restore(seeded.c2, saved_c2);
        seeded.objects.restore(seeded.c3, saved_c3);

        // get_archive: enables whole-pack cache and batches headers + blobs
        seeded.objects.reset_counts();
        let _ = engine
            .get_archive(GetArchiveParams {
                refspec: "main".into(),
                prefix: "coral".into(),
                format: ArchiveFormat::TarGz,
                max_archive_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(seeded.objects.prefer_whole_pack_cache_calls(), 1);
        assert!(seeded.objects.headers_calls() >= 1);
        assert!(seeded.objects.read_batch_calls() >= 1);
        // Only commit + root tree are read singly; subtrees and blobs are
        // batched.
        assert_eq!(seeded.objects.header_calls(), 1);

        // list_languages: enables whole-pack cache and batches
        // trees/headers/blobs
        seeded.objects.reset_counts();
        let _ = engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        assert_eq!(seeded.objects.prefer_whole_pack_cache_calls(), 1);
        assert_eq!(seeded.objects.headers_calls(), 1);
        assert!(seeded.objects.read_batch_calls() >= 2);
        assert_eq!(seeded.objects.read_calls(), 0);
    });
}

#[test]
fn port_errors_propagate_instead_of_mapping_to_not_found_or_empty() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.engine;

        // 1. Failing object read on main tip must propagate PortError from
        //    resolve_commit, get_branch, and list_commits cursor peel.
        seeded.objects.fail_on(seeded.c4);
        assert!(matches!(
            engine
                .get_branch(GetBranchParams {
                    name: "main".into(),
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        assert!(matches!(
            engine.resolve_commit(Some("main")).await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        assert!(matches!(
            engine
                .list_commits(ListCommitsParams {
                    refspec: "feature".into(),
                    path: None,
                    limit: Some(5),
                    cursor: Some(seeded.c4.to_hex()),
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        seeded.objects.clear_faults();

        // 2. Failing peel target on annotated tag must propagate PortError from
        //    list_tags / get_tag instead of silently returning unpeeled
        //    fallback.
        seeded.objects.fail_on(seeded.c3);
        assert!(matches!(
            engine.list_tags(ListTagsParams::default()).await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        assert!(matches!(
            engine
                .get_tag(GetTagParams {
                    tag: "v1.0.0".into(),
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));

        // 3. Failing parent commit during last_commits must propagate PortError
        //    from get_tree and get_entry instead of returning empty
        //    attribution.
        assert!(matches!(
            engine
                .get_tree(TreeParams {
                    refspec: Some("main".into()),
                    path: None,
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        assert!(matches!(
            engine
                .get_entry(GetEntryParams {
                    refspec: Some("main".into()),
                    path: "src".into(),
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));

        // 4. Failing public ref tip during raw-OID reachability (c1 is not a
        //    direct ref tip) and path-log cursor peel must propagate PortError.
        assert!(matches!(
            engine.resolve_commit(Some(&seeded.c1.to_hex())).await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        assert!(matches!(
            engine
                .list_commits(ListCommitsParams {
                    refspec: "feature".into(),
                    path: Some("README.md".into()),
                    limit: Some(5),
                    cursor: Some(format!("{}.0.{}", seeded.c3, seeded.c3)),
                })
                .await,
            Err(ReadsError::Port(PortError::Unavailable(_)))
        ));
        seeded.objects.clear_faults();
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
            seeded.repo_did.clone(),
            Arc::clone(&seeded.objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&seeded.meta) as Arc<dyn GitMetaReader>,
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
        assert_eq!(wire.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(wire.code(), "BlobTooLarge");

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
        assert_eq!(wire.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(wire.code(), "BlameTooLarge");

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
            assert_eq!(wire.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(wire.code(), "ArchiveTooLarge");
        }

        // Tree lastCommit budget exhaustion returns partial entries gracefully.
        let tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: None,
            })
            .await
            .unwrap();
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
            seeded.repo_did.clone(),
            Arc::clone(&seeded.objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&seeded.meta) as Arc<dyn GitMetaReader>,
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
        assert_eq!(wire.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(wire.code(), "BlameTimeout");

        // Languages timeout returns partial/empty result, NOT an error.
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
fn languages_detect_tsx_typst_and_prune_vendor_doc_dirs_and_empty_files() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha256);

        let tsx = repo.put_blob(b"export const App = () => <div/>;\n");
        let typ = repo.put_blob(b"= Hello Typst\n");
        let janet = repo.put_blob(b"(print \"hi\")\n");
        let empty_rs = repo.put_blob(b"");
        let lockfile = repo.put_blob(b"version = 3\n");
        let vendor_js = repo.put_blob(b"console.log('vendored');\n");
        let doc_rs = repo.put_blob(b"fn doc_example() {}\n");

        let nm_tree = repo.put_tree(&[("100644", "dep.js", vendor_js)]);
        let docs_tree = repo.put_tree(&[("100644", "guide.rs", doc_rs)]);
        let nested_doc_tree = repo.put_tree(&[("100644", "api.rs", doc_rs)]);
        let src_tree = repo.put_tree(&[
            ("100644", "App.tsx", tsx),
            ("40000", "documentation", nested_doc_tree),
        ]);

        // Inject faults on vendor + doc subtrees to prove they are pruned at
        // `EntryKind::Tree` without ever being loaded.
        repo.objects.fail_on(nm_tree);
        repo.objects.fail_on(docs_tree);
        repo.objects.fail_on(nested_doc_tree);

        let root = repo.put_tree(&[
            ("100644", "Cargo.lock", lockfile),
            ("100644", "doc.typ", typ),
            ("40000", "docs", docs_tree),
            ("100644", "empty.rs", empty_rs),
            ("40000", "node_modules", nm_tree),
            ("100644", "script.janet", janet),
            ("40000", "src", src_tree),
        ]);
        repo.commit_root("main", root, &[], 100, "init\n", true);

        let out = repo
            .engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        let names: Vec<&str> = out.languages.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["TypeScript", "Typst", "Janet"]);
        assert_eq!(out.total_files, Some(3));
        assert_eq!(
            out.total_size,
            Some(
                (b"export const App = () => <div/>;\n".len()
                    + b"= Hello Typst\n".len()
                    + b"(print \"hi\")\n".len()) as u64
            )
        );
        assert_eq!(
            out.languages[0].color.as_deref(),
            Some(Language::Typescript.hex())
        );
        assert_eq!(
            out.languages[1].color.as_deref(),
            Some(Language::Typst.hex())
        );
        assert_eq!(
            out.languages[2].color.as_deref(),
            Some(Language::Janet.hex())
        );

        // Blank-only repo omits totalSize and totalFiles (never NaN).
        let blank_root = repo.put_tree(&[("100644", "empty.rs", empty_rs)]);
        repo.commit_root("blank", blank_root, &[], 200, "blank\n", false);
        let blank_out = repo
            .engine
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
fn languages_zero_blob_read_fast_path_and_ambiguous_sample_classification() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // 1. Purely unambiguous counted files + non-counted/binary files: must
        //    perform ZERO blob reads and ZERO headers() calls on ignored files.
        let (root_fast, _, fast_oids) = repo.commit_files(
            "main",
            &[
                ("100644", "Cargo.toml", b"[package]\nname = \"x\"\n"),
                ("100644", "Dockerfile", b"FROM alpine:3.20\n"),
                ("100644", "Makefile", b"all:\n\techo ok\n"),
                ("100644", "app.py", b"print('hi')\n"),
                ("100644", "config.yaml", b"key: value\n"),
                ("100644", "data.json", b"{\"ok\":true}\n"),
                ("100644", "flake.nix", b"{ pkgs }: pkgs.hello\n"),
                ("100644", "font.woff2", b"wOF2\x00font"),
                ("100644", "go.mod", b"module example.com/app\n"),
                ("100644", "index.js", b"export const x = 1;\n"),
                ("100644", "logo.png", b"\x89PNG\r\n\x1a\n\x00binary"),
                ("100644", "main.rs", b"fn main() {}\n"),
                ("100644", "notes.typ", b"= Title\n"),
                ("100644", "server.go", b"package main\nfunc main() {}\n"),
                ("100644", "styles.css", b"body { color: red; }\n"),
            ],
            100,
            true,
        );
        for ignored in [
            "logo.png",
            "data.json",
            "Cargo.toml",
            "config.yaml",
            "font.woff2",
            "go.mod",
        ] {
            repo.objects.fail_on(fast_oids[ignored]);
        }

        repo.objects.reset_counts();
        let fast_out = repo
            .engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        assert_eq!(fast_out.total_files, Some(9));
        let fast_names: HashSet<&str> =
            fast_out.languages.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(
            fast_names,
            HashSet::from([
                "Rust",
                "Go",
                "Python",
                "Nix",
                "CSS",
                "JavaScript",
                "Docker",
                "Makefile",
                "Typst",
            ])
        );
        assert_eq!(repo.objects.read_calls(), 0);
        assert_eq!(repo.objects.read_batch_calls(), 1);
        assert_eq!(repo.objects.read_oids(), vec![root_fast]);

        // 2. Mixed repo with ambiguous extensions (`.h`, `.v`, `.ts`, `.html`)
        //    and extensionless shebang script: reads ONLY the ambiguous
        //    samples.
        let (root_mixed, _, mixed_oids) = repo.commit_files(
            "mixed",
            &[
                ("100644", "app.ts", b"export const answer: number = 42;\n"),
                ("100644", "chip.v", b"module top(input clk);\nendmodule\n"),
                ("100644", "logo.png", b"\x89PNG\r\n\x1a\n\x00binary"),
                ("100644", "main.rs", b"fn main() {}\n"),
                ("100644", "page.html", b"<h1>Hello</h1>\n"),
                (
                    "100644",
                    "proof.v",
                    b"Require Import Coq.Init.Logic.\nTheorem t : True. Proof. exact I. Qed.\n",
                ),
                ("100755", "runner", b"#!/usr/bin/env python3\nprint(1)\n"),
                ("100644", "sys.h", b"#include <stdio.h>\nvoid hi(void);\n"),
                ("100644", "tpl.html", b"{% extends \"base.html\" %}\n"),
                (
                    "100644",
                    "widget.h",
                    b"#include <iostream>\nnamespace ui {\nclass Widget {};\n}\n",
                ),
            ],
            200,
            true,
        );

        repo.objects.reset_counts();
        let mixed_out = repo
            .engine
            .list_languages(ListLanguagesParams {
                refspec: Some("mixed".into()),
            })
            .await
            .unwrap();
        assert_eq!(mixed_out.total_files, Some(9));
        let mixed_names: HashSet<&str> = mixed_out
            .languages
            .iter()
            .map(|l| l.name.as_str())
            .collect();
        assert_eq!(
            mixed_names,
            HashSet::from([
                "Rust",
                "C",
                "C++",
                "Verilog",
                "Rocq Prover",
                "TypeScript",
                "HTML",
                "Jinja-like",
                "Python",
            ])
        );
        let read_set: HashSet<Oid> = repo.objects.read_oids().into_iter().collect();
        assert!(!read_set.contains(&mixed_oids["main.rs"]));
        assert!(!read_set.contains(&mixed_oids["logo.png"]));
        assert_eq!(
            read_set,
            HashSet::from([
                root_mixed,
                mixed_oids["sys.h"],
                mixed_oids["widget.h"],
                mixed_oids["chip.v"],
                mixed_oids["proof.v"],
                mixed_oids["app.ts"],
                mixed_oids["page.html"],
                mixed_oids["tpl.html"],
                mixed_oids["runner"],
            ])
        );
    });
}

#[test]
fn languages_wire_json_reports_file_count_and_canonical_colors() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        repo.commit_files(
            "main",
            &[
                ("100644", "App.tsx", b"export const App = () => <main />;\n"),
                ("100644", "app.ts", b"export const answer: number = 42;\n"),
                ("100644", "init.fish", b"set -gx FOO bar\n"),
                (
                    "100644",
                    "lib.rs",
                    b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
                ),
                ("100644", "main.rs", b"fn main() { println!(\"hi\"); }\n"),
                ("100644", "prog.zena", b"let x = 1\n"),
                (
                    "100644",
                    "proof.v",
                    b"Require Import Coq.Init.Logic.\nTheorem t : True. Proof. exact I. Qed.\n",
                ),
                ("100755", "run.sh", b"#!/bin/sh\necho ok\n"),
                ("100644", "server.go", b"package main\nfunc main() {}\n"),
                ("100644", "styles.css", b"body { color: #333; }\n"),
            ],
            100,
            false,
        );

        let out = repo
            .engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();
        let json = serde_json::to_value(&out).unwrap();
        let langs = json["languages"].as_array().unwrap();
        let by_name: HashMap<&str, &serde_json::Value> = langs
            .iter()
            .map(|entry| (entry["name"].as_str().unwrap(), entry))
            .collect();

        for entry in langs {
            assert!(
                entry.get("file_count").is_none(),
                "wire JSON must use camelCase fileCount"
            );
        }

        for (name, count, color) in [
            ("Rust", 2, Some(Language::Rust.hex())),
            ("Go", 1, Some(Language::Go.hex())),
            ("TypeScript", 2, Some(Language::Typescript.hex())),
            ("CSS", 1, Some(Language::Css.hex())),
            ("Shell", 2, Some(Language::Shell.hex())),
            ("Rocq Prover", 1, Some(Language::Coq.hex())),
            ("Zena", 1, None),
        ] {
            assert_eq!(by_name[name]["fileCount"], count, "{name} fileCount");
            assert_eq!(by_name[name].get("color").and_then(|v| v.as_str()), color);
        }
        assert_eq!(by_name["Go"]["color"], "#00ADD8");

        let file_count_sum: i64 = langs
            .iter()
            .map(|entry| entry["fileCount"].as_i64().unwrap())
            .sum();
        assert_eq!(file_count_sum, 10);
        assert_eq!(json["totalFiles"], file_count_sum);
        assert_eq!(out.total_files, Some(file_count_sum));

        let legacy: LanguageOut =
            serde_json::from_str(r#"{"name":"Rust","size":42,"percentage":100}"#).unwrap();
        assert_eq!(legacy.file_count, None);
        assert_eq!(legacy.color, None);
    });
}

#[test]
fn languages_oversized_files_skip_blob_reads_and_sample_small_shebangs() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        let oversized_len = 300 * 1024;
        let pad = |prefix: &[u8]| {
            let mut buf = prefix.to_vec();
            buf.resize(oversized_len, b' ');
            buf
        };

        let big_rs = pad(b"fn main() {}\n");
        let big_go = pad(b"package main\nfunc main() {}\n");
        // > 256 KiB `.h` with C++ heuristics inside: must NOT be sampled, so it
        // falls back to gengo's default `.h` priority (`C`, not `C++`).
        let big_h = pad(b"#include <iostream>\nnamespace ui {\nclass Widget {};\n}\n");
        // > 256 KiB extensionless Python shebang script: must NOT be sampled
        // and must be excluded (`Language::pick` returns `None`).
        let big_extless = pad(b"#!/usr/bin/env python3\nprint('huge')\n");
        let small_shebang = b"#!/usr/bin/env python3\nprint('ok')\n";

        let (root, _, oids) = repo.commit_files(
            "main",
            &[
                ("100644", "big.go", &big_go),
                ("100644", "big.h", &big_h),
                ("100644", "big.rs", &big_rs),
                ("100755", "big_script", &big_extless),
                ("100755", "small_script", small_shebang),
            ],
            100,
            true,
        );

        repo.objects.reset_counts();
        let out = repo
            .engine
            .list_languages(ListLanguagesParams {
                refspec: Some("main".into()),
            })
            .await
            .unwrap();

        assert_eq!(repo.objects.read_calls(), 0);
        let read_set: HashSet<Oid> = repo.objects.read_oids().into_iter().collect();
        assert_eq!(read_set, HashSet::from([root, oids["small_script"]]));

        let by_name: HashMap<&str, &LanguageOut> = out
            .languages
            .iter()
            .map(|lang| (lang.name.as_str(), lang))
            .collect();
        assert_eq!(by_name.len(), 4);
        assert!(!by_name.contains_key("C++"));
        for (name, size, hex) in [
            ("Rust", oversized_len as u64, Language::Rust.hex()),
            ("Go", oversized_len as u64, Language::Go.hex()),
            ("C", oversized_len as u64, Language::C.hex()),
            ("Python", small_shebang.len() as u64, Language::Python.hex()),
        ] {
            assert_eq!(by_name[name].size, size);
            assert_eq!(by_name[name].file_count, Some(1));
            assert_eq!(by_name[name].color.as_deref(), Some(hex));
        }
        assert_eq!(out.total_files, Some(4));
        assert_eq!(
            out.total_size,
            Some((3 * oversized_len + small_shebang.len()) as u64)
        );
    });
}

#[test]
fn diff_filters_paths_submodules_oversized_blobs_and_binary_mode_changes() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "main").into_store());

        let sub_a = Oid::from_hex(&"1".repeat(40)).unwrap();
        let sub_b = Oid::from_hex(&"2".repeat(40)).unwrap();
        let a1 = objects.put_blob(format, b"alpha\n");
        let b1 = objects.put_blob(format, b"beta\n");
        let b2 = objects.put_blob(format, b"beta2\n");
        let big_blob = objects.put_blob(format, b"this blob is bigger than sixteen bytes!\n");
        let bin_same = objects.put_blob(format, b"\x00bin");
        let sub_dir1 = objects.put_tree(format, &[("100644", "x.txt", a1)]);
        let sub_dir2 = objects.put_tree(format, &[("100644", "x.txt", b2)]);

        let t1 = objects.put_tree(
            format,
            &[
                ("100644", "bin.dat", bin_same),
                ("160000", "dep", sub_a),
                ("40000", "dir", sub_dir1),
                ("100644", "top.txt", b1),
            ],
        );
        let t2 = objects.put_tree(
            format,
            &[
                ("100755", "bin.dat", bin_same),
                ("160000", "dep", sub_b),
                ("40000", "dir", sub_dir2),
                ("100644", "huge.txt", big_blob),
                ("100644", "top.txt", b2),
            ],
        );
        let c1 = objects.put_commit(format, t1, &[], ("a", "a@b", 10, "+0000"), "c1\n");
        let c2 = objects.put_commit(format, t2, &[c1], ("a", "a@b", 20, "+0000"), "c2\n");
        set_ref(&meta, &repo_did, "refs/heads/main", c2);

        let engine = GitReadEngine::new(
            repo_did,
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        )
        .with_budgets(ReadBudgets {
            max_diff_blob_bytes: 16,
            ..ReadBudgets::default()
        });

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

        // Full diff with oversized blob (huge.txt > 16B) + binary mode-only
        // change (bin.dat) + normal text diffs in one chunk
        let full = engine
            .get_diff(GetDiffParams {
                base: c1.to_hex(),
                head: c2.to_hex(),
                paths: vec![],
            })
            .await
            .unwrap();
        let huge = full
            .diffs
            .iter()
            .find(|d| d.rhs_src.path == "huge.txt")
            .unwrap();
        assert!(huge.rhs_src.is_binary);
        assert!(huge.hunks.is_empty());
        assert_eq!(
            huge.has_byte_changes,
            Some(ByteChangesOut {
                lhs: 0,
                rhs: b"this blob is bigger than sixteen bytes!\n".len() as u64,
            })
        );

        let bin_mode = full
            .diffs
            .iter()
            .find(|d| d.rhs_src.path == "bin.dat")
            .unwrap();
        assert!(bin_mode.rhs_src.is_binary);
        assert_eq!(bin_mode.has_byte_changes, None);

        let top = full
            .diffs
            .iter()
            .find(|d| d.rhs_src.path == "top.txt")
            .unwrap();
        assert!(!top.rhs_src.is_binary);
        assert!(top.has_syntactic_changes);
    });
}

#[test]
fn blame_follows_merges_renames_run_caps_and_rejects_deep_tag_chains() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "main").into_store());

        // 1. Exact rename history: old.txt -> new.txt -> append line3
        let v1 = objects.put_blob(format, b"line1\nline2\n");
        let t1 = objects.put_tree(format, &[("100644", "old.txt", v1)]);
        let c1 = objects.put_commit(format, t1, &[], ("alice", "a@b", 10, "+0000"), "orig\n");

        let t2 = objects.put_tree(format, &[("100644", "new.txt", v1)]);
        let c2 = objects.put_commit(format, t2, &[c1], ("bob", "b@b", 20, "+0000"), "rename\n");

        let v3 = objects.put_blob(format, b"line1\nline2\nline3\n");
        let t3 = objects.put_tree(format, &[("100644", "new.txt", v3)]);
        let c3 = objects.put_commit(format, t3, &[c2], ("carol", "c@b", 30, "+0000"), "append\n");
        set_ref(&meta, &repo_did, "refs/heads/main", c3);

        // 2. Real 2-parent merge commit diamond: base -> left (edits line 1) &
        //    right (edits line 3) -> merge (combines + adds line 4)
        let b_base = objects.put_blob(format, b"one\ntwo\nthree\n");
        let t_base = objects.put_tree(format, &[("100644", "merged.txt", b_base)]);
        let c_base =
            objects.put_commit(format, t_base, &[], ("base", "b@x", 100, "+0000"), "base\n");

        let b_left = objects.put_blob(format, b"one-left\ntwo\nthree\n");
        let t_left = objects.put_tree(format, &[("100644", "merged.txt", b_left)]);
        let c_left = objects.put_commit(
            format,
            t_left,
            &[c_base],
            ("left", "l@x", 110, "+0000"),
            "left edit\n",
        );

        let b_right = objects.put_blob(format, b"one\ntwo\nthree-right\n");
        let t_right = objects.put_tree(format, &[("100644", "merged.txt", b_right)]);
        let c_right = objects.put_commit(
            format,
            t_right,
            &[c_base],
            ("right", "r@x", 120, "+0000"),
            "right edit\n",
        );

        let b_merge = objects.put_blob(format, b"one-left\ntwo\nthree-right\nfour-merge\n");
        let t_merge = objects.put_tree(format, &[("100644", "merged.txt", b_merge)]);
        let c_merge = objects.put_commit(
            format,
            t_merge,
            &[c_left, c_right],
            ("merger", "m@x", 130, "+0000"),
            "merge left and right\n",
        );
        set_ref(&meta, &repo_did, "refs/heads/merged", c_merge);

        // 3. Deep tag chain exceeding MAX_TAG_DEPTH
        let mut target = c1;
        let mut kind = ObjectKind::Commit;
        for i in 0..=MAX_TAG_DEPTH {
            target = objects.put_tag(format, (target, kind), &format!("t{i}"), None, "nest\n");
            kind = ObjectKind::Tag;
        }
        set_ref(&meta, &repo_did, "refs/tags/too-deep", target);

        let engine = GitReadEngine::new(
            repo_did.clone(),
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        );

        // Exact rename attribution
        let rename_blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "new.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            rename_blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 2,
                    commit: c1,
                },
                BlameRunOut {
                    start: 3,
                    count: 1,
                    commit: c3,
                },
            ]
        );

        // 2-parent merge attribution across all 4 commits
        let merge_blame = engine
            .get_blame(GetBlameParams {
                refspec: "merged".into(),
                path: "merged.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            merge_blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 1,
                    commit: c_left,
                },
                BlameRunOut {
                    start: 2,
                    count: 1,
                    commit: c_base,
                },
                BlameRunOut {
                    start: 3,
                    count: 1,
                    commit: c_right,
                },
                BlameRunOut {
                    start: 4,
                    count: 1,
                    commit: c_merge,
                },
            ]
        );

        // max_blame_runs cap rejects the 4-run file when limit is 2
        let capped_engine = GitReadEngine::new(
            repo_did,
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        )
        .with_budgets(ReadBudgets {
            max_blame_runs: 2,
            ..ReadBudgets::default()
        });
        assert!(matches!(
            capped_engine
                .get_blame(GetBlameParams {
                    refspec: "merged".into(),
                    path: "merged.txt".into(),
                })
                .await,
            Err(ReadsError::BlameTooLarge(_))
        ));

        // Deep tag chain -> RefNotFound
        assert_eq!(
            engine.resolve_commit(Some("too-deep")).await,
            Err(ReadsError::RefNotFound)
        );
    });
}

#[test]
fn blame_succeeds_on_exact_max_blame_steps_budget() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // Commit 1 introduces both `replaced.txt` and `appended.txt`.
        let old_rep = repo.put_blob(b"old-a\nold-b\n");
        let old_app = repo.put_blob(b"line1\n");
        let t1 = repo.put_tree(&[
            ("100644", "appended.txt", old_app),
            ("100644", "replaced.txt", old_rep),
        ]);
        let c1 = repo.commit_root("main", t1, &[], 10, "c1\n", true);

        // Commit 2 completely replaces `replaced.txt` (finishes in 1 step,
        // exercising `diff_and_carve_origins` + post-loop check at steps == 1)
        // and appends to `appended.txt` (finishes in exactly 2 steps).
        let new_rep = repo.put_blob(b"brand-new-1\nbrand-new-2\n");
        let new_app = repo.put_blob(b"line1\nline2\n");
        let t2 = repo.put_tree(&[
            ("100644", "appended.txt", new_app),
            ("100644", "replaced.txt", new_rep),
        ]);
        let c2 = repo.commit_root("main", t2, &[c1], 20, "c2\n", true);

        let one_step_engine = repo.engine_with_budgets(ReadBudgets {
            max_blame_steps: 1,
            ..ReadBudgets::default()
        });
        let rep_blame = one_step_engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "replaced.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            rep_blame.runs,
            vec![BlameRunOut {
                start: 1,
                count: 2,
                commit: c2,
            }]
        );

        // `appended.txt` requires 2 steps: rejected with budget 1, succeeds
        // with budget 2.
        assert_eq!(
            one_step_engine
                .get_blame(GetBlameParams {
                    refspec: "main".into(),
                    path: "appended.txt".into(),
                })
                .await,
            Err(ReadsError::BlameTimeout)
        );

        let two_step_engine = repo.engine_with_budgets(ReadBudgets {
            max_blame_steps: 2,
            ..ReadBudgets::default()
        });
        let app_blame = two_step_engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "appended.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            app_blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 1,
                    commit: c1,
                },
                BlameRunOut {
                    start: 2,
                    count: 1,
                    commit: c2,
                },
            ]
        );
    });
}

#[test]
fn peel_inspects_headers_without_reading_large_blobs_or_tagged_commits() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // 1. Stub a 20 MiB blob (> 16 MiB MAX_METADATA_OBJECT_BYTES, within 25
        //    MiB max_blob_bytes) and an annotated tag pointing to it.
        let big_blob =
            repo.objects
                .put_sized_blob(ObjectFormat::Sha1, b"stub-20mib-blob", 20 * 1024 * 1024);
        let tag_to_blob = repo.objects.put_tag(
            ObjectFormat::Sha1,
            (big_blob, ObjectKind::Blob),
            "big-asset",
            None,
            "large blob tag\n",
        );
        set_ref(
            &repo.meta,
            &repo.repo_did,
            "refs/tags/big-asset",
            tag_to_blob,
        );

        repo.objects.reset_counts();
        // Resolving a >16 MiB blob directly, via annotated tag, or via `^{}` /
        // `^{blob}` must inspect headers only and return RefNotFound (NOT
        // PortError::TooLarge) without reading the blob bytes.
        for spec in [
            big_blob.to_hex(),
            "big-asset".to_string(),
            "big-asset^{}".to_string(),
            "big-asset^{blob}".to_string(),
        ] {
            assert_eq!(
                repo.engine.resolve_commit(Some(&spec)).await,
                Err(ReadsError::RefNotFound),
                "peeling {spec} must not fail with PortError::TooLarge"
            );
        }
        let reads: HashSet<Oid> = repo.objects.read_oids().into_iter().collect();
        assert!(
            !reads.contains(&big_blob),
            "peel must check target header instead of reading >16 MiB blob bytes"
        );
        assert!(reads.contains(&tag_to_blob));

        // 2. Raw-OID reachability via annotated public tag checks commit
        //    headers instead of calling read_batch on the tagged commit.
        let b1 = repo.put_blob(b"one\n");
        let t1 = repo.put_tree(&[("100644", "a.txt", b1)]);
        let c1 = repo.commit_root("tmp", t1, &[], 10, "c1\n", true);
        let c2 = repo.commit_root("tmp", t1, &[c1], 20, "c2\n", true);
        // Replace branch ref with an annotated tag ref so reachability must go
        // through `peel_public_tag_starts`.
        repo.meta.clear_refs(&repo.repo_did);
        let tag_to_c2 = repo.objects.put_tag(
            ObjectFormat::Sha1,
            (c2, ObjectKind::Commit),
            "v2",
            None,
            "release 2\n",
        );
        set_ref(&repo.meta, &repo.repo_did, "refs/tags/v2", tag_to_c2);

        repo.objects.reset_counts();
        assert_eq!(
            repo.engine
                .resolve_commit(Some(&c1.to_hex()))
                .await
                .unwrap(),
            c1
        );
        let reads: HashSet<Oid> = repo.objects.read_oids().into_iter().collect();
        assert_eq!(
            reads,
            HashSet::from([tag_to_c2]),
            "peel_public_tag_starts must read only tag objects, not tagged commits"
        );
    });
}

#[test]
fn history_cache_set_dir_invalidates_dir_resolutions_across_directories() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        let blob_a = repo.put_blob(b"a\n");
        let blob_b = repo.put_blob(b"b\n");
        let tree_a = repo.put_tree(&[("100644", "a.txt", blob_a)]);
        let tree_b = repo.put_tree(&[("100644", "b.txt", blob_b)]);
        let root = repo.put_tree(&[("40000", "dir_a", tree_a), ("40000", "dir_b", tree_b)]);

        let mut cache = HistoryCache::new(64).with_dir(Some(RepoPath::new("dir_a").unwrap()));
        assert_eq!(
            cache.resolve_dir(&repo.engine, root).await.unwrap(),
            Some(tree_a)
        );

        cache.set_dir(Some(RepoPath::new("dir_b").unwrap()));
        assert_eq!(
            cache.resolve_dir(&repo.engine, root).await.unwrap(),
            Some(tree_b)
        );

        cache.set_dir(None);
        assert_eq!(
            cache.resolve_dir(&repo.engine, root).await.unwrap(),
            Some(root)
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
            ReadsError::ArchiveError("bad".into()),
            StatusCode::BAD_REQUEST,
            "ArchiveError",
        ),
        (
            ReadsError::InvalidRequest("bad".into()),
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
        ),
        (
            ReadsError::HistoryTimeout,
            StatusCode::SERVICE_UNAVAILABLE,
            "Overloaded",
        ),
        (
            ReadsError::Decode("corrupt".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
        ),
        (
            ReadsError::Port(PortError::Unavailable("down".into())),
            StatusCode::SERVICE_UNAVAILABLE,
            "UpstreamUnavailable",
        ),
    ];
    for (err, status, code) in cases {
        let wire: WireError = err.clone().into();
        assert_eq!(wire.status(), *status);
        assert_eq!(wire.code(), *code);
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

#[test]
fn index_first_list_branches_and_list_tags_only_read_page_objects() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "b6").into_store());

        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;
        for i in 1..=6u64 {
            let blob = objects.put_blob(format, format!("v{i}\n").as_bytes());
            let tree = objects.put_tree(format, &[("100644", "file.txt", blob)]);
            let parents: Vec<Oid> = prev.into_iter().collect();
            let ts = 1_780_000_000 + (i as i64) * 60;
            let cid = objects.put_commit(
                format,
                tree,
                &parents,
                ("dev", "dev@example.com", ts, "+0000"),
                &format!("commit {i}\n"),
            );
            meta.add_commit(
                &repo_did,
                &CommitRow {
                    oid: cid,
                    tree_oid: tree,
                    parents,
                    author_time: ts,
                    committer_time: ts,
                    author_line: "dev <dev@example.com>".into(),
                    summary: format!("commit {i}"),
                },
            );
            set_ref(&meta, &repo_did, &format!("refs/heads/b{i}"), cid);
            set_ref(&meta, &repo_did, &format!("refs/tags/t{i}"), cid);
            commits.push(cid);
            prev = Some(cid);
        }

        let engine = GitReadEngine::new(
            repo_did.clone(),
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        );

        // 1. list_branches(limit=2): sorts via 1 prefetch_commit_graph RPC and
        //    only reads the 2 returned page commits from object storage.
        objects.reset_counts();
        meta.reset_counts();
        let page1 = engine
            .list_branches(ListBranchesParams {
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(page1.total, 6);
        assert_eq!(page1.cursor.as_deref(), Some("2"));
        let names1: Vec<&str> = page1.branches.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names1, vec!["b6", "b5"]);
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.read_calls(), 0);
        assert_eq!(objects.read_batch_calls(), 1);
        let read_page1: HashSet<Oid> = objects.read_oids().into_iter().collect();
        assert_eq!(read_page1, HashSet::from([commits[5], commits[4]]));

        // Page 2 reads only commits 4 and 3.
        objects.reset_counts();
        meta.reset_counts();
        let page2 = engine
            .list_branches(ListBranchesParams {
                limit: Some(2),
                cursor: page1.cursor,
            })
            .await
            .unwrap();
        let names2: Vec<&str> = page2.branches.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names2, vec!["b4", "b3"]);
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.read_batch_calls(), 1);
        let read_page2: HashSet<Oid> = objects.read_oids().into_iter().collect();
        assert_eq!(read_page2, HashSet::from([commits[3], commits[2]]));

        // 2. list_tags(limit=2) with all lightweight tags indexed: only reads
        //    the 2 page commits.
        objects.reset_counts();
        meta.reset_counts();
        let tag_page = engine
            .list_tags(ListTagsParams {
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(tag_page.total, 6);
        let tnames: Vec<&str> = tag_page.tags.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(tnames, vec!["t6", "t5"]);
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.read_calls(), 0);
        assert_eq!(objects.read_batch_calls(), 1);
        let read_tags: HashSet<Oid> = objects.read_oids().into_iter().collect();
        assert_eq!(read_tags, HashSet::from([commits[5], commits[4]]));

        // 3. Mix of indexed lightweight tags + annotated tags (1 newest on-page
        //    pointing to c2, 1 oldest off-page pointing to c1): off-page
        //    annotated tag is read only for timestamp (NOT peeled to c1), and
        //    off-page lightweight tags (c3, c4, c5) are NEVER read.
        let ann_old = objects.put_tag(
            format,
            (commits[0], ObjectKind::Commit),
            "v0.1",
            Some(("dev", "dev@example.com", 1_779_000_000, "+0000")),
            "old release\n",
        );
        let ann_new = objects.put_tag(
            format,
            (commits[1], ObjectKind::Commit),
            "v9.0",
            Some(("dev", "dev@example.com", 1_790_000_000, "+0000")),
            "newest release\n",
        );
        set_ref(&meta, &repo_did, "refs/tags/v0.1", ann_old);
        set_ref(&meta, &repo_did, "refs/tags/v9.0", ann_new);

        objects.reset_counts();
        meta.reset_counts();
        let mixed = engine
            .list_tags(ListTagsParams {
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(mixed.total, 8);
        assert_eq!(mixed.tags[0].name.as_str(), "v9.0");
        assert_eq!(mixed.tags[0].oid, commits[1]);
        assert_eq!(
            mixed.tags[0].annotation.as_ref().unwrap().message,
            "newest release"
        );
        assert_eq!(mixed.tags[1].name.as_str(), "t6");
        assert_eq!(mixed.tags[1].oid, commits[5]);
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.read_calls(), 0);
        // 1 batch for unindexed tag objects [ann_old, ann_new], 1 combined
        // batch for page targets [commits[1], commits[5]].
        assert_eq!(objects.read_batch_calls(), 2);
        let mixed_reads: HashSet<Oid> = objects.read_oids().into_iter().collect();
        assert_eq!(
            mixed_reads,
            HashSet::from([ann_old, ann_new, commits[1], commits[5]])
        );
        assert!(
            !mixed_reads.contains(&commits[0]),
            "off-page annotated tag target must not be peeled"
        );
    });
}

#[test]
fn history_walkers_batch_prefetch_trees_in_last_commits_path_log_and_blame() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta = Arc::new(MemRepoTransport::with_repo(repo_did.clone(), "main").into_store());

        let alpha_v1 = objects.put_blob(format, b"line1\nline2\n");
        let alpha_v2 = objects.put_blob(format, b"line1\nline2\nline3\n");
        let beta_v1 = objects.put_blob(format, b"beta1\n");
        let beta_v2 = objects.put_blob(format, b"beta2\n");

        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;
        for i in 1..=20u64 {
            let alpha_oid = if i == 20 { alpha_v2 } else { alpha_v1 };
            let beta_oid = if i >= 12 { beta_v2 } else { beta_v1 };
            let core_tree = objects.put_tree(
                format,
                &[
                    ("100644", "alpha.rs", alpha_oid),
                    ("100644", "beta.rs", beta_oid),
                ],
            );
            let pkg_tree = objects.put_tree(format, &[("40000", "core", core_tree)]);
            let noise = objects.put_blob(format, format!("noise {i}\n").as_bytes());
            let root = objects.put_tree(
                format,
                &[("100644", "noise.txt", noise), ("40000", "pkg", pkg_tree)],
            );
            let parents: Vec<Oid> = prev.into_iter().collect();
            let ts = 1_780_100_000 + (i as i64) * 60;
            let cid = objects.put_commit(
                format,
                root,
                &parents,
                ("dev", "dev@example.com", ts, "+0000"),
                &format!("step {i}\n"),
            );
            meta.add_commit(
                &repo_did,
                &CommitRow {
                    oid: cid,
                    tree_oid: root,
                    parents,
                    author_time: ts,
                    committer_time: ts,
                    author_line: "dev <dev@example.com>".into(),
                    summary: format!("step {i}"),
                },
            );
            commits.push(cid);
            prev = Some(cid);
        }
        set_ref(&meta, &repo_did, "refs/heads/main", commits[19]);

        let engine = GitReadEngine::new(
            repo_did,
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
        );

        // 1. get_tree(pkg/core): last_commits walks 20 commits at depth 2 using
        //    batched level-by-level tree prefetch instead of 40+ serial reads.
        objects.reset_counts();
        let tree = engine
            .get_tree(TreeParams {
                refspec: Some("main".into()),
                path: Some("pkg/core".into()),
            })
            .await
            .unwrap();
        let alpha_entry = tree.entries.iter().find(|e| e.name == "alpha.rs").unwrap();
        let beta_entry = tree.entries.iter().find(|e| e.name == "beta.rs").unwrap();
        assert_eq!(alpha_entry.last_commit.as_ref().unwrap().hash, commits[19]);
        assert_eq!(beta_entry.last_commit.as_ref().unwrap().hash, commits[11]);
        // 3 tree-level batches (root, pkg, core) + 1 commit-body batch = 4.
        assert!(
            objects.read_batch_calls() <= 4,
            "expected batched tree prefetch, got {} read_batch calls",
            objects.read_batch_calls()
        );

        // 2. list_commits(path=pkg/core/alpha.rs): PathLogWalker traverses 20
        //    commits in batched tree reads and finds exact commits [c20, c1].
        objects.reset_counts();
        let log = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: Some("pkg/core/alpha.rs".into()),
                limit: Some(10),
                cursor: None,
            })
            .await
            .unwrap();
        let log_oids: Vec<Oid> = log.commits.iter().map(|c| c.hash).collect();
        assert_eq!(log_oids, vec![commits[19], commits[0]]);
        assert_eq!(objects.read_calls(), 0);
        assert!(
            objects.read_batch_calls() <= 4,
            "expected batched tree prefetch in PathLogWalker, got {} read_batch calls",
            objects.read_batch_calls()
        );

        // 3. get_blame(pkg/core/alpha.rs): blame traverses 20 commits at depth
        //    2 using batched tree prefetch and attributes lines to c1 and c20.
        objects.reset_counts();
        let blame = engine
            .get_blame(GetBlameParams {
                refspec: "main".into(),
                path: "pkg/core/alpha.rs".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            blame.runs,
            vec![
                BlameRunOut {
                    start: 1,
                    count: 2,
                    commit: commits[0],
                },
                BlameRunOut {
                    start: 3,
                    count: 1,
                    commit: commits[19],
                },
            ]
        );
        // 3 tree-level batches + 1 parent-blob batch + 1 commit-body batch = 5.
        assert!(
            objects.read_batch_calls() <= 5,
            "expected batched tree prefetch in blame, got {} read_batch calls",
            objects.read_batch_calls()
        );
    });
}

#[test]
fn extract_commit_and_tag_signatures_and_batch_verify_via_engine() {
    use crate::objects::{extract_commit_signature, extract_tag_signature};
    use crate::{
        SignatureFormat, SignatureVerificationOut, SignatureVerifier, SignatureVerifyInput,
        VerificationStatus,
    };

    struct StubVerifier {
        calls: AtomicUsize,
    }

    #[portable_async_trait]
    impl SignatureVerifier for StubVerifier {
        async fn verify_signatures(
            &self,
            inputs: Vec<SignatureVerifyInput>,
        ) -> Vec<Option<SignatureVerificationOut>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            inputs
                .into_iter()
                .map(|input| {
                    let format = if input.armor.contains("SSH SIGNATURE") {
                        SignatureFormat::Ssh
                    } else {
                        SignatureFormat::Gpg
                    };
                    Some(SignatureVerificationOut {
                        status: VerificationStatus::Verified,
                        format,
                        signer_did: Some("did:plc:verified000000000001".to_owned()),
                        key_fingerprint: Some("SHA256:stub".to_owned()),
                        reason: None,
                    })
                })
                .collect()
        }
    }

    block_on(async {
        let format = ObjectFormat::Sha1;
        let objects = MemoryObjectReader::new();
        let meta = Arc::new(MemRepoTransport::new().into_store());
        let repo = RepoDid::new(TEST_REPO_DID).unwrap();

        let blob = objects.put_blob(format, b"hello\n");
        let tree = objects.put_tree(format, &[("100644", "hello.txt", blob)]);
        let unsigned_oid = objects.put_commit(
            format,
            tree,
            &[],
            ("Alice", "a@example.com", 1_700_000_000, "+0000"),
            "unsigned commit\n",
        );

        let base_payload = format!(
            "tree {tree}\nparent {unsigned_oid}\nauthor Alice <a@example.com> 1700000010 +0000\ncommitter Alice <a@example.com> 1700000010 +0000\n\nsigned commit\n"
        );
        let raw_signed_commit = format!(
            "tree {tree}\nparent {unsigned_oid}\nauthor Alice <a@example.com> 1700000010 +0000\ncommitter Alice <a@example.com> 1700000010 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nsigned commit\n"
        );
        let extracted = extract_commit_signature(raw_signed_commit.as_bytes()).unwrap();
        assert_eq!(extracted.signed_payload, base_payload.as_bytes());
        assert_eq!(
            extracted.armor,
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----"
        );
        let signed_oid = objects.put(format, ObjectKind::Commit, raw_signed_commit.into_bytes());

        let raw_signed_tag = format!(
            "object {signed_oid}\ntype commit\ntag v1.0\ntagger Alice <a@example.com> 1700000020 +0000\n\nrelease v1.0\n-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n"
        );
        let (tag_sig, clean_msg) = extract_tag_signature(raw_signed_tag.as_bytes()).unwrap();
        assert_eq!(clean_msg, "release v1.0\n");
        assert!(tag_sig.armor.starts_with("-----BEGIN PGP SIGNATURE-----"));
        assert!(!String::from_utf8_lossy(&tag_sig.signed_payload).contains("PGP SIGNATURE"));
        let tag_oid = objects.put(format, ObjectKind::Tag, raw_signed_tag.into_bytes());

        meta.set_ref(&repo, &RefName::new("refs/heads/main").unwrap(), signed_oid);
        meta.set_ref(&repo, &RefName::new("refs/tags/v1.0").unwrap(), tag_oid);

        let verifier = Arc::new(StubVerifier {
            calls: AtomicUsize::new(0),
        });
        let engine = GitReadEngine::new(
            repo,
            Arc::clone(&objects) as Arc<dyn GitObjectReader>,
            meta as Arc<dyn GitMetaReader>,
        )
        .with_signature_verifier(Arc::clone(&verifier) as Arc<dyn SignatureVerifier>);

        // list_commits verifies signed commits in a single batch and leaves
        // unsigned commits None.
        let list = engine
            .list_commits(ListCommitsParams {
                refspec: "main".into(),
                path: None,
                limit: Some(10),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(list.commits.len(), 2);
        assert_eq!(
            list.commits[0]
                .signature
                .as_ref()
                .map(|s| (s.status, s.format)),
            Some((VerificationStatus::Verified, SignatureFormat::Ssh))
        );
        assert!(list.commits[1].signature.is_none());
        assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);

        // get_tag strips raw PGP armor from message and attaches signature
        // verification.
        let tag = engine
            .get_tag(GetTagParams { tag: "v1.0".into() })
            .await
            .unwrap();
        let ann = tag.annotation.unwrap();
        assert_eq!(ann.message, "release v1.0");
        assert_eq!(
            ann.signature.as_ref().map(|s| (s.status, s.format)),
            Some((VerificationStatus::Verified, SignatureFormat::Gpg))
        );
    });
}
