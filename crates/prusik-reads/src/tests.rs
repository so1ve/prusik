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
use crate::objects::{MAX_TAG_DEPTH, extract_commit_signature, extract_tag_signature};
use crate::{
    ArchiveFormat, ArchivePrefix, BlameRunOut, ByteChangesOut, GetArchiveParams, GitReadEngine,
    LanguageOut, ListCommitsParams, PageParams, ReadBudgets, ReadsError, SignatureFormat,
    SignatureVerificationOut, SignatureVerifier, SignatureVerifyInput, VerificationStatus,
};

const TEST_REPO_DID: &str = "did:plc:7iza6de2dwap2sbkpav7c6c6";

#[derive(Default)]
struct MemObjState {
    objects: HashMap<Oid, (ObjectKind, Bytes)>,
    size_overrides: HashMap<Oid, u64>,
    fail_oids: HashSet<Oid>,
    read_oids: Vec<Oid>,
    header_calls: usize,
    headers_calls: usize,
    read_calls: usize,
    read_batch_calls: usize,
    prefer_whole_pack_cache_calls: usize,
}

impl MemObjState {
    fn check_fault(&self, oid: &Oid) -> Result<(), PortError> {
        if self.fail_oids.contains(oid) {
            Err(PortError::Unavailable(format!(
                "injected failure for {oid}"
            )))
        } else {
            Ok(())
        }
    }

    fn size_of(&self, oid: &Oid, actual: usize) -> u64 {
        self.size_overrides
            .get(oid)
            .copied()
            .unwrap_or(actual as u64)
    }
}

/// In-memory `GitObjectReader` fixture with call counting, fault injection, and
/// optional header-size overrides for testing large-object bounds without
/// allocating multi-megabyte buffers.
#[derive(Default)]
struct MemoryObjectReader(Mutex<MemObjState>);

impl MemoryObjectReader {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MemObjState> {
        self.0.lock().unwrap()
    }

    fn put(&self, format: ObjectFormat, kind: ObjectKind, data: impl Into<Vec<u8>>) -> Oid {
        let data = data.into();
        let oid = compute_object_oid(format, kind, &data);
        self.state().objects.insert(oid, (kind, Bytes::from(data)));

        oid
    }

    fn put_blob(&self, format: ObjectFormat, data: &[u8]) -> Oid {
        self.put(format, ObjectKind::Blob, data.to_vec())
    }

    fn put_sized_blob(&self, format: ObjectFormat, data: &[u8], reported_size: u64) -> Oid {
        let oid = self.put_blob(format, data);
        self.state().size_overrides.insert(oid, reported_size);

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
        (name, email, when_secs, tz): (&str, &str, i64, &str),
        message: &str,
    ) -> Oid {
        let raw = make_commit_with_author(tree, parents, name, email, when_secs, tz, message);
        self.put(format, ObjectKind::Commit, raw)
    }

    fn put_tag(
        &self,
        format: ObjectFormat,
        (target, kind): (Oid, ObjectKind),
        name: &str,
        tagger: Option<(&str, &str, i64, &str)>,
        message: &str,
    ) -> Oid {
        self.put(
            format,
            ObjectKind::Tag,
            make_tag(target, kind, name, tagger, message),
        )
    }

    fn remove(&self, oid: &Oid) -> Option<(ObjectKind, Bytes)> {
        self.state().objects.remove(oid)
    }

    fn restore(&self, oid: Oid, obj: (ObjectKind, Bytes)) {
        self.state().objects.insert(oid, obj);
    }

    fn fail_on(&self, oid: Oid) {
        self.state().fail_oids.insert(oid);
    }

    fn clear_faults(&self) {
        self.state().fail_oids.clear();
    }

    fn reset_counts(&self) {
        let mut s = self.state();
        s.header_calls = 0;
        s.headers_calls = 0;
        s.read_calls = 0;
        s.read_batch_calls = 0;
        s.prefer_whole_pack_cache_calls = 0;
        s.read_oids.clear();
    }

    fn header_calls(&self) -> usize {
        self.state().header_calls
    }

    fn headers_calls(&self) -> usize {
        self.state().headers_calls
    }

    fn read_calls(&self) -> usize {
        self.state().read_calls
    }

    fn read_batch_calls(&self) -> usize {
        self.state().read_batch_calls
    }

    fn prefer_whole_pack_cache_calls(&self) -> usize {
        self.state().prefer_whole_pack_cache_calls
    }

    fn read_oids(&self) -> Vec<Oid> {
        self.state().read_oids.clone()
    }

    fn read_oid_set(&self) -> HashSet<Oid> {
        self.state().read_oids.iter().copied().collect()
    }
}

#[portable_async_trait]
impl GitObjectReader for MemoryObjectReader {
    async fn header(&self, oid: &Oid) -> Result<Option<ObjectHeader>, PortError> {
        let mut s = self.state();
        s.header_calls += 1;
        s.check_fault(oid)?;

        Ok(s.objects
            .get(oid)
            .map(|(k, b)| (*k, s.size_of(oid, b.len()))))
    }

    async fn headers(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectHeader>, PortError> {
        let mut s = self.state();
        s.headers_calls += 1;
        for oid in oids {
            s.check_fault(oid)?;
        }

        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            if let Some((k, b)) = s.objects.get(&oid) {
                out.insert(oid, (*k, s.size_of(&oid, b.len())));
            }
        }

        Ok(out)
    }

    async fn read(&self, oid: &Oid, max_bytes: u64) -> Result<Option<ObjectData>, PortError> {
        let mut s = self.state();
        s.read_calls += 1;
        s.read_oids.push(*oid);
        s.check_fault(oid)?;

        match s.objects.get(oid) {
            None => Ok(None),
            Some((k, b)) => {
                if s.size_of(oid, b.len()) > max_bytes {
                    Err(PortError::TooLarge { limit: max_bytes })
                } else {
                    Ok(Some((*k, b.clone())))
                }
            }
        }
    }

    async fn read_batch(
        &self,
        oids: &[Oid],
        max_bytes: u64,
    ) -> Result<HashMap<Oid, ObjectData>, PortError> {
        let mut s = self.state();
        s.read_batch_calls += 1;
        for oid in oids {
            s.check_fault(oid)?;
        }

        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            if out.contains_key(&oid) {
                continue;
            }

            s.read_oids.push(oid);
            if let Some((k, b)) = s.objects.get(&oid) {
                if s.size_of(&oid, b.len()) > max_bytes {
                    return Err(PortError::TooLarge { limit: max_bytes });
                }
                out.insert(oid, (*k, b.clone()));
            }
        }

        Ok(out)
    }

    fn prefer_whole_pack_cache(&self) {
        self.state().prefer_whole_pack_cache_calls += 1;
    }
}

/// Compact mini-repository fixture wrapping `MemoryObjectReader` +
/// `MemRepoMetaStore` + `GitReadEngine`.
struct MiniRepo {
    format: ObjectFormat,
    repo_did: RepoDid,
    objects: Arc<MemoryObjectReader>,
    meta: Arc<MemRepoMetaStore>,
    engine: GitReadEngine,
}

impl MiniRepo {
    fn new(format: ObjectFormat) -> Self {
        Self::with_default_branch(format, "main")
    }

    fn with_default_branch(format: ObjectFormat, default_branch: &str) -> Self {
        let objects = MemoryObjectReader::new();
        let repo_did = RepoDid::new(TEST_REPO_DID).unwrap();
        let meta =
            Arc::new(MemRepoTransport::with_repo(repo_did.clone(), default_branch).into_store());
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

    fn engine(&self) -> GitReadEngine {
        GitReadEngine::new(
            self.repo_did.clone(),
            Arc::clone(&self.objects) as Arc<dyn GitObjectReader>,
            Arc::clone(&self.meta) as Arc<dyn GitMetaReader>,
        )
    }

    fn engine_with_budgets(&self, budgets: ReadBudgets) -> GitReadEngine {
        self.engine().with_budgets(budgets)
    }

    fn set_ref(&self, name: &str, oid: Oid) {
        self.meta
            .set_ref(&self.repo_did, &RefName::new(name).unwrap(), oid);
    }

    fn put_blob(&self, data: &[u8]) -> Oid {
        self.objects.put_blob(self.format, data)
    }

    fn put_tree(&self, entries: &[(&str, &str, Oid)]) -> Oid {
        self.objects.put_tree(self.format, entries)
    }

    fn put_commit(
        &self,
        tree: Oid,
        parents: &[Oid],
        author: (&str, &str, i64, &str),
        msg: &str,
    ) -> Oid {
        self.objects
            .put_commit(self.format, tree, parents, author, msg)
    }

    fn put_tag(
        &self,
        target: (Oid, ObjectKind),
        name: &str,
        tagger: Option<(&str, &str, i64, &str)>,
        msg: &str,
    ) -> Oid {
        self.objects.put_tag(self.format, target, name, tagger, msg)
    }

    fn index_commit(
        &self,
        oid: Oid,
        tree_oid: Oid,
        parents: &[Oid],
        ts: i64,
        author_line: &str,
        summary: &str,
    ) {
        self.meta.add_commit(
            &self.repo_did,
            &CommitRow {
                oid,
                tree_oid,
                parents: parents.to_vec(),
                author_time: ts,
                committer_time: ts,
                author_line: author_line.into(),
                summary: summary.into(),
            },
        );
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
        let cid = self.put_commit(root, parents, ("dev", "dev@example.com", ts, "+0000"), msg);

        if indexed {
            self.index_commit(cid, root, parents, ts, "dev <dev@example.com>", msg.trim());
        }
        self.set_ref(&format!("refs/heads/{branch}"), cid);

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

    fn reset_counts(&self) {
        self.objects.reset_counts();
        self.meta.reset_counts();
    }
}

fn blame_runs(entries: &[(u32, u32, Oid)]) -> Vec<BlameRunOut> {
    entries
        .iter()
        .map(|&(start, count, commit)| BlameRunOut {
            start,
            count,
            commit,
        })
        .collect()
}

fn assert_wire_err(err: ReadsError, status: StatusCode, code: &str) {
    let wire: WireError = err.into();

    assert_eq!(wire.status(), status);
    assert_eq!(wire.code(), code);
}

fn assert_unavailable<T: std::fmt::Debug>(res: Result<T, ReadsError>) {
    assert!(matches!(
        res.unwrap_err(),
        ReadsError::Port(PortError::Unavailable(_))
    ));
}

fn commits_req(
    refspec: &str,
    path: Option<&str>,
    limit: Option<usize>,
    cursor: Option<String>,
) -> ListCommitsParams {
    ListCommitsParams {
        refspec: refspec.into(),
        path: path.map(str::to_owned),
        limit,
        cursor,
    }
}

fn archive_req(
    refspec: &str,
    prefix: &str,
    format: ArchiveFormat,
    max_archive_bytes: Option<u64>,
) -> GetArchiveParams {
    GetArchiveParams {
        refspec: refspec.into(),
        prefix: prefix.into(),
        format,
        max_archive_bytes,
    }
}

struct SeededRepo {
    repo: MiniRepo,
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
            (self.c1, self.t1, &[][..], 1_780_309_800, "first"),
            (self.c2, self.t2, &[self.c1][..], 1_780_309_860, "add src"),
            (self.c3, self.t3, &[self.c2][..], 1_780_309_920, "add logo"),
            (
                self.c4,
                self.t4,
                &[self.c3][..],
                1_780_309_980,
                "update readme",
            ),
        ];

        for (oid, tree_oid, parents, ts, summary) in rows {
            self.repo
                .index_commit(oid, tree_oid, parents, ts, "nel <nel@oyster.cafe>", summary);
        }
    }
}

/// Builds a realistic 4-commit repository in either SHA-1 or SHA-256 format.
fn build_seeded_repo(format: ObjectFormat) -> SeededRepo {
    let repo = MiniRepo::new(format);
    let nel = |ts| ("nel", "nel@oyster.cafe", ts, "+0200");

    // Commit 1 (2026-06-01T12:30:00+02:00 = 1780309800): README.md
    let readme_v1 = repo.put_blob(b"# coral\n\nhello\n");
    let t1 = repo.put_tree(&[("100644", "README.md", readme_v1)]);
    let c1 = repo.put_commit(
        t1,
        &[],
        nel(1_780_309_800),
        "first\n\ninitial commit body\n",
    );

    // Commit 2: add src/main.rs, scripts/run.sh (executable), link ->
    // README.md, submodule + .gitmodules
    let main_rs = repo.put_blob(b"fn main() {\n    println!(\"hi\");\n}\n");
    let src_tree = repo.put_tree(&[("100644", "main.rs", main_rs)]);
    let run_sh = repo.put_blob(b"#!/bin/sh\necho hi\n");
    let scripts_tree = repo.put_tree(&[("100755", "run.sh", run_sh)]);
    let symlink_blob = repo.put_blob(b"README.md");
    let gitmodules = repo.put_blob(
        b"# submodule list\n[submodule \"deps/lib\"]\n\tpath = deps/lib\n\turl = \"https://example.com/lib.git\" # comment\n\tbranch = stable\n",
    );
    let submodule_oid = compute_object_oid(format, ObjectKind::Commit, b"sub");
    let deps_tree = repo.put_tree(&[("160000", "lib", submodule_oid)]);
    let t2 = repo.put_tree(&[
        ("100644", ".gitmodules", gitmodules),
        ("100644", "README.md", readme_v1),
        ("40000", "deps", deps_tree),
        ("120000", "doc-link", symlink_blob),
        ("40000", "scripts", scripts_tree),
        ("40000", "src", src_tree),
    ]);
    let c2 = repo.put_commit(t2, &[c1], nel(1_780_309_860), "add src and deps\n");

    // Commit 3: add binary logo.png
    let logo_png = repo.put_blob(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary");
    let t3 = repo.put_tree(&[
        ("100644", ".gitmodules", gitmodules),
        ("100644", "README.md", readme_v1),
        ("40000", "deps", deps_tree),
        ("120000", "doc-link", symlink_blob),
        ("100644", "logo.png", logo_png),
        ("40000", "scripts", scripts_tree),
        ("40000", "src", src_tree),
    ]);
    let c3 = repo.put_commit(t3, &[c2], nel(1_780_309_920), "add logo\n");

    // Commit 4: update README.md
    let readme_v2 = repo.put_blob(b"# coral\n\nhello reef\n");
    let t4 = repo.put_tree(&[
        ("100644", ".gitmodules", gitmodules),
        ("100644", "README.md", readme_v2),
        ("40000", "deps", deps_tree),
        ("120000", "doc-link", symlink_blob),
        ("100644", "logo.png", logo_png),
        ("40000", "scripts", scripts_tree),
        ("40000", "src", src_tree),
    ]);
    let c4 = repo.put_commit(t4, &[c3], nel(1_780_309_980), "update readme\n");

    // Hidden commit only reachable from refs/tngl/keep/* and refs/cobs/*
    let secret_blob = repo.put_blob(b"top secret\n");
    let t_hidden = repo.put_tree(&[("100644", "secret.txt", secret_blob)]);
    let hidden_commit = repo.put_commit(t_hidden, &[c4], nel(1_780_310_040), "hidden cob commit\n");

    let annotated_tag_oid = repo.put_tag(
        (c3, ObjectKind::Commit),
        "v1.0.0",
        Some(("nel", "nel@oyster.cafe", 1_780_310_000, "+0000")),
        "release one\n",
    );

    // Public refs + hidden/internal refs (must NEVER leak or resolve!)
    for (name, oid) in [
        ("refs/heads/main", c4),
        ("refs/heads/feature", c2),
        ("refs/heads/hidden", c4),
        ("refs/tags/v1.0.0", annotated_tag_oid),
        ("refs/tags/lightweight", c3),
        ("refs/tngl/keep/patch1/head", hidden_commit),
        ("refs/cobs/org.tangled.track.ticket/1", hidden_commit),
        ("refs/hidden/secret", hidden_commit),
        ("refs/atproto/sync", hidden_commit),
    ] {
        repo.set_ref(name, oid);
    }

    SeededRepo {
        repo,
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
        submodule_oid,
    }
}

#[test]
fn rev_resolution_handles_refs_peels_ancestors_and_rejects_hidden() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.repo.engine;
        let c2_hex = seeded.c2.to_hex();
        let hidden_hex = seeded.hidden_commit.to_hex();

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
            (Some(c2_hex.as_str()), seeded.c2),
        ] {
            assert_eq!(
                engine.resolve_commit(spec).await.unwrap(),
                expected,
                "revspec {spec:?}"
            );
        }

        for forbidden in [
            "refs/tngl/keep/patch1/head",
            "refs/cobs/org.tangled.track.ticket/1",
            "refs/hidden/secret",
            "refs/atproto/sync",
            hidden_hex.as_str(),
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
        let engine = &seeded.repo.engine;

        // get_tree: root & subdir, exact modes, sizes, and lastCommit
        // attribution
        let tree = engine.get_tree(Some("main"), None).await.unwrap();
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

        let sub_tree = engine.get_tree(Some("main"), Some("src")).await.unwrap();

        assert_eq!(sub_tree.entries.len(), 1);
        assert_eq!(sub_tree.entries[0].name, "main.rs");
        assert_eq!(
            sub_tree.entries[0].last_commit.as_ref().unwrap().hash,
            seeded.c2
        );

        for missing_path in ["does-not-exist", "deps/lib"] {
            assert_eq!(
                engine.get_tree(Some("main"), Some(missing_path)).await,
                Err(ReadsError::PathNotFound)
            );
        }

        // list_commits: fallback pagination + path filtering
        let p1 = engine
            .list_commits(commits_req("main", None, Some(2), None))
            .await
            .unwrap();

        assert_eq!(
            p1.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c4, seeded.c3]
        );
        assert_eq!(p1.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        let p2 = engine
            .list_commits(commits_req("main", None, Some(2), p1.cursor))
            .await
            .unwrap();

        assert_eq!(
            p2.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c2, seeded.c1]
        );
        assert_eq!(p2.cursor, None);

        // Path-filtered log for README.md (touched in c4 and c1 only)
        let rp1 = engine
            .list_commits(commits_req("main", Some("README.md"), Some(1), None))
            .await
            .unwrap();

        assert_eq!(
            rp1.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c4]
        );
        assert!(rp1.cursor.is_some());

        let rp2 = engine
            .list_commits(commits_req("main", Some("README.md"), Some(1), rp1.cursor))
            .await
            .unwrap();

        assert_eq!(
            rp2.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c1]
        );
        assert_eq!(rp2.cursor, None);
    });
}

#[test]
fn list_branches_tags_and_refs_return_sorted_paginated_metadata() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.repo.engine;

        // list_branches & get_branch
        let branches = engine.list_branches(PageParams::default()).await.unwrap();
        assert_eq!(branches.total, 3);
        assert_eq!(branches.default_branch.as_ref().unwrap().as_str(), "main");
        let bnames: Vec<&str> = branches.branches.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(bnames, vec!["hidden", "main", "feature"]);

        let branch = engine.get_branch("main").await.unwrap();
        assert_eq!(branch.hash, seeded.c4);
        assert_eq!(branch.total_commits, 4);
        assert_eq!(
            engine.get_branch("missing").await,
            Err(ReadsError::BranchNotFound)
        );

        // list_tags & get_tag
        let tags = engine.list_tags(PageParams::default()).await.unwrap();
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

        assert_eq!(
            engine
                .get_tag("refs/tags/v1.0.0")
                .await
                .unwrap()
                .name
                .as_str(),
            "v1.0.0"
        );
        assert_eq!(engine.get_tag("v9.9.9").await, Err(ReadsError::RefNotFound));

        // list_refs: public refs only, lexicographical order, pagination &
        // defaultBranch
        let refs_all = engine.list_refs(PageParams::default()).await.unwrap();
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

        let def = refs_all.default_branch.as_ref().unwrap();
        assert_eq!(def.name.as_str(), "refs/heads/main");
        assert_eq!(def.head, Some(seeded.c4));
        assert!(refs_all.cursor.is_none());

        let mut cursor = None;
        for (expected_len, expected_cursor) in [(2, Some("2")), (2, Some("4")), (1, None)] {
            let page = engine
                .list_refs(PageParams {
                    limit: Some(2),
                    cursor,
                })
                .await
                .unwrap();

            assert_eq!(page.refs.len(), expected_len);
            assert_eq!(page.cursor.as_deref(), expected_cursor);
            cursor = page.cursor;
        }
    });
}

#[test]
fn get_blob_get_entry_and_get_diff_handle_text_binary_symlinks_and_submodules() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.repo.engine;

        // get_blob & get_entry (text, binary, symlink, submodule + .gitmodules)
        let expected_readme = b"# coral\n\nhello reef\n";
        let blob = engine.get_blob(Some("main"), "README.md").await.unwrap();

        assert_eq!(blob.bytes.as_ref(), expected_readme);
        assert_eq!(
            blob.etag,
            format!("\"{}\"", lowercase_hex(&Sha256::digest(expected_readme)))
        );
        assert_eq!(
            engine
                .get_blob(Some("main"), "logo.png")
                .await
                .unwrap()
                .bytes
                .as_ref(),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinary"
        );
        assert_eq!(
            engine
                .get_blob(Some("main"), "doc-link")
                .await
                .unwrap()
                .bytes
                .as_ref(),
            b"README.md"
        );

        let sub_entry = engine.get_entry(Some("main"), "deps/lib").await.unwrap();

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
        let diff = engine.get_diff("HEAD~1", "HEAD", &[]).await.unwrap();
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
            .get_diff(&seeded.c2.to_hex(), &seeded.c3.to_hex(), &[])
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
        let engine = &seeded.repo.engine;
        let expected_readme = b"# coral\n\nhello reef\n";

        // get_blame
        let blame = engine.get_blame("main", "README.md").await.unwrap();

        assert_eq!(blame.commit, seeded.c4);
        assert_eq!(
            blame.runs,
            blame_runs(&[(1, 2, seeded.c1), (3, 1, seeded.c4)])
        );
        assert_eq!(blame.commits.len(), 2);
        assert_eq!(
            blame
                .commits
                .iter()
                .find(|c| c.sha == seeded.c1)
                .unwrap()
                .subject,
            "first"
        );

        let c4_blame = blame.commits.iter().find(|c| c.sha == seeded.c4).unwrap();

        assert_eq!(c4_blame.subject, "update readme");
        assert_eq!(c4_blame.authored_at, "2026-06-01T12:33:00+02:00");

        // get_archive: tar.gz and zip decompression verification
        let tar_gz = engine
            .get_archive(archive_req(
                "main",
                "/coral//./main/",
                ArchiveFormat::TarGz,
                None,
            ))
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
            .get_archive(archive_req("main", "coral-main", ArchiveFormat::Zip, None))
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
        let langs = engine.list_languages(Some("main")).await.unwrap();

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
        let engine = &seeded.repo.engine;

        assert_eq!(seeded.c4.to_hex().len(), 64);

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

        let tree = engine.get_tree(Some("main"), Some("src")).await.unwrap();

        assert_eq!(tree.entries[0].name, "main.rs");
        assert_eq!(
            tree.entries[0].last_commit.as_ref().unwrap().hash,
            seeded.c2
        );

        let commits = engine
            .list_commits(commits_req("main", None, Some(2), None))
            .await
            .unwrap();

        assert_eq!(commits.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        let bin_diff = engine
            .get_diff(&seeded.c2.to_hex(), &seeded.c3.to_hex(), &[])
            .await
            .unwrap();

        assert_eq!(
            bin_diff.diffs[0].lhs_src.oid,
            Oid::null(ObjectFormat::Sha256)
        );

        assert_eq!(engine.get_tag("v1.0.0").await.unwrap().oid, seeded.c3);
        assert_eq!(
            engine
                .get_blame("main", "README.md")
                .await
                .unwrap()
                .runs
                .len(),
            2
        );

        let arch = engine
            .get_archive(archive_req("main", "sha256", ArchiveFormat::Tar, None))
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

        // Remove c2 and c1 during page 1 so any fallback parent walk fails.
        let saved_c2 = seeded.repo.objects.remove(&seeded.c2).unwrap();
        let saved_c1 = seeded.repo.objects.remove(&seeded.c1).unwrap();
        seeded.repo.reset_counts();

        let page1 = seeded
            .repo
            .engine
            .list_commits(commits_req("main", None, Some(2), None))
            .await
            .unwrap();

        assert_eq!(seeded.repo.meta.query_commits_calls(), 1);
        assert_eq!(seeded.repo.meta.prefetch_calls(), 0);
        assert_eq!(seeded.repo.objects.read_calls(), 0);
        assert_eq!(seeded.repo.objects.read_batch_calls(), 1);
        assert_eq!(
            seeded.repo.objects.read_oid_set(),
            HashSet::from([seeded.c4, seeded.c3])
        );
        assert_eq!(
            page1.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c4, seeded.c3]
        );
        assert_eq!(page1.cursor.as_deref(), Some(seeded.c3.to_hex().as_str()));

        // Restore c2/c1 for page 2 and prove c4/c3 bodies are not walked.
        seeded.repo.objects.restore(seeded.c2, saved_c2);
        seeded.repo.objects.restore(seeded.c1, saved_c1);
        seeded.repo.objects.reset_counts();

        let page2 = seeded
            .repo
            .engine
            .list_commits(commits_req("main", None, Some(2), page1.cursor))
            .await
            .unwrap();

        assert_eq!(seeded.repo.meta.query_commits_calls(), 2);
        assert_eq!(seeded.repo.meta.prefetch_calls(), 0);
        assert_eq!(seeded.repo.objects.read_calls(), 0);
        assert_eq!(seeded.repo.objects.read_batch_calls(), 1);
        assert_eq!(
            seeded.repo.objects.read_oid_set(),
            HashSet::from([seeded.c2, seeded.c1])
        );
        assert_eq!(
            page2.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![seeded.c2, seeded.c1]
        );
        assert_eq!(page2.cursor, None);
    });
}

#[test]
fn batched_reads_eliminate_n_plus_one_rpcs_and_enable_pack_cache() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        seeded.index_commits();
        let engine = &seeded.repo.engine;

        // get_blob: no redundant pre-read header() call (only commit peel
        // checks header).
        seeded.repo.objects.reset_counts();
        let _ = engine.get_blob(Some("main"), "README.md").await.unwrap();

        assert_eq!(seeded.repo.objects.header_calls(), 1);

        // get_tree: batches entry headers in one headers() call.
        seeded.repo.objects.reset_counts();
        let _ = engine.get_tree(Some("main"), None).await.unwrap();

        assert_eq!(seeded.repo.objects.headers_calls(), 1);
        assert_eq!(seeded.repo.objects.header_calls(), 1);

        // get_branch: count_reachable_commits uses 1-RPC GitMetaReader method
        // (no prefetch_commit_graph loop and no ancestor object reads).
        let saved = [seeded.c1, seeded.c2, seeded.c3]
            .map(|oid| (oid, seeded.repo.objects.remove(&oid).unwrap()));
        seeded.repo.reset_counts();
        let branch = engine.get_branch("main").await.unwrap();

        assert_eq!(branch.total_commits, 4);
        assert_eq!(seeded.repo.meta.prefetch_calls(), 0);
        assert_eq!(seeded.repo.objects.read_calls(), 1);
        assert_eq!(seeded.repo.objects.read_batch_calls(), 0);

        for (oid, obj) in saved {
            seeded.repo.objects.restore(oid, obj);
        }

        // get_archive: enables whole-pack cache and batches headers + blobs.
        seeded.repo.objects.reset_counts();
        let _ = engine
            .get_archive(archive_req("main", "coral", ArchiveFormat::TarGz, None))
            .await
            .unwrap();

        assert_eq!(seeded.repo.objects.prefer_whole_pack_cache_calls(), 1);
        assert!(seeded.repo.objects.headers_calls() >= 1);
        assert!(seeded.repo.objects.read_batch_calls() >= 1);
        assert_eq!(seeded.repo.objects.header_calls(), 1);

        // list_languages: enables whole-pack cache and batches
        // trees/headers/blobs.
        seeded.repo.objects.reset_counts();
        let _ = engine.list_languages(Some("main")).await.unwrap();

        assert_eq!(seeded.repo.objects.prefer_whole_pack_cache_calls(), 1);
        assert_eq!(seeded.repo.objects.headers_calls(), 1);
        assert!(seeded.repo.objects.read_batch_calls() >= 2);
        assert_eq!(seeded.repo.objects.read_calls(), 0);
    });
}

#[test]
fn port_errors_propagate_instead_of_mapping_to_not_found_or_empty() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = &seeded.repo.engine;

        // 1. Failing object read on main tip propagates from get_branch,
        //    resolve_commit, and list_commits cursor peel.
        seeded.repo.objects.fail_on(seeded.c4);

        assert_unavailable(engine.get_branch("main").await);
        assert_unavailable(engine.resolve_commit(Some("main")).await);
        assert_unavailable(
            engine
                .list_commits(commits_req(
                    "feature",
                    None,
                    Some(5),
                    Some(seeded.c4.to_hex()),
                ))
                .await,
        );

        seeded.repo.objects.clear_faults();

        // 2. Failing peel target / parent commit propagates from tags,
        //    tree/entry last_commits, raw-OID reachability, and path-log cursor
        //    peel.
        seeded.repo.objects.fail_on(seeded.c3);

        assert_unavailable(engine.list_tags(PageParams::default()).await);
        assert_unavailable(engine.get_tag("v1.0.0").await);
        assert_unavailable(engine.get_tree(Some("main"), None).await);
        assert_unavailable(engine.get_entry(Some("main"), "src").await);
        assert_unavailable(engine.resolve_commit(Some(&seeded.c1.to_hex())).await);
        assert_unavailable(
            engine
                .list_commits(commits_req(
                    "feature",
                    Some("README.md"),
                    Some(5),
                    Some(format!("{}.0.{}", seeded.c3, seeded.c3)),
                ))
                .await,
        );

        seeded.repo.objects.clear_faults();
    });
}

#[test]
fn size_limits_and_budgets_return_exact_tangled_errors() {
    block_on(async {
        let seeded = build_seeded_repo(ObjectFormat::Sha1);
        let engine = seeded.repo.engine_with_budgets(ReadBudgets {
            max_blob_bytes: 8,
            max_blame_bytes: 8,
            max_archive_bytes: 256,
            max_tree_last_commit_steps: 1,
            ..ReadBudgets::default()
        });

        let blob_err = engine
            .get_blob(Some("main"), "README.md")
            .await
            .unwrap_err();

        assert!(matches!(blob_err, ReadsError::BlobTooLarge { limit: 8 }));
        assert_wire_err(blob_err, StatusCode::PAYLOAD_TOO_LARGE, "BlobTooLarge");

        let blame_err = engine.get_blame("main", "README.md").await.unwrap_err();

        assert!(matches!(blame_err, ReadsError::BlameTooLarge(_)));
        assert_wire_err(blame_err, StatusCode::PAYLOAD_TOO_LARGE, "BlameTooLarge");

        for fmt in [ArchiveFormat::TarGz, ArchiveFormat::Zip] {
            let arch_err = engine
                .get_archive(archive_req("main", "p", fmt, Some(256)))
                .await
                .unwrap_err();

            assert!(matches!(
                arch_err,
                ReadsError::ArchiveTooLarge { limit: 256 }
            ));
            assert_wire_err(arch_err, StatusCode::PAYLOAD_TOO_LARGE, "ArchiveTooLarge");
        }

        // Tree lastCommit budget exhaustion returns partial entries gracefully.
        let tree = engine.get_tree(Some("main"), None).await.unwrap();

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

        // BlameTimeout via ManualClock -> 503 "BlameTimeout"; languages timeout
        // returns partial/empty result, NOT an error.
        let timeout_engine = seeded
            .repo
            .engine()
            .with_clock(Arc::new(ManualClock::new(1_000_000)))
            .with_budgets(ReadBudgets {
                blame_timeout_micros: Some(0),
                language_timeout_micros: Some(0),
                ..ReadBudgets::default()
            });

        let timeout_err = timeout_engine
            .get_blame("main", "README.md")
            .await
            .unwrap_err();

        assert_eq!(timeout_err, ReadsError::BlameTimeout);
        assert_wire_err(timeout_err, StatusCode::SERVICE_UNAVAILABLE, "BlameTimeout");

        let partial_langs = timeout_engine.list_languages(Some("main")).await.unwrap();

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

        // Fault vendor + doc subtrees to prove they are pruned without loading.
        for pruned in [nm_tree, docs_tree, nested_doc_tree] {
            repo.objects.fail_on(pruned);
        }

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

        let out = repo.engine.list_languages(Some("main")).await.unwrap();
        let got: Vec<(&str, Option<&str>)> = out
            .languages
            .iter()
            .map(|l| (l.name.as_str(), l.color.as_deref()))
            .collect();

        assert_eq!(
            got,
            vec![
                ("TypeScript", Some(Language::Typescript.hex())),
                ("Typst", Some(Language::Typst.hex())),
                ("Janet", Some(Language::Janet.hex())),
            ]
        );
        assert_eq!(out.total_files, Some(3));
        assert_eq!(
            out.total_size,
            Some(
                (b"export const App = () => <div/>;\n".len()
                    + b"= Hello Typst\n".len()
                    + b"(print \"hi\")\n".len()) as u64
            )
        );

        // Blank-only repo omits totalSize and totalFiles (never NaN).
        let blank_root = repo.put_tree(&[("100644", "empty.rs", empty_rs)]);
        repo.commit_root("blank", blank_root, &[], 200, "blank\n", false);
        let blank_out = repo.engine.list_languages(Some("blank")).await.unwrap();

        assert!(blank_out.languages.is_empty());
        assert!(blank_out.total_size.is_none());
        assert!(blank_out.total_files.is_none());
    });
}

#[test]
fn languages_zero_blob_read_fast_path_ambiguous_sampling_and_wire_json() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // 1. Purely unambiguous counted files + ignored/binary files: ZERO blob
        //    reads.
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
        let fast_out = repo.engine.list_languages(Some("main")).await.unwrap();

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

        // 2. Ambiguous extensions (`.h`, `.v`, `.ts`, `.html`) + shebang: reads
        //    ONLY the ambiguous samples.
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
        let mixed_out = repo.engine.list_languages(Some("mixed")).await.unwrap();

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

        let read_set = repo.objects.read_oid_set();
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

        // 3. Wire JSON shape: camelCase `fileCount`, canonical colors, and
        //    omitted `color` for uncolored languages (Zena).
        repo.commit_files(
            "wire",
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
            300,
            false,
        );

        let wire_out = repo.engine.list_languages(Some("wire")).await.unwrap();
        let json = serde_json::to_value(&wire_out).unwrap();
        let langs = json["languages"].as_array().unwrap();
        let by_name: HashMap<&str, &serde_json::Value> = langs
            .iter()
            .map(|e| (e["name"].as_str().unwrap(), e))
            .collect();

        assert!(langs.iter().all(|e| e.get("file_count").is_none()));
        for (name, count, color) in [
            ("Rust", 2, Some(Language::Rust.hex())),
            ("Go", 1, Some("#00ADD8")),
            ("TypeScript", 2, Some(Language::Typescript.hex())),
            ("CSS", 1, Some(Language::Css.hex())),
            ("Shell", 2, Some(Language::Shell.hex())),
            ("Rocq Prover", 1, Some(Language::Coq.hex())),
            ("Zena", 1, None),
        ] {
            assert_eq!(by_name[name]["fileCount"], count, "{name} fileCount");
            assert_eq!(by_name[name].get("color").and_then(|v| v.as_str()), color);
        }

        let sum: i64 = langs.iter().map(|e| e["fileCount"].as_i64().unwrap()).sum();
        assert_eq!(sum, 10);
        assert_eq!(json["totalFiles"], 10);
        assert_eq!(wire_out.total_files, Some(10));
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
        // > 256 KiB `.h` with C++ heuristics inside: must NOT be sampled -> C.
        let big_h = pad(b"#include <iostream>\nnamespace ui {\nclass Widget {};\n}\n");
        // > 256 KiB extensionless shebang script: must NOT be sampled -> excluded.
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
        let out = repo.engine.list_languages(Some("main")).await.unwrap();

        assert_eq!(repo.objects.read_calls(), 0);
        assert_eq!(
            repo.objects.read_oid_set(),
            HashSet::from([root, oids["small_script"]])
        );

        let by_name: HashMap<&str, &LanguageOut> =
            out.languages.iter().map(|l| (l.name.as_str(), l)).collect();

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
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        let sub_a = Oid::from_hex(&"1".repeat(40)).unwrap();
        let sub_b = Oid::from_hex(&"2".repeat(40)).unwrap();
        let a1 = repo.put_blob(b"alpha\n");
        let b1 = repo.put_blob(b"beta\n");
        let b2 = repo.put_blob(b"beta2\n");
        let big_blob = repo.put_blob(b"this blob is bigger than sixteen bytes!\n");
        let bin_same = repo.put_blob(b"\x00bin");
        let sub_dir1 = repo.put_tree(&[("100644", "x.txt", a1)]);
        let sub_dir2 = repo.put_tree(&[("100644", "x.txt", b2)]);

        let t1 = repo.put_tree(&[
            ("100644", "bin.dat", bin_same),
            ("160000", "dep", sub_a),
            ("40000", "dir", sub_dir1),
            ("100644", "top.txt", b1),
        ]);
        let t2 = repo.put_tree(&[
            ("100755", "bin.dat", bin_same),
            ("160000", "dep", sub_b),
            ("40000", "dir", sub_dir2),
            ("100644", "huge.txt", big_blob),
            ("100644", "top.txt", b2),
        ]);
        let c1 = repo.commit_root("main", t1, &[], 10, "c1\n", false);
        let c2 = repo.commit_root("main", t2, &[c1], 20, "c2\n", false);
        let (h1, h2) = (c1.to_hex(), c2.to_hex());

        let engine = repo.engine_with_budgets(ReadBudgets {
            max_diff_blob_bytes: 16,
            ..ReadBudgets::default()
        });

        let filtered = engine.get_diff(&h1, &h2, &["dir".into()]).await.unwrap();

        assert_eq!(filtered.diffs.len(), 1);
        assert_eq!(filtered.diffs[0].rhs_src.path, "dir/x.txt");

        let sub_only = engine.get_diff(&h1, &h2, &["dep".into()]).await.unwrap();

        assert_eq!(sub_only.diffs.len(), 1);
        assert!(sub_only.diffs[0].lhs_src.is_submodule);
        assert!(sub_only.diffs[0].rhs_src.is_submodule);
        assert!(sub_only.diffs[0].has_syntactic_changes);

        let full = engine.get_diff(&h1, &h2, &[]).await.unwrap();
        let huge = full
            .diffs
            .iter()
            .find(|d| d.rhs_src.path == "huge.txt")
            .unwrap();

        assert!(huge.rhs_src.is_binary && huge.hunks.is_empty());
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

        assert!(bin_mode.rhs_src.is_binary && bin_mode.has_byte_changes.is_none());

        let top = full
            .diffs
            .iter()
            .find(|d| d.rhs_src.path == "top.txt")
            .unwrap();

        assert!(!top.rhs_src.is_binary && top.has_syntactic_changes);
    });
}

#[test]
fn blame_follows_merges_renames_run_caps_and_rejects_deep_tag_chains() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // 1. Exact rename history: old.txt -> new.txt -> append line3
        let v1 = repo.put_blob(b"line1\nline2\n");
        let t1 = repo.put_tree(&[("100644", "old.txt", v1)]);
        let c1 = repo.commit_root("main", t1, &[], 10, "orig\n", false);
        let t2 = repo.put_tree(&[("100644", "new.txt", v1)]);
        let c2 = repo.commit_root("main", t2, &[c1], 20, "rename\n", false);
        let v3 = repo.put_blob(b"line1\nline2\nline3\n");
        let t3 = repo.put_tree(&[("100644", "new.txt", v3)]);
        let c3 = repo.commit_root("main", t3, &[c2], 30, "append\n", false);

        // 2. Real 2-parent merge commit diamond: base -> left & right -> merge
        let commit_merged = |data: &[u8], parents: &[Oid], ts: i64, msg: &str| {
            let b = repo.put_blob(data);
            let t = repo.put_tree(&[("100644", "merged.txt", b)]);

            repo.commit_root("merged", t, parents, ts, msg, false)
        };
        let c_base = commit_merged(b"one\ntwo\nthree\n", &[], 100, "base\n");
        let c_left = commit_merged(b"one-left\ntwo\nthree\n", &[c_base], 110, "left edit\n");
        let c_right = commit_merged(b"one\ntwo\nthree-right\n", &[c_base], 120, "right edit\n");
        let c_merge = commit_merged(
            b"one-left\ntwo\nthree-right\nfour-merge\n",
            &[c_left, c_right],
            130,
            "merge left and right\n",
        );

        // 3. Deep tag chain exceeding MAX_TAG_DEPTH
        let (mut target, mut kind) = (c1, ObjectKind::Commit);
        for i in 0..=MAX_TAG_DEPTH {
            target = repo.put_tag((target, kind), &format!("t{i}"), None, "nest\n");
            kind = ObjectKind::Tag;
        }

        repo.set_ref("refs/tags/too-deep", target);

        assert_eq!(
            repo.engine.get_blame("main", "new.txt").await.unwrap().runs,
            blame_runs(&[(1, 2, c1), (3, 1, c3)])
        );
        assert_eq!(
            repo.engine
                .get_blame("merged", "merged.txt")
                .await
                .unwrap()
                .runs,
            blame_runs(&[
                (1, 1, c_left),
                (2, 1, c_base),
                (3, 1, c_right),
                (4, 1, c_merge)
            ])
        );

        // max_blame_runs cap rejects the 4-run file when limit is 2
        let capped = repo.engine_with_budgets(ReadBudgets {
            max_blame_runs: 2,
            ..ReadBudgets::default()
        });

        assert!(matches!(
            capped.get_blame("merged", "merged.txt").await,
            Err(ReadsError::BlameTooLarge(_))
        ));

        // Deep tag chain -> RefNotFound
        assert_eq!(
            repo.engine.resolve_commit(Some("too-deep")).await,
            Err(ReadsError::RefNotFound)
        );
    });
}

#[test]
fn blame_succeeds_on_exact_max_blame_steps_budget() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        let old_rep = repo.put_blob(b"old-a\nold-b\n");
        let old_app = repo.put_blob(b"line1\n");
        let t1 = repo.put_tree(&[
            ("100644", "appended.txt", old_app),
            ("100644", "replaced.txt", old_rep),
        ]);
        let c1 = repo.commit_root("main", t1, &[], 10, "c1\n", true);

        let new_rep = repo.put_blob(b"brand-new-1\nbrand-new-2\n");
        let new_app = repo.put_blob(b"line1\nline2\n");
        let t2 = repo.put_tree(&[
            ("100644", "appended.txt", new_app),
            ("100644", "replaced.txt", new_rep),
        ]);
        let c2 = repo.commit_root("main", t2, &[c1], 20, "c2\n", true);

        let one_step = repo.engine_with_budgets(ReadBudgets {
            max_blame_steps: 1,
            ..ReadBudgets::default()
        });

        assert_eq!(
            one_step
                .get_blame("main", "replaced.txt")
                .await
                .unwrap()
                .runs,
            blame_runs(&[(1, 2, c2)])
        );
        assert_eq!(
            one_step.get_blame("main", "appended.txt").await,
            Err(ReadsError::BlameTimeout)
        );

        let two_step = repo.engine_with_budgets(ReadBudgets {
            max_blame_steps: 2,
            ..ReadBudgets::default()
        });

        assert_eq!(
            two_step
                .get_blame("main", "appended.txt")
                .await
                .unwrap()
                .runs,
            blame_runs(&[(1, 1, c1), (2, 1, c2)])
        );
    });
}

#[test]
fn peel_inspects_headers_without_reading_large_blobs_or_tagged_commits() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);

        // 1. 20 MiB blob (> 16 MiB MAX_METADATA_OBJECT_BYTES, within 25 MiB
        //    max_blob_bytes)
        let big_blob =
            repo.objects
                .put_sized_blob(ObjectFormat::Sha1, b"stub-20mib-blob", 20 * 1024 * 1024);
        let tag_to_blob = repo.put_tag(
            (big_blob, ObjectKind::Blob),
            "big-asset",
            None,
            "large blob tag\n",
        );

        repo.set_ref("refs/tags/big-asset", tag_to_blob);

        repo.objects.reset_counts();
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

        let reads = repo.objects.read_oid_set();

        assert!(!reads.contains(&big_blob));
        assert!(reads.contains(&tag_to_blob));

        // 2. Raw-OID reachability via annotated public tag checks commit
        //    headers instead of reading tagged commits.
        let b1 = repo.put_blob(b"one\n");
        let t1 = repo.put_tree(&[("100644", "a.txt", b1)]);
        let c1 = repo.commit_root("tmp", t1, &[], 10, "c1\n", true);
        let c2 = repo.commit_root("tmp", t1, &[c1], 20, "c2\n", true);
        repo.meta.clear_refs(&repo.repo_did);

        let tag_to_c2 = repo.put_tag((c2, ObjectKind::Commit), "v2", None, "release 2\n");
        repo.set_ref("refs/tags/v2", tag_to_c2);

        repo.objects.reset_counts();

        assert_eq!(
            repo.engine
                .resolve_commit(Some(&c1.to_hex()))
                .await
                .unwrap(),
            c1
        );
        assert_eq!(repo.objects.read_oid_set(), HashSet::from([tag_to_c2]));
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

        let mut cache = HistoryCache::new(64);

        for (dir, expected) in [
            (Some("dir_a"), Some(tree_a)),
            (Some("dir_b"), Some(tree_b)),
            (None, Some(root)),
        ] {
            cache.set_dir(dir.map(|p| RepoPath::new(p).unwrap()));

            assert_eq!(
                cache.resolve_dir(&repo.engine, root).await.unwrap(),
                expected
            );
        }
    });
}

#[test]
fn wire_error_mapping_and_helpers_match_tangled_contract() {
    let cases = [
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
        assert_wire_err(err, status, code);
    }

    assert_eq!(
        content_disposition("squid-café.zip"),
        "attachment; filename=\"squid-caf-.zip\"; filename*=UTF-8''squid-caf%C3%A9.zip"
    );

    for bad in ["../evil", "", "bad\\path"] {
        assert!(ArchivePrefix::parse_xrpc(bad).is_err());
    }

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
        let repo = MiniRepo::with_default_branch(ObjectFormat::Sha1, "b6");

        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;

        for i in 1..=6u64 {
            let blob = repo.put_blob(format!("v{i}\n").as_bytes());
            let tree = repo.put_tree(&[("100644", "file.txt", blob)]);
            let parents: Vec<Oid> = prev.into_iter().collect();
            let cid = repo.commit_root(
                &format!("b{i}"),
                tree,
                &parents,
                1_780_000_000 + (i as i64) * 60,
                &format!("commit {i}\n"),
                true,
            );

            repo.set_ref(&format!("refs/tags/t{i}"), cid);
            commits.push(cid);
            prev = Some(cid);
        }

        // 1. list_branches(limit=2): pages 1 and 2 only read the 2 returned
        //    page commits.
        let mut cursor = None;
        for (expected_names, expected_cursor, expected_reads) in [
            (vec!["b6", "b5"], Some("2"), [commits[5], commits[4]]),
            (vec!["b4", "b3"], Some("4"), [commits[3], commits[2]]),
        ] {
            repo.reset_counts();
            let page = repo
                .engine
                .list_branches(PageParams {
                    limit: Some(2),
                    cursor,
                })
                .await
                .unwrap();

            assert_eq!(page.total, 6);
            assert_eq!(page.cursor.as_deref(), expected_cursor);

            let names: Vec<&str> = page.branches.iter().map(|b| b.name.as_str()).collect();
            assert_eq!(names, expected_names);
            assert_eq!(repo.meta.prefetch_calls(), 1);
            assert_eq!(repo.objects.read_calls(), 0);
            assert_eq!(repo.objects.read_batch_calls(), 1);
            assert_eq!(repo.objects.read_oid_set(), HashSet::from(expected_reads));

            cursor = page.cursor;
        }

        // 2. list_tags(limit=2) with all lightweight tags indexed: only reads 2
        //    page commits.
        repo.reset_counts();
        let tag_page = repo
            .engine
            .list_tags(PageParams {
                limit: Some(2),
                cursor: None,
            })
            .await
            .unwrap();

        assert_eq!(tag_page.total, 6);

        let tnames: Vec<&str> = tag_page.tags.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(tnames, vec!["t6", "t5"]);
        assert_eq!(repo.meta.prefetch_calls(), 1);
        assert_eq!(repo.objects.read_calls(), 0);
        assert_eq!(repo.objects.read_batch_calls(), 1);
        assert_eq!(
            repo.objects.read_oid_set(),
            HashSet::from([commits[5], commits[4]])
        );

        // 3. Mix of indexed lightweight + annotated tags: off-page annotated
        //    tag is read only for timestamp (NOT peeled to c1); off-page
        //    lightweight tags are NEVER read.
        let ann_old = repo.put_tag(
            (commits[0], ObjectKind::Commit),
            "v0.1",
            Some(("dev", "dev@example.com", 1_779_000_000, "+0000")),
            "old release\n",
        );
        let ann_new = repo.put_tag(
            (commits[1], ObjectKind::Commit),
            "v9.0",
            Some(("dev", "dev@example.com", 1_790_000_000, "+0000")),
            "newest release\n",
        );

        repo.set_ref("refs/tags/v0.1", ann_old);
        repo.set_ref("refs/tags/v9.0", ann_new);

        repo.reset_counts();
        let mixed = repo
            .engine
            .list_tags(PageParams {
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
        assert_eq!(repo.meta.prefetch_calls(), 1);
        assert_eq!(repo.objects.read_calls(), 0);
        assert_eq!(repo.objects.read_batch_calls(), 2);

        let mixed_reads = repo.objects.read_oid_set();
        assert_eq!(
            mixed_reads,
            HashSet::from([ann_old, ann_new, commits[1], commits[5]])
        );
        assert!(!mixed_reads.contains(&commits[0]));
    });
}

#[test]
fn history_walkers_batch_prefetch_trees_in_last_commits_path_log_and_blame() {
    block_on(async {
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        let alpha_v1 = repo.put_blob(b"line1\nline2\n");
        let alpha_v2 = repo.put_blob(b"line1\nline2\nline3\n");
        let beta_v1 = repo.put_blob(b"beta1\n");
        let beta_v2 = repo.put_blob(b"beta2\n");

        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;

        for i in 1..=20u64 {
            let core_tree = repo.put_tree(&[
                (
                    "100644",
                    "alpha.rs",
                    if i == 20 { alpha_v2 } else { alpha_v1 },
                ),
                ("100644", "beta.rs", if i >= 12 { beta_v2 } else { beta_v1 }),
            ]);
            let pkg_tree = repo.put_tree(&[("40000", "core", core_tree)]);
            let noise = repo.put_blob(format!("noise {i}\n").as_bytes());
            let root = repo.put_tree(&[("100644", "noise.txt", noise), ("40000", "pkg", pkg_tree)]);
            let parents: Vec<Oid> = prev.into_iter().collect();
            let cid = repo.commit_root(
                "main",
                root,
                &parents,
                1_780_100_000 + (i as i64) * 60,
                &format!("step {i}\n"),
                true,
            );

            commits.push(cid);
            prev = Some(cid);
        }

        // 1. get_tree(pkg/core): batched level-by-level tree prefetch (<= 4
        //    batches).
        repo.objects.reset_counts();
        let tree = repo
            .engine
            .get_tree(Some("main"), Some("pkg/core"))
            .await
            .unwrap();

        assert_eq!(
            tree.entries
                .iter()
                .find(|e| e.name == "alpha.rs")
                .unwrap()
                .last_commit
                .as_ref()
                .unwrap()
                .hash,
            commits[19]
        );
        assert_eq!(
            tree.entries
                .iter()
                .find(|e| e.name == "beta.rs")
                .unwrap()
                .last_commit
                .as_ref()
                .unwrap()
                .hash,
            commits[11]
        );
        assert!(repo.objects.read_batch_calls() <= 4);

        // 2. list_commits(path=pkg/core/alpha.rs): batched tree reads, finds
        //    [c20, c1].
        repo.objects.reset_counts();
        let log = repo
            .engine
            .list_commits(commits_req(
                "main",
                Some("pkg/core/alpha.rs"),
                Some(10),
                None,
            ))
            .await
            .unwrap();

        assert_eq!(
            log.commits.iter().map(|c| c.hash).collect::<Vec<_>>(),
            vec![commits[19], commits[0]]
        );
        assert_eq!(repo.objects.read_calls(), 0);
        assert!(repo.objects.read_batch_calls() <= 4);

        // 3. get_blame(pkg/core/alpha.rs): batched tree prefetch (<= 5
        //    batches).
        repo.objects.reset_counts();
        let blame = repo
            .engine
            .get_blame("main", "pkg/core/alpha.rs")
            .await
            .unwrap();

        assert_eq!(
            blame.runs,
            blame_runs(&[(1, 2, commits[0]), (3, 1, commits[19])])
        );
        assert!(repo.objects.read_batch_calls() <= 5);
    });
}

#[test]
fn extract_commit_and_tag_signatures_and_batch_verify_via_engine() {
    struct StubVerifier(AtomicUsize);

    #[portable_async_trait]
    impl SignatureVerifier for StubVerifier {
        async fn verify_signatures(
            &self,
            inputs: Vec<SignatureVerifyInput>,
        ) -> Vec<Option<SignatureVerificationOut>> {
            self.0.fetch_add(1, Ordering::SeqCst);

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
        let repo = MiniRepo::new(ObjectFormat::Sha1);
        let blob = repo.put_blob(b"hello\n");
        let tree = repo.put_tree(&[("100644", "hello.txt", blob)]);
        let unsigned_oid = repo.put_commit(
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

        let signed_oid = repo.objects.put(
            ObjectFormat::Sha1,
            ObjectKind::Commit,
            raw_signed_commit.into_bytes(),
        );

        let raw_signed_tag = format!(
            "object {signed_oid}\ntype commit\ntag v1.0\ntagger Alice <a@example.com> 1700000020 +0000\n\nrelease v1.0\n-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n"
        );
        let (tag_sig, clean_msg) = extract_tag_signature(raw_signed_tag.as_bytes()).unwrap();

        assert_eq!(clean_msg, "release v1.0\n");
        assert!(tag_sig.armor.starts_with("-----BEGIN PGP SIGNATURE-----"));
        assert!(!String::from_utf8_lossy(&tag_sig.signed_payload).contains("PGP SIGNATURE"));

        let tag_oid = repo.objects.put(
            ObjectFormat::Sha1,
            ObjectKind::Tag,
            raw_signed_tag.into_bytes(),
        );

        repo.set_ref("refs/heads/main", signed_oid);
        repo.set_ref("refs/tags/v1.0", tag_oid);

        let verifier = Arc::new(StubVerifier(AtomicUsize::new(0)));
        let engine = repo
            .engine()
            .with_signature_verifier(Arc::clone(&verifier) as Arc<dyn SignatureVerifier>);

        let list = engine
            .list_commits(commits_req("main", None, Some(10), None))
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
        assert_eq!(verifier.0.load(Ordering::SeqCst), 1);

        let ann = engine.get_tag("v1.0").await.unwrap().annotation.unwrap();

        assert_eq!(ann.message, "release v1.0");
        assert_eq!(
            ann.signature.as_ref().map(|s| (s.status, s.format)),
            Some((VerificationStatus::Verified, SignatureFormat::Gpg))
        );
    });
}
