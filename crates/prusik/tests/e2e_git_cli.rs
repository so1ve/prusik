#![forbid(unsafe_code)]
//! Comprehensive real-`git` CLI end-to-end integration test suite against the
//! full `prusik` stack (`prusik` SQLite + LocalFS + Axum HTTP/WS +
//! `prusik-core` + `prusik-git` + `prusik-reads` + `prusik-social`).

mod common;

use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::{LiveKnot, sign_jwt};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::StreamExt;
use http::{StatusCode, header};
use prusik::{HttpLimits, NativeKnot, ObjectStoreAdapter, router as native_router};
use prusik_atproto::K256Signer;
use prusik_atrepo::{Ipld, decode_car, decode_frame};
use prusik_core::KnotConfig;
use prusik_ports::HttpClient;
use prusik_testutil::MockHttpClient;
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, RepoDid, Sha256Digest, lowercase_hex,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use url::Url;

type TestWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

// Real SQLite/LocalFS/Axum test server harness (backed by shared
// common::LiveKnot)

struct E2eServer {
    live: LiveKnot,
    authority: String,
    base_url: String,
    knot: Arc<NativeKnot>,
    http: reqwest::Client,
    alice: AccountDid,
    alice_signer: K256Signer,
    bob: AccountDid,
    bob_signer: K256Signer,
}

impl E2eServer {
    async fn start(object_format: ObjectFormat) -> Self {
        let alice = AccountDid::new("did:plc:alicee2e1234567890abcdef").unwrap();
        let alice_signer = K256Signer::from_slice(&[0x11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobe2e1234567890abcdefgh").unwrap();
        let bob_signer = K256Signer::from_slice(&[0x22u8; 32]).unwrap();
        let knot_signer = K256Signer::from_slice(&[0x77u8; 32]).unwrap();

        let mock_http = Arc::new(MockHttpClient::new());
        mock_http.register_did_actor(
            alice.as_str(),
            "alice.example.test",
            &alice_signer.multikey(),
            Some("https://pds.example.test"),
            None,
        );
        mock_http.register_did_actor(
            bob.as_str(),
            "bob.example.test",
            &bob_signer.multikey(),
            Some("https://pds.example.test"),
            None,
        );

        let alice_admin = alice.clone();
        let live = LiveKnot::start(
            "knot.e2e.test",
            knot_signer,
            mock_http as Arc<dyn HttpClient>,
            move |config| {
                config.default_object_format = object_format;
                config.admission = AdmissionPolicy::Open;
                config.admins = vec![alice_admin];
            },
            Some(64 * 1024 * 1024),
        )
        .await;
        let authority = live.base_url.authority().to_owned();
        let base_url = live.base_url.as_str().trim_end_matches('/').to_owned();
        let knot = Arc::clone(&live.knot);
        let http = live.http.clone();

        Self {
            live,
            authority,
            base_url,
            knot,
            http,
            alice,
            alice_signer,
            bob,
            bob_signer,
        }
    }

    fn jwt(
        &self,
        signer: &K256Signer,
        issuer: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        sign_jwt(signer, issuer.as_str(), aud, lxm, jti)
    }

    async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        self.live
            .create_repo(&self.alice, &self.alice_signer, name, private, jti)
            .await
    }

    fn auth_git_url(&self, repo_path: &str, jwt: &str) -> String {
        format!("http://x:{jwt}@{}/{repo_path}", self.authority)
    }

    fn anon_git_url(&self, repo_path: &str) -> String {
        format!("http://{}/{repo_path}", self.authority)
    }
}

async fn connect_ws(authority: &str, path_and_query: &str) -> TestWsStream {
    let (ws, resp) = tokio_tungstenite::connect_async(format!("ws://{authority}{path_and_query}"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    ws
}

async fn next_ws_binary(ws: &mut TestWsStream, timeout: Duration) -> Option<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        while let Some(item) = ws.next().await {
            match item.unwrap() {
                WsMsg::Binary(bytes) => return Some(bytes.to_vec()),
                WsMsg::Ping(_) | WsMsg::Pong(_) => continue,
                WsMsg::Close(_) => return None,
                other => panic!("unexpected WS message {other:?}"),
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

// Real `git` subprocess helpers

fn git_cmd_with_env(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Alice Tester")
        .env("GIT_AUTHOR_EMAIL", "alice@example.test")
        .env("GIT_COMMITTER_NAME", "Alice Tester")
        .env("GIT_COMMITTER_EMAIL", "alice@example.test");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args)
        .output()
        .expect("failed to execute git binary")
}

fn git_cmd(cwd: &Path, args: &[&str]) -> std::process::Output {
    git_cmd_with_env(cwd, args, &[])
}

fn git_ok_env(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> String {
    let out = git_cmd_with_env(cwd, args, extra_env);
    assert!(
        out.status.success(),
        "git {:?} failed (status {:?})\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = git_cmd(cwd, args);
    assert!(
        out.status.success(),
        "git {:?} failed (status {:?})\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn write_file(dir: &Path, rel: &str, contents: &str) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
}

fn read_file(dir: &Path, rel: &str) -> String {
    std::fs::read_to_string(dir.join(rel)).unwrap()
}

fn init_commit_repo(dir: &Path, object_format: &str) {
    git_ok(
        dir,
        &[
            "init",
            &format!("--object-format={object_format}"),
            "-b",
            "main",
        ],
    );
    write_file(dir, "README.md", "# Prusik E2E\n\nReal git CLI test.\n");
    write_file(
        dir,
        "src/lib.rs",
        "pub fn greet(name: &str) -> String {\n    format!(\"hello {name}\")\n}\n",
    );
    write_file(dir, "src/nested/deep.rs", "pub const ANSWER: u32 = 42;\n");
    git_ok(dir, &["add", "."]);
    git_ok_env(
        dir,
        &["commit", "-m", "Initial commit"],
        &[
            ("GIT_AUTHOR_DATE", "1700000001 +0000"),
            ("GIT_COMMITTER_DATE", "1700000001 +0000"),
        ],
    );
}

// 1. Real git push & clone (BOTH SHA-256 and SHA-1, v2 + v0/v1, REF_DELTA,
//    tags, deleteBranch)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_git_push_and_clone_sha256_and_sha1_v2_v0_delta_tags_and_delete_branch() {
    // --- Part A: SHA-256 repository ---
    let srv = E2eServer::start(ObjectFormat::Sha256).await;
    let repo_did = srv.create_repo("sha256-repo", false, "sha256-create").await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha256");
    git_ok(work.path(), &["tag", "v0.1.0"]);
    git_ok(
        work.path(),
        &["tag", "-a", "v0.1.0-ann", "-m", "Annotated release 0.1.0"],
    );

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.receivePack",
        "sha256-push-1",
    );
    let push_url = srv.auth_git_url(&repo_did, &push_tok);
    git_ok(work.path(), &["remote", "add", "origin", &push_url]);
    git_ok(work.path(), &["push", "origin", "main", "--tags"]);

    // Clone over Protocol v2
    let clone_v2 = TempDir::new().unwrap();
    git_ok(
        clone_v2.path(),
        &[
            "-c",
            "protocol.version=2",
            "clone",
            &srv.anon_git_url(&repo_did),
            "repo",
        ],
    );
    assert_eq!(
        read_file(&clone_v2.path().join("repo"), "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );
    assert_eq!(
        read_file(&clone_v2.path().join("repo"), "src/nested/deep.rs"),
        read_file(work.path(), "src/nested/deep.rs")
    );

    // Clone over Protocol v0/v1
    let clone_v0 = TempDir::new().unwrap();
    git_ok(
        clone_v0.path(),
        &[
            "-c",
            "protocol.version=0",
            "clone",
            &srv.anon_git_url(&repo_did),
            "repo",
        ],
    );
    assert_eq!(
        read_file(&clone_v0.path().join("repo"), "README.md"),
        read_file(work.path(), "README.md")
    );
    assert_eq!(
        git_ok(
            &clone_v0.path().join("repo"),
            &["rev-parse", "v0.1.0-ann^{commit}"]
        ),
        git_ok(work.path(), &["rev-parse", "HEAD"])
    );

    // Clone via /{owner}/{name}.git route (verifying optional .git stripping)
    let clone_named = TempDir::new().unwrap();
    let named_path = format!("{}/sha256-repo.git", srv.alice);
    git_ok(
        clone_named.path(),
        &["clone", &srv.anon_git_url(&named_path), "repo"],
    );
    assert_eq!(
        read_file(&clone_named.path().join("repo"), "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // Second incremental commit modifying src/lib.rs (triggers thin-pack
    // REF_DELTA!) + feature branch
    let big_base = "pub fn greet(name: &str) -> String {\n    format!(\"hello, {name}!\")\n}\n"
        .to_owned()
        + &"// padding line for delta compression efficiency\n".repeat(40);
    write_file(work.path(), "src/lib.rs", &big_base);
    git_ok(work.path(), &["add", "src/lib.rs"]);
    git_ok(
        work.path(),
        &["commit", "-m", "Update greeting with padding"],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    // Third commit making small edit on top of large file -> guaranteed
    // REF_DELTA against prior pack
    let delta_edit = big_base.replace("hello, {name}!", "greetings, {name}!");
    write_file(work.path(), "src/lib.rs", &delta_edit);
    git_ok(work.path(), &["add", "src/lib.rs"]);
    git_ok(work.path(), &["commit", "-m", "Tweak greeting text"]);
    git_ok(work.path(), &["checkout", "-b", "feature/delta"]);
    write_file(work.path(), "FEATURE.txt", "branch feature content\n");
    git_ok(work.path(), &["add", "FEATURE.txt"]);
    git_ok(work.path(), &["commit", "-m", "Feature commit"]);
    git_ok(work.path(), &["push", "origin", "main", "feature/delta"]);

    // Incremental `git pull` on both v2 and v0 clones
    git_ok(
        &clone_v2.path().join("repo"),
        &["-c", "protocol.version=2", "pull", "origin", "main"],
    );
    git_ok(
        &clone_v0.path().join("repo"),
        &["-c", "protocol.version=0", "pull", "origin", "main"],
    );
    assert_eq!(
        read_file(&clone_v2.path().join("repo"), "src/lib.rs"),
        delta_edit
    );
    assert_eq!(
        read_file(&clone_v0.path().join("repo"), "src/lib.rs"),
        delta_edit
    );

    // Delete branch via org.tangled.git.deleteBranch -> disappears from git
    // ls-remote
    let del_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.deleteBranch",
        "sha256-del-branch",
    );
    let del_resp = srv
        .http
        .post(format!(
            "{}/xrpc/org.tangled.git.deleteBranch",
            srv.base_url
        ))
        .bearer_auth(del_tok)
        .json(&json!({ "repo": repo_did, "branch": "feature/delta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    let ls_remote = git_ok(work.path(), &["ls-remote", &srv.anon_git_url(&repo_did)]);
    assert!(ls_remote.contains("refs/heads/main"));
    assert!(!ls_remote.contains("refs/heads/feature/delta"));

    // --- Part B: SHA-1 repository ---
    let srv1 = E2eServer::start(ObjectFormat::Sha1).await;
    let sha1_did = srv1.create_repo("sha1-repo", false, "sha1-create").await;
    let work1 = TempDir::new().unwrap();
    init_commit_repo(work1.path(), "sha1");
    let push1_tok = srv1.jwt(
        &srv1.alice_signer,
        &srv1.alice,
        &sha1_did,
        "org.tangled.git.receivePack",
        "sha1-push-1",
    );
    git_ok(
        work1.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv1.auth_git_url(&sha1_did, &push1_tok),
        ],
    );
    git_ok(work1.path(), &["push", "origin", "main"]);

    let clone1_v2 = TempDir::new().unwrap();
    git_ok(
        clone1_v2.path(),
        &[
            "-c",
            "protocol.version=2",
            "clone",
            &srv1.anon_git_url(&sha1_did),
            "repo",
        ],
    );
    let clone1_v0 = TempDir::new().unwrap();
    git_ok(
        clone1_v0.path(),
        &[
            "-c",
            "protocol.version=0",
            "clone",
            &srv1.anon_git_url(&sha1_did),
            "repo",
        ],
    );
    assert_eq!(
        read_file(&clone1_v2.path().join("repo"), "src/lib.rs"),
        read_file(work1.path(), "src/lib.rs")
    );
    assert_eq!(
        read_file(&clone1_v0.path().join("repo"), "src/lib.rs"),
        read_file(work1.path(), "src/lib.rs")
    );
}

// 2. Partial clone (--filter=tree:0, --filter=blob:none) & Shallow +
//    --unshallow

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_git_partial_clones_and_shallow_unshallow() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did = srv
        .create_repo("partial-repo", false, "partial-create")
        .await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    write_file(work.path(), "docs/guide.md", "# Guide v1\n");
    git_ok(work.path(), &["add", "."]);
    git_ok(work.path(), &["commit", "-m", "Commit 2: add docs"]);
    write_file(
        work.path(),
        "docs/guide.md",
        "# Guide v2\nFull history check.\n",
    );
    git_ok(work.path(), &["add", "."]);
    git_ok(work.path(), &["commit", "-m", "Commit 3: update docs"]);

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.receivePack",
        "partial-push",
    );
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.auth_git_url(&repo_did, &push_tok),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    let url = srv.anon_git_url(&repo_did);

    // 1. --filter=tree:0 (promisor clone + checkout fetches missing trees &
    //    blobs on demand)
    let tree0_dir = TempDir::new().unwrap();
    git_ok(
        tree0_dir.path(),
        &["clone", "--filter=tree:0", &url, "repo"],
    );
    let tree0_repo = tree0_dir.path().join("repo");
    assert_eq!(
        read_file(&tree0_repo, "docs/guide.md"),
        "# Guide v2\nFull history check.\n"
    );
    assert_eq!(
        read_file(&tree0_repo, "src/nested/deep.rs"),
        "pub const ANSWER: u32 = 42;\n"
    );
    // Access an older commit's tree on demand (triggers additional promisor
    // fetch!)
    let old_doc = git_ok(&tree0_repo, &["show", "HEAD~1:docs/guide.md"]);
    assert_eq!(old_doc, "# Guide v1");

    // 2. --filter=blob:none (blobless partial clone + checkout)
    let blob0_dir = TempDir::new().unwrap();
    git_ok(
        blob0_dir.path(),
        &["clone", "--filter=blob:none", &url, "repo"],
    );
    let blob0_repo = blob0_dir.path().join("repo");
    assert_eq!(
        read_file(&blob0_repo, "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );
    let prev_readme = git_ok(&blob0_repo, &["show", "HEAD~2:README.md"]);
    assert!(prev_readme.contains("# Prusik E2E"));

    // 3. --depth=1 shallow clone + `git fetch --unshallow` restores all 3
    //    commits
    let shallow_dir = TempDir::new().unwrap();
    git_ok(shallow_dir.path(), &["clone", "--depth=1", &url, "repo"]);
    let shallow_repo = shallow_dir.path().join("repo");
    assert_eq!(git_ok(&shallow_repo, &["rev-list", "--count", "HEAD"]), "1");
    git_ok(&shallow_repo, &["fetch", "--unshallow"]);
    assert_eq!(git_ok(&shallow_repo, &["rev-list", "--count", "HEAD"]), "3");
    git_ok(&shallow_repo, &["fsck", "--full"]);
}

// 3. All 13 `org.tangled.git.*` Read XRPC endpoints on a real pushed repo

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_13_git_read_xrpc_endpoints_over_real_pushed_repo() {
    let srv = E2eServer::start(ObjectFormat::Sha256).await;
    let repo_did = srv.create_repo("reads-e2e", false, "reads-create").await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha256");
    let c1 = git_ok(work.path(), &["rev-parse", "HEAD"]);
    git_ok(work.path(), &["tag", "v1.0"]);
    git_ok(
        work.path(),
        &["tag", "-a", "v1.0-ann", "-m", "Release 1.0 notes"],
    );

    write_file(
        work.path(),
        "src/lib.rs",
        "pub fn greet(name: &str) -> String {\n    format!(\"hello {name}\")\n}\n\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    git_ok(work.path(), &["add", "src/lib.rs"]);
    git_ok_env(
        work.path(),
        &["commit", "-m", "Add add() helper"],
        &[
            ("GIT_AUTHOR_DATE", "1700000100 +0000"),
            ("GIT_COMMITTER_DATE", "1700000100 +0000"),
        ],
    );
    let c2 = git_ok(work.path(), &["rev-parse", "HEAD"]);

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.receivePack",
        "reads-push",
    );
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.auth_git_url(&repo_did, &push_tok),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main", "--tags"]);

    let get_json = |path_q: String| {
        let http = srv.http.clone();
        let base = srv.base_url.clone();
        async move {
            let resp = http.get(format!("{base}{path_q}")).send().await.unwrap();
            let status = resp.status();
            let body = resp.text().await.unwrap();
            assert_eq!(status, StatusCode::OK, "GET {path_q} failed: {body}");
            serde_json::from_str::<Value>(&body).unwrap()
        }
    };

    // 1. getTree (root & nested, verifying lastCommit)
    let tree = get_json(format!(
        "/xrpc/org.tangled.git.getTree?repo={repo_did}&ref=main"
    ))
    .await;
    let entries = tree["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["name"] == "README.md"));
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "src" && e["lastCommit"]["hash"] == c2)
    );
    assert_eq!(tree["lastCommit"]["hash"], c2);

    // 2. listCommits (pagination + path filter)
    let commits_p1 = get_json(format!(
        "/xrpc/org.tangled.git.listCommits?repo={repo_did}&ref=main&limit=1"
    ))
    .await;
    assert_eq!(commits_p1["commits"][0]["hash"], c2);
    let cursor = commits_p1["cursor"].as_str().unwrap();
    let commits_p2 = get_json(format!(
        "/xrpc/org.tangled.git.listCommits?repo={repo_did}&ref=main&limit=5&cursor={cursor}"
    ))
    .await;
    assert_eq!(commits_p2["commits"][0]["hash"], c1);
    let readme_commits = get_json(format!(
        "/xrpc/org.tangled.git.listCommits?repo={repo_did}&ref=main&path=README.md"
    ))
    .await;
    assert_eq!(readme_commits["commits"].as_array().unwrap().len(), 1);
    assert_eq!(readme_commits["commits"][0]["hash"], c1);

    // 3. listBranches
    let branches = get_json(format!(
        "/xrpc/org.tangled.git.listBranches?repo={repo_did}"
    ))
    .await;
    assert_eq!(branches["total"], 1);
    assert_eq!(branches["defaultBranch"], "main");
    assert_eq!(branches["branches"][0]["oid"], c2);

    // 4. getBranch
    let branch = get_json(format!(
        "/xrpc/org.tangled.git.getBranch?repo={repo_did}&name=main"
    ))
    .await;
    assert_eq!(branch["hash"], c2);
    assert_eq!(branch["totalCommits"], 2);

    // 5. listTags
    let tags = get_json(format!("/xrpc/org.tangled.git.listTags?repo={repo_did}")).await;
    assert_eq!(tags["total"], 2);
    let ann = tags["tags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "v1.0-ann")
        .unwrap();
    assert_eq!(ann["oid"], c1);
    assert!(
        ann["annotation"]["message"]
            .as_str()
            .unwrap()
            .contains("Release 1.0 notes")
    );

    // 6. getTag (strips optional refs/tags/ prefix)
    let tag = get_json(format!(
        "/xrpc/org.tangled.git.getTag?repo={repo_did}&tag=refs/tags/v1.0-ann"
    ))
    .await;
    assert_eq!(tag["name"], "v1.0-ann");
    assert_eq!(tag["oid"], c1);

    // 7. getBlob (raw bytes, raw=true, ETag, headers, If-None-Match -> 304)
    let blob_resp = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getBlob?repo={repo_did}&ref=main&path=src/lib.rs&raw=true",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(blob_resp.status(), StatusCode::OK);
    assert_eq!(
        blob_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        blob_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let etag = blob_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let blob_bytes = blob_resp.bytes().await.unwrap();
    assert!(String::from_utf8_lossy(&blob_bytes).contains("pub fn add("));

    let not_mod = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getBlob?repo={repo_did}&ref=main&path=src/lib.rs",
            srv.base_url
        ))
        .header(header::IF_NONE_MATCH, &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    // 8. getEntry
    let entry = get_json(format!(
        "/xrpc/org.tangled.git.getEntry?repo={repo_did}&ref=main&path=src/lib.rs"
    ))
    .await;
    assert_eq!(entry["name"], "lib.rs");
    assert_eq!(entry["mode"], "0100644");
    assert_eq!(entry["lastCommit"]["hash"], c2);

    // 9. getDiff (hunks & stats)
    let diff = get_json(format!(
        "/xrpc/org.tangled.git.getDiff?repo={repo_did}&base={c1}&head={c2}"
    ))
    .await;
    assert_eq!(diff["stats"]["filesChanged"], 1);
    assert!(diff["stats"]["insertions"].as_u64().unwrap() >= 3);
    assert_eq!(diff["diffs"][0]["rhsSrc"]["path"], "src/lib.rs");
    assert!(!diff["diffs"][0]["hunks"].as_array().unwrap().is_empty());

    // 10. getBlame (lines attributed across c1 and c2!)
    let blame = get_json(format!(
        "/xrpc/org.tangled.git.getBlame?repo={repo_did}&ref=main&path=src/lib.rs"
    ))
    .await;
    assert_eq!(blame["commit"], c2);
    assert!(blame["commits"].as_array().unwrap().len() >= 2);
    assert!(blame["runs"].as_array().unwrap().len() >= 2);

    // 11. getArchive (.tar.gz AND .zip decompressed and verified!)
    let arch_dir = TempDir::new().unwrap();
    let targz_resp = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getArchive?repo={repo_did}&ref=main&prefix=proj&format=tar.gz",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(targz_resp.status(), StatusCode::OK);
    assert_eq!(
        targz_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/gzip"
    );
    assert!(targz_resp.headers().contains_key(header::LINK));
    let arch_etag = targz_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let targz_bytes = targz_resp.bytes().await.unwrap();
    let targz_file = arch_dir.path().join("proj.tar.gz");
    std::fs::write(&targz_file, &targz_bytes).unwrap();
    let tar_out_dir = arch_dir.path().join("tar_out");
    std::fs::create_dir_all(&tar_out_dir).unwrap();
    let tar_status = Command::new("tar")
        .args([
            "-xzf",
            targz_file.to_str().unwrap(),
            "-C",
            tar_out_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(tar_status.success());
    assert_eq!(
        read_file(&tar_out_dir, "proj/src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // getArchive Range 206 & If-None-Match 304
    let arch_304 = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getArchive?repo={repo_did}&ref=main&prefix=proj&format=tar.gz",
            srv.base_url
        ))
        .header(header::IF_NONE_MATCH, &arch_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(arch_304.status(), StatusCode::NOT_MODIFIED);

    let arch_206 = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getArchive?repo={repo_did}&ref=main&prefix=proj&format=tar.gz",
            srv.base_url
        ))
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(arch_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(arch_206.bytes().await.unwrap().as_ref(), &targz_bytes[..16]);

    // zip archive
    let zip_resp = srv
        .http
        .get(format!(
            "{}/xrpc/org.tangled.git.getArchive?repo={repo_did}&ref=main&prefix=proj&format=zip",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    assert_eq!(
        zip_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/zip"
    );
    let zip_file = arch_dir.path().join("proj.zip");
    std::fs::write(&zip_file, zip_resp.bytes().await.unwrap()).unwrap();
    let zip_out_dir = arch_dir.path().join("zip_out");
    std::fs::create_dir_all(&zip_out_dir).unwrap();
    let unzip_status = Command::new("unzip")
        .args([
            "-q",
            zip_file.to_str().unwrap(),
            "-d",
            zip_out_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(unzip_status.success());
    assert_eq!(
        read_file(&zip_out_dir, "proj/src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // 12. listLanguages
    let langs = get_json(format!(
        "/xrpc/org.tangled.git.listLanguages?repo={repo_did}&ref=main"
    ))
    .await;
    assert!(langs["totalSize"].as_u64().unwrap() > 0);
    assert!(
        langs["languages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "Rust")
    );

    // 13. listRefs
    let refs = get_json(format!("/xrpc/org.tangled.git.listRefs?repo={repo_did}")).await;
    assert_eq!(refs["defaultBranch"]["ref"], "refs/heads/main");
    assert_eq!(refs["defaultBranch"]["head"], c2);
    assert!(
        refs["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ref"] == "refs/tags/v1.0-ann")
    );
}

// 4. Full ATProto PDS + Social + submitPatch + Live & Replay WS subscribeRepos

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pds_social_submit_patch_and_live_ws_firehose_end_to_end() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;

    // Connect live WebSocket BEFORE creating the repo so we observe live
    // stamped frames!
    let mut live_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;

    let repo_did = srv.create_repo("social-e2e", false, "soc-create").await;

    // Push base commit on main and patch commit on fix-branch via real git
    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    let base_oid = git_ok(work.path(), &["rev-parse", "HEAD"]);
    git_ok(work.path(), &["checkout", "-b", "fix-branch"]);
    write_file(work.path(), "FIX.txt", "patch fix\n");
    git_ok(work.path(), &["add", "FIX.txt"]);
    git_ok(work.path(), &["commit", "-m", "Fix bug"]);
    let head_oid = git_ok(work.path(), &["rev-parse", "HEAD"]);

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.receivePack",
        "soc-push",
    );
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.auth_git_url(&repo_did, &push_tok),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main", "fix-branch"]);

    // Label definition (owner)
    let lbl_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "com.atproto.repo.createRecord",
        "soc-lbl",
    );
    let lbl = srv
        .http
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            srv.base_url
        ))
        .bearer_auth(lbl_tok)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.label.definition",
            "rkey": "bug",
            "record": {
                "$type": "org.tangled.label.definition",
                "name": "Bug",
                "color": "#ff0000"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        lbl.status(),
        StatusCode::OK,
        "label: {}",
        lbl.text().await.unwrap()
    );

    // Ticket (Bob opens with label + targetBranch)
    let tick_tok = srv.jwt(
        &srv.bob_signer,
        &srv.bob,
        &repo_did,
        "com.atproto.repo.createRecord",
        "soc-ticket",
    );
    let tick_resp = srv
        .http
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            srv.base_url
        ))
        .bearer_auth(tick_tok)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.track.ticket",
            "record": {
                "$type": "org.tangled.track.ticket",
                "title": "Fix bug on main",
                "tangledLabels": [{ "$type": "org.tangled.label.defs#labelToken", "key": "bug" }],
                "targetBranch": "main"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tick_resp.status(), StatusCode::OK);
    let tick_json: Value = tick_resp.json().await.unwrap();
    let ticket_uri = tick_json["uri"].as_str().unwrap().to_owned();
    let ticket_cid = tick_json["cid"].as_str().unwrap().to_owned();
    let ticket_rkey = ticket_uri.rsplit('/').next().unwrap().to_owned();

    // Comment + Reaction on ticket
    let cmt_tok = srv.jwt(
        &srv.bob_signer,
        &srv.bob,
        &repo_did,
        "com.atproto.repo.createRecord",
        "soc-comment",
    );
    let cmt = srv
        .http
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            srv.base_url
        ))
        .bearer_auth(cmt_tok)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.feed.comment",
            "record": {
                "$type": "org.tangled.feed.comment",
                "subject": { "uri": ticket_uri, "cid": ticket_cid },
                "body": { "$type": "org.tangled.markup.markdown", "text": "Patch incoming!" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cmt.status(), StatusCode::OK);

    let rxn_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "com.atproto.repo.createRecord",
        "soc-reaction",
    );
    let rxn = srv
        .http
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            srv.base_url
        ))
        .bearer_auth(rxn_tok)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.feed.reaction",
            "record": {
                "$type": "org.tangled.feed.reaction",
                "subject": { "uri": ticket_uri, "cid": ticket_cid },
                "reaction": "🚀"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rxn.status(), StatusCode::OK);

    // uploadBlob + org.tangled.repo.artifact
    let blob_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "com.atproto.repo.uploadBlob",
        "soc-blob",
    );
    let blob_bytes = b"release-binary-payload-v1".to_vec();
    let up_blob = srv
        .http
        .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", srv.base_url))
        .bearer_auth(blob_tok)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(blob_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(up_blob.status(), StatusCode::OK);
    let blob_obj = up_blob.json::<Value>().await.unwrap()["blob"].clone();

    let art_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "com.atproto.repo.createRecord",
        "soc-artifact",
    );
    let art = srv
        .http
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            srv.base_url
        ))
        .bearer_auth(art_tok)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.repo.artifact",
            "record": {
                "$type": "org.tangled.repo.artifact",
                "subject": { "$type": "org.tangled.git.oid", "oid": head_oid },
                "name": "prusik-bin.dat",
                "artifact": blob_obj,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        art.status(),
        StatusCode::OK,
        "artifact: {}",
        art.text().await.unwrap()
    );

    // submitPatch for real pushed base..head on fix-branch
    let patch_tok = srv.jwt(
        &srv.bob_signer,
        &srv.bob,
        &repo_did,
        "org.tangled.review.submitPatch",
        "soc-patch",
    );
    let patch = srv
        .http
        .post(format!(
            "{}/xrpc/org.tangled.review.submitPatch",
            srv.base_url
        ))
        .bearer_auth(patch_tok)
        .json(&json!({
            "repo": repo_did,
            "patch": {
                "ticket": ticket_rkey,
                "base": { "oid": base_oid },
                "head": { "oid": head_oid },
                "sourceRepo": repo_did,
                "sourceBranch": "fix-branch",
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        patch.status(),
        StatusCode::OK,
        "patch: {}",
        patch.text().await.unwrap()
    );

    // Verify keep refs are pinned in RepoMetaStore AND hidden from real `git
    // ls-remote`
    let did_typed = RepoDid::new(&repo_did).unwrap();
    let snap = srv.knot.service.meta.list_refs(&did_typed).await.unwrap();
    assert_eq!(
        snap.refs
            .keys()
            .filter(|r| r.as_str().starts_with(prusik_social::KEEP_REF_PREFIX))
            .count(),
        2
    );
    let ls_remote = git_ok(work.path(), &["ls-remote", &srv.anon_git_url(&repo_did)]);
    assert!(!ls_remote.contains("refs/tngl/"));

    // Verify CAR exports: sync.getRepo & sync.getRecord
    let car_repo = srv
        .http
        .get(format!(
            "{}/xrpc/com.atproto.sync.getRepo?did={repo_did}",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(car_repo.status(), StatusCode::OK);
    assert!(
        !decode_car(&car_repo.bytes().await.unwrap())
            .unwrap()
            .blocks
            .is_empty()
    );

    let car_rec = srv
        .http
        .get(format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={repo_did}&collection=org.tangled.track.ticket&rkey={ticket_rkey}",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(car_rec.status(), StatusCode::OK);
    assert!(
        !decode_car(&car_rec.bytes().await.unwrap())
            .unwrap()
            .blocks
            .is_empty()
    );

    // Collect live WS frames and verify strictly monotonic stamped CBOR
    // body["seq"]!
    let mut live_seqs = Vec::new();
    let mut live_types = Vec::new();
    let expected_latest = srv.knot.firehose_replay().latest_seq().await.unwrap();
    assert!(
        expected_latest >= 10,
        "expected >=10 frames, got {expected_latest}"
    );

    while (live_seqs.len() as i64) < expected_latest {
        let Some(bytes) = next_ws_binary(&mut live_ws, Duration::from_secs(3)).await else {
            panic!(
                "timed out waiting for live WS frame {}/{expected_latest}",
                live_seqs.len()
            );
        };
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded.op, 1);
        let Ipld::Map(body) = decoded.body else {
            panic!("expected CBOR map");
        };
        let Some(Ipld::Integer(seq)) = body.get("seq") else {
            panic!("missing integer seq in WS frame");
        };
        let seq = *seq as i64;
        if let Some(&prev) = live_seqs.last() {
            assert!(seq > prev, "non-monotonic live seq {seq} after {prev}");
        }
        assert!(seq > 0, "seq must be stamped (> 0)");
        live_seqs.push(seq);
        if let Some(t) = decoded.event_type {
            live_types.push(t);
        }
    }
    assert_eq!(live_seqs, (1..=expected_latest).collect::<Vec<_>>());
    assert!(live_types.iter().any(|t| t == "#identity"));
    assert!(live_types.iter().any(|t| t == "#account"));
    assert!(live_types.iter().any(|t| t == "#commit"));
    assert!(live_types.iter().any(|t| t == "#sync"));
    assert!(live_types.iter().any(|t| t == "org.tangled.git.pushEvent"));

    // Verify fresh replay WS subscriber from cursor=0 receives identical
    // monotonic stamped seqs
    let mut replay_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;
    for expected_seq in 1..=expected_latest {
        let Some(bytes) = next_ws_binary(&mut replay_ws, Duration::from_secs(3)).await else {
            panic!("missing replayed frame {expected_seq}");
        };
        let decoded = decode_frame(&bytes).unwrap();
        let Ipld::Map(body) = decoded.body else {
            panic!("expected map");
        };
        assert_eq!(body.get("seq"), Some(&Ipld::Integer(expected_seq.into())));
    }
}

// 5. Private Repo Zero-Leak End-to-End (real git + live/replay WS firehose)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_repo_zero_leak_with_real_git_and_ws_firehose() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let mut live_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;

    let priv_did = srv.create_repo("top-secret", true, "priv-create").await;

    // Push to private repo via real git push with owner JWT
    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &priv_did,
        "org.tangled.git.receivePack",
        "priv-push",
    );
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.auth_git_url(&priv_did, &push_tok),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    // Anonymous info/refs -> 401 + WWW-Authenticate: Basic realm="knot"
    let anon_info = srv
        .http
        .get(format!(
            "{}/{priv_did}/info/refs?service=git-upload-pack",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(anon_info.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        anon_info.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"knot\""
    );

    // Anonymous real `git clone` MUST fail
    let anon_clone = TempDir::new().unwrap();
    let fail_out = git_cmd(
        anon_clone.path(),
        &["clone", &srv.anon_git_url(&priv_did), "repo"],
    );
    assert!(
        !fail_out.status.success(),
        "anonymous clone of private repo must fail"
    );

    // Authenticated stranger (Bob) gets 404 (masked as missing repo)
    let bob_tok = srv.jwt(
        &srv.bob_signer,
        &srv.bob,
        &priv_did,
        "org.tangled.git.uploadPack",
        "priv-bob-read",
    );
    let bob_info = srv
        .http
        .get(format!(
            "{}/{priv_did}/info/refs?service=git-upload-pack",
            srv.base_url
        ))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_info.status(), StatusCode::NOT_FOUND);

    // Authenticated owner real `git clone` SUCCEEDS
    let owner_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &priv_did,
        "org.tangled.git.uploadPack",
        "priv-owner-clone",
    );
    let owner_clone = TempDir::new().unwrap();
    git_ok(
        owner_clone.path(),
        &["clone", &srv.auth_git_url(&priv_did, &owner_tok), "repo"],
    );
    assert_eq!(
        read_file(&owner_clone.path().join("repo"), "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // Create a public sentinel repo so live WS emits frames AFTER all private
    // repo ops
    let pub_did = srv
        .create_repo("public-sentinel", false, "pub-sentinel")
        .await;
    let total_seq = srv.knot.firehose_replay().latest_seq().await.unwrap();
    assert!(total_seq >= 4);

    // Verify EVERY frame on live WS belongs strictly to pub_did — ZERO priv_did
    // leakage!
    for _ in 0..total_seq {
        let Some(bytes) = next_ws_binary(&mut live_ws, Duration::from_secs(3)).await else {
            panic!("expected sentinel firehose frame");
        };
        let decoded = decode_frame(&bytes).unwrap();
        let Ipld::Map(body) = decoded.body else {
            panic!("expected map");
        };
        let frame_repo = body
            .get("repo")
            .or_else(|| body.get("did"))
            .and_then(|v| match v {
                Ipld::String(s) => Some(s.as_str()),
                _ => None,
            });
        assert_ne!(
            frame_repo,
            Some(priv_did.as_str()),
            "private repo DID leaked to public firehose!"
        );
        assert_eq!(frame_repo, Some(pub_did.as_str()));
    }
}

// 6. Git LFS Batch + PUT/GET (206 Range + 422 SHA-256 mismatch) + Gzip Bomb +
//    NativeKnot smoke

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_lfs_range_sha256_mismatch_gzip_bomb_and_native_knot_router_smoke() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did = srv.create_repo("lfs-e2e", false, "lfs-create").await;

    let payload = b"0123456789abcdef-real-http-lfs-object-payload".to_vec();
    let oid = lowercase_hex(&Sha256Digest::hash(&payload).bytes());

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did,
        "org.tangled.git.receivePack",
        "lfs-tok",
    );

    // Batch upload -> 200 application/vnd.git-lfs+json, knot fallback omits
    // `authenticated`
    let batch_up = srv
        .http
        .post(format!(
            "{}/{repo_did}/info/lfs/objects/batch",
            srv.base_url
        ))
        .bearer_auth(&push_tok)
        .json(&json!({
            "operation": "upload",
            "transfers": ["basic"],
            "objects": [{ "oid": oid, "size": payload.len() }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_up.status(), StatusCode::OK);
    let batch_json: Value = batch_up.json().await.unwrap();
    assert!(batch_json["objects"][0].get("authenticated").is_none());
    let upload_href = batch_json["objects"][0]["actions"]["upload"]["href"]
        .as_str()
        .unwrap()
        .to_owned();

    // PUT with mismatched SHA-256 body -> 422 Unprocessable Entity
    let wrong_payload = vec![b'X'; payload.len()];
    let bad_put = srv
        .http
        .put(&upload_href)
        .bearer_auth(&push_tok)
        .header(header::CONTENT_LENGTH, wrong_payload.len())
        .body(wrong_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_put.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // PUT with matching payload -> 200 OK
    let ok_put = srv
        .http
        .put(&upload_href)
        .bearer_auth(&push_tok)
        .header(header::CONTENT_LENGTH, payload.len())
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    let ok_status = ok_put.status();
    let ok_body = ok_put.text().await.unwrap();
    assert_eq!(ok_status, StatusCode::OK, "LFS PUT failed: {ok_body}");

    // Verify endpoint is idempotent for already-recorded objects (200 {}) and
    // returns 404 for unknown OIDs.
    let verify_ok = srv
        .http
        .post(format!(
            "{}/{repo_did}/info/lfs/objects/verify",
            srv.base_url
        ))
        .bearer_auth(&push_tok)
        .json(&json!({ "oid": oid, "size": payload.len() }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_ok.status(), StatusCode::OK);
    assert_eq!(verify_ok.json::<Value>().await.unwrap(), json!({}));

    let missing_oid = lowercase_hex(&Sha256Digest::hash(b"missing-lfs-verify-oid").bytes());
    let verify_missing = srv
        .http
        .post(format!(
            "{}/{repo_did}/info/lfs/objects/verify",
            srv.base_url
        ))
        .bearer_auth(&push_tok)
        .json(&json!({ "oid": missing_oid, "size": 12 }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_missing.status(), StatusCode::NOT_FOUND);

    // Batch download -> GET full + 304 + 206 Range
    let batch_dn = srv
        .http
        .post(format!(
            "{}/{repo_did}/info/lfs/objects/batch",
            srv.base_url
        ))
        .json(&json!({
            "operation": "download",
            "transfers": ["basic"],
            "objects": [{ "oid": oid, "size": payload.len() }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_dn.status(), StatusCode::OK);
    let dn_href =
        batch_dn.json::<Value>().await.unwrap()["objects"][0]["actions"]["download"]["href"]
            .as_str()
            .unwrap()
            .to_owned();

    let full_get = srv.http.get(&dn_href).send().await.unwrap();
    assert_eq!(full_get.status(), StatusCode::OK);
    let lfs_etag = full_get
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(full_get.bytes().await.unwrap().as_ref(), payload.as_slice());

    let lfs_304 = srv
        .http
        .get(&dn_href)
        .header(header::IF_NONE_MATCH, &lfs_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(lfs_304.status(), StatusCode::NOT_MODIFIED);

    let lfs_206 = srv
        .http
        .get(&dn_href)
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(lfs_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lfs_206.bytes().await.unwrap().as_ref(), &payload[..16]);

    // Gzip decompression bomb on git-upload-pack (tiny compressed payload -> 18
    // MiB uncompressed > 16 MiB cap)
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let zero_chunk = [0u8; 64 * 1024];
    for _ in 0..(18 * 16) {
        gz.write_all(&zero_chunk).unwrap();
    }
    let bomb_bytes = gz.finish().unwrap();
    assert!(
        bomb_bytes.len() < 128 * 1024,
        "gzip bomb should be tiny on wire"
    );
    let bomb_resp = srv
        .http
        .post(format!("{}/{repo_did}/git-upload-pack", srv.base_url))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(bomb_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Smoke-test stock `http::server::router(NativeKnot::open(...))` directly
    // over real TCP
    let native_dir = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let native_addr = listener.local_addr().unwrap();
    let mut cfg = KnotConfig::new(
        "native.smoke.test",
        Url::parse(&format!("http://{native_addr}")).unwrap(),
    );
    cfg.plc_url = "local".to_owned();
    let native_objects = ObjectStoreAdapter::local_fs(native_dir.path().join("objects")).unwrap();
    let native_knot = Arc::new(
        NativeKnot::open(
            cfg,
            native_dir.path(),
            native_objects,
            HttpLimits::default(),
            K256Signer::from_slice(&[0x55u8; 32]).unwrap(),
        )
        .unwrap(),
    );
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, native_router(native_knot))
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    let health = srv
        .http
        .get(format!("http://{native_addr}/xrpc/_health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let _ = tx.send(());
}

// 7. Single clean compacted remote pack streaming via CoreBody::GitPackStream
//    over native Axum HTTP + real `git` CLI (protocol v2 and v0/v1).

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_compacted_pack_streams_via_git_pack_stream_to_real_git_cli() {
    use prusik_git::{
        MAX_SIDEBAND_DATA, PktLine, SidebandChannel, pack_object_key, parse_pkt_lines,
        parse_sideband, write_delim, write_flush, write_str,
    };
    use prusik_ports::PackState;

    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did_str = srv.create_repo("clean-pack-e2e", false, "cp-create").await;
    let repo_did = RepoDid::new(&repo_did_str).unwrap();

    // Commit a 72 KiB deterministic incompressible binary file so compaction
    // produces a single clean remote L1 pack larger than both the 64 KiB inline
    // threshold and the 65_515 B sideband packet cap.
    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    let mut prng = 0xdead_beef_cafe_babeu64;
    let mut big_bin = vec![0u8; 72 * 1024];
    for b in &mut big_bin {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        *b = (prng & 0xff) as u8;
    }
    std::fs::write(work.path().join("big.bin"), &big_bin).unwrap();
    git_ok(work.path(), &["add", "big.bin"]);
    git_ok_env(
        work.path(),
        &["commit", "-m", "Add incompressible binary for clean pack"],
        &[
            ("GIT_AUTHOR_DATE", "1700000010 +0000"),
            ("GIT_COMMITTER_DATE", "1700000010 +0000"),
        ],
    );
    let tip_hex = git_ok(work.path(), &["rev-parse", "HEAD"]);

    let push_tok = srv.jwt(
        &srv.alice_signer,
        &srv.alice,
        &repo_did_str,
        "org.tangled.git.receivePack",
        "cp-push",
    );
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.auth_git_url(&repo_did_str, &push_tok),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    // Compact via NativeKnot maintenance sweeper into a single clean remote L1
    // pack.
    srv.knot
        .service
        .meta
        .schedule_compaction(&repo_did, 0)
        .await
        .unwrap();
    assert_eq!(srv.knot.sweep_compactions().await, 1);

    let active_packs: Vec<_> = srv
        .knot
        .service
        .meta
        .list_pack_headers(&repo_did)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_packs.len(), 1);
    assert!(
        active_packs[0].clean,
        "compacted single L1 pack with public refs only must be marked clean"
    );
    assert!(
        active_packs[0].byte_size > MAX_SIDEBAND_DATA as u64,
        "expected remote pack larger than MAX_SIDEBAND_DATA, got {}",
        active_packs[0].byte_size
    );
    let clean_pack_key = pack_object_key(&repo_did, &active_packs[0].pack_id);
    let stored_pack = srv
        .knot
        .service
        .objects
        .get(&clean_pack_key)
        .await
        .unwrap()
        .expect("compacted remote pack must exist in object store");

    // 1. Real `git clone` over HTTP using protocol v2 and protocol v0/v1.
    for (label, proto) in [("v2", "2"), ("v0", "0")] {
        let clone_dir = TempDir::new().unwrap();
        git_ok(
            clone_dir.path(),
            &[
                "-c",
                &format!("protocol.version={proto}"),
                "clone",
                &srv.anon_git_url(&repo_did_str),
                "repo",
            ],
        );
        let cloned = clone_dir.path().join("repo");
        git_ok(&cloned, &["fsck", "--full"]);
        assert_eq!(
            std::fs::read(cloned.join("big.bin")).unwrap(),
            big_bin,
            "cloned big.bin mismatch under protocol {label}"
        );
        assert_eq!(
            read_file(&cloned, "README.md"),
            read_file(work.path(), "README.md")
        );
    }

    // 2. Direct HTTP wire check confirms exact sideband pkt-line framing over
    //    live Axum chunked streaming matches the stored clean packfile bytes.
    let mut v2_body = Vec::new();
    write_str(&mut v2_body, "command=fetch\n").unwrap();
    write_delim(&mut v2_body);
    write_str(&mut v2_body, "ofs-delta\n").unwrap();
    write_str(&mut v2_body, "sideband-all\n").unwrap();
    write_str(&mut v2_body, &format!("want {tip_hex}\n")).unwrap();
    write_str(&mut v2_body, "done\n").unwrap();
    write_flush(&mut v2_body);

    let wire_resp = srv
        .http
        .post(format!("{}/{repo_did_str}/git-upload-pack", srv.base_url))
        .header(
            header::CONTENT_TYPE,
            "application/x-git-upload-pack-request",
        )
        .header("git-protocol", "version=2")
        .body(v2_body)
        .send()
        .await
        .unwrap();
    assert_eq!(wire_resp.status(), StatusCode::OK);
    let wire_bytes = wire_resp.bytes().await.unwrap();
    let pkts: Vec<PktLine<'_>> = parse_pkt_lines(&wire_bytes, None)
        .map(|r| r.unwrap().0)
        .collect();
    assert_eq!(pkts.first(), Some(&PktLine::Data(b"\x01packfile\n")));
    assert_eq!(pkts.last(), Some(&PktLine::Flush));
    let mut streamed_pack = Vec::new();
    let mut data_packets = 0usize;
    for pkt in &pkts[1..pkts.len() - 1] {
        let PktLine::Data(payload) = pkt else {
            panic!("expected sideband data packet, got {pkt:?}");
        };
        let (ch, data) = parse_sideband(payload).unwrap();
        assert_eq!(ch, SidebandChannel::Data);
        streamed_pack.extend_from_slice(data);
        data_packets += 1;
    }
    assert!(
        data_packets >= 2,
        "expected multi-packet sideband stream for >64 KiB clean pack"
    );
    assert_eq!(streamed_pack, stored_pack.as_ref());
}
