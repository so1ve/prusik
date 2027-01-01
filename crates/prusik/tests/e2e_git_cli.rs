#![forbid(unsafe_code)]
//! Real-`git` CLI end-to-end integration test suite against the full `prusik`
//! stack (`prusik` SQLite + LocalFS + Axum HTTP/WS + `prusik-core` +
//! `prusik-git` + `prusik-reads`).

mod common;
#[path = "common/git_cli.rs"]
mod git_cli;

use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::{HybridHttpClient, LiveKnot};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::StreamExt;
use git_cli::{git_cmd_with_env, read_file, write_file};
use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_atproto::repo::{Ipld, decode_car, decode_frame};
use prusik_git::MAX_SIDEBAND_DATA;
use prusik_ports::{HttpClient, PackState};
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, RepoDid};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message as WsMsg;

type TestWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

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
    git_ok_env(cwd, args, &[])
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

struct E2eServer {
    live: LiveKnot,
    authority: String,
    base_url: String,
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

        let http = Arc::new(HybridHttpClient::new());
        http.mock.register_did_actor(
            alice.as_str(),
            "alice.example.test",
            &alice_signer.multikey(),
            Some("https://pds.example.test"),
            None,
        );
        http.mock.register_did_actor(
            bob.as_str(),
            "bob.example.test",
            &bob_signer.multikey(),
            Some("https://pds.example.test"),
            None,
        );

        let alice_admin = alice.clone();
        let live = LiveKnot::start(
            "knot.e2e.test",
            K256Signer::from_slice(&[0x77u8; 32]).unwrap(),
            http as Arc<dyn HttpClient>,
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

        Self {
            live,
            authority,
            base_url,
            alice,
            alice_signer,
            bob,
            bob_signer,
        }
    }

    async fn create_repo(&self, name: &str, private: bool) -> String {
        self.live
            .create_repo(&self.alice, &self.alice_signer, name, private)
            .await
    }

    fn auth_git_url(
        &self,
        repo_path: &str,
        signer: &K256Signer,
        issuer: &AccountDid,
        aud: &str,
        lxm: &str,
    ) -> String {
        let jwt = self.live.jwt(signer, issuer.as_str(), aud, lxm);
        format!("http://x:{jwt}@{}/{repo_path}", self.authority)
    }

    fn anon_git_url(&self, repo_path: &str) -> String {
        format!("http://{}/{repo_path}", self.authority)
    }

    fn alice_push_url(&self, repo_did: &str) -> String {
        self.auth_git_url(
            repo_did,
            &self.alice_signer,
            &self.alice,
            repo_did,
            "org.tangled.git.receivePack",
        )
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

// 1. Real git push & clone (SHA-256 and SHA-1, v2 + v0/v1, REF_DELTA, tags)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_git_push_and_clone_sha256_and_sha1_v2_v0_delta_and_tags() {
    let srv = E2eServer::start(ObjectFormat::Sha256).await;
    let repo_did = srv.create_repo("sha256-repo", false).await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha256");
    git_ok(work.path(), &["tag", "v0.1.0"]);
    git_ok(
        work.path(),
        &["tag", "-a", "v0.1.0-ann", "-m", "Annotated 0.1.0"],
    );
    git_ok(
        work.path(),
        &["remote", "add", "origin", &srv.alice_push_url(&repo_did)],
    );
    git_ok(work.path(), &["push", "origin", "main", "--tags"]);

    // Clone over protocol v2 and v0/v1 + /{owner}/{name}.git route.
    let mut clones = Vec::new();
    for proto in ["2", "0"] {
        let dir = TempDir::new().unwrap();
        git_ok(
            dir.path(),
            &[
                "-c",
                &format!("protocol.version={proto}"),
                "clone",
                &srv.anon_git_url(&repo_did),
                "repo",
            ],
        );

        let repo = dir.path().join("repo");
        assert_eq!(
            read_file(&repo, "src/lib.rs"),
            read_file(work.path(), "src/lib.rs")
        );
        assert_eq!(
            git_ok(&repo, &["rev-parse", "v0.1.0-ann^{commit}"]),
            git_ok(work.path(), &["rev-parse", "HEAD"])
        );

        clones.push((proto, dir));
    }

    let clone_named = TempDir::new().unwrap();
    let named_url = srv.anon_git_url(&format!("{}/sha256-repo.git", srv.alice));
    git_ok(clone_named.path(), &["clone", &named_url, "repo"]);
    assert_eq!(
        read_file(&clone_named.path().join("repo"), "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // Thin-pack REF_DELTA incremental pushes + pull on both v2 and v0 clones.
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

    let delta_edit = big_base.replace("hello, {name}!", "greetings, {name}!");
    write_file(work.path(), "src/lib.rs", &delta_edit);
    git_ok(work.path(), &["add", "src/lib.rs"]);
    git_ok(work.path(), &["commit", "-m", "Tweak greeting text"]);
    git_ok(work.path(), &["push", "origin", "main"]);

    for (proto, dir) in &clones {
        let repo = dir.path().join("repo");
        git_ok(
            &repo,
            &[
                "-c",
                &format!("protocol.version={proto}"),
                "pull",
                "origin",
                "main",
            ],
        );
        assert_eq!(read_file(&repo, "src/lib.rs"), delta_edit);
    }

    // SHA-1 push + v2/v0 clones.
    let srv1 = E2eServer::start(ObjectFormat::Sha1).await;
    let sha1_did = srv1.create_repo("sha1-repo", false).await;

    let work1 = TempDir::new().unwrap();
    init_commit_repo(work1.path(), "sha1");
    git_ok(
        work1.path(),
        &["remote", "add", "origin", &srv1.alice_push_url(&sha1_did)],
    );
    git_ok(work1.path(), &["push", "origin", "main"]);

    for proto in ["2", "0"] {
        let dir = TempDir::new().unwrap();
        git_ok(
            dir.path(),
            &[
                "-c",
                &format!("protocol.version={proto}"),
                "clone",
                &srv1.anon_git_url(&sha1_did),
                "repo",
            ],
        );
        assert_eq!(
            read_file(&dir.path().join("repo"), "src/lib.rs"),
            read_file(work1.path(), "src/lib.rs")
        );
    }
}

// 2. Partial clone (--filter=tree:0, --filter=blob:none) & Shallow +
//    --unshallow

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_git_partial_clones_and_shallow_unshallow() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did = srv.create_repo("partial-repo", false).await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");

    for (body, msg) in [
        ("# Guide v1\n", "Commit 2: add docs"),
        ("# Guide v2\nFull history check.\n", "Commit 3: update docs"),
    ] {
        write_file(work.path(), "docs/guide.md", body);
        git_ok(work.path(), &["add", "."]);
        git_ok(work.path(), &["commit", "-m", msg]);
    }

    git_ok(
        work.path(),
        &["remote", "add", "origin", &srv.alice_push_url(&repo_did)],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    let url = srv.anon_git_url(&repo_did);

    // --filter=tree:0 & --filter=blob:none promisor clones + historical fetch.
    let tree0_dir = TempDir::new().unwrap();
    git_ok(
        tree0_dir.path(),
        &["clone", "--filter=tree:0", &url, "repo"],
    );
    let tree0 = tree0_dir.path().join("repo");
    assert_eq!(
        read_file(&tree0, "docs/guide.md"),
        "# Guide v2\nFull history check.\n"
    );
    assert_eq!(
        git_ok(&tree0, &["show", "HEAD~1:docs/guide.md"]),
        "# Guide v1"
    );

    let blob0_dir = TempDir::new().unwrap();
    git_ok(
        blob0_dir.path(),
        &["clone", "--filter=blob:none", &url, "repo"],
    );
    let blob0 = blob0_dir.path().join("repo");
    assert_eq!(
        read_file(&blob0, "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );
    assert!(git_ok(&blob0, &["show", "HEAD~2:README.md"]).contains("# Prusik E2E"));

    // --depth=1 shallow clone + --unshallow restores full history.
    let shallow_dir = TempDir::new().unwrap();
    git_ok(shallow_dir.path(), &["clone", "--depth=1", &url, "repo"]);
    let shallow = shallow_dir.path().join("repo");
    assert_eq!(git_ok(&shallow, &["rev-list", "--count", "HEAD"]), "1");

    git_ok(&shallow, &["fetch", "--unshallow"]);
    assert_eq!(git_ok(&shallow, &["rev-list", "--count", "HEAD"]), "3");
    git_ok(&shallow, &["fsck", "--full"]);
}

// 3. Git Read XRPC & real `tar`/`unzip` archive verification on pushed SHA-256
//    repo

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_read_xrpc_and_cli_archive_verification_over_real_pushed_repo() {
    let srv = E2eServer::start(ObjectFormat::Sha256).await;
    let repo_did = srv.create_repo("reads-e2e", false).await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha256");
    let c1 = git_ok(work.path(), &["rev-parse", "HEAD"]);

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

    git_ok(
        work.path(),
        &["remote", "add", "origin", &srv.alice_push_url(&repo_did)],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    let get_json = |path_q: String| {
        let http = srv.live.http.clone();
        let base = srv.base_url.clone();

        async move {
            let resp = http.get(format!("{base}{path_q}")).send().await.unwrap();
            let status = resp.status();
            let body = resp.text().await.unwrap();
            assert_eq!(status, StatusCode::OK, "GET {path_q} failed: {body}");

            serde_json::from_str::<Value>(&body).unwrap()
        }
    };

    // getTree + getDiff
    let tree = get_json(format!(
        "/xrpc/org.tangled.git.getTree?repo={repo_did}&ref=main"
    ))
    .await;
    assert_eq!(tree["lastCommit"]["hash"], c2);
    assert!(
        tree["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "src" && e["lastCommit"]["hash"] == c2)
    );

    let diff = get_json(format!(
        "/xrpc/org.tangled.git.getDiff?repo={repo_did}&base={c1}&head={c2}"
    ))
    .await;
    assert_eq!(diff["stats"]["filesChanged"], 1);
    assert!(!diff["diffs"][0]["hunks"].as_array().unwrap().is_empty());

    // getBlob raw + ETag + 304
    let blob_url = format!(
        "{}/xrpc/org.tangled.git.getBlob?repo={repo_did}&ref=main&path=src/lib.rs",
        srv.base_url
    );

    let blob_resp = srv
        .live
        .http
        .get(format!("{blob_url}&raw=true"))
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
    assert!(String::from_utf8_lossy(&blob_resp.bytes().await.unwrap()).contains("pub fn add("));

    let not_mod = srv
        .live
        .http
        .get(&blob_url)
        .header(header::IF_NONE_MATCH, &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    // getArchive (.tar.gz + 304 + 206 Range, and .zip) verified via real
    // tar/unzip CLIs.
    let arch_dir = TempDir::new().unwrap();
    let targz_url = format!(
        "{}/xrpc/org.tangled.git.getArchive?repo={repo_did}&ref=main&prefix=proj&format=tar.gz",
        srv.base_url
    );

    let targz_resp = srv.live.http.get(&targz_url).send().await.unwrap();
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
    let tar_out = arch_dir.path().join("tar_out");
    std::fs::write(&targz_file, &targz_bytes).unwrap();
    std::fs::create_dir_all(&tar_out).unwrap();
    assert!(
        Command::new("tar")
            .args([
                "-xzf",
                targz_file.to_str().unwrap(),
                "-C",
                tar_out.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        read_file(&tar_out, "proj/src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    assert_eq!(
        srv.live
            .http
            .get(&targz_url)
            .header(header::IF_NONE_MATCH, &arch_etag)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_MODIFIED
    );

    let arch_206 = srv
        .live
        .http
        .get(&targz_url)
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(arch_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(arch_206.bytes().await.unwrap().as_ref(), &targz_bytes[..16]);

    let zip_resp = srv
        .live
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
    let zip_out = arch_dir.path().join("zip_out");
    std::fs::write(&zip_file, zip_resp.bytes().await.unwrap()).unwrap();
    std::fs::create_dir_all(&zip_out).unwrap();

    assert!(
        Command::new("unzip")
            .args([
                "-q",
                zip_file.to_str().unwrap(),
                "-d",
                zip_out.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        read_file(&zip_out, "proj/src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );
}

// 4. ATProto PDS + submitPatch keep-ref hiding + Live & Replay WS Firehose

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pds_submit_patch_keep_refs_and_live_ws_firehose_end_to_end() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let mut live_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;
    let repo_did = srv.create_repo("social-e2e", false).await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    let base_oid = git_ok(work.path(), &["rev-parse", "HEAD"]);
    git_ok(work.path(), &["checkout", "-b", "fix-branch"]);
    write_file(work.path(), "FIX.txt", "patch fix\n");
    git_ok(work.path(), &["add", "FIX.txt"]);
    git_ok(work.path(), &["commit", "-m", "Fix bug"]);
    let head_oid = git_ok(work.path(), &["rev-parse", "HEAD"]);

    git_ok(
        work.path(),
        &["remote", "add", "origin", &srv.alice_push_url(&repo_did)],
    );
    git_ok(work.path(), &["push", "origin", "main", "fix-branch"]);

    let tick_resp = srv
        .live
        .post_xrpc(
            &srv.bob_signer,
            srv.bob.as_str(),
            &repo_did,
            "com.atproto.repo.createRecord",
            &json!({
                "repo": repo_did,
                "collection": "org.tangled.track.ticket",
                "record": {
                    "$type": "org.tangled.track.ticket",
                    "title": "Fix bug on main",
                    "targetBranch": "main"
                }
            }),
        )
        .await;
    assert_eq!(tick_resp.status(), StatusCode::OK);

    let ticket_uri = tick_resp.json::<Value>().await.unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let ticket_rkey = ticket_uri.rsplit('/').next().unwrap();

    let patch = srv
        .live
        .post_xrpc(
            &srv.bob_signer,
            srv.bob.as_str(),
            &repo_did,
            "org.tangled.review.submitPatch",
            &json!({
                "repo": repo_did,
                "patch": {
                    "ticket": ticket_rkey,
                    "base": { "oid": base_oid },
                    "head": { "oid": head_oid },
                    "sourceRepo": repo_did,
                    "sourceBranch": "fix-branch",
                }
            }),
        )
        .await;
    assert_eq!(patch.status(), StatusCode::OK);

    // Keep refs are pinned in RepoMetaStore AND hidden from real `git
    // ls-remote`.
    let snap = srv
        .live
        .knot
        .service
        .meta
        .list_refs(&RepoDid::new(&repo_did).unwrap())
        .await
        .unwrap();
    assert_eq!(
        snap.refs
            .keys()
            .filter(|r| r.as_str().starts_with("refs/tngl/keep/"))
            .count(),
        2
    );
    assert!(
        !git_ok(work.path(), &["ls-remote", &srv.anon_git_url(&repo_did)]).contains("refs/tngl/")
    );

    // sync.getRepo CAR export is decodable.
    let car_repo = srv
        .live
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

    // Live WS frames have strictly monotonic stamped CBOR body["seq"] and
    // replay identically from cursor=0.
    let expected_latest = srv.live.knot.firehose_replay().latest_seq().await.unwrap();
    assert!(
        expected_latest >= 6,
        "expected >=6 frames, got {expected_latest}"
    );

    let mut live_types = Vec::new();
    for expected_seq in 1..=expected_latest {
        let bytes = next_ws_binary(&mut live_ws, Duration::from_secs(3))
            .await
            .unwrap_or_else(|| panic!("timed out waiting for live frame {expected_seq}"));
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded.op, 1);

        let Ipld::Map(body) = decoded.body else {
            panic!("expected CBOR map");
        };
        assert_eq!(body.get("seq"), Some(&Ipld::Integer(expected_seq.into())));
        if let Some(t) = decoded.event_type {
            live_types.push(t);
        }
    }

    for expected_type in [
        "#identity",
        "#account",
        "#commit",
        "#sync",
        "org.tangled.git.pushEvent",
    ] {
        assert!(
            live_types.iter().any(|t| t == expected_type),
            "missing {expected_type}"
        );
    }

    let mut replay_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;

    for expected_seq in 1..=expected_latest {
        let bytes = next_ws_binary(&mut replay_ws, Duration::from_secs(3))
            .await
            .expect("missing replayed frame");
        let Ipld::Map(body) = decode_frame(&bytes).unwrap().body else {
            panic!("expected map");
        };
        assert_eq!(body.get("seq"), Some(&Ipld::Integer(expected_seq.into())));
    }
}

// 5. Private Repo Zero-Leak End-to-End (real git + live WS firehose)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_repo_zero_leak_with_real_git_and_ws_firehose() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let mut live_ws = connect_ws(
        &srv.authority,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
    )
    .await;
    let priv_did = srv.create_repo("top-secret", true).await;

    let work = TempDir::new().unwrap();
    init_commit_repo(work.path(), "sha1");
    git_ok(
        work.path(),
        &["remote", "add", "origin", &srv.alice_push_url(&priv_did)],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    // Anon 401 + Basic challenge + real git clone fails.
    let info_url = format!(
        "{}/{priv_did}/info/refs?service=git-upload-pack",
        srv.base_url
    );
    let anon_info = srv.live.http.get(&info_url).send().await.unwrap();
    assert_eq!(anon_info.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        anon_info.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"knot\""
    );

    let anon_clone = TempDir::new().unwrap();
    assert!(
        !git_cmd_with_env(
            anon_clone.path(),
            &["clone", &srv.anon_git_url(&priv_did), "repo"],
            &[]
        )
        .status
        .success()
    );

    // Stranger (Bob) gets 404 masking; owner real `git clone` succeeds.
    let bob_tok = srv.live.jwt(
        &srv.bob_signer,
        srv.bob.as_str(),
        &priv_did,
        "org.tangled.git.uploadPack",
    );
    assert_eq!(
        srv.live
            .http
            .get(&info_url)
            .bearer_auth(bob_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let owner_clone = TempDir::new().unwrap();
    let owner_url = srv.auth_git_url(
        &priv_did,
        &srv.alice_signer,
        &srv.alice,
        &priv_did,
        "org.tangled.git.uploadPack",
    );
    git_ok(owner_clone.path(), &["clone", &owner_url, "repo"]);
    assert_eq!(
        read_file(&owner_clone.path().join("repo"), "src/lib.rs"),
        read_file(work.path(), "src/lib.rs")
    );

    // Public sentinel proves ZERO priv_did frames leaked onto live WS firehose.
    let pub_did = srv.create_repo("public-sentinel", false).await;
    let total_seq = srv.live.knot.firehose_replay().latest_seq().await.unwrap();
    assert!(total_seq >= 4);

    for _ in 0..total_seq {
        let bytes = next_ws_binary(&mut live_ws, Duration::from_secs(3))
            .await
            .expect("expected sentinel frame");
        let Ipld::Map(body) = decode_frame(&bytes).unwrap().body else {
            panic!("expected map");
        };
        let frame_repo = body
            .get("repo")
            .or_else(|| body.get("did"))
            .and_then(|v| match v {
                Ipld::String(s) => Some(s.as_str()),
                _ => None,
            });
        assert_ne!(frame_repo, Some(priv_did.as_str()));
        assert_eq!(frame_repo, Some(pub_did.as_str()));
    }
}

// 6. Gzip decompression bomb on live Axum `git-upload-pack` -> 413

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_upload_pack_gzip_bomb_returns_413() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did = srv.create_repo("bomb-e2e", false).await;

    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let zero_chunk = [0u8; 64 * 1024];
    for _ in 0..(18 * 16) {
        gz.write_all(&zero_chunk).unwrap();
    }

    let bomb_bytes = gz.finish().unwrap();
    assert!(bomb_bytes.len() < 128 * 1024);

    let resp = srv
        .live
        .http
        .post(format!("{}/{repo_did}/git-upload-pack", srv.base_url))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(bomb_bytes)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

// 7. Single clean compacted remote pack streaming via CoreBody::GitPackStream
//    + prebuilt L1 Git bundle verified by real `git` CLI.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_compacted_pack_streams_via_git_pack_stream_to_real_git_cli() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let repo_did_str = srv.create_repo("clean-pack-e2e", false).await;
    let repo_did = RepoDid::new(&repo_did_str).unwrap();

    // 72 KiB incompressible binary forces a single clean remote L1 pack larger
    // than both the 64 KiB inline threshold and MAX_SIDEBAND_DATA.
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
    git_ok(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &srv.alice_push_url(&repo_did_str),
        ],
    );
    git_ok(work.path(), &["push", "origin", "main"]);

    srv.live
        .knot
        .service
        .meta
        .schedule_compaction(&repo_did, 0)
        .await
        .unwrap();

    assert_eq!(srv.live.knot.sweep_maintenance().await.repos_compacted, 1);

    let active_packs: Vec<_> = srv
        .live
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
    assert!(active_packs[0].clean);
    assert!(active_packs[0].byte_size > MAX_SIDEBAND_DATA as u64);

    // Real `git clone` over HTTP using protocol v2 and v0/v1.
    for proto in ["2", "0"] {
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
        assert_eq!(std::fs::read(cloned.join("big.bin")).unwrap(), big_bin);
        assert_eq!(
            read_file(&cloned, "README.md"),
            read_file(work.path(), "README.md")
        );
    }

    // Prebuilt L1 Git bundle passes `git bundle verify` and `git clone`.
    let bundle_key = prusik_git::bundle_object_key(&repo_did, &active_packs[0].pack_id);
    let stored_bundle = srv
        .live
        .knot
        .service
        .objects
        .get(&bundle_key)
        .await
        .unwrap()
        .expect("compacted remote clean L1 pack must publish a Git bundle");

    let bundle_dir = TempDir::new().unwrap();
    let bundle_path = bundle_dir.path().join("base.bundle");
    std::fs::write(&bundle_path, &stored_bundle).unwrap();
    git_ok(
        work.path(),
        &["bundle", "verify", bundle_path.to_str().unwrap()],
    );

    let bundle_clone_dir = TempDir::new().unwrap();
    git_ok(
        bundle_clone_dir.path(),
        &["clone", bundle_path.to_str().unwrap(), "from-bundle"],
    );

    assert_eq!(
        read_file(&bundle_clone_dir.path().join("from-bundle"), "README.md"),
        read_file(work.path(), "README.md")
    );
}
