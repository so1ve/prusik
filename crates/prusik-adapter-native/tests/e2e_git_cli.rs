#![forbid(unsafe_code)]
//! Comprehensive real-`git` CLI end-to-end integration test suite against the
//! full `prusik` Milestone 1 stack (`prusik-adapter-native` SQLite + LocalFS +
//! Axum HTTP/WS + `prusik-core` + `prusik-git` + `prusik-reads` +
//! `prusik-social` + `prusik-lfs`).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use prusik_adapter_native::{
    NativeKnot, ObjectStoreAdapter, OsEntropy, SqliteFirehoseHub, SqliteRegistryStore,
    SqliteRepoMetaStore, SystemClock, router as native_router,
};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::{Ipld, decode_car, decode_frame};
use prusik_core::{
    CoreRequest, CoreResponse, FirehoseReplayOutcome, KnotConfig, KnotService,
    parse_firehose_cursor, stamp_frame_seq,
};
use prusik_ports::{
    BoxFuture, FirehoseHub, GitMetaReader, HttpClient, HttpRequest, HttpResponse, PortError,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, RepoDid, Sha256Digest, WireError, lowercase_hex,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use url::Url;

// ---------------------------------------------------------------------------
// Test DID/PLC mock HttpClient + real SQLite/LocalFS/Axum test server harness
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockDidHttp {
    did_docs: Mutex<HashMap<String, Vec<u8>>>,
    pds_declarations: Mutex<HashSet<String>>,
}

impl MockDidHttp {
    fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        let doc = serde_json::to_vec(&json!({
            "id": did,
            "alsoKnownAs": [format!("at://{handle}")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signer.multikey()
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.test"
            }]
        }))
        .unwrap();
        self.did_docs.lock().unwrap().insert(did.to_owned(), doc);
    }
}

impl HttpClient for MockDidHttp {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        let url_str = req.url.as_str().to_owned();
        let path = req.url.path().to_owned();
        let did_key = path.trim_start_matches('/').to_owned();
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

type E2eKnotService = KnotService<
    ObjectStoreAdapter,
    SqliteRepoMetaStore,
    SqliteRegistryStore,
    SqliteFirehoseHub,
    MockDidHttp,
    SystemClock,
    OsEntropy,
    K256Signer,
>;

struct E2eState {
    service: Arc<E2eKnotService>,
    meta: Arc<SqliteRepoMetaStore>,
    firehose: Arc<SqliteFirehoseHub>,
}

fn build_e2e_router(state: Arc<E2eState>) -> Router {
    Router::new()
        .route(
            "/xrpc/com.atproto.sync.subscribeRepos",
            get(e2e_subscribe_repos).fallback(e2e_http_fallback),
        )
        .fallback(e2e_http_fallback)
        .with_state(state)
}

fn to_axum_response(resp: CoreResponse) -> Response {
    let mut builder = Response::builder().status(resp.status);
    if let Some(headers) = builder.headers_mut() {
        *headers = resp.headers;
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn e2e_http_fallback(State(state): State<Arc<E2eState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(err) => {
            let mut resp = CoreResponse::wire_error(&WireError::request_too_large(err.to_string()));
            resp.headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            return to_axum_response(resp);
        }
    };
    let core_req = CoreRequest {
        method: parts.method,
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        headers: parts.headers,
        body: body_bytes,
    };
    to_axum_response(state.service.handle_http(core_req).await)
}

async fn e2e_subscribe_repos(
    State(state): State<Arc<E2eState>>,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Response {
    let raw_cursor = uri.query().and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "cursor")
            .map(|(_, v)| v.into_owned())
    });
    let cursor = match parse_firehose_cursor(raw_cursor.as_deref()) {
        Ok(c) => c,
        Err(err) => return to_axum_response(CoreResponse::core_error(err)),
    };
    let live_rx = state.firehose.subscribe();
    ws.on_upgrade(move |socket| drive_ws(socket, state, cursor, live_rx))
}

async fn drive_ws(
    mut socket: WebSocket,
    state: Arc<E2eState>,
    cursor: Option<i64>,
    mut live_rx: broadcast::Receiver<prusik_ports::FirehoseFrame>,
) {
    let mut last_seq = cursor.unwrap_or(0);
    if let Some(c) = cursor {
        match state.service.subscribe_replay_frames(Some(c), 1000).await {
            Ok(FirehoseReplayOutcome::FutureCursor(err_frame)) => {
                let _ = socket.send(Message::Binary(err_frame)).await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 1008,
                        reason: Utf8Bytes::from_static("FutureCursor"),
                    })))
                    .await;
                return;
            }
            Ok(FirehoseReplayOutcome::LiveOnly) => {}
            Ok(FirehoseReplayOutcome::Replay { info_frame, frames }) => {
                if let Some(info) = info_frame
                    && socket.send(Message::Binary(info)).await.is_err()
                {
                    return;
                }
                for frame in frames {
                    last_seq = frame.seq;
                    if socket.send(Message::Binary(frame.bytes)).await.is_err() {
                        return;
                    }
                }
            }
            Err(_) => return,
        }
    }
    loop {
        tokio::select! {
            recv = live_rx.recv() => {
                match recv {
                    Ok(frame) => {
                        if frame.seq <= last_seq {
                            continue;
                        }
                        if let Ok(stamped) = stamp_frame_seq(&frame.bytes, frame.seq) {
                            last_seq = frame.seq;
                            if socket.send(Message::Binary(stamped)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(t))) if t.as_str() == "ping" => {
                        if socket.send(Message::Text(Utf8Bytes::from_static("pong"))).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

struct E2eServer {
    _data_dir: TempDir,
    addr: SocketAddr,
    base_url: String,
    knot_did: String,
    state: Arc<E2eState>,
    http: reqwest::Client,
    alice: AccountDid,
    alice_signer: K256Signer,
    bob: AccountDid,
    bob_signer: K256Signer,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for E2eServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

impl E2eServer {
    async fn start(object_format: ObjectFormat) -> Self {
        let data_dir = TempDir::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let alice = AccountDid::new("did:plc:alicee2e1234567890abcdef").unwrap();
        let alice_signer = K256Signer::from_slice(&[0x11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobe2e1234567890abcdefgh").unwrap();
        let bob_signer = K256Signer::from_slice(&[0x22u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[0x77u8; 32]).unwrap());

        let mock_http = Arc::new(MockDidHttp::default());
        mock_http.register_actor(alice.as_str(), "alice.example.test", &alice_signer);
        mock_http.register_actor(bob.as_str(), "bob.example.test", &bob_signer);

        let mut config = KnotConfig::new("knot.e2e.test", Url::parse(&base_url).unwrap());
        config.plc_url = "local".to_owned();
        config.default_object_format = object_format;
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];

        let objects =
            Arc::new(ObjectStoreAdapter::local_fs(data_dir.path().join("objects")).unwrap());
        let meta = Arc::new(SqliteRepoMetaStore::open(data_dir.path()).unwrap());
        let registry = Arc::new(SqliteRegistryStore::open(data_dir.path()).unwrap());
        let firehose = Arc::new(SqliteFirehoseHub::open(data_dir.path()).unwrap());

        let service = Arc::new(
            KnotService::new(
                config,
                objects,
                Arc::clone(&meta),
                registry,
                Arc::clone(&firehose),
                mock_http,
                Arc::new(SystemClock),
                Arc::new(OsEntropy),
                knot_signer,
            )
            .unwrap(),
        );
        let knot_did = service.knot_id().as_str().to_owned();
        let state = Arc::new(E2eState {
            service,
            meta,
            firehose,
        });

        let app = build_e2e_router(Arc::clone(&state));
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        Self {
            _data_dir: data_dir,
            addr,
            base_url,
            knot_did,
            state,
            http: reqwest::Client::new(),
            alice,
            alice_signer,
            bob,
            bob_signer,
            shutdown: Some(tx),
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        mint_service_jwt(signer, issuer.as_str(), aud, lxm, jti, now, now + 240)
            .unwrap()
            .as_str()
            .to_owned()
    }

    async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        let tok = self.jwt(
            &self.alice_signer,
            &self.alice,
            &self.knot_did,
            "org.tangled.repo.createRepo",
            jti,
        );
        let resp = self
            .http
            .post(format!(
                "{}/xrpc/org.tangled.repo.createRepo",
                self.base_url
            ))
            .bearer_auth(tok)
            .json(&json!({
                "name": name,
                "defaultBranch": "main",
                "description": format!("E2E repo {name}"),
                "private": private,
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "createRepo failed: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        v["did"].as_str().unwrap().to_owned()
    }

    fn auth_git_url(&self, repo_path: &str, jwt: &str) -> String {
        format!("http://x:{jwt}@{}/{repo_path}", self.addr)
    }

    fn anon_git_url(&self, repo_path: &str) -> String {
        format!("http://{}/{repo_path}", self.addr)
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 WebSocket test client for live + replay subscribeRepos
// ---------------------------------------------------------------------------

struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

#[allow(dead_code)]
enum WsMsg {
    Binary(Vec<u8>),
    Text(String),
    Close(Option<u16>),
}

impl WsClient {
    async fn connect(addr: SocketAddr, path_and_query: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "EOF during WS upgrade");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdrs = String::from_utf8(buf[..end].to_vec()).unwrap();
        assert!(hdrs.starts_with("HTTP/1.1 101"), "expected 101: {hdrs}");
        Self {
            stream,
            buf: buf[end..].to_vec(),
        }
    }

    async fn read_exact(&mut self, len: usize) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < len {
            let n = self.stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading WS frame");
            self.buf.extend_from_slice(&tmp[..n]);
        }
        let out = self.buf[..len].to_vec();
        self.buf.drain(..len);
        out
    }

    async fn next_msg(&mut self, timeout: Duration) -> Option<WsMsg> {
        tokio::time::timeout(timeout, async {
            loop {
                let head = self.read_exact(2).await;
                let opcode = head[0] & 0x0f;
                let masked = (head[1] & 0x80) != 0;
                let mut len = u64::from(head[1] & 0x7f);
                if len == 126 {
                    let ext = self.read_exact(2).await;
                    len = u64::from(u16::from_be_bytes([ext[0], ext[1]]));
                } else if len == 127 {
                    let ext = self.read_exact(8).await;
                    len = u64::from_be_bytes(ext.try_into().unwrap());
                }
                let mask = if masked {
                    Some(self.read_exact(4).await)
                } else {
                    None
                };
                let mut payload = self.read_exact(len as usize).await;
                if let Some(m) = mask {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= m[i % 4];
                    }
                }
                match opcode {
                    0x1 => return WsMsg::Text(String::from_utf8(payload).unwrap()),
                    0x2 => return WsMsg::Binary(payload),
                    0x8 => {
                        let code = (payload.len() >= 2)
                            .then(|| u16::from_be_bytes([payload[0], payload[1]]));
                        return WsMsg::Close(code);
                    }
                    0x9 | 0xA => continue,
                    other => panic!("unexpected WS opcode {other}"),
                }
            }
        })
        .await
        .ok()
    }
}

// ---------------------------------------------------------------------------
// Real `git` subprocess helpers
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 1. Real git push & clone (BOTH SHA-256 and SHA-1, v2 + v0/v1, REF_DELTA,
//    tags, deleteBranch)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 2. Partial clone (--filter=tree:0, --filter=blob:none) & Shallow +
//    --unshallow
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 3. All 13 `org.tangled.git.*` Read XRPC endpoints on a real pushed repo
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 4. Full ATProto PDS + Social + submitPatch + Live & Replay WS subscribeRepos
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pds_social_submit_patch_and_live_ws_firehose_end_to_end() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;

    // Connect live WebSocket BEFORE creating the repo so we observe live
    // stamped frames!
    let mut live_ws =
        WsClient::connect(srv.addr, "/xrpc/com.atproto.sync.subscribeRepos?cursor=0").await;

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
    let snap = srv.state.meta.list_refs(&did_typed).await.unwrap();
    assert_eq!(snap.refs.keys().filter(|r| r.is_keep()).count(), 2);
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
    let expected_latest = srv.state.firehose.latest_seq().await.unwrap();
    assert!(
        expected_latest >= 10,
        "expected >=10 frames, got {expected_latest}"
    );

    while (live_seqs.len() as i64) < expected_latest {
        let Some(WsMsg::Binary(bytes)) = live_ws.next_msg(Duration::from_secs(3)).await else {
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
    let mut replay_ws =
        WsClient::connect(srv.addr, "/xrpc/com.atproto.sync.subscribeRepos?cursor=0").await;
    for expected_seq in 1..=expected_latest {
        let Some(WsMsg::Binary(bytes)) = replay_ws.next_msg(Duration::from_secs(3)).await else {
            panic!("missing replayed frame {expected_seq}");
        };
        let decoded = decode_frame(&bytes).unwrap();
        let Ipld::Map(body) = decoded.body else {
            panic!("expected map");
        };
        assert_eq!(body.get("seq"), Some(&Ipld::Integer(expected_seq.into())));
    }
}

// ---------------------------------------------------------------------------
// 5. Private Repo Zero-Leak End-to-End (real git + live/replay WS firehose)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_repo_zero_leak_with_real_git_and_ws_firehose() {
    let srv = E2eServer::start(ObjectFormat::Sha1).await;
    let mut live_ws =
        WsClient::connect(srv.addr, "/xrpc/com.atproto.sync.subscribeRepos?cursor=0").await;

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
    let total_seq = srv.state.firehose.latest_seq().await.unwrap();
    assert!(total_seq >= 4);

    // Verify EVERY frame on live WS belongs strictly to pub_did — ZERO priv_did
    // leakage!
    for _ in 0..total_seq {
        let Some(WsMsg::Binary(bytes)) = live_ws.next_msg(Duration::from_secs(3)).await else {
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

// ---------------------------------------------------------------------------
// 6. Git LFS Batch + PUT/GET (206 Range + 422 SHA-256 mismatch) + Gzip Bomb +
//    NativeKnot smoke
// ---------------------------------------------------------------------------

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
    let bomb_out = Command::new("python3")
        .args([
            "-c",
            "import gzip, sys; sys.stdout.buffer.write(gzip.compress(b'\\0' * (18 * 1024 * 1024)))",
        ])
        .output()
        .expect("python3 gzip bomb generator");
    assert!(bomb_out.status.success());
    assert!(
        bomb_out.stdout.len() < 128 * 1024,
        "gzip bomb should be tiny on wire"
    );
    let bomb_resp = srv
        .http
        .post(format!("{}/{repo_did}/git-upload-pack", srv.base_url))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(bomb_out.stdout)
        .send()
        .await
        .unwrap();
    assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Smoke-test stock `axum_server::router(NativeKnot::open_local(...))`
    // directly over real TCP
    let native_dir = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let native_addr = listener.local_addr().unwrap();
    let mut cfg = KnotConfig::new(
        "native.smoke.test",
        Url::parse(&format!("http://{native_addr}")).unwrap(),
    );
    cfg.plc_url = "local".to_owned();
    let native_knot = Arc::new(
        NativeKnot::open_local(
            cfg,
            native_dir.path(),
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
