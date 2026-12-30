#![forbid(unsafe_code)]
//! Comprehensive end-to-end integration tests for Milestone 4 Wave 2:
//! - `InProcessSshBackend` (embedded `prusik serve --ssh-listen`)
//! - `HttpSshBackend` (stateless `prusik ssh-gateway` -> live Axum `prusik
//!   serve`)
//! - `git-receive-pack` (streaming pack, pure branch delete, empty no-op push)
//! - `git-upload-pack` protocol v2 (`GIT_PROTOCOL=version=2`) and stateful
//!   v0/v1
//! - `git-upload-archive`
//! - pure SSH `git-lfs-transfer` v1 (`version 1`, `batch`, `put-object`,
//!   `verify-object`, `get-object`, `quit`, error recovery)
//! - `<handle>@` (DoH `_atproto` TXT), `<did>@`, `git@` lazy PDS auth, indexer
//!   downgrade/deny, private-repo 404 masking, PTY/shell greeting, unknown cmd
//! - PROXY protocol v1 (trusted vs untrusted peers, malformed drop)
//! - Topology B HTTP/1.1 + HTTP/2 + `subscribeRepos` WebSocket reverse proxy
//! - Real `git` + `ssh` CLI end-to-end clone/fetch/push/delete/archive

mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use common::{LiveKnot, sign_jwt};
use futures::{SinkExt, StreamExt};
use http::{StatusCode, Version, header};
use prusik::http_proxy::serve_http_proxy;
use prusik::{NativeKnot, SystemClock};
use prusik_atproto::K256Signer;
use prusik_atrepo::{Ipld, decode_frame, identity_frame};
use prusik_git::{
    FLUSH_PKT, PktLine, parse_pkt_lines, write_data, write_delim, write_flush,
    write_line_truncated, write_str,
};
use prusik_ports::{FirehoseHub, HttpClient};
use prusik_ssh::{
    HostKeySource, HttpSshBackend, InProcessSshBackend, SshBackend, SshServerConfig,
    TrustedProxies, load_or_generate_host_key, serve as serve_ssh,
};
use prusik_testutil::git_fixtures::{build_receive_pack_body, build_two_commit_pack};
use prusik_testutil::{MockHttpClient, ok_json_response};
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, Oid, RepoDid, Tid, lowercase_hex};
use russh::ChannelMsg;
use russh::client::{self, AuthResult};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_util::sync::CancellationToken;
use url::Url;

const TEST_GATEWAY_SECRET: &str = "e2e-ssh-gateway-hmac-secret";

fn ephemeral_ssh_key() -> PrivateKey {
    load_or_generate_host_key(&HostKeySource::Ephemeral)
        .unwrap()
        .0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    InProcess,
    HttpGateway,
}

struct TestClientHandler;

impl client::Handler for TestClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn authorized_key_line(key: &PrivateKey, comment: &str) -> String {
    let blob = key.public_key().to_bytes().unwrap();
    format!("ssh-ed25519 {} {comment}", STANDARD.encode(blob))
}

struct SshE2eHarness {
    live: LiveKnot,
    ssh_addr: SocketAddr,
    http_base: String,
    knot: Arc<NativeKnot>,
    http_client: reqwest::Client,
    alice: AccountDid,
    alice_signer: K256Signer,
    alice_ssh_key: PrivateKey,
    alice_sign_only_key: PrivateKey,
    bob: AccountDid,
    bob_ssh_key: PrivateKey,
    carol_ssh_key: PrivateKey,
    indexer: AccountDid,
    indexer_ssh_key: PrivateKey,
    unregistered_key: PrivateKey,
    ssh_shutdown: CancellationToken,
}

impl Drop for SshE2eHarness {
    fn drop(&mut self) {
        self.ssh_shutdown.cancel();
    }
}

impl SshE2eHarness {
    async fn start(
        kind: BackendKind,
        proxies: TrustedProxies,
        object_format: ObjectFormat,
    ) -> Self {
        let alice = AccountDid::new("did:plc:alicesshe2e1234567890ab").unwrap();
        let alice_signer = K256Signer::from_slice(&[0x11u8; 32]).unwrap();
        let alice_ssh_key = ephemeral_ssh_key();
        let alice_sign_only_key = ephemeral_ssh_key();

        let bob = AccountDid::new("did:plc:bobsshe2e1234567890abcd").unwrap();
        let bob_signer = K256Signer::from_slice(&[0x22u8; 32]).unwrap();
        let bob_ssh_key = ephemeral_ssh_key();

        let carol = AccountDid::new("did:plc:carolsshe2e1234567890ab").unwrap();
        let carol_signer = K256Signer::from_slice(&[0x33u8; 32]).unwrap();
        let carol_ssh_key = ephemeral_ssh_key();

        let indexer = AccountDid::new("did:web:indexer.example.test").unwrap();
        let indexer_signer = K256Signer::from_slice(&[0x44u8; 32]).unwrap();
        let indexer_ssh_key = ephemeral_ssh_key();

        let unregistered_key = ephemeral_ssh_key();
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
        mock_http.register_did_actor(
            carol.as_str(),
            "carol.example.test",
            &carol_signer.multikey(),
            Some("https://pds.example.test"),
            None,
        );
        mock_http.register_did_doc(
            indexer.as_str(),
            serde_json::to_vec(&json!({
                "id": indexer.as_str(),
                "alsoKnownAs": ["at://indexer.example.test"],
                "verificationMethod": [{
                    "id": format!("{indexer}#atproto"),
                    "type": "Multikey",
                    "controller": indexer.as_str(),
                    "publicKeyMultibase": indexer_signer.multikey(),
                }],
                "service": [
                    {
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": "https://pds.example.test",
                    },
                    {
                        "id": "#tangled_indexer",
                        "type": "TangledIndexer",
                        "serviceEndpoint": "https://indexer.example.test",
                    },
                ],
            }))
            .unwrap(),
        );

        let alice_did_s = alice.as_str().to_owned();
        let bob_did_s = bob.as_str().to_owned();
        let carol_did_s = carol.as_str().to_owned();
        let indexer_did_s = indexer.as_str().to_owned();
        let alice_auth_line = authorized_key_line(&alice_ssh_key, "alice@test");
        let alice_sign_line = authorized_key_line(&alice_sign_only_key, "alice-sign@test");
        let bob_auth_line = authorized_key_line(&bob_ssh_key, "bob@test");
        let carol_auth_line = authorized_key_line(&carol_ssh_key, "carol@test");
        let indexer_auth_line = authorized_key_line(&indexer_ssh_key, "indexer@test");

        mock_http.set_handler(move |req| {
            // Serve Alice via DoH `_atproto.alice.example.test` TXT to test
            // Wave 1's DNS handle resolution path end-to-end.
            if req.url.host_str() == Some("cloudflare-dns.com")
                && req
                    .url
                    .query()
                    .is_some_and(|q| q.contains("name=_atproto.alice.example.test"))
            {
                return Some(Ok(ok_json_response(&json!({
                    "Status": 0,
                    "Answer": [{
                        "type": 16,
                        "data": format!("\"did={alice_did_s}\"")
                    }]
                }))));
            }
            if req.url.path() == "/xrpc/com.atproto.repo.listRecords" {
                let pairs: std::collections::HashMap<String, String> = req
                    .url
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                let repo = pairs.get("repo").map(String::as_str).unwrap_or("");
                let col = pairs.get("collection").map(String::as_str).unwrap_or("");

                let records = if repo == alice_did_s && col == "org.tangled.key.sshKey" {
                    json!([
                        { "value": { "publicKey": alice_auth_line, "usages": ["auth"] } },
                        { "value": { "publicKey": alice_sign_line, "usages": ["sign"] } },
                    ])
                } else if repo == bob_did_s && col == "sh.tangled.publicKey" {
                    // Legacy fallback collection + `key` alias
                    json!([
                        { "value": { "key": bob_auth_line } },
                    ])
                } else if repo == carol_did_s && col == "org.tangled.key.sshKey" {
                    json!([
                        { "value": { "publicKey": carol_auth_line } },
                    ])
                } else if repo == indexer_did_s && col == "org.tangled.key.sshKey" {
                    json!([
                        { "value": { "publicKey": indexer_auth_line } },
                    ])
                } else {
                    json!([])
                };
                return Some(Ok(ok_json_response(&json!({ "records": records }))));
            }
            None
        });

        let alice_admin = alice.clone();
        let live = LiveKnot::start(
            "knot.e2e.test",
            knot_signer,
            Arc::clone(&mock_http) as Arc<dyn HttpClient>,
            move |config| {
                config.default_object_format = object_format;
                config.admission = AdmissionPolicy::Open;
                config.admins = vec![alice_admin];
                // Intentionally leave `ssh_gateway_secret` unset in `InProcess`
                // mode to verify embedded `prusik serve --ssh-listen` needs no
                // gateway secret!
                if kind == BackendKind::HttpGateway {
                    config.ssh_gateway_secret = Some(TEST_GATEWAY_SECRET.to_owned());
                }
            },
            None,
            Some(64 * 1024 * 1024),
        )
        .await;
        let http_base = live.base_url.as_str().trim_end_matches('/').to_owned();
        let knot = Arc::clone(&live.knot);
        let http_client = live.http.clone();

        let ssh_backend: Arc<dyn SshBackend> = match kind {
            BackendKind::InProcess => Arc::new(
                InProcessSshBackend::new(Arc::clone(&knot.service), 64 * 1024 * 1024).unwrap(),
            ),
            BackendKind::HttpGateway => Arc::new(
                HttpSshBackend::new(
                    live.base_url.clone(),
                    TEST_GATEWAY_SECRET,
                    Url::parse("https://plc.directory").unwrap(),
                    Arc::clone(&mock_http) as Arc<dyn HttpClient>,
                    Arc::new(SystemClock),
                )
                .unwrap(),
            ),
        };

        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_addr = ssh_listener.local_addr().unwrap();
        let mut ssh_cfg =
            SshServerConfig::new(ephemeral_ssh_key()).with_proxy_protocol_from(proxies);
        ssh_cfg.auth_rejection_time = Duration::ZERO;
        ssh_cfg.drain_grace = Duration::from_secs(2);
        let ssh_shutdown = CancellationToken::new();
        let ssh_shutdown_task = ssh_shutdown.clone();
        tokio::spawn(async move {
            let _ = serve_ssh(ssh_listener, ssh_backend, ssh_cfg, ssh_shutdown_task).await;
        });

        Self {
            live,
            ssh_addr,
            http_base,
            knot,
            http_client,
            alice,
            alice_signer,
            alice_ssh_key,
            alice_sign_only_key,
            bob,
            bob_ssh_key,
            carol_ssh_key,
            indexer,
            indexer_ssh_key,
            unregistered_key,
            ssh_shutdown,
        }
    }

    fn jwt(&self, aud: &str, lxm: &str, jti: &str) -> String {
        sign_jwt(&self.alice_signer, self.alice.as_str(), aud, lxm, jti)
    }

    async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        self.live
            .create_repo(&self.alice, &self.alice_signer, name, private, jti)
            .await
    }

    async fn add_collaborator(&self, repo_did: &str, subject: &AccountDid, jti: &str) {
        let tok = self.jwt(repo_did, "com.atproto.repo.createRecord", jti);
        let resp = self
            .http_client
            .post(format!(
                "{}/xrpc/com.atproto.repo.createRecord",
                self.http_base
            ))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .json(&json!({
                "repo": repo_did,
                "collection": "org.tangled.graph.collaborator",
                "rkey": subject.as_str(),
                "record": { "$type": "org.tangled.graph.collaborator" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn connect_raw(&self) -> client::Handle<TestClientHandler> {
        let cfg = Arc::new(client::Config::default());
        client::connect(cfg, self.ssh_addr, TestClientHandler)
            .await
            .unwrap()
    }

    async fn connect_authed(
        &self,
        user: &str,
        key: &PrivateKey,
    ) -> client::Handle<TestClientHandler> {
        let mut handle = self.connect_raw().await;
        let res = handle
            .authenticate_publickey(
                user,
                PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
            )
            .await
            .unwrap();
        assert_eq!(
            res,
            AuthResult::Success,
            "expected SSH auth success for {user}"
        );
        handle
    }
}

struct ExecOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
}

async fn run_ssh_exec_simple(
    session: &mut client::Handle<TestClientHandler>,
    command: &str,
    git_v2: bool,
    stdin_payload: Option<&[u8]>,
) -> ExecOutcome {
    let mut channel = session.channel_open_session().await.unwrap();
    if git_v2 {
        channel
            .set_env(true, "GIT_PROTOCOL", "version=2")
            .await
            .unwrap();
    }
    channel.exec(true, command).await.unwrap();
    if let Some(bytes) = stdin_payload {
        if !bytes.is_empty() {
            channel.data(bytes).await.unwrap();
        }
        channel.eof().await.unwrap();
    }
    collect_channel_output(&mut channel).await
}

async fn collect_channel_output(channel: &mut russh::Channel<client::Msg>) -> ExecOutcome {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    ExecOutcome {
        stdout,
        stderr,
        exit_status,
    }
}

async fn read_until_flush(
    channel: &mut russh::Channel<client::Msg>,
    stdout: &mut Vec<u8>,
    stderr: &mut Vec<u8>,
    exit_status: &mut Option<u32>,
) -> bool {
    let start_offset = stdout.len();
    loop {
        if has_complete_flush_segment(&stdout[start_offset..]) {
            return true;
        }
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { exit_status: code }) => *exit_status = Some(code),
            Some(ChannelMsg::Close) | None => return false,
            _ => {}
        }
    }
}

fn has_complete_flush_segment(buf: &[u8]) -> bool {
    for frame in parse_pkt_lines(buf, Some(1)) {
        if let Ok((PktLine::Flush, _)) = frame {
            return true;
        }
    }
    false
}

fn pkt_line(out: &mut Vec<u8>, text: &str) {
    write_line_truncated(out, text);
}

// ---------------------------------------------------------------------------
// 1. Auth, shell greeting, unknown command, and indexer checks (both backends)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_auth_greeting_and_indexer_rules_http_gateway() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let pub_did = h.create_repo("auth-pub", false, "auth-pub-1").await;
    let priv_did = h.create_repo("auth-priv", true, "auth-priv-1").await;

    // 1. `none` auth method is rejected (PublicKey only).
    let mut none_sess = h.connect_raw().await;
    let none_res = none_sess.authenticate_none("git").await.unwrap();
    assert!(
        matches!(none_res, AuthResult::Failure { .. }),
        "none auth must be rejected"
    );

    // 2. Asserted handle (`alice.example.test` via DoH TXT) rejects wrong key
    //    and sign-only key so `ssh-agent` advances to the next key, then
    //    accepts `alice_ssh_key` on the same session.
    let mut alice_sess = h.connect_raw().await;
    let wrong = alice_sess
        .authenticate_publickey(
            "alice.example.test",
            PrivateKeyWithHashAlg::new(Arc::new(h.bob_ssh_key.clone()), None),
        )
        .await
        .unwrap();
    assert!(matches!(wrong, AuthResult::Failure { .. }));

    let sign_only = alice_sess
        .authenticate_publickey(
            "alice.example.test",
            PrivateKeyWithHashAlg::new(Arc::new(h.alice_sign_only_key.clone()), None),
        )
        .await
        .unwrap();
    assert!(matches!(sign_only, AuthResult::Failure { .. }));

    let ok = alice_sess
        .authenticate_publickey(
            "alice.example.test",
            PrivateKeyWithHashAlg::new(Arc::new(h.alice_ssh_key.clone()), None),
        )
        .await
        .unwrap();
    assert_eq!(ok, AuthResult::Success);

    // 3. PTY + shell request prints greeting with handle & upstream host and
    //    exits 0.
    let mut pty_ch = alice_sess.channel_open_session().await.unwrap();
    pty_ch
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    pty_ch.request_shell(true).await.unwrap();
    let shell_out = collect_channel_output(&mut pty_ch).await;
    assert_eq!(shell_out.exit_status, Some(0));
    let greeting = String::from_utf8_lossy(&shell_out.stderr);
    assert!(
        greeting.contains("@alice.example.test") && greeting.contains("127.0.0.1"),
        "unexpected greeting: {greeting:?}"
    );

    // 4. Unknown commands return `"knot: unsupported command\n"`, exit 1; bare
    //    RepoDid with `.git` suffix must NOT strip `.git` (returns `"knot:
    //    repository not found\n"`).
    for bad_cmd in [
        "sh -c id",
        &format!("git-lfs-authenticate '{pub_did}' download"),
    ] {
        let res = run_ssh_exec_simple(&mut alice_sess, bad_cmd, false, None).await;
        assert_eq!(res.exit_status, Some(1), "cmd={bad_cmd}");
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "knot: unsupported command\n",
            "cmd={bad_cmd}"
        );
    }
    let dot_git_did = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-upload-pack '{pub_did}.git'"),
        false,
        None,
    )
    .await;
    assert_eq!(dot_git_did.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&dot_git_did.stderr),
        "knot: repository not found\n"
    );

    // 5. `git@` shell greeting works and exits 0.
    let git_sess = h.connect_authed("git", &h.unregistered_key).await;
    let mut git_shell = git_sess.channel_open_session().await.unwrap();
    git_shell.request_shell(true).await.unwrap();
    let git_out = collect_channel_output(&mut git_shell).await;
    assert_eq!(git_out.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&git_out.stderr).contains("127.0.0.1"));

    // 6. Indexer DID (`indexer_endpoint.is_some()`): accepted on auth, reads
    //    public repo as anonymous, denied private repo (masked) and denied
    //    push.
    let mut idx_sess = h
        .connect_authed(h.indexer.as_str(), &h.indexer_ssh_key)
        .await;
    let idx_pub_read = run_ssh_exec_simple(
        &mut idx_sess,
        &format!("git-upload-pack '{pub_did}'"),
        true,
        Some(FLUSH_PKT),
    )
    .await;
    assert_eq!(idx_pub_read.exit_status, Some(0));
    assert!(
        String::from_utf8_lossy(&idx_pub_read.stdout).contains("version 2"),
        "stdout={:?}",
        String::from_utf8_lossy(&idx_pub_read.stdout)
    );

    let idx_priv_read = run_ssh_exec_simple(
        &mut idx_sess,
        &format!("git-upload-pack '{priv_did}'"),
        true,
        None,
    )
    .await;
    assert_eq!(idx_priv_read.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&idx_priv_read.stderr),
        "knot: repository not found\n"
    );

    let idx_pub_push = run_ssh_exec_simple(
        &mut idx_sess,
        &format!("git-receive-pack '{pub_did}'"),
        false,
        None,
    )
    .await;
    assert_eq!(idx_pub_push.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&idx_pub_push.stderr),
        "knot: not authorized to push to this repository\n"
    );

    let idx_priv_push = run_ssh_exec_simple(
        &mut idx_sess,
        &format!("git-receive-pack '{priv_did}'"),
        false,
        None,
    )
    .await;
    assert_eq!(idx_priv_push.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&idx_priv_push.stderr),
        "knot: repository not found\n"
    );
}

// ---------------------------------------------------------------------------
// 2. Git wire transfer matrix (push, delete, v2 fetch, stateful v1 fetch,
//    archive, git@ private/public ACLs) — HttpGateway
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_git_wire_transfer_matrix_http_gateway() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let pub_did = h.create_repo("wire-pub", false, "wire-pub-1").await;
    let priv_did = h.create_repo("wire-priv", true, "wire-priv-1").await;
    h.add_collaborator(&priv_did, &h.bob, "wire-collab-bob")
        .await;

    let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
    let push_body = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c2,
        "refs/heads/main",
        "report-status",
        &pack,
    );

    // 1. Asserted `alice.example.test@` pushes to public repo using
    //    `<handle>/<name>.git` path WITHOUT closing SSH stdin first (verifies
    //    streaming `PackStreamFramer` does not deadlock waiting for SSH EOF!).
    let mut alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    {
        let mut ch = alice_sess.channel_open_session().await.unwrap();
        ch.exec(true, "git-receive-pack '/alice.example.test/wire-pub.git'")
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("report-status"));

        // Send push body and intentionally DO NOT send channel.eof() before
        // reading report-status, matching real `git send-pack`!
        ch.data(push_body.as_slice()).await.unwrap();

        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(
            rest.exit_status,
            Some(0),
            "stderr={:?}",
            String::from_utf8_lossy(&rest.stderr)
        );
        let report = String::from_utf8_lossy(&rest.stdout);
        assert!(report.contains("unpack ok"), "report={report:?}");
        assert!(report.contains("ok refs/heads/main"), "report={report:?}");
    }

    // 2. Empty `0000` receive-pack exits 0 cleanly.
    let noop_push = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-receive-pack '{pub_did}'"),
        false,
        Some(FLUSH_PKT),
    )
    .await;
    assert_eq!(noop_push.exit_status, Some(0));

    // 3. Create temp branch then perform a pure delete push (NO packfile, NO
    //    stdin EOF before report-status!).
    let create_tmp = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c1,
        "refs/heads/tmp",
        "report-status",
        &pack,
    );
    let create_res = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-receive-pack '{pub_did}'"),
        false,
        Some(&create_tmp),
    )
    .await;
    assert_eq!(create_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&create_res.stdout).contains("ok refs/heads/tmp"));

    {
        let mut ch = alice_sess.channel_open_session().await.unwrap();
        ch.exec(true, format!("git-receive-pack '{pub_did}'"))
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("refs/heads/tmp"));

        let mut del_body = Vec::new();
        write_str(
            &mut del_body,
            &format!(
                "{c1} {} refs/heads/tmp\0report-status\n",
                Oid::null(ObjectFormat::Sha1)
            ),
        )
        .unwrap();
        write_flush(&mut del_body);
        ch.data(del_body.as_slice()).await.unwrap();

        let del_res = collect_channel_output(&mut ch).await;
        assert_eq!(del_res.exit_status, Some(0));
        assert!(
            String::from_utf8_lossy(&del_res.stdout).contains("ok refs/heads/tmp"),
            "stdout={:?}",
            String::from_utf8_lossy(&del_res.stdout)
        );
    }

    // 4. `git@` with Bob's collaborator key pushes to private repo (resolved on
    //    demand via `repo_access` + Bob's legacy `sh.tangled.publicKey`!).
    let mut git_bob = h.connect_authed("git", &h.bob_ssh_key).await;
    let bob_push = run_ssh_exec_simple(
        &mut git_bob,
        &format!("git receive-pack '{priv_did}'"),
        false,
        Some(&push_body),
    )
    .await;
    assert_eq!(
        bob_push.exit_status,
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&bob_push.stderr)
    );
    assert!(String::from_utf8_lossy(&bob_push.stdout).contains("ok refs/heads/main"));

    // 5. `git@` with Carol's key (stranger):
    //    - push to private repo -> masked identically to missing repo!
    //    - read private repo -> masked identically to missing repo!
    //    - push to public repo -> explicit push denied!
    let mut git_carol = h.connect_authed("git", &h.carol_ssh_key).await;
    for cmd in [
        format!("git-receive-pack '{priv_did}'"),
        format!("git-upload-pack '{priv_did}'"),
        "git-upload-pack 'did:plc:doesnotexist00000000000'".to_owned(),
    ] {
        let res = run_ssh_exec_simple(&mut git_carol, &cmd, true, None).await;
        assert_eq!(res.exit_status, Some(1), "cmd={cmd}");
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "knot: repository not found\n",
            "cmd={cmd}"
        );
    }
    let carol_pub_push = run_ssh_exec_simple(
        &mut git_carol,
        &format!("git-receive-pack '{pub_did}'"),
        false,
        None,
    )
    .await;
    assert_eq!(carol_pub_push.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&carol_pub_push.stderr),
        "knot: not authorized to push to this repository\n"
    );

    // 6. `git-upload-pack` protocol v2 (`GIT_PROTOCOL=version=2`) as `git@`
    //    with unregistered key on public repo: `ls-refs` followed by `fetch`.
    let mut git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon.channel_open_session().await.unwrap();
        ch.set_env(true, "GIT_PROTOCOL", "foo=1:version=2:bar=3")
            .await
            .unwrap();
        ch.exec(true, format!("git-upload-pack '{pub_did}'"))
            .await
            .unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("version 2"));

        // Send `ls-refs` command
        let mut ls_refs = Vec::new();
        pkt_line(&mut ls_refs, "command=ls-refs");
        write_delim(&mut ls_refs);
        pkt_line(&mut ls_refs, "symrefs");
        pkt_line(&mut ls_refs, "peel");
        write_flush(&mut ls_refs);
        ch.data(ls_refs.as_slice()).await.unwrap();

        let ls_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        let ls_resp = String::from_utf8_lossy(&out[ls_start..]);
        assert!(
            ls_resp.contains(&format!("{c2} refs/heads/main")),
            "ls_resp={ls_resp:?}"
        );

        // Send `fetch` command
        let mut fetch_cmd = Vec::new();
        pkt_line(&mut fetch_cmd, "command=fetch");
        write_delim(&mut fetch_cmd);
        pkt_line(&mut fetch_cmd, &format!("want {c2}"));
        pkt_line(&mut fetch_cmd, "done");
        write_flush(&mut fetch_cmd);
        ch.data(fetch_cmd.as_slice()).await.unwrap();

        let fetch_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(
            out[fetch_start..].windows(4).any(|w| w == b"PACK"),
            "v2 fetch response missing PACK header"
        );

        ch.eof().await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status.or(status), Some(0));
    }

    // 7. `git-upload-pack` protocol v0/v1 stateful multi-round negotiation:
    //    wants -> flush -> unknown `have` -> flush -> receives `NAK` -> `done`
    //    -> receives `PACK`!
    {
        let mut ch = git_anon.channel_open_session().await.unwrap();
        ch.exec(true, format!("git-upload-pack '{pub_did}'"))
            .await
            .unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains(&format!("{c2} HEAD")));

        // Round 1: want + flush + unknown have + flush -> expects NAK
        let mut r1 = Vec::new();
        pkt_line(
            &mut r1,
            &format!("want {c2} multi_ack_detailed side-band-64k"),
        );
        write_flush(&mut r1);
        pkt_line(&mut r1, "have aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        write_flush(&mut r1);
        ch.data(r1.as_slice()).await.unwrap();

        let nak_start = out.len();
        while !out[nak_start..].windows(7).any(|w| w == b"0008NAK") {
            match ch.wait().await {
                Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => err.extend_from_slice(&data),
                other => panic!("unexpected msg waiting for v1 NAK: {other:?}"),
            }
        }

        // Round 2: `done\n` -> expects PACK over sideband-64k + exit 0
        ch.data(b"0009done\n".as_slice()).await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status, Some(0));
        assert!(
            rest.stdout.windows(4).any(|w| w == b"PACK"),
            "v1 fetch response missing PACK header"
        );
    }

    // 8. `git-upload-pack` on private repo succeeds for `git@` with Bob's key.
    {
        let mut ch = git_bob.channel_open_session().await.unwrap();
        ch.set_env(true, "GIT_PROTOCOL", "version=2").await.unwrap();
        ch.exec(true, format!("git-upload-pack '{priv_did}'"))
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("version 2"));
        ch.data(FLUSH_PKT.as_slice()).await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status.or(status), Some(0));
    }

    // 9. `git-upload-archive` streams ACK + tar sideband on public repo, and
    //    masks private repo for stranger.
    let mut arch_req = Vec::new();
    pkt_line(&mut arch_req, "argument --format=tar");
    pkt_line(&mut arch_req, "argument refs/heads/main");
    write_flush(&mut arch_req);

    let arch_out = run_ssh_exec_simple(
        &mut git_anon,
        &format!("git-upload-archive '{pub_did}'"),
        false,
        Some(&arch_req),
    )
    .await;
    assert_eq!(
        arch_out.exit_status,
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&arch_out.stderr)
    );
    assert!(
        arch_out.stdout.starts_with(b"0008ACK\n0000"),
        "archive stdout={:?}",
        &arch_out.stdout[..arch_out.stdout.len().min(64)]
    );

    let carol_arch = run_ssh_exec_simple(
        &mut git_carol,
        &format!("git-upload-archive '{priv_did}'"),
        false,
        Some(&arch_req),
    )
    .await;
    assert_eq!(carol_arch.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&carol_arch.stderr),
        "knot: repository not found\n"
    );
}

// ---------------------------------------------------------------------------
// 3. Pure SSH `git-lfs-transfer` v1 (upload, verify, download, ACL masking)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_lfs_transfer_v1_http_gateway() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let priv_did = h.create_repo("lfs-priv", true, "lfs-priv-1").await;
    h.add_collaborator(&priv_did, &h.bob, "lfs-collab-bob")
        .await;

    let payload = b"\x00\xffbinary-lfs-object-payload-for-prusik-ssh-transfer\n";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let missing_oid = lowercase_hex(&Sha256::digest(b"never-uploaded-lfs-object"));

    // 1. Stranger on private repo is rejected BEFORE `version=1` greeting with
    //    masked `"knot: repository not found\n"`, exit 1.
    let mut carol_sess = h.connect_authed("git", &h.carol_ssh_key).await;
    let denied = run_ssh_exec_simple(
        &mut carol_sess,
        &format!("git-lfs-transfer '{priv_did}' download"),
        false,
        None,
    )
    .await;
    assert_eq!(denied.exit_status, Some(1));
    assert!(denied.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&denied.stderr),
        "knot: repository not found\n"
    );

    // 2. Owner (`alice.example.test@`) uploads, verifies, and checks idempotent
    //    second batch (`noop`).
    let mut upload_script = Vec::new();
    // version 1
    pkt_line(&mut upload_script, "version 1");
    write_flush(&mut upload_script);
    // batch (fresh -> upload)
    pkt_line(&mut upload_script, "batch");
    pkt_line(&mut upload_script, "transfer=ssh");
    pkt_line(&mut upload_script, "hash-algo=sha256");
    write_delim(&mut upload_script);
    pkt_line(&mut upload_script, &format!("{oid} {}", payload.len()));
    write_flush(&mut upload_script);
    // bad put-object (wrong bytes -> status 400; session recovers cleanly)
    pkt_line(&mut upload_script, &format!("put-object {oid}"));
    pkt_line(&mut upload_script, &format!("size={}", payload.len()));
    write_delim(&mut upload_script);
    write_data(&mut upload_script, &vec![b'X'; payload.len()]).unwrap();
    write_flush(&mut upload_script);
    // valid put-object
    pkt_line(&mut upload_script, &format!("put-object {oid}"));
    pkt_line(&mut upload_script, &format!("size={}", payload.len()));
    write_delim(&mut upload_script);
    write_data(&mut upload_script, payload).unwrap();
    write_flush(&mut upload_script);
    // verify-object
    pkt_line(&mut upload_script, &format!("verify-object {oid}"));
    pkt_line(&mut upload_script, &format!("size={}", payload.len()));
    write_flush(&mut upload_script);
    // batch again -> noop
    pkt_line(&mut upload_script, "batch");
    pkt_line(&mut upload_script, "hash-algo=sha256");
    write_delim(&mut upload_script);
    pkt_line(&mut upload_script, &format!("{oid} {}", payload.len()));
    write_flush(&mut upload_script);
    // quit
    pkt_line(&mut upload_script, "quit");
    write_flush(&mut upload_script);

    let mut alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let up_out = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-lfs-transfer '{priv_did}' upload"),
        false,
        Some(&upload_script),
    )
    .await;
    assert_eq!(
        up_out.exit_status,
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&up_out.stderr)
    );

    let up_turns = split_pkt_turns(&up_out.stdout);
    assert_eq!(up_turns.len(), 8, "turns={up_turns:?}");
    assert_eq!(up_turns[0], vec![PktItem::Text("version=1".into())]);
    assert_eq!(up_turns[1], vec![PktItem::Text("status 200".into())]);
    assert_eq!(
        up_turns[2],
        vec![
            PktItem::Text("status 200".into()),
            PktItem::Text("hash-algo=sha256".into()),
            PktItem::Delim,
            PktItem::Text(format!("{oid} {} upload", payload.len())),
        ]
    );
    assert_eq!(up_turns[3][0], PktItem::Text("status 400".into()));
    assert_eq!(up_turns[4], vec![PktItem::Text("status 200".into())]);
    assert_eq!(up_turns[5], vec![PktItem::Text("status 200".into())]);
    assert_eq!(
        up_turns[6],
        vec![
            PktItem::Text("status 200".into()),
            PktItem::Text("hash-algo=sha256".into()),
            PktItem::Delim,
            PktItem::Text(format!("{oid} {} noop", payload.len())),
        ]
    );
    assert_eq!(up_turns[7], vec![PktItem::Text("status 200".into())]);

    // 3. Collaborator (`git@` with Bob's key) downloads object and gets 404 on
    //    missing object.
    let mut dl_script = Vec::new();
    pkt_line(&mut dl_script, "version 1");
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, "batch");
    pkt_line(&mut dl_script, "hash-algo=sha256");
    write_delim(&mut dl_script);
    pkt_line(&mut dl_script, &format!("{oid} {}", payload.len()));
    pkt_line(&mut dl_script, &format!("{missing_oid} 10"));
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, &format!("get-object {oid}"));
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, &format!("get-object {missing_oid}"));
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, "quit");
    write_flush(&mut dl_script);

    let mut bob_sess = h.connect_authed("git", &h.bob_ssh_key).await;
    let dl_out = run_ssh_exec_simple(
        &mut bob_sess,
        &format!("git-lfs-transfer '{priv_did}' download"),
        false,
        Some(&dl_script),
    )
    .await;
    assert_eq!(dl_out.exit_status, Some(0));

    let dl_turns = split_pkt_turns(&dl_out.stdout);
    assert_eq!(dl_turns.len(), 6, "turns={dl_turns:?}");
    assert_eq!(dl_turns[0], vec![PktItem::Text("version=1".into())]);
    assert_eq!(dl_turns[1], vec![PktItem::Text("status 200".into())]);
    assert_eq!(
        dl_turns[2],
        vec![
            PktItem::Text("status 200".into()),
            PktItem::Text("hash-algo=sha256".into()),
            PktItem::Delim,
            PktItem::Text(format!("{oid} {} download", payload.len())),
            PktItem::Text(format!("{missing_oid} 10 download")),
        ]
    );
    assert_eq!(dl_turns[3][0], PktItem::Text("status 200".into()));
    assert_eq!(
        dl_turns[3][1],
        PktItem::Text(format!("size={}", payload.len()))
    );
    assert_eq!(dl_turns[3][2], PktItem::Delim);
    let mut downloaded_bytes = Vec::new();
    for item in &dl_turns[3][3..] {
        match item {
            PktItem::Bin(b) => downloaded_bytes.extend_from_slice(b),
            PktItem::Text(s) => {
                downloaded_bytes.extend_from_slice(s.as_bytes());
                downloaded_bytes.push(b'\n');
            }
            PktItem::Delim => panic!("unexpected delim in get-object payload"),
        }
    }
    assert_eq!(downloaded_bytes.as_slice(), payload);
    assert_eq!(dl_turns[4][0], PktItem::Text("status 404".into()));
    assert_eq!(dl_turns[5], vec![PktItem::Text("status 200".into())]);
}

#[derive(Debug, PartialEq, Eq)]
enum PktItem {
    Text(String),
    Bin(Vec<u8>),
    Delim,
}

fn split_pkt_turns(raw: &[u8]) -> Vec<Vec<PktItem>> {
    let mut turns = Vec::new();
    let mut cur = Vec::new();
    for frame in parse_pkt_lines(raw, None) {
        match frame.unwrap().0 {
            PktLine::Flush => {
                turns.push(std::mem::take(&mut cur));
            }
            PktLine::Delim => cur.push(PktItem::Delim),
            PktLine::Data(bytes) => {
                if let Ok(text) = std::str::from_utf8(bytes)
                    && let Some(stripped) = text.strip_suffix('\n')
                {
                    cur.push(PktItem::Text(stripped.to_owned()));
                } else {
                    cur.push(PktItem::Bin(bytes.to_vec()));
                }
            }
            PktLine::ResponseEnd => panic!("unexpected response-end in git-lfs-transfer"),
        }
    }
    turns
}

// ---------------------------------------------------------------------------
// 4. Focused `InProcessSshBackend` parity smoke test (no gateway secret)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_in_process_backend_parity_smoke() {
    let h = SshE2eHarness::start(
        BackendKind::InProcess,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    assert_eq!(h.knot.service.config().ssh_gateway_secret, None);

    let pub_did = h.create_repo("inproc-pub", false, "inproc-pub-1").await;
    let priv_did = h.create_repo("inproc-priv", true, "inproc-priv-1").await;
    h.add_collaborator(&priv_did, &h.bob, "inproc-collab-bob")
        .await;

    // 1. Auth + shell greeting uses knot hostname directly.
    let mut alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let mut shell = alice_sess.channel_open_session().await.unwrap();
    shell.request_shell(true).await.unwrap();
    let shell_out = collect_channel_output(&mut shell).await;
    assert_eq!(shell_out.exit_status, Some(0));
    let greeting = String::from_utf8_lossy(&shell_out.stderr);
    assert!(
        greeting.contains("@alice.example.test") && greeting.contains("knot.e2e.test"),
        "unexpected in-process greeting: {greeting:?}"
    );

    // 2. Push over InProcessSshBackend.
    let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
    let push_body = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c2,
        "refs/heads/main",
        "report-status",
        &pack,
    );
    let push_res = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-receive-pack '{pub_did}'"),
        false,
        Some(&push_body),
    )
    .await;
    assert_eq!(push_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&push_res.stdout).contains("ok refs/heads/main"));

    // 3. Protocol v2 fetch as anonymous `git@`.
    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon.channel_open_session().await.unwrap();
        ch.set_env(true, "GIT_PROTOCOL", "version=2").await.unwrap();
        ch.exec(true, format!("git-upload-pack '{pub_did}'"))
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);

        let mut fetch_cmd = Vec::new();
        pkt_line(&mut fetch_cmd, "command=fetch");
        write_delim(&mut fetch_cmd);
        pkt_line(&mut fetch_cmd, &format!("want {c2}"));
        pkt_line(&mut fetch_cmd, "done");
        write_flush(&mut fetch_cmd);
        ch.data(fetch_cmd.as_slice()).await.unwrap();

        let fetch_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(out[fetch_start..].windows(4).any(|w| w == b"PACK"));
        ch.eof().await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status.or(status), Some(0));
    }

    // 4. LFS upload (owner) + download (collaborator) on private repo.
    let payload = b"in-process-lfs-payload\n";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let mut up_script = Vec::new();
    pkt_line(&mut up_script, "version 1");
    write_flush(&mut up_script);
    pkt_line(&mut up_script, &format!("put-object {oid}"));
    pkt_line(&mut up_script, &format!("size={}", payload.len()));
    write_delim(&mut up_script);
    write_data(&mut up_script, payload).unwrap();
    write_flush(&mut up_script);
    pkt_line(&mut up_script, "quit");
    write_flush(&mut up_script);
    let up_out = run_ssh_exec_simple(
        &mut alice_sess,
        &format!("git-lfs-transfer '{priv_did}' upload"),
        false,
        Some(&up_script),
    )
    .await;
    assert_eq!(up_out.exit_status, Some(0));
    let up_turns = split_pkt_turns(&up_out.stdout);
    assert_eq!(up_turns[2], vec![PktItem::Text("status 200".into())]);

    let mut bob_sess = h.connect_authed("git", &h.bob_ssh_key).await;
    let mut dl_script = Vec::new();
    pkt_line(&mut dl_script, "version 1");
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, &format!("get-object {oid}"));
    write_flush(&mut dl_script);
    pkt_line(&mut dl_script, "quit");
    write_flush(&mut dl_script);
    let dl_out = run_ssh_exec_simple(
        &mut bob_sess,
        &format!("git-lfs-transfer '{priv_did}' download"),
        false,
        Some(&dl_script),
    )
    .await;
    assert_eq!(dl_out.exit_status, Some(0));
    let dl_turns = split_pkt_turns(&dl_out.stdout);
    assert_eq!(dl_turns[2][0], PktItem::Text("status 200".into()));
    assert_eq!(
        dl_turns[2][1],
        PktItem::Text(format!("size={}", payload.len()))
    );
}

// ---------------------------------------------------------------------------
// 5. PROXY protocol v1 trust enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_proxy_protocol_v1_accepted_only_from_trusted_peers_and_rejects_malformed() {
    // Trusted proxy (127.0.0.1/32): valid PROXY v1 header succeeds; malformed
    // header drops the connection immediately.
    let trusted = SshE2eHarness::start(
        BackendKind::InProcess,
        TrustedProxies::parse_entries(["127.0.0.1/32"]).unwrap(),
        ObjectFormat::Sha1,
    )
    .await;

    let mut tcp = TcpStream::connect(trusted.ssh_addr).await.unwrap();
    tcp.write_all(b"PROXY TCP4 198.51.100.77 203.0.113.1 45678 22\r\n")
        .await
        .unwrap();
    let mut sess =
        client::connect_stream(Arc::new(client::Config::default()), tcp, TestClientHandler)
            .await
            .unwrap();
    let auth = sess
        .authenticate_publickey(
            "alice.example.test",
            PrivateKeyWithHashAlg::new(Arc::new(trusted.alice_ssh_key.clone()), None),
        )
        .await
        .unwrap();
    assert_eq!(auth, AuthResult::Success);

    // Malformed PROXY header from trusted proxy -> connection dropped before
    // any SSH banner is sent.
    let mut bad_tcp = TcpStream::connect(trusted.ssh_addr).await.unwrap();
    bad_tcp
        .write_all(b"PROXY TCP4 not-an-ip 203.0.113.1 45678 22\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), bad_tcp.read(&mut buf))
        .await
        .expect("server must drop malformed PROXY v1 connection promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "expected EOF on malformed PROXY v1 header");

    // Untrusted proxy (empty allowlist): sending a PROXY header must NEVER be
    // parsed as PROXY protocol; SSH handshake fails cleanly.
    let untrusted = SshE2eHarness::start(
        BackendKind::InProcess,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let mut spoof_tcp = TcpStream::connect(untrusted.ssh_addr).await.unwrap();
    spoof_tcp
        .write_all(b"PROXY TCP4 198.51.100.77 203.0.113.1 45678 22\r\n")
        .await
        .unwrap();
    let spoof_res = tokio::time::timeout(
        Duration::from_secs(2),
        client::connect_stream(
            Arc::new(client::Config::default()),
            spoof_tcp,
            TestClientHandler,
        ),
    )
    .await;
    assert!(
        !matches!(spoof_res, Ok(Ok(_))),
        "untrusted peer must not be allowed to inject PROXY v1 header"
    );
}

// ---------------------------------------------------------------------------
// 5. Topology B HTTP/1.1 + HTTP/2 + `subscribeRepos` WebSocket reverse proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn topology_b_http_and_websocket_reverse_proxy_forwards_knot_and_firehose() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_shutdown = CancellationToken::new();
    let proxy_shutdown_task = proxy_shutdown.clone();
    let upstream_url = Url::parse(&h.http_base).unwrap();
    let proxy_task = tokio::spawn(async move {
        serve_http_proxy(proxy_listener, upstream_url, proxy_shutdown_task)
            .await
            .unwrap();
    });

    // Seed a Firehose frame on the upstream knot so cursor=0 replays it through
    // the WebSocket proxy.
    let repo_did = RepoDid::new("did:plc:proxywsrepo1234567890").unwrap();
    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
    let f1 = identity_frame(0, repo_did.as_str(), "2026-01-01T00:00:01Z").unwrap();
    assert_eq!(
        h.knot
            .firehose
            .deliver_public_frame(&repo_did, &rev1, Bytes::from(f1))
            .await
            .unwrap(),
        1
    );

    // 1. HTTP/1.1 and cleartext HTTP/2 (h2c) proxying
    let http1 = reqwest::Client::builder().http1_only().build().unwrap();
    let h2c = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    for (client, expected_ver) in [(&http1, Version::HTTP_11), (&h2c, Version::HTTP_2)] {
        let resp = client
            .get(format!(
                "http://{proxy_addr}/xrpc/org.tangled.knot.describeKnot"
            ))
            .header(header::HOST, "knot.so1ve.dev")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), expected_ver);
        let desc: Value = resp.json().await.unwrap();
        assert_eq!(desc["did"], "did:web:knot.e2e.test");
    }

    // 2. Pre-upgrade HTTP error on `subscribeRepos?cursor=-5` propagates
    //    verbatim without upgrading.
    let bad_cursor = http1
        .get(format!(
            "http://{proxy_addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=-5"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);
    let err_json: Value = bad_cursor.json().await.unwrap();
    assert_eq!(err_json["error"], "InvalidRequest");

    // 3. WebSocket upgrade through reverse proxy replays seq=1, forwards live
    //    seq=2, and passes text `ping` -> `pong`.
    let ws_url = format!("ws://{proxy_addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0");
    let (mut ws, resp) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let Some(Ok(WsMsg::Binary(replay_bytes))) = ws.next().await else {
        panic!("expected binary replay frame through WebSocket reverse proxy");
    };
    let decoded1 = decode_frame(&replay_bytes).unwrap();
    let Ipld::Map(map1) = decoded1.body else {
        panic!("expected CBOR map");
    };
    assert_eq!(map1.get("seq"), Some(&Ipld::Integer(1)));

    let f2 = identity_frame(0, repo_did.as_str(), "2026-01-01T00:00:02Z").unwrap();
    assert_eq!(
        h.knot
            .firehose
            .deliver_public_frame(&repo_did, &rev2, Bytes::from(f2))
            .await
            .unwrap(),
        2
    );
    let Some(Ok(WsMsg::Binary(live_bytes))) = ws.next().await else {
        panic!("expected live binary frame through WebSocket reverse proxy");
    };
    let decoded2 = decode_frame(&live_bytes).unwrap();
    let Ipld::Map(map2) = decoded2.body else {
        panic!("expected CBOR map");
    };
    assert_eq!(map2.get("seq"), Some(&Ipld::Integer(2)));

    ws.send(WsMsg::Text("ping".into())).await.unwrap();
    let Some(Ok(WsMsg::Text(pong))) = ws.next().await else {
        panic!("expected text pong through WebSocket reverse proxy");
    };
    assert_eq!(pong.as_str(), "pong");

    // 4. Graceful shutdown closes active WebSocket cleanly and stops proxy.
    proxy_shutdown.cancel();
    let close = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("WebSocket did not receive close frame on proxy shutdown");
    assert!(matches!(close, Some(Ok(WsMsg::Close(_))) | None));
    drop(ws);

    tokio::time::timeout(Duration::from_secs(2), proxy_task)
        .await
        .expect("HTTP reverse proxy did not exit cleanly on shutdown")
        .unwrap();
}

// ---------------------------------------------------------------------------
// 6. Real `git` CLI + `ssh` CLI over loopback against HttpGateway
// ---------------------------------------------------------------------------

fn ssh_binary_available() -> bool {
    Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|out| out.status.success())
}

fn write_temp_private_key(dir: &TempDir, name: &str, key: &PrivateKey) -> std::path::PathBuf {
    let path = dir.path().join(name);
    let pem = key.to_openssh(LineEnding::LF).unwrap();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).unwrap();
    file.write_all(pem.as_bytes()).unwrap();
    path
}

async fn git_cmd(cwd: &std::path::Path, ssh_cmd: &str, args: &[&str]) -> std::process::Output {
    let cwd = cwd.to_path_buf();
    let ssh_cmd = ssh_cmd.to_owned();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new("git")
            .current_dir(&cwd)
            .env("GIT_SSH_COMMAND", &ssh_cmd)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn real_git_and_openssh_cli_end_to_end_http_gateway() {
    if !ssh_binary_available() {
        return;
    }

    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let _repo_did = h.create_repo("cli-repo", false, "cli-repo-1").await;

    let work = TempDir::new().unwrap();
    let alice_key_path = write_temp_private_key(&work, "alice_ed25519", &h.alice_ssh_key);
    let anon_key_path = write_temp_private_key(&work, "anon_ed25519", &h.unregistered_key);

    let alice_ssh = format!(
        "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
        alice_key_path.display(),
        h.ssh_addr.port()
    );
    let anon_ssh = format!(
        "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
        anon_key_path.display(),
        h.ssh_addr.port()
    );

    let src_dir = work.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Alice"],
        &["config", "user.email", "alice@example.test"],
    ] {
        let out = git_cmd(&src_dir, &alice_ssh, args).await;
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    std::fs::write(src_dir.join("README.md"), "hello from real git over ssh\n").unwrap();
    assert!(
        git_cmd(&src_dir, &alice_ssh, &["add", "."])
            .await
            .status
            .success()
    );
    assert!(
        git_cmd(&src_dir, &alice_ssh, &["commit", "-m", "initial commit"])
            .await
            .status
            .success()
    );

    let push_url = format!(
        "ssh://alice.example.test@127.0.0.1:{}/alice.example.test/cli-repo.git",
        h.ssh_addr.port()
    );
    let clone_url = format!(
        "ssh://git@127.0.0.1:{}/alice.example.test/cli-repo.git",
        h.ssh_addr.port()
    );

    // 1. Real `git push` over OpenSSH (using <handle>@ + <handle>/<name>.git)
    let push = git_cmd(&src_dir, &alice_ssh, &["push", &push_url, "main"]).await;
    assert!(
        push.status.success(),
        "git push failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );

    // 2. Real `git clone` (protocol v2) as `git@` with unregistered key
    let clone_v2 = work.path().join("clone-v2");
    let clone_v2_out = git_cmd(
        work.path(),
        &anon_ssh,
        &[
            "-c",
            "protocol.version=2",
            "clone",
            &clone_url,
            clone_v2.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        clone_v2_out.status.success(),
        "git clone v2 failed: {}",
        String::from_utf8_lossy(&clone_v2_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_v2.join("README.md")).unwrap(),
        "hello from real git over ssh\n"
    );

    // 3. Real `git clone` (protocol v0/v1) as `git@`
    let clone_v0 = work.path().join("clone-v0");
    let clone_v0_out = git_cmd(
        work.path(),
        &anon_ssh,
        &[
            "-c",
            "protocol.version=0",
            "clone",
            &clone_url,
            clone_v0.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        clone_v0_out.status.success(),
        "git clone v0 failed: {}",
        String::from_utf8_lossy(&clone_v0_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_v0.join("README.md")).unwrap(),
        "hello from real git over ssh\n"
    );

    // 4. Push 2nd commit + temporary branch, then test incremental stateful v0
    //    `git fetch`, v2 `git fetch`, and pure remote branch delete!
    std::fs::write(src_dir.join("second.txt"), "second commit over ssh\n").unwrap();
    assert!(
        git_cmd(&src_dir, &alice_ssh, &["add", "."])
            .await
            .status
            .success()
    );
    assert!(
        git_cmd(&src_dir, &alice_ssh, &["commit", "-m", "second commit"])
            .await
            .status
            .success()
    );
    let push2 = git_cmd(
        &src_dir,
        &alice_ssh,
        &["push", &push_url, "main", "HEAD:refs/heads/feature"],
    )
    .await;
    assert!(
        push2.status.success(),
        "git push2 failed: {}",
        String::from_utf8_lossy(&push2.stderr)
    );

    let fetch_v0 = git_cmd(&clone_v0, &anon_ssh, &["-c", "protocol.version=0", "pull"]).await;
    assert!(
        fetch_v0.status.success(),
        "git pull v0 failed: {}",
        String::from_utf8_lossy(&fetch_v0.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_v0.join("second.txt")).unwrap(),
        "second commit over ssh\n"
    );

    let fetch_v2 = git_cmd(&clone_v2, &anon_ssh, &["-c", "protocol.version=2", "pull"]).await;
    assert!(
        fetch_v2.status.success(),
        "git pull v2 failed: {}",
        String::from_utf8_lossy(&fetch_v2.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_v2.join("second.txt")).unwrap(),
        "second commit over ssh\n"
    );

    let del_branch = git_cmd(
        &src_dir,
        &alice_ssh,
        &["push", &push_url, ":refs/heads/feature"],
    )
    .await;
    assert!(
        del_branch.status.success(),
        "git branch delete failed: {}",
        String::from_utf8_lossy(&del_branch.stderr)
    );

    // 5. Real `git archive --remote=ssh://...`
    let archive = git_cmd(
        work.path(),
        &anon_ssh,
        &[
            "archive",
            &format!("--remote={clone_url}"),
            "--format=tar",
            "HEAD",
        ],
    )
    .await;
    assert!(
        archive.status.success(),
        "git archive failed: {}",
        String::from_utf8_lossy(&archive.stderr)
    );
    assert!(
        archive.stdout.windows(9).any(|w| w == b"README.md"),
        "archive tar missing README.md"
    );
}

// ---------------------------------------------------------------------------
// 7. SHA-256 repository push + protocol v2 fetch over SSH
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_sha256_repository_push_and_v2_fetch_end_to_end() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha256,
    )
    .await;
    let repo_did = h
        .create_repo("sha256-repo", false, "sha256-repo-create")
        .await;

    // 1. Push SHA-256 two-commit pack without closing stdin first (tests
    //    32-byte SHA-256 pack trailer framing end-to-end).
    let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha256);
    let push_body = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha256),
        c2,
        "refs/heads/main",
        "report-status object-format=sha256",
        &pack,
    );

    let sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    {
        let mut ch = sess.channel_open_session().await.unwrap();
        ch.exec(true, format!("git-receive-pack '{repo_did}'"))
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("object-format=sha256"));
        ch.data(push_body.as_slice()).await.unwrap();

        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status, Some(0));
        assert!(String::from_utf8_lossy(&rest.stdout).contains("ok refs/heads/main"));
    }

    // 2. Protocol v2 `ls-refs` + `fetch` over SSH returns SHA-256 ref & PACK.
    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon.channel_open_session().await.unwrap();
        ch.set_env(true, "GIT_PROTOCOL", "version=2").await.unwrap();
        ch.exec(true, format!("git-upload-pack '{repo_did}'"))
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        let caps = String::from_utf8_lossy(&out);
        assert!(caps.contains("version 2") && caps.contains("object-format=sha256"));

        let mut ls_refs = Vec::new();
        pkt_line(&mut ls_refs, "command=ls-refs");
        pkt_line(&mut ls_refs, "object-format=sha256");
        write_delim(&mut ls_refs);
        pkt_line(&mut ls_refs, "symrefs");
        write_flush(&mut ls_refs);
        ch.data(ls_refs.as_slice()).await.unwrap();

        let ls_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        let ls_resp = String::from_utf8_lossy(&out[ls_start..]);
        assert!(
            ls_resp.contains(&format!("{c2} refs/heads/main")),
            "ls_resp={ls_resp:?}"
        );

        let mut fetch_cmd = Vec::new();
        pkt_line(&mut fetch_cmd, "command=fetch");
        pkt_line(&mut fetch_cmd, "object-format=sha256");
        write_delim(&mut fetch_cmd);
        pkt_line(&mut fetch_cmd, &format!("want {c2}"));
        pkt_line(&mut fetch_cmd, "done");
        write_flush(&mut fetch_cmd);
        ch.data(fetch_cmd.as_slice()).await.unwrap();

        let fetch_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(
            out[fetch_start..].windows(4).any(|w| w == b"PACK"),
            "SHA-256 v2 fetch response missing PACK header"
        );

        ch.eof().await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status.or(status), Some(0));
    }
}
