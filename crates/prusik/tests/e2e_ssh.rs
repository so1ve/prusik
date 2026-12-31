#![forbid(unsafe_code)]
//! Comprehensive end-to-end SSH integration tests:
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
//! - Real `git` + `ssh` CLI end-to-end clone/fetch/push/delete/archive

mod common;

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{LiveKnot, sign_jwt};
use http::{StatusCode, header};
use prusik::{NativeKnot, SystemClock};
use prusik_atproto::K256Signer;
use prusik_git::{
    FLUSH_PKT, PktLine, parse_pkt_lines, write_data, write_delim, write_flush,
    write_line_truncated, write_str,
};
use prusik_ports::HttpClient;
use prusik_ssh::{
    HostKeySource, HttpSshBackend, InProcessSshBackend, SshBackend, SshServerConfig,
    TrustedProxies, load_or_generate_host_key, serve as serve_ssh, write_secret_file,
};
use prusik_testutil::git_fixtures::{build_receive_pack_body, build_two_commit_pack};
use prusik_testutil::{MockHttpClient, ok_json_response};
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, Oid, lowercase_hex};
use russh::ChannelMsg;
use russh::client::{self, AuthResult};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

fn register_user(
    mock_http: &MockHttpClient,
    did: &str,
    handle: &str,
    seed: u8,
) -> (AccountDid, K256Signer, PrivateKey) {
    let account = AccountDid::new(did).unwrap();
    let signer = K256Signer::from_slice(&[seed; 32]).unwrap();
    let ssh_key = ephemeral_ssh_key();
    mock_http.register_did_actor(
        account.as_str(),
        handle,
        &signer.multikey(),
        Some("https://pds.example.test"),
        None,
    );
    (account, signer, ssh_key)
}

fn shell_quote_single(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

struct ExecOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
}

struct SshSession(client::Handle<TestClientHandler>);

impl SshSession {
    async fn exec(&self, command: &str, git_v2: bool, stdin_payload: Option<&[u8]>) -> ExecOutcome {
        let mut channel = self.open_exec(command, git_v2.then_some("version=2")).await;
        if let Some(bytes) = stdin_payload {
            if !bytes.is_empty() {
                channel.data(bytes).await.unwrap();
            }
            channel.eof().await.unwrap();
        }
        collect_channel_output(&mut channel).await
    }

    async fn open_exec(
        &self,
        command: &str,
        git_protocol: Option<&str>,
    ) -> russh::Channel<client::Msg> {
        let channel = self.0.channel_open_session().await.unwrap();
        if let Some(proto) = git_protocol {
            channel.set_env(true, "GIT_PROTOCOL", proto).await.unwrap();
        }
        channel.exec(true, command).await.unwrap();
        channel
    }

    async fn shell(&self, with_pty: bool) -> ExecOutcome {
        let mut channel = self.0.channel_open_session().await.unwrap();
        if with_pty {
            channel
                .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
                .await
                .unwrap();
        }
        channel.request_shell(true).await.unwrap();
        collect_channel_output(&mut channel).await
    }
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
        let mock_http = Arc::new(MockHttpClient::new());
        let (alice, alice_signer, alice_ssh_key) = register_user(
            &mock_http,
            "did:plc:alicesshe2e1234567890ab",
            "alice.example.test",
            0x11,
        );
        let alice_sign_only_key = ephemeral_ssh_key();
        let (bob, _bob_signer, bob_ssh_key) = register_user(
            &mock_http,
            "did:plc:bobsshe2e1234567890abcd",
            "bob.example.test",
            0x22,
        );
        let (carol, _carol_signer, carol_ssh_key) = register_user(
            &mock_http,
            "did:plc:carolsshe2e1234567890ab",
            "carol.example.test",
            0x33,
        );

        let indexer = AccountDid::new("did:web:indexer.example.test").unwrap();
        let indexer_signer = K256Signer::from_slice(&[0x44u8; 32]).unwrap();
        let indexer_ssh_key = ephemeral_ssh_key();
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

        let unregistered_key = ephemeral_ssh_key();
        let knot_signer = K256Signer::from_slice(&[0x77u8; 32]).unwrap();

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
            // the DNS handle resolution path end-to-end.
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
                // gateway secret.
                if kind == BackendKind::HttpGateway {
                    config.ssh_gateway_secret = Some(TEST_GATEWAY_SECRET.to_owned());
                }
            },
            Some(64 * 1024 * 1024),
        )
        .await;
        let http_base = live.base_url.as_str().trim_end_matches('/').to_owned();
        let knot = Arc::clone(&live.knot);
        let http_client = live.http.clone();

        let ssh_backend: SshBackend = match kind {
            BackendKind::InProcess => SshBackend::from(
                InProcessSshBackend::new(Arc::clone(&knot.service), 64 * 1024 * 1024).unwrap(),
            ),
            BackendKind::HttpGateway => SshBackend::from(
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

    async fn connect_authed(&self, user: &str, key: &PrivateKey) -> SshSession {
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
        SshSession(handle)
    }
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

// 1. Auth, shell greeting, unknown command, and indexer checks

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
    let mut alice_handle = h.connect_raw().await;
    for rejected_key in [&h.bob_ssh_key, &h.alice_sign_only_key] {
        let res = alice_handle
            .authenticate_publickey(
                "alice.example.test",
                PrivateKeyWithHashAlg::new(Arc::new(rejected_key.clone()), None),
            )
            .await
            .unwrap();
        assert!(matches!(res, AuthResult::Failure { .. }));
    }
    let ok = alice_handle
        .authenticate_publickey(
            "alice.example.test",
            PrivateKeyWithHashAlg::new(Arc::new(h.alice_ssh_key.clone()), None),
        )
        .await
        .unwrap();
    assert_eq!(ok, AuthResult::Success);
    let alice_sess = SshSession(alice_handle);

    // 3. PTY + shell request prints greeting with handle & upstream host and
    //    exits 0.
    let shell_out = alice_sess.shell(true).await;
    assert_eq!(shell_out.exit_status, Some(0));
    let greeting = String::from_utf8_lossy(&shell_out.stderr);
    assert!(
        greeting.contains("@alice.example.test") && greeting.contains("127.0.0.1"),
        "unexpected greeting: {greeting:?}"
    );

    // 4. Unknown commands return `"knot: unsupported command\n"`, exit 1; bare
    //    RepoDid with `.git` suffix must NOT strip `.git`.
    for bad_cmd in [
        "sh -c id",
        &format!("git-lfs-authenticate '{pub_did}' download"),
    ] {
        let res = alice_sess.exec(bad_cmd, false, None).await;
        assert_eq!(res.exit_status, Some(1), "cmd={bad_cmd}");
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "knot: unsupported command\n",
            "cmd={bad_cmd}"
        );
    }
    let dot_git_did = alice_sess
        .exec(&format!("git-upload-pack '{pub_did}.git'"), false, None)
        .await;
    assert_eq!(dot_git_did.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&dot_git_did.stderr),
        "knot: repository not found\n"
    );

    // 5. `git@` shell greeting works and exits 0.
    let git_sess = h.connect_authed("git", &h.unregistered_key).await;
    let git_out = git_sess.shell(false).await;
    assert_eq!(git_out.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&git_out.stderr).contains("127.0.0.1"));

    // 6. Indexer DID (`indexer_endpoint.is_some()`): reads public repo as
    //    anonymous, denied private repo (masked) and denied push.
    let idx_sess = h
        .connect_authed(h.indexer.as_str(), &h.indexer_ssh_key)
        .await;
    let idx_pub_read = idx_sess
        .exec(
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

    for (cmd, expected_err) in [
        (
            format!("git-upload-pack '{priv_did}'"),
            "knot: repository not found\n",
        ),
        (
            format!("git-receive-pack '{pub_did}'"),
            "knot: not authorized to push to this repository\n",
        ),
        (
            format!("git-receive-pack '{priv_did}'"),
            "knot: repository not found\n",
        ),
    ] {
        let res = idx_sess.exec(&cmd, false, None).await;
        assert_eq!(res.exit_status, Some(1), "cmd={cmd}");
        assert_eq!(String::from_utf8_lossy(&res.stderr), expected_err);
    }
}

// 2. Git wire transfer matrix — HttpGateway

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

    // 1. Push without closing SSH stdin first (verifies streaming
    //    `PackStreamFramer` does not deadlock waiting for SSH EOF).
    let alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    {
        let mut ch = alice_sess
            .open_exec("git-receive-pack '/alice.example.test/wire-pub.git'", None)
            .await;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("report-status"));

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
    let noop_push = alice_sess
        .exec(
            &format!("git-receive-pack '{pub_did}'"),
            false,
            Some(FLUSH_PKT),
        )
        .await;
    assert_eq!(noop_push.exit_status, Some(0));

    // 3. Create temp branch then perform a pure delete push (no packfile, no
    //    stdin EOF before report-status).
    let create_tmp = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c1,
        "refs/heads/tmp",
        "report-status",
        &pack,
    );
    let create_res = alice_sess
        .exec(
            &format!("git-receive-pack '{pub_did}'"),
            false,
            Some(&create_tmp),
        )
        .await;
    assert_eq!(create_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&create_res.stdout).contains("ok refs/heads/tmp"));

    {
        let mut ch = alice_sess
            .open_exec(&format!("git-receive-pack '{pub_did}'"), None)
            .await;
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

    // 4. `git@` with Bob's collaborator key pushes to private repo via legacy
    //    `sh.tangled.publicKey`.
    let git_bob = h.connect_authed("git", &h.bob_ssh_key).await;
    let bob_push = git_bob
        .exec(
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

    // 5. `git@` with Carol's key (stranger): private repo masked as missing;
    //    public push explicitly denied.
    let git_carol = h.connect_authed("git", &h.carol_ssh_key).await;
    for cmd in [
        format!("git-receive-pack '{priv_did}'"),
        format!("git-upload-pack '{priv_did}'"),
        "git-upload-pack 'did:plc:doesnotexist00000000000'".to_owned(),
    ] {
        let res = git_carol.exec(&cmd, true, None).await;
        assert_eq!(res.exit_status, Some(1), "cmd={cmd}");
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "knot: repository not found\n",
            "cmd={cmd}"
        );
    }
    let carol_pub_push = git_carol
        .exec(&format!("git-receive-pack '{pub_did}'"), false, None)
        .await;
    assert_eq!(carol_pub_push.exit_status, Some(1));
    assert_eq!(
        String::from_utf8_lossy(&carol_pub_push.stderr),
        "knot: not authorized to push to this repository\n"
    );

    // 6. `git-upload-pack` protocol v2 (`ls-refs` + `fetch`) as anonymous
    //    `git@`.
    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon
            .open_exec(
                &format!("git-upload-pack '{pub_did}'"),
                Some("foo=1:version=2:bar=3"),
            )
            .await;

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains("version 2"));

        let mut ls_refs = Vec::new();
        write_line_truncated(&mut ls_refs, "command=ls-refs");
        write_delim(&mut ls_refs);
        write_line_truncated(&mut ls_refs, "symrefs");
        write_line_truncated(&mut ls_refs, "peel");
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
        write_line_truncated(&mut fetch_cmd, "command=fetch");
        write_delim(&mut fetch_cmd);
        write_line_truncated(&mut fetch_cmd, &format!("want {c2}"));
        write_line_truncated(&mut fetch_cmd, "done");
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

    // 7. `git-upload-pack` protocol v0/v1 stateful multi-round negotiation.
    {
        let mut ch = git_anon
            .open_exec(&format!("git-upload-pack '{pub_did}'"), None)
            .await;

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(String::from_utf8_lossy(&out).contains(&format!("{c2} HEAD")));

        let mut r1 = Vec::new();
        write_line_truncated(
            &mut r1,
            &format!("want {c2} multi_ack_detailed side-band-64k"),
        );
        write_flush(&mut r1);
        write_line_truncated(&mut r1, "have aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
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
        let mut ch = git_bob
            .open_exec(&format!("git-upload-pack '{priv_did}'"), Some("version=2"))
            .await;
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
    write_line_truncated(&mut arch_req, "argument --format=tar");
    write_line_truncated(&mut arch_req, "argument refs/heads/main");
    write_flush(&mut arch_req);

    let arch_out = git_anon
        .exec(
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

    let carol_arch = git_carol
        .exec(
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

// 3. Pure SSH `git-lfs-transfer` v1 (upload, verify, download, ACL masking)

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

    let carol_sess = h.connect_authed("git", &h.carol_ssh_key).await;
    let denied = carol_sess
        .exec(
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

    let mut upload_script = Vec::new();
    write_line_truncated(&mut upload_script, "version 1");
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, "batch");
    write_line_truncated(&mut upload_script, "transfer=ssh");
    write_line_truncated(&mut upload_script, "hash-algo=sha256");
    write_delim(&mut upload_script);
    write_line_truncated(&mut upload_script, &format!("{oid} {}", payload.len()));
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, &format!("put-object {oid}"));
    write_line_truncated(&mut upload_script, &format!("size={}", payload.len()));
    write_delim(&mut upload_script);
    write_data(&mut upload_script, &vec![b'X'; payload.len()]).unwrap();
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, &format!("put-object {oid}"));
    write_line_truncated(&mut upload_script, &format!("size={}", payload.len()));
    write_delim(&mut upload_script);
    write_data(&mut upload_script, payload).unwrap();
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, &format!("verify-object {oid}"));
    write_line_truncated(&mut upload_script, &format!("size={}", payload.len()));
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, "batch");
    write_line_truncated(&mut upload_script, "hash-algo=sha256");
    write_delim(&mut upload_script);
    write_line_truncated(&mut upload_script, &format!("{oid} {}", payload.len()));
    write_flush(&mut upload_script);
    write_line_truncated(&mut upload_script, "quit");
    write_flush(&mut upload_script);

    let alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let up_out = alice_sess
        .exec(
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

    let mut dl_script = Vec::new();
    write_line_truncated(&mut dl_script, "version 1");
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, "batch");
    write_line_truncated(&mut dl_script, "hash-algo=sha256");
    write_delim(&mut dl_script);
    write_line_truncated(&mut dl_script, &format!("{oid} {}", payload.len()));
    write_line_truncated(&mut dl_script, &format!("{missing_oid} 10"));
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, &format!("get-object {oid}"));
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, &format!("get-object {missing_oid}"));
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, "quit");
    write_flush(&mut dl_script);

    let bob_sess = h.connect_authed("git", &h.bob_ssh_key).await;
    let dl_out = bob_sess
        .exec(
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

// 4. Focused `InProcessSshBackend` parity smoke test (no gateway secret)

#[tokio::test]
async fn ssh_in_process_backend_parity_smoke() {
    let h = SshE2eHarness::start(
        BackendKind::InProcess,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    assert_eq!(h.knot.service.config.ssh_gateway_secret, None);

    let pub_did = h.create_repo("inproc-pub", false, "inproc-pub-1").await;
    let priv_did = h.create_repo("inproc-priv", true, "inproc-priv-1").await;
    h.add_collaborator(&priv_did, &h.bob, "inproc-collab-bob")
        .await;

    let alice_sess = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let shell_out = alice_sess.shell(false).await;
    assert_eq!(shell_out.exit_status, Some(0));
    let greeting = String::from_utf8_lossy(&shell_out.stderr);
    assert!(
        greeting.contains("@alice.example.test") && greeting.contains("knot.e2e.test"),
        "unexpected in-process greeting: {greeting:?}"
    );

    let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
    let push_body = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c2,
        "refs/heads/main",
        "report-status",
        &pack,
    );
    let push_res = alice_sess
        .exec(
            &format!("git-receive-pack '{pub_did}'"),
            false,
            Some(&push_body),
        )
        .await;
    assert_eq!(push_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&push_res.stdout).contains("ok refs/heads/main"));

    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon
            .open_exec(&format!("git-upload-pack '{pub_did}'"), Some("version=2"))
            .await;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);

        let mut fetch_cmd = Vec::new();
        write_line_truncated(&mut fetch_cmd, "command=fetch");
        write_delim(&mut fetch_cmd);
        write_line_truncated(&mut fetch_cmd, &format!("want {c2}"));
        write_line_truncated(&mut fetch_cmd, "done");
        write_flush(&mut fetch_cmd);
        ch.data(fetch_cmd.as_slice()).await.unwrap();

        let fetch_start = out.len();
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        assert!(out[fetch_start..].windows(4).any(|w| w == b"PACK"));
        ch.eof().await.unwrap();
        let rest = collect_channel_output(&mut ch).await;
        assert_eq!(rest.exit_status.or(status), Some(0));
    }

    let payload = b"in-process-lfs-payload\n";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let mut up_script = Vec::new();
    write_line_truncated(&mut up_script, "version 1");
    write_flush(&mut up_script);
    write_line_truncated(&mut up_script, &format!("put-object {oid}"));
    write_line_truncated(&mut up_script, &format!("size={}", payload.len()));
    write_delim(&mut up_script);
    write_data(&mut up_script, payload).unwrap();
    write_flush(&mut up_script);
    write_line_truncated(&mut up_script, "quit");
    write_flush(&mut up_script);
    let up_out = alice_sess
        .exec(
            &format!("git-lfs-transfer '{priv_did}' upload"),
            false,
            Some(&up_script),
        )
        .await;
    assert_eq!(up_out.exit_status, Some(0));
    let up_turns = split_pkt_turns(&up_out.stdout);
    assert_eq!(up_turns[2], vec![PktItem::Text("status 200".into())]);

    let bob_sess = h.connect_authed("git", &h.bob_ssh_key).await;
    let mut dl_script = Vec::new();
    write_line_truncated(&mut dl_script, "version 1");
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, &format!("get-object {oid}"));
    write_flush(&mut dl_script);
    write_line_truncated(&mut dl_script, "quit");
    write_flush(&mut dl_script);
    let dl_out = bob_sess
        .exec(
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

// 5. PROXY protocol v1 trust enforcement

#[tokio::test]
async fn ssh_proxy_protocol_v1_accepted_only_from_trusted_peers_and_rejects_malformed() {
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

// 6. Real `git` CLI + `ssh` CLI over loopback against HttpGateway

fn ssh_binary_available() -> bool {
    Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|out| out.status.success())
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
    let alice_key_path = work.path().join("alice_ed25519");
    let anon_key_path = work.path().join("anon_ed25519");
    write_secret_file(
        &alice_key_path,
        h.alice_ssh_key
            .to_openssh(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    write_secret_file(
        &anon_key_path,
        h.unregistered_key
            .to_openssh(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    let alice_ssh = format!(
        "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
        shell_quote_single(&alice_key_path.display().to_string()),
        h.ssh_addr.port()
    );
    let anon_ssh = format!(
        "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
        shell_quote_single(&anon_key_path.display().to_string()),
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

    let push = git_cmd(&src_dir, &alice_ssh, &["push", &push_url, "main"]).await;
    assert!(
        push.status.success(),
        "git push failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );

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

    for (dir, proto) in [(&clone_v0, "0"), (&clone_v2, "2")] {
        let pull = git_cmd(
            dir,
            &anon_ssh,
            &["-c", &format!("protocol.version={proto}"), "pull"],
        )
        .await;
        assert!(
            pull.status.success(),
            "git pull v{proto} failed: {}",
            String::from_utf8_lossy(&pull.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("second.txt")).unwrap(),
            "second commit over ssh\n"
        );
    }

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

// 7. SHA-256 repository push + protocol v2 fetch over SSH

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
        let mut ch = sess
            .open_exec(&format!("git-receive-pack '{repo_did}'"), None)
            .await;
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

    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    {
        let mut ch = git_anon
            .open_exec(&format!("git-upload-pack '{repo_did}'"), Some("version=2"))
            .await;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut status = None;
        assert!(read_until_flush(&mut ch, &mut out, &mut err, &mut status).await);
        let caps = String::from_utf8_lossy(&out);
        assert!(caps.contains("version 2") && caps.contains("object-format=sha256"));

        let mut ls_refs = Vec::new();
        write_line_truncated(&mut ls_refs, "command=ls-refs");
        write_line_truncated(&mut ls_refs, "object-format=sha256");
        write_delim(&mut ls_refs);
        write_line_truncated(&mut ls_refs, "symrefs");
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
        write_line_truncated(&mut fetch_cmd, "command=fetch");
        write_line_truncated(&mut fetch_cmd, "object-format=sha256");
        write_delim(&mut fetch_cmd);
        write_line_truncated(&mut fetch_cmd, &format!("want {c2}"));
        write_line_truncated(&mut fetch_cmd, "done");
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
