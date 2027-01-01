#![forbid(unsafe_code)]
//! Comprehensive end-to-end SSH integration tests covering
//! `InProcessSshBackend` and `HttpSshBackend`, Git v2 + v0/v1 wire transfers,
//! `git-upload-archive`, pure SSH `git-lfs-transfer` v1, DoH/PDS/indexer auth,
//! PROXY protocol v1, SHA-256, and real `git` + OpenSSH CLI flows.

mod common;
#[path = "common/git_cli.rs"]
mod git_cli;

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{HybridHttpClient, LiveKnot};
use git_cli::{git_cmd_with_env, read_file, write_file};
use http::StatusCode;
use prusik::SystemClock;
use prusik_atproto::K256Signer;
use prusik_git::{
    FLUSH_PKT, PktLine, parse_pkt_lines, write_delim, write_flush, write_line_truncated, write_str,
};
use prusik_ports::HttpClient;
use prusik_ssh::{
    HostKeySource, HttpSshBackend, InProcessSshBackend, SshBackend, SshServerConfig,
    TrustedProxies, load_or_generate_host_key, serve as serve_ssh, write_secret_file,
};
use prusik_testutil::git_fixtures::{
    LfsScript, PktItem, build_receive_pack_body, build_two_commit_pack, split_pkt_turns,
};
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

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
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

fn v2_cmd(cmd: &str, caps: &[&str], args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    write_line_truncated(&mut out, &format!("command={cmd}"));
    for cap in caps {
        write_line_truncated(&mut out, cap);
    }

    write_delim(&mut out);
    for arg in args {
        write_line_truncated(&mut out, arg);
    }

    write_flush(&mut out);

    out
}

struct ExecOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
}

struct WireChannel {
    ch: russh::Channel<client::Msg>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
}

impl WireChannel {
    fn new(ch: russh::Channel<client::Msg>) -> Self {
        Self {
            ch,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_status: None,
        }
    }

    async fn read_turn(&mut self) -> Vec<u8> {
        let start = self.stdout.len();

        loop {
            if parse_pkt_lines(&self.stdout[start..], Some(1))
                .any(|f| matches!(f, Ok((PktLine::Flush, _))))
            {
                return self.stdout[start..].to_vec();
            }

            match self.ch.wait().await {
                Some(ChannelMsg::Data { data }) => self.stdout.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    self.stderr.extend_from_slice(&data);
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.exit_status = Some(exit_status);
                }
                Some(ChannelMsg::Close) | None => panic!("channel closed before flush"),
                _ => {}
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.ch.data(bytes).await.unwrap();
        }
    }

    async fn finish(mut self) -> ExecOutcome {
        while let Some(msg) = self.ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => self.stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => self.stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => self.exit_status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }

        ExecOutcome {
            stdout: self.stdout,
            stderr: self.stderr,
            exit_status: self.exit_status,
        }
    }
}

struct SshSession(client::Handle<TestClientHandler>);

impl SshSession {
    async fn open_exec(&self, command: &str, git_protocol: Option<&str>) -> WireChannel {
        let ch = self.0.channel_open_session().await.unwrap();
        if let Some(proto) = git_protocol {
            ch.set_env(true, "GIT_PROTOCOL", proto).await.unwrap();
        }
        ch.exec(true, command).await.unwrap();

        WireChannel::new(ch)
    }

    async fn exec(&self, command: &str, git_v2: bool, stdin_payload: Option<&[u8]>) -> ExecOutcome {
        let mut ch = self.open_exec(command, git_v2.then_some("version=2")).await;
        if let Some(bytes) = stdin_payload {
            ch.send(bytes).await;
            ch.ch.eof().await.unwrap();
        }

        ch.finish().await
    }

    async fn shell(&self, with_pty: bool) -> ExecOutcome {
        let ch = self.0.channel_open_session().await.unwrap();
        if with_pty {
            ch.request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
                .await
                .unwrap();
        }

        ch.request_shell(true).await.unwrap();

        WireChannel::new(ch).finish().await
    }
}

async fn assert_exec_denied(sess: &SshSession, cmd: &str, expected_stderr: &str) {
    let res = sess.exec(cmd, false, None).await;
    assert_eq!(res.exit_status, Some(1), "cmd={cmd}");
    assert_eq!(
        String::from_utf8_lossy(&res.stderr),
        expected_stderr,
        "cmd={cmd}"
    );
}

struct SshE2eHarness {
    live: LiveKnot,
    ssh_addr: SocketAddr,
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
        let http = Arc::new(HybridHttpClient::new());
        let (alice, alice_signer, alice_ssh_key) = register_user(
            &http.mock,
            "did:plc:alicesshe2e1234567890ab",
            "alice.example.test",
            0x11,
        );
        let alice_sign_only_key = ephemeral_ssh_key();
        let (bob, _, bob_ssh_key) = register_user(
            &http.mock,
            "did:plc:bobsshe2e1234567890abcd",
            "bob.example.test",
            0x22,
        );
        let (carol, _, carol_ssh_key) = register_user(
            &http.mock,
            "did:plc:carolsshe2e1234567890ab",
            "carol.example.test",
            0x33,
        );

        let indexer = AccountDid::new("did:web:indexer.example.test").unwrap();
        let indexer_signer = K256Signer::from_slice(&[0x44u8; 32]).unwrap();
        let indexer_ssh_key = ephemeral_ssh_key();
        http.mock.register_did_doc(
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
                    { "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example.test" },
                    { "id": "#tangled_indexer", "type": "TangledIndexer", "serviceEndpoint": "https://indexer.example.test" },
                ],
            }))
            .unwrap(),
        );

        let unregistered_key = ephemeral_ssh_key();
        let (alice_s, bob_s, carol_s, idx_s) = (
            alice.as_str().to_owned(),
            bob.as_str().to_owned(),
            carol.as_str().to_owned(),
            indexer.as_str().to_owned(),
        );
        let (alice_auth, alice_sign, bob_auth, carol_auth, idx_auth) = (
            authorized_key_line(&alice_ssh_key, "alice@test"),
            authorized_key_line(&alice_sign_only_key, "alice-sign@test"),
            authorized_key_line(&bob_ssh_key, "bob@test"),
            authorized_key_line(&carol_ssh_key, "carol@test"),
            authorized_key_line(&indexer_ssh_key, "indexer@test"),
        );

        http.mock.set_handler(move |req| {
            if req.url.host_str() == Some("cloudflare-dns.com")
                && req
                    .url
                    .query()
                    .is_some_and(|q| q.contains("name=_atproto.alice.example.test"))
            {
                return Some(Ok(ok_json_response(&json!({
                    "Status": 0,
                    "Answer": [{ "type": 16, "data": format!("\"did={alice_s}\"") }]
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
                let records = match (repo, col) {
                    (r, "org.tangled.key.sshKey") if r == alice_s => json!([
                        { "value": { "publicKey": alice_auth, "usages": ["auth"] } },
                        { "value": { "publicKey": alice_sign, "usages": ["sign"] } },
                    ]),
                    (r, "sh.tangled.publicKey") if r == bob_s => {
                        json!([{ "value": { "key": bob_auth } }])
                    }
                    (r, "org.tangled.key.sshKey") if r == carol_s => {
                        json!([{ "value": { "publicKey": carol_auth } }])
                    }
                    (r, "org.tangled.key.sshKey") if r == idx_s => {
                        json!([{ "value": { "publicKey": idx_auth } }])
                    }
                    _ => json!([]),
                };

                return Some(Ok(ok_json_response(&json!({ "records": records }))));
            }

            None
        });

        let alice_admin = alice.clone();
        let live = LiveKnot::start(
            "knot.e2e.test",
            K256Signer::from_slice(&[0x77u8; 32]).unwrap(),
            Arc::clone(&http) as Arc<dyn HttpClient>,
            move |config| {
                config.default_object_format = object_format;
                config.admission = AdmissionPolicy::Open;
                config.admins = vec![alice_admin];
                if kind == BackendKind::HttpGateway {
                    config.ssh_gateway_secret = Some(TEST_GATEWAY_SECRET.to_owned());
                }
            },
            Some(64 * 1024 * 1024),
        )
        .await;

        let ssh_backend: SshBackend = match kind {
            BackendKind::InProcess => SshBackend::from(
                InProcessSshBackend::new(Arc::clone(&live.knot.service), 64 * 1024 * 1024).unwrap(),
            ),
            BackendKind::HttpGateway => SshBackend::from(
                HttpSshBackend::new(
                    live.base_url.clone(),
                    TEST_GATEWAY_SECRET,
                    Url::parse("https://plc.directory").unwrap(),
                    Arc::clone(&http) as Arc<dyn HttpClient>,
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

    async fn create_repo(&self, name: &str, private: bool) -> String {
        self.live
            .create_repo(&self.alice, &self.alice_signer, name, private)
            .await
    }

    async fn add_collaborator(&self, repo_did: &str, subject: &AccountDid) {
        let resp = self
            .live
            .post_xrpc(
                &self.alice_signer,
                self.alice.as_str(),
                repo_did,
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.graph.collaborator",
                    "rkey": subject.as_str(),
                    "record": { "$type": "org.tangled.graph.collaborator" }
                }),
            )
            .await;

        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn connect_raw(&self) -> client::Handle<TestClientHandler> {
        client::connect(
            Arc::new(client::Config::default()),
            self.ssh_addr,
            TestClientHandler,
        )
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

async fn push_then_v2_fetch(h: &SshE2eHarness, repo_did: &str, fmt: ObjectFormat) {
    let (_, c2, pack) = build_two_commit_pack(fmt);
    let caps = match fmt {
        ObjectFormat::Sha1 => "report-status",
        ObjectFormat::Sha256 => "report-status object-format=sha256",
    };
    let push_body = build_receive_pack_body(Oid::null(fmt), c2, "refs/heads/main", caps, &pack);

    let alice = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let mut push_ch = alice
        .open_exec(&format!("git-receive-pack '{repo_did}'"), None)
        .await;
    let adv = String::from_utf8_lossy(&push_ch.read_turn().await).into_owned();
    if fmt == ObjectFormat::Sha256 {
        assert!(adv.contains("object-format=sha256"));
    }

    push_ch.send(&push_body).await;
    let push_res = push_ch.finish().await;
    assert_eq!(push_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&push_res.stdout).contains("ok refs/heads/main"));

    let anon = h.connect_authed("git", &h.unregistered_key).await;
    let mut ch = anon
        .open_exec(&format!("git-upload-pack '{repo_did}'"), Some("version=2"))
        .await;
    let v2_caps = String::from_utf8_lossy(&ch.read_turn().await).into_owned();
    assert!(v2_caps.contains("version 2"));
    let extra: &[&str] = match fmt {
        ObjectFormat::Sha1 => &[],
        ObjectFormat::Sha256 => {
            assert!(v2_caps.contains("object-format=sha256"));
            &["object-format=sha256"]
        }
    };

    ch.send(&v2_cmd("ls-refs", extra, &["symrefs"])).await;
    assert!(
        String::from_utf8_lossy(&ch.read_turn().await).contains(&format!("{c2} refs/heads/main"))
    );

    ch.send(&v2_cmd("fetch", extra, &[&format!("want {c2}"), "done"]))
        .await;
    assert!(ch.read_turn().await.windows(4).any(|w| w == b"PACK"));

    ch.ch.eof().await.unwrap();
    assert_eq!(ch.finish().await.exit_status, Some(0));
}

// 1. Auth, shell greeting, and indexer rules

#[tokio::test]
async fn ssh_auth_greeting_and_indexer_rules_http_gateway() {
    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let pub_did = h.create_repo("auth-pub", false).await;
    let priv_did = h.create_repo("auth-priv", true).await;

    let mut none_sess = h.connect_raw().await;
    assert!(matches!(
        none_sess.authenticate_none("git").await.unwrap(),
        AuthResult::Failure { .. }
    ));

    // DoH `_atproto.alice.example.test` TXT resolves handle; rejects wrong &
    // sign-only keys before accepting auth key on the same session.
    let mut alice_handle = h.connect_raw().await;
    for rejected in [&h.bob_ssh_key, &h.alice_sign_only_key] {
        let res = alice_handle
            .authenticate_publickey(
                "alice.example.test",
                PrivateKeyWithHashAlg::new(Arc::new(rejected.clone()), None),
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

    let shell_out = alice_sess.shell(true).await;
    assert_eq!(shell_out.exit_status, Some(0));
    let greeting = String::from_utf8_lossy(&shell_out.stderr);
    assert!(greeting.contains("@alice.example.test") && greeting.contains("127.0.0.1"));

    let git_out = h
        .connect_authed("git", &h.unregistered_key)
        .await
        .shell(false)
        .await;
    assert_eq!(git_out.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&git_out.stderr).contains("127.0.0.1"));

    // Indexer DID: reads public repo anonymously, denied private repo & push.
    let idx_sess = h
        .connect_authed(h.indexer.as_str(), &h.indexer_ssh_key)
        .await;
    let idx_read = idx_sess
        .exec(
            &format!("git-upload-pack '{pub_did}'"),
            true,
            Some(FLUSH_PKT),
        )
        .await;
    assert_eq!(idx_read.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&idx_read.stdout).contains("version 2"));

    for (cmd, expected) in [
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
        assert_exec_denied(&idx_sess, &cmd, expected).await;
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
    let pub_did = h.create_repo("wire-pub", false).await;
    let priv_did = h.create_repo("wire-priv", true).await;
    h.add_collaborator(&priv_did, &h.bob).await;

    let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
    let push_body = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c2,
        "refs/heads/main",
        "report-status",
        &pack,
    );

    // 1. Streaming push without closing SSH stdin first + empty `0000` push.
    let alice = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let mut ch = alice
        .open_exec("git-receive-pack '/alice.example.test/wire-pub.git'", None)
        .await;
    assert!(String::from_utf8_lossy(&ch.read_turn().await).contains("report-status"));

    ch.send(&push_body).await;
    let rest = ch.finish().await;
    assert_eq!(rest.exit_status, Some(0));
    let report = String::from_utf8_lossy(&rest.stdout);
    assert!(report.contains("unpack ok") && report.contains("ok refs/heads/main"));

    assert_eq!(
        alice
            .exec(
                &format!("git-receive-pack '{pub_did}'"),
                false,
                Some(FLUSH_PKT)
            )
            .await
            .exit_status,
        Some(0)
    );

    // 2. Create temp branch then pure delete push (no packfile, no stdin EOF).
    let create_tmp = build_receive_pack_body(
        Oid::null(ObjectFormat::Sha1),
        c1,
        "refs/heads/tmp",
        "report-status",
        &pack,
    );
    assert_eq!(
        alice
            .exec(
                &format!("git-receive-pack '{pub_did}'"),
                false,
                Some(&create_tmp)
            )
            .await
            .exit_status,
        Some(0)
    );

    let mut del_ch = alice
        .open_exec(&format!("git-receive-pack '{pub_did}'"), None)
        .await;
    assert!(String::from_utf8_lossy(&del_ch.read_turn().await).contains("refs/heads/tmp"));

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

    del_ch.send(&del_body).await;
    let del_res = del_ch.finish().await;
    assert_eq!(del_res.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&del_res.stdout).contains("ok refs/heads/tmp"));

    // 3. `git@` Bob collaborator pushes via legacy `sh.tangled.publicKey`;
    //    Carol stranger gets 404 masking on private repo and 403 on public
    //    push.
    let git_bob = h.connect_authed("git", &h.bob_ssh_key).await;
    let bob_push = git_bob
        .exec(
            &format!("git receive-pack '{priv_did}'"),
            false,
            Some(&push_body),
        )
        .await;
    assert_eq!(bob_push.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&bob_push.stdout).contains("ok refs/heads/main"));

    let git_carol = h.connect_authed("git", &h.carol_ssh_key).await;
    for (cmd, expected) in [
        (
            format!("git-receive-pack '{priv_did}'"),
            "knot: repository not found\n",
        ),
        (
            format!("git-upload-pack '{priv_did}'"),
            "knot: repository not found\n",
        ),
        (
            "git-upload-pack 'did:plc:doesnotexist00000000000'".to_owned(),
            "knot: repository not found\n",
        ),
        (
            format!("git-receive-pack '{pub_did}'"),
            "knot: not authorized to push to this repository\n",
        ),
    ] {
        assert_exec_denied(&git_carol, &cmd, expected).await;
    }

    // 4. Protocol v2 (`ls-refs` + `fetch`) & stateful v0/v1 multi-round
    //    negotiation.
    let git_anon = h.connect_authed("git", &h.unregistered_key).await;
    let mut v2_ch = git_anon
        .open_exec(
            &format!("git-upload-pack '{pub_did}'"),
            Some("foo=1:version=2:bar=3"),
        )
        .await;
    assert!(String::from_utf8_lossy(&v2_ch.read_turn().await).contains("version 2"));

    v2_ch
        .send(&v2_cmd("ls-refs", &[], &["symrefs", "peel"]))
        .await;
    assert!(
        String::from_utf8_lossy(&v2_ch.read_turn().await)
            .contains(&format!("{c2} refs/heads/main"))
    );

    v2_ch
        .send(&v2_cmd("fetch", &[], &[&format!("want {c2}"), "done"]))
        .await;
    assert!(v2_ch.read_turn().await.windows(4).any(|w| w == b"PACK"));

    v2_ch.ch.eof().await.unwrap();
    assert_eq!(v2_ch.finish().await.exit_status, Some(0));

    let mut v1_ch = git_anon
        .open_exec(&format!("git-upload-pack '{pub_did}'"), None)
        .await;
    assert!(String::from_utf8_lossy(&v1_ch.read_turn().await).contains(&format!("{c2} HEAD")));

    let mut r1 = Vec::new();
    write_line_truncated(
        &mut r1,
        &format!("want {c2} multi_ack_detailed side-band-64k"),
    );
    write_flush(&mut r1);
    write_line_truncated(&mut r1, "have aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    write_flush(&mut r1);
    v1_ch.send(&r1).await;

    let nak_start = v1_ch.stdout.len();
    while !v1_ch.stdout[nak_start..]
        .windows(7)
        .any(|w| w == b"0008NAK")
    {
        match v1_ch.ch.wait().await {
            Some(ChannelMsg::Data { data }) => v1_ch.stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                v1_ch.stderr.extend_from_slice(&data);
            }
            other => panic!("unexpected msg waiting for v1 NAK: {other:?}"),
        }
    }

    v1_ch.send(b"0009done\n").await;
    let v1_res = v1_ch.finish().await;
    assert_eq!(v1_res.exit_status, Some(0));
    assert!(v1_res.stdout.windows(4).any(|w| w == b"PACK"));

    // 5. Private upload-pack for Bob + `git-upload-archive` on public &
    //    private.
    let bob_read = git_bob
        .exec(
            &format!("git-upload-pack '{priv_did}'"),
            true,
            Some(FLUSH_PKT),
        )
        .await;
    assert_eq!(bob_read.exit_status, Some(0));
    assert!(String::from_utf8_lossy(&bob_read.stdout).contains("version 2"));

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

    assert_eq!(arch_out.exit_status, Some(0));
    assert!(arch_out.stdout.starts_with(b"0008ACK\n0000"));

    assert_exec_denied(
        &git_carol,
        &format!("git-upload-archive '{priv_did}'"),
        "knot: repository not found\n",
    )
    .await;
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
    let priv_did = h.create_repo("lfs-priv", true).await;
    h.add_collaborator(&priv_did, &h.bob).await;

    let payload = b"\x00\xffbinary-lfs-object-payload-for-prusik-ssh-transfer\n";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let missing_oid = lowercase_hex(&Sha256::digest(b"never-uploaded-lfs-object"));
    let len = payload.len() as u64;

    let carol = h.connect_authed("git", &h.carol_ssh_key).await;
    assert_exec_denied(
        &carol,
        &format!("git-lfs-transfer '{priv_did}' download"),
        "knot: repository not found\n",
    )
    .await;

    let upload_script = LfsScript::new()
        .batch(&[(&oid, len)])
        .put_object(&oid, len, &vec![b'X'; payload.len()])
        .put_object(&oid, len, payload)
        .verify_object(&oid, Some(len))
        .batch(&[(&oid, len)])
        .quit();
    let alice = h
        .connect_authed("alice.example.test", &h.alice_ssh_key)
        .await;
    let up_out = alice
        .exec(
            &format!("git-lfs-transfer '{priv_did}' upload"),
            false,
            Some(&upload_script),
        )
        .await;
    assert_eq!(up_out.exit_status, Some(0));

    let up_turns = split_pkt_turns(&up_out.stdout);
    assert_eq!(up_turns[0], vec![PktItem::Text("version=1".into())]);
    assert_eq!(up_turns[1], vec![PktItem::Text("status 200".into())]);
    assert_eq!(up_turns[2][3], PktItem::Text(format!("{oid} {len} upload")));
    assert_eq!(up_turns[3][0], PktItem::Text("status 400".into()));
    assert_eq!(up_turns[4], vec![PktItem::Text("status 200".into())]);
    assert_eq!(up_turns[5], vec![PktItem::Text("status 200".into())]);
    assert_eq!(up_turns[6][3], PktItem::Text(format!("{oid} {len} noop")));

    let dl_script = LfsScript::new()
        .batch(&[(&oid, len), (&missing_oid, 10)])
        .get_object(&oid)
        .get_object(&missing_oid)
        .quit();
    let bob = h.connect_authed("git", &h.bob_ssh_key).await;
    let dl_out = bob
        .exec(
            &format!("git-lfs-transfer '{priv_did}' download"),
            false,
            Some(&dl_script),
        )
        .await;
    assert_eq!(dl_out.exit_status, Some(0));

    let dl_turns = split_pkt_turns(&dl_out.stdout);
    assert_eq!(dl_turns[3][0], PktItem::Text("status 200".into()));
    assert_eq!(dl_turns[3][1], PktItem::Text(format!("size={len}")));

    let mut got = Vec::new();
    for item in &dl_turns[3][3..] {
        match item {
            PktItem::Bin(b) => got.extend_from_slice(b),
            PktItem::Text(s) => {
                got.extend_from_slice(s.as_bytes());
                got.push(b'\n');
            }
            PktItem::Delim => panic!("unexpected delim"),
        }
    }

    assert_eq!(got.as_slice(), payload);
    assert_eq!(dl_turns[4][0], PktItem::Text("status 404".into()));
}

// 4. InProcessSshBackend parity + SHA-256 push/v2-fetch smoke

#[tokio::test]
async fn ssh_in_process_parity_and_sha256_smoke() {
    let inproc = SshE2eHarness::start(
        BackendKind::InProcess,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    assert_eq!(inproc.live.knot.service.config.ssh_gateway_secret, None);
    let pub_did = inproc.create_repo("inproc-pub", false).await;
    let priv_did = inproc.create_repo("inproc-priv", true).await;
    inproc.add_collaborator(&priv_did, &inproc.bob).await;

    let alice = inproc
        .connect_authed("alice.example.test", &inproc.alice_ssh_key)
        .await;
    let greeting = String::from_utf8_lossy(&alice.shell(false).await.stderr).into_owned();
    assert!(greeting.contains("@alice.example.test") && greeting.contains("knot.e2e.test"));

    push_then_v2_fetch(&inproc, &pub_did, ObjectFormat::Sha1).await;

    let payload = b"in-process-lfs-payload\n";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let len = payload.len() as u64;

    let up = alice
        .exec(
            &format!("git-lfs-transfer '{priv_did}' upload"),
            false,
            Some(&LfsScript::new().put_object(&oid, len, payload).quit()),
        )
        .await;
    assert_eq!(up.exit_status, Some(0));
    assert_eq!(
        split_pkt_turns(&up.stdout)[2],
        vec![PktItem::Text("status 200".into())]
    );

    let bob = inproc.connect_authed("git", &inproc.bob_ssh_key).await;
    let dl = bob
        .exec(
            &format!("git-lfs-transfer '{priv_did}' download"),
            false,
            Some(&LfsScript::new().get_object(&oid).quit()),
        )
        .await;
    assert_eq!(dl.exit_status, Some(0));
    assert_eq!(
        split_pkt_turns(&dl.stdout)[2][1],
        PktItem::Text(format!("size={len}"))
    );

    // SHA-256 repository over HttpGateway.
    let sha256 = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha256,
    )
    .await;
    let sha256_did = sha256.create_repo("sha256-repo", false).await;

    push_then_v2_fetch(&sha256, &sha256_did, ObjectFormat::Sha256).await;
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
    assert_eq!(n, 0);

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

    assert!(!matches!(spoof_res, Ok(Ok(_))));
}

// 6. Real `git` CLI + `ssh` CLI over loopback against HttpGateway

async fn run_git_ssh(cwd: &Path, ssh_cmd: &str, args: &[&str]) -> std::process::Output {
    let cwd = cwd.to_path_buf();
    let ssh_cmd = ssh_cmd.to_owned();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let out = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        git_cmd_with_env(&cwd, &refs, &[("GIT_SSH_COMMAND", &ssh_cmd)])
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );

    out
}

#[tokio::test]
async fn real_git_and_openssh_cli_end_to_end_http_gateway() {
    if !Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }

    let h = SshE2eHarness::start(
        BackendKind::HttpGateway,
        TrustedProxies::default(),
        ObjectFormat::Sha1,
    )
    .await;
    let _repo_did = h.create_repo("cli-repo", false).await;

    let work = TempDir::new().unwrap();
    let make_ssh_cmd = |name: &str, key: &PrivateKey| {
        let path = work.path().join(name);
        write_secret_file(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        let quoted = format!("'{}'", path.display().to_string().replace('\'', "'\\''"));

        format!(
            "ssh -i {quoted} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
            h.ssh_addr.port()
        )
    };
    let alice_ssh = make_ssh_cmd("alice_ed25519", &h.alice_ssh_key);
    let anon_ssh = make_ssh_cmd("anon_ed25519", &h.unregistered_key);

    let src_dir = work.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();
    run_git_ssh(&src_dir, &alice_ssh, &["init", "-b", "main"]).await;
    write_file(&src_dir, "README.md", "hello from real git over ssh\n");
    run_git_ssh(&src_dir, &alice_ssh, &["add", "."]).await;
    run_git_ssh(&src_dir, &alice_ssh, &["commit", "-m", "initial commit"]).await;

    let push_url = format!(
        "ssh://alice.example.test@127.0.0.1:{}/alice.example.test/cli-repo.git",
        h.ssh_addr.port()
    );
    let clone_url = format!(
        "ssh://git@127.0.0.1:{}/alice.example.test/cli-repo.git",
        h.ssh_addr.port()
    );

    run_git_ssh(&src_dir, &alice_ssh, &["push", &push_url, "main"]).await;

    let clones = [
        (work.path().join("clone-v2"), "2"),
        (work.path().join("clone-v0"), "0"),
    ];

    for (dir, proto) in &clones {
        run_git_ssh(
            work.path(),
            &anon_ssh,
            &[
                "-c",
                &format!("protocol.version={proto}"),
                "clone",
                &clone_url,
                dir.to_str().unwrap(),
            ],
        )
        .await;
        assert_eq!(
            read_file(dir, "README.md"),
            "hello from real git over ssh\n"
        );
    }

    write_file(&src_dir, "second.txt", "second commit over ssh\n");
    run_git_ssh(&src_dir, &alice_ssh, &["add", "."]).await;
    run_git_ssh(&src_dir, &alice_ssh, &["commit", "-m", "second commit"]).await;
    run_git_ssh(
        &src_dir,
        &alice_ssh,
        &["push", &push_url, "main", "HEAD:refs/heads/feature"],
    )
    .await;

    for (dir, proto) in &clones {
        run_git_ssh(
            dir,
            &anon_ssh,
            &["-c", &format!("protocol.version={proto}"), "pull"],
        )
        .await;
        assert_eq!(read_file(dir, "second.txt"), "second commit over ssh\n");
    }

    run_git_ssh(
        &src_dir,
        &alice_ssh,
        &["push", &push_url, ":refs/heads/feature"],
    )
    .await;

    let archive = run_git_ssh(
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

    assert!(archive.stdout.windows(9).any(|w| w == b"README.md"));
}
