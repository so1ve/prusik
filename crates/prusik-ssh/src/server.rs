//! `russh::server::Handler` implementation handling lazy PDS public-key auth,
//! `GIT_PROTOCOL=version=2` env negotiation, PTY/shell greetings, and `exec`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use prusik_atproto::{SshPublicKey, validate_ssh_wire_blob};
use prusik_types::{AccountDid, PackLimits};
use russh::keys::ssh_key;
use russh::server::{
    Auth, ChannelOpenHandle, Handler, Msg, PublicKeyOffer, Server, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, Pty};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::backend::SshBackendOps;
use crate::exec::{run_exec, run_greeting};
use crate::identity::{Credential, OwnerClaim, key_matches_any};

#[derive(Clone)]
enum Verdict {
    Account(AccountDid),
    Indexer(AccountDid),
    Offered,
    Refused,
}

enum ClaimResolution {
    Published {
        did: AccountDid,
        keys: Vec<SshPublicKey>,
        is_indexer: bool,
    },
    Unresolved,
}

struct CachedClaim {
    claim: OwnerClaim,
    outcome: ClaimResolution,
}

struct CachedDecision {
    user: String,
    wire_blob: Vec<u8>,
    verdict: Verdict,
}

pub struct PrusikSshServer {
    pub backend: Arc<dyn SshBackendOps>,
    pub tracker: TaskTracker,
    pub pack_limits: PackLimits,
    pub shutdown: CancellationToken,
}

impl Server for PrusikSshServer {
    type Handler = PrusikSshSession;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        PrusikSshSession {
            backend: Arc::clone(&self.backend),
            tracker: self.tracker.clone(),
            pack_limits: self.pack_limits,
            session_shutdown: self.shutdown.child_token(),
            peer: peer.map(|addr| addr.ip()),
            credential: None,
            cached_claim: None,
            decided: None,
            channels: HashMap::new(),
            channel_cancels: HashMap::new(),
            protocol_v2_channels: HashSet::new(),
        }
    }
}

pub struct PrusikSshSession {
    backend: Arc<dyn SshBackendOps>,
    tracker: TaskTracker,
    pack_limits: PackLimits,
    session_shutdown: CancellationToken,
    peer: Option<IpAddr>,
    credential: Option<Credential>,
    cached_claim: Option<CachedClaim>,
    decided: Option<CachedDecision>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    channel_cancels: HashMap<ChannelId, CancellationToken>,
    protocol_v2_channels: HashSet<ChannelId>,
}

impl Drop for PrusikSshSession {
    fn drop(&mut self) {
        self.session_shutdown.cancel();
    }
}

impl PrusikSshSession {
    fn register_channel_cancel(&mut self, channel: ChannelId) -> CancellationToken {
        let cancel = self.session_shutdown.child_token();
        if let Some(prev) = self.channel_cancels.insert(channel, cancel.clone()) {
            prev.cancel();
        }

        cancel
    }

    async fn decide(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> Option<(Verdict, Vec<u8>)> {
        let wire_blob = public_key.to_bytes().ok()?;
        validate_ssh_wire_blob(&wire_blob).ok()?;

        if let Some(cached) = &self.decided
            && cached.user == user
            && cached.wire_blob == wire_blob
        {
            return Some((cached.verdict.clone(), wire_blob));
        }

        let verdict = match OwnerClaim::parse(user) {
            Some(claim) => self.decide_asserted(claim, &wire_blob).await,
            None => Verdict::Offered,
        };
        self.decided = Some(CachedDecision {
            user: user.to_owned(),
            wire_blob: wire_blob.clone(),
            verdict: verdict.clone(),
        });

        Some((verdict, wire_blob))
    }

    async fn decide_asserted(&mut self, claim: OwnerClaim, wire_blob: &[u8]) -> Verdict {
        let resolved = match self.cached_claim.take().filter(|c| c.claim == claim) {
            Some(cached) => cached,
            None => {
                let outcome = match self.backend.resolve_identity_and_keys(&claim).await {
                    Ok((identity, keys)) => ClaimResolution::Published {
                        is_indexer: identity.indexer_endpoint.is_some(),
                        did: identity.did,
                        keys,
                    },
                    Err(err) => {
                        tracing::debug!(
                            peer = ?self.peer,
                            claim = %claim.as_str(),
                            error = %err,
                            "SSH auth failed to resolve asserted ATProto identity or PDS keys"
                        );
                        ClaimResolution::Unresolved
                    }
                };

                CachedClaim { claim, outcome }
            }
        };

        let verdict = match &resolved.outcome {
            ClaimResolution::Published {
                did,
                keys,
                is_indexer,
            } if key_matches_any(wire_blob, keys) => {
                if *is_indexer {
                    Verdict::Indexer(did.clone())
                } else {
                    Verdict::Account(did.clone())
                }
            }
            ClaimResolution::Published { did, keys, .. } => {
                tracing::debug!(
                    peer = ?self.peer,
                    did = %did,
                    published_keys = keys.len(),
                    "SSH auth rejected non-matching key for asserted account"
                );
                Verdict::Refused
            }
            ClaimResolution::Unresolved => Verdict::Refused,
        };
        self.cached_claim = Some(resolved);

        verdict
    }
}

impl Handler for PrusikSshSession {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.decide(user, offer.public_key).await {
            Some((Verdict::Refused, _)) | None => Ok(Auth::reject()),
            Some(_) => Ok(Auth::Accept),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        verified: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.decide(user, verified.public_key).await {
            Some((Verdict::Account(did), _)) => {
                self.credential = Some(Credential::Account(did));
                Ok(Auth::Accept)
            }
            Some((Verdict::Indexer(did), _)) => {
                self.credential = Some(Credential::Indexer(did));
                Ok(Auth::Accept)
            }
            Some((Verdict::Offered, wire_blob)) => {
                self.credential = Some(Credential::Offered(wire_blob));
                Ok(Auth::Accept)
            }
            Some((Verdict::Refused, _)) | None => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;

        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if variable_name == "GIT_PROTOCOL" {
            if prusik_git::is_protocol_v2(Some(variable_value)) {
                self.protocol_v2_channels.insert(channel);
            } else {
                self.protocol_v2_channels.remove(&channel);
            }
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }

        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;

        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        self.protocol_v2_channels.remove(&channel);
        if let Some(cancel) = self.channel_cancels.remove(&channel) {
            cancel.cancel();
        }

        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;

        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (Some(handle), Some(credential)) =
            (self.channels.remove(&channel), self.credential.clone())
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        session.channel_success(channel)?;
        let cancel = self.register_channel_cancel(channel);
        let backend = Arc::clone(&self.backend);

        self.tracker.spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = run_greeting(backend, credential, handle) => {}
            }
        });

        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (Some(handle), Some(credential)) =
            (self.channels.remove(&channel), self.credential.clone())
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        session.channel_success(channel)?;
        let cancel = self.register_channel_cancel(channel);
        let protocol_v2 = self.protocol_v2_channels.remove(&channel);
        let backend = Arc::clone(&self.backend);
        let pack_limits = self.pack_limits;
        let command = data.to_vec();

        self.tracker.spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = run_exec(
                    backend,
                    credential,
                    handle,
                    &command,
                    protocol_v2,
                    pack_limits,
                ) => {}
            }
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use http::{HeaderMap, StatusCode};
    use prusik_git::advertise_upload_pack_v2;
    use prusik_protocol::ssh::SshRepoAccessResponse;
    use prusik_types::{ObjectFormat, Visibility};
    use russh::ChannelMsg;
    use russh::client::{self, AuthResult};
    use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
    use tokio::net::TcpListener;

    use super::*;
    use crate::backend::test_support::StubSshBackend;
    use crate::backend::{BackendHttpBody, BackendHttpResponse, SshBackend};
    use crate::{HostKeySource, SshServerConfig, load_or_generate_host_key, serve};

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

    async fn spawn_test_server(
        drain_grace: Duration,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<Result<(), crate::SshError>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (host_key, _) = load_or_generate_host_key(&HostKeySource::Ephemeral).unwrap();

        let mut cfg = SshServerConfig::new(host_key);
        cfg.auth_rejection_time = Duration::ZERO;
        cfg.drain_grace = drain_grace;

        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let backend = SshBackend::from_ops(Arc::new(StubSshBackend {
            repo_access: Some(SshRepoAccessResponse {
                repo_did: prusik_types::RepoDid::new("did:plc:pubrepo1234567890").unwrap(),
                owner: AccountDid::new("did:plc:owner123456789012").unwrap(),
                visibility: Visibility::Public,
                collaborators: Vec::new(),
            }),
            on_git_http: Box::new(|_, req| {
                Box::pin(async move {
                    assert_eq!(
                        req.headers
                            .get("git-protocol")
                            .and_then(|v| v.to_str().ok()),
                        Some("version=2")
                    );

                    Ok(BackendHttpResponse {
                        status: StatusCode::OK,
                        headers: HeaderMap::new(),
                        body: BackendHttpBody::Bytes(Bytes::from(advertise_upload_pack_v2(
                            ObjectFormat::Sha1,
                            None,
                        ))),
                    })
                })
            }),
        }));

        let handle =
            tokio::spawn(async move { serve(listener, backend, cfg, task_shutdown).await });

        (addr, shutdown, handle)
    }

    async fn connect_git(
        addr: SocketAddr,
        window_size: Option<u32>,
    ) -> client::Handle<TestClientHandler> {
        let (client_key, _) = load_or_generate_host_key(&HostKeySource::Ephemeral).unwrap();
        let mut cfg = client::Config::default();
        if let Some(ws) = window_size {
            cfg.window_size = ws;
        }

        let mut session = client::connect(Arc::new(cfg), addr, TestClientHandler)
            .await
            .unwrap();
        assert_eq!(
            session
                .authenticate_publickey(
                    "git",
                    PrivateKeyWithHashAlg::new(Arc::new(client_key), None)
                )
                .await
                .unwrap(),
            AuthResult::Success
        );

        session
    }

    #[tokio::test]
    async fn env_request_and_subsystem_request_honor_want_reply() {
        let (addr, shutdown, server_task) = spawn_test_server(Duration::from_secs(5)).await;
        let session = connect_git(addr, None).await;
        let mut ch = session.channel_open_session().await.unwrap();

        ch.set_env(true, "GIT_PROTOCOL", "version=2").await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), ch.wait())
                .await
                .unwrap(),
            Some(ChannelMsg::Success)
        ));

        ch.set_env(true, "LANG", "C").await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), ch.wait())
                .await
                .unwrap(),
            Some(ChannelMsg::Failure)
        ));

        ch.request_subsystem(true, "sftp").await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), ch.wait())
                .await
                .unwrap(),
            Some(ChannelMsg::Failure)
        ));

        ch.exec(true, "git-upload-pack 'did:plc:pubrepo1234567890'")
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), ch.wait())
                .await
                .unwrap(),
            Some(ChannelMsg::Success)
        ));

        ch.data(&b"0000"[..]).await.unwrap();
        let mut stdout = Vec::new();

        while let Some(msg) = tokio::time::timeout(Duration::from_secs(2), ch.wait())
            .await
            .unwrap()
        {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => assert_eq!(exit_status, 0),
                ChannelMsg::Close => break,
                _ => {}
            }
        }

        assert!(stdout.starts_with(b"000eversion 2\n"));

        drop(session);
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn zero_window_disconnect_and_shutdown_do_not_leak_or_stall() {
        let (addr, shutdown, server_task) = spawn_test_server(Duration::from_secs(30)).await;
        let c1 = connect_git(addr, Some(0)).await;
        let ch1 = c1.channel_open_session().await.unwrap();
        ch1.request_shell(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop((ch1, c1));

        let c2 = connect_git(addr, None).await;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("serve() must not stall on 0-window or idle sessions")
            .unwrap()
            .unwrap();
        drop(c2);
    }
}
