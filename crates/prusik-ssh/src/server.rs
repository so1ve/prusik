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
use tokio_util::task::TaskTracker;

use crate::backend::SshBackend;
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

pub struct PrusikSshServer {
    pub backend: Arc<dyn SshBackend>,
    pub tracker: TaskTracker,
    pub pack_limits: PackLimits,
}

impl Server for PrusikSshServer {
    type Handler = PrusikSshSession;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        PrusikSshSession {
            backend: Arc::clone(&self.backend),
            tracker: self.tracker.clone(),
            pack_limits: self.pack_limits,
            peer: peer.map(|addr| addr.ip()),
            credential: None,
            cached_claim: None,
            decided: None,
            channels: HashMap::new(),
            protocol_v2_channels: HashSet::new(),
        }
    }
}

pub struct PrusikSshSession {
    backend: Arc<dyn SshBackend>,
    tracker: TaskTracker,
    pack_limits: PackLimits,
    peer: Option<IpAddr>,
    credential: Option<Credential>,
    cached_claim: Option<CachedClaim>,
    decided: Option<(String, Vec<u8>, Verdict)>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    protocol_v2_channels: HashSet<ChannelId>,
}

impl PrusikSshSession {
    async fn decide(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> Option<(Verdict, Vec<u8>)> {
        let wire_blob = public_key.to_bytes().ok()?;
        validate_ssh_wire_blob(&wire_blob).ok()?;

        if let Some((asked_user, asked_blob, verdict)) = &self.decided
            && asked_user == user
            && *asked_blob == wire_blob
        {
            return Some((verdict.clone(), wire_blob));
        }

        let verdict = match OwnerClaim::parse(user) {
            Some(claim) => self.decide_asserted(claim, &wire_blob).await,
            None => Verdict::Offered,
        };
        self.decided = Some((user.to_owned(), wire_blob.clone(), verdict.clone()));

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
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if variable_name == "GIT_PROTOCOL"
            && variable_value
                .split(':')
                .any(|token| token.trim() == "version=2")
        {
            self.protocol_v2_channels.insert(channel);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.protocol_v2_channels.remove(&channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        self.protocol_v2_channels.remove(&channel);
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
        let backend = Arc::clone(&self.backend);
        self.tracker.spawn(async move {
            run_greeting(backend, credential, handle).await;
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
        let protocol_v2 = self.protocol_v2_channels.remove(&channel);
        let backend = Arc::clone(&self.backend);
        let pack_limits = self.pack_limits;
        let command = data.to_vec();
        self.tracker.spawn(async move {
            run_exec(
                backend,
                credential,
                handle,
                &command,
                protocol_v2,
                pack_limits,
            )
            .await;
        });
        Ok(())
    }
}
