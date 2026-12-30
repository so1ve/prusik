//! SSH identity claims and PDS SSH public-key TTL cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use prusik_atproto::{
    AtprotoError, IdentityCache, ResolvedIdentity, SshPublicKey, fetch_pds_ssh_keys,
};
use prusik_ports::{Clock, HttpClient};
use prusik_types::{AccountDid, Handle, constant_time_eq};

const SSH_KEY_CACHE_TTL_SECS: i64 = 30;
const MAX_CACHED_ACCOUNTS: usize = 4096;

/// Parsed asserted identity from an SSH login username or `<owner>/<repo>` path
/// prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnerClaim {
    Did(AccountDid),
    Handle(Handle),
}

impl OwnerClaim {
    /// Parses `raw` as an [`AccountDid`] (when prefixed with `"did:"`) or an
    /// ATProto [`Handle`]. Returns `None` for non-identity usernames such as
    /// `"git"`.
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.starts_with("did:") {
            AccountDid::new(raw).ok().map(Self::Did)
        } else {
            Handle::new(raw).ok().map(Self::Handle)
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Did(did) => did.as_str(),
            Self::Handle(handle) => handle.as_str(),
        }
    }
}

/// Authenticated SSH session credential recorded after `publickey` auth
/// completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// Verified non-indexer ATProto account whose PDS publishes the key.
    Account(AccountDid),
    /// Verified indexer DID (`indexer_endpoint.is_some()`): treated as
    /// anonymous for reads and denied push.
    Indexer(AccountDid),
    /// Unasserted username (e.g. `git@`) with a syntactically valid verified
    /// OpenSSH wire public-key blob; private-repo and push authorization are
    /// resolved lazily at `exec` time.
    Offered(Vec<u8>),
}

/// Constant-time comparison of an offered SSH wire public-key blob against a
/// slice of PDS-published keys.
pub fn key_matches_any(wire_blob: &[u8], keys: &[SshPublicKey]) -> bool {
    keys.iter().fold(false, |matched, key| {
        matched | constant_time_eq(wire_blob, &key.wire_blob)
    })
}

#[derive(Clone)]
struct CachedSshKeys {
    keys: Vec<SshPublicKey>,
    expires_at_secs: i64,
}

/// Resolves ATProto identities (via [`IdentityCache`], including DoH
/// `_atproto.<handle>` TXT + `.well-known` fallback) and caches PDS SSH public
/// keys for 30 seconds per account DID.
pub struct IdentityKeyResolver {
    identities: Arc<IdentityCache>,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    key_cache: Mutex<HashMap<AccountDid, CachedSshKeys>>,
}

impl IdentityKeyResolver {
    pub fn new(
        identities: Arc<IdentityCache>,
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            identities,
            http,
            clock,
            key_cache: Mutex::new(HashMap::new()),
        }
    }

    pub async fn resolve_identity(
        &self,
        claim: &OwnerClaim,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        match claim {
            OwnerClaim::Did(did) => self.identities.resolve(self.http.as_ref(), did).await,
            OwnerClaim::Handle(handle) => {
                self.identities
                    .resolve_handle(self.http.as_ref(), handle)
                    .await
            }
        }
    }

    pub async fn resolve_identity_by_did(
        &self,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        self.identities.resolve(self.http.as_ref(), did).await
    }

    /// Resolves `claim` and fetches its authentication-capable PDS SSH public
    /// keys using a 30-second per-DID TTL cache.
    pub async fn resolve_identity_and_keys(
        &self,
        claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), AtprotoError> {
        let identity = self.resolve_identity(claim).await?;
        let keys = self.keys_for_identity(&identity).await?;

        Ok((identity, keys))
    }

    async fn keys_for_identity(
        &self,
        identity: &ResolvedIdentity,
    ) -> Result<Vec<SshPublicKey>, AtprotoError> {
        let now = self.clock.now_unix_seconds();
        if let Ok(guard) = self.key_cache.lock()
            && let Some(entry) = guard.get(&identity.did)
            && entry.expires_at_secs > now
        {
            return Ok(entry.keys.clone());
        }

        let Some(pds) = identity.pds.as_ref() else {
            return Ok(Vec::new());
        };
        let keys = fetch_pds_ssh_keys(self.http.as_ref(), pds, &identity.did).await?;

        {
            let mut guard = self.key_cache.lock().unwrap_or_else(|poisoned| {
                let mut inner = poisoned.into_inner();
                inner.clear();
                inner
            });
            if guard.len() >= MAX_CACHED_ACCOUNTS {
                guard.retain(|_, v| v.expires_at_secs > now);
                if guard.len() >= MAX_CACHED_ACCOUNTS {
                    guard.clear();
                }
            }
            guard.insert(
                identity.did.clone(),
                CachedSshKeys {
                    keys: keys.clone(),
                    expires_at_secs: now.saturating_add(SSH_KEY_CACHE_TTL_SECS),
                },
            );
        }

        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use prusik_atproto::K256Signer;
    use prusik_testutil::{ManualClock, MockHttpClient, ok_json_response};
    use serde_json::json;
    use url::Url;

    use super::*;

    fn make_ed25519_authorized_key(seed: u8) -> String {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(11u32).to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(&[seed; 32]);
        format!("ssh-ed25519 {} test@prusik", STANDARD.encode(blob))
    }

    #[test]
    fn owner_claim_distinguishes_dids_handles_and_git_username() {
        assert!(matches!(
            OwnerClaim::parse("did:plc:alice123"),
            Some(OwnerClaim::Did(_))
        ));
        assert!(matches!(
            OwnerClaim::parse("so1ve.dev"),
            Some(OwnerClaim::Handle(_))
        ));
        assert_eq!(OwnerClaim::parse("git"), None);
        assert_eq!(OwnerClaim::parse("did:invalid"), None);
    }

    #[tokio::test]
    async fn identity_key_resolver_caches_pds_keys_for_30_seconds() {
        let signer = K256Signer::from_slice(&[4u8; 32]).unwrap();
        let did = AccountDid::new("did:plc:alicekeycache123456").unwrap();
        let key_line = make_ed25519_authorized_key(0x55);

        let http = Arc::new(MockHttpClient::new());
        http.register_did_actor(
            did.as_str(),
            "alice.example.com",
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        http.set_handler(move |req| {
            req.url
                .path()
                .ends_with("com.atproto.repo.listRecords")
                .then(|| {
                    let query = req.url.query().unwrap_or("");
                    let records = if query.contains("org.tangled.key.sshKey") {
                        json!({
                            "records": [{ "value": { "publicKey": key_line } }]
                        })
                    } else {
                        json!({ "records": [] })
                    };
                    Ok(ok_json_response(&records))
                })
        });

        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000));
        let identities = Arc::new(IdentityCache::new(
            Url::parse("https://plc.directory").unwrap(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let resolver = IdentityKeyResolver::new(
            identities,
            Arc::clone(&http) as Arc<dyn HttpClient>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let claim = OwnerClaim::Did(did);
        let (id1, keys1) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(id1.did.as_str(), "did:plc:alicekeycache123456");
        assert_eq!(keys1.len(), 1);
        let reqs_after_first = http.recorded_requests().len();

        // Within 30s TTL: zero additional HTTP requests
        clock.advance_secs(29);
        let (_id2, keys2) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(keys2, keys1);
        assert_eq!(http.recorded_requests().len(), reqs_after_first);

        // Past 30s TTL: re-fetches PDS keys
        clock.advance_secs(2);
        let (_id3, keys3) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(keys3, keys1);
        assert!(http.recorded_requests().len() > reqs_after_first);
    }
}
