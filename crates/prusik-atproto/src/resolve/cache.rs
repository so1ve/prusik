use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use prusik_ports::{Clock, HttpClient};
use prusik_types::{AccountDid, Handle};
use url::Url;

use super::did_doc::{ResolvedIdentity, resolve_did};
use super::handle::resolve_handle_did;
use crate::AtprotoError;

const DEFAULT_POSITIVE_TTL_SECS: i64 = 300;
const DEFAULT_NEGATIVE_TTL_SECS: i64 = 30;
const DEFAULT_MAX_ENTRIES: usize = 4096;

#[derive(Clone)]
enum CachedOutcome<T> {
    Found(T),
    Negative,
}

struct TtlEntry<V> {
    value: V,
    expires_at_secs: i64,
}

struct TtlMap<K, V> {
    entries: HashMap<K, TtlEntry<V>>,
    max_entries: usize,
}

impl<K: Eq + Hash, V: Clone> TtlMap<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
        }
    }

    fn get(&self, key: &K, now_secs: i64) -> Option<V> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires_at_secs > now_secs)
            .map(|entry| entry.value.clone())
    }

    fn insert(&mut self, key: K, value: V, expires_at_secs: i64, now_secs: i64) {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, entry| entry.expires_at_secs > now_secs);
            if self.entries.len() >= self.max_entries {
                self.entries.clear();
            }
        }

        if self.max_entries > 0 {
            self.entries.insert(
                key,
                TtlEntry {
                    value,
                    expires_at_secs,
                },
            );
        }
    }
}

/// Portable, lock-light TTL cache for DID documents and handle resolutions.
///
/// Works identically on native multi-threaded runtimes and
/// `wasm32-unknown-unknown`.
pub struct IdentityCache {
    plc_directory: Url,
    clock: Arc<dyn Clock>,
    dids: Mutex<TtlMap<AccountDid, CachedOutcome<ResolvedIdentity>>>,
    handles: Mutex<TtlMap<Handle, CachedOutcome<AccountDid>>>,
}

impl IdentityCache {
    pub fn new(plc_directory: Url, clock: Arc<dyn Clock>) -> Self {
        Self {
            plc_directory,
            clock,
            dids: Mutex::new(TtlMap::new(DEFAULT_MAX_ENTRIES)),
            handles: Mutex::new(TtlMap::new(DEFAULT_MAX_ENTRIES)),
        }
    }

    pub fn now_unix_seconds(&self) -> i64 {
        self.clock.now_unix_seconds()
    }

    fn cache_positive<K: Eq + Hash, V: Clone>(
        &self,
        map: &Mutex<TtlMap<K, CachedOutcome<V>>>,
        key: K,
        value: V,
    ) {
        let now = self.clock.now_unix_seconds();
        map.lock().unwrap().insert(
            key,
            CachedOutcome::Found(value),
            now.saturating_add(DEFAULT_POSITIVE_TTL_SECS),
            now,
        );
    }

    fn cache_negative<K: Eq + Hash, V: Clone>(
        &self,
        map: &Mutex<TtlMap<K, CachedOutcome<V>>>,
        key: K,
    ) {
        let now = self.clock.now_unix_seconds();
        map.lock().unwrap().insert(
            key,
            CachedOutcome::Negative,
            now.saturating_add(DEFAULT_NEGATIVE_TTL_SECS),
            now,
        );
    }

    async fn resolve_with_cache_status(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<(ResolvedIdentity, bool), AtprotoError> {
        let now = self.clock.now_unix_seconds();
        if let Some(outcome) = self.dids.lock().unwrap().get(did, now) {
            return match outcome {
                CachedOutcome::Found(identity) => Ok((identity, true)),
                CachedOutcome::Negative => {
                    Err(AtprotoError::NegativelyCached(did.as_str().to_owned()))
                }
            };
        }

        self.refresh(http, did).await.map(|id| (id, false))
    }

    /// Resolves `did` using the TTL cache, fetching from PLC / `did:web` on
    /// miss or expiry.
    pub async fn resolve(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        self.resolve_with_cache_status(http, did)
            .await
            .map(|(identity, _)| identity)
    }

    /// Bypasses the cache and fetches a fresh DID document (used on JWT
    /// verification failure to handle signing key rotation).
    pub async fn refresh(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        match resolve_did(http, &self.plc_directory, did).await {
            Ok(identity) => {
                self.cache_positive(&self.dids, did.clone(), identity.clone());
                Ok(identity)
            }
            Err(err) => {
                if err.warrants_negative_cache() {
                    self.cache_negative(&self.dids, did.clone());
                }

                Err(err)
            }
        }
    }

    /// Resolves and bidirectionally verifies a handle, caching the handle ->
    /// DID mapping.
    pub async fn resolve_handle(
        &self,
        http: &dyn HttpClient,
        handle: &Handle,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        let now = self.clock.now_unix_seconds();
        let cached_did = self.handles.lock().unwrap().get(handle, now);
        let (did, handle_was_cached) = match cached_did {
            Some(CachedOutcome::Found(did)) => (did, true),
            Some(CachedOutcome::Negative) => {
                return Err(AtprotoError::NegativelyCached(handle.as_str().to_owned()));
            }
            None => match resolve_handle_did(http, handle).await {
                Ok(did) => (did, false),
                Err(err) => {
                    if err.warrants_negative_cache() {
                        self.cache_negative(&self.handles, handle.clone());
                    }

                    return Err(err);
                }
            },
        };

        let (mut identity, did_from_cache) = self.resolve_with_cache_status(http, &did).await?;
        if !identity.claims_handle(handle) && did_from_cache {
            identity = self.refresh(http, &did).await?;
        }
        if !identity.claims_handle(handle) {
            self.cache_negative(&self.handles, handle.clone());
            return Err(AtprotoError::Resolution(format!(
                "handle {handle} resolved to {did} which does not claim it"
            )));
        }

        if !handle_was_cached {
            self.cache_positive(&self.handles, handle.clone(), did);
        }

        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use prusik_testutil::{ManualClock, MockHttpClient};

    use super::*;

    #[test]
    fn identity_cache_bounds_dids_and_handles() {
        futures::executor::block_on(async {
            let bounded = IdentityCache::new(
                Url::parse("https://plc.directory").unwrap(),
                Arc::new(ManualClock::new(2_000_000_000)),
            );
            bounded.dids.lock().unwrap().max_entries = 2;
            bounded.handles.lock().unwrap().max_entries = 2;
            let empty = MockHttpClient::new();

            for i in 0..4 {
                let _ = bounded
                    .resolve(
                        &empty,
                        &AccountDid::new(format!("did:plc:absent{i}")).unwrap(),
                    )
                    .await;
                let _ = bounded
                    .resolve_handle(
                        &empty,
                        &Handle::new(format!("absent{i}.example.com")).unwrap(),
                    )
                    .await;
                assert!(
                    bounded.dids.lock().unwrap().entries.len() <= 2
                        && bounded.handles.lock().unwrap().entries.len() <= 2
                );
            }

            let n = empty.recorded_requests().len();
            let h3 = Handle::new("absent3.example.com").unwrap();
            assert!(matches!(
                bounded.resolve_handle(&empty, &h3).await.unwrap_err(),
                AtprotoError::NegativelyCached(_)
            ));
            assert_eq!(empty.recorded_requests().len(), n);
        });
    }
}
