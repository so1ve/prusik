use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use url::Url;

use crate::{BoxFuture, MaybeSend, PortError};

/// Outbound HTTP request dispatched through [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

impl HttpRequest {
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    pub fn post(url: Url, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            url,
            headers: HeaderMap::new(),
            body: Some(body),
        }
    }
}

/// Outbound HTTP response returned by [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Outbound HTTP client port (Cloudflare `fetch` in WASM; SSRF-guarded
/// `reqwest` on native).
pub trait HttpClient: MaybeSend + 'static {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>>;
}

impl<T: HttpClient + ?Sized> HttpClient for Arc<T> {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        (**self).execute(req)
    }
}

/// Wall-clock time source.
pub trait Clock: MaybeSend + 'static {
    fn now_unix_micros(&self) -> u64;

    fn now_unix_seconds(&self) -> i64 {
        (self.now_unix_micros() / 1_000_000) as i64
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now_unix_micros(&self) -> u64 {
        (**self).now_unix_micros()
    }

    fn now_unix_seconds(&self) -> i64 {
        (**self).now_unix_seconds()
    }
}

/// Cryptographic randomness source.
pub trait Entropy: MaybeSend + 'static {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError>;
}

impl<T: Entropy + ?Sized> Entropy for Arc<T> {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        (**self).fill_bytes(dest)
    }
}

/// secp256k1 ECDSA signing port used for ATProto repository commits and PLC
/// operations.
pub trait Signer: MaybeSend + 'static {
    /// Signs `message` (hashing with SHA-256) and returns the canonical low-S
    /// 64-byte compact `R || S` ECDSA signature.
    fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], PortError>;

    /// Returns the 33-byte compressed SEC1 secp256k1 public key.
    fn public_key_compressed(&self) -> [u8; 33];
}

impl<T: Signer + ?Sized> Signer for Arc<T> {
    fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], PortError> {
        (**self).sign_secp256k1(message)
    }

    fn public_key_compressed(&self) -> [u8; 33] {
        (**self).public_key_compressed()
    }
}

/// Deterministic controllable [`Clock`] for tests.
#[derive(Debug)]
pub struct ManualClock {
    micros: AtomicU64,
}

impl ManualClock {
    pub fn new(start_micros: u64) -> Self {
        Self {
            micros: AtomicU64::new(start_micros),
        }
    }

    pub fn advance_micros(&self, delta: u64) {
        self.micros.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn advance_secs(&self, secs: u64) {
        self.advance_micros(secs.saturating_mul(1_000_000));
    }

    pub fn set_micros(&self, micros: u64) {
        self.micros.store(micros, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_micros(&self) -> u64 {
        self.micros.load(Ordering::SeqCst)
    }
}

const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Deterministic PRNG implementing [`Entropy`] for reproducible tests.
#[derive(Debug)]
pub struct SeededEntropy {
    state: AtomicU64,
}

impl SeededEntropy {
    pub fn new(seed: u64) -> Self {
        Self {
            state: AtomicU64::new(seed),
        }
    }

    fn next_u64(&self) -> u64 {
        let z = self
            .state
            .fetch_add(GOLDEN_GAMMA, Ordering::SeqCst)
            .wrapping_add(GOLDEN_GAMMA);
        splitmix64(z)
    }
}

impl Entropy for SeededEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ComputeOffload, FirehoseHub, GitMetaReader, GitObjectReader, ObjectStore, RegistryStore,
        RepoMetaStore,
    };

    #[test]
    fn traits_are_object_safe() {
        fn assert_obj_safe<T: ?Sized>() {}
        assert_obj_safe::<dyn ObjectStore>();
        assert_obj_safe::<dyn GitMetaReader>();
        assert_obj_safe::<dyn GitObjectReader>();
        assert_obj_safe::<dyn RepoMetaStore>();
        assert_obj_safe::<dyn RegistryStore>();
        assert_obj_safe::<dyn FirehoseHub>();
        assert_obj_safe::<dyn ComputeOffload>();
        assert_obj_safe::<dyn HttpClient>();
        assert_obj_safe::<dyn Clock>();
        assert_obj_safe::<dyn Entropy>();
        assert_obj_safe::<dyn Signer>();
    }

    #[test]
    fn manual_clock_tracks_micros_and_seconds() {
        let clock = Arc::new(ManualClock::new(1_500_000));
        let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        assert_eq!(dyn_clock.now_unix_micros(), 1_500_000);
        assert_eq!(dyn_clock.now_unix_seconds(), 1);
        clock.advance_secs(5);
        assert_eq!(dyn_clock.now_unix_seconds(), 6);
    }

    #[test]
    fn seeded_entropy_is_reproducible() {
        let a = SeededEntropy::new(42);
        let b = SeededEntropy::new(42);
        let mut buf_a = [0u8; 32];
        let mut buf_b = [0u8; 32];
        a.fill_bytes(&mut buf_a).unwrap();
        b.fill_bytes(&mut buf_b).unwrap();
        assert_eq!(buf_a, buf_b);
        assert!(buf_a.iter().any(|&x| x != 0));
    }
}
