use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::TryStreamExt;
use prusik_ports::{
    Clock, Entropy, HttpClient, HttpRequest, HttpResponse, PortError, portable_async_trait,
};
use url::{Host, Url};

/// Returns `true` if `ip` belongs to a non-public, loopback, link-local,
/// RFC1918, CGNAT, documentation, multicast, transition, or cloud metadata
/// address range (kept in prefix-for-prefix parity with `worker/src/ssrf.ts`).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_v4(v4);
            }
            is_non_public_v6(v6)
        }
    }
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast() // ff00::/8
        || seg[0..6] == [0, 0, 0, 0, 0, 0] // ::/96 (::, ::1, deprecated IPv4-compatible)
        || seg[0..6] == [0, 0, 0, 0, 0xffff, 0] // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0]) // 64:ff9b::/96 (RFC 6052 NAT64 well-known)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48 (RFC 8215 NAT64 local-use)
        || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0]) // 100::/64 (RFC 6666 discard-only)
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 (RFC 4380 Teredo)
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // 2001:2::/48 (RFC 5180 benchmarking)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010) // 2001:10::/28 (RFC 4843 ORCHID)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020) // 2001:20::/28 (RFC 7343 ORCHIDv2)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 (RFC 3849 documentation)
        || seg[0] == 0x2002 // 2002::/16 (RFC 3056 6to4)
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000) // 3fff::/20 (RFC 9637 documentation)
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 (RFC 4193 unique local)
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 (RFC 4291 link-local)
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 (RFC 3879 deprecated site-local)
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
}

#[derive(Debug)]
struct BlockedDnsError(String);

impl fmt::Display for BlockedDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host {} resolved to non-public address", self.0)
    }
}

impl Error for BlockedDnsError {}

struct GuardedResolver;

async fn resolve_guarded(
    name: reqwest::dns::Name,
) -> Result<reqwest::dns::Addrs, Box<dyn Error + Send + Sync>> {
    let host = name.as_str().to_owned();
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
    if resolved.is_empty() {
        return Err(Box::<dyn Error + Send + Sync>::from(format!(
            "{host} resolved to no addresses"
        )));
    }
    if resolved.iter().any(|addr| is_blocked_ip(addr.ip())) {
        return Err(Box::new(BlockedDnsError(host)));
    }
    Ok(Box::new(resolved.into_iter()) as reqwest::dns::Addrs)
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(resolve_guarded(name))
    }
}

/// Resource and SSRF protection limits for [`ReqwestHttpClient`].
#[derive(Debug, Clone, Copy)]
pub struct HttpLimits {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: u64,
    pub block_private_addresses: bool,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(60),
            max_response_bytes: 16 * 1024 * 1024,
            block_private_addresses: true,
        }
    }
}

impl HttpLimits {
    /// Default outbound HTTP limits for `prusik compute` nodes (longer remote
    /// fetch and pack-streaming timeouts fitting inside the 290s Worker / 300s
    /// `HttpComputeOffload` wall-clock budget).
    pub const fn compute_default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(285),
            max_response_bytes: 16 * 1024 * 1024,
            block_private_addresses: true,
        }
    }
}

/// Native [`HttpClient`] built on `reqwest` with SSRF protection and bounded
/// response reads.
#[derive(Clone, Debug)]
pub struct ReqwestHttpClient {
    client: reqwest::Client,
    max_response_bytes: u64,
    block_private_addresses: bool,
}

impl ReqwestHttpClient {
    pub fn new(limits: HttpLimits) -> Result<Self, PortError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(limits.connect_timeout)
            .read_timeout(limits.read_timeout)
            .timeout(limits.request_timeout)
            .redirect(reqwest::redirect::Policy::none());
        if limits.block_private_addresses {
            builder = builder.dns_resolver(Arc::new(GuardedResolver));
        }
        let client = builder
            .build()
            .map_err(|e| PortError::Internal(format!("failed to build reqwest client: {e}")))?;
        Ok(Self {
            client,
            max_response_bytes: limits.max_response_bytes,
            block_private_addresses: limits.block_private_addresses,
        })
    }
}

fn blocked_literal(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Ipv4(ip) if is_blocked_ip(IpAddr::V4(ip)) => Some(ip.to_string()),
        Host::Ipv6(ip) if is_blocked_ip(IpAddr::V6(ip)) => Some(ip.to_string()),
        _ => None,
    }
}

fn map_reqwest_err(err: &reqwest::Error) -> PortError {
    let mut source = err.source();
    while let Some(cur) = source {
        if let Some(blocked) = cur.downcast_ref::<BlockedDnsError>() {
            return PortError::BlockedHost(blocked.0.clone());
        }
        source = cur.source();
    }
    if err.is_timeout() {
        PortError::Timeout(err.to_string())
    } else {
        PortError::Unavailable(err.to_string())
    }
}

#[portable_async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        let limit = req.max_response_bytes.unwrap_or(self.max_response_bytes);
        if !matches!(req.url.scheme(), "http" | "https") {
            return Err(PortError::InvalidInput(format!(
                "unsupported URL scheme {:?}",
                req.url.scheme()
            )));
        }
        if self.block_private_addresses
            && let Some(host) = blocked_literal(&req.url)
        {
            return Err(PortError::BlockedHost(host));
        }
        let mut builder = self
            .client
            .request(req.method, req.url)
            .headers(req.headers);
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        let resp = builder.send().await.map_err(|e| map_reqwest_err(&e))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if resp.content_length().is_some_and(|len| len > limit) {
            return Err(PortError::TooLarge { limit });
        }
        let body = resp
            .bytes_stream()
            .map_err(|e| map_reqwest_err(&e))
            .try_fold(Vec::new(), |mut acc, chunk| async move {
                if (acc.len() as u64).saturating_add(chunk.len() as u64) > limit {
                    return Err(PortError::TooLarge { limit });
                }
                acc.extend_from_slice(&chunk);
                Ok(acc)
            })
            .await?;
        Ok(HttpResponse {
            status,
            headers,
            body: Bytes::from(body),
        })
    }
}

/// System wall-clock implementation of [`Clock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64
    }
}

/// OS cryptographic randomness implementation of [`Entropy`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        getrandom::fill(dest).map_err(|e| PortError::Internal(format!("OS entropy failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_internal_ranges_and_allows_public_ips() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "::1.1.1.1",
            // Newly synced IPv6 prefixes matching worker/src/ssrf.ts:
            "::ffff:0:0:1",      // ::ffff:0:0:0/96 (RFC 2765 SIIT)
            "64:ff9b::1.1.1.1",  // 64:ff9b::/96 (RFC 6052 NAT64 well-known)
            "64:ff9b:1::1",      // 64:ff9b:1::/48 (RFC 8215 NAT64 local-use)
            "100::1",            // 100::/64 (RFC 6666 discard-only)
            "2001::1",           // 2001::/32 (RFC 4380 Teredo)
            "2001:2::1",         // 2001:2::/48 (RFC 5180 benchmarking)
            "2001:2:0:ffff::1",  // 2001:2::/48 upper bound
            "2001:10::1",        // 2001:10::/28 (RFC 4843 ORCHID)
            "2001:1f:ffff::1",   // 2001:10::/28 upper bound
            "2001:20::1",        // 2001:20::/28 (RFC 7343 ORCHIDv2)
            "2001:2f:ffff::1",   // 2001:20::/28 upper bound
            "2001:db8::1",       // 2001:db8::/32 (RFC 3849 documentation)
            "2002:0101:0101::1", // 2002::/16 (RFC 3056 6to4)
            "3fff::1",           // 3fff::/20 (RFC 9637 documentation)
            "3fff:0fff:ffff::1", // 3fff::/20 upper bound
            "fd00::1",           // fc00::/7 (ULA)
            "fe80::1",           // fe80::/10 (link-local)
            "fec0::1",           // fec0::/10 (RFC 3879 deprecated site-local)
            "feff:ffff::1",      // fec0::/10 upper bound
            "ff02::1",           // ff00::/8 (multicast)
        ] {
            assert!(is_blocked_ip(blocked.parse().unwrap()), "{blocked}");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "::ffff:1.1.1.1",
            "2606:4700:4700::1111",
            "2001:2:1::1",
            "2001:30::1",
            "3fff:1000::1",
        ] {
            assert!(!is_blocked_ip(allowed.parse().unwrap()), "{allowed}");
        }
    }

    #[tokio::test]
    async fn reqwest_client_honors_per_request_max_response_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let payload = "x".repeat(32);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = ReqwestHttpClient::new(HttpLimits {
            max_response_bytes: 16,
            block_private_addresses: false,
            ..HttpLimits::default()
        })
        .unwrap();
        let url = Url::parse(&format!("http://{addr}/pack")).unwrap();

        // Default limit (16 bytes) rejects the 32-byte body.
        let err_default = client
            .execute(HttpRequest::get(url.clone()))
            .await
            .unwrap_err();
        assert_eq!(err_default, PortError::TooLarge { limit: 16 });

        // Per-request override raises the cap to 64 bytes -> succeeds.
        let ok = client
            .execute(HttpRequest::get(url.clone()).with_max_response_bytes(64))
            .await
            .unwrap();
        assert_eq!(ok.body.len(), 32);

        // Per-request override can also tighten the cap below default.
        let err_tight = client
            .execute(HttpRequest::get(url).with_max_response_bytes(8))
            .await
            .unwrap_err();
        assert_eq!(err_tight, PortError::TooLarge { limit: 8 });

        server.await.unwrap();
    }

    #[tokio::test]
    async fn reqwest_client_blocks_loopback_literal_and_non_http_schemes() {
        let client = ReqwestHttpClient::new(HttpLimits::default()).unwrap();
        let err = client
            .execute(HttpRequest::get(Url::parse("http://127.0.0.1:9/").unwrap()))
            .await
            .unwrap_err();
        assert!(matches!(err, PortError::BlockedHost(_)));

        let err_dns = client
            .execute(HttpRequest::get(Url::parse("http://localhost:9/").unwrap()))
            .await
            .unwrap_err();
        assert!(matches!(err_dns, PortError::BlockedHost(_)));

        let err_scheme = client
            .execute(HttpRequest::get(Url::parse("file:///etc/passwd").unwrap()))
            .await
            .unwrap_err();
        assert!(matches!(err_scheme, PortError::InvalidInput(_)));
    }

    #[test]
    fn http_limits_compute_default_has_extended_timeouts_and_ssrf_guard() {
        let limits = HttpLimits::compute_default();
        assert_eq!(limits.connect_timeout, Duration::from_secs(10));
        assert_eq!(limits.read_timeout, Duration::from_secs(60));
        assert_eq!(limits.request_timeout, Duration::from_secs(285));
        assert_eq!(limits.max_response_bytes, 16 * 1024 * 1024);
        assert!(limits.block_private_addresses);
    }
}
