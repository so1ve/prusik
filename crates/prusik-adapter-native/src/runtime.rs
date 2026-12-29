use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::TryStreamExt;
use prusik_ports::{
    BoxFuture, ByteStream, Clock, CompactionRequest, CompactionSummary, ComputeOffload, Entropy,
    HeavyIngestRequest, HeavyReadRequest, HttpClient, HttpRequest, HttpResponse, PortError,
    PreparedPackSummary,
};
use url::{Host, Url};

/// Returns `true` if `ip` belongs to a non-public, loopback, link-local,
/// RFC1918, CGNAT, documentation, multicast, or cloud metadata address range.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => match embedded_ipv4(v6) {
            Some(v4) => is_blocked_v4(v4),
            None => {
                let seg = v6.segments();
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (seg[0] & 0xfe00) == 0xfc00
                    || (seg[0] & 0xffc0) == 0xfe80
                    || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                    || (seg[0] == 0x2001 && seg[1] == 0x0000)
                    || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0])
            }
        },
    }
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

fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    let seg = v6.segments();
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d) excluding :: and ::1
    if seg[0..6] == [0, 0, 0, 0, 0, 0] && (seg[6] != 0 || seg[7] > 1) {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        ));
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        ));
    }
    None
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

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(Box::<dyn Error + Send + Sync>::from(format!(
                    "{host} resolved to no addresses"
                )));
            }
            if resolved.iter().any(|addr| is_blocked_ip(addr.ip())) {
                return Err(Box::new(BlockedDnsError(host)));
            }
            Ok(Box::new(resolved.into_iter()) as reqwest::dns::Addrs)
        })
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

impl HttpClient for ReqwestHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        let client = self.client.clone();
        let limit = self.max_response_bytes;
        let guard = self.block_private_addresses;
        Box::pin(async move {
            if !matches!(req.url.scheme(), "http" | "https") {
                return Err(PortError::InvalidInput(format!(
                    "unsupported URL scheme {:?}",
                    req.url.scheme()
                )));
            }
            if guard && let Some(host) = blocked_literal(&req.url) {
                return Err(PortError::BlockedHost(host));
            }
            let mut builder = client.request(req.method, req.url).headers(req.headers);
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
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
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

/// Native placeholder [`ComputeOffload`] hook (native servers run Git work
/// inline without offload).
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalComputeOffload;

impl ComputeOffload for LocalComputeOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        _req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "native server handles pack ingestion inline without remote offload".into(),
            ))
        })
    }

    fn run_compaction<'a>(
        &'a self,
        _req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "compaction offload not configured on local stub".into(),
            ))
        })
    }

    fn run_heavy_read<'a>(
        &'a self,
        _req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "native server handles reads inline without remote offload".into(),
            ))
        })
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
            "2001:db8::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(is_blocked_ip(blocked.parse().unwrap()), "{blocked}");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!is_blocked_ip(allowed.parse().unwrap()), "{allowed}");
        }
    }

    #[tokio::test]
    async fn reqwest_client_blocks_loopback_literal_and_runtime_primitives_work() {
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

        let t1 = SystemClock.now_unix_micros();
        let t2 = SystemClock.now_unix_micros();
        assert!(t2 >= t1 && t1 > 0);

        let mut buf = [0u8; 32];
        OsEntropy.fill_bytes(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0));
    }
}
