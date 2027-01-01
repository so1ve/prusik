use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::TryStreamExt;
use prusik_ports::ssrf::{is_blocked_ip, validate_outbound_url};
use prusik_ports::{
    Clock, Entropy, HttpClient, HttpRequest, HttpResponse, PortError, portable_async_trait,
};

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
    /// fetch and pack-streaming timeouts fitting inside the 290s Worker
    /// compute-offload wall-clock budget).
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
        if self.block_private_addresses {
            validate_outbound_url(&req.url, false)?;
        } else if !matches!(req.url.scheme(), "http" | "https") {
            return Err(PortError::InvalidInput(format!(
                "unsupported URL scheme {:?}",
                req.url.scheme()
            )));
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
    use url::Url;

    use super::*;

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
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{}",
                    "x".repeat(32)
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

        assert_eq!(
            client
                .execute(HttpRequest::get(url.clone()))
                .await
                .unwrap_err(),
            PortError::TooLarge { limit: 16 }
        );
        assert_eq!(
            client
                .execute(HttpRequest::get(url.clone()).with_max_response_bytes(64))
                .await
                .unwrap()
                .body
                .len(),
            32
        );
        assert_eq!(
            client
                .execute(HttpRequest::get(url).with_max_response_bytes(8))
                .await
                .unwrap_err(),
            PortError::TooLarge { limit: 8 }
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn reqwest_client_blocks_loopback_literal_and_non_http_schemes() {
        let client = ReqwestHttpClient::new(HttpLimits::default()).unwrap();
        for url in ["http://127.0.0.1:9/", "http://localhost:9/"] {
            assert!(matches!(
                client
                    .execute(HttpRequest::get(Url::parse(url).unwrap()))
                    .await
                    .unwrap_err(),
                PortError::BlockedHost(_)
            ));
        }

        assert!(matches!(
            client
                .execute(HttpRequest::get(Url::parse("file:///etc/passwd").unwrap()))
                .await
                .unwrap_err(),
            PortError::InvalidInput(_)
        ));
    }
}
