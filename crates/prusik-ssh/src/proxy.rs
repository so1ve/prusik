//! PROXY protocol v1 reader and trusted-proxy CIDR allowlist.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_V1_HEADER: usize = 107;

/// Returned when a trusted proxy sends an invalid or spoofed PROXY protocol v1
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedProxyHeader;

/// Allowlist of proxy IPs and CIDR ranges permitted to send PROXY protocol v1
/// headers on inbound SSH TCP connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    /// Parses a sequence of IP addresses or CIDR ranges (e.g. `127.0.0.1`,
    /// `172.16.0.0/12`, `fdaa::/16`). Blank entries are ignored.
    pub fn parse_entries<I, S>(entries: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nets = Vec::new();
        for raw in entries {
            let trimmed = raw.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            let net = if trimmed.contains('/') {
                trimmed
                    .parse::<IpNet>()
                    .map_err(|err| format!("invalid proxy CIDR {trimmed:?}: {err}"))?
            } else {
                let ip = trimmed
                    .parse::<IpAddr>()
                    .map_err(|err| format!("invalid proxy IP {trimmed:?}: {err}"))?;
                IpNet::from(ip.to_canonical())
            };
            nets.push(net);
        }

        Ok(Self { nets })
    }

    /// Returns `true` if no trusted proxies are configured.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Returns `true` if `ip` (canonicalized from IPv4-mapped IPv6) matches
    /// any configured trusted proxy IP or CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.nets.iter().any(|net| net.contains(&canonical))
    }
}

/// Consumes a PROXY protocol v1 header if the stream starts with `'P'` and
/// returns the parsed source client IP.
///
/// Leaves the stream untouched when the connection begins with another byte
/// (such as `SSH-2.0-...`) or when no byte arrives within 5 seconds (some SSH
/// clients wait for the server banner first). Rejects malformed or truncated
/// headers starting with `'P'` so a misbehaving proxy connection is dropped
/// immediately.
pub async fn read_v1(stream: &mut TcpStream) -> Result<Option<IpAddr>, MalformedProxyHeader> {
    let mut peek_buf = [0u8; MAX_V1_HEADER];
    let first_n = match tokio::time::timeout(HEADER_TIMEOUT, stream.peek(&mut peek_buf)).await {
        Ok(Ok(n)) if n > 0 && peek_buf[0] == b'P' => n,
        _ => return Ok(None),
    };

    let mut line = Vec::with_capacity(MAX_V1_HEADER);
    let read = async {
        let mut peeked = Some(first_n);
        while line.len() < MAX_V1_HEADER {
            let got = match peeked.take() {
                Some(n) => n,
                None => {
                    let remaining = MAX_V1_HEADER - line.len();
                    stream
                        .peek(&mut peek_buf[..remaining])
                        .await
                        .map_err(|_| MalformedProxyHeader)?
                }
            };
            if got == 0 {
                return Err(MalformedProxyHeader);
            }
            let take = if line.ends_with(b"\r") && peek_buf[0] == b'\n' {
                1
            } else if let Some(pos) = peek_buf[..got].windows(2).position(|w| w == b"\r\n") {
                pos + 2
            } else {
                got
            };
            let old_len = line.len();
            line.resize(old_len + take, 0);
            stream
                .read_exact(&mut line[old_len..])
                .await
                .map_err(|_| MalformedProxyHeader)?;
            if line.ends_with(b"\r\n") {
                return Ok(());
            }
        }
        Err(MalformedProxyHeader)
    };
    tokio::time::timeout(HEADER_TIMEOUT, read)
        .await
        .map_err(|_| MalformedProxyHeader)??;

    parse_v1(&line)
}

/// Parses a single PROXY protocol v1 header line terminated by `\r\n`.
fn parse_v1(line: &[u8]) -> Result<Option<IpAddr>, MalformedProxyHeader> {
    if line.len() > MAX_V1_HEADER {
        return Err(MalformedProxyHeader);
    }
    let text = std::str::from_utf8(line)
        .ok()
        .and_then(|s| s.strip_suffix("\r\n"))
        .ok_or(MalformedProxyHeader)?;

    let mut fields = text.split(' ');
    match (fields.next(), fields.next()) {
        (Some("PROXY"), Some("UNKNOWN")) => Ok(None),
        (Some("PROXY"), Some("TCP4")) => {
            let src = fields
                .next()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _dst = fields
                .next()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _sport = fields
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _dport = fields
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(MalformedProxyHeader)?;
            if fields.next().is_some() {
                return Err(MalformedProxyHeader);
            }

            Ok(Some(IpAddr::V4(src)))
        }
        (Some("PROXY"), Some("TCP6")) => {
            let src = fields
                .next()
                .and_then(|s| s.parse::<Ipv6Addr>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _dst = fields
                .next()
                .and_then(|s| s.parse::<Ipv6Addr>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _sport = fields
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(MalformedProxyHeader)?;
            let _dport = fields
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(MalformedProxyHeader)?;
            if fields.next().is_some() {
                return Err(MalformedProxyHeader);
            }

            Ok(Some(IpAddr::V6(src).to_canonical()))
        }
        _ => Err(MalformedProxyHeader),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn trusted_proxies_matches_ips_cidrs_and_ipv4_mapped_v6() {
        let proxies =
            TrustedProxies::parse_entries(["127.0.0.1", "172.16.0.0/12", "fdaa::/16", ""]).unwrap();
        assert!(proxies.contains(ip("127.0.0.1")));
        assert!(proxies.contains(ip("::ffff:127.0.0.1")));
        assert!(proxies.contains(ip("172.19.1.42")));
        assert!(proxies.contains(ip("fdaa:0:1::2")));
        assert!(!proxies.contains(ip("198.51.100.7")));
        assert!(!proxies.contains(ip("2001:db8::1")));

        assert!(TrustedProxies::parse_entries(["not-an-ip"]).is_err());
        assert!(TrustedProxies::parse_entries(["10.0.0.0/99"]).is_err());
    }

    #[test]
    fn parse_v1_validates_tcp4_tcp6_unknown_and_rejects_malformed() {
        assert_eq!(
            parse_v1(b"PROXY TCP4 198.51.100.4 203.0.113.1 51234 22\r\n"),
            Ok(Some(ip("198.51.100.4")))
        );
        assert_eq!(
            parse_v1(b"PROXY TCP6 2001:db8::4 2001:db8::1 51234 22\r\n"),
            Ok(Some(ip("2001:db8::4")))
        );
        assert_eq!(parse_v1(b"PROXY UNKNOWN\r\n"), Ok(None));
        assert_eq!(
            parse_v1(b"PROXY UNKNOWN ffff::1 ffff::2 1234 22\r\n"),
            Ok(None)
        );

        for bad in [
            &b"PROXY TCP4 198.51.100.4 203.0.113.1 51234 22"[..],
            b"PROXY TCP4 2001:db8::4 2001:db8::1 51234 22\r\n",
            b"PROXY TCP6 198.51.100.4 203.0.113.1 51234 22\r\n",
            b"PROXY TCP4 198.51.100.4 203.0.113.1 70000 22\r\n",
            b"PROXY TCP4 198.51.100.4 203.0.113.1 51234 22 extra\r\n",
            b"PROXY TCP4 198.51.100.4\r\n",
            b"PROXY UDP4 198.51.100.4 203.0.113.1 51234 22\r\n",
            b"PRAXY TCP4 198.51.100.4 203.0.113.1 51234 22\r\n",
        ] {
            assert_eq!(parse_v1(bad), Err(MalformedProxyHeader), "{bad:?}");
        }
    }

    async fn stream_with(payload: &[u8]) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(payload).await.unwrap();
        client.shutdown().await.unwrap();
        listener.accept().await.unwrap().0
    }

    #[tokio::test]
    async fn read_v1_consumes_header_only_and_leaves_plain_ssh_untouched() {
        let mut stream =
            stream_with(b"PROXY TCP4 198.51.100.4 203.0.113.1 51234 22\r\nSSH-2.0-OpenSSH\r\n")
                .await;
        assert_eq!(read_v1(&mut stream).await, Ok(Some(ip("198.51.100.4"))));
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"SSH-2.0-OpenSSH\r\n");

        // Fragmented write splitting `\r` and `\n` across segments must also
        // leave trailing SSH bytes intact.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"PROXY TCP4 198.51.100.9 203.0.113.1 51234 22\r")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(b"\nSSH-2.0-Split\r\n").await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut split_stream = listener.accept().await.unwrap().0;
        assert_eq!(
            read_v1(&mut split_stream).await,
            Ok(Some(ip("198.51.100.9")))
        );
        let mut split_rest = Vec::new();
        split_stream.read_to_end(&mut split_rest).await.unwrap();
        assert_eq!(split_rest, b"SSH-2.0-Split\r\n");
        writer.await.unwrap();

        let mut plain = stream_with(b"SSH-2.0-OpenSSH\r\n").await;
        assert_eq!(read_v1(&mut plain).await, Ok(None));
        let mut plain_rest = Vec::new();
        plain.read_to_end(&mut plain_rest).await.unwrap();
        assert_eq!(plain_rest, b"SSH-2.0-OpenSSH\r\n");
    }

    #[tokio::test]
    async fn read_v1_rejects_malformed_truncated_and_overlong_p_headers_on_tcp_wire() {
        let overlong = format!("PROXY TCP4 {}\r\n", "1".repeat(MAX_V1_HEADER));
        for payload in [
            b"PROXY BAD\r\n".as_slice(),
            b"PROXY TCP4 198.51.100.4".as_slice(),
            b"PRAXY TCP4 198.51.100.4 203.0.113.1 51234 22\r\n".as_slice(),
            overlong.as_bytes(),
        ] {
            let mut server = stream_with(payload).await;
            assert_eq!(
                read_v1(&mut server).await,
                Err(MalformedProxyHeader),
                "{payload:?}"
            );
        }
    }
}
