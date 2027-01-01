//! Outbound HTTP SSRF protection shared across native and Workers runtimes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::PortError;

/// Returns `true` if `ip` belongs to a non-public, loopback, link-local,
/// RFC1918, CGNAT, documentation, multicast, transition, or cloud metadata
/// range (kept in prefix-for-prefix parity with `worker/src/lib/ssrf.ts`).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_blocked_v4(v4),
            None => is_non_public_v6(v6),
        },
    }
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast() // ff00::/8
        || seg[0..6] == [0, 0, 0, 0, 0, 0] // ::/96 (::, ::1, deprecated IPv4-compatible)
        || seg[0..6] == [0, 0, 0, 0, 0xffff, 0] // ::ffff:0:0:0/96 (RFC 2765 SIIT)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0]) // 64:ff9b::/96
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48
        || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0]) // 100::/64 (RFC 6666 discard-only)
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 (RFC 4380 Teredo)
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // 2001:2::/48
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010) // 2001:10::/28 (ORCHID)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020) // 2001:20::/28 (ORCHIDv2)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 (documentation)
        || seg[0] == 0x2002 // 2002::/16 (RFC 3056 6to4)
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000) // 3fff::/20 (RFC 9637 doc)
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 (deprecated site-local)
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

/// Validates an outbound HTTP/HTTPS URL against the SSRF host and IP blocklist.
///
/// When `allow_loopback` is `true`, loopback IP literals (`127.0.0.0/8`, `::1`,
/// `::ffff:127.0.0.0/104`) and `localhost` / `*.localhost` are permitted for
/// local dev/test harnesses.
pub fn validate_outbound_url(url: &Url, allow_loopback: bool) -> Result<(), PortError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(PortError::InvalidInput(format!(
            "unsupported URL scheme {:?}",
            url.scheme()
        )));
    }

    let Some(host) = url.host() else {
        return Err(PortError::InvalidInput(
            "outbound URL is missing hostname".to_owned(),
        ));
    };

    match host {
        Host::Ipv4(ip) => {
            if allow_loopback && ip.is_loopback() {
                return Ok(());
            }

            if is_blocked_v4(ip) {
                return Err(PortError::BlockedHost(ip.to_string()));
            }
        }

        Host::Ipv6(ip) => {
            let is_loopback =
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
            if allow_loopback && is_loopback {
                return Ok(());
            }

            if is_blocked_ip(IpAddr::V6(ip)) {
                return Err(PortError::BlockedHost(ip.to_string()));
            }
        }

        Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            let host = lower.trim_end_matches('.');
            if host.is_empty() {
                return Err(PortError::InvalidInput(
                    "outbound URL is missing hostname".to_owned(),
                ));
            }

            if host == "localhost" || host.ends_with(".localhost") {
                if allow_loopback {
                    return Ok(());
                }

                return Err(PortError::BlockedHost(host.to_owned()));
            }

            if matches!(
                host,
                "metadata.google.internal" | "metadata.internal" | "instance-data"
            ) || host.ends_with(".local")
                || host.ends_with(".internal")
            {
                return Err(PortError::BlockedHost(host.to_owned()));
            }
        }
    }

    Ok(())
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
            "::ffff:0:0:1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
            "2001:db8::1",
            "2002:0101:0101::1",
            "3fff::1",
            "3fff:0fff:ffff::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "feff:ffff::1",
            "ff02::1",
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

    #[test]
    fn validate_outbound_url_enforces_scheme_hosts_and_loopback_policy() {
        let parse = |s: &str| Url::parse(s).unwrap();

        assert!(matches!(
            validate_outbound_url(&parse("ftp://example.com/a"), false),
            Err(PortError::InvalidInput(_))
        ));

        for blocked in [
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://localhost/x",
            "http://sub.localhost./x",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://svc.internal/",
            "http://printer.local/",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            assert!(
                matches!(
                    validate_outbound_url(&parse(blocked), false),
                    Err(PortError::BlockedHost(_))
                ),
                "{blocked}"
            );
        }

        for loopback in [
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://localhost/x",
        ] {
            assert!(
                validate_outbound_url(&parse(loopback), true).is_ok(),
                "{loopback}"
            );
        }

        assert!(validate_outbound_url(&parse("https://plc.directory/did:plc:abc"), false).is_ok());
        assert!(matches!(
            validate_outbound_url(&parse("http://169.254.169.254/"), true),
            Err(PortError::BlockedHost(_))
        ));
    }
}
