import { BlockList, isIP } from "node:net";
import { PortBridgeError } from "./errors.js";
import { readBoundedBody } from "./streams.js";

export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
export const MAX_WORKER_RESPONSE_BYTES = 64 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 30_000;

export function resolveMaxResponseBytes(requested?: number | null): number {
  if (typeof requested !== "number" || !Number.isFinite(requested) || requested < 0) {
    return DEFAULT_MAX_RESPONSE_BYTES;
  }
  return Math.min(MAX_WORKER_RESPONSE_BYTES, Math.floor(requested));
}

interface SsrfGuardOptions {
  /**
   * Explicitly allow literal loopback addresses (`127.0.0.0/8`, `::1`, `localhost`)
   * in local dev/test environments. Defaults to `false` (strict production mode).
   */
  allowLoopback?: boolean;
}

interface GuardedFetchOptions extends SsrfGuardOptions {
  maxResponseBytes?: number;
  timeoutMs?: number;
}

interface OutboundHttpRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body?: Uint8Array;
}

interface OutboundHttpResponse {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

const LOOPBACK_BLOCKLIST = new BlockList();
LOOPBACK_BLOCKLIST.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK_BLOCKLIST.addAddress("::1", "ipv6");

const NON_PUBLIC_BLOCKLIST = new BlockList();
// IPv4 non-public ranges
NON_PUBLIC_BLOCKLIST.addSubnet("0.0.0.0", 8, "ipv4"); // unspecified / "this network"
NON_PUBLIC_BLOCKLIST.addSubnet("10.0.0.0", 8, "ipv4"); // RFC 1918
NON_PUBLIC_BLOCKLIST.addSubnet("100.64.0.0", 10, "ipv4"); // CGNAT
NON_PUBLIC_BLOCKLIST.addSubnet("127.0.0.0", 8, "ipv4"); // loopback
NON_PUBLIC_BLOCKLIST.addSubnet("169.254.0.0", 16, "ipv4"); // link-local & cloud metadata
NON_PUBLIC_BLOCKLIST.addSubnet("172.16.0.0", 12, "ipv4"); // RFC 1918
NON_PUBLIC_BLOCKLIST.addSubnet("192.0.0.0", 24, "ipv4"); // IETF protocol assignments
NON_PUBLIC_BLOCKLIST.addSubnet("192.0.2.0", 24, "ipv4"); // TEST-NET-1
NON_PUBLIC_BLOCKLIST.addSubnet("192.168.0.0", 16, "ipv4"); // RFC 1918
NON_PUBLIC_BLOCKLIST.addSubnet("198.18.0.0", 15, "ipv4"); // benchmarking
NON_PUBLIC_BLOCKLIST.addSubnet("198.51.100.0", 24, "ipv4"); // TEST-NET-2
NON_PUBLIC_BLOCKLIST.addSubnet("203.0.113.0", 24, "ipv4"); // TEST-NET-3
NON_PUBLIC_BLOCKLIST.addSubnet("224.0.0.0", 4, "ipv4"); // multicast
NON_PUBLIC_BLOCKLIST.addSubnet("240.0.0.0", 4, "ipv4"); // reserved + broadcast

// IPv6 non-public and transition prefixes
NON_PUBLIC_BLOCKLIST.addSubnet("::", 96, "ipv6"); // ::, ::1, deprecated IPv4-compatible
NON_PUBLIC_BLOCKLIST.addSubnet("::ffff:0:0:0", 96, "ipv6"); // RFC 2765 SIIT IPv4-translated
NON_PUBLIC_BLOCKLIST.addSubnet("64:ff9b::", 96, "ipv6"); // RFC 6052 NAT64 well-known
NON_PUBLIC_BLOCKLIST.addSubnet("64:ff9b:1::", 48, "ipv6"); // RFC 8215 NAT64 local-use
NON_PUBLIC_BLOCKLIST.addSubnet("100::", 64, "ipv6"); // RFC 6666 discard-only
NON_PUBLIC_BLOCKLIST.addSubnet("2001::", 32, "ipv6"); // RFC 4380 Teredo
NON_PUBLIC_BLOCKLIST.addSubnet("2001:2::", 48, "ipv6"); // RFC 5180 benchmarking
NON_PUBLIC_BLOCKLIST.addSubnet("2001:10::", 28, "ipv6"); // RFC 4843 ORCHID
NON_PUBLIC_BLOCKLIST.addSubnet("2001:20::", 28, "ipv6"); // RFC 7343 ORCHIDv2
NON_PUBLIC_BLOCKLIST.addSubnet("2001:db8::", 32, "ipv6"); // RFC 3849 documentation
NON_PUBLIC_BLOCKLIST.addSubnet("2002::", 16, "ipv6"); // RFC 3056 6to4
NON_PUBLIC_BLOCKLIST.addSubnet("3fff::", 20, "ipv6"); // RFC 9637 documentation
NON_PUBLIC_BLOCKLIST.addSubnet("fc00::", 7, "ipv6"); // RFC 4193 unique local (ULA)
NON_PUBLIC_BLOCKLIST.addSubnet("fe80::", 10, "ipv6"); // RFC 4291 link-local
NON_PUBLIC_BLOCKLIST.addSubnet("fec0::", 10, "ipv6"); // RFC 3879 deprecated site-local
NON_PUBLIC_BLOCKLIST.addSubnet("ff00::", 8, "ipv6"); // RFC 4291 multicast

export function assertAllowedOutboundUrl(rawUrl: string, opts: SsrfGuardOptions = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw PortBridgeError.invalidInput(`invalid outbound URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw PortBridgeError.invalidInput(`unsupported URL scheme ${parsed.protocol}`);
  }

  const allowLoopback = opts.allowLoopback === true;
  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (rawHost.length === 0) {
    throw PortBridgeError.invalidInput("outbound URL is missing hostname");
  }

  if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
    const inner = rawHost.slice(1, -1);
    if (isIP(inner) !== 6) {
      throw PortBridgeError.invalidInput(`invalid IPv6 host literal: ${rawHost}`);
    }
    if (allowLoopback && LOOPBACK_BLOCKLIST.check(inner, "ipv6")) {
      return parsed;
    }
    if (NON_PUBLIC_BLOCKLIST.check(inner, "ipv6")) {
      throw PortBridgeError.blockedHost(inner);
    }
    return parsed;
  }

  if (isIP(rawHost) === 4) {
    if (allowLoopback && LOOPBACK_BLOCKLIST.check(rawHost, "ipv4")) {
      return parsed;
    }
    if (NON_PUBLIC_BLOCKLIST.check(rawHost, "ipv4")) {
      throw PortBridgeError.blockedHost(rawHost);
    }
    return parsed;
  }

  if (rawHost === "localhost" || rawHost.endsWith(".localhost")) {
    if (allowLoopback) {
      return parsed;
    }
    throw PortBridgeError.blockedHost(rawHost);
  }

  if (
    rawHost === "metadata.google.internal" ||
    rawHost === "metadata.internal" ||
    rawHost === "instance-data" ||
    rawHost.endsWith(".local") ||
    rawHost.endsWith(".internal")
  ) {
    throw PortBridgeError.blockedHost(rawHost);
  }

  return parsed;
}

export async function guardedHttpFetch(
  req: OutboundHttpRequest,
  opts: GuardedFetchOptions = {},
): Promise<OutboundHttpResponse> {
  const url = assertAllowedOutboundUrl(req.url, opts);
  const maxBytes = resolveMaxResponseBytes(opts.maxResponseBytes);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;

  const headers = new Headers();
  for (const [k, v] of req.headers) {
    headers.append(k, v);
  }

  const upperMethod = req.method.toUpperCase();
  const hasBody =
    req.body !== undefined &&
    req.body.byteLength > 0 &&
    upperMethod !== "GET" &&
    upperMethod !== "HEAD";

  let resp: Response;
  try {
    resp = await fetch(url.toString(), {
      method: upperMethod,
      headers,
      body: hasBody ? req.body : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError")) {
      throw PortBridgeError.timeout(`outbound HTTP request timed out: ${err.message}`);
    }
    throw PortBridgeError.unavailable(
      `outbound HTTP request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const body = await readBoundedBody(resp.headers, resp.body, maxBytes);

  const responseHeaders: [string, string][] = [];
  resp.headers.forEach((value, name) => {
    responseHeaders.push([name, value]);
  });

  return {
    status: resp.status,
    headers: responseHeaders,
    body,
  };
}
