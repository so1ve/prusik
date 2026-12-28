import { PortBridgeError } from "./errors.js";

export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
export const DEFAULT_FETCH_TIMEOUT_MS = 30_000;

export interface SsrfGuardOptions {
  /**
   * Explicitly allow literal loopback addresses (`127.0.0.0/8`, `::1`, `localhost`)
   * in local dev/test environments. Defaults to `false` (strict production mode).
   */
  allowLoopback?: boolean;
}

export interface GuardedFetchOptions extends SsrfGuardOptions {
  maxResponseBytes?: number;
  timeoutMs?: number;
}

export interface OutboundHttpRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body?: Uint8Array;
}

export interface OutboundHttpResponse {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    octets.push(n);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isLoopbackIpv4(octets: readonly [number, number, number, number]): boolean {
  return octets[0] === 127;
}

function isBlockedIpv4Octets(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified / "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function parseIpv6Segments(raw: string): number[] | null {
  let addr = raw;
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!addr.includes(":")) {
    return null;
  }

  // Handle trailing embedded IPv4 dotted-quad (e.g. ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4Octets(tail);
    if (!v4) {
      return null;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) {
    return null;
  }

  const parseHalf = (half: string): number[] | null => {
    if (half === "") {
      return [];
    }
    const groups = half.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
        return null;
      }
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const segs = parseHalf(halves[0]!);
    return segs && segs.length === 8 ? segs : null;
  }

  const left = parseHalf(halves[0]!);
  const right = parseHalf(halves[1]!);
  if (!left || !right) {
    return null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return null;
  }
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function embeddedIpv4FromIpv6(seg: readonly number[]): [number, number, number, number] | null {
  const s0 = seg[0]!;
  const s1 = seg[1]!;
  const s2 = seg[2]!;
  const s3 = seg[3]!;
  const s4 = seg[4]!;
  const s5 = seg[5]!;
  const s6 = seg[6]!;
  const s7 = seg[7]!;

  // IPv4-mapped ::ffff:a.b.c.d
  if (s0 === 0 && s1 === 0 && s2 === 0 && s3 === 0 && s4 === 0 && s5 === 0xffff) {
    return [s6 >> 8, s6 & 0xff, s7 >> 8, s7 & 0xff];
  }
  // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1)
  if (s0 === 0 && s1 === 0 && s2 === 0 && s3 === 0 && s4 === 0 && s5 === 0 && (s6 !== 0 || s7 > 1)) {
    return [s6 >> 8, s6 & 0xff, s7 >> 8, s7 & 0xff];
  }
  // 6to4 2002::/16
  if (s0 === 0x2002) {
    return [s1 >> 8, s1 & 0xff, s2 >> 8, s2 & 0xff];
  }
  // NAT64 well-known prefix 64:ff9b::/96
  if (s0 === 0x0064 && s1 === 0xff9b && s2 === 0 && s3 === 0 && s4 === 0 && s5 === 0) {
    return [s6 >> 8, s6 & 0xff, s7 >> 8, s7 & 0xff];
  }
  return null;
}

function isLoopbackIpv6(seg: readonly number[]): boolean {
  const isV6Loopback =
    seg[0] === 0 &&
    seg[1] === 0 &&
    seg[2] === 0 &&
    seg[3] === 0 &&
    seg[4] === 0 &&
    seg[5] === 0 &&
    seg[6] === 0 &&
    seg[7] === 1;
  if (isV6Loopback) {
    return true;
  }
  const embedded = embeddedIpv4FromIpv6(seg);
  return embedded !== null && isLoopbackIpv4(embedded);
}

function isBlockedIpv6Segments(seg: readonly number[]): boolean {
  const embedded = embeddedIpv4FromIpv6(seg);
  if (embedded !== null) {
    return isBlockedIpv4Octets(embedded);
  }
  const s0 = seg[0]!;
  const s1 = seg[1]!;
  const s2 = seg[2]!;
  const s3 = seg[3]!;
  const allZeroPrefix =
    s0 === 0 && s1 === 0 && s2 === 0 && s3 === 0 && seg[4] === 0 && seg[5] === 0 && seg[6] === 0;
  if (allZeroPrefix && (seg[7] === 0 || seg[7] === 1)) {
    return true; // :: unspecified, ::1 loopback
  }
  if ((s0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if ((s0 & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local (ULA)
  if ((s0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if (s0 === 0x2001 && s1 === 0x0db8) return true; // 2001:db8::/32 documentation
  if (s0 === 0x2001 && s1 === 0x0000) return true; // 2001:0000::/32 Teredo
  if (s0 === 0x0100 && s1 === 0 && s2 === 0 && s3 === 0) return true; // 100::/64 discard
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const trimmed = ip.trim().replace(/^\[|\]$/g, "");
  const v4 = parseIpv4Octets(trimmed);
  if (v4 !== null) {
    return isBlockedIpv4Octets(v4);
  }
  const v6 = parseIpv6Segments(trimmed);
  if (v6 !== null) {
    return isBlockedIpv6Segments(v6);
  }
  return false;
}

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
    const segs = parseIpv6Segments(inner);
    if (!segs) {
      throw PortBridgeError.invalidInput(`invalid IPv6 host literal: ${rawHost}`);
    }
    if (allowLoopback && isLoopbackIpv6(segs)) {
      return parsed;
    }
    if (isBlockedIpv6Segments(segs)) {
      throw PortBridgeError.blockedHost(inner);
    }
    return parsed;
  }

  const v4 = parseIpv4Octets(rawHost);
  if (v4 !== null) {
    if (allowLoopback && isLoopbackIpv4(v4)) {
      return parsed;
    }
    if (isBlockedIpv4Octets(v4)) {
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
  const maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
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

  const contentLengthHeader = resp.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await resp.body?.cancel();
      throw PortBridgeError.tooLarge(maxBytes);
    }
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  if (resp.body) {
    const reader = resp.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel();
            throw PortBridgeError.tooLarge(maxBytes);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }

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
