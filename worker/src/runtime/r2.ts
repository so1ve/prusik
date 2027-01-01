import type { R2S3Credentials } from "../config.js";
import { PortBridgeError } from "../lib/errors.js";
import type { HostBridge } from "./wasm.js";

interface ObjectMetaDto {
  key: string;
  size: number;
  last_modified_secs: number | null;
}

export interface PutOptionsDto {
  content_type?: string | null;
  cache_control?: string | null;
  if_not_exists?: boolean;
}

export interface PresignRequestDto {
  method: "GET" | "PUT";
  key: string;
  expires_secs: number;
  content_type?: string | null;
  content_length?: number | null;
  checksum_sha256_b64?: string | null;
  if_none_match_star?: boolean;
}

interface PresignedUrlDto {
  url: string;
  headers: [string, string][];
}

const MAX_R2_BATCH = 1000;
const MAX_SIGV4_EXPIRES_SECS = 7 * 24 * 60 * 60;
const TEXT_ENCODER = new TextEncoder();

function toObjectMeta(obj: R2Object): ObjectMetaDto {
  return {
    key: obj.key,
    size: obj.size,
    last_modified_secs: obj.uploaded ? Math.floor(obj.uploaded.getTime() / 1000) : null,
  };
}

/** RFC 3986 URI encoding required by AWS SigV4 (unreserved: A-Z a-z 0-9 - _ . ~). */
function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

async function sha256Hex(input: string): Promise<string> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input))).toHex();
}

async function hmacSha256(key: BufferSource, message: string): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, TEXT_ENCODER.encode(message)));
}

/**
 * Pure WebCrypto (`crypto.subtle`) AWS SigV4 presigned URL generator for the
 * Cloudflare R2 S3-compatible API.
 */
export async function presignR2Url(
  creds: R2S3Credentials,
  req: PresignRequestDto,
  now: Date = new Date(),
): Promise<PresignedUrlDto> {
  const method = req.method === "PUT" ? "PUT" : "GET";
  const expiresSecs = Math.min(Math.max(1, Math.floor(req.expires_secs)), MAX_SIGV4_EXPIRES_SECS);
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);

  const origin = new URL(creds.endpoint);
  const canonicalUri = `/${encodeRfc3986(creds.bucketName)}/${req.key.replace(/^\/+/, "").split("/").map(encodeRfc3986).join("/")}`;
  const credentialScope = `${dateStamp}/${creds.region}/s3/aws4_request`;

  const canonicalHeaderPairs: [string, string][] = [["host", origin.host]];
  const headers: [string, string][] = [];
  const addHeader = (canonical: string, wire: string | null, value: string): void => {
    canonicalHeaderPairs.push([canonical, value]);
    if (wire !== null) headers.push([wire, value]);
  };

  if (req.content_length != null) {
    if (!Number.isSafeInteger(req.content_length) || req.content_length < 0) {
      throw PortBridgeError.invalidInput(`invalid presign content_length: ${req.content_length}`);
    }

    addHeader("content-length", null, String(req.content_length));
  }

  const contentType = req.content_type?.trim();
  if (contentType) addHeader("content-type", "Content-Type", contentType);
  if (req.if_none_match_star) addHeader("if-none-match", "If-None-Match", "*");
  const checksumSha256 = req.checksum_sha256_b64?.trim();
  if (checksumSha256) addHeader("x-amz-checksum-sha256", "x-amz-checksum-sha256", checksumSha256);

  canonicalHeaderPairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const signedHeaders = canonicalHeaderPairs.map(([k]) => k).join(";");
  const canonicalHeaders = canonicalHeaderPairs.map(([k, v]) => `${k}:${v}\n`).join("");

  const canonicalQueryString = (
    [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${creds.accessKeyId}/${credentialScope}`],
      ["X-Amz-Date", amzDate],
      ["X-Amz-Expires", String(expiresSecs)],
      ["X-Amz-SignedHeaders", signedHeaders],
    ] as const
  )
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join("&");

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    "UNSIGNED-PAYLOAD",
  ].join("\n");
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = await hmacSha256(TEXT_ENCODER.encode(`AWS4${creds.secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, creds.region);
  const kService = await hmacSha256(kRegion, "s3");
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = (await hmacSha256(kSigning, stringToSign)).toHex();

  return {
    url: `${origin.protocol}//${origin.host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`,
    headers,
  };
}

export function createR2Bridge(
  bucket: R2Bucket,
  presignCreds: R2S3Credentials | null = null,
): Pick<
  HostBridge,
  "r2Head" | "r2Get" | "r2GetRange" | "r2Put" | "r2DeleteBatch" | "r2List" | "r2Presign"
> {
  return {
    async r2Head(key) {
      const obj = await bucket.head(key);
      return obj ? JSON.stringify(toObjectMeta(obj)) : null;
    },

    async r2Get(key) {
      const obj = await bucket.get(key);
      return obj ? obj.bytes() : null;
    },

    async r2GetRange(key, start, end) {
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start > end) {
        throw PortBridgeError.invalidInput(`invalid byte range ${start}..${end}`);
      }

      if (start === end) {
        if (!(await bucket.head(key))) throw PortBridgeError.notFound(key);
        return new Uint8Array(0);
      }

      const obj = await bucket.get(key, { range: { offset: start, length: end - start } });
      if (!obj) throw PortBridgeError.notFound(key);

      return obj.bytes();
    },

    async r2Put(key, body, optsJson) {
      const opts = JSON.parse(optsJson) as PutOptionsDto;
      const httpMetadata: R2HTTPMetadata = {};
      if (opts.content_type) httpMetadata.contentType = opts.content_type;
      if (opts.cache_control) httpMetadata.cacheControl = opts.cache_control;

      const r2Opts: R2PutOptions = {};
      if (Object.keys(httpMetadata).length > 0) r2Opts.httpMetadata = httpMetadata;
      if (opts.if_not_exists) r2Opts.onlyIf = { etagDoesNotMatch: "*" };

      if ((await bucket.put(key, body, r2Opts)) === null && opts.if_not_exists) {
        throw PortBridgeError.alreadyExists(key);
      }
    },

    async r2DeleteBatch(keysJson) {
      const keys = JSON.parse(keysJson) as string[];
      for (let i = 0; i < keys.length; i += MAX_R2_BATCH) {
        await bucket.delete(keys.slice(i, i + MAX_R2_BATCH));
      }
    },

    async r2List(prefix, cursor, limit) {
      if (limit <= 0) return JSON.stringify({ objects: [], next_cursor: null });

      const listOpts: R2ListOptions = { prefix, limit: Math.min(Math.floor(limit), MAX_R2_BATCH) };
      if (cursor) listOpts.cursor = cursor;
      const page = await bucket.list(listOpts);

      return JSON.stringify({
        objects: page.objects.map(toObjectMeta),
        next_cursor: page.truncated && page.cursor ? page.cursor : null,
      });
    },

    async r2Presign(reqJson) {
      if (!presignCreds) return null;
      return JSON.stringify(await presignR2Url(presignCreds, JSON.parse(reqJson) as PresignRequestDto));
    },
  };
}
