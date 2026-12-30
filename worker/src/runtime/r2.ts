import type { R2S3Credentials } from "../config.js";
import { PortBridgeError } from "../lib/errors.js";

interface ObjectMetaDto {
  key: string;
  size: number;
  etag: string | null;
  content_type: string | null;
  last_modified_secs: number | null;
}

export interface PutOptionsDto {
  content_type?: string | null;
  cache_control?: string | null;
  if_not_exists?: boolean;
}

interface ListPageDto {
  objects: ObjectMetaDto[];
  next_cursor: string | null;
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
  expires_at_secs: number;
}

const MAX_R2_DELETE_BATCH = 1000;
const MAX_R2_LIST_LIMIT = 1000;
const MAX_SIGV4_EXPIRES_SECS = 7 * 24 * 60 * 60; // 604800 seconds (7 days)
const TEXT_ENCODER = new TextEncoder();

function toObjectMeta(obj: R2Object): ObjectMetaDto {
  return {
    key: obj.key,
    size: obj.size,
    etag: obj.httpEtag || obj.etag || null,
    content_type: obj.httpMetadata?.contentType ?? null,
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

function encodeS3Path(bucket: string, key: string): string {
  const cleanKey = key.replace(/^\/+/, "");
  const encodedKey = cleanKey
    .split("/")
    .map((seg) => encodeRfc3986(seg))
    .join("/");
  return `/${encodeRfc3986(bucket)}/${encodedKey}`;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input));
  return new Uint8Array(digest).toHex();
}

async function hmacSha256(key: BufferSource, message: string): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, TEXT_ENCODER.encode(message));
  return new Uint8Array(sig);
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const amzDate = date.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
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
  const region = "auto";
  const service = "s3";
  const expiresSecs = Math.min(Math.max(1, Math.floor(req.expires_secs)), MAX_SIGV4_EXPIRES_SECS);
  const { amzDate, dateStamp } = formatAmzDate(now);

  const origin = new URL(`https://${creds.accountId}.r2.cloudflarestorage.com`);
  const host = origin.host;
  const canonicalUri = encodeS3Path(creds.bucketName, req.key);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  const canonicalHeaderPairs: [string, string][] = [["host", host]];
  const headers: [string, string][] = [];

  if (req.content_length !== undefined && req.content_length !== null) {
    if (!Number.isSafeInteger(req.content_length) || req.content_length < 0) {
      throw PortBridgeError.invalidInput(`invalid presign content_length: ${req.content_length}`);
    }
    canonicalHeaderPairs.push(["content-length", String(req.content_length)]);
  }

  const contentType = req.content_type?.trim();
  if (contentType) {
    canonicalHeaderPairs.push(["content-type", contentType]);
    headers.push(["Content-Type", contentType]);
  }

  if (req.if_none_match_star) {
    canonicalHeaderPairs.push(["if-none-match", "*"]);
    headers.push(["If-None-Match", "*"]);
  }

  const checksumSha256 = req.checksum_sha256_b64?.trim();
  if (checksumSha256) {
    canonicalHeaderPairs.push(["x-amz-checksum-sha256", checksumSha256]);
    headers.push(["x-amz-checksum-sha256", checksumSha256]);
  }

  canonicalHeaderPairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const signedHeaders = canonicalHeaderPairs.map(([k]) => k).join(";");
  const canonicalHeaders = canonicalHeaderPairs.map(([k, v]) => `${k}:${v}\n`).join("");

  const queryParams: [string, string][] = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", `${creds.accessKeyId}/${credentialScope}`],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(expiresSecs)],
    ["X-Amz-SignedHeaders", signedHeaders],
  ];
  queryParams.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const canonicalQueryString = queryParams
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
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = (await hmacSha256(kSigning, stringToSign)).toHex();

  const url = `${origin.protocol}//${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;

  return {
    url,
    headers,
    expires_at_secs: Math.floor(now.getTime() / 1000) + expiresSecs,
  };
}

export class R2ObjectStoreBridge {
  readonly bucket: R2Bucket;
  readonly presignCreds: R2S3Credentials | null;

  constructor(bucket: R2Bucket, presignCreds: R2S3Credentials | null = null) {
    this.bucket = bucket;
    this.presignCreds = presignCreds;
  }

  async head(key: string): Promise<ObjectMetaDto | null> {
    const obj = await this.bucket.head(key);
    return obj ? toObjectMeta(obj) : null;
  }

  async get(key: string): Promise<Uint8Array | null> {
    const obj = await this.bucket.get(key);
    return obj ? obj.bytes() : null;
  }

  async getRange(key: string, start: number, end: number): Promise<Uint8Array> {
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start > end) {
      throw PortBridgeError.invalidInput(`invalid byte range ${start}..${end}`);
    }
    if (start === end) {
      const meta = await this.bucket.head(key);
      if (!meta) {
        throw PortBridgeError.notFound(key);
      }
      return new Uint8Array(0);
    }
    const obj = await this.bucket.get(key, {
      range: { offset: start, length: end - start },
    });
    if (!obj) {
      throw PortBridgeError.notFound(key);
    }
    return obj.bytes();
  }

  async put(key: string, body: Uint8Array, opts: PutOptionsDto = {}): Promise<void> {
    const httpMetadata: R2HTTPMetadata = {};
    let hasHttpMeta = false;
    if (opts.content_type) {
      httpMetadata.contentType = opts.content_type;
      hasHttpMeta = true;
    }
    if (opts.cache_control) {
      httpMetadata.cacheControl = opts.cache_control;
      hasHttpMeta = true;
    }

    const r2Opts: R2PutOptions = {};
    if (hasHttpMeta) {
      r2Opts.httpMetadata = httpMetadata;
    }
    if (opts.if_not_exists) {
      r2Opts.onlyIf = { etagDoesNotMatch: "*" };
    }

    const written = await this.bucket.put(key, body, r2Opts);
    if (opts.if_not_exists && written === null) {
      throw PortBridgeError.alreadyExists(key);
    }
  }

  async deleteBatch(keys: string[]): Promise<void> {
    if (keys.length === 0) {
      return;
    }
    for (let i = 0; i < keys.length; i += MAX_R2_DELETE_BATCH) {
      const chunk = keys.slice(i, i + MAX_R2_DELETE_BATCH);
      await this.bucket.delete(chunk);
    }
  }

  async list(prefix: string, cursor: string | null, limit: number): Promise<ListPageDto> {
    if (limit <= 0) {
      return { objects: [], next_cursor: null };
    }
    const clampedLimit = Math.min(Math.floor(limit), MAX_R2_LIST_LIMIT);
    const listOpts: R2ListOptions = {
      prefix,
      limit: clampedLimit,
    };
    if (cursor != null && cursor.length > 0) {
      listOpts.cursor = cursor;
    }
    const page = await this.bucket.list(listOpts);
    return {
      objects: page.objects.map(toObjectMeta),
      next_cursor: page.truncated && page.cursor ? page.cursor : null,
    };
  }

  async presign(req: PresignRequestDto): Promise<PresignedUrlDto | null> {
    if (!this.presignCreds) {
      return null;
    }
    return presignR2Url(this.presignCreds, req);
  }
}
