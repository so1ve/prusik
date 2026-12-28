import { PortBridgeError } from "./errors.js";

export interface ObjectMetaDto {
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

export interface ListPageDto {
  objects: ObjectMetaDto[];
  next_cursor: string | null;
}

export interface PresignRequestDto {
  method: "GET" | "PUT";
  key: string;
  expires_secs: number;
  content_type?: string | null;
  content_length?: number | null;
}

export interface PresignedUrlDto {
  url: string;
  headers: [string, string][];
  expires_at_secs: number;
}

export interface R2PresignCredentials {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
  /** Optional custom S3 endpoint origin (defaults to `https://<accountId>.r2.cloudflarestorage.com`). */
  endpointOrigin?: string;
  region?: string;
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

export function extractR2PresignCredentials(env: {
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_BUCKET_NAME?: string;
}): R2PresignCredentials | null {
  const accountId = env.R2_ACCOUNT_ID?.trim();
  const accessKeyId = env.R2_ACCESS_KEY_ID?.trim();
  const secretAccessKey = env.R2_SECRET_ACCESS_KEY?.trim();
  const bucketName = env.R2_BUCKET_NAME?.trim();

  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    return null;
  }
  return { accountId, accessKeyId, secretAccessKey, bucketName };
}

/** RFC 3986 URI encoding required by AWS SigV4 (unreserved: A-Z a-z 0-9 - _ . ~). */
export function encodeRfc3986(value: string): string {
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

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input));
  return toHex(new Uint8Array(digest));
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
  const yyyy = date.getUTCFullYear().toString().padStart(4, "0");
  const mm = (date.getUTCMonth() + 1).toString().padStart(2, "0");
  const dd = date.getUTCDate().toString().padStart(2, "0");
  const hh = date.getUTCHours().toString().padStart(2, "0");
  const min = date.getUTCMinutes().toString().padStart(2, "0");
  const ss = date.getUTCSeconds().toString().padStart(2, "0");
  const dateStamp = `${yyyy}${mm}${dd}`;
  return {
    dateStamp,
    amzDate: `${dateStamp}T${hh}${min}${ss}Z`,
  };
}

/**
 * Pure WebCrypto (`crypto.subtle`) AWS SigV4 presigned URL generator for the
 * Cloudflare R2 S3-compatible API.
 */
export async function presignR2Url(
  creds: R2PresignCredentials,
  req: PresignRequestDto,
  now: Date = new Date(),
): Promise<PresignedUrlDto> {
  const method = req.method === "PUT" ? "PUT" : "GET";
  const region = creds.region ?? "auto";
  const service = "s3";
  const expiresSecs = Math.min(Math.max(1, Math.floor(req.expires_secs)), MAX_SIGV4_EXPIRES_SECS);
  const { amzDate, dateStamp } = formatAmzDate(now);

  const origin = creds.endpointOrigin
    ? new URL(creds.endpointOrigin)
    : new URL(`https://${creds.accountId}.r2.cloudflarestorage.com`);
  const host = origin.host;
  const canonicalUri = encodeS3Path(creds.bucketName, req.key);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const signedHeaders = "host";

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

  const canonicalHeaders = `host:${host}\n`;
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
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  const url = `${origin.protocol}//${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;
  const headers: [string, string][] = [];
  if (req.content_type) {
    headers.push(["content-type", req.content_type]);
  }

  return {
    url,
    headers,
    expires_at_secs: Math.floor(now.getTime() / 1000) + expiresSecs,
  };
}

export class R2ObjectStoreBridge {
  readonly bucket: R2Bucket;
  readonly presignCreds: R2PresignCredentials | null;

  constructor(bucket: R2Bucket, presignCreds: R2PresignCredentials | null = null) {
    this.bucket = bucket;
    this.presignCreds = presignCreds;
  }

  async head(key: string): Promise<ObjectMetaDto | null> {
    const obj = await this.bucket.head(key);
    return obj ? toObjectMeta(obj) : null;
  }

  async get(key: string): Promise<Uint8Array | null> {
    const obj = await this.bucket.get(key);
    if (!obj) {
      return null;
    }
    return new Uint8Array(await obj.arrayBuffer());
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
    return new Uint8Array(await obj.arrayBuffer());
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
    if (cursor !== null && cursor.length > 0) {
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
