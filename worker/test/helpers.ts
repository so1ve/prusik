import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { expect, vi } from "vitest";
import { extractR2S3Credentials, type R2S3Credentials } from "../src/config.js";
import type { RepoDO } from "../src/do/repo/index.js";
import worker from "../src/index.js";
import type { RpcEnvelope } from "../src/lib/errors.js";
import { handleNotifyQueue, type NotifyQueueMessage } from "../src/runtime/queue.js";

type ObjectFormatStr = "sha1" | "sha256";
type VisibilityStr = "public" | "private";
type ContributionPolicyStr = "anyone" | "collaborators" | "members";

export interface HostedRepoDto {
  did: string;
  owner: string;
  rkey: string;
  name: string;
  object_format: ObjectFormatStr;
  visibility: VisibilityStr;
  contribution_policy: ContributionPolicyStr;
  default_branch: string;
  description: string | null;
  created_at_secs: number;
}

type ObjectKindStr = "commit" | "tree" | "blob" | "tag";
type PackStateDto = "Active" | { Retiring: { retiring_at_secs: number } };
type RpcErrorDto = Extract<RpcEnvelope<never>, { err: unknown }>["err"];

export interface PackMetaDto {
  pack_id: string;
  level: number;
  byte_size: number;
  object_count: number;
  inline_bytes?: string | null;
  state: PackStateDto;
  created_at_secs: number;
  clean?: boolean;
}

export interface PackLocationDto {
  oid: string;
  kind: ObjectKindStr;
  pack_id: string;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

export interface CommitRowDto {
  oid: string;
  tree_oid: string;
  parents: string[];
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
}

export interface CommitGraphPageDto {
  commits: CommitRowDto[];
  next_cursor: string | null;
}

export interface RefSnapshotDto {
  default_branch: string;
  refs: Record<string, string>;
}

type RefTransitionDto =
  | { kind: "create"; new: string }
  | { kind: "advance"; old: string; new: string }
  | { kind: "delete"; old: string };

interface RefUpdateDto {
  name: string;
  transition: RefTransitionDto;
}

type PackIndexDto =
  | { kind: "inline"; objects: PackLocationDto[]; commits: CommitRowDto[] }
  | { kind: "staged"; index_key: string };

interface PushPackDto {
  meta: PackMetaDto;
  index: PackIndexDto;
}

interface SignedAtCommitDto {
  head: { cid: string; rev: string; data_cid: string };
  commit_bytes_b64: string;
}

interface OutboxEntryDto {
  repo_did: string;
  rev: string;
  visibility: VisibilityStr;
  frame_b64: string;
  delivered: boolean;
  attempts: number;
  next_retry_at_secs: number;
}

interface RecordWriteDto {
  collection: string;
  rkey: string;
  swap: { kind: "any" } | { kind: "must_not_exist" } | { kind: "matches"; cid: string };
  write: { kind: "put"; cid: string; body_b64: string } | { kind: "delete" };
  social: { author: string; parent: string | null; erased: boolean } | null;
  version?: { change_id: string; editor: string; created_at: string } | null;
}

export interface StoredRecordDto {
  collection: string;
  rkey: string;
  cid: string;
  body_b64: string;
}

export interface StoredLfsObjectDto {
  oid: string;
  size: number;
  created_at: number;
}

export const TEST_BASE = "https://knot.test.local";
export const TEST_KNOT_DID = "did:web:knot.test.local";
export const TEST_ADMIN_DID = "did:plc:admin000000000000000000000";

export const TEST_R2_S3_CREDS: R2S3Credentials = extractR2S3Credentials({
  PRUSIK_S3_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
  PRUSIK_S3_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  PRUSIK_S3_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  PRUSIK_S3_BUCKET: "prusik-objects",
})!;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE32_LOWER_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_SORTABLE_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz";

function encodeBase32Lower(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_LOWER_ALPHABET[(value >>> bits) & 0x1f]!;
    }
  }
  if (bits > 0) {
    out += BASE32_LOWER_ALPHABET[(value << (5 - bits)) & 0x1f]!;
  }
  return out;
}

function encodeCidV1(codec: number, seed: number): string {
  const raw = new Uint8Array(36);
  raw[0] = 0x01; // CIDv1
  raw[1] = codec; // 0x71 dag-cbor, 0x55 raw
  raw[2] = 0x12; // sha2-256
  raw[3] = 0x20; // 32 bytes
  new DataView(raw.buffer).setUint32(4, seed >>> 0, false);
  return `b${encodeBase32Lower(raw)}`;
}

/** Deterministic valid CIDv1 dag-cbor (`bafyrei...`) for contract tests. */
export function testRecordCid(seed: number): string {
  return encodeCidV1(0x71, seed);
}

/** Deterministic valid 13-char ATProto TID (strictly monotonic for 0..1023). */
export function testTid(n: number): string {
  const hi = BASE32_SORTABLE_ALPHABET[(n >> 5) & 0x1f]!;
  const lo = BASE32_SORTABLE_ALPHABET[n & 0x1f]!;
  return `3lubrptx57d${hi}${lo}`;
}

export function syntheticOid(
  prefix: number,
  idx: number,
  format: GitHashFormat = "sha256",
): string {
  const hexLen = format === "sha256" ? 64 : 40;
  return `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(hexLen - 2, "0")}`;
}

function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return "";
  }
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i]! << 8;
      digits[i] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "";
  for (const b of bytes) {
    if (b === 0) {
      out += BASE58_ALPHABET[0];
    } else {
      break;
    }
  }
  for (let i = digits.length - 1; i >= 0; i--) {
    out += BASE58_ALPHABET[digits[i]!]!;
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function sha1(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-1", data);
  return new Uint8Array(digest);
}

// ---------------------------------------------------------------------------
// Test ATProto Accounts (WebCrypto P-256 ES256) + Mock PLC / PDS
// ---------------------------------------------------------------------------

export interface TestAccount {
  did: string;
  handle: string;
  multikey: string;
  pdsUrl: string;
  privateKey: CryptoKey;
  didDocument: Record<string, unknown>;
  mintJwt(aud: string, lxm: string, jti?: string): Promise<string>;
}

let jtiSeq = 0;

export async function createTestAccount(
  did: string,
  handle: string,
  pdsUrl = "https://pds.example.test",
): Promise<TestAccount> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const rawPub = new Uint8Array(
    (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer,
  );
  if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
    throw new Error("expected 65-byte uncompressed P-256 public key");
  }
  const x = rawPub.subarray(1, 33);
  const y = rawPub.subarray(33, 65);
  const compressed = new Uint8Array(33);
  compressed[0] = (y[31]! & 1) === 1 ? 0x03 : 0x02;
  compressed.set(x, 1);

  // P-256 multicodec 0x1200 -> uvarint [0x80, 0x24]
  const prefixed = concatBytes(new Uint8Array([0x80, 0x24]), compressed);
  const multikey = `z${base58Encode(prefixed)}`;

  const didDocument = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: did,
    alsoKnownAs: [`at://${handle}`],
    verificationMethod: [
      {
        id: `${did}#atproto`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: multikey,
      },
    ],
    service: [
      {
        id: "#atproto_pds",
        type: "AtprotoPersonalDataServer",
        serviceEndpoint: pdsUrl,
      },
    ],
  };

  return {
    did,
    handle,
    multikey,
    pdsUrl,
    privateKey: pair.privateKey,
    didDocument,
    async mintJwt(aud: string, lxm: string, jti?: string): Promise<string> {
      const now = Math.floor(Date.now() / 1000);
      const header = base64UrlEncode(TEXT_ENCODER.encode(JSON.stringify({ alg: "ES256", typ: "JWT" })));
      const payload = base64UrlEncode(
        TEXT_ENCODER.encode(
          JSON.stringify({
            iss: did,
            aud,
            lxm,
            jti: jti ?? `jti-${++jtiSeq}-${Math.random().toString(36).slice(2)}`,
            iat: now - 5,
            exp: now + 120,
          }),
        ),
      );
      const signingInput = `${header}.${payload}`;
      const sig = new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          pair.privateKey,
          TEXT_ENCODER.encode(signingInput),
        ),
      );
      return `${signingInput}.${base64UrlEncode(sig)}`;
    },
  };
}

export async function fetchWithEnv(request: Request, envOverride: Env): Promise<Response> {
  const ctx = createExecutionContext();
  const resp = await worker.fetch(request, envOverride, ctx);
  await waitOnExecutionContext(ctx);
  return resp;
}

export function presignEnv(baseEnv: Env = env, overrides: Partial<Env> = {}): Env {
  return {
    ...baseEnv,
    PRUSIK_S3_ACCOUNT_ID: TEST_R2_S3_CREDS.accountId,
    PRUSIK_S3_ACCESS_KEY_ID: TEST_R2_S3_CREDS.accessKeyId,
    PRUSIK_S3_SECRET_ACCESS_KEY: TEST_R2_S3_CREDS.secretAccessKey,
    PRUSIK_S3_BUCKET: TEST_R2_S3_CREDS.bucketName,
    ...overrides,
  };
}

export function wrapR2Bucket(
  base: R2Bucket,
  overrides: Partial<Pick<R2Bucket, "head" | "get" | "put" | "delete" | "list">>,
): R2Bucket {
  return {
    head: overrides.head ?? base.head.bind(base),
    get: overrides.get ?? base.get.bind(base),
    put: overrides.put ?? base.put.bind(base),
    delete: overrides.delete ?? base.delete.bind(base),
    list: overrides.list ?? base.list.bind(base),
  } as unknown as R2Bucket;
}

export function makeNotifyQueueHarness() {
  const enqueued: NotifyQueueMessage[] = [];
  const queue = {
    async send(msg: NotifyQueueMessage) {
      enqueued.push(msg);
    },
  } as unknown as Queue<NotifyQueueMessage>;

  async function runBatch(
    targetEnv: Env,
    items: readonly { id: string; body: NotifyQueueMessage; attempts?: number }[],
  ): Promise<string[]> {
    const actions: string[] = [];
    const batch: MessageBatch<NotifyQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: items.map(({ id, body, attempts = 1 }) => ({
        id,
        timestamp: new Date(),
        body,
        attempts,
        ack: () => actions.push(`ack:${id}`),
        retry: (opts) => actions.push(`retry:${id}:${opts?.delaySeconds ?? 0}`),
      })),
      ackAll: () => {},
      retryAll: () => {},
    };
    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, targetEnv, qCtx);
    await waitOnExecutionContext(qCtx);
    return actions;
  }

  return { enqueued, queue, runBatch };
}

type FetchInterceptor = (
  url: URL,
  init?: RequestInit,
) => Promise<Response | null> | Response | null;

interface MockPlcOptions {
  extraDidDocs?: Record<string, Record<string, unknown>>;
  interceptors?: readonly FetchInterceptor[];
}

export function installMockPlc(
  accounts: readonly TestAccount[],
  opts: MockPlcOptions = {},
): void {
  const byDid = new Map<string, Record<string, unknown>>();
  const pdsOrigins = new Set<string>();
  for (const acct of accounts) {
    byDid.set(acct.did, acct.didDocument);
    pdsOrigins.add(new URL(acct.pdsUrl).origin);
  }
  const extraDidDocs = opts.extraDidDocs ?? {};
  const interceptors = opts.interceptors ?? [];

  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const url = new URL(rawUrl);

    for (const handler of interceptors) {
      const maybeResp = await handler(url, init);
      if (maybeResp !== null) {
        return maybeResp;
      }
    }

    if (url.origin === "https://plc.directory") {
      const did = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
      const doc = extraDidDocs[did] ?? byDid.get(did);
      if (doc) {
        return new Response(JSON.stringify(doc), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ message: `DID ${did} not found` }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    }

    if (url.pathname === "/.well-known/did.json") {
      const webDid = `did:web:${url.hostname}`;
      const doc = extraDidDocs[webDid] ?? byDid.get(webDid);
      if (doc) {
        return new Response(JSON.stringify(doc), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
    }

    if (pdsOrigins.has(url.origin) && url.pathname === "/xrpc/com.atproto.repo.getRecord") {
      return new Response(JSON.stringify({ error: "RecordNotFound", message: "not found" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }

    throw new Error(`unexpected outbound fetch in test: ${rawUrl}`);
  });
}

export function requestBodyToText(init?: RequestInit): string {
  const body = init?.body;
  if (typeof body === "string") {
    return body;
  }
  if (body instanceof Uint8Array) {
    return TEXT_DECODER.decode(body);
  }
  if (body instanceof ArrayBuffer) {
    return TEXT_DECODER.decode(new Uint8Array(body));
  }
  return "";
}

export function getHeaderValue(init: RequestInit | undefined, name: string): string | null {
  if (!init?.headers) {
    return null;
  }
  return new Headers(init.headers).get(name);
}

export function basicAuth(user: string, password: string): string {
  return `Basic ${btoa(`${user}:${password}`)}`;
}

// ---------------------------------------------------------------------------
// Real Git Object, Packfile (SHA-1 & SHA-256), Thin-Pack (REF_DELTA) & Pkt-line
// ---------------------------------------------------------------------------

type GitHashFormat = "sha1" | "sha256";
type GitObjType = "commit" | "tree" | "blob" | "tag";

export interface BuiltGitObject {
  type: GitObjType;
  oidHex: string;
  oidBytes: Uint8Array;
  payload: Uint8Array;
}

export async function hashGitObject(
  format: GitHashFormat,
  type: GitObjType,
  payload: Uint8Array,
): Promise<BuiltGitObject> {
  const header = TEXT_ENCODER.encode(`${type} ${payload.byteLength}\0`);
  const full = concatBytes(header, payload);
  const oidBytes = format === "sha256" ? await sha256(full) : await sha1(full);
  return {
    type,
    oidHex: oidBytes.toHex(),
    oidBytes,
    payload,
  };
}

interface TreeEntryInput {
  mode: string; // e.g. "100644" or "40000"
  name: string;
  oidBytes: Uint8Array;
}

export function buildTreePayload(entries: readonly TreeEntryInput[]): Uint8Array {
  const sorted = [...entries].sort((a, b) => {
    const ka = a.mode === "40000" ? `${a.name}/` : a.name;
    const kb = b.mode === "40000" ? `${b.name}/` : b.name;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  const parts: Uint8Array[] = [];
  for (const e of sorted) {
    parts.push(TEXT_ENCODER.encode(`${e.mode} ${e.name}\0`));
    parts.push(e.oidBytes);
  }
  return concatBytes(...parts);
}

export function buildCommitPayload(params: {
  treeHex: string;
  parentsHex?: string[];
  authorName?: string;
  authorEmail?: string;
  timestampSecs?: number;
  message: string;
}): Uint8Array {
  const name = params.authorName ?? "Alice";
  const email = params.authorEmail ?? "alice@example.test";
  const ts = params.timestampSecs ?? 1_700_000_000;
  const lines: string[] = [`tree ${params.treeHex}`];
  for (const p of params.parentsHex ?? []) {
    lines.push(`parent ${p}`);
  }
  lines.push(`author ${name} <${email}> ${ts} +0000`);
  lines.push(`committer ${name} <${email}> ${ts} +0000`);
  lines.push("");
  lines.push(params.message.endsWith("\n") ? params.message : `${params.message}\n`);
  return TEXT_ENCODER.encode(lines.join("\n"));
}

async function zlibDeflate(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate");
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(data).then(() => writer.close());
  const chunks: Uint8Array[] = [];
  const reader = cs.readable.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (value) {
      chunks.push(value);
    }
  }
  await writePromise;
  return concatBytes(...chunks);
}

function encodePackEntryHeader(typeNum: number, size: number): Uint8Array {
  const bytes: number[] = [];
  let first = ((typeNum & 0x07) << 4) | (size & 0x0f);
  let rem = size >>> 4;
  if (rem > 0) {
    first |= 0x80;
  }
  bytes.push(first);
  while (rem > 0) {
    let next = rem & 0x7f;
    rem >>>= 7;
    if (rem > 0) {
      next |= 0x80;
    }
    bytes.push(next);
  }
  return new Uint8Array(bytes);
}

function encodeDeltaVarint(value: number): Uint8Array {
  const out: number[] = [];
  let rem = value;
  do {
    let b = rem & 0x7f;
    rem >>>= 7;
    if (rem > 0) {
      b |= 0x80;
    }
    out.push(b);
  } while (rem > 0);
  return new Uint8Array(out);
}

/**
 * Encodes a valid Git delta stream transforming a base object of length `baseLen`
 * into `targetBytes` using copy (if prefix matches) + insert instructions.
 */
export function encodeGitDelta(baseBytes: Uint8Array, targetBytes: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [
    encodeDeltaVarint(baseBytes.byteLength),
    encodeDeltaVarint(targetBytes.byteLength),
  ];

  // Find shared prefix length to exercise real COPY opcode as well as INSERT
  let prefixLen = 0;
  const maxPrefix = Math.min(baseBytes.byteLength, targetBytes.byteLength, 0xffff);
  while (prefixLen < maxPrefix && baseBytes[prefixLen] === targetBytes[prefixLen]) {
    prefixLen++;
  }

  let offset = 0;
  if (prefixLen >= 4) {
    // Copy from offset 0 of length prefixLen
    let cmd = 0x80;
    const extra: number[] = [];
    if ((prefixLen & 0xff) !== 0) {
      cmd |= 0x10;
      extra.push(prefixLen & 0xff);
    }
    if (((prefixLen >> 8) & 0xff) !== 0) {
      cmd |= 0x20;
      extra.push((prefixLen >> 8) & 0xff);
    }
    parts.push(new Uint8Array([cmd, ...extra]));
    offset = prefixLen;
  }

  while (offset < targetBytes.byteLength) {
    const chunkLen = Math.min(127, targetBytes.byteLength - offset);
    parts.push(new Uint8Array([chunkLen]));
    parts.push(targetBytes.subarray(offset, offset + chunkLen));
    offset += chunkLen;
  }
  return concatBytes(...parts);
}

type PackInputEntry =
  | { kind: "object"; obj: BuiltGitObject }
  | { kind: "ref_delta"; baseOidBytes: Uint8Array; deltaBytes: Uint8Array };

interface PackEntryLocation {
  oid: string;
  kind: ObjectKindStr;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

function gitObjTypeNum(t: GitObjType): number {
  switch (t) {
    case "commit":
      return 1;
    case "tree":
      return 2;
    case "blob":
      return 3;
    case "tag":
      return 4;
  }
}

export async function buildPackfile(
  format: GitHashFormat,
  entries: readonly PackInputEntry[],
): Promise<{ pack: Uint8Array; entryLocations: PackEntryLocation[] }> {
  const header = new Uint8Array(12);
  header.set(TEXT_ENCODER.encode("PACK"), 0);
  const view = new DataView(header.buffer);
  view.setUint32(4, 2, false); // version 2
  view.setUint32(8, entries.length, false);

  const bodyParts: Uint8Array[] = [header];
  const entryLocations: PackEntryLocation[] = [];
  let offset = header.byteLength;

  for (const entry of entries) {
    if (entry.kind === "object") {
      const entryHeader = encodePackEntryHeader(
        gitObjTypeNum(entry.obj.type),
        entry.obj.payload.byteLength,
      );
      const compressed = await zlibDeflate(entry.obj.payload);
      const compressedLen = entryHeader.byteLength + compressed.byteLength;
      entryLocations.push({
        oid: entry.obj.oidHex,
        kind: entry.obj.type,
        pack_offset: offset,
        compressed_len: compressedLen,
        uncompressed_len: entry.obj.payload.byteLength,
        delta_base: null,
      });
      bodyParts.push(entryHeader, compressed);
      offset += compressedLen;
    } else {
      const entryHeader = encodePackEntryHeader(7, entry.deltaBytes.byteLength); // OBJ_REF_DELTA = 7
      const compressed = await zlibDeflate(entry.deltaBytes);
      bodyParts.push(entryHeader, entry.baseOidBytes, compressed);
      offset += entryHeader.byteLength + entry.baseOidBytes.byteLength + compressed.byteLength;
    }
  }

  const withoutTrailer = concatBytes(...bodyParts);
  const checksum = format === "sha256" ? await sha256(withoutTrailer) : await sha1(withoutTrailer);
  return { pack: concatBytes(withoutTrailer, checksum), entryLocations };
}

export function pktLine(data: string | Uint8Array): Uint8Array {
  const bytes = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const totalLen = bytes.byteLength + 4;
  const prefix = TEXT_ENCODER.encode(totalLen.toString(16).padStart(4, "0"));
  return concatBytes(prefix, bytes);
}

export const PKT_FLUSH = TEXT_ENCODER.encode("0000");
const PKT_DELIM = TEXT_ENCODER.encode("0001");

export function buildReceivePackBody(commands: readonly string[], pack: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [];
  commands.forEach((cmd, idx) => {
    const line = idx === 0 ? `${cmd}\0report-status\n` : `${cmd}\n`;
    parts.push(pktLine(line));
  });
  parts.push(PKT_FLUSH);
  parts.push(pack);
  return concatBytes(...parts);
}

export function buildV2LsRefsBody(prefixes: readonly string[] = []): Uint8Array {
  const parts: Uint8Array[] = [pktLine("command=ls-refs\n"), PKT_DELIM, pktLine("symrefs\n"), pktLine("peel\n")];
  for (const p of prefixes) {
    parts.push(pktLine(`ref-prefix ${p}\n`));
  }
  parts.push(PKT_FLUSH);
  return concatBytes(...parts);
}

export function buildV2FetchBody(opts: {
  wants: readonly string[];
  haves?: readonly string[];
  filter?: string;
  ofsDelta?: boolean;
  sidebandAll?: boolean;
}): Uint8Array {
  const parts: Uint8Array[] = [pktLine("command=fetch\n"), PKT_DELIM];
  if (opts.ofsDelta) {
    parts.push(pktLine("ofs-delta\n"));
  }
  if (opts.sidebandAll) {
    parts.push(pktLine("sideband-all\n"));
  }
  if (opts.filter) {
    parts.push(pktLine(`filter ${opts.filter}\n`));
  }
  for (const w of opts.wants) {
    parts.push(pktLine(`want ${w}\n`));
  }
  for (const h of opts.haves ?? []) {
    parts.push(pktLine(`have ${h}\n`));
  }
  parts.push(pktLine("done\n"));
  parts.push(PKT_FLUSH);
  return concatBytes(...parts);
}

export function buildV1UploadPackBody(opts: {
  wants: readonly string[];
  caps: string;
  haves?: readonly string[];
  done?: boolean;
}): Uint8Array {
  const parts: Uint8Array[] = [];
  opts.wants.forEach((oid, idx) => {
    parts.push(pktLine(idx === 0 ? `want ${oid} ${opts.caps}\n` : `want ${oid}\n`));
  });
  parts.push(PKT_FLUSH);
  for (const oid of opts.haves ?? []) {
    parts.push(pktLine(`have ${oid}\n`));
  }
  if (opts.done ?? true) {
    parts.push(pktLine("done\n"));
  }
  return concatBytes(...parts);
}

/**
 * Strictly parses a sideband-framed `git-upload-pack` wire response: verifies
 * the exact preamble bytes, ensures every data frame carries sideband channel
 * `0x01` with `1 <= payload.byteLength <= maxChunkBytes`, requires a final
 * `0000` flush with zero trailing bytes, and returns the reassembled pack bytes.
 */
export function parseSidebandPackResponse(
  responseBytes: Uint8Array,
  expectedPrefix: Uint8Array,
  maxChunkBytes: number,
): { chunkSizes: number[]; packBytes: Uint8Array } {
  expect(responseBytes.byteLength).toBeGreaterThanOrEqual(expectedPrefix.byteLength + 4);
  expect(responseBytes.subarray(0, expectedPrefix.byteLength)).toEqual(expectedPrefix);

  let pos = expectedPrefix.byteLength;
  const chunks: Uint8Array[] = [];
  const chunkSizes: number[] = [];
  let sawFlush = false;

  while (pos < responseBytes.byteLength) {
    expect(pos + 4).toBeLessThanOrEqual(responseBytes.byteLength);
    const lenHex = TEXT_DECODER.decode(responseBytes.subarray(pos, pos + 4));
    expect(lenHex).toMatch(/^[0-9a-f]{4}$/);
    const len = Number.parseInt(lenHex, 16);
    if (len === 0) {
      sawFlush = true;
      pos += 4;
      break;
    }
    expect(len).toBeGreaterThan(5);
    expect(pos + len).toBeLessThanOrEqual(responseBytes.byteLength);
    const payload = responseBytes.subarray(pos + 4, pos + len);
    expect(payload[0]).toBe(0x01);
    const data = payload.subarray(1);
    expect(data.byteLength).toBeGreaterThan(0);
    expect(data.byteLength).toBeLessThanOrEqual(maxChunkBytes);
    chunks.push(data);
    chunkSizes.push(data.byteLength);
    pos += len;
  }

  expect(sawFlush).toBe(true);
  expect(pos).toBe(responseBytes.byteLength);
  return { chunkSizes, packBytes: concatBytes(...chunks) };
}

/**
 * Strictly parses a sideband-framed `git-receive-pack` report-status response
 * into channel-1 data text and channel-2 progress lines.
 */
export function parseReceivePackSideband(
  wire: Uint8Array,
): { dataText: string; progressLines: string[] } {
  const dataChunks: Uint8Array[] = [];
  const progressLines: string[] = [];
  const items = parsePktLines(wire);
  expect(items.at(-1)?.kind).toBe("flush");
  for (const item of items) {
    if (item.kind !== "data" || !item.data) continue;
    const channel = item.data[0];
    const chunk = item.data.subarray(1);
    if (channel === 0x01) {
      dataChunks.push(chunk);
    } else if (channel === 0x02) {
      progressLines.push(TEXT_DECODER.decode(chunk));
    } else {
      throw new Error(`unexpected sideband channel ${String(channel)}`);
    }
  }
  return { dataText: TEXT_DECODER.decode(concatBytes(...dataChunks)), progressLines };
}

interface ParsedPktItem {
  kind: "flush" | "delim" | "response_end" | "data";
  data?: Uint8Array;
}

function parsePktLines(bytes: Uint8Array): ParsedPktItem[] {
  const items: ParsedPktItem[] = [];
  let pos = 0;
  while (pos + 4 <= bytes.byteLength) {
    const lenHex = TEXT_DECODER.decode(bytes.subarray(pos, pos + 4));
    const len = Number.parseInt(lenHex, 16);
    if (Number.isNaN(len)) {
      break;
    }
    if (len === 0) {
      items.push({ kind: "flush" });
      pos += 4;
    } else if (len === 1) {
      items.push({ kind: "delim" });
      pos += 4;
    } else if (len === 2) {
      items.push({ kind: "response_end" });
      pos += 4;
    } else {
      items.push({ kind: "data", data: bytes.subarray(pos + 4, pos + len) });
      pos += len;
    }
  }
  return items;
}

/** Extracts the raw `PACK...` binary payload from a Git v2 sideband `fetch` response. */
export function extractPackFromV2Fetch(responseBytes: Uint8Array): Uint8Array {
  const lines = parsePktLines(responseBytes);
  let inPackfile = false;
  const chunks: Uint8Array[] = [];
  for (const line of lines) {
    if (line.kind !== "data" || !line.data) {
      continue;
    }
    if (!inPackfile) {
      if (TEXT_DECODER.decode(line.data) === "packfile\n") {
        inPackfile = true;
      }
      continue;
    }
    // Sideband channel 1 carries packfile bytes
    if (line.data.byteLength > 1 && line.data[0] === 1) {
      chunks.push(line.data.subarray(1));
    }
  }
  return concatBytes(...chunks);
}

export function readPackHeader(packBytes: Uint8Array): { magic: string; version: number; count: number } {
  const view = new DataView(packBytes.buffer, packBytes.byteOffset, packBytes.byteLength);
  return {
    magic: TEXT_DECODER.decode(packBytes.subarray(0, 4)),
    version: view.getUint32(4, false),
    count: view.getUint32(8, false),
  };
}

// ---------------------------------------------------------------------------
// Minimal DAG-CBOR Decoder for Firehose Frame & CAR v1 Test Assertions
// ---------------------------------------------------------------------------

function readCborItem(bytes: Uint8Array, start: number): { value: unknown; next: number } {
  const initial = bytes[start]!;
  const major = initial >> 5;
  const info = initial & 0x1f;
  let pos = start + 1;

  const readUint = (): number => {
    if (info < 24) return info;
    if (info === 24) {
      const v = bytes[pos]!;
      pos += 1;
      return v;
    }
    if (info === 25) {
      const v = (bytes[pos]! << 8) | bytes[pos + 1]!;
      pos += 2;
      return v;
    }
    if (info === 26) {
      const view = new DataView(bytes.buffer, bytes.byteOffset + pos, 4);
      pos += 4;
      return view.getUint32(0, false);
    }
    if (info === 27) {
      const view = new DataView(bytes.buffer, bytes.byteOffset + pos, 8);
      pos += 8;
      return Number(view.getBigUint64(0, false));
    }
    throw new Error(`unsupported CBOR additional info ${info}`);
  };

  switch (major) {
    case 0:
      return { value: readUint(), next: pos };
    case 1:
      return { value: -1 - readUint(), next: pos };
    case 2: {
      const len = readUint();
      return { value: bytes.slice(pos, pos + len), next: pos + len };
    }
    case 3: {
      const len = readUint();
      return { value: TEXT_DECODER.decode(bytes.subarray(pos, pos + len)), next: pos + len };
    }
    case 4: {
      const len = readUint();
      const arr: unknown[] = [];
      for (let i = 0; i < len; i++) {
        const item = readCborItem(bytes, pos);
        arr.push(item.value);
        pos = item.next;
      }
      return { value: arr, next: pos };
    }
    case 5: {
      const len = readUint();
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < len; i++) {
        const k = readCborItem(bytes, pos);
        pos = k.next;
        const v = readCborItem(bytes, pos);
        pos = v.next;
        obj[String(k.value)] = v.value;
      }
      return { value: obj, next: pos };
    }
    case 6: {
      // Tag (e.g. tag 42 CID link)
      const tag = readUint();
      const inner = readCborItem(bytes, pos);
      return { value: { $tag: tag, value: inner.value }, next: inner.next };
    }
    case 7: {
      if (info === 20) return { value: false, next: pos };
      if (info === 21) return { value: true, next: pos };
      if (info === 22) return { value: null, next: pos };
      throw new Error(`unsupported CBOR simple value ${info}`);
    }
    default:
      throw new Error(`unsupported CBOR major type ${major}`);
  }
}

export interface DecodedFirehoseFrame {
  header: { op: number; t?: string };
  body: Record<string, unknown>;
}

function encodeCborText(value: string): Uint8Array {
  const utf8 = TEXT_ENCODER.encode(value);
  const len = utf8.byteLength;
  let header: Uint8Array;
  if (len < 24) {
    header = new Uint8Array([0x60 | len]);
  } else if (len < 0x100) {
    header = new Uint8Array([0x78, len]);
  } else if (len < 0x10000) {
    header = new Uint8Array([0x79, (len >> 8) & 0xff, len & 0xff]);
  } else {
    header = new Uint8Array([
      0x7a,
      (len >>> 24) & 0xff,
      (len >>> 16) & 0xff,
      (len >>> 8) & 0xff,
      len & 0xff,
    ]);
  }
  return concatBytes(header, utf8);
}

/**
 * Encodes a canonical DAG-CBOR ATProto `#info` firehose frame (header + body)
 * for direct FirehoseDO / outbox delivery tests.
 */
export function encodeTestInfoFrame(name: string, message: string): Uint8Array {
  return concatBytes(
    new Uint8Array([0xa2]),
    encodeCborText("t"),
    encodeCborText("#info"),
    encodeCborText("op"),
    new Uint8Array([0x01]),
    new Uint8Array([0xa2]),
    encodeCborText("name"),
    encodeCborText(name),
    encodeCborText("message"),
    encodeCborText(message),
  );
}

export function decodeFirehoseFrame(bytes: Uint8Array): DecodedFirehoseFrame {
  const h = readCborItem(bytes, 0);
  const b = readCborItem(bytes, h.next);
  return {
    header: h.value as { op: number; t?: string },
    body: b.value as Record<string, unknown>,
  };
}

function readUvarint(bytes: Uint8Array, start: number): { value: number; next: number } {
  let value = 0;
  let shift = 0;
  let pos = start;
  while (pos < bytes.byteLength) {
    const b = bytes[pos++]!;
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value, next: pos };
    }
    shift += 7;
  }
  throw new Error("truncated varint");
}

export function inspectCarV1(bytes: Uint8Array): { version: number; rootCount: number; blockCount: number } {
  const hdrLen = readUvarint(bytes, 0);
  const hdrEnd = hdrLen.next + hdrLen.value;
  const hdr = readCborItem(bytes.subarray(hdrLen.next, hdrEnd), 0).value as {
    version: number;
    roots: unknown[];
  };
  let pos = hdrEnd;
  let blockCount = 0;
  while (pos < bytes.byteLength) {
    const blkLen = readUvarint(bytes, pos);
    pos = blkLen.next + blkLen.value;
    blockCount++;
  }
  return {
    version: hdr.version,
    rootCount: Array.isArray(hdr.roots) ? hdr.roots.length : 0,
    blockCount,
  };
}

export function nullOidHex(format: GitHashFormat): string {
  return "0".repeat(format === "sha256" ? 64 : 40);
}

// ---------------------------------------------------------------------------
// Shared RPC, JWT, Repo Creation, and Pack-Push Test Helpers
// ---------------------------------------------------------------------------

export function expectOk<T = unknown>(raw: string): T {
  const parsed = JSON.parse(raw) as RpcEnvelope<T>;
  if (!("ok" in parsed)) {
    throw new Error(`expected ok RPC envelope, got err: ${JSON.stringify(parsed.err)}`);
  }
  return parsed.ok;
}

export function expectErr(raw: string): RpcErrorDto {
  const parsed = JSON.parse(raw) as RpcEnvelope<unknown>;
  if (!("err" in parsed)) {
    throw new Error(`expected err RPC envelope, got ok: ${JSON.stringify(parsed.ok)}`);
  }
  return parsed.err;
}

interface PartialCommitPushTx {
  ref_updates?: RefUpdateDto[];
  new_default_branch?: string | null;
  pack?: PushPackDto | null;
  record_writes?: RecordWriteDto[];
  at_commit?: SignedAtCommitDto | null;
  outbox?: OutboxEntryDto | null;
}

export async function rpcCommitPush(
  stub: DurableObjectStub<RepoDO>,
  partial: PartialCommitPushTx,
): Promise<string> {
  return stub.rpc(
    "commitPush",
    JSON.stringify({
      ref_updates: partial.ref_updates ?? [],
      new_default_branch: partial.new_default_branch ?? null,
      pack: partial.pack ?? null,
      record_writes: partial.record_writes ?? [],
      at_commit: partial.at_commit ?? null,
      outbox: partial.outbox ?? null,
    }),
  );
}

export async function firehoseLatestSeq(): Promise<number> {
  const firehose = env.FIREHOSE_DO.getByName("global");
  const bounds = expectOk<{ oldest_seq: number | null; latest_seq: number }>(
    await firehose.firehoseRpc("bounds", "{}"),
  );
  return bounds.latest_seq;
}

export function decodeJwtClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  expect(parts).toHaveLength(3);
  return JSON.parse(
    TEXT_DECODER.decode(Uint8Array.fromBase64(parts[1]!, { alphabet: "base64url" })),
  ) as Record<string, unknown>;
}

export function sampleHostedRepo(
  did: string,
  overrides: Partial<HostedRepoDto> = {},
): HostedRepoDto {
  return {
    did,
    owner: "did:plc:alice000000000000000000000",
    rkey: "prusik",
    name: "Prusik",
    object_format: "sha256",
    visibility: "public",
    contribution_policy: "anyone",
    default_branch: "main",
    description: "test repo",
    created_at_secs: 1_700_000_000,
    ...overrides,
  };
}

/**
 * Generates deterministic high-entropy bytes that do not compress significantly
 * under zlib, useful for creating packs that reliably exceed the 64 KiB inline
 * pack threshold and spill to R2 naturally.
 */
export function incompressibleBytes(byteLength: number, seed = 0x12345678): Uint8Array {
  const out = new Uint8Array(byteLength);
  let state = seed >>> 0;
  for (let i = 0; i < byteLength; i++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out[i] = state & 0xff;
  }
  return out;
}

function sendWorkerRequest(request: Request, envOverride?: Env): Promise<Response> {
  return envOverride ? fetchWithEnv(request, envOverride) : SELF.fetch(request);
}

export async function postSignedXrpc(
  account: TestAccount,
  nsid: string,
  body: Record<string, unknown>,
  opts: {
    aud?: string;
    env?: Env;
  } = {},
): Promise<Response> {
  const tok = await account.mintJwt(opts.aud ?? TEST_KNOT_DID, nsid);
  return sendWorkerRequest(
    new Request(`${TEST_BASE}/xrpc/${nsid}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${tok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    }),
    opts.env,
  );
}

interface CreateRepoInput {
  name: string;
  description?: string;
  private?: boolean;
  did?: string;
  spindle?: string;
  source?: Record<string, unknown>;
}

export async function createRepo(
  account: TestAccount,
  input: CreateRepoInput,
  opts: { env?: Env } = {},
): Promise<{ did: string; key: string; response: Response }> {
  const response = await postSignedXrpc(
    account,
    "org.tangled.repo.createRepo",
    input as unknown as Record<string, unknown>,
    opts,
  );
  expect(response.status).toBe(200);
  const created = (await response.json()) as { did: string; key: string };
  return { did: created.did, key: created.key, response };
}

interface SimpleCommitPackResult {
  blobs: Record<string, BuiltGitObject>;
  extraBlobs: BuiltGitObject[];
  tree: BuiltGitObject;
  commit: BuiltGitObject;
  pack: Uint8Array;
  locationsForPack(packId: string): PackLocationDto[];
}

export async function buildSimpleCommitPack(params: {
  format?: GitHashFormat;
  files: Record<string, string | Uint8Array>;
  reusedTreeEntries?: readonly TreeEntryInput[];
  extraBlobs?: readonly (string | Uint8Array)[];
  parentsHex?: string[];
  authorName?: string;
  authorEmail?: string;
  timestampSecs?: number;
  message?: string;
}): Promise<SimpleCommitPackResult> {
  const format = params.format ?? "sha256";
  const blobs: Record<string, BuiltGitObject> = {};
  const treeEntries: TreeEntryInput[] = [...(params.reusedTreeEntries ?? [])];
  const packEntries: PackInputEntry[] = [];

  for (const [name, content] of Object.entries(params.files)) {
    const raw = typeof content === "string" ? TEXT_ENCODER.encode(content) : content;
    const blob = await hashGitObject(format, "blob", raw);
    blobs[name] = blob;
    treeEntries.push({ mode: "100644", name, oidBytes: blob.oidBytes });
    packEntries.push({ kind: "object", obj: blob });
  }

  const extraBlobs: BuiltGitObject[] = [];
  for (const content of params.extraBlobs ?? []) {
    const raw = typeof content === "string" ? TEXT_ENCODER.encode(content) : content;
    const blob = await hashGitObject(format, "blob", raw);
    extraBlobs.push(blob);
    packEntries.push({ kind: "object", obj: blob });
  }

  const tree = await hashGitObject(format, "tree", buildTreePayload(treeEntries));
  const commit = await hashGitObject(
    format,
    "commit",
    buildCommitPayload({
      treeHex: tree.oidHex,
      parentsHex: params.parentsHex,
      authorName: params.authorName,
      authorEmail: params.authorEmail,
      timestampSecs: params.timestampSecs,
      message: params.message ?? "commit",
    }),
  );

  packEntries.push({ kind: "object", obj: tree }, { kind: "object", obj: commit });
  const { pack, entryLocations } = await buildPackfile(format, packEntries);
  return {
    blobs,
    extraBlobs,
    tree,
    commit,
    pack,
    locationsForPack(packId: string): PackLocationDto[] {
      return entryLocations.map((loc) => ({ ...loc, pack_id: packId }));
    },
  };
}

export async function pushPack(
  account: TestAccount,
  repoDid: string,
  params: {
    pack: Uint8Array;
    ref?: string;
    oldOid?: string;
    newOid?: string;
    commands?: readonly string[];
    format?: GitHashFormat;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<Response> {
  const format = params.format ?? "sha256";
  const ref = params.ref ?? "refs/heads/main";
  const commands =
    params.commands ?? [`${params.oldOid ?? nullOidHex(format)} ${params.newOid!} ${ref}`];
  const tok = await account.mintJwt(repoDid, "org.tangled.git.receivePack");
  const authHeader = params.authMode === "basic" ? basicAuth("git", tok) : `Bearer ${tok}`;
  return sendWorkerRequest(
    new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: authHeader,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(commands, params.pack),
    }),
    params.env,
  );
}

export async function pushSimpleCommit(
  account: TestAccount,
  repoDid: string,
  opts: {
    files: Record<string, string | Uint8Array>;
    reusedTreeEntries?: readonly TreeEntryInput[];
    extraBlobs?: readonly (string | Uint8Array)[];
    format?: GitHashFormat;
    ref?: string;
    oldOid?: string;
    parentsHex?: string[];
    authorName?: string;
    authorEmail?: string;
    timestampSecs?: number;
    message?: string;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<SimpleCommitPackResult> {
  const ref = opts.ref ?? "refs/heads/main";
  const built = await buildSimpleCommitPack({
    format: opts.format,
    files: opts.files,
    reusedTreeEntries: opts.reusedTreeEntries,
    extraBlobs: opts.extraBlobs,
    parentsHex: opts.parentsHex,
    authorName: opts.authorName,
    authorEmail: opts.authorEmail,
    timestampSecs: opts.timestampSecs,
    message: opts.message,
  });
  const pushResp = await pushPack(account, repoDid, {
    pack: built.pack,
    ref,
    oldOid: opts.oldOid,
    newOid: built.commit.oidHex,
    format: opts.format,
    authMode: opts.authMode,
    env: opts.env,
  });
  expect(pushResp.status).toBe(200);
  const report = await pushResp.text();
  expect(report).toContain("unpack ok");
  expect(report).toContain(`ok ${ref}`);
  return built;
}

interface CreateRepoAndPushResult extends SimpleCommitPackResult {
  repoDid: string;
  key: string;
}

export async function createRepoAndPush(
  account: TestAccount,
  opts: CreateRepoInput & {
    files: Record<string, string | Uint8Array>;
    extraBlobs?: readonly (string | Uint8Array)[];
    format?: GitHashFormat;
    ref?: string;
    timestampSecs?: number;
    message?: string;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<CreateRepoAndPushResult> {
  const created = await createRepo(
    account,
    {
      name: opts.name,
      description: opts.description,
      private: opts.private,
      did: opts.did,
      spindle: opts.spindle,
      source: opts.source,
    },
    { env: opts.env },
  );
  const pushed = await pushSimpleCommit(account, created.did, {
    files: opts.files,
    extraBlobs: opts.extraBlobs,
    format: opts.format,
    ref: opts.ref,
    timestampSecs: opts.timestampSecs,
    message: opts.message,
    authMode: opts.authMode,
    env: opts.env,
  });
  return {
    repoDid: created.did,
    key: created.key,
    ...pushed,
  };
}
