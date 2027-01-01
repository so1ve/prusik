import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { expect, vi } from "vitest";
import { extractR2S3Credentials, type R2S3Credentials } from "../src/config.js";
import { ComputeContainer } from "../src/do/compute-container.js";
import type { RepoDO } from "../src/do/repo/index.js";
import worker from "../src/index.js";
import type { RpcEnvelope } from "../src/lib/errors.js";
import { concatChunks } from "../src/lib/streams.js";
import { handleNotifyQueue, type NotifyQueueMessage } from "../src/runtime/queue.js";

type ObjectFormatStr = "sha1" | "sha256";
type VisibilityStr = "public" | "private";
type ContributionPolicyStr = "anyone" | "collaborators" | "members";
type ObjectKindStr = "commit" | "tree" | "blob" | "tag";
type PackStateDto = "Active" | { Retiring: { retiring_at_secs: number } };
type RpcErrorDto = Extract<RpcEnvelope<never>, { err: unknown }>["err"];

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
export const TEST_R2_S3_CREDS: R2S3Credentials = extractR2S3Credentials({
  PRUSIK_S3_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
  PRUSIK_S3_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  PRUSIK_S3_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  PRUSIK_S3_BUCKET: "prusik-objects",
})!;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE32_LOWER = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_SORTABLE = "234567abcdefghijklmnopqrstuvwxyz";

export function testRecordCid(seed: number): string {
  const raw = new Uint8Array(36);
  raw.set([0x01, 0x71, 0x12, 0x20], 0);
  new DataView(raw.buffer).setUint32(4, seed >>> 0, false);

  let out = "b";
  let bits = 0;
  let value = 0;

  for (const byte of raw) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_LOWER[(value >>> bits) & 0x1f]!;
    }
  }

  if (bits > 0) out += BASE32_LOWER[(value << (5 - bits)) & 0x1f]!;

  return out;
}

export function testTid(n: number): string {
  return `3lubrptx57d${BASE32_SORTABLE[(n >> 5) & 0x1f]!}${BASE32_SORTABLE[n & 0x1f]!}`;
}

export function syntheticOid(prefix: number, idx: number, format: ObjectFormatStr = "sha256"): string {
  const hexLen = format === "sha256" ? 64 : 40;
  return `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(hexLen - 2, "0")}`;
}

function base58Encode(bytes: Uint8Array): string {
  let num = 0n;
  for (const b of bytes) num = (num << 8n) | BigInt(b);

  let out = "";
  while (num > 0n) {
    out = BASE58_ALPHABET[Number(num % 58n)]! + out;
    num /= 58n;
  }

  for (const b of bytes) {
    if (b === 0) out = BASE58_ALPHABET[0] + out;
    else break;
  }

  return out;
}

export const base64UrlEncode = (bytes: Uint8Array) =>
  bytes.toBase64({ alphabet: "base64url", omitPadding: true });

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  return concatChunks(parts, parts.reduce((sum, p) => sum + p.byteLength, 0));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

// ---------------------------------------------------------------------------
// Test ATProto Accounts (WebCrypto P-256 ES256) + Mock PLC / Compute / Containers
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

  const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const compressed = new Uint8Array(33);
  compressed[0] = (rawPub[64]! & 1) === 1 ? 0x03 : 0x02;
  compressed.set(rawPub.subarray(1, 33), 1);
  const multikey = `z${base58Encode(concatBytes(new Uint8Array([0x80, 0x24]), compressed))}`;

  const didDocument = {
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
    id: did,
    alsoKnownAs: [`at://${handle}`],
    verificationMethod: [{ id: `${did}#atproto`, type: "Multikey", controller: did, publicKeyMultibase: multikey }],
    service: [{ id: "#atproto_pds", type: "AtprotoPersonalDataServer", serviceEndpoint: pdsUrl }],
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

export function failingStreamResponse(err: unknown, status = 200): Response {
  return new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0x7b]));
        controller.error(err);
      },
    }),
    { status },
  );
}

export function makeMockComputeContainerNs(
  onFetch: (shard: string, req: Request) => Promise<Response> | Response,
): Env["COMPUTE_CONTAINER"] {
  return {
    getByName: (shard: string) => ({ fetch: (req: Request) => onFetch(shard, req) }),
  } as unknown as Env["COMPUTE_CONTAINER"];
}

export function makeFakeComputeContainer(
  onPortFetch: (url: string) => Promise<Response> | Response,
  envOverride: Env,
): { computeDo: ComputeContainer; getStartCount: () => number; isRunning: () => boolean } {
  let startCount = 0;
  let running = false;

  const fakeContainer = {
    get running() {
      return running;
    },

    getTcpPort: () =>
      ({
        fetch(input: RequestInfo | URL) {
          const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          return onPortFetch(url);
        },
      }) as unknown as Fetcher,

    start() {
      startCount += 1;
      running = true;
    },

    async setInactivityTimeout() {},
  } as unknown as Container;

  const computeDo = Object.defineProperties(Object.create(ComputeContainer.prototype), {
    ctx: { value: { container: fakeContainer } },
    env: { value: envOverride },
    readyPromise: { value: null, writable: true },
    isReady: { value: false, writable: true },
  }) as ComputeContainer;

  return { computeDo, getStartCount: () => startCount, isRunning: () => running };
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

type FetchInterceptor = (url: URL, init?: RequestInit) => Promise<Response | null> | Response | null;

export function installMockPlc(
  accounts: readonly TestAccount[],
  opts: { extraDidDocs?: Record<string, Record<string, unknown>>; interceptors?: readonly FetchInterceptor[] } = {},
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
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl);

    for (const handler of interceptors) {
      const resp = await handler(url, init);
      if (resp !== null) return resp;
    }

    if (url.origin === "https://plc.directory") {
      const did = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
      const doc = extraDidDocs[did] ?? byDid.get(did);
      return doc
        ? Response.json(doc)
        : Response.json({ message: `DID ${did} not found` }, { status: 404 });
    }

    if (url.pathname === "/.well-known/did.json") {
      const doc = extraDidDocs[`did:web:${url.hostname}`] ?? byDid.get(`did:web:${url.hostname}`);
      if (doc) return Response.json(doc);
    }

    if (pdsOrigins.has(url.origin) && url.pathname === "/xrpc/com.atproto.repo.getRecord") {
      return Response.json({ error: "RecordNotFound", message: "not found" }, { status: 400 });
    }

    throw new Error(`unexpected outbound fetch in test: ${rawUrl}`);
  });
}

export function installMockCompute(
  accounts: readonly TestAccount[],
  handler: (pathname: string, init?: RequestInit) => Promise<Response | null> | Response | null,
): void {
  installMockPlc(accounts, {
    interceptors: [
      (url, init) => (url.origin === "https://compute.example.test" ? handler(url.pathname, init) : null),
    ],
  });
}

export function requestBodyToText(init?: RequestInit): string {
  const body = init?.body;
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return TEXT_DECODER.decode(body);
  if (body instanceof ArrayBuffer) return TEXT_DECODER.decode(new Uint8Array(body));

  return "";
}

export function getHeaderValue(init: RequestInit | undefined, name: string): string | null {
  return init?.headers ? new Headers(init.headers).get(name) : null;
}

export const basicAuth = (user: string, password: string) => `Basic ${btoa(`${user}:${password}`)}`;

// ---------------------------------------------------------------------------
// Git Object, Packfile, and Pkt-line Helpers
// ---------------------------------------------------------------------------

export interface BuiltGitObject {
  type: ObjectKindStr;
  oidHex: string;
  oidBytes: Uint8Array;
  payload: Uint8Array;
}

interface TreeEntryInput {
  mode: string;
  name: string;
  oidBytes: Uint8Array;
}

async function hashGitObject(
  format: ObjectFormatStr,
  type: ObjectKindStr,
  payload: Uint8Array,
): Promise<BuiltGitObject> {
  const full = concatBytes(TEXT_ENCODER.encode(`${type} ${payload.byteLength}\0`), payload);
  const oidBytes = new Uint8Array(
    await crypto.subtle.digest(format === "sha256" ? "SHA-256" : "SHA-1", full),
  );

  return { type, oidHex: oidBytes.toHex(), oidBytes, payload };
}

function buildTreePayload(entries: readonly TreeEntryInput[]): Uint8Array {
  const sorted = [...entries].sort((a, b) => {
    const ka = a.mode === "40000" ? `${a.name}/` : a.name;
    const kb = b.mode === "40000" ? `${b.name}/` : b.name;

    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });

  return concatBytes(...sorted.flatMap((e) => [TEXT_ENCODER.encode(`${e.mode} ${e.name}\0`), e.oidBytes]));
}

function buildCommitPayload(params: {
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

  const lines = [
    `tree ${params.treeHex}`,
    ...(params.parentsHex ?? []).map((p) => `parent ${p}`),
    `author ${name} <${email}> ${ts} +0000`,
    `committer ${name} <${email}> ${ts} +0000`,
    "",
    params.message.endsWith("\n") ? params.message : `${params.message}\n`,
  ];

  return TEXT_ENCODER.encode(lines.join("\n"));
}

async function zlibDeflate(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await new Response(new Response(data).body!.pipeThrough(new CompressionStream("deflate"))).arrayBuffer(),
  );
}

function encodePackEntryHeader(typeNum: number, size: number): Uint8Array {
  const bytes: number[] = [];
  let rem = size >>> 4;
  bytes.push(((typeNum & 0x07) << 4) | (size & 0x0f) | (rem > 0 ? 0x80 : 0));
  while (rem > 0) {
    const next = rem & 0x7f;
    rem >>>= 7;
    bytes.push(next | (rem > 0 ? 0x80 : 0));
  }

  return new Uint8Array(bytes);
}

const OBJ_TYPE_NUM: Record<ObjectKindStr, number> = { commit: 1, tree: 2, blob: 3, tag: 4 };

async function buildPackfile(
  format: ObjectFormatStr,
  objects: readonly BuiltGitObject[],
): Promise<{ pack: Uint8Array; entryLocations: Omit<PackLocationDto, "pack_id">[] }> {
  const header = new Uint8Array(12);
  header.set(TEXT_ENCODER.encode("PACK"), 0);
  const view = new DataView(header.buffer);
  view.setUint32(4, 2, false);
  view.setUint32(8, objects.length, false);

  const bodyParts: Uint8Array[] = [header];
  const entryLocations: Omit<PackLocationDto, "pack_id">[] = [];
  let offset = header.byteLength;

  for (const obj of objects) {
    const entryHeader = encodePackEntryHeader(OBJ_TYPE_NUM[obj.type], obj.payload.byteLength);
    const compressed = await zlibDeflate(obj.payload);
    const compressedLen = entryHeader.byteLength + compressed.byteLength;
    entryLocations.push({
      oid: obj.oidHex,
      kind: obj.type,
      pack_offset: offset,
      compressed_len: compressedLen,
      uncompressed_len: obj.payload.byteLength,
      delta_base: null,
    });

    bodyParts.push(entryHeader, compressed);
    offset += compressedLen;
  }

  const withoutTrailer = concatBytes(...bodyParts);
  const checksum = new Uint8Array(
    await crypto.subtle.digest(format === "sha256" ? "SHA-256" : "SHA-1", withoutTrailer),
  );

  return { pack: concatBytes(withoutTrailer, checksum), entryLocations };
}

export function pktLine(data: string | Uint8Array): Uint8Array {
  const bytes = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  return concatBytes(TEXT_ENCODER.encode((bytes.byteLength + 4).toString(16).padStart(4, "0")), bytes);
}

export const PKT_FLUSH = TEXT_ENCODER.encode("0000");
const PKT_DELIM = TEXT_ENCODER.encode("0001");

export function buildReceivePackBody(commands: readonly string[], pack: Uint8Array): Uint8Array {
  return concatBytes(
    ...commands.map((cmd, i) => pktLine(i === 0 ? `${cmd}\0report-status\n` : `${cmd}\n`)),
    PKT_FLUSH,
    pack,
  );
}

export function buildV2FetchBody(opts: {
  wants: readonly string[];
  haves?: readonly string[];
  ofsDelta?: boolean;
  sidebandAll?: boolean;
}): Uint8Array {
  const parts: Uint8Array[] = [pktLine("command=fetch\n"), PKT_DELIM];
  if (opts.ofsDelta) parts.push(pktLine("ofs-delta\n"));
  if (opts.sidebandAll) parts.push(pktLine("sideband-all\n"));
  for (const w of opts.wants) parts.push(pktLine(`want ${w}\n`));
  for (const h of opts.haves ?? []) parts.push(pktLine(`have ${h}\n`));
  parts.push(pktLine("done\n"), PKT_FLUSH);

  return concatBytes(...parts);
}

interface ParsedPktItem {
  kind: "flush" | "delim" | "response_end" | "data";
  data?: Uint8Array;
}

function parsePktLines(bytes: Uint8Array): ParsedPktItem[] {
  const items: ParsedPktItem[] = [];
  let pos = 0;

  while (pos + 4 <= bytes.byteLength) {
    const len = Number.parseInt(TEXT_DECODER.decode(bytes.subarray(pos, pos + 4)), 16);
    if (Number.isNaN(len)) break;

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

export function parseSidebandPackResponse(
  responseBytes: Uint8Array,
  expectedPrefix: Uint8Array,
  maxChunkBytes: number,
): { chunkSizes: number[]; packBytes: Uint8Array } {
  expect(responseBytes.subarray(0, expectedPrefix.byteLength)).toEqual(expectedPrefix);
  const items = parsePktLines(responseBytes.subarray(expectedPrefix.byteLength));
  expect(items.at(-1)?.kind).toBe("flush");

  const chunks: Uint8Array[] = [];
  const chunkSizes: number[] = [];

  for (const item of items.slice(0, -1)) {
    expect(item.kind).toBe("data");
    expect(item.data![0]).toBe(0x01);
    const data = item.data!.subarray(1);
    expect(data.byteLength).toBeGreaterThan(0);
    expect(data.byteLength).toBeLessThanOrEqual(maxChunkBytes);
    chunks.push(data);
    chunkSizes.push(data.byteLength);
  }

  return { chunkSizes, packBytes: concatBytes(...chunks) };
}

export function extractPackFromV2Fetch(responseBytes: Uint8Array): Uint8Array {
  let inPackfile = false;
  const chunks: Uint8Array[] = [];

  for (const line of parsePktLines(responseBytes)) {
    if (line.kind !== "data" || !line.data) continue;
    if (!inPackfile) {
      if (TEXT_DECODER.decode(line.data) === "packfile\n") inPackfile = true;
    } else if (line.data.byteLength > 1 && line.data[0] === 1) {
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
// Minimal DAG-CBOR Firehose Frame Codec
// ---------------------------------------------------------------------------

function readCborItem(bytes: Uint8Array, start: number): { value: unknown; next: number } {
  const initial = bytes[start]!;
  const major = initial >> 5;
  const info = initial & 0x1f;
  let pos = start + 1;

  const readUint = (): number => {
    if (info < 24) return info;
    if (info === 24) return bytes[pos++]!;

    if (info === 25) {
      const v = (bytes[pos]! << 8) | bytes[pos + 1]!;
      pos += 2;
      return v;
    }

    if (info === 26) {
      const v = new DataView(bytes.buffer, bytes.byteOffset + pos, 4).getUint32(0, false);
      pos += 4;
      return v;
    }

    if (info === 27) {
      const v = Number(new DataView(bytes.buffer, bytes.byteOffset + pos, 8).getBigUint64(0, false));
      pos += 8;
      return v;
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
        const v = readCborItem(bytes, k.next);
        obj[String(k.value)] = v.value;
        pos = v.next;
      }

      return { value: obj, next: pos };
    }
    case 6: {
      const tag = readUint();
      const inner = readCborItem(bytes, pos);
      return { value: { $tag: tag, value: inner.value }, next: inner.next };
    }
    case 7:
      if (info === 20) return { value: false, next: pos };
      if (info === 21) return { value: true, next: pos };
      if (info === 22) return { value: null, next: pos };
      throw new Error(`unsupported CBOR simple value ${info}`);
    default:
      throw new Error(`unsupported CBOR major type ${major}`);
  }
}

export interface DecodedFirehoseFrame {
  header: { op: number; t?: string };
  body: Record<string, unknown>;
}

const cborShortText = (s: string) => {
  const utf8 = TEXT_ENCODER.encode(s);
  return concatBytes(utf8.byteLength < 24 ? new Uint8Array([0x60 | utf8.byteLength]) : new Uint8Array([0x78, utf8.byteLength]), utf8);
};

export function encodeTestInfoFrame(name: string, message: string): Uint8Array {
  return concatBytes(
    new Uint8Array([0xa2]),
    cborShortText("t"),
    cborShortText("#info"),
    cborShortText("op"),
    new Uint8Array([0x01, 0xa2]),
    cborShortText("name"),
    cborShortText(name),
    cborShortText("message"),
    cborShortText(message),
  );
}

export function decodeFirehoseFrame(bytes: Uint8Array): DecodedFirehoseFrame {
  const h = readCborItem(bytes, 0);
  const b = readCborItem(bytes, h.next);

  return { header: h.value as { op: number; t?: string }, body: b.value as Record<string, unknown> };
}

export const nullOidHex = (format: ObjectFormatStr) => "0".repeat(format === "sha256" ? 64 : 40);

// ---------------------------------------------------------------------------
// Shared RPC, Repo Creation, and Pack-Push Helpers
// ---------------------------------------------------------------------------

export function expectOk<T = unknown>(raw: string): T {
  const parsed = JSON.parse(raw) as RpcEnvelope<T>;
  if (!("ok" in parsed)) throw new Error(`expected ok RPC envelope, got err: ${JSON.stringify(parsed.err)}`);

  return parsed.ok;
}

export function expectErr(raw: string): RpcErrorDto {
  const parsed = JSON.parse(raw) as RpcEnvelope<unknown>;
  if (!("err" in parsed)) throw new Error(`expected err RPC envelope, got ok: ${JSON.stringify(parsed.ok)}`);

  return parsed.err;
}

export async function rpcCommitPush(
  stub: DurableObjectStub<RepoDO>,
  partial: Record<string, unknown>,
): Promise<string> {
  return stub.rpc(
    "commitPush",
    JSON.stringify({
      ref_updates: [],
      new_default_branch: null,
      pack: null,
      record_writes: [],
      at_commit: null,
      outbox: null,
      ...partial,
    }),
  );
}

export async function firehoseLatestSeq(): Promise<number> {
  const bounds = expectOk<{ latest_seq: number }>(
    await env.FIREHOSE_DO.getByName("global").firehoseRpc("bounds", "{}"),
  );

  return bounds.latest_seq;
}

export function decodeJwtClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  expect(parts).toHaveLength(3);

  return JSON.parse(TEXT_DECODER.decode(Uint8Array.fromBase64(parts[1]!, { alphabet: "base64url" }))) as Record<
    string,
    unknown
  >;
}

export function sampleHostedRepo(did: string, overrides: Partial<HostedRepoDto> = {}): HostedRepoDto {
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

const sendWorkerRequest = (request: Request, envOverride?: Env) =>
  envOverride ? fetchWithEnv(request, envOverride) : SELF.fetch(request);

export async function postSignedXrpc(
  account: TestAccount,
  nsid: string,
  body: Record<string, unknown>,
  opts: { aud?: string; env?: Env } = {},
): Promise<Response> {
  const tok = await account.mintJwt(opts.aud ?? TEST_KNOT_DID, nsid);

  return sendWorkerRequest(
    new Request(`${TEST_BASE}/xrpc/${nsid}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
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
  format?: ObjectFormatStr;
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
  const packObjects: BuiltGitObject[] = [];

  for (const [name, content] of Object.entries(params.files)) {
    const raw = typeof content === "string" ? TEXT_ENCODER.encode(content) : content;
    const blob = await hashGitObject(format, "blob", raw);
    blobs[name] = blob;
    treeEntries.push({ mode: "100644", name, oidBytes: blob.oidBytes });
    packObjects.push(blob);
  }

  const extraBlobs: BuiltGitObject[] = [];
  for (const content of params.extraBlobs ?? []) {
    const raw = typeof content === "string" ? TEXT_ENCODER.encode(content) : content;
    const blob = await hashGitObject(format, "blob", raw);
    extraBlobs.push(blob);
    packObjects.push(blob);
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
  packObjects.push(tree, commit);
  const { pack, entryLocations } = await buildPackfile(format, packObjects);

  return {
    blobs,
    extraBlobs,
    tree,
    commit,
    pack,
    locationsForPack: (packId) => entryLocations.map((loc) => ({ ...loc, pack_id: packId })),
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
    format?: ObjectFormatStr;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<Response> {
  const format = params.format ?? "sha256";
  const ref = params.ref ?? "refs/heads/main";
  const commands = params.commands ?? [`${params.oldOid ?? nullOidHex(format)} ${params.newOid!} ${ref}`];
  const tok = await account.mintJwt(repoDid, "org.tangled.git.receivePack");

  return sendWorkerRequest(
    new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: params.authMode === "basic" ? basicAuth("git", tok) : `Bearer ${tok}`,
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
    format?: ObjectFormatStr;
    ref?: string;
    oldOid?: string;
    parentsHex?: string[];
    timestampSecs?: number;
    message?: string;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<SimpleCommitPackResult> {
  const ref = opts.ref ?? "refs/heads/main";
  const built = await buildSimpleCommitPack(opts);
  const resp = await pushPack(account, repoDid, {
    pack: built.pack,
    ref,
    oldOid: opts.oldOid,
    newOid: built.commit.oidHex,
    format: opts.format,
    authMode: opts.authMode,
    env: opts.env,
  });

  expect(resp.status).toBe(200);
  const report = await resp.text();
  expect(report).toContain("unpack ok");
  expect(report).toContain(`ok ${ref}`);

  return built;
}

export async function createRepoAndPush(
  account: TestAccount,
  opts: CreateRepoInput & {
    files: Record<string, string | Uint8Array>;
    extraBlobs?: readonly (string | Uint8Array)[];
    format?: ObjectFormatStr;
    ref?: string;
    timestampSecs?: number;
    message?: string;
    authMode?: "bearer" | "basic";
    env?: Env;
  },
): Promise<SimpleCommitPackResult & { repoDid: string; key: string }> {
  const created = await createRepo(account, opts, { env: opts.env });
  const pushed = await pushSimpleCommit(account, created.did, opts);

  return { repoDid: created.did, key: created.key, ...pushed };
}
