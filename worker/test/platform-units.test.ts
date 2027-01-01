import { createHash, createHmac } from "node:crypto";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { extractR2S3Credentials } from "../src/config.js";
import { isPublicCacheableCacheControl } from "../src/index.js";
import { PortBridgeError } from "../src/lib/errors.js";
import { R2ChunkedWriter, type R2ChunkedWriterBucket } from "../src/lib/r2-chunked-writer.js";
import { assertAllowedOutboundUrl, guardedHttpFetch } from "../src/lib/ssrf.js";
import {
  createGitPackSidebandTransform,
  parseContentLength,
  readBoundedBody,
  readBoundedOrSpillStream,
} from "../src/lib/streams.js";
import { createR2Bridge, presignR2Url } from "../src/runtime/r2.js";
import {
  TEST_R2_S3_CREDS,
  concatBytes,
  failingStreamResponse,
  incompressibleBytes,
  parseSidebandPackResponse,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

function signAwsV4(canonicalReq: string, secretKey: string): string {
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    "20261228T120000Z",
    "20261228/auto/s3/aws4_request",
    createHash("sha256").update(canonicalReq).digest("hex"),
  ].join("\n");

  const kDate = createHmac("sha256", `AWS4${secretKey}`).update("20261228").digest();
  const kRegion = createHmac("sha256", kDate).update("auto").digest();
  const kService = createHmac("sha256", kRegion).update("s3").digest();
  const kSigning = createHmac("sha256", kService).update("aws4_request").digest();

  return createHmac("sha256", kSigning).update(stringToSign).digest("hex");
}

describe("Worker platform units", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parseContentLength and readBoundedBody validate Content-Length and reject chunked overflow", async () => {
    expect(parseContentLength(new Headers())).toBeNull();

    for (const invalid of ["", "   ", "-1", "+1", "1.5", "1e5", "12abc", "NaN", "Infinity"]) {
      expect(parseContentLength(new Headers({ "Content-Length": invalid })), invalid).toBeNull();
    }

    expect(parseContentLength(new Headers({ "Content-Length": "0" }))).toBe(0);
    expect(parseContentLength(new Headers({ "Content-Length": " 4096 " }))).toBe(4096);

    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(TEXT_ENCODER.encode("abc"));
        c.close();
      },
    });

    expect(new TextDecoder().decode(await readBoundedBody(new Headers({ "Content-Length": "" }), stream, 16))).toBe("abc");

    await expect(readBoundedBody(new Headers({ "Content-Length": "100" }), null, 16)).rejects.toMatchObject({
      code: "too_large",
      limit: 16,
    });

    let canceled = false;
    const overflow = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(TEXT_ENCODER.encode("0123456789"));
        c.enqueue(TEXT_ENCODER.encode("abcdefg"));
      },

      cancel() {
        canceled = true;
      },
    });

    await expect(readBoundedBody(new Headers(), overflow, 16)).rejects.toMatchObject({
      code: "too_large",
      limit: 16,
    });

    expect(canceled).toBe(true);
  });

  it("assertAllowedOutboundUrl delegates SSRF enforcement to prusik-wasm and maps PortBridgeError codes", () => {
    for (const blocked of ["http://127.0.0.1/", "http://169.254.169.254/", "http://localhost/", "http://[::1]/"]) {
      expect(() => assertAllowedOutboundUrl(blocked), blocked).toThrow(PortBridgeError);

      try {
        assertAllowedOutboundUrl(blocked);
      } catch (err) {
        expect(err).toMatchObject({ code: "blocked_host" });
        expect((err as Error).message).toMatch(/blocked/i);
      }
    }

    expect(() => assertAllowedOutboundUrl("file:///etc/passwd")).toThrow(/scheme/i);
    expect(assertAllowedOutboundUrl("https://plc.directory/").hostname).toBe("plc.directory");
    expect(assertAllowedOutboundUrl("http://127.0.0.1:8080/x", { allowLoopback: true }).hostname).toBe("127.0.0.1");
    expect(assertAllowedOutboundUrl("http://[::1]:8080/x", { allowLoopback: true }).hostname).toBe("[::1]");
    expect(() => assertAllowedOutboundUrl("http://169.254.169.254/", { allowLoopback: true })).toThrow(/blocked/i);
  });

  it("guardedHttpFetch maps mid-body TimeoutError/AbortError to timeout, stream resets to unavailable, and preserves too_large", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    for (const [resp, opts, expected] of [
      [failingStreamResponse(new DOMException("timed out", "TimeoutError")), {}, { code: "timeout" }],
      [failingStreamResponse(new DOMException("aborted", "AbortError")), {}, { code: "timeout" }],
      [failingStreamResponse(new TypeError("connection reset")), {}, { code: "unavailable" }],
      [new Response(new Uint8Array(16).fill(0x41), { status: 200 }), { maxResponseBytes: 8 }, { code: "too_large", limit: 8 }],
    ] as const) {
      fetchSpy.mockResolvedValueOnce(resp);

      await expect(
        guardedHttpFetch({ method: "GET", url: "https://example.test/x", headers: [] }, opts),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof PortBridgeError &&
          err.code === expected.code &&
          ("limit" in expected ? err.limit === expected.limit : true),
      );
    }
  });

  it("R2 bridge supports head, get, getRange, put if_not_exists, list, deleteBatch, and SigV4 presign", async () => {
    const store = createR2Bridge(env.OBJECTS, null);

    expect(await store.r2Head("packs/r2unit/missing.pack")).toBeNull();
    expect(await store.r2Get("packs/r2unit/missing.pack")).toBeNull();

    const payload = TEXT_ENCODER.encode("0123456789abcdef");
    await store.r2Put(
      "packs/r2unit/a.pack",
      payload,
      JSON.stringify({ content_type: "application/octet-stream", if_not_exists: true }),
    );
    await store.r2Put("packs/r2unit/b.pack", TEXT_ENCODER.encode("beta"), "{}");

    await expect(
      store.r2Put("packs/r2unit/a.pack", TEXT_ENCODER.encode("dup"), JSON.stringify({ if_not_exists: true })),
    ).rejects.toMatchObject({ code: "already_exists" });
    await expect(store.r2GetRange("packs/r2unit/a.pack", 10, 4)).rejects.toMatchObject({
      code: "invalid_input",
    });

    expect(JSON.parse((await store.r2Head("packs/r2unit/a.pack"))!)).toMatchObject({
      key: "packs/r2unit/a.pack",
      size: 16,
    });
    expect(await store.r2Get("packs/r2unit/a.pack")).toEqual(payload);
    expect(new TextDecoder().decode(await store.r2GetRange("packs/r2unit/a.pack", 4, 10))).toBe("456789");

    const page1 = JSON.parse(await store.r2List("packs/r2unit/", null, 1)) as {
      objects: { key: string }[];
      next_cursor: string | null;
    };
    expect(page1.objects.map((o) => o.key)).toEqual(["packs/r2unit/a.pack"]);

    const page2 = JSON.parse(await store.r2List("packs/r2unit/", page1.next_cursor, 10)) as {
      objects: { key: string }[];
      next_cursor: string | null;
    };
    expect(page2.objects.map((o) => o.key)).toEqual(["packs/r2unit/b.pack"]);
    expect(page2.next_cursor).toBeNull();

    expect(extractR2S3Credentials({})).toBeNull();
    expect(await store.r2Presign(JSON.stringify({ method: "PUT", key: "lfs/t", expires_secs: 300 }))).toBeNull();

    // Verify WebCrypto SigV4 signatures against node:crypto reference for GET, PUT, and 0-byte PUT
    const fixedDate = new Date("2026-12-28T12:00:00Z");
    const creds = TEST_R2_S3_CREDS;
    const host = `${creds.accountId}.r2.cloudflarestorage.com`;
    const expectSigV4 = (url: URL, method: string, signedHeaders: string, canonicalHeaders: string) => {
      const canonicalQuery = [
        "X-Amz-Algorithm=AWS4-HMAC-SHA256",
        `X-Amz-Credential=${encodeURIComponent(`${creds.accessKeyId}/20261228/auto/s3/aws4_request`)}`,
        "X-Amz-Date=20261228T120000Z",
        "X-Amz-Expires=900",
        `X-Amz-SignedHeaders=${encodeURIComponent(signedHeaders)}`,
      ].join("&");
      const canonicalReq = [method, url.pathname, canonicalQuery, canonicalHeaders, signedHeaders, "UNSIGNED-PAYLOAD"].join("\n");

      expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe(signedHeaders);
      expect(url.searchParams.get("X-Amz-Signature")).toBe(signAwsV4(canonicalReq, creds.secretAccessKey));
    };

    const signedGet = await presignR2Url(
      creds,
      { method: "GET", key: "lfs/did:plc:repo1/abcd", expires_secs: 900 },
      fixedDate,
    );

    expect(signedGet.headers).toEqual([]);
    expectSigV4(new URL(signedGet.url), "GET", "host", `host:${host}\n`);

    const checksumB64 = createHash("sha256").update("lfs-object-body").digest("base64");
    const signedPut = await presignR2Url(
      creds,
      {
        method: "PUT",
        key: "lfs/did:plc:repo1/abcd",
        expires_secs: 900,
        content_type: "application/octet-stream",
        content_length: 4096,
        checksum_sha256_b64: checksumB64,
        if_none_match_star: true,
      },
      fixedDate,
    );

    expect(signedPut.headers).toEqual([
      ["Content-Type", "application/octet-stream"],
      ["If-None-Match", "*"],
      ["x-amz-checksum-sha256", checksumB64],
    ]);
    expectSigV4(
      new URL(signedPut.url),
      "PUT",
      "content-length;content-type;host;if-none-match;x-amz-checksum-sha256",
      `content-length:4096\ncontent-type:application/octet-stream\nhost:${host}\nif-none-match:*\nx-amz-checksum-sha256:${checksumB64}\n`,
    );

    const emptyPut = await presignR2Url(
      creds,
      { method: "PUT", key: "lfs/did:plc:repo1/empty", expires_secs: 900, content_length: 0 },
      fixedDate,
    );

    expect(new URL(emptyPut.url).searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;host");
    expect(emptyPut.headers).toEqual([]);

    await store.r2DeleteBatch(JSON.stringify(["packs/r2unit/a.pack", "packs/r2unit/b.pack"]));

    expect(await store.r2Head("packs/r2unit/a.pack")).toBeNull();
  });

  it("readBoundedOrSpillStream buffers within limit and streams full prefix+tail on spill without data loss", async () => {
    expect(await readBoundedOrSpillStream(null, 16)).toMatchObject({ kind: "buffered", bytes: new Uint8Array(0) });

    const small = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(TEXT_ENCODER.encode("hello "));
        c.enqueue(TEXT_ENCODER.encode("world"));
        c.close();
      },
    });
    const smallRes = await readBoundedOrSpillStream(small, 16);

    expect(smallRes.kind).toBe("buffered");
    if (smallRes.kind === "buffered") expect(new TextDecoder().decode(smallRes.bytes)).toBe("hello world");

    let pulledTail = false;
    const parts = [
      TEXT_ENCODER.encode("chunk-1-"),
      TEXT_ENCODER.encode("chunk-2-spill-"),
      new Uint8Array(0),
      TEXT_ENCODER.encode("chunk-3-tail"),
    ];
    let idx = 0;
    const big = new ReadableStream<Uint8Array>({
      pull(c) {
        if (idx >= parts.length) return c.close();
        if (idx === 3) pulledTail = true;
        c.enqueue(parts[idx++]!);
      },
    });
    const spilled = await readBoundedOrSpillStream(big, 12);

    expect(spilled.kind).toBe("spilled");
    expect(pulledTail).toBe(false);
    if (spilled.kind === "spilled") {
      expect(await new Response(spilled.stream).text()).toBe("chunk-1-chunk-2-spill-chunk-3-tail");
      expect(pulledTail).toBe(true);
    }

    let canceled = false;
    const cancelable = new ReadableStream<Uint8Array>({
      pull(c) {
        c.enqueue(new Uint8Array(20).fill(0x55));
      },

      cancel() {
        canceled = true;
      },
    });

    const cancelRes = await readBoundedOrSpillStream(cancelable, 10);
    if (cancelRes.kind === "spilled") await cancelRes.stream.cancel("auth rejected");
    expect(canceled).toBe(true);
  });

  it("isPublicCacheableCacheControl allows public immutable/max-age>0 and rejects uncacheable directives", () => {
    for (const ok of [
      "public, max-age=15, stale-while-revalidate=60",
      "public, max-age=31536000, immutable",
      'PUBLIC, MAX-AGE="60"',
    ]) {
      expect(isPublicCacheableCacheControl(ok), ok).toBe(true);
    }

    for (const bad of [
      null,
      "",
      "no-cache",
      "no-store",
      "private, max-age=60",
      "public, max-age=0",
      "public, no-cache, max-age=60",
      "public, no-store, immutable",
      "max-age=60",
    ]) {
      expect(isPublicCacheableCacheControl(bad), String(bad)).toBe(false);
    }
  });

  it("createGitPackSidebandTransform frames v2/v1 streams across chunk boundaries", async () => {
    const rawPack = incompressibleBytes(66_000, 0x5150);
    const flush = TEXT_ENCODER.encode("0000");

    for (const [label, prefixStr, maxChunk, minChunks] of [
      ["v2 plain", "000dpackfile\n", 65_515, 2],
      ["v2 sideband-all", "000e\x01packfile\n", 65_515, 2],
      ["v1 64k", "0008NAK\n", 65_515, 2],
      ["v1 995B", "0008NAK\n", 995, Math.ceil(rawPack.byteLength / 995)],
    ] as const) {
      const prefix = TEXT_ENCODER.encode(prefixStr);
      const source = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(rawPack);
          c.close();
        },
      });
      const framed = new Uint8Array(
        await new Response(
          source.pipeThrough(createGitPackSidebandTransform({ prefix, maxChunkBytes: maxChunk, trailer: flush })),
        ).arrayBuffer(),
      );
      const parsed = parseSidebandPackResponse(framed, prefix, maxChunk);

      expect(parsed.chunkSizes.length, label).toBeGreaterThanOrEqual(minChunks);
      expect(parsed.packBytes, label).toEqual(rawPack);
    }
  });

  it("R2ChunkedWriter handles single-put, bounded concurrent multipart, exact-multiple, and upload/complete aborts", async () => {
    const makeMockBucket = (
      opts: { onUploadPart?: (partNumber: number) => Promise<void>; failOnComplete?: boolean } = {},
    ) => {
      const puts: { key: string; bytes: Uint8Array; contentType?: string }[] = [];
      const parts: { partNumber: number; bytes: Uint8Array }[] = [];
      let completedParts: R2UploadedPart[] | null = null;
      let abortCount = 0;
      let active = 0;
      let maxConc = 0;

      const bucket: R2ChunkedWriterBucket = {
        async put(key, value, putOpts) {
          const bytes = value instanceof Uint8Array ? value.slice() : new Uint8Array(0);
          const m = putOpts?.httpMetadata;
          puts.push({ key, bytes, contentType: m && "contentType" in m ? m.contentType : undefined });

          return null;
        },

        async createMultipartUpload() {
          return {
            async uploadPart(partNumber, value) {
              active++;
              maxConc = Math.max(maxConc, active);

              try {
                if (opts.onUploadPart) await opts.onUploadPart(partNumber);
                else await Promise.resolve();
                parts.push({ partNumber, bytes: (value as Uint8Array).slice() });
                return { partNumber, etag: `etag-${partNumber}` };
              } finally {
                active--;
              }
            },

            async complete(uploadedParts) {
              if (opts.failOnComplete) throw new Error("injected complete failure");
              completedParts = [...uploadedParts];

              return {} as R2Object;
            },

            async abort() {
              abortCount++;
            },
          };
        },
      };

      return { bucket, puts, parts, getCompleted: () => completedParts, getAborts: () => abortCount, getMaxConc: () => maxConc, getActive: () => active };
    };

    // (a) Single-put below partSizeBytes
    const small = makeMockBucket();
    const sw = new R2ChunkedWriter(small.bucket, "k/small.gz", 32);
    await sw.writeBytes(new Uint8Array([0x1f, 0x8b, 0x08]));
    await sw.writeBytes(TEXT_ENCODER.encode("tail"));
    await sw.finish();

    expect(small.puts).toHaveLength(1);
    expect(small.puts[0]).toMatchObject({ contentType: "application/gzip", bytes: new Uint8Array([0x1f, 0x8b, 0x08, 0x74, 0x61, 0x69, 0x6c]) });

    // (b) Bounded concurrent multipart (maxConcurrency=4) completing out of order
    const started = Array.from({ length: 8 }, () => Promise.withResolvers<void>());
    const gates = Array.from({ length: 8 }, () => Promise.withResolvers<void>());
    const mp = makeMockBucket({
      async onUploadPart(n) {
        started[n - 1]!.resolve();
        await gates[n - 1]!.promise;
      },
    });
    const mpw = new R2ChunkedWriter(mp.bucket, "k/mp.gz", 16, "application/gzip", 4);
    const payload = new Uint8Array(16 * 7 + 9).map((_, i) => (i * 31) & 0xff);
    const writeAll = (async () => {
      for (let off = 0; off < payload.byteLength; off += 23) {
        await mpw.writeBytes(payload.subarray(off, Math.min(off + 23, payload.byteLength)));
      }

      await mpw.finish();
    })();

    await Promise.all(started.slice(0, 4).map((s) => s.promise));
    expect(mp.getActive()).toBe(4);
    for (const i of [3, 2, 1, 0]) gates[i]!.resolve();
    await Promise.all(started.slice(4, 8).map((s) => s.promise));
    for (const i of [7, 6, 5, 4]) gates[i]!.resolve();
    await writeAll;

    expect(mp.getMaxConc()).toBe(4);
    expect(mp.getCompleted()).toEqual(Array.from({ length: 8 }, (_, i) => ({ partNumber: i + 1, etag: `etag-${i + 1}` })));
    expect(concatBytes(...[...mp.parts].sort((a, b) => a.partNumber - b.partNumber).map((p) => p.bytes))).toEqual(payload);

    // (c) Exact multiple uploads no empty trailing part
    const exact = makeMockBucket();
    const ew = new R2ChunkedWriter(exact.bucket, "k/exact.gz", 16);
    await ew.writeBytes(TEXT_ENCODER.encode("0123456789abcdef".repeat(2)));
    await ew.finish();

    expect(exact.parts.map((p) => p.bytes.byteLength)).toEqual([16, 16]);

    // (d) Upload error during writeBytes / finish / complete drains in-flight and aborts once
    const failPart = makeMockBucket({
      async onUploadPart(n) {
        if (n === 2) throw new Error("part 2 failed");
      },
    });
    const fpw = new R2ChunkedWriter(failPart.bucket, "k/fail-part.gz", 16);
    await fpw.writeBytes(TEXT_ENCODER.encode("a".repeat(40)));

    await expect(fpw.finish()).rejects.toThrow("part 2 failed");
    expect({ active: failPart.getActive(), aborts: failPart.getAborts() }).toEqual({ active: 0, aborts: 1 });

    const failComplete = makeMockBucket({ failOnComplete: true });
    const fcw = new R2ChunkedWriter(failComplete.bucket, "k/fail-complete.gz", 16);
    await fcw.writeBytes(TEXT_ENCODER.encode("b".repeat(20)));

    await expect(fcw.finish()).rejects.toThrow("injected complete failure");
    expect(failComplete.getAborts()).toBe(1);
  });
});
