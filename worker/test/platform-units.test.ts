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
import type { GitPackStreamSpec } from "../src/runtime/wasm.js";
import {
  TEST_R2_S3_CREDS,
  concatBytes,
  incompressibleBytes,
  parseSidebandPackResponse,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

describe("Worker platform units", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parseContentLength and readBoundedBody validate Content-Length and reject chunked overflow", async () => {
    expect(parseContentLength(new Headers())).toBeNull();
    for (const invalid of ["", "   ", "-1", "+1", "1.5", "1e5", "12abc", "NaN", "Infinity"]) {
      expect(
        parseContentLength(new Headers({ "Content-Length": invalid })),
        `Content-Length=${JSON.stringify(invalid)}`,
      ).toBeNull();
    }
    expect(parseContentLength(new Headers({ "Content-Length": "0" }))).toBe(0);
    expect(parseContentLength(new Headers({ "Content-Length": " 4096 " }))).toBe(4096);

    const emptyHeaderStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(TEXT_ENCODER.encode("abc"));
        c.close();
      },
    });
    const read = await readBoundedBody(new Headers({ "Content-Length": "" }), emptyHeaderStream, 16);
    expect(new TextDecoder().decode(read)).toBe("abc");

    await expect(
      readBoundedBody(new Headers({ "Content-Length": "100" }), null, 16),
    ).rejects.toMatchObject({ code: "too_large", limit: 16 });

    // Chunked stream WITHOUT Content-Length overflowing maxBytes across chunks cancels cleanly
    let canceled = false;
    const chunkedOverflow = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(TEXT_ENCODER.encode("0123456789")); // 10 bytes
        c.enqueue(TEXT_ENCODER.encode("abcdefg")); // +7 = 17 > 16
      },
      cancel() {
        canceled = true;
      },
    });
    await expect(readBoundedBody(new Headers(), chunkedOverflow, 16)).rejects.toMatchObject({
      code: "too_large",
      limit: 16,
    });
    expect(canceled).toBe(true);
  });

  it("SSRF guard rejects loopback, RFC1918, unspecified, metadata/.local/.internal hosts, IPv6 reserved prefixes, and non-HTTP schemes", () => {
    for (const blocked of [
      "0.0.0.0",
      "0.1.2.3",
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "localhost",
      "sub.localhost",
      "printer.local",
      "service.internal",
      "metadata.google.internal",
      "metadata.internal",
      "instance-data",
      "[::]",
      "[::1]",
      "[::ffff:127.0.0.1]",
      "[::ffff:7f00:1]",
      "[::ffff:169.254.169.254]",
      "[::ffff:0:127.0.0.1]",
      "[::127.0.0.1]",
      "[64:ff9b::127.0.0.1]",
      "[64:ff9b:1::1]",
      "[100::1]",
      "[2001::1]",
      "[2001:2::1]",
      "[2001:10::1]",
      "[2001:20::1]",
      "[2001:db8::1]",
      "[2002:7f00:1::1]",
      "[3fff::1]",
      "[fd00::1]",
      "[fe80::1]",
      "[fec0::1]",
      "[ff02::1]",
    ]) {
      expect(() => assertAllowedOutboundUrl(`http://${blocked}/`), blocked).toThrow(/blocked/i);
    }

    for (const allowed of [
      "1.1.1.1",
      "8.8.8.8",
      "[2606:4700:4700::1111]",
      "[2001:4860:4860::8888]",
      "plc.directory",
    ]) {
      expect(assertAllowedOutboundUrl(`https://${allowed}/`).hostname, allowed).toBe(allowed);
    }

    expect(() => assertAllowedOutboundUrl("file:///etc/passwd")).toThrow(/scheme/i);

    for (const [loopbackUrl, expectedHost] of [
      ["http://127.0.0.1:8080/xrpc/test", "127.0.0.1"],
      ["http://localhost:3000/xrpc/test", "localhost"],
      ["http://sub.localhost/xrpc/test", "sub.localhost"],
      ["http://[::1]:8080/xrpc/test", "[::1]"],
      ["http://[::ffff:127.0.0.1]:8080/", "[::ffff:7f00:1]"],
      ["http://[::ffff:7f00:1]:8080/", "[::ffff:7f00:1]"],
    ] as const) {
      expect(
        assertAllowedOutboundUrl(loopbackUrl, { allowLoopback: true }).hostname,
        loopbackUrl,
      ).toBe(expectedHost);
    }

    for (const stillBlocked of [
      "0.0.0.0",
      "169.254.169.254",
      "printer.local",
      "service.internal",
      "metadata.google.internal",
      "instance-data",
      "[::ffff:169.254.169.254]",
      "[::ffff:0:127.0.0.1]",
      "[fec0::1]",
      "[64:ff9b:1::1]",
      "[3fff::1]",
    ]) {
      expect(
        () => assertAllowedOutboundUrl(`http://${stillBlocked}/`, { allowLoopback: true }),
        `allowLoopback still blocks ${stillBlocked}`,
      ).toThrow(/blocked/i);
    }
  });

  it("guardedHttpFetch maps mid-body TimeoutError/AbortError to PortBridgeError('timeout'), stream resets to 'unavailable', and preserves 'too_large'", async () => {
    const failingStreamResponse = (err: unknown) =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(TEXT_ENCODER.encode("partial"));
            controller.error(err);
          },
        }),
        { status: 200 },
      );

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    fetchSpy.mockResolvedValueOnce(
      failingStreamResponse(new DOMException("body read timed out", "TimeoutError")),
    );
    await expect(
      guardedHttpFetch({ method: "GET", url: "https://example.test/timeout", headers: [] }),
    ).rejects.toSatisfy((err: unknown) => err instanceof PortBridgeError && err.code === "timeout");

    fetchSpy.mockResolvedValueOnce(
      failingStreamResponse(new DOMException("stream aborted", "AbortError")),
    );
    await expect(
      guardedHttpFetch({ method: "GET", url: "https://example.test/abort", headers: [] }),
    ).rejects.toSatisfy((err: unknown) => err instanceof PortBridgeError && err.code === "timeout");

    fetchSpy.mockResolvedValueOnce(failingStreamResponse(new TypeError("connection reset")));
    await expect(
      guardedHttpFetch({ method: "GET", url: "https://example.test/reset", headers: [] }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof PortBridgeError && err.code === "unavailable",
    );

    fetchSpy.mockResolvedValueOnce(
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(16).fill(0x41));
            controller.close();
          },
        }),
        { status: 200 },
      ),
    );
    await expect(
      guardedHttpFetch(
        { method: "GET", url: "https://example.test/big", headers: [] },
        { maxResponseBytes: 8 },
      ),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof PortBridgeError && err.code === "too_large" && err.limit === 8,
    );
  });

  it("R2 bridge supports head, get, getRange, put if_not_exists, list, deleteBatch, and SigV4 presign", async () => {
    const store = createR2Bridge(env.OBJECTS, null);
    expect(await store.r2Head("packs/r2unit/missing.pack")).toBeNull();
    expect(await store.r2Get("packs/r2unit/missing.pack")).toBeNull();

    const payload = TEXT_ENCODER.encode("0123456789abcdef");
    await store.r2Put(
      "packs/r2unit/a.pack",
      payload,
      JSON.stringify({
        content_type: "application/octet-stream",
        cache_control: "public, max-age=31536000, immutable",
        if_not_exists: true,
      }),
    );
    await store.r2Put("packs/r2unit/b.pack", TEXT_ENCODER.encode("beta"), "{}");

    await expect(
      store.r2Put(
        "packs/r2unit/a.pack",
        TEXT_ENCODER.encode("overwrite"),
        JSON.stringify({ if_not_exists: true }),
      ),
    ).rejects.toMatchObject({ code: "already_exists" });

    const meta = JSON.parse((await store.r2Head("packs/r2unit/a.pack"))!) as {
      key: string;
      size: number;
      last_modified_secs: number | null;
    };
    expect(meta.key).toBe("packs/r2unit/a.pack");
    expect(meta.size).toBe(16);
    expect(meta.last_modified_secs).toBeTypeOf("number");

    expect(await store.r2Get("packs/r2unit/a.pack")).toEqual(payload);
    expect(new TextDecoder().decode(await store.r2GetRange("packs/r2unit/a.pack", 4, 10))).toBe(
      "456789",
    );

    const page1 = JSON.parse(await store.r2List("packs/r2unit/", null, 1)) as {
      objects: { key: string }[];
      next_cursor: string | null;
    };
    expect(page1.objects.map((o) => o.key)).toEqual(["packs/r2unit/a.pack"]);
    expect(page1.next_cursor).toBeTruthy();

    const page2 = JSON.parse(await store.r2List("packs/r2unit/", page1.next_cursor, 10)) as {
      objects: { key: string }[];
      next_cursor: string | null;
    };
    expect(page2.objects.map((o) => o.key)).toEqual(["packs/r2unit/b.pack"]);
    expect(page2.next_cursor).toBeNull();

    expect(extractR2S3Credentials({})).toBeNull();
    expect(
      await store.r2Presign(
        JSON.stringify({
          method: "PUT",
          key: "lfs/test",
          expires_secs: 300,
        }),
      ),
    ).toBeNull();

    const fixedDate = new Date("2026-12-28T12:00:00Z");
    const creds = TEST_R2_S3_CREDS;
    const host = `${creds.accountId}.r2.cloudflarestorage.com`;
    const signCanonical = (canonicalReq: string): string => {
      const canonicalHash = createHash("sha256").update(canonicalReq).digest("hex");
      const stringToSign = [
        "AWS4-HMAC-SHA256",
        "20261228T120000Z",
        "20261228/auto/s3/aws4_request",
        canonicalHash,
      ].join("\n");
      const kDate = createHmac("sha256", `AWS4${creds.secretAccessKey}`)
        .update("20261228")
        .digest();
      const kRegion = createHmac("sha256", kDate).update("auto").digest();
      const kService = createHmac("sha256", kRegion).update("s3").digest();
      const kSigning = createHmac("sha256", kService).update("aws4_request").digest();
      return createHmac("sha256", kSigning).update(stringToSign).digest("hex");
    };

    // GET presign binds only `host` and emits no extra headers
    const signedGet = await presignR2Url(
      creds,
      {
        method: "GET",
        key: "lfs/did:plc:repo1/abcd",
        expires_secs: 900,
      },
      fixedDate,
    );
    const parsedGet = new URL(signedGet.url);
    expect(parsedGet.host).toBe(host);
    expect(parsedGet.pathname).toBe("/prusik-objects/lfs/did%3Aplc%3Arepo1/abcd");
    expect(parsedGet.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(parsedGet.searchParams.get("X-Amz-Credential")).toBe(
      `${creds.accessKeyId}/20261228/auto/s3/aws4_request`,
    );
    expect(parsedGet.searchParams.get("X-Amz-Date")).toBe("20261228T120000Z");
    expect(parsedGet.searchParams.get("X-Amz-Expires")).toBe("900");
    expect(parsedGet.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(signedGet.headers).toEqual([]);

    const getCanonicalQuery = [
      "X-Amz-Algorithm=AWS4-HMAC-SHA256",
      `X-Amz-Credential=${encodeURIComponent(`${creds.accessKeyId}/20261228/auto/s3/aws4_request`)}`,
      "X-Amz-Date=20261228T120000Z",
      "X-Amz-Expires=900",
      "X-Amz-SignedHeaders=host",
    ].join("&");
    const getCanonicalReq = [
      "GET",
      "/prusik-objects/lfs/did%3Aplc%3Arepo1/abcd",
      getCanonicalQuery,
      `host:${host}\n`,
      "host",
      "UNSIGNED-PAYLOAD",
    ].join("\n");
    expect(parsedGet.searchParams.get("X-Amz-Signature")).toBe(signCanonical(getCanonicalReq));

    // PUT presign binds content-length, content-type, host, if-none-match, and x-amz-checksum-sha256
    // while omitting Content-Length from returned headers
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
    const parsedPut = new URL(signedPut.url);
    const expectedSignedHeaders =
      "content-length;content-type;host;if-none-match;x-amz-checksum-sha256";
    expect(parsedPut.searchParams.get("X-Amz-SignedHeaders")).toBe(expectedSignedHeaders);
    expect(parsedPut.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
    expect(signedPut.headers).toEqual([
      ["Content-Type", "application/octet-stream"],
      ["If-None-Match", "*"],
      ["x-amz-checksum-sha256", checksumB64],
    ]);
    expect(
      signedPut.headers.some(([name]) => name.toLowerCase() === "content-length"),
    ).toBe(false);

    // Independently verify PUT AWS SigV4 signature via node:crypto HMAC-SHA256
    const putCanonicalQuery = [
      "X-Amz-Algorithm=AWS4-HMAC-SHA256",
      `X-Amz-Credential=${encodeURIComponent(`${creds.accessKeyId}/20261228/auto/s3/aws4_request`)}`,
      "X-Amz-Date=20261228T120000Z",
      "X-Amz-Expires=900",
      `X-Amz-SignedHeaders=${encodeURIComponent(expectedSignedHeaders)}`,
    ].join("&");
    const putCanonicalHeaders = [
      "content-length:4096",
      "content-type:application/octet-stream",
      `host:${host}`,
      "if-none-match:*",
      `x-amz-checksum-sha256:${checksumB64}`,
      "",
    ].join("\n");
    const putCanonicalReq = [
      "PUT",
      "/prusik-objects/lfs/did%3Aplc%3Arepo1/abcd",
      putCanonicalQuery,
      putCanonicalHeaders,
      expectedSignedHeaders,
      "UNSIGNED-PAYLOAD",
    ].join("\n");
    expect(parsedPut.searchParams.get("X-Amz-Signature")).toBe(signCanonical(putCanonicalReq));

    // Zero-byte PUT still binds content-length:0 without emitting Content-Length header
    const signedEmptyPut = await presignR2Url(
      creds,
      {
        method: "PUT",
        key: "lfs/did:plc:repo1/empty",
        expires_secs: 900,
        content_length: 0,
      },
      fixedDate,
    );
    expect(new URL(signedEmptyPut.url).searchParams.get("X-Amz-SignedHeaders")).toBe(
      "content-length;host",
    );
    expect(signedEmptyPut.headers).toEqual([]);

    await store.r2DeleteBatch(JSON.stringify(["packs/r2unit/a.pack", "packs/r2unit/b.pack"]));
    expect(await store.r2Head("packs/r2unit/a.pack")).toBeNull();
    expect(JSON.parse(await store.r2List("packs/r2unit/", null, 10))).toEqual({
      objects: [],
      next_cursor: null,
    });
  });

  it("readBoundedOrSpillStream buffers within limit and streams full prefix+tail on spill without data loss", async () => {
    const dec = new TextDecoder();

    const emptyRes = await readBoundedOrSpillStream(null, 16);
    expect(emptyRes.kind).toBe("buffered");
    if (emptyRes.kind === "buffered") {
      expect(emptyRes.bytes.byteLength).toBe(0);
    }

    const smallStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(TEXT_ENCODER.encode("hello "));
        controller.enqueue(new Uint8Array(0));
        controller.enqueue(TEXT_ENCODER.encode("world"));
        controller.close();
      },
    });
    const smallRes = await readBoundedOrSpillStream(smallStream, 16);
    expect(smallRes.kind).toBe("buffered");
    if (smallRes.kind === "buffered") {
      expect(dec.decode(smallRes.bytes)).toBe("hello world");
    }

    let pulledTail = false;
    const bigParts = [
      TEXT_ENCODER.encode("chunk-1-"),
      TEXT_ENCODER.encode("chunk-2-spill-"),
      new Uint8Array(0),
      TEXT_ENCODER.encode("chunk-3-tail"),
    ];
    let idx = 0;
    const bigStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (idx >= bigParts.length) {
          controller.close();
          return;
        }
        if (idx === 3) {
          pulledTail = true;
        }
        controller.enqueue(bigParts[idx++]!);
      },
    });

    const spilledRes = await readBoundedOrSpillStream(bigStream, 12);
    expect(spilledRes.kind).toBe("spilled");
    expect(pulledTail).toBe(false);
    if (spilledRes.kind === "spilled") {
      const fullText = await new Response(spilledRes.stream).text();
      expect(fullText).toBe("chunk-1-chunk-2-spill-chunk-3-tail");
      expect(pulledTail).toBe(true);
    }

    let canceled = false;
    const cancelableStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(20).fill(0x55));
      },
      cancel() {
        canceled = true;
      },
    });
    const cancelRes = await readBoundedOrSpillStream(cancelableStream, 10);
    expect(cancelRes.kind).toBe("spilled");
    if (cancelRes.kind === "spilled") {
      await cancelRes.stream.cancel("auth rejected");
      expect(canceled).toBe(true);
    }
  });

  it("isPublicCacheableCacheControl allows public immutable/max-age>0 and rejects no-cache, no-store, private, and max-age=0", () => {
    for (const cacheable of [
      "public, max-age=15, stale-while-revalidate=60",
      "public, max-age=31536000, immutable",
      "public, immutable",
      'PUBLIC, MAX-AGE="60"',
      "public, max-age=300",
    ]) {
      expect(isPublicCacheableCacheControl(cacheable), cacheable).toBe(true);
    }

    for (const uncacheable of [
      null,
      "",
      "no-cache",
      "no-store",
      "private, no-store",
      "private, max-age=60",
      "public, max-age=0",
      "public, max-age=-5",
      "public, max-age=abc",
      "public, no-cache, max-age=60",
      'public, no-cache="Set-Cookie", max-age=60',
      "public, no-store, immutable",
      "public, private, immutable",
      "max-age=60",
      "immutable",
    ]) {
      expect(isPublicCacheableCacheControl(uncacheable), String(uncacheable)).toBe(false);
    }
  });

  it("createGitPackSidebandTransform frames v2/v1 streams across chunk boundaries without copying payload", async () => {
    const rawPack = incompressibleBytes(66_000, 0x5150);
    const flushBytes = TEXT_ENCODER.encode("0000");

    const cases: {
      label: string;
      framing: Pick<GitPackStreamSpec, "prefix" | "maxChunkBytes" | "trailer">;
      prefix: Uint8Array;
      maxChunk: number;
      minChunks: number;
    }[] = [
      {
        label: "v2_fetch plain",
        framing: {
          prefix: TEXT_ENCODER.encode("000dpackfile\n"),
          maxChunkBytes: 65_515,
          trailer: flushBytes,
        },
        prefix: TEXT_ENCODER.encode("000dpackfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v2_fetch sideband_all",
        framing: {
          prefix: TEXT_ENCODER.encode("000e\x01packfile\n"),
          maxChunkBytes: 65_515,
          trailer: flushBytes,
        },
        prefix: TEXT_ENCODER.encode("000e\x01packfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 sideband_64k",
        framing: {
          prefix: TEXT_ENCODER.encode("0008NAK\n"),
          maxChunkBytes: 65_515,
          trailer: flushBytes,
        },
        prefix: TEXT_ENCODER.encode("0008NAK\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 standard sideband",
        framing: {
          prefix: TEXT_ENCODER.encode("0008NAK\n"),
          maxChunkBytes: 995,
          trailer: flushBytes,
        },
        prefix: TEXT_ENCODER.encode("0008NAK\n"),
        maxChunk: 995,
        minChunks: Math.ceil(rawPack.byteLength / 995),
      },
    ];

    for (const tc of cases) {
      const source = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(0));
          controller.enqueue(rawPack);
          controller.enqueue(new Uint8Array(0));
          controller.close();
        },
      });
      const framed = new Uint8Array(
        await new Response(source.pipeThrough(createGitPackSidebandTransform(tc.framing))).arrayBuffer(),
      );
      const parsed = parseSidebandPackResponse(framed, tc.prefix, tc.maxChunk);
      expect(parsed.chunkSizes.length, tc.label).toBeGreaterThanOrEqual(tc.minChunks);
      expect(parsed.packBytes, tc.label).toEqual(rawPack);
    }
  });

  it("R2ChunkedWriter handles single-put, deterministic bounded concurrent multipart, exact-multiple, and upload/complete aborts", async () => {
    const makeMockBucket = (
      opts: { onUploadPart?: (partNumber: number) => Promise<void>; failOnComplete?: boolean } = {},
    ) => {
      const puts: { key: string; bytes: Uint8Array; contentType?: string }[] = [];
      const multipartCalls: { key: string; contentType?: string }[] = [];
      const parts: { partNumber: number; bytes: Uint8Array }[] = [];
      let completedParts: R2UploadedPart[] | null = null;
      let abortCount = 0;
      let activeUploads = 0;
      let maxObservedConcurrency = 0;
      const metaType = (m?: R2HTTPMetadata | Headers) =>
        m && "contentType" in m ? m.contentType : undefined;

      const bucket: R2ChunkedWriterBucket = {
        async put(key, value, putOpts) {
          const bytes =
            value instanceof Uint8Array
              ? value.slice()
              : typeof value === "string"
                ? TEXT_ENCODER.encode(value)
                : new Uint8Array(0);
          puts.push({ key, bytes, contentType: metaType(putOpts?.httpMetadata) });
          return null;
        },
        async createMultipartUpload(key, mpOpts) {
          multipartCalls.push({ key, contentType: metaType(mpOpts?.httpMetadata) });
          return {
            async uploadPart(partNumber, value) {
              activeUploads++;
              maxObservedConcurrency = Math.max(maxObservedConcurrency, activeUploads);
              try {
                if (opts.onUploadPart) await opts.onUploadPart(partNumber);
                else await Promise.resolve();
                const bytes = value instanceof Uint8Array ? value.slice() : new Uint8Array(value as ArrayBuffer);
                parts.push({ partNumber, bytes });
                return { partNumber, etag: `etag-${partNumber}` };
              } finally {
                activeUploads--;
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

      return {
        bucket,
        puts,
        multipartCalls,
        parts,
        getCompletedParts: () => completedParts,
        getAbortCount: () => abortCount,
        getMaxObservedConcurrency: () => maxObservedConcurrency,
        getActiveUploads: () => activeUploads,
      };
    };

    // (a) Single-put path (< partSizeBytes) with default application/gzip
    const smallMock = makeMockBucket();
    const smallWriter = new R2ChunkedWriter(smallMock.bucket, "k/small.ndjson.gz", 32);
    await smallWriter.writeBytes(new Uint8Array([0x1f, 0x8b, 0x08]));
    await smallWriter.writeBytes(TEXT_ENCODER.encode("tail"));
    await smallWriter.finish();
    expect(smallMock.puts).toHaveLength(1);
    expect(smallMock.multipartCalls).toHaveLength(0);
    expect(smallMock.puts[0]?.contentType).toBe("application/gzip");
    expect(smallMock.puts[0]?.bytes).toEqual(
      new Uint8Array([0x1f, 0x8b, 0x08, 0x74, 0x61, 0x69, 0x6c]),
    );

    // (b) Deterministic bounded concurrent multipart (maxConcurrency=4) completing out of order
    const mpStarted = Array.from({ length: 8 }, () => Promise.withResolvers<void>());
    const mpGates = Array.from({ length: 8 }, () => Promise.withResolvers<void>());
    const mpMock = makeMockBucket({
      async onUploadPart(partNumber) {
        mpStarted[partNumber - 1]!.resolve();
        await mpGates[partNumber - 1]!.promise;
      },
    });
    const mpWriter = new R2ChunkedWriter(mpMock.bucket, "k/mp.ndjson.gz", 16, "application/gzip", 4);
    const mpPayload = new Uint8Array(16 * 7 + 9);
    for (let i = 0; i < mpPayload.byteLength; i++) {
      mpPayload[i] = (i * 31) & 0xff;
    }

    const writeAllPromise = (async () => {
      for (let off = 0; off < mpPayload.byteLength; off += 23) {
        await mpWriter.writeBytes(mpPayload.subarray(off, Math.min(off + 23, mpPayload.byteLength)));
      }
      await mpWriter.finish();
    })();

    // First wave: parts 1..4 all in flight simultaneously, part 5 blocked by maxConcurrency=4
    await Promise.all(mpStarted.slice(0, 4).map((s) => s.promise));
    expect(mpMock.getActiveUploads()).toBe(4);
    expect(mpMock.getMaxObservedConcurrency()).toBe(4);
    // Complete wave 1 in reverse order (4, 3, 2, 1)
    for (const idx of [3, 2, 1, 0]) {
      mpGates[idx]!.resolve();
    }
    // Second wave: parts 5..8 start and complete in reverse order (8, 7, 6, 5)
    await Promise.all(mpStarted.slice(4, 8).map((s) => s.promise));
    for (const idx of [7, 6, 5, 4]) {
      mpGates[idx]!.resolve();
    }
    await writeAllPromise;

    expect(mpMock.puts).toHaveLength(0);
    expect(mpMock.multipartCalls).toEqual([
      { key: "k/mp.ndjson.gz", contentType: "application/gzip" },
    ]);
    expect(mpMock.parts).toHaveLength(8);
    expect(mpMock.getMaxObservedConcurrency()).toBe(4);
    expect(mpMock.getActiveUploads()).toBe(0);
    expect(mpMock.getCompletedParts()).toEqual(
      Array.from({ length: 8 }, (_, idx) => ({
        partNumber: idx + 1,
        etag: `etag-${idx + 1}`,
      })),
    );
    expect(mpMock.getAbortCount()).toBe(0);
    const sortedUploadedBytes = [...mpMock.parts]
      .sort((a, b) => a.partNumber - b.partNumber)
      .map((p) => p.bytes);
    expect(concatBytes(...sortedUploadedBytes)).toEqual(mpPayload);

    // (c) Exact multiple of partSizeBytes uploads no trailing empty part
    const exactMock = makeMockBucket();
    const exactWriter = new R2ChunkedWriter(exactMock.bucket, "k/exact.ndjson.gz", 16);
    await exactWriter.writeBytes(TEXT_ENCODER.encode("0123456789abcdef"));
    await exactWriter.writeBytes(TEXT_ENCODER.encode("fedcba9876543210"));
    await exactWriter.finish();
    expect(exactMock.parts).toHaveLength(2);
    expect(exactMock.parts.map((p) => p.bytes.byteLength)).toEqual([16, 16]);
    expect(exactMock.getCompletedParts()).toHaveLength(2);

    // (d) Deterministic backpressure error during writeBytes drains in-flight and aborts once
    const bpStarted = Array.from({ length: 4 }, () => Promise.withResolvers<void>());
    const bpGates = Array.from({ length: 4 }, () => Promise.withResolvers<void>());
    const failBackpressureMock = makeMockBucket({
      async onUploadPart(partNumber) {
        if (partNumber <= 4) {
          bpStarted[partNumber - 1]!.resolve();
          await bpGates[partNumber - 1]!.promise;
        }
      },
    });
    const failBackpressureWriter = new R2ChunkedWriter(
      failBackpressureMock.bucket,
      "k/fail-backpressure.ndjson.gz",
      16,
      "application/gzip",
      4,
    );
    const bpWritePromise = failBackpressureWriter.writeBytes(TEXT_ENCODER.encode("a".repeat(16 * 6)));
    await Promise.all(bpStarted.map((s) => s.promise));
    bpGates[1]!.reject(new Error("injected uploadPart failure on part 2"));
    bpGates[0]!.resolve();
    bpGates[2]!.resolve();
    bpGates[3]!.resolve();
    await expect(bpWritePromise).rejects.toThrow("injected uploadPart failure on part 2");
    expect(failBackpressureMock.getActiveUploads()).toBe(0);
    expect(failBackpressureMock.getAbortCount()).toBe(1);

    // (e) In-flight uploadPart failure surfaced at finish() drains in-flight and aborts once
    const failPartFinishMock = makeMockBucket({
      async onUploadPart(partNumber) {
        if (partNumber === 2) {
          throw new Error("injected uploadPart failure on part 2");
        }
      },
    });
    const failPartFinishWriter = new R2ChunkedWriter(
      failPartFinishMock.bucket,
      "k/fail-part-finish.ndjson.gz",
      16,
    );
    await failPartFinishWriter.writeBytes(TEXT_ENCODER.encode("a".repeat(40)));
    await expect(failPartFinishWriter.finish()).rejects.toThrow(
      "injected uploadPart failure on part 2",
    );
    expect(failPartFinishMock.getActiveUploads()).toBe(0);
    expect(failPartFinishMock.getAbortCount()).toBe(1);

    // (f) Error during complete aborts multipart upload cleanly
    const failCompleteMock = makeMockBucket({ failOnComplete: true });
    const failCompleteWriter = new R2ChunkedWriter(
      failCompleteMock.bucket,
      "k/fail-complete.ndjson.gz",
      16,
    );
    await failCompleteWriter.writeBytes(TEXT_ENCODER.encode("b".repeat(20)));
    await expect(failCompleteWriter.finish()).rejects.toThrow("injected complete failure");
    expect(failCompleteMock.getAbortCount()).toBe(1);
  });
});
