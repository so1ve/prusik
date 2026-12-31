import { createHash, createHmac } from "node:crypto";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { extractR2S3Credentials } from "../src/config.js";
import { isPublicCacheableCacheControl } from "../src/index.js";
import { assertAllowedOutboundUrl } from "../src/lib/ssrf.js";
import {
  createGitPackSidebandTransform,
  parseContentLength,
  readBoundedBody,
  readBoundedOrSpillStream,
  type GitPackStreamFraming,
} from "../src/lib/streams.js";
import { R2ObjectStoreBridge, presignR2Url } from "../src/runtime/r2.js";
import type { HostedRepoDto } from "../src/types.js";
import {
  incompressibleBytes,
  parseEnvelope,
  parseSidebandPackResponse,
  sampleHostedRepo,
} from "./helpers.js";

describe("Phase 1 platform drivers", () => {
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

    const enc = new TextEncoder();
    const emptyHeaderStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc.encode("abc"));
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
        c.enqueue(enc.encode("0123456789")); // 10 bytes
        c.enqueue(enc.encode("abcdefg")); // +7 = 17 > 16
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

  it("SSRF guard rejects loopback, RFC1918, metadata, IPv6 transition/reserved prefixes, non-HTTP schemes, and allows public URLs", () => {
    for (const blocked of [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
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
    ]) {
      expect(assertAllowedOutboundUrl(`https://${allowed}/`).hostname, allowed).toBe(allowed);
    }

    expect(() => assertAllowedOutboundUrl("http://127.0.0.1:8080/")).toThrow(/blocked/i);
    expect(() => assertAllowedOutboundUrl("http://localhost:3000/")).toThrow(/blocked/i);
    expect(() => assertAllowedOutboundUrl("http://169.254.169.254/latest/meta-data/")).toThrow(
      /blocked/i,
    );
    expect(() => assertAllowedOutboundUrl("http://[::ffff:127.0.0.1]/")).toThrow(/blocked/i);
    expect(() => assertAllowedOutboundUrl("file:///etc/passwd")).toThrow(/scheme/i);

    expect(
      assertAllowedOutboundUrl("http://127.0.0.1:8080/xrpc/test", { allowLoopback: true }).hostname,
    ).toBe("127.0.0.1");
    expect(
      assertAllowedOutboundUrl("http://[::1]:8080/xrpc/test", { allowLoopback: true }).hostname,
    ).toBe("[::1]");
    expect(
      assertAllowedOutboundUrl("http://[::ffff:127.0.0.1]:8080/", { allowLoopback: true }).hostname,
    ).toBe("[::ffff:7f00:1]");
    expect(
      assertAllowedOutboundUrl("http://[::ffff:7f00:1]:8080/", { allowLoopback: true }).hostname,
    ).toBe("[::ffff:7f00:1]");
    for (const stillBlocked of [
      "169.254.169.254",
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
    expect(assertAllowedOutboundUrl("https://plc.directory/did:plc:abc").hostname).toBe(
      "plc.directory",
    );
  });

  it("R2 bridge supports head, get, getRange, put if_not_exists, list, deleteBatch, and SigV4 presign", async () => {
    const store = new R2ObjectStoreBridge(env.OBJECTS, null);
    expect(await store.head("packs/r2unit/missing.pack")).toBeNull();
    expect(await store.get("packs/r2unit/missing.pack")).toBeNull();

    const payload = new TextEncoder().encode("0123456789abcdef");
    await store.put("packs/r2unit/a.pack", payload, {
      content_type: "application/octet-stream",
      cache_control: "public, max-age=31536000, immutable",
      if_not_exists: true,
    });
    await store.put("packs/r2unit/b.pack", new TextEncoder().encode("beta"), {});

    await expect(
      store.put("packs/r2unit/a.pack", new TextEncoder().encode("overwrite"), {
        if_not_exists: true,
      }),
    ).rejects.toMatchObject({ code: "already_exists" });

    const meta = await store.head("packs/r2unit/a.pack");
    expect(meta?.key).toBe("packs/r2unit/a.pack");
    expect(meta?.size).toBe(16);
    expect(meta?.last_modified_secs).toBeTypeOf("number");
    expect("etag" in meta!).toBe(false);
    expect("content_type" in meta!).toBe(false);

    const full = await store.get("packs/r2unit/a.pack");
    expect(full).toEqual(payload);

    const range = await store.getRange("packs/r2unit/a.pack", 4, 10);
    expect(new TextDecoder().decode(range)).toBe("456789");

    const page1 = await store.list("packs/r2unit/", null, 1);
    expect(page1.objects.map((o) => o.key)).toEqual(["packs/r2unit/a.pack"]);
    expect(page1.next_cursor).toBeTruthy();

    const page2 = await store.list("packs/r2unit/", page1.next_cursor, 10);
    expect(page2.objects.map((o) => o.key)).toEqual(["packs/r2unit/b.pack"]);
    expect(page2.next_cursor).toBeNull();

    expect(extractR2S3Credentials({})).toBeNull();
    expect(
      await store.presign({
        method: "PUT",
        key: "lfs/test",
        expires_secs: 300,
      }),
    ).toBeNull();

    const fixedDate = new Date("2026-12-28T12:00:00Z");
    const creds = {
      accountId: "0123456789abcdef0123456789abcdef",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      bucketName: "prusik-objects",
    };
    const host = "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com";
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
      "AKIAIOSFODNN7EXAMPLE/20261228/auto/s3/aws4_request",
    );
    expect(parsedGet.searchParams.get("X-Amz-Date")).toBe("20261228T120000Z");
    expect(parsedGet.searchParams.get("X-Amz-Expires")).toBe("900");
    expect(parsedGet.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(signedGet.headers).toEqual([]);
    expect("expires_at_secs" in signedGet).toBe(false);

    const getCanonicalQuery = [
      "X-Amz-Algorithm=AWS4-HMAC-SHA256",
      `X-Amz-Credential=${encodeURIComponent("AKIAIOSFODNN7EXAMPLE/20261228/auto/s3/aws4_request")}`,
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
    expect("expires_at_secs" in signedPut).toBe(false);

    // Independently verify PUT AWS SigV4 signature via node:crypto HMAC-SHA256
    const putCanonicalQuery = [
      "X-Amz-Algorithm=AWS4-HMAC-SHA256",
      `X-Amz-Credential=${encodeURIComponent("AKIAIOSFODNN7EXAMPLE/20261228/auto/s3/aws4_request")}`,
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

    await store.deleteBatch(["packs/r2unit/a.pack", "packs/r2unit/b.pack"]);
    expect(await store.head("packs/r2unit/a.pack")).toBeNull();
    expect(await store.list("packs/r2unit/", null, 10)).toEqual({ objects: [], next_cursor: null });
  });

  it("RegistryDO enforces registry uniqueness, deleted tombstones, and JTI replay protection", async () => {
    const reg = env.REGISTRY_DO.getByName("global");
    const r1 = sampleHostedRepo("did:plc:reg00000000000000000000001");
    expect(parseEnvelope(await reg.registryRpc("registerRepo", JSON.stringify(r1)))).toEqual({
      ok: null,
    });

    const dup = sampleHostedRepo("did:plc:reg00000000000000000000002");
    const dupRes = parseEnvelope(await reg.registryRpc("registerRepo", JSON.stringify(dup)));
    expect("err" in dupRes && dupRes.err.code).toBe("already_exists");

    const byName = parseEnvelope<HostedRepoDto | null>(
      await reg.registryRpc(
        "getRepoByName",
        JSON.stringify({ owner: r1.owner, name_or_rkey: "PRUSIK" }),
      ),
    );
    expect("ok" in byName && byName.ok?.did).toBe(r1.did);

    expect(
      parseEnvelope(await reg.registryRpc("deleteRepo", JSON.stringify({ did: r1.did }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isDeleted", JSON.stringify({ did: r1.did }))),
    ).toEqual({ ok: true });
    const reuse = parseEnvelope(await reg.registryRpc("registerRepo", JSON.stringify(r1)));
    expect("err" in reuse && reuse.err.code).toBe("already_exists");

    const farFuture = Date.now() * 1000 + 60_000_000;
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "admitKnotJti",
          JSON.stringify({ issuer: r1.owner, jti: "jti-abc", expires_micros: farFuture }),
        ),
      ),
    ).toEqual({ ok: true });
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "admitKnotJti",
          JSON.stringify({ issuer: r1.owner, jti: "jti-abc", expires_micros: farFuture }),
        ),
      ),
    ).toEqual({ ok: false });
  });

  it("readBoundedOrSpillStream buffers within limit and streams full prefix+tail on spill without data loss", async () => {
    const enc = new TextEncoder();
    const dec = new TextDecoder();

    // 1. Null body -> empty buffered result
    const emptyRes = await readBoundedOrSpillStream(null, 16);
    expect(emptyRes.kind).toBe("buffered");
    if (emptyRes.kind === "buffered") {
      expect(emptyRes.bytes.byteLength).toBe(0);
    }

    // 2. Multi-chunk stream within limit (including empty chunk) -> buffered
    const smallStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(enc.encode("hello "));
        controller.enqueue(new Uint8Array(0));
        controller.enqueue(enc.encode("world"));
        controller.close();
      },
    });
    const smallRes = await readBoundedOrSpillStream(smallStream, 16);
    expect(smallRes.kind).toBe("buffered");
    if (smallRes.kind === "buffered") {
      expect(dec.decode(smallRes.bytes)).toBe("hello world");
    }

    // 3. Multi-chunk stream exceeding limit -> spills and replays exact prefix + remaining chunks
    let pulledTail = false;
    const bigParts = [
      enc.encode("chunk-1-"),
      enc.encode("chunk-2-spill-"),
      new Uint8Array(0),
      enc.encode("chunk-3-tail"),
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
    // Tail chunk must NOT have been pulled into memory yet when spilling!
    expect(pulledTail).toBe(false);
    if (spilledRes.kind === "spilled") {
      const fullText = await new Response(spilledRes.stream).text();
      expect(fullText).toBe("chunk-1-chunk-2-spill-chunk-3-tail");
      expect(pulledTail).toBe(true);
    }

    // 4. Canceling spilled stream propagates cancellation to underlying source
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
    const enc = new TextEncoder();
    const rawPack = incompressibleBytes(66_000, 0x5150);

    const cases: {
      label: string;
      framing: GitPackStreamFraming;
      prefix: Uint8Array;
      maxChunk: number;
      minChunks: number;
    }[] = [
      {
        label: "v2_fetch plain",
        framing: { protocol: "v2_fetch", sideband_all: false },
        prefix: enc.encode("000dpackfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v2_fetch sideband_all",
        framing: { protocol: "v2_fetch", sideband_all: true },
        prefix: enc.encode("000e\x01packfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 sideband_64k",
        framing: { protocol: "v1", sideband_64k: true },
        prefix: enc.encode("0008NAK\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 standard sideband",
        framing: { protocol: "v1", sideband_64k: false },
        prefix: enc.encode("0008NAK\n"),
        maxChunk: 995,
        minChunks: Math.ceil(rawPack.byteLength / 995),
      },
    ];

    for (const tc of cases) {
      // Feed rawPack as empty chunk + single oversized chunk + empty chunk so slicing is exercised.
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
});
