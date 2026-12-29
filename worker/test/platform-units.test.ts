import { createHash, createHmac } from "node:crypto";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { extractR2S3Credentials } from "../src/config.js";
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import { R2ObjectStoreBridge, presignR2Url } from "../src/r2-bridge.js";
import type { OutboxEntryDto } from "../src/repo/atproto-store.js";
import type { PackMetaDto, RepoGitSnapshotDto } from "../src/repo/git-store.js";
import { assertAllowedOutboundUrl } from "../src/ssrf.js";
import {
  parseContentLength,
  readBoundedBody,
  readBoundedOrSpillStream,
} from "../src/streams.js";
import type { HostedRepoDto } from "../src/types.js";

function parseEnvelope<T>(raw: string): RpcEnvelope<T> {
  return JSON.parse(raw) as RpcEnvelope<T>;
}

function sampleRepo(did: string, overrides: Partial<HostedRepoDto> = {}): HostedRepoDto {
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

describe("Phase 1 platform drivers", () => {
  it("encoding helpers round-trip hex/base64 and strictly reject malformed hex", () => {
    const sample = new Uint8Array([0x00, 0x0f, 0x1a, 0xde, 0xad, 0xbe, 0xef, 0xff]);
    const hex = bytesToHex(sample);
    expect(hex).toBe("000f1adeadbeefff");
    expect(hexToBytes(hex)).toEqual(sample);
    expect(bytesToHex(new Uint8Array(0))).toBe("");
    expect(hexToBytes("")).toEqual(new Uint8Array(0));

    const b64 = bytesToBase64(sample);
    expect(base64ToBytes(b64)).toEqual(sample);
    expect(bytesToBase64(new Uint8Array(0))).toBe("");
    expect(base64ToBytes("")).toEqual(new Uint8Array(0));

    for (const badHex of ["1g", " 1", "-1", "+1", "abc", "0x12", "zz"]) {
      expect(() => hexToBytes(badHex), `hexToBytes(${JSON.stringify(badHex)})`).toThrow();
    }
  });

  it("parseContentLength and readBoundedBody strictly validate Content-Length headers", async () => {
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
    ).rejects.toMatchObject({ code: "too_large" });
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
    expect(await store.head("packs/missing.pack")).toBeNull();
    expect(await store.get("packs/missing.pack")).toBeNull();

    const payload = new TextEncoder().encode("0123456789abcdef");
    await store.put("packs/a.pack", payload, {
      content_type: "application/octet-stream",
      cache_control: "public, max-age=31536000, immutable",
      if_not_exists: true,
    });

    await expect(
      store.put("packs/a.pack", new TextEncoder().encode("overwrite"), { if_not_exists: true }),
    ).rejects.toMatchObject({ code: "already_exists" });

    const meta = await store.head("packs/a.pack");
    expect(meta?.size).toBe(16);
    expect(meta?.content_type).toBe("application/octet-stream");

    const range = await store.getRange("packs/a.pack", 4, 10);
    expect(new TextDecoder().decode(range)).toBe("456789");

    expect(extractR2S3Credentials({})).toBeNull();
    expect(
      await store.presign({
        method: "PUT",
        key: "lfs/test",
        expires_secs: 300,
      }),
    ).toBeNull();

    const fixedDate = new Date("2026-12-28T12:00:00Z");
    const signed = await presignR2Url(
      {
        accountId: "0123456789abcdef0123456789abcdef",
        accessKeyId: "AKIAIOSFODNN7EXAMPLE",
        secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        bucketName: "prusik-objects",
      },
      {
        method: "PUT",
        key: "lfs/did:plc:repo1/abcd",
        expires_secs: 900,
        content_type: "application/octet-stream",
      },
      fixedDate,
    );
    const parsed = new URL(signed.url);
    expect(parsed.host).toBe("0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com");
    expect(parsed.pathname).toBe("/prusik-objects/lfs/did%3Aplc%3Arepo1/abcd");
    expect(parsed.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(parsed.searchParams.get("X-Amz-Credential")).toBe(
      "AKIAIOSFODNN7EXAMPLE/20261228/auto/s3/aws4_request",
    );
    expect(parsed.searchParams.get("X-Amz-Date")).toBe("20261228T120000Z");
    expect(parsed.searchParams.get("X-Amz-Expires")).toBe("900");
    expect(parsed.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(parsed.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
    expect(signed.headers).toEqual([["content-type", "application/octet-stream"]]);
    expect(signed.expires_at_secs).toBe(Math.floor(fixedDate.getTime() / 1000) + 900);

    // Independently verify AWS SigV4 signature via node:crypto HMAC-SHA256
    const canonicalQuery = [
      "X-Amz-Algorithm=AWS4-HMAC-SHA256",
      `X-Amz-Credential=${encodeURIComponent("AKIAIOSFODNN7EXAMPLE/20261228/auto/s3/aws4_request")}`,
      "X-Amz-Date=20261228T120000Z",
      "X-Amz-Expires=900",
      "X-Amz-SignedHeaders=host",
    ].join("&");
    const canonicalReq = [
      "PUT",
      "/prusik-objects/lfs/did%3Aplc%3Arepo1/abcd",
      canonicalQuery,
      "host:0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com\n",
      "host",
      "UNSIGNED-PAYLOAD",
    ].join("\n");
    const canonicalHash = createHash("sha256").update(canonicalReq).digest("hex");
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      "20261228T120000Z",
      "20261228/auto/s3/aws4_request",
      canonicalHash,
    ].join("\n");
    const kDate = createHmac("sha256", "AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
      .update("20261228")
      .digest();
    const kRegion = createHmac("sha256", kDate).update("auto").digest();
    const kService = createHmac("sha256", kRegion).update("s3").digest();
    const kSigning = createHmac("sha256", kService).update("aws4_request").digest();
    const expectedSig = createHmac("sha256", kSigning).update(stringToSign).digest("hex");
    expect(parsed.searchParams.get("X-Amz-Signature")).toBe(expectedSig);

    await store.deleteBatch(["packs/a.pack"]);
    expect(await store.head("packs/a.pack")).toBeNull();
  });

  it("RepoDO enforces Ref CAS, private outbox zero-leak, and alarm retired-pack R2 GC", async () => {
    const repoDid = "did:plc:repodo00000000000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    const created = parseEnvelope<null>(
      await stub.rpc("createRepo", JSON.stringify(sampleRepo(repoDid))),
    );
    expect("ok" in created).toBe(true);

    const oid1 = "11".repeat(32);
    const oid2 = "22".repeat(32);
    const oid3 = "33".repeat(32);

    await env.OBJECTS.put(`packs/${repoDid}/p-retire.pack`, new Uint8Array([1, 2, 3, 4]));
    const push1 = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: oid1 } }],
          new_default_branch: null,
          pack: {
            pack_id: "p-retire",
            level: 0,
            byte_size: 4,
            object_count: 1,
            state: "Active",
            created_at_secs: 100,
          },
          objects: [
            {
              oid: oid1,
              kind: "commit",
              pack_id: "p-retire",
              pack_offset: 12,
              compressed_len: 4,
              uncompressed_len: 4,
              delta_base: null,
            },
          ],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: {
            repo_did: repoDid,
            rev: "3lubrptx57d10",
            visibility: "private",
            frame_b64: bytesToBase64(new Uint8Array([0xaa, 0xbb])),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in push1).toBe(true);

    const pending = parseEnvelope<OutboxEntryDto[]>(
      await stub.rpc("outboxPending", JSON.stringify({ limit: 10 })),
    );
    expect("ok" in pending).toBe(true);
    if ("ok" in pending) {
      expect(pending.ok).toHaveLength(0);
    }

    const stale = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/heads/main", transition: { kind: "advance", old: oid2, new: oid3 } },
          ],
          new_default_branch: null,
          pack: null,
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: null,
        }),
      ),
    );
    expect("err" in stale).toBe(true);
    if ("err" in stale) {
      expect(stale.err.code).toBe("cas_conflict");
    }

    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE git_packs SET state = 'retiring', retiring_at = 1 WHERE pack_id = ?",
        "p-retire",
      );
      await state.storage.setAlarm(Date.now() + 1000);
    });
    const ranAlarm = await runDurableObjectAlarm(stub);
    expect(ranAlarm).toBe(true);
    expect(await env.OBJECTS.head(`packs/${repoDid}/p-retire.pack`)).toBeNull();
    const packsAfter = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsAfter).toEqual({ ok: [] });

    // Regression: scheduleCompaction fires alarm once, clears due schedule, and leaves getAlarm() === null
    const sched = parseEnvelope<null>(
      await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })),
    );
    expect(sched).toEqual({ ok: null });
    const alarmBefore = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(alarmBefore).not.toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const alarmAfterCompaction = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(alarmAfterCompaction).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);

    // Regression: commitPush with a retiring pack (and no outbox) schedules GC alarm cleanly
    const retiringPackKey = `packs/${repoDid}/p-retiring-on-push.pack`;
    await env.OBJECTS.put(retiringPackKey, new Uint8Array([9, 8, 7]));
    const pushRetiring = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [],
          new_default_branch: null,
          pack: {
            pack_id: "p-retiring-on-push",
            level: 0,
            byte_size: 3,
            object_count: 1,
            state: { Retiring: { retiring_at_secs: 1 } },
            created_at_secs: 1,
          },
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: null,
        }),
      ),
    );
    expect("ok" in pushRetiring).toBe(true);
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.OBJECTS.head(retiringPackKey)).toBeNull();
    const alarmAfterRetiringPush = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(alarmAfterRetiringPush).toBeNull();
  });

  it("RegistryDO enforces registry uniqueness, deleted tombstones, and JTI replay protection", async () => {
    const reg = env.REGISTRY_DO.getByName("global");
    const r1 = sampleRepo("did:plc:reg00000000000000000000001");
    expect(parseEnvelope(await reg.registryRpc("registerRepo", JSON.stringify(r1)))).toEqual({
      ok: null,
    });

    const dup = sampleRepo("did:plc:reg00000000000000000000002");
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

  it("RepoDO exportGitSnapshot returns consistent refs, inline/R2 packs, delta objects, and commits", async () => {
    const repoDid = "did:plc:repodosnap0000000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(
      parseEnvelope(await stub.rpc("createRepo", JSON.stringify(sampleRepo(repoDid)))),
    ).toEqual({ ok: null });

    const blobOid = "aa".repeat(32);
    const deltaOid = "bb".repeat(32);
    const treeOid = "cc".repeat(32);
    const commit1Oid = "dd".repeat(32);
    const commit2Oid = "ee".repeat(32);
    const inlineRaw = new Uint8Array([0x50, 0x41, 0x43, 0x4b, 0x00, 0x00, 0x00, 0x02]);

    expect(
      parseEnvelope(
        await stub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [
              { name: "refs/heads/main", transition: { kind: "create", new: commit1Oid } },
              { name: "refs/tngl/keep/pr-1", transition: { kind: "create", new: commit2Oid } },
            ],
            new_default_branch: null,
            pack: {
              pack_id: "p-inline",
              level: 0,
              byte_size: inlineRaw.byteLength,
              object_count: 2,
              inline_bytes: bytesToBase64(inlineRaw),
              state: "Active",
              created_at_secs: 100,
            },
            objects: [
              {
                oid: blobOid,
                kind: "blob",
                pack_id: "p-inline",
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 12,
                delta_base: null,
              },
              {
                oid: commit1Oid,
                kind: "commit",
                pack_id: "p-inline",
                pack_offset: 22,
                compressed_len: 20,
                uncompressed_len: 40,
                delta_base: null,
              },
            ],
            commits: [
              {
                oid: commit1Oid,
                tree_oid: treeOid,
                parents: [],
                author_time: 1_700_000_000,
                committer_time: 1_700_000_000,
                author_line: "Alice <alice@example.test>",
                summary: "initial commit",
              },
            ],
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });

    const retiringAt = Math.floor(Date.now() / 1000) + 3600;
    expect(
      parseEnvelope(
        await stub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [],
            new_default_branch: null,
            pack: {
              pack_id: "p-r2-retiring",
              level: 0,
              byte_size: 4096,
              object_count: 2,
              state: { Retiring: { retiring_at_secs: retiringAt } },
              created_at_secs: 200,
            },
            objects: [
              {
                oid: deltaOid,
                kind: "blob",
                pack_id: "p-r2-retiring",
                pack_offset: 12,
                compressed_len: 16,
                uncompressed_len: 32,
                delta_base: blobOid,
              },
              {
                oid: commit2Oid,
                kind: "commit",
                pack_id: "p-r2-retiring",
                pack_offset: 28,
                compressed_len: 24,
                uncompressed_len: 48,
                delta_base: null,
              },
            ],
            commits: [
              {
                oid: commit2Oid,
                tree_oid: treeOid,
                parents: [commit1Oid],
                author_time: 1_700_000_100,
                committer_time: 1_700_000_100,
                author_line: "Alice <alice@example.test>",
                summary: "second commit",
              },
            ],
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });

    const snapEnv = parseEnvelope<RepoGitSnapshotDto>(await stub.rpc("exportGitSnapshot", "{}"));
    expect("ok" in snapEnv).toBe(true);
    if ("ok" in snapEnv) {
      const snap = snapEnv.ok;
      expect(snap.object_format).toBe("sha256");
      expect(snap.default_branch).toBe("main");
      expect(snap.refs).toEqual({
        "refs/heads/main": commit1Oid,
        "refs/tngl/keep/pr-1": commit2Oid,
      });
      expect(snap.packs).toEqual([
        {
          pack_id: "p-inline",
          level: 0,
          byte_size: inlineRaw.byteLength,
          object_count: 2,
          inline_bytes: bytesToBase64(inlineRaw),
          state: "Active",
          created_at_secs: 100,
        },
        {
          pack_id: "p-r2-retiring",
          level: 0,
          byte_size: 4096,
          object_count: 2,
          state: { Retiring: { retiring_at_secs: retiringAt } },
          created_at_secs: 200,
        },
      ]);
      expect(snap.objects.find((o) => o.oid === deltaOid)?.delta_base).toBe(blobOid);
      expect(snap.objects).toHaveLength(4);
      expect(snap.commits.map((c) => c.oid)).toEqual([commit2Oid, commit1Oid]);
      expect(snap.commits[0]?.parents).toEqual([commit1Oid]);
    }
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
});
