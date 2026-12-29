import { createHash, createHmac } from "node:crypto";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { bytesToBase64 } from "../src/encoding.js";
import {
  R2ObjectStoreBridge,
  extractR2PresignCredentials,
  presignR2Url,
} from "../src/r2-bridge.js";
import { assertAllowedOutboundUrl, isBlockedIp } from "../src/ssrf.js";
import type { HostedRepoDto, OutboxEntryDto, PackMetaDto, RpcEnvelope } from "../src/types.js";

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
  it("SSRF guard rejects loopback, RFC1918, metadata, non-HTTP schemes, and allows public URLs", () => {
    for (const blocked of [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "::1",
      "::ffff:127.0.0.1",
      "::127.0.0.1",
      "2001:db8::1",
      "fd00::1",
      "fe80::1",
    ]) {
      expect(isBlockedIp(blocked), blocked).toBe(true);
    }

    for (const allowed of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]) {
      expect(isBlockedIp(allowed), allowed).toBe(false);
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
    expect(() =>
      assertAllowedOutboundUrl("http://169.254.169.254/", { allowLoopback: true }),
    ).toThrow(/blocked/i);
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

    expect(extractR2PresignCredentials({})).toBeNull();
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
            inline_bytes_b64: null,
            state: { status: "active" },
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

    const retired = parseEnvelope<number>(await stub.retirePacks(["p-retire"], 1));
    expect(retired).toEqual({ ok: 1 });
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
            inline_bytes_b64: null,
            state: { status: "retiring", retiring_at_secs: 1 },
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

  it("FirehoseDO enforces registry uniqueness, deleted tombstones, and JTI replay protection", async () => {
    const reg = env.FIREHOSE_DO.getByName("global");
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
});
