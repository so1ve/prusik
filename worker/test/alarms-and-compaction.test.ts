import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import type { PackLocationDto, PackMetaDto } from "../src/repo/git-store.js";
import {
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  createTestAccount,
  hashGitObject,
  installMockPlc,
  nullOidHex,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const TEXT_ENCODER = new TextEncoder();

describe("RepoDO Alarm-Driven LSM Compaction & Pack GC", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("runs LSM packfile compaction via RepoDO.alarm() preserving refs/tngl/keep/*, pruning orphans, and GC'ing retired packs to getAlarm() === null", async () => {
    const alice = await createTestAccount("did:plc:m3compactalice0000000001", "compact.test");
    installMockPlc([alice]);

    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "compact-alarm-m3" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    // Push Pack 1 (L0): `refs/heads/main` commit + blob + unreachable orphan blob
    const mainBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("main branch file\n"));
    const orphanBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("unreachable orphan\n"),
    );
    const mainTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "main.txt", oidBytes: mainBlob.oidBytes }]),
    );
    const mainCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: mainTree.oidHex, message: "main commit" }),
    );
    const pack1 = await buildPackfile("sha256", [
      { kind: "object", obj: mainBlob },
      { kind: "object", obj: orphanBlob },
      { kind: "object", obj: mainTree },
      { kind: "object", obj: mainCommit },
    ]);

    const push1Tok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const push1Resp = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${push1Tok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${mainCommit.oidHex} refs/heads/main`],
        pack1,
      ),
    });
    expect(push1Resp.status).toBe(200);

    // Push Pack 2 (L0): patch commit pinned ONLY by `refs/tngl/keep/pr-77`
    const keepBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("kept patch content\n"),
    );
    const keepTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "patch.txt", oidBytes: keepBlob.oidBytes }]),
    );
    const keepCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: keepTree.oidHex,
        parentsHex: [mainCommit.oidHex],
        timestampSecs: 1_700_000_100,
        message: "kept patch",
      }),
    );

    const pack2 = await buildPackfile("sha256", [
      { kind: "object", obj: keepBlob },
      { kind: "object", obj: keepTree },
      { kind: "object", obj: keepCommit },
    ]);
    const push2Tok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const push2Resp = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${push2Tok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${keepCommit.oidHex} refs/heads/temp-pr`],
        pack2,
      ),
    });
    expect(push2Resp.status).toBe(200);

    const stub = env.REPO_DO.getByName(repoDid);
    const packsBefore = JSON.parse(await stub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsBefore && packsBefore.ok.length).toBe(2);
    const l0Ids = "ok" in packsBefore ? packsBefore.ok.map((p) => p.pack_id) : [];

    // Spill L0 packs to R2 so we verify R2 object deletion on GC
    for (const p of "ok" in packsBefore ? packsBefore.ok : []) {
      if (p.inline_bytes) {
        await env.OBJECTS.put(`packs/${repoDid}/${p.pack_id}.pack`, base64ToBytes(p.inline_bytes));
      }
    }
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET inline_bytes = NULL");
    });

    const moveRefRes = JSON.parse(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: keepCommit.oidHex } },
            { name: "refs/heads/temp-pr", transition: { kind: "delete", old: keepCommit.oidHex } },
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
    ) as RpcEnvelope<unknown>;
    expect("ok" in moveRefRes).toBe(true);

    const lookupBefore = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupBefore && lookupBefore.ok.every((x) => x !== null)).toBe(true);

    // Schedule due compaction and fire RepoDO.alarm()
    const schedRes = JSON.parse(
      await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })),
    ) as RpcEnvelope<null>;
    expect(schedRes).toEqual({ ok: null });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    // After compaction: 1 active L1 pack + 2 retiring L0 packs
    const packsAfterCompact = JSON.parse(
      await stub.rpc("listPacks", "{}"),
    ) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsAfterCompact).toBe(true);
    if ("ok" in packsAfterCompact) {
      const activeL1 = packsAfterCompact.ok.filter(
        (p) => p.state === "Active" && p.level === 1,
      );
      const retiringL0 = packsAfterCompact.ok.filter(
        (p) => typeof p.state === "object" && "Retiring" in p.state,
      );
      expect(activeL1).toHaveLength(1);
      expect(retiringL0).toHaveLength(2);
    }

    // Surviving main + refs/tngl/keep/pr-77 objects retained; unreachable orphan pruned
    const lookupAfter = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok[0]).not.toBeNull();
      expect(lookupAfter.ok[1]).not.toBeNull();
      expect(lookupAfter.ok[2]).toBeNull();
    }

    // Expire retiring L0 packs and trigger alarm -> R2 objects & SQLite rows deleted, getAlarm() === null
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    for (const id of l0Ids) {
      expect(await env.OBJECTS.head(`packs/${repoDid}/${id}.pack`)).toBeNull();
    }
    const packsFinal = JSON.parse(await stub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsFinal && packsFinal.ok.length).toBe(1);

    const idleAlarm = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(idleAlarm).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);

    // Readable after GC: both `main` and the compacted `refs/tngl/keep/pr-77` commit serve cleanly from L1
    const readMain = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=main.txt`,
    );
    expect(readMain.status).toBe(200);
    expect(await readMain.text()).toBe("main branch file\n");

    const promoteKeep = JSON.parse(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/heads/merged-pr", transition: { kind: "create", new: keepCommit.oidHex } },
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
    ) as RpcEnvelope<unknown>;
    expect("ok" in promoteKeep).toBe(true);

    const readKeep = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=merged-pr&path=patch.txt`,
    );
    expect(readKeep.status).toBe(200);
    expect(await readKeep.text()).toBe("kept patch content\n");

    const usage = JSON.parse(await stub.rpc("storageUsage", "{}")) as RpcEnvelope<{
      pack_bytes: number;
      lfs_bytes: number;
      blob_bytes: number;
    }>;
    expect("ok" in usage && usage.ok.pack_bytes > 0).toBe(true);
  });
});
