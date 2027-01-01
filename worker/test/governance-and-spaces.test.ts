import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_KNOT_DID,
  createRepo,
  createTestAccount,
  decodeJwtClaims,
  getHeaderValue,
  installMockPlc,
  makeNotifyQueueHarness,
  postSignedXrpc,
  requestBodyToText,
} from "./helpers.js";

describe("Notify Queue Retries & Fresh Service JWTs", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enqueues failed private-space notify webhooks into NOTIFY_QUEUE and handles 200 ack, 503 backoff, SSRF ack, and fresh 60s JWTs with unique jti", async () => {
    const owner = await createTestAccount("did:plc:m3qspaceowner00000000001", "q-space-owner.test");
    const indexer = await createTestAccount("did:web:q-indexer.example.test", "q-indexer.example.test");
    const notifyHarness = makeNotifyQueueHarness();

    let notifyMode: "503" | "200" = "503";
    const deliveredAfterRetry: { path: string; auth: string | null }[] = [];

    installMockPlc([owner, indexer], {
      interceptors: [
        async (url, init) => {
          if (url.origin === "https://flaky-hook.example.test") {
            return new Response("try again", { status: 503 });
          }

          if (url.origin !== "https://q-indexer.example.test" || !url.pathname.startsWith("/xrpc/")) {
            return null;
          }

          if (url.pathname === "/xrpc/org.tangled.space.confirmNotify") {
            const parsed = JSON.parse(requestBodyToText(init)) as { challenge: string };
            return Response.json({ challenge: parsed.challenge });
          }

          if (notifyMode === "503") return new Response("indexer unavailable", { status: 503 });

          deliveredAfterRetry.push({
            path: url.pathname,
            auth: getHeaderValue(init, "Authorization"),
          });

          return new Response(null, { status: 200 });
        },
      ],
    });

    const queueEnv: Env = {
      ...env,
      PRUSIK_TRUSTED_INDEXERS: indexer.did,
      NOTIFY_QUEUE: notifyHarness.queue,
    };

    expect(
      (
        await postSignedXrpc(
          indexer,
          "org.tangled.space.registerNotify",
          { endpoint: "https://q-indexer.example.test", token: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3" },
          { env: queueEnv },
        )
      ).status,
    ).toBe(200);

    const { did: spaceDid } = await createRepo(
      owner,
      { name: "queued-private-space", private: true },
      { env: queueEnv },
    );

    // refreshLease -> notifyLeaseChanged gets HTTP 503 -> enqueued via NotifyRetryQueue
    expect(
      (
        await postSignedXrpc(
          owner,
          "org.tangled.space.refreshLease",
          { repo: spaceDid, indexer: indexer.did },
          { aud: spaceDid, env: queueEnv },
        )
      ).status,
    ).toBe(200);

    expect(notifyHarness.enqueued).toHaveLength(1);
    const queued = notifyHarness.enqueued[0]!;
    expect(queued).toMatchObject({
      audience: indexer.did,
      lxm: "org.tangled.knot.notifyLeaseChanged",
      url: "https://q-indexer.example.test/xrpc/org.tangled.knot.notifyLeaseChanged",
      repo_did: spaceDid,
    });

    // Feed enqueued job (x2 to verify unique jti) + 503 flaky + SSRF-blocked host into handleNotifyQueue
    notifyMode = "200";
    const actions = await notifyHarness.runBatch(queueEnv, [
      { id: "msg-0", body: queued },
      { id: "msg-1", body: queued },
      {
        id: "m-flaky",
        attempts: 2,
        body: {
          audience: "did:web:flaky-hook.example.test",
          url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body_json: "{}",
        },
      },
      {
        id: "m-ssrf",
        body: {
          audience: "did:web:ssrf.example.test",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body_json: "{}",
        },
      },
    ]);

    expect(actions).toEqual(["ack:msg-0", "ack:msg-1", "retry:m-flaky:10", "ack:m-ssrf"]);
    expect(deliveredAfterRetry).toHaveLength(2);
    const seenJtis = new Set<string>();

    for (const delivery of deliveredAfterRetry) {
      expect(delivery.auth).toMatch(/^Bearer /);
      const claims = decodeJwtClaims(delivery.auth!.slice("Bearer ".length));
      expect(claims.iss).toBe(TEST_KNOT_DID);
      expect(claims.aud).toBe(indexer.did);
      expect((claims.exp as number) - (claims.iat as number)).toBe(60);
      seenJtis.add(claims.jti as string);
    }

    expect(seenJtis.size).toBe(2);
  });
});
