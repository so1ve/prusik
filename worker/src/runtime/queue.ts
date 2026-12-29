import { buildKnotConfig, isLoopbackFetchAllowed, requireSigningKeyHex } from "../config.js";
import { nowUnixMicrosBigInt, randomBytes } from "../do/util.js";
import { base64ToBytes } from "../lib/encoding.js";
import { PortBridgeError } from "../lib/errors.js";
import { guardedHttpFetch } from "../lib/ssrf.js";
import { wasmSignServiceJwt } from "./wasm.js";

const NOTIFY_WEBHOOK_TIMEOUT_MS = 10_000;
const MAX_RETRY_DELAY_SECS = 60;
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export const SPACE_NOTIFY_LXMS = [
  "org.tangled.space.notifyWrite",
  "org.tangled.knot.notifyLeaseChanged",
  "org.tangled.space.notifySpaceDeleted",
] as const;

export type SpaceNotifyLxm = (typeof SPACE_NOTIFY_LXMS)[number];

export interface SpaceNotifyQueueMessage {
  kind: "space_notify";
  audience: string;
  url: string;
  lxm: SpaceNotifyLxm;
  body: string;
  repo_did?: string;
  rev?: string;
}

export function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

export function extractSpaceNotifyLxm(rawUrl: string): SpaceNotifyLxm | null {
  try {
    const pathname = new URL(rawUrl).pathname;
    for (const lxm of SPACE_NOTIFY_LXMS) {
      if (pathname.endsWith(`/xrpc/${lxm}`)) {
        return lxm;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function isSpaceNotifyLxm(value: unknown): value is SpaceNotifyLxm {
  return typeof value === "string" && (SPACE_NOTIFY_LXMS as readonly string[]).includes(value);
}

function extractAudienceFromAuthHeader(headers: readonly [string, string][]): string | null {
  const authEntry = headers.find(([name]) => name.toLowerCase() === "authorization");
  if (!authEntry) {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(authEntry[1].trim());
  if (!match) {
    return null;
  }
  const parts = match[1]!.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "===".slice((b64.length + 3) % 4);
    const claims = JSON.parse(TEXT_DECODER.decode(base64ToBytes(padded))) as { aud?: unknown };
    return typeof claims.aud === "string" && claims.aud.length > 0 ? claims.aud : null;
  } catch {
    return null;
  }
}

function fallbackAudienceFromUrl(rawUrl: string): string | null {
  try {
    const hostname = new URL(rawUrl).hostname;
    return hostname.length > 0 ? `did:web:${hostname}` : null;
  } catch {
    return null;
  }
}

export async function enqueueSpaceNotifyRetry(
  queue: Queue<SpaceNotifyQueueMessage>,
  url: string,
  lxm: SpaceNotifyLxm,
  headers: readonly [string, string][],
  body: Uint8Array,
): Promise<void> {
  const audience = extractAudienceFromAuthHeader(headers) ?? fallbackAudienceFromUrl(url);
  if (!audience) {
    console.error(
      JSON.stringify({
        event: "notify_queue_missing_audience",
        url,
        lxm,
      }),
    );
    return;
  }

  const bodyText = TEXT_DECODER.decode(body);
  let repoDid: string | undefined;
  let rev: string | undefined;
  try {
    const parsed = JSON.parse(bodyText) as {
      space?: unknown;
      spaces?: unknown;
      rev?: unknown;
    };
    if (typeof parsed.space === "string") {
      repoDid = parsed.space;
    } else if (Array.isArray(parsed.spaces) && typeof parsed.spaces[0] === "string") {
      repoDid = parsed.spaces[0];
    }
    if (typeof parsed.rev === "string") {
      rev = parsed.rev;
    }
  } catch {
    // Non-JSON body; still preserve raw payload for retry.
  }

  try {
    await queue.send({
      kind: "space_notify",
      audience,
      url,
      lxm,
      body: bodyText,
      repo_did: repoDid,
      rev,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "notify_queue_enqueue_failed",
        url,
        lxm,
        audience,
        repo_did: repoDid ?? null,
        rev: rev ?? null,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  }
}

function retryDelaySeconds(attempts: number): number {
  const exp = Math.max(0, Math.min(attempts - 1, 4));
  return Math.min(MAX_RETRY_DELAY_SECS, 5 * (1 << exp));
}

function isValidNotifyMessage(body: unknown): body is SpaceNotifyQueueMessage {
  if (!body || typeof body !== "object") {
    return false;
  }
  const msg = body as Record<string, unknown>;
  return (
    msg.kind === "space_notify" &&
    typeof msg.audience === "string" &&
    msg.audience.trim().length > 0 &&
    typeof msg.url === "string" &&
    msg.url.length > 0 &&
    isSpaceNotifyLxm(msg.lxm) &&
    typeof msg.body === "string"
  );
}

/**
 * Optional Cloudflare Queue consumer for asynchronous private-repo notify
 * webhook retries (`notifyWrite`, `notifyLeaseChanged`, `notifySpaceDeleted`).
 *
 * Mints a fresh 60-second Service JWT on every delivery attempt so retries
 * never fail with expired tokens or replayed `jti`s, validates outbound URLs
 * through the SSRF guard, retries transient HTTP/network failures with bounded
 * backoff, and acknowledges permanent 4xx / blocked-host errors.
 */
export async function handleNotifyQueue(
  batch: MessageBatch<SpaceNotifyQueueMessage>,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  const allowLoopback = isLoopbackFetchAllowed(env);
  const signingBridge = {
    nowUnixMicros: nowUnixMicrosBigInt,
    randomBytes,
  };

  for (const message of batch.messages) {
    const payload = message.body;
    if (!isValidNotifyMessage(payload)) {
      console.error(
        JSON.stringify({
          event: "notify_queue_invalid_message",
          message_id: message.id,
          attempts: message.attempts,
        }),
      );
      message.ack();
      continue;
    }

    try {
      const configJson = JSON.stringify(buildKnotConfig(env));
      const signingKeyHex = requireSigningKeyHex(env);
      const jwt = wasmSignServiceJwt(
        payload.audience,
        payload.lxm,
        configJson,
        signingKeyHex,
        signingBridge,
      );

      const resp = await guardedHttpFetch(
        {
          method: "POST",
          url: payload.url,
          headers: [
            ["content-type", "application/json"],
            ["authorization", `Bearer ${jwt}`],
          ],
          body: TEXT_ENCODER.encode(payload.body),
        },
        {
          allowLoopback,
          timeoutMs: NOTIFY_WEBHOOK_TIMEOUT_MS,
        },
      );

      if (resp.status >= 200 && resp.status < 300) {
        console.log(
          JSON.stringify({
            event: "notify_queue_delivered",
            message_id: message.id,
            lxm: payload.lxm,
            repo_did: payload.repo_did ?? null,
            rev: payload.rev ?? null,
            status: resp.status,
            attempts: message.attempts,
          }),
        );
        message.ack();
        continue;
      }

      if (isRetryableStatus(resp.status)) {
        const delaySeconds = retryDelaySeconds(message.attempts);
        console.error(
          JSON.stringify({
            event: "notify_queue_retry_status",
            message_id: message.id,
            lxm: payload.lxm,
            repo_did: payload.repo_did ?? null,
            rev: payload.rev ?? null,
            status: resp.status,
            attempts: message.attempts,
            delay_seconds: delaySeconds,
          }),
        );
        message.retry({ delaySeconds });
        continue;
      }

      console.error(
        JSON.stringify({
          event: "notify_queue_permanent_status",
          message_id: message.id,
          lxm: payload.lxm,
          repo_did: payload.repo_did ?? null,
          rev: payload.rev ?? null,
          status: resp.status,
          attempts: message.attempts,
        }),
      );
      message.ack();
    } catch (err) {
      if (
        err instanceof PortBridgeError &&
        (err.code === "blocked_host" || err.code === "invalid_input")
      ) {
        console.error(
          JSON.stringify({
            event: "notify_queue_permanent_error",
            message_id: message.id,
            lxm: payload.lxm,
            code: err.code,
            error: err.message,
          }),
        );
        message.ack();
        continue;
      }

      const delaySeconds = retryDelaySeconds(message.attempts);
      console.error(
        JSON.stringify({
          event: "notify_queue_retry_error",
          message_id: message.id,
          lxm: payload.lxm,
          repo_did: payload.repo_did ?? null,
          rev: payload.rev ?? null,
          attempts: message.attempts,
          delay_seconds: delaySeconds,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      message.retry({ delaySeconds });
    }
  }
}
