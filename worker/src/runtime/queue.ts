import { isLoopbackFetchAllowed, requireSigningKeyHex } from "../config.js";
import { PortBridgeError } from "../lib/errors.js";
import { guardedHttpFetch } from "../lib/ssrf.js";
import { signServiceJwt } from "./wasm.js";

const NOTIFY_WEBHOOK_TIMEOUT_MS = 10_000;
const NOTIFY_MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_RETRY_DELAY_SECS = 60;
const TEXT_ENCODER = new TextEncoder();

export interface NotifyRetryJobDto {
  audience: string;
  url: string;
  lxm: string;
  body_json: string;
  repo_did: string;
  rev?: string;
}

export interface NotifyQueueMessage {
  kind: "space_notify";
  audience: string;
  url: string;
  lxm: string;
  body: string;
  repo_did?: string;
  rev?: string;
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

export async function enqueueNotifyRetry(
  queue: Queue<NotifyQueueMessage>,
  job: NotifyRetryJobDto,
): Promise<void> {
  try {
    await queue.send({
      kind: "space_notify",
      audience: job.audience,
      url: job.url,
      lxm: job.lxm,
      body: job.body_json,
      repo_did: job.repo_did,
      ...(job.rev !== undefined ? { rev: job.rev } : {}),
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "notify_queue_enqueue_failed",
        url: job.url,
        lxm: job.lxm,
        audience: job.audience,
        repo_did: job.repo_did,
        rev: job.rev ?? null,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  }
}

function retryDelaySeconds(attempts: number): number {
  const exp = Math.max(0, Math.min(attempts - 1, 4));
  return Math.min(MAX_RETRY_DELAY_SECS, 5 * (1 << exp));
}

function isValidNotifyMessage(body: unknown): body is NotifyQueueMessage {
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
    typeof msg.lxm === "string" &&
    msg.lxm.trim().length > 0 &&
    typeof msg.body === "string"
  );
}

/**
 * Optional Cloudflare Queue consumer for asynchronous notify webhook retries
 * (`notifyWrite`, `notifyLeaseChanged`, `notifySpaceDeleted`, and Spindle
 * `org.tangled.event.notifyEvent`).
 *
 * Mints a fresh 60-second Service JWT on every delivery attempt so retries
 * never fail with expired tokens or replayed `jti`s, validates outbound URLs
 * through the SSRF guard, retries transient HTTP/network failures with bounded
 * backoff, and acknowledges permanent 4xx / blocked-host errors.
 */
export async function handleNotifyQueue(
  batch: MessageBatch<NotifyQueueMessage>,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  if (batch.messages.length === 0) {
    return;
  }

  const allowLoopback = isLoopbackFetchAllowed(env);
  const hostname = env.PRUSIK_HOSTNAME.trim();
  const signingKeyHex = requireSigningKeyHex(env);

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
      const jwt = signServiceJwt(hostname, signingKeyHex, payload.audience, payload.lxm);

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
          maxResponseBytes: NOTIFY_MAX_RESPONSE_BYTES,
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
