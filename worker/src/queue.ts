import { isLoopbackFetchAllowed } from "./config.js";
import { PortBridgeError } from "./errors.js";
import { guardedHttpFetch } from "./ssrf.js";

const NOTIFY_WEBHOOK_TIMEOUT_MS = 10_000;
const MAX_RETRY_DELAY_SECS = 60;
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export interface NotifyWriteQueueMessage {
  kind: "notify_write";
  url: string;
  headers: [string, string][];
  body: string;
  repo_did?: string;
  rev?: string;
}

export function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

export function isNotifyWriteUrl(rawUrl: string): boolean {
  try {
    return new URL(rawUrl).pathname.endsWith("/xrpc/org.tangled.space.notifyWrite");
  } catch {
    return false;
  }
}

export async function enqueueNotifyWriteRetry(
  queue: Queue<NotifyWriteQueueMessage>,
  url: string,
  headers: [string, string][],
  body: Uint8Array,
): Promise<void> {
  const bodyText = TEXT_DECODER.decode(body);
  let repoDid: string | undefined;
  let rev: string | undefined;
  try {
    const parsed = JSON.parse(bodyText) as { space?: unknown; rev?: unknown };
    if (typeof parsed.space === "string") {
      repoDid = parsed.space;
    }
    if (typeof parsed.rev === "string") {
      rev = parsed.rev;
    }
  } catch {
    // Non-JSON body; still preserve raw payload for retry.
  }

  try {
    await queue.send({
      kind: "notify_write",
      url,
      headers,
      body: bodyText,
      repo_did: repoDid,
      rev,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "notify_queue_enqueue_failed",
        url,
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

function isValidNotifyMessage(body: unknown): body is NotifyWriteQueueMessage {
  if (!body || typeof body !== "object") {
    return false;
  }
  const msg = body as Record<string, unknown>;
  return (
    msg.kind === "notify_write" &&
    typeof msg.url === "string" &&
    msg.url.length > 0 &&
    typeof msg.body === "string" &&
    Array.isArray(msg.headers)
  );
}

/**
 * Optional Cloudflare Queue consumer for asynchronous private-repo
 * `org.tangled.space.notifyWrite` webhook retries.
 *
 * Strictly a thin delivery driver: validates outbound URLs through the SSRF
 * guard, retries transient HTTP/network failures with bounded backoff, and
 * acknowledges permanent 4xx / blocked-host errors to avoid poison-pill loops.
 */
export async function handleNotifyQueue(
  batch: MessageBatch<NotifyWriteQueueMessage>,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  const allowLoopback = isLoopbackFetchAllowed(env);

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
      const resp = await guardedHttpFetch(
        {
          method: "POST",
          url: payload.url,
          headers: payload.headers,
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
