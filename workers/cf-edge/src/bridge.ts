import { handleComputeRpc, isComputeOffloadEnabled } from "./offload.js";
import type { NotifyWriteQueueMessage } from "./queue.js";
import {
  R2ObjectStoreBridge,
  extractR2PresignCredentials,
  type PresignRequestDto,
  type PutOptionsDto,
} from "./r2-bridge.js";
import { guardedHttpFetch } from "./ssrf.js";
import type { HostBridge } from "./types.js";

const MAX_GET_RANDOM_VALUES_BYTES = 65_536;
const TEXT_DECODER = new TextDecoder();

interface RawHttpFetchRequest {
  method: string;
  url: string;
  headers: [string, string][];
  has_body: boolean;
}

export interface HostBridgeOptions {
  /**
   * Optional in-process RepoDO RPC callback used by `RepoDO.alarm()` so
   * compaction calls against the current repository execute directly without
   * self-stub loopback overhead.
   */
  localRepo?: {
    repoDid: string;
    rpc(method: string, payloadJson: string): Promise<string>;
  };
}

function isNotifyWriteUrl(rawUrl: string): boolean {
  try {
    return new URL(rawUrl).pathname.endsWith("/xrpc/org.tangled.space.notifyWrite");
  } catch {
    return false;
  }
}

async function enqueueNotifyWriteRetry(
  queue: Queue<NotifyWriteQueueMessage>,
  req: RawHttpFetchRequest,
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
      url: req.url,
      headers: req.headers,
      body: bodyText,
      repo_did: repoDid,
      rev,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "notify_queue_enqueue_failed",
        url: req.url,
        repo_did: repoDid ?? null,
        rev: rev ?? null,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  }
}

export function createHostBridge(env: Env, opts: HostBridgeOptions = {}): HostBridge {
  const r2 = new R2ObjectStoreBridge(env.OBJECTS, extractR2PresignCredentials(env));
  const allowLoopback = env.ALLOW_INSECURE_LOOPBACK_FETCH === "true";
  const offloadEnabled = isComputeOffloadEnabled(env);

  const bridge: HostBridge = {
    async r2Head(key: string): Promise<string | null> {
      const meta = await r2.head(key);
      return meta ? JSON.stringify(meta) : null;
    },

    async r2Get(key: string): Promise<Uint8Array | null> {
      return r2.get(key);
    },

    async r2GetRange(key: string, start: number, end: number): Promise<Uint8Array> {
      return r2.getRange(key, start, end);
    },

    async r2Put(key: string, body: Uint8Array, optsJson: string): Promise<void> {
      const putOpts = JSON.parse(optsJson) as PutOptionsDto;
      await r2.put(key, body, putOpts);
    },

    async r2DeleteBatch(keysJson: string): Promise<void> {
      const keys = JSON.parse(keysJson) as string[];
      await r2.deleteBatch(keys);
    },

    async r2List(prefix: string, cursor: string | null, limit: number): Promise<string> {
      const page = await r2.list(prefix, cursor, limit);
      return JSON.stringify(page);
    },

    async r2Presign(reqJson: string): Promise<string | null> {
      const req = JSON.parse(reqJson) as PresignRequestDto;
      const presigned = await r2.presign(req);
      return presigned ? JSON.stringify(presigned) : null;
    },

    async repoRpc(repoDid: string, method: string, payloadJson: string): Promise<string> {
      if (opts.localRepo && opts.localRepo.repoDid === repoDid) {
        return opts.localRepo.rpc(method, payloadJson);
      }
      const stub = env.REPO_DO.getByName(repoDid);
      return stub.rpc(method, payloadJson);
    },

    async registryRpc(method: string, payloadJson: string): Promise<string> {
      const stub = env.FIREHOSE_DO.getByName("global");
      return stub.registryRpc(method, payloadJson);
    },

    async firehoseRpc(method: string, payloadJson: string): Promise<string> {
      const stub = env.FIREHOSE_DO.getByName("global");
      return stub.firehoseRpc(method, payloadJson);
    },

    async httpFetch(
      reqJson: string,
      body: Uint8Array,
    ): Promise<{ status: number; headersJson: string; body: Uint8Array }> {
      const req = JSON.parse(reqJson) as RawHttpFetchRequest;
      const shouldQueueNotifyRetry =
        env.NOTIFY_QUEUE !== undefined &&
        req.method.toUpperCase() === "POST" &&
        req.has_body &&
        isNotifyWriteUrl(req.url);

      try {
        const resp = await guardedHttpFetch(
          {
            method: req.method,
            url: req.url,
            headers: req.headers,
            body: req.has_body ? body : undefined,
          },
          { allowLoopback },
        );
        if (
          shouldQueueNotifyRetry &&
          env.NOTIFY_QUEUE &&
          (resp.status === 408 || resp.status === 429 || resp.status >= 500)
        ) {
          await enqueueNotifyWriteRetry(env.NOTIFY_QUEUE, req, body);
        }
        return {
          status: resp.status,
          headersJson: JSON.stringify(resp.headers),
          body: resp.body,
        };
      } catch (err) {
        if (shouldQueueNotifyRetry && env.NOTIFY_QUEUE) {
          await enqueueNotifyWriteRetry(env.NOTIFY_QUEUE, req, body);
        }
        throw err;
      }
    },

    nowUnixMicros(): bigint {
      return BigInt(Date.now()) * 1000n;
    },

    randomBytes(len: number): Uint8Array {
      const out = new Uint8Array(len);
      for (let offset = 0; offset < len; offset += MAX_GET_RANDOM_VALUES_BYTES) {
        const end = Math.min(offset + MAX_GET_RANDOM_VALUES_BYTES, len);
        crypto.getRandomValues(out.subarray(offset, end));
      }
      return out;
    },
  };

  if (offloadEnabled) {
    bridge.computeRpc = async (method: string, payloadJson: string): Promise<string> =>
      handleComputeRpc(env, method, payloadJson);
  }

  return bridge;
}
