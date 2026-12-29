import {
  extractR2S3Credentials,
  isComputeOffloadEnabled,
  isLoopbackFetchAllowed,
} from "./config.js";
import { handleComputeRpc } from "./offload.js";
import {
  enqueueNotifyWriteRetry,
  isNotifyWriteUrl,
  isRetryableStatus,
} from "./queue.js";
import {
  R2ObjectStoreBridge,
  type PresignRequestDto,
  type PutOptionsDto,
} from "./r2-bridge.js";
import { guardedHttpFetch } from "./ssrf.js";

const MAX_GET_RANDOM_VALUES_BYTES = 65_536;

interface RawHttpFetchRequest {
  method: string;
  url: string;
  headers: [string, string][];
  has_body: boolean;
}

/**
 * JavaScript `HostBridge` contract consumed by `crates/prusik-wasm/src/bridge.rs`.
 */
export interface HostBridge {
  r2Head(key: string): Promise<string | null>;
  r2Get(key: string): Promise<Uint8Array | null>;
  r2GetRange(key: string, start: number, end: number): Promise<Uint8Array>;
  r2Put(key: string, body: Uint8Array, optsJson: string): Promise<void>;
  r2DeleteBatch(keysJson: string): Promise<void>;
  r2List(prefix: string, cursor: string | null, limit: number): Promise<string>;
  r2Presign(reqJson: string): Promise<string | null>;
  repoRpc(repoDid: string, method: string, payloadJson: string): Promise<string>;
  registryRpc(method: string, payloadJson: string): Promise<string>;
  firehoseRpc(method: string, payloadJson: string): Promise<string>;
  computeRpc?(method: string, payloadJson: string): Promise<string>;
  httpFetch(
    reqJson: string,
    body: Uint8Array,
  ): Promise<{ status: number; headersJson: string; body: Uint8Array }>;
  nowUnixMicros(): bigint;
  randomBytes(len: number): Uint8Array;
}

interface HostBridgeOptions {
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

export function createHostBridge(env: Env, opts: HostBridgeOptions = {}): HostBridge {
  const r2 = new R2ObjectStoreBridge(env.OBJECTS, extractR2S3Credentials(env));
  const allowLoopback = isLoopbackFetchAllowed(env);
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
      const stub = env.REGISTRY_DO.getByName("global");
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
      const notifyQueue =
        env.NOTIFY_QUEUE !== undefined &&
        req.method.toUpperCase() === "POST" &&
        req.has_body &&
        isNotifyWriteUrl(req.url)
          ? env.NOTIFY_QUEUE
          : undefined;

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
        if (notifyQueue && isRetryableStatus(resp.status)) {
          await enqueueNotifyWriteRetry(notifyQueue, req.url, req.headers, body);
        }
        return {
          status: resp.status,
          headersJson: JSON.stringify(resp.headers),
          body: resp.body,
        };
      } catch (err) {
        if (notifyQueue) {
          await enqueueNotifyWriteRetry(notifyQueue, req.url, req.headers, body);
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
