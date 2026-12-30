import {
  extractR2S3Credentials,
  isComputeOffloadEnabled,
  isLoopbackFetchAllowed,
} from "../config.js";
import { guardedHttpFetch } from "../lib/ssrf.js";
import { handleComputeRpc } from "./offload.js";
import { enqueueSpaceNotifyRetry, type NotifyRetryJobDto } from "./queue.js";
import {
  R2ObjectStoreBridge,
  type PresignRequestDto,
  type PutOptionsDto,
} from "./r2.js";

interface RawHttpFetchRequest {
  method: string;
  url: string;
  headers: [string, string][];
  has_body: boolean;
  max_response_bytes?: number | null;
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
  enqueueNotifyRetry?(jobJson: string): Promise<void>;
  httpFetch(
    reqJson: string,
    body: Uint8Array,
  ): Promise<{ status: number; headersJson: string; body: Uint8Array }>;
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

function parseJson<T>(raw: string): T {
  return JSON.parse(raw) as T;
}

async function withJsonArg<In, Out>(raw: string, fn: (input: In) => Promise<Out>): Promise<Out> {
  return fn(parseJson<In>(raw));
}

async function stringifyJson<T>(promise: Promise<T>): Promise<string> {
  return JSON.stringify(await promise);
}

async function stringifyNullableJson<T>(promise: Promise<T | null>): Promise<string | null> {
  const value = await promise;
  return value !== null ? JSON.stringify(value) : null;
}

export function createHostBridge(env: Env, opts: HostBridgeOptions = {}): HostBridge {
  const r2 = new R2ObjectStoreBridge(env.OBJECTS, extractR2S3Credentials(env));
  const allowLoopback = isLoopbackFetchAllowed(env);
  const offloadEnabled = isComputeOffloadEnabled(env);

  const bridge: HostBridge = {
    r2Head: (key) => stringifyNullableJson(r2.head(key)),
    r2Get: (key) => r2.get(key),
    r2GetRange: (key, start, end) => r2.getRange(key, start, end),
    r2Put: (key, body, optsJson) =>
      withJsonArg(optsJson, (putOpts: PutOptionsDto) => r2.put(key, body, putOpts)),
    r2DeleteBatch: (keysJson) => withJsonArg(keysJson, (keys: string[]) => r2.deleteBatch(keys)),
    r2List: (prefix, cursor, limit) => stringifyJson(r2.list(prefix, cursor, limit)),
    r2Presign: (reqJson) =>
      stringifyNullableJson(withJsonArg(reqJson, (req: PresignRequestDto) => r2.presign(req))),

    repoRpc: (repoDid, method, payloadJson) =>
      opts.localRepo && opts.localRepo.repoDid === repoDid
        ? opts.localRepo.rpc(method, payloadJson)
        : env.REPO_DO.getByName(repoDid).rpc(method, payloadJson),
    registryRpc: (method, payloadJson) =>
      env.REGISTRY_DO.getByName("global").registryRpc(method, payloadJson),
    firehoseRpc: (method, payloadJson) =>
      env.FIREHOSE_DO.getByName("global").firehoseRpc(method, payloadJson),

    async httpFetch(reqJson, body) {
      const req = parseJson<RawHttpFetchRequest>(reqJson);
      const resp = await guardedHttpFetch(
        {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: req.has_body ? body : undefined,
        },
        {
          allowLoopback,
          maxResponseBytes: req.max_response_bytes ?? undefined,
        },
      );
      return {
        status: resp.status,
        headersJson: JSON.stringify(resp.headers),
        body: resp.body,
      };
    },
  };

  if (offloadEnabled) {
    bridge.computeRpc = (method, payloadJson) => handleComputeRpc(env, method, payloadJson);
  }

  if (env.NOTIFY_QUEUE !== undefined) {
    const notifyQueue = env.NOTIFY_QUEUE;
    bridge.enqueueNotifyRetry = (jobJson) =>
      withJsonArg(jobJson, (job: NotifyRetryJobDto) => enqueueSpaceNotifyRetry(notifyQueue, job));
  }

  return bridge;
}
