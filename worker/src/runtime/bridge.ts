import {
  extractR2S3Credentials,
  isComputeOffloadEnabled,
  isLoopbackFetchAllowed,
} from "../config.js";
import { guardedHttpFetch } from "../lib/ssrf.js";
import { handleComputeRpc } from "./offload.js";
import { enqueueNotifyRetry, type NotifyQueueMessage } from "./queue.js";
import { createR2Bridge } from "./r2.js";
import type { HostBridge } from "./wasm.js";

interface RawHttpFetchRequest {
  method: string;
  url: string;
  headers: [string, string][];
  max_response_bytes?: number | null;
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
  const allowLoopback = isLoopbackFetchAllowed(env);

  const bridge: HostBridge = {
    ...createR2Bridge(env.OBJECTS, extractR2S3Credentials(env)),

    repoRpc: (repoDid, method, payloadJson) =>
      opts.localRepo && opts.localRepo.repoDid === repoDid
        ? opts.localRepo.rpc(method, payloadJson)
        : env.REPO_DO.getByName(repoDid).rpc(method, payloadJson),
    registryRpc: (method, payloadJson) =>
      env.REGISTRY_DO.getByName("global").registryRpc(method, payloadJson),
    firehoseRpc: (method, payloadJson) =>
      env.FIREHOSE_DO.getByName("global").firehoseRpc(method, payloadJson),

    async httpFetch(reqJson, body) {
      const req = JSON.parse(reqJson) as RawHttpFetchRequest;
      const resp = await guardedHttpFetch(
        {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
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

  if (isComputeOffloadEnabled(env)) {
    bridge.computeRpc = (endpointPath, shardKey, payloadJson) =>
      handleComputeRpc(env, endpointPath, shardKey, payloadJson);
  }

  if (env.NOTIFY_QUEUE !== undefined) {
    const notifyQueue = env.NOTIFY_QUEUE;
    bridge.enqueueNotifyRetry = (jobJson) =>
      enqueueNotifyRetry(notifyQueue, JSON.parse(jobJson) as NotifyQueueMessage);
  }

  return bridge;
}
