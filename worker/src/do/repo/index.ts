import { DurableObject } from "cloudflare:workers";
import { PortBridgeError, errJson, okJson } from "../../lib/errors.js";
import {
  doMigrateRepo,
  doRepoCleanupStagedIndex,
  doRepoPreflightPush,
  doRepoRpc,
  type RepoRpcOutcome,
} from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import {
  createSqlHost,
  isRpcErrorEnvelope,
  logUnexpectedRpcEnvelopeError,
  nowUnixMicros,
  nowUnixSecs,
  unwrapRpcEnvelope,
  type SqlHost,
} from "../sql-host.js";
import { runRepoAlarm, scheduleAlarmIfEarlier } from "./alarm.js";
import { stageGitSnapshot } from "./snapshot.js";
import { streamStagedIndexIntoStaging } from "./staged-index.js";

function extractStagedIndexKey(payloadJson: string, field: "pack" | "objects"): string | null {
  if (!payloadJson.includes('"staged"')) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadJson);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) {
    return null;
  }
  let container: unknown = (parsed as Record<string, unknown>)[field];
  if (field === "pack") {
    if (typeof container !== "object" || container === null) {
      return null;
    }
    container = (container as { index?: unknown }).index;
  }
  if (typeof container !== "object" || container === null) {
    return null;
  }
  const rec = container as { kind?: unknown; index_key?: unknown };
  return rec.kind === "staged" && typeof rec.index_key === "string" ? rec.index_key : null;
}

async function finalizeRepoRpcOutcome(
  storage: DurableObjectStorage,
  method: string,
  outcome: RepoRpcOutcome,
): Promise<string> {
  if (outcome.failedImportJson) {
    const failed = JSON.parse(outcome.failedImportJson) as {
      repo_did: string;
      source_url: string;
      message?: string | null;
    };
    console.error(
      JSON.stringify({
        event: "repo_import_failed",
        repo: failed.repo_did,
        source_url: failed.source_url,
        message: failed.message ?? null,
      }),
    );
  }
  if (outcome.clearAlarm) {
    await storage.deleteAlarm();
  } else if (outcome.nextAlarmAtSecs !== undefined) {
    await scheduleAlarmIfEarlier(storage, outcome.nextAlarmAtSecs);
  }
  logUnexpectedRpcEnvelopeError("RepoDO RPC", method, outcome.envelopeJson);
  return outcome.envelopeJson;
}

async function executeStagedRpc(
  storage: DurableObjectStorage,
  sqlHost: SqlHost,
  bucket: Pick<R2Bucket, "get">,
  method: "commitPush" | "applyCompaction",
  payloadJson: string,
  indexKey: string,
  onGitWrite?: () => void,
): Promise<string> {
  const stageId = crypto.randomUUID();
  try {
    await streamStagedIndexIntoStaging(sqlHost, bucket, indexKey, stageId);
    const outcome = doRepoRpc(
      sqlHost,
      method,
      payloadJson,
      nowUnixSecs(),
      nowUnixMicros(),
      stageId,
    );
    if (isRpcErrorEnvelope(outcome.envelopeJson)) {
      doRepoCleanupStagedIndex(sqlHost, stageId);
    } else {
      onGitWrite?.();
    }
    return await finalizeRepoRpcOutcome(storage, method, outcome);
  } catch (err) {
    doRepoCleanupStagedIndex(sqlHost, stageId);
    const envelope = errJson(err);
    logUnexpectedRpcEnvelopeError("RepoDO RPC", method, envelope);
    return envelope;
  }
}

/**
 * Executes `commitPush` against a custom R2 bucket handle (used by `RepoDO.rpc`
 * and concurrent R2 race tests).
 */
export async function commitPushWithBucket(
  storage: DurableObjectStorage,
  bucket: Pick<R2Bucket, "get">,
  payloadJson: string,
  sqlHost: SqlHost = createSqlHost(storage),
  onGitWrite?: () => void,
): Promise<string> {
  const indexKey = extractStagedIndexKey(payloadJson, "pack");
  if (indexKey !== null) {
    const preflightEnv = doRepoPreflightPush(sqlHost, payloadJson);
    if (isRpcErrorEnvelope(preflightEnv)) {
      logUnexpectedRpcEnvelopeError("RepoDO RPC", "commitPush", preflightEnv);
      return preflightEnv;
    }
    return executeStagedRpc(
      storage,
      sqlHost,
      bucket,
      "commitPush",
      payloadJson,
      indexKey,
      onGitWrite,
    );
  }

  const outcome = doRepoRpc(
    sqlHost,
    "commitPush",
    payloadJson,
    nowUnixSecs(),
    nowUnixMicros(),
    null,
  );
  if (!isRpcErrorEnvelope(outcome.envelopeJson)) {
    onGitWrite?.();
  }
  return finalizeRepoRpcOutcome(storage, "commitPush", outcome);
}

/**
 * Per-repository SQLite Durable Object (`env.REPO_DO.getByName(repoDid)`).
 *
 * Delegates schema migrations and all transactional SQLite operations to
 * `prusik-sqlite` inside `prusik-wasm` over the synchronous `SqlHost` bridge,
 * handling only streaming R2 staging/snapshot I/O and Durable Object alarms in TS.
 */
export class RepoDO extends DurableObject<Env> {
  private readonly sqlHost: SqlHost;
  private gitWriteGen = 0;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sqlHost = createSqlHost(this.ctx.storage);
    void ctx.blockConcurrencyWhile(async () => {
      doMigrateRepo(this.sqlHost, nowUnixSecs());
    });
  }

  private bumpGitWriteGen = (): void => {
    this.gitWriteGen += 1;
  };

  /**
   * Unified JSON RPC dispatcher called by `HostBridge.repoRpc`.
   * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
   */
  async rpc(method: string, payloadJson: string): Promise<string> {
    if (method === "stageGitSnapshot") {
      try {
        const req = JSON.parse(payloadJson || "{}") as {
          snapshot_key?: unknown;
          include_commits?: unknown;
        };
        if (typeof req.snapshot_key !== "string" || req.snapshot_key.length === 0) {
          throw PortBridgeError.invalidInput("snapshot_key must be a non-empty string");
        }
        if (req.include_commits !== undefined && typeof req.include_commits !== "boolean") {
          throw PortBridgeError.invalidInput("include_commits must be a boolean");
        }
        await stageGitSnapshot(
          this.sqlHost,
          this.env.OBJECTS,
          req.snapshot_key,
          req.include_commits ?? true,
          () => this.gitWriteGen,
        );
        return okJson(null);
      } catch (err) {
        const envelope = errJson(
          err instanceof SyntaxError
            ? PortBridgeError.invalidInput(`invalid stageGitSnapshot payload: ${err.message}`)
            : err,
        );
        logUnexpectedRpcEnvelopeError("RepoDO RPC", method, envelope);
        return envelope;
      }
    }

    if (method === "commitPush") {
      return commitPushWithBucket(
        this.ctx.storage,
        this.env.OBJECTS,
        payloadJson,
        this.sqlHost,
        this.bumpGitWriteGen,
      );
    }

    if (method === "applyCompaction") {
      const indexKey = extractStagedIndexKey(payloadJson, "objects");
      if (indexKey !== null) {
        const metaEnv = doRepoRpc(
          this.sqlHost,
          "getRepo",
          "{}",
          nowUnixSecs(),
          nowUnixMicros(),
          null,
        ).envelopeJson;
        if (isRpcErrorEnvelope(metaEnv)) {
          logUnexpectedRpcEnvelopeError("RepoDO RPC", method, metaEnv);
          return metaEnv;
        }
        const meta = unwrapRpcEnvelope<HostedRepoDto | null>(metaEnv);
        if (!meta) {
          return errJson(PortBridgeError.notFound("repository not found"));
        }
        return executeStagedRpc(
          this.ctx.storage,
          this.sqlHost,
          this.env.OBJECTS,
          "applyCompaction",
          payloadJson,
          indexKey,
          this.bumpGitWriteGen,
        );
      }
    }

    const outcome = doRepoRpc(
      this.sqlHost,
      method,
      payloadJson,
      nowUnixSecs(),
      nowUnixMicros(),
      null,
    );
    if (
      (method === "applyCompaction" || method === "deleteRepo") &&
      !isRpcErrorEnvelope(outcome.envelopeJson)
    ) {
      this.bumpGitWriteGen();
    }
    return finalizeRepoRpcOutcome(this.ctx.storage, method, outcome);
  }

  override async alarm(): Promise<void> {
    await runRepoAlarm(
      this.ctx.storage,
      this.env,
      (method, payloadJson) => this.rpc(method, payloadJson),
      this.sqlHost,
    );
  }
}
