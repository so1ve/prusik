import { DurableObject } from "cloudflare:workers";
import { PortBridgeError, errJson, okJson } from "../../lib/errors.js";
import {
  doMigrateRepo,
  doRepoCleanupStagedIndex,
  doRepoPrepareStagedRpc,
  doRepoRpc,
  type RepoRpcOutcome,
  type SqlHost,
} from "../../runtime/wasm.js";
import {
  createSqlHost,
  logUnexpectedRpcError,
  nowUnixMicros,
  nowUnixSecs,
} from "../sql-host.js";
import { runRepoAlarm, scheduleAlarmIfEarlier } from "./alarm.js";
import { stageGitSnapshot } from "./snapshot.js";
import { streamStagedIndexIntoStaging } from "./staged-index.js";

function logUnexpectedCaughtError(method: string, err: unknown): void {
  if (
    err instanceof PortBridgeError &&
    (err.code === "not_found" || err.code === "cas_conflict" || err.code === "invalid_input")
  ) {
    return;
  }
  logUnexpectedRpcError("RepoDO RPC", method, err instanceof Error ? err.message : String(err));
}

async function finalizeRepoRpcOutcome(
  storage: DurableObjectStorage,
  method: string,
  outcome: RepoRpcOutcome,
  onGitWrite?: () => void,
): Promise<string> {
  if (outcome.mutatedGit) {
    onGitWrite?.();
  }
  if (outcome.failedImport) {
    console.error(
      JSON.stringify({
        event: "repo_import_failed",
        repo: outcome.failedImport.repoDid,
        source_url: outcome.failedImport.sourceUrl,
        message: outcome.failedImport.message ?? null,
      }),
    );
  }
  if (outcome.clearAlarm) {
    await storage.deleteAlarm();
  } else if (outcome.nextAlarmAtSecs !== undefined) {
    await scheduleAlarmIfEarlier(storage, outcome.nextAlarmAtSecs);
  }
  logUnexpectedRpcError("RepoDO RPC", method, outcome.unexpectedError);
  return outcome.envelopeJson;
}

async function executeRepoRpc(
  storage: DurableObjectStorage,
  sqlHost: SqlHost,
  bucket: R2Bucket,
  method: string,
  payloadJson: string,
  readGitWriteGen: () => number,
  onGitWrite: () => void,
): Promise<string> {
  const plan = doRepoPrepareStagedRpc(sqlHost, method, payloadJson);
  if (plan.kind === "error") {
    logUnexpectedRpcError("RepoDO RPC", method, plan.unexpectedError);
    return plan.envelopeJson;
  }

  if (plan.kind === "snapshot") {
    try {
      await stageGitSnapshot(
        sqlHost,
        bucket,
        plan.snapshotKey,
        plan.includeCommits,
        readGitWriteGen,
      );
      return okJson(null);
    } catch (err) {
      logUnexpectedCaughtError(method, err);
      return errJson(err);
    }
  }

  if (plan.kind === "staged") {
    const stageId = crypto.randomUUID();
    try {
      await streamStagedIndexIntoStaging(sqlHost, bucket, plan.indexKey, stageId);
      const outcome = doRepoRpc(
        sqlHost,
        method,
        payloadJson,
        nowUnixSecs(),
        nowUnixMicros(),
        stageId,
      );
      return await finalizeRepoRpcOutcome(storage, method, outcome, onGitWrite);
    } catch (err) {
      try {
        doRepoCleanupStagedIndex(sqlHost, stageId);
      } catch {
        // Preserve the original staging error.
      }
      logUnexpectedCaughtError(method, err);
      return errJson(err);
    }
  }

  const outcome = doRepoRpc(sqlHost, method, payloadJson, nowUnixSecs(), nowUnixMicros(), null);
  return finalizeRepoRpcOutcome(storage, method, outcome, onGitWrite);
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

  private readGitWriteGen = (): number => this.gitWriteGen;

  private bumpGitWriteGen = (): void => {
    this.gitWriteGen += 1;
  };

  /**
   * Unified JSON RPC dispatcher called by `HostBridge.repoRpc`.
   * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
   */
  async rpc(method: string, payloadJson: string): Promise<string> {
    return executeRepoRpc(
      this.ctx.storage,
      this.sqlHost,
      this.env.OBJECTS,
      method,
      payloadJson,
      this.readGitWriteGen,
      this.bumpGitWriteGen,
    );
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
