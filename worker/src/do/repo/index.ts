import { DurableObject } from "cloudflare:workers";
import { PortBridgeError, errJson, okJson } from "../../lib/errors.js";
import {
  doMigrateRepo,
  doRepoClearStaged,
  doRepoPreflightPush,
  doRepoRpc,
  type RepoRpcOutcome,
} from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import {
  createSqlHost,
  logUnexpectedRpcEnvelopeError,
  nowUnixMicros,
  nowUnixSecs,
  unwrapRpcEnvelope,
  type SqlHost,
} from "../sql-host.js";
import {
  clearRepoAlarms,
  runRepoAlarm,
  scheduleNextAlarm,
  scheduleUnreferencedLfsGc,
  scheduleUnverifiedLfsSweep,
} from "./alarm.js";
import { stageGitSnapshot } from "./snapshot.js";
import { streamStagedIndexIntoStaging } from "./staged-index.js";

function parseJsonOrNull(raw: string): unknown {
  if (raw.length === 0) {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function extractStagedIndexKey(payloadJson: string, field: "pack" | "objects"): string | null {
  if (!payloadJson.includes('"staged"')) {
    return null;
  }
  const parsed = parseJsonOrNull(payloadJson);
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
  sqlHost: SqlHost,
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
  if (outcome.clearAlarms) {
    await clearRepoAlarms(storage);
  }
  if (outcome.scheduleUnreferencedLfsDelaySecs !== undefined) {
    await scheduleUnreferencedLfsGc(storage, outcome.scheduleUnreferencedLfsDelaySecs);
  }
  if (outcome.scheduleUnverifiedLfs) {
    await scheduleUnverifiedLfsSweep(storage);
  }
  if (outcome.scheduleNextAlarm) {
    await scheduleNextAlarm(storage, sqlHost);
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
  replace: boolean,
  onGitWrite?: () => void,
): Promise<string> {
  const stageId = crypto.randomUUID();
  try {
    await streamStagedIndexIntoStaging(storage, bucket, indexKey, stageId, replace);
    const outcome = doRepoRpc(
      sqlHost,
      method,
      payloadJson,
      nowUnixSecs(),
      nowUnixMicros(),
      stageId,
    );
    if (outcome.envelopeJson.startsWith('{"err":')) {
      doRepoClearStaged(sqlHost, stageId);
    } else {
      onGitWrite?.();
    }
    return await finalizeRepoRpcOutcome(storage, sqlHost, method, outcome);
  } catch (err) {
    doRepoClearStaged(sqlHost, stageId);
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
    if (preflightEnv.startsWith('{"err":')) {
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
      false,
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
  if (!outcome.envelopeJson.startsWith('{"err":')) {
    onGitWrite?.();
  }
  return finalizeRepoRpcOutcome(storage, sqlHost, "commitPush", outcome);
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
        let parsed: unknown;
        try {
          parsed = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
        } catch (err) {
          throw PortBridgeError.invalidInput(
            `invalid stageGitSnapshot payload: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const record =
          typeof parsed === "object" && parsed !== null
            ? (parsed as { snapshot_key?: unknown; include_commits?: unknown })
            : {};
        const snapshotKey = record.snapshot_key;
        let includeCommits = true;
        if (record.include_commits !== undefined) {
          if (typeof record.include_commits !== "boolean") {
            throw PortBridgeError.invalidInput("include_commits must be a boolean");
          }
          includeCommits = record.include_commits;
        }
        await stageGitSnapshot(
          this.ctx.storage,
          this.sqlHost,
          this.env.OBJECTS,
          snapshotKey as string,
          includeCommits,
          () => this.gitWriteGen,
        );
        return okJson(null);
      } catch (err) {
        const envelope = errJson(err);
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
        if (metaEnv.startsWith('{"err":')) {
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
          true,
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
      !outcome.envelopeJson.startsWith('{"err":')
    ) {
      this.bumpGitWriteGen();
    }
    return finalizeRepoRpcOutcome(this.ctx.storage, this.sqlHost, method, outcome);
  }

  override async alarm(): Promise<void> {
    const meta = unwrapRpcEnvelope<HostedRepoDto | null>(
      doRepoRpc(this.sqlHost, "getRepo", "{}", nowUnixSecs(), nowUnixMicros(), null).envelopeJson,
    );
    if (!meta) {
      return;
    }
    await runRepoAlarm(
      this.ctx.storage,
      this.env,
      meta,
      (method, payloadJson) => this.rpc(method, payloadJson),
      this.sqlHost,
    );
  }
}
