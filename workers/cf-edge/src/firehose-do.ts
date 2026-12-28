import { DurableObject } from "cloudflare:workers";
import { base64ToBytes, bytesToBase64, fromSqlBlob, toSqlBlob } from "./encoding.js";
import { PortBridgeError, errorToPortDto } from "./errors.js";
import type {
  BlockRecordDto,
  ContributionPolicyStr,
  FirehoseFrameDto,
  HostedRepoDto,
  InviteCodeRecordDto,
  KeyReservationDto,
  MemberRecordDto,
  NotifyRegistrationDto,
  ObjectFormatStr,
  RepoListPageDto,
  RepoPatchDto,
  RpcEnvelope,
  VisibilityStr,
} from "./types.js";
import {
  wasmMakeErrorFrame,
  wasmMakeInfoFrame,
  wasmParseFirehoseCursor,
  wasmStampFirehoseFrame,
} from "./wasm-runtime.js";

const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS repos (
    did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL CHECK (object_format IN ('sha1', 'sha256')),
    visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    contribution_policy TEXT NOT NULL DEFAULT 'anyone' CHECK (contribution_policy IN ('anyone', 'collaborators', 'members')),
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE(owner, rkey)
  )`,
  `CREATE INDEX IF NOT EXISTS repos_owner_name ON repos (owner, name)`,
  `CREATE TABLE IF NOT EXISTS deleted_repos (
    did TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS knot_jti (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
  )`,
  `CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    max_uses INTEGER NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS members (
    did TEXT PRIMARY KEY,
    invited_by TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS blocked_accounts (
    did TEXT PRIMARY KEY,
    reason TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS key_reservations (
    repo_did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    signing_key_multibase TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS notify_targets (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token_hash TEXT,
    registered_at INTEGER NOT NULL,
    PRIMARY KEY (service, endpoint)
  )`,
  `CREATE TABLE IF NOT EXISTS repo_storage_usage (
    repo_did TEXT PRIMARY KEY,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS firehose_frames (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_did TEXT NOT NULL,
    rev TEXT NOT NULL,
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(repo_did, rev)
  )`,
  `CREATE INDEX IF NOT EXISTS firehose_created_at ON firehose_frames (created_at)`,
  `CREATE TABLE IF NOT EXISTS firehose_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    latest_seq INTEGER NOT NULL
  )`,
];

const DEFAULT_RETENTION_SECS = 72 * 60 * 60;
const WS_REPLAY_BATCH_SIZE = 1000;
const WS_CLOSE_POLICY_VIOLATION = 1008;

interface WsAttachment {
  lastSeq: number;
}

type RepoRow = {
  did: string;
  owner: string;
  rkey: string;
  name: string;
  object_format: string;
  visibility: string;
  contribution_policy: string;
  default_branch: string;
  description: string | null;
  created_at: number;
};

function parseRepoRow(row: RepoRow): HostedRepoDto {
  return {
    did: row.did,
    owner: row.owner,
    rkey: row.rkey,
    name: row.name,
    object_format: row.object_format as ObjectFormatStr,
    visibility: row.visibility as VisibilityStr,
    contribution_policy: row.contribution_policy as ContributionPolicyStr,
    default_branch: row.default_branch,
    description: row.description,
    created_at_secs: row.created_at,
  };
}

function nowUnixSecs(): number {
  return Math.floor(Date.now() / 1000);
}

function nowUnixMicros(): number {
  return Date.now() * 1000;
}

function okJson<T>(value: T): string {
  const envelope: RpcEnvelope<T> = { ok: value };
  return JSON.stringify(envelope);
}

function errJson(err: unknown): string {
  const envelope: RpcEnvelope<never> = { err: errorToPortDto(err) };
  return JSON.stringify(envelope);
}

/**
 * Global Registry & Public Firehose SQLite Durable Object
 * (`env.FIREHOSE_DO.getByName("global")`).
 *
 * Uses the Cloudflare WebSocket Hibernation API (`acceptWebSocket`,
 * `serializeAttachment`, `setWebSocketAutoResponse`) to hold idle firehose
 * subscribers at zero compute cost while guaranteeing strictly monotonic `seq`
 * across replayed and live frames.
 */
export class FirehoseDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    void ctx.blockConcurrencyWhile(async () => {
      for (const stmt of SCHEMA_STATEMENTS) {
        this.ctx.storage.sql.exec(stmt);
      }
    });
  }

  private getRepoSync(did: string): HostedRepoDto | null {
    const rows = this.ctx.storage.sql
      .exec<RepoRow>(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE did = ?",
        did,
      )
      .toArray();
    return rows[0] ? parseRepoRow(rows[0]) : null;
  }

  private latestSeqSync(): number {
    const metaRow = this.ctx.storage.sql
      .exec<{ latest_seq: number }>("SELECT latest_seq FROM firehose_meta WHERE id = 1")
      .toArray()[0];
    const framesRow = this.ctx.storage.sql
      .exec<{ max_seq: number }>("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM firehose_frames")
      .toArray()[0];
    return Math.max(metaRow?.latest_seq ?? 0, framesRow?.max_seq ?? 0);
  }

  private oldestSeqSync(): number | null {
    const row = this.ctx.storage.sql
      .exec<{ min_seq: number | null }>("SELECT MIN(seq) AS min_seq FROM firehose_frames")
      .toArray()[0];
    return row?.min_seq ?? null;
  }

  private replayRawSync(
    afterSeq: number,
    limit: number,
  ): { seq: number; repo_did: string; rev: string; bytes: Uint8Array }[] {
    const rows = this.ctx.storage.sql
      .exec<{ seq: number; repo_did: string; rev: string; bytes: ArrayBuffer }>(
        "SELECT seq, repo_did, rev, bytes FROM firehose_frames WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        afterSeq,
        Math.max(0, Math.floor(limit)),
      )
      .toArray();
    return rows.map((r) => ({
      seq: r.seq,
      repo_did: r.repo_did,
      rev: r.rev,
      bytes: fromSqlBlob(r.bytes),
    }));
  }

  // -------------------------------------------------------------------------
  // RegistryStore RPC dispatcher
  // -------------------------------------------------------------------------

  async registryRpc(method: string, payloadJson: string): Promise<string> {
    try {
      const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
      switch (method) {
        case "getRepo":
          return okJson(this.getRepoSync((payload as { did: string }).did));
        case "getRepoByName": {
          const p = payload as { owner: string; name_or_rkey: string };
          return okJson(this.handleGetRepoByName(p.owner, p.name_or_rkey));
        }
        case "listRepos": {
          const p = payload as { cursor: string | null; limit: number };
          return okJson(this.handleListRepos(p.cursor ?? null, p.limit));
        }
        case "registerRepo":
          this.handleRegisterRepo(payload as HostedRepoDto);
          return okJson(null);
        case "updateRepo": {
          const p = payload as { did: string; patch: RepoPatchDto };
          return okJson(this.handleUpdateRepo(p.did, p.patch));
        }
        case "deleteRepo":
          this.handleDeleteRepo((payload as { did: string }).did);
          return okJson(null);
        case "isDeleted":
          return okJson(this.handleIsDeleted((payload as { did: string }).did));
        case "admitKnotJti": {
          const p = payload as { issuer: string; jti: string; expires_micros: number };
          return okJson(this.handleAdmitKnotJti(p.issuer, p.jti, p.expires_micros));
        }
        case "createInviteCode":
          this.handleCreateInviteCode(payload as InviteCodeRecordDto);
          return okJson(null);
        case "redeemInviteCode": {
          const p = payload as { code: string; redeemed_by: string; now: number };
          return okJson(this.handleRedeemInviteCode(p.code, p.redeemed_by, p.now));
        }
        case "listInviteCodes":
          return okJson(this.handleListInviteCodes());
        case "addMember":
          this.handleAddMember(payload as MemberRecordDto);
          return okJson(null);
        case "removeMember":
          this.handleRemoveMember((payload as { did: string }).did);
          return okJson(null);
        case "isMember":
          return okJson(this.handleIsMember((payload as { did: string }).did));
        case "listMembers":
          return okJson(this.handleListMembers());
        case "blockAccount":
          this.handleBlockAccount(payload as BlockRecordDto);
          return okJson(null);
        case "unblockAccount":
          this.handleUnblockAccount((payload as { did: string }).did);
          return okJson(null);
        case "isBlocked":
          return okJson(this.handleIsBlocked((payload as { did: string }).did));
        case "listBlocked":
          return okJson(this.handleListBlocked());
        case "putReservation":
          this.handlePutReservation(payload as KeyReservationDto);
          return okJson(null);
        case "takeReservation": {
          const p = payload as { repo_did: string; owner: string; now: number };
          return okJson(this.handleTakeReservation(p.repo_did, p.owner, p.now));
        }
        case "getReservation": {
          const p = payload as { repo_did: string; now: number };
          return okJson(this.handleGetReservation(p.repo_did, p.now));
        }
        case "registerNotify":
          return okJson(this.handleRegisterNotify(payload as NotifyRegistrationDto));
        case "listNotifyTargets": {
          const p = payload as { service: string | null };
          return okJson(this.handleListNotifyTargets(p.service ?? null));
        }
        case "ownerStorageBytes":
          return okJson(this.handleOwnerStorageBytes((payload as { owner: string }).owner));
        case "updateRepoStorageBytes": {
          const p = payload as { repo: string; total_bytes: number };
          this.handleUpdateRepoStorageBytes(p.repo, p.total_bytes);
          return okJson(null);
        }
        default:
          return errJson(
            PortBridgeError.unsupported(`unknown FirehoseDO registryRpc method: ${method}`),
          );
      }
    } catch (err) {
      return errJson(err);
    }
  }

  // -------------------------------------------------------------------------
  // FirehoseHub RPC dispatcher
  // -------------------------------------------------------------------------

  async firehoseRpc(method: string, payloadJson: string): Promise<string> {
    try {
      const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
      switch (method) {
        case "deliverPublicFrame": {
          const p = payload as { repo_did: string; rev: string; frame_b64: string };
          return okJson(
            this.handleDeliverPublicFrame(p.repo_did, p.rev, base64ToBytes(p.frame_b64)),
          );
        }
        case "latestSeq":
          return okJson(this.latestSeqSync());
        case "oldestSeq":
          return okJson(this.oldestSeqSync());
        case "replayFrames": {
          const p = payload as { after_seq: number; limit: number };
          const frames: FirehoseFrameDto[] = this.replayRawSync(p.after_seq, p.limit).map((f) => ({
            seq: f.seq,
            repo_did: f.repo_did,
            rev: f.rev,
            bytes_b64: bytesToBase64(f.bytes),
          }));
          return okJson(frames);
        }
        default:
          return errJson(
            PortBridgeError.unsupported(`unknown FirehoseDO firehoseRpc method: ${method}`),
          );
      }
    } catch (err) {
      return errJson(err);
    }
  }

  private handleGetRepoByName(owner: string, nameOrRkey: string): HostedRepoDto | null {
    const rows = this.ctx.storage.sql
      .exec<RepoRow>(
        `SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at
         FROM repos
         WHERE owner = ? AND (rkey = ? OR lower(rkey) = lower(?) OR name = ?)
         ORDER BY CASE WHEN rkey = ? THEN 0 WHEN lower(rkey) = lower(?) THEN 1 ELSE 2 END
         LIMIT 1`,
        owner,
        nameOrRkey,
        nameOrRkey,
        nameOrRkey,
        nameOrRkey,
        nameOrRkey,
      )
      .toArray();
    return rows[0] ? parseRepoRow(rows[0]) : null;
  }

  private handleListRepos(cursor: string | null, limit: number): RepoListPageDto {
    const limitN = Math.max(1, Math.floor(limit));
    const rows = this.ctx.storage.sql
      .exec<RepoRow>(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE (? IS NULL OR did > ?) ORDER BY did ASC LIMIT ?",
        cursor,
        cursor,
        limitN + 1,
      )
      .toArray();
    const repos = rows.map(parseRepoRow);
    const hasMore = repos.length > limitN;
    if (hasMore) {
      repos.length = limitN;
    }
    return {
      repos,
      next_cursor: hasMore ? (repos[repos.length - 1]?.did ?? null) : null,
    };
  }

  private handleRegisterRepo(repo: HostedRepoDto): void {
    this.ctx.storage.transactionSync(() => {
      const deleted = this.ctx.storage.sql
        .exec<{ one: number }>("SELECT 1 AS one FROM deleted_repos WHERE did = ?", repo.did)
        .toArray();
      if (deleted.length > 0) {
        throw PortBridgeError.alreadyExists(
          `repository DID ${repo.did} was deleted and cannot be reused`,
        );
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        repo.did,
        repo.owner,
        repo.rkey,
        repo.name,
        repo.object_format,
        repo.visibility,
        repo.contribution_policy,
        repo.default_branch,
        repo.description,
        repo.created_at_secs,
      );
    });
  }

  private handleUpdateRepo(did: string, patch: RepoPatchDto): HostedRepoDto {
    const hasDescription = Object.prototype.hasOwnProperty.call(patch, "description");
    return this.ctx.storage.transactionSync(() => {
      const current = this.getRepoSync(did);
      if (!current) {
        throw PortBridgeError.notFound(did);
      }
      const next: HostedRepoDto = {
        ...current,
        name: patch.name ?? current.name,
        rkey: patch.rkey ?? current.rkey,
        default_branch: patch.default_branch ?? current.default_branch,
        visibility: patch.visibility ?? current.visibility,
        contribution_policy: patch.contribution_policy ?? current.contribution_policy,
        description: hasDescription ? (patch.description ?? null) : current.description,
      };
      this.ctx.storage.sql.exec(
        "UPDATE repos SET name = ?, rkey = ?, default_branch = ?, visibility = ?, contribution_policy = ?, description = ? WHERE did = ?",
        next.name,
        next.rkey,
        next.default_branch,
        next.visibility,
        next.contribution_policy,
        next.description,
        did,
      );
      return next;
    });
  }

  private handleDeleteRepo(did: string): void {
    this.ctx.storage.transactionSync(() => {
      const cursor = this.ctx.storage.sql.exec("DELETE FROM repos WHERE did = ?", did);
      if (cursor.rowsWritten > 0) {
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?, ?)",
          did,
          nowUnixSecs(),
        );
      }
      this.ctx.storage.sql.exec("DELETE FROM repo_storage_usage WHERE repo_did = ?", did);
    });
  }

  private handleIsDeleted(did: string): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ one: number }>("SELECT 1 AS one FROM deleted_repos WHERE did = ?", did)
      .toArray();
    return rows.length > 0;
  }

  private handleAdmitKnotJti(issuer: string, jti: string, expiresMicros: number): boolean {
    return this.ctx.storage.transactionSync(() => {
      const now = nowUnixMicros();
      this.ctx.storage.sql.exec("DELETE FROM knot_jti WHERE expires_micros <= ?", now);
      const existing = this.ctx.storage.sql
        .exec<{ one: number }>(
          "SELECT 1 AS one FROM knot_jti WHERE issuer = ? AND jti = ?",
          issuer,
          jti,
        )
        .toArray();
      if (existing.length > 0) {
        return false;
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO knot_jti (issuer, jti, expires_micros) VALUES (?, ?, ?)",
        issuer,
        jti,
        expiresMicros,
      );
      return true;
    });
  }

  // -------------------------------------------------------------------------
  // Milestone 3 RegistryStore RPC methods
  // -------------------------------------------------------------------------

  private handleCreateInviteCode(record: InviteCodeRecordDto): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO invite_codes (code, created_by, created_at, expires_at, max_uses, uses, revoked) VALUES (?, ?, ?, ?, ?, ?, ?)",
      record.code,
      record.created_by,
      record.created_at,
      record.expires_at ?? null,
      Math.max(0, Math.floor(record.max_uses)),
      Math.max(0, Math.floor(record.uses)),
      record.revoked ? 1 : 0,
    );
  }

  private handleRedeemInviteCode(
    code: string,
    redeemedBy: string,
    nowSecs: number,
  ): InviteCodeRecordDto {
    return this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql
        .exec<{
          code: string;
          created_by: string;
          created_at: number;
          expires_at: number | null;
          max_uses: number;
          uses: number;
          revoked: number;
        }>(
          "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked FROM invite_codes WHERE code = ?",
          code,
        )
        .toArray()[0];

      if (!row) {
        throw PortBridgeError.notFound("invite code not found");
      }

      const maxUses = Math.max(0, row.max_uses);
      const uses = Math.max(0, row.uses);
      const revoked = row.revoked !== 0;
      const expired = row.expires_at !== null && row.expires_at <= nowSecs;
      if (revoked || expired || uses >= maxUses) {
        throw PortBridgeError.notFound("invite code expired, revoked, or exhausted");
      }

      const newUses = uses + 1;
      this.ctx.storage.sql.exec(
        "UPDATE invite_codes SET uses = ? WHERE code = ?",
        newUses,
        row.code,
      );
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
        redeemedBy,
        row.created_by,
        nowSecs,
      );

      return {
        code: row.code,
        created_by: row.created_by,
        created_at: row.created_at,
        expires_at: row.expires_at,
        max_uses: maxUses,
        uses: newUses,
        revoked,
      };
    });
  }

  private handleListInviteCodes(): InviteCodeRecordDto[] {
    const rows = this.ctx.storage.sql
      .exec<{
        code: string;
        created_by: string;
        created_at: number;
        expires_at: number | null;
        max_uses: number;
        uses: number;
        revoked: number;
      }>(
        "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked FROM invite_codes ORDER BY created_at DESC, code ASC",
      )
      .toArray();
    return rows.map((r) => ({
      code: r.code,
      created_by: r.created_by,
      created_at: r.created_at,
      expires_at: r.expires_at,
      max_uses: Math.max(0, r.max_uses),
      uses: Math.max(0, r.uses),
      revoked: r.revoked !== 0,
    }));
  }

  private handleAddMember(member: MemberRecordDto): void {
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
      member.did,
      member.invited_by ?? null,
      member.created_at,
    );
  }

  private handleRemoveMember(did: string): void {
    this.ctx.storage.sql.exec("DELETE FROM members WHERE did = ?", did);
  }

  private handleIsMember(did: string): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ one: number }>("SELECT 1 AS one FROM members WHERE did = ?", did)
      .toArray();
    return rows.length > 0;
  }

  private handleListMembers(): MemberRecordDto[] {
    const rows = this.ctx.storage.sql
      .exec<{ did: string; invited_by: string | null; created_at: number }>(
        "SELECT did, invited_by, created_at FROM members ORDER BY created_at ASC, did ASC",
      )
      .toArray();
    return rows.map((r) => ({
      did: r.did,
      invited_by: r.invited_by,
      created_at: r.created_at,
    }));
  }

  private handleBlockAccount(record: BlockRecordDto): void {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO blocked_accounts (did, reason, created_at) VALUES (?, ?, ?)",
      record.did,
      record.reason ?? null,
      record.created_at,
    );
  }

  private handleUnblockAccount(did: string): void {
    this.ctx.storage.sql.exec("DELETE FROM blocked_accounts WHERE did = ?", did);
  }

  private handleIsBlocked(did: string): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ one: number }>("SELECT 1 AS one FROM blocked_accounts WHERE did = ?", did)
      .toArray();
    return rows.length > 0;
  }

  private handleListBlocked(): BlockRecordDto[] {
    const rows = this.ctx.storage.sql
      .exec<{ did: string; reason: string | null; created_at: number }>(
        "SELECT did, reason, created_at FROM blocked_accounts ORDER BY created_at DESC, did ASC",
      )
      .toArray();
    return rows.map((r) => ({
      did: r.did,
      reason: r.reason,
      created_at: r.created_at,
    }));
  }

  private handlePutReservation(reservation: KeyReservationDto): void {
    this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec<{ owner: string; expires_at: number }>(
          "SELECT owner, expires_at FROM key_reservations WHERE repo_did = ?",
          reservation.repo_did,
        )
        .toArray()[0];

      if (existing && existing.owner !== reservation.owner) {
        const wallNow = nowUnixSecs();
        const stillActive =
          reservation.expires_at > wallNow
            ? existing.expires_at > wallNow
            : existing.expires_at > 0;
        if (stillActive) {
          throw PortBridgeError.alreadyExists(
            `repository DID ${reservation.repo_did} is already reserved`,
          );
        }
      }

      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO key_reservations (repo_did, owner, rkey, signing_key_multibase, expires_at) VALUES (?, ?, ?, ?, ?)",
        reservation.repo_did,
        reservation.owner,
        reservation.rkey,
        reservation.signing_key_multibase,
        reservation.expires_at,
      );
    });
  }

  private handleTakeReservation(
    repoDid: string,
    owner: string,
    nowSecs: number,
  ): KeyReservationDto | null {
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM key_reservations WHERE expires_at <= ?", nowSecs);
      const row = this.ctx.storage.sql
        .exec<{
          repo_did: string;
          owner: string;
          rkey: string;
          signing_key_multibase: string;
          expires_at: number;
        }>(
          "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at FROM key_reservations WHERE repo_did = ?",
          repoDid,
        )
        .toArray()[0];
      if (!row || row.owner !== owner) {
        return null;
      }
      this.ctx.storage.sql.exec("DELETE FROM key_reservations WHERE repo_did = ?", repoDid);
      return {
        repo_did: row.repo_did,
        owner: row.owner,
        rkey: row.rkey,
        signing_key_multibase: row.signing_key_multibase,
        expires_at: row.expires_at,
      };
    });
  }

  private handleGetReservation(repoDid: string, nowSecs: number): KeyReservationDto | null {
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM key_reservations WHERE expires_at <= ?", nowSecs);
      const row = this.ctx.storage.sql
        .exec<{
          repo_did: string;
          owner: string;
          rkey: string;
          signing_key_multibase: string;
          expires_at: number;
        }>(
          "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at FROM key_reservations WHERE repo_did = ?",
          repoDid,
        )
        .toArray()[0];
      if (!row) {
        return null;
      }
      return {
        repo_did: row.repo_did,
        owner: row.owner,
        rkey: row.rkey,
        signing_key_multibase: row.signing_key_multibase,
        expires_at: row.expires_at,
      };
    });
  }

  private handleRegisterNotify(registration: NotifyRegistrationDto): boolean {
    return this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec<{ token_hash: string | null }>(
          "SELECT token_hash FROM notify_targets WHERE service = ? AND endpoint = ?",
          registration.service,
          registration.endpoint,
        )
        .toArray()[0];

      const incomingHash = registration.token_hash ?? null;
      if (existing && existing.token_hash === incomingHash) {
        return false;
      }

      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO notify_targets (service, endpoint, token_hash, registered_at) VALUES (?, ?, ?, ?)",
        registration.service,
        registration.endpoint,
        incomingHash,
        registration.registered_at,
      );
      return true;
    });
  }

  private handleListNotifyTargets(service: string | null): NotifyRegistrationDto[] {
    const rows =
      service !== null
        ? this.ctx.storage.sql
            .exec<{
              service: string;
              endpoint: string;
              token_hash: string | null;
              registered_at: number;
            }>(
              "SELECT service, endpoint, token_hash, registered_at FROM notify_targets WHERE service = ? ORDER BY registered_at ASC, endpoint ASC",
              service,
            )
            .toArray()
        : this.ctx.storage.sql
            .exec<{
              service: string;
              endpoint: string;
              token_hash: string | null;
              registered_at: number;
            }>(
              "SELECT service, endpoint, token_hash, registered_at FROM notify_targets ORDER BY service ASC, registered_at ASC, endpoint ASC",
            )
            .toArray();
    return rows.map((r) => ({
      service: r.service,
      endpoint: r.endpoint,
      token_hash: r.token_hash,
      registered_at: r.registered_at,
    }));
  }

  private handleOwnerStorageBytes(owner: string): number {
    const row = this.ctx.storage.sql
      .exec<{ total: number }>(
        "SELECT COALESCE(SUM(u.total_bytes), 0) AS total FROM repos r JOIN repo_storage_usage u ON u.repo_did = r.did WHERE r.owner = ?",
        owner,
      )
      .toArray()[0];
    return Math.max(0, row?.total ?? 0);
  }

  private handleUpdateRepoStorageBytes(repoDid: string, totalBytes: number): void {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?, ?, ?)",
      repoDid,
      Math.max(0, Math.floor(totalBytes)),
      nowUnixSecs(),
    );
  }

  // -------------------------------------------------------------------------
  // Firehose delivery
  // -------------------------------------------------------------------------

  private handleDeliverPublicFrame(repoDid: string, rev: string, frameBytes: Uint8Array): number {
    const outcome = this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec<{ seq: number }>(
          "SELECT seq FROM firehose_frames WHERE repo_did = ? AND rev = ?",
          repoDid,
          rev,
        )
        .toArray()[0];
      if (existing) {
        return { seq: existing.seq, isNew: false as const };
      }

      const now = nowUnixSecs();
      const inserted = this.ctx.storage.sql
        .exec<{ seq: number }>(
          "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?, ?, ?, ?) RETURNING seq",
          repoDid,
          rev,
          toSqlBlob(frameBytes),
          now,
        )
        .one();
      const seq = inserted.seq;

      this.ctx.storage.sql.exec(
        "INSERT INTO firehose_meta (id, latest_seq) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET latest_seq = MAX(latest_seq, excluded.latest_seq)",
        seq,
      );

      const cutoff = Math.max(0, now - DEFAULT_RETENTION_SECS);
      this.ctx.storage.sql.exec("DELETE FROM firehose_frames WHERE created_at < ?", cutoff);

      const stamped = wasmStampFirehoseFrame(frameBytes, BigInt(seq));
      this.ctx.storage.sql.exec(
        "UPDATE firehose_frames SET bytes = ? WHERE seq = ?",
        toSqlBlob(stamped),
        seq,
      );
      return { seq, isNew: true as const, stamped };
    });

    if (outcome.isNew) {
      for (const ws of this.ctx.getWebSockets()) {
        const attachment = ws.deserializeAttachment() as WsAttachment | null;
        if (attachment && outcome.seq <= attachment.lastSeq) {
          continue;
        }
        try {
          ws.send(outcome.stamped);
          ws.serializeAttachment({ lastSeq: outcome.seq } satisfies WsAttachment);
        } catch {
          try {
            ws.close(1011, "send failed");
          } catch {
            // Socket already closed.
          }
        }
      }
    }

    return outcome.seq;
  }

  // -------------------------------------------------------------------------
  // WebSocket Hibernation `com.atproto.sync.subscribeRepos`
  // -------------------------------------------------------------------------

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return Response.json(
        {
          error: "InvalidRequest",
          message: "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
        },
        {
          status: 400,
          headers: { "Access-Control-Allow-Origin": "*" },
        },
      );
    }

    const rawCursor = url.searchParams.get("cursor") ?? undefined;
    let cursor: number | null = null;
    try {
      const parsed = wasmParseFirehoseCursor(rawCursor);
      cursor = parsed !== undefined ? Number(parsed) : null;
    } catch (err) {
      return Response.json(
        {
          error: "InvalidRequest",
          message: err instanceof Error ? err.message : "cursor must be a non-negative integer",
        },
        {
          status: 400,
          headers: { "Access-Control-Allow-Origin": "*" },
        },
      );
    }

    const webSocketPair = new WebSocketPair();
    const client = webSocketPair[0];
    const server = webSocketPair[1];

    // Synchronous accept + replay + attachment update guarantees zero missed or
    // duplicated frames across the replay-to-live boundary.
    this.ctx.acceptWebSocket(server);

    const latest = this.latestSeqSync();
    if (cursor !== null) {
      if (cursor > latest) {
        const errFrame = wasmMakeErrorFrame(
          "FutureCursor",
          `cursor ${cursor} is ahead of latest sequence ${latest}`,
        );
        server.send(errFrame);
        server.close(WS_CLOSE_POLICY_VIOLATION, "FutureCursor");
        server.serializeAttachment({ lastSeq: latest } satisfies WsAttachment);
        return new Response(null, { status: 101, webSocket: client });
      }

      const oldest = this.oldestSeqSync();
      if (oldest !== null && cursor < Math.max(0, oldest - 1)) {
        const infoFrame = wasmMakeInfoFrame(
          "OutdatedCursor",
          `requested cursor ${cursor} is older than earliest retained sequence ${oldest}`,
        );
        server.send(infoFrame);
      }

      let lastSeq = cursor;
      while (true) {
        const batch = this.replayRawSync(lastSeq, WS_REPLAY_BATCH_SIZE);
        for (const frame of batch) {
          const stamped = wasmStampFirehoseFrame(frame.bytes, BigInt(frame.seq));
          server.send(stamped);
          lastSeq = frame.seq;
        }
        if (batch.length < WS_REPLAY_BATCH_SIZE) {
          break;
        }
      }
      server.serializeAttachment({ lastSeq } satisfies WsAttachment);
    } else {
      server.serializeAttachment({ lastSeq: latest } satisfies WsAttachment);
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    if (typeof message === "string" && message === "ping") {
      ws.send("pong");
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed.
    }
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    try {
      ws.close(1011, "websocket error");
    } catch {
      // Socket already closed.
    }
  }
}
