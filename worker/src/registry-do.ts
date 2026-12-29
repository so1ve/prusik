import { DurableObject } from "cloudflare:workers";
import {
  admitJtiInTable,
  mergeRepoPatch,
  nowUnixSecs,
  paginateLimitPlusOne,
  parseRepoRow,
  type RepoRow,
} from "./do-util.js";
import { PortBridgeError, errJson, okJson } from "./errors.js";
import type { HostedRepoDto, RepoPatchDto } from "./types.js";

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
];

interface RepoListPageDto {
  repos: HostedRepoDto[];
  next_cursor: string | null;
}

interface InviteCodeRecordDto {
  code: string;
  created_by: string;
  created_at: number;
  expires_at?: number | null;
  max_uses: number;
  uses: number;
  revoked: boolean;
}

type InviteCodeRow = {
  code: string;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  max_uses: number;
  uses: number;
  revoked: number;
};

type MemberRecordDto = {
  did: string;
  invited_by: string | null;
  created_at: number;
};

type BlockRecordDto = {
  did: string;
  reason: string | null;
  created_at: number;
};

type KeyReservationDto = {
  repo_did: string;
  owner: string;
  rkey: string;
  signing_key_multibase: string;
  expires_at: number;
};

type NotifyRegistrationDto = {
  service: string;
  endpoint: string;
  token_hash?: string | null;
  registered_at: number;
};

function parseInviteCodeRow(row: InviteCodeRow): InviteCodeRecordDto {
  return {
    code: row.code,
    created_by: row.created_by,
    created_at: row.created_at,
    expires_at: row.expires_at,
    max_uses: Math.max(0, row.max_uses),
    uses: Math.max(0, row.uses),
    revoked: row.revoked !== 0,
  };
}

/**
 * Global Registry SQLite Durable Object (`env.REGISTRY_DO.getByName("global")`).
 *
 * Owns repository metadata lookup, deleted DID tombstones, knot-level JTI
 * replay tracking, governance (invites, members, blocklist), key reservations,
 * private-space notify targets, and aggregate per-owner storage accounting.
 */
export class RegistryDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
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
          return okJson(
            this.ctx.storage.transactionSync(() =>
              admitJtiInTable(this.ctx.storage.sql, "knot_jti", p.issuer, p.jti, p.expires_micros),
            ),
          );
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
          return okJson(this.queryReservation(p.repo_did, p.now, p.owner));
        }
        case "getReservation": {
          const p = payload as { repo_did: string; now: number };
          return okJson(this.queryReservation(p.repo_did, p.now));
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
            PortBridgeError.unsupported(`unknown RegistryDO registryRpc method: ${method}`),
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
    const page = paginateLimitPlusOne(rows.map(parseRepoRow), limitN, (r) => r.did);
    return { repos: page.items, next_cursor: page.nextCursor };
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
    return this.ctx.storage.transactionSync(() => {
      const current = this.getRepoSync(did);
      if (!current) {
        throw PortBridgeError.notFound(did);
      }
      const next = mergeRepoPatch(current, patch);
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
        .exec<InviteCodeRow>(
          "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked FROM invite_codes WHERE code = ?",
          code,
        )
        .toArray()[0];

      if (!row) {
        throw PortBridgeError.notFound("invite code not found");
      }

      const invite = parseInviteCodeRow(row);
      const expired = invite.expires_at != null && invite.expires_at <= nowSecs;
      if (invite.revoked || expired || invite.uses >= invite.max_uses) {
        throw PortBridgeError.notFound("invite code expired, revoked, or exhausted");
      }

      const newUses = invite.uses + 1;
      this.ctx.storage.sql.exec(
        "UPDATE invite_codes SET uses = ? WHERE code = ?",
        newUses,
        invite.code,
      );
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
        redeemedBy,
        invite.created_by,
        nowSecs,
      );

      return { ...invite, uses: newUses };
    });
  }

  private handleListInviteCodes(): InviteCodeRecordDto[] {
    return this.ctx.storage.sql
      .exec<InviteCodeRow>(
        "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked FROM invite_codes ORDER BY created_at DESC, code ASC",
      )
      .toArray()
      .map(parseInviteCodeRow);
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
    return this.ctx.storage.sql
      .exec<MemberRecordDto>(
        "SELECT did, invited_by, created_at FROM members ORDER BY created_at ASC, did ASC",
      )
      .toArray();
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
    return this.ctx.storage.sql
      .exec<BlockRecordDto>(
        "SELECT did, reason, created_at FROM blocked_accounts ORDER BY created_at DESC, did ASC",
      )
      .toArray();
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

  private queryReservation(
    repoDid: string,
    nowSecs: number,
    takeOwner?: string,
  ): KeyReservationDto | null {
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM key_reservations WHERE expires_at <= ?", nowSecs);
      const row = this.ctx.storage.sql
        .exec<KeyReservationDto>(
          "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at FROM key_reservations WHERE repo_did = ?",
          repoDid,
        )
        .toArray()[0];
      if (!row) {
        return null;
      }
      if (takeOwner !== undefined) {
        if (row.owner !== takeOwner) {
          return null;
        }
        this.ctx.storage.sql.exec("DELETE FROM key_reservations WHERE repo_did = ?", repoDid);
      }
      return row;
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
    return this.ctx.storage.sql
      .exec<NotifyRegistrationDto>(
        "SELECT service, endpoint, token_hash, registered_at FROM notify_targets WHERE (? IS NULL OR service = ?) ORDER BY service ASC, registered_at ASC, endpoint ASC",
        service,
        service,
      )
      .toArray();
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
}
