import type { PortErrorDto } from "./errors.js";

export type ObjectFormatStr = "sha1" | "sha256";
export type ObjectKindStr = "commit" | "tree" | "blob" | "tag";
export type VisibilityStr = "public" | "private";
export type AdmissionPolicyStr = "closed" | "open";
export type ContributionPolicyStr = "anyone" | "collaborators" | "members";
export type RepoRoleStr = "owner" | "collaborator" | "member" | "stranger";
export type ImportStatusKindStr = "fetching" | "present" | "partial" | "failed";
export type HandoverPhaseStr =
  | "none"
  | "pending"
  | "acked"
  | "completed"
  | "cancelled"
  | "quarantined";

export type RpcEnvelope<T> = { ok: T } | { err: PortErrorDto };

export interface StorageQuotaDto {
  max_repo_bytes: number | null;
  max_owner_bytes: number | null;
}

export interface StorageUsageDto {
  pack_bytes: number;
  lfs_bytes: number;
  blob_bytes: number;
}

export interface CompactionPolicyDto {
  min_l0_packs: number;
  max_l0_bytes: number;
  retire_grace_secs: number;
}

export interface PackLimitsDto {
  max_object_bytes: number;
  max_total_inflated_bytes: number;
  max_objects: number;
  max_pack_bytes: number;
  max_delta_depth: number;
}

export interface PackLimitsOverrideDto {
  max_object_bytes?: number;
  max_total_inflated_bytes?: number;
  max_objects?: number;
  max_pack_bytes?: number;
  max_delta_depth?: number;
}

export interface WasmKnotConfig {
  hostname: string;
  service_url: string;
  admins: string[];
  plc_url?: string;
  default_object_format?: ObjectFormatStr;
  admission?: AdmissionPolicyStr;
  crawlers: string[];
  contact_email?: string | null;
  privacy_policy_url?: string | null;
  terms_of_service_url?: string | null;
  pack_limits?: PackLimitsOverrideDto;
  inline_pack_threshold_bytes?: number;
  storage_quota?: StorageQuotaDto;
  legacy_admin_secret?: string | null;
  trusted_indexers?: string[];
  compute_offload_threshold_bytes?: number;
  compute_offload_enabled?: boolean;
  compaction_policy?: CompactionPolicyDto;
}

export interface WasmHttpRequest {
  method: string;
  path: string;
  query: string | null;
  headers: [string, string][];
}

export interface R2StreamSpec {
  key: string;
  offset?: number;
  length?: number;
}

export interface HostedRepoDto {
  did: string;
  owner: string;
  rkey: string;
  name: string;
  object_format: ObjectFormatStr;
  visibility: VisibilityStr;
  contribution_policy: ContributionPolicyStr;
  default_branch: string;
  description: string | null;
  created_at_secs: number;
}

export interface RepoPatchDto {
  name?: string | null;
  rkey?: string | null;
  default_branch?: string | null;
  visibility?: VisibilityStr | null;
  contribution_policy?: ContributionPolicyStr | null;
  description?: string | null;
}

export interface RepoListPageDto {
  repos: HostedRepoDto[];
  next_cursor: string | null;
}

export type PackStateDto =
  | { status: "active" }
  | { status: "retiring"; retiring_at_secs: number };

export interface PackMetaDto {
  pack_id: string;
  level: number;
  byte_size: number;
  object_count: number;
  inline_bytes_b64: string | null;
  state: PackStateDto;
  created_at_secs: number;
}

export interface PackLocationDto {
  oid: string;
  kind: ObjectKindStr;
  pack_id: string;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

export interface CommitRowDto {
  oid: string;
  tree_oid: string;
  parents: string[];
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
}

export interface CommitGraphQueryDto {
  tip: string | null;
  cursor: string | null;
  limit: number;
}

export interface CommitGraphPageDto {
  commits: CommitRowDto[];
  next_cursor: string | null;
}

export interface RefSnapshotDto {
  default_branch: string;
  refs: Record<string, string>;
}

export type RefTransitionDto =
  | { kind: "create"; new: string }
  | { kind: "advance"; old: string; new: string }
  | { kind: "delete"; old: string };

export interface RefUpdateDto {
  name: string;
  transition: RefTransitionDto;
}

export interface CommitHeadDto {
  cid: string;
  rev: string;
  data_cid: string;
}

export interface SignedAtCommitDto {
  head: CommitHeadDto;
  commit_bytes_b64: string;
}

export interface OutboxEntryDto {
  repo_did: string;
  rev: string;
  visibility: VisibilityStr;
  frame_b64: string;
  delivered: boolean;
  attempts: number;
  next_retry_at_secs: number;
}

export type SwapConditionDto =
  | { kind: "any" }
  | { kind: "must_not_exist" }
  | { kind: "matches"; cid: string };

export type RecordWriteKindDto =
  | { kind: "put"; cid: string; body_b64: string }
  | { kind: "delete" };

export interface SocialRecordMetaDto {
  author: string;
  parent: string | null;
  erased: boolean;
}

export interface RecordWriteDto {
  collection: string;
  rkey: string;
  swap: SwapConditionDto;
  write: RecordWriteKindDto;
  social: SocialRecordMetaDto | null;
}

export interface PushCommitTxDto {
  ref_updates: RefUpdateDto[];
  new_default_branch: string | null;
  pack: PackMetaDto | null;
  objects: PackLocationDto[];
  commits: CommitRowDto[];
  record_writes: RecordWriteDto[];
  at_commit: SignedAtCommitDto | null;
  outbox: OutboxEntryDto | null;
}

export interface PushCommitResultDto {
  refs: RefSnapshotDto;
  commit_head: CommitHeadDto | null;
}

export interface RecordCommitTxDto {
  writes: RecordWriteDto[];
  at_commit: SignedAtCommitDto;
  outbox: OutboxEntryDto | null;
}

export interface RecordCommitResultDto {
  head: CommitHeadDto;
}

export interface StoredRecordDto {
  collection: string;
  rkey: string;
  cid: string;
  body_b64: string;
}

export interface ListRecordsQueryDto {
  collection: string;
  limit: number;
  cursor: string | null;
  reverse: boolean;
}

export interface StoredBlobMetaDto {
  cid: string;
  mime_type: string;
  size: number;
  rev: string | null;
  created_at_secs: number;
}

export interface BlobListPageDto {
  cids: string[];
  next_cursor: string | null;
}

export interface SocialIndexEntryDto {
  collection: string;
  rkey: string;
  author: string;
  parent: string | null;
  erased: boolean;
}

export interface SocialStandingDto {
  role: RepoRoleStr;
  blocked: boolean;
  contribution_policy: ContributionPolicyStr;
}

export interface PrivateOpDto {
  rev: string;
  frame_b64: string;
  created_at_secs: number;
}

export interface PrivateOpsPageDto {
  ops: PrivateOpDto[];
  next_cursor: string | null;
}

export interface SpaceLeaseDto {
  indexer: string;
  expires_at: number;
  lease_seconds: number;
  notify_url: string | null;
  lease_version: number;
}

export interface ImportStateDto {
  repo: string;
  source_url: string;
  status: ImportStatusKindStr;
  message: string | null;
  updated_at: number;
}

export interface HandoverRecordDto {
  repo: string;
  target_knot: string;
  target_url: string;
  phase: HandoverPhaseStr;
  token_hash: string;
  updated_at: number;
}

export type SnapshotPackStateDto = "Active" | { Retiring: { retiring_at_secs: number } };

export interface SnapshotPackMetaDto {
  pack_id: string;
  level: number;
  byte_size: number;
  object_count: number;
  inline_bytes?: string | null;
  state: SnapshotPackStateDto;
  created_at_secs: number;
}

export interface RepoGitSnapshotDto {
  object_format: ObjectFormatStr;
  default_branch?: string | null;
  refs: Record<string, string>;
  packs: SnapshotPackMetaDto[];
  objects: PackLocationDto[];
  commits: CommitRowDto[];
}

export interface StreamingReceivePackPlanDto {
  repo_did: string;
  object_format: ObjectFormatStr;
  snapshot_key: string;
  limits: PackLimitsDto;
  max_body_bytes: number;
}

export interface SnapshotCompactionSwapTxDto {
  new_pack: SnapshotPackMetaDto;
  new_objects: PackLocationDto[];
  retire_pack_ids: string[];
  retiring_at: number;
}

export interface CompactionSwapTxDto {
  new_pack: PackMetaDto;
  new_objects: PackLocationDto[];
  retire_pack_ids: string[];
  retiring_at: number;
}

export interface CompactionSummaryDto {
  new_pack_id?: string | null;
  packs_merged: number;
  packs_retired: number;
  objects_kept: number;
  objects_pruned: number;
  bytes_written: number;
  bytes_reclaimed: number;
  swap_tx?: SnapshotCompactionSwapTxDto | null;
}

export interface InviteCodeRecordDto {
  code: string;
  created_by: string;
  created_at: number;
  expires_at?: number | null;
  max_uses: number;
  uses: number;
  revoked: boolean;
}

export interface MemberRecordDto {
  did: string;
  invited_by: string | null;
  created_at: number;
}

export interface BlockRecordDto {
  did: string;
  reason: string | null;
  created_at: number;
}

export interface KeyReservationDto {
  repo_did: string;
  owner: string;
  rkey: string;
  signing_key_multibase: string;
  expires_at: number;
}

export interface NotifyRegistrationDto {
  service: string;
  endpoint: string;
  token_hash?: string | null;
  registered_at: number;
}

export interface FirehoseFrameDto {
  seq: number;
  repo_did: string;
  rev: string;
  bytes_b64: string;
}

export interface CarRecordInput {
  collection: string;
  rkey: string;
  cid: string;
  body_b64: string;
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
