import type { ObjectFormatStr } from "./types.js";

type AdmissionPolicyStr = "closed" | "open";

interface StorageQuotaDto {
  max_repo_bytes: number | null;
  max_owner_bytes: number | null;
}

interface CompactionPolicyPatchDto {
  min_l0_packs?: number;
  max_l0_bytes?: number;
  retire_grace_secs?: number;
}

export interface R2S3Credentials {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
}

interface KnotSettingsDto {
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
  storage_quota?: StorageQuotaDto;
  admin_secret?: string | null;
  ssh_gateway_secret?: string | null;
  trusted_indexers?: string[];
  compute_offload_threshold_bytes?: number;
  compute_offload_enabled?: boolean;
  compaction_policy?: CompactionPolicyPatchDto;
  runtime_profile?: "wasm" | "native";
}

export const DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES = 8 * 1024 * 1024;
const DEFAULT_COMPUTE_POOL_SIZE = 4;

function trimmedOrNull(raw: string | undefined): string | null {
  const trimmed = raw?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : null;
}

function splitCsv(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseOptionalNonNegativeInt(name: string, raw: string | undefined): number | null {
  const trimmed = trimmedOrNull(raw);
  if (trimmed === null) {
    return null;
  }
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`invalid ${name}: expected non-negative integer, got ${JSON.stringify(raw)}`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`invalid ${name}: integer out of safe range, got ${JSON.stringify(raw)}`);
  }
  return parsed;
}

function parseObjectFormat(raw: string | undefined): ObjectFormatStr {
  const trimmed = raw?.trim().toLowerCase();
  if (!trimmed || trimmed === "sha1") {
    return "sha1";
  }
  if (trimmed === "sha256") {
    return "sha256";
  }
  throw new Error(
    `invalid PRUSIK_OBJECT_FORMAT: expected "sha1" or "sha256", got ${JSON.stringify(raw)}`,
  );
}

function parseOpenAdmission(raw: string | undefined): boolean {
  const trimmed = raw?.trim().toLowerCase();
  if (!trimmed || trimmed === "false") {
    return false;
  }
  if (trimmed === "true") {
    return true;
  }
  throw new Error(
    `invalid PRUSIK_OPEN_ADMISSION: expected "true" or "false", got ${JSON.stringify(raw)}`,
  );
}

function parseOptionalPositiveInt(name: string, raw: string | undefined): number | null {
  const parsed = parseOptionalNonNegativeInt(name, raw);
  if (parsed === null) {
    return null;
  }
  if (parsed < 1) {
    throw new Error(`invalid ${name}: expected positive integer >= 1, got ${JSON.stringify(raw)}`);
  }
  return parsed;
}

export function resolveComputeSecret(env: Env): string | null {
  return trimmedOrNull(env.PRUSIK_COMPUTE_SECRET);
}

export function resolveComputePoolSize(env: Env): number {
  return (
    parseOptionalPositiveInt("PRUSIK_COMPUTE_POOL_SIZE", env.PRUSIK_COMPUTE_POOL_SIZE) ??
    DEFAULT_COMPUTE_POOL_SIZE
  );
}

export function resolveComputeOffloadThresholdBytes(env: Env): number {
  return (
    parseOptionalNonNegativeInt(
      "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES",
      env.PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
    ) ?? DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES
  );
}

export function resolveMaxBodyBytes(env: Env): number | null {
  return parseOptionalPositiveInt("PRUSIK_MAX_BODY_BYTES", env.PRUSIK_MAX_BODY_BYTES);
}

export function resolveHttpRequestTimeoutSecs(env: Env): number | null {
  return parseOptionalPositiveInt(
    "PRUSIK_HTTP_REQUEST_TIMEOUT_SECS",
    env.PRUSIK_HTTP_REQUEST_TIMEOUT_SECS,
  );
}

export function resolveCompactionPolicyPatch(env: Env): CompactionPolicyPatchDto | null {
  const minL0Packs = parseOptionalNonNegativeInt(
    "PRUSIK_COMPACTION_MIN_L0_PACKS",
    env.PRUSIK_COMPACTION_MIN_L0_PACKS,
  );
  const maxL0Bytes = parseOptionalNonNegativeInt(
    "PRUSIK_COMPACTION_MAX_L0_BYTES",
    env.PRUSIK_COMPACTION_MAX_L0_BYTES,
  );
  const retireGraceSecs = parseOptionalNonNegativeInt(
    "PRUSIK_COMPACTION_RETIRE_GRACE_SECS",
    env.PRUSIK_COMPACTION_RETIRE_GRACE_SECS,
  );
  if (minL0Packs === null && maxL0Bytes === null && retireGraceSecs === null) {
    return null;
  }
  const policy: CompactionPolicyPatchDto = {};
  if (minL0Packs !== null) {
    policy.min_l0_packs = minL0Packs;
  }
  if (maxL0Bytes !== null) {
    policy.max_l0_bytes = maxL0Bytes;
  }
  if (retireGraceSecs !== null) {
    policy.retire_grace_secs = retireGraceSecs;
  }
  return policy;
}

export function resolveComputeOffloadUrl(env: Env): string | null {
  return trimmedOrNull(env.PRUSIK_COMPUTE_OFFLOAD_URL);
}

/**
 * Returns `true` when either an external HTTP compute offload backend
 * (`PRUSIK_COMPUTE_OFFLOAD_URL`) or a Cloudflare Containers Durable Object
 * binding (`COMPUTE_CONTAINER`) is configured.
 */
export function isComputeOffloadEnabled(env: Env): boolean {
  return resolveComputeOffloadUrl(env) !== null || env.COMPUTE_CONTAINER !== undefined;
}

export function isLoopbackFetchAllowed(env: Env): boolean {
  return env.PRUSIK_ALLOW_INSECURE_LOOPBACK_FETCH === "true";
}

export function extractR2S3Credentials(env: {
  PRUSIK_S3_ACCOUNT_ID?: string;
  PRUSIK_S3_ACCESS_KEY_ID?: string;
  PRUSIK_S3_SECRET_ACCESS_KEY?: string;
  PRUSIK_S3_BUCKET?: string;
}): R2S3Credentials | null {
  const accountId = trimmedOrNull(env.PRUSIK_S3_ACCOUNT_ID);
  const accessKeyId = trimmedOrNull(env.PRUSIK_S3_ACCESS_KEY_ID);
  const secretAccessKey = trimmedOrNull(env.PRUSIK_S3_SECRET_ACCESS_KEY);
  const bucketName = trimmedOrNull(env.PRUSIK_S3_BUCKET);

  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    return null;
  }
  return { accountId, accessKeyId, secretAccessKey, bucketName };
}

export function buildKnotConfig(env: Env): KnotSettingsDto {
  const defaultObjectFormat = parseObjectFormat(env.PRUSIK_OBJECT_FORMAT);
  const admission: AdmissionPolicyStr = parseOpenAdmission(env.PRUSIK_OPEN_ADMISSION)
    ? "open"
    : "closed";
  const plcUrl = trimmedOrNull(env.PRUSIK_PLC_URL);
  const adminSecret = trimmedOrNull(env.PRUSIK_ADMIN_SECRET);
  const sshGatewaySecret = trimmedOrNull(env.PRUSIK_SSH_GATEWAY_SECRET);
  const trustedIndexers = splitCsv(env.PRUSIK_TRUSTED_INDEXERS);

  const maxRepoBytes = parseOptionalNonNegativeInt(
    "PRUSIK_QUOTA_REPO_BYTES",
    env.PRUSIK_QUOTA_REPO_BYTES,
  );
  const maxOwnerBytes = parseOptionalNonNegativeInt(
    "PRUSIK_QUOTA_OWNER_BYTES",
    env.PRUSIK_QUOTA_OWNER_BYTES,
  );
  const storageQuota: StorageQuotaDto | undefined =
    maxRepoBytes !== null || maxOwnerBytes !== null
      ? { max_repo_bytes: maxRepoBytes, max_owner_bytes: maxOwnerBytes }
      : undefined;

  const offloadThreshold = parseOptionalNonNegativeInt(
    "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES",
    env.PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  );

  const config: KnotSettingsDto = {
    hostname: env.PRUSIK_HOSTNAME,
    service_url: env.PRUSIK_SERVICE_URL,
    admins: splitCsv(env.PRUSIK_ADMINS),
    plc_url: plcUrl ?? undefined,
    default_object_format: defaultObjectFormat,
    admission,
    crawlers: splitCsv(env.PRUSIK_CRAWLERS),
    contact_email: trimmedOrNull(env.PRUSIK_CONTACT_EMAIL),
    privacy_policy_url: trimmedOrNull(env.PRUSIK_PRIVACY_POLICY_URL),
    terms_of_service_url: trimmedOrNull(env.PRUSIK_TERMS_OF_SERVICE_URL),
    compute_offload_enabled: isComputeOffloadEnabled(env),
    runtime_profile: "wasm",
  };

  if (adminSecret !== null) {
    config.admin_secret = adminSecret;
  }
  if (sshGatewaySecret !== null) {
    config.ssh_gateway_secret = sshGatewaySecret;
  }
  if (trustedIndexers.length > 0) {
    config.trusted_indexers = trustedIndexers;
  }
  if (storageQuota !== undefined) {
    config.storage_quota = storageQuota;
  }
  if (offloadThreshold !== null) {
    config.compute_offload_threshold_bytes = offloadThreshold;
  }

  const compactionPolicy = resolveCompactionPolicyPatch(env);
  if (compactionPolicy !== null) {
    config.compaction_policy = compactionPolicy;
  }

  return config;
}

export function requireSigningKeyHex(env: Env): string {
  const key = trimmedOrNull(env.PRUSIK_SIGNING_KEY_HEX);
  if (key === null) {
    throw new Error("PRUSIK_SIGNING_KEY_HEX secret is not configured");
  }
  return key;
}
