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

export interface KnotSettingsDto {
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
  inline_pack_threshold_bytes?: number;
  storage_quota?: StorageQuotaDto;
  legacy_admin_secret?: string | null;
  ssh_gateway_secret?: string | null;
  trusted_indexers?: string[];
  compute_offload_threshold_bytes?: number;
  compute_offload_enabled?: boolean;
  compaction_policy?: CompactionPolicyPatchDto;
  runtime_profile?: "wasm" | "native";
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
  if (raw === undefined) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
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
  if (!trimmed || trimmed === "sha256") {
    return "sha256";
  }
  if (trimmed === "sha1") {
    return "sha1";
  }
  throw new Error(
    `invalid PRUSIK_OBJECT_FORMAT: expected "sha256" or "sha1", got ${JSON.stringify(raw)}`,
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

export const DEFAULT_COMPUTE_POOL_SIZE = 4;

export function resolveComputeSecret(env: Env): string | null {
  const secret = env.PRUSIK_COMPUTE_SECRET?.trim();
  return secret && secret.length > 0 ? secret : null;
}

export function resolveComputePoolSize(env: Env): number {
  const parsed = parseOptionalNonNegativeInt(
    "PRUSIK_COMPUTE_POOL_SIZE",
    env.PRUSIK_COMPUTE_POOL_SIZE,
  );
  if (parsed === null) {
    return DEFAULT_COMPUTE_POOL_SIZE;
  }
  if (parsed < 1) {
    throw new Error(
      `invalid PRUSIK_COMPUTE_POOL_SIZE: expected positive integer >= 1, got ${JSON.stringify(env.PRUSIK_COMPUTE_POOL_SIZE)}`,
    );
  }
  return parsed;
}

export function resolveComputeOffloadUrl(env: Env): string | null {
  const raw = env.PRUSIK_COMPUTE_OFFLOAD_URL?.trim();
  return raw && raw.length > 0 ? raw : null;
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
  const accountId = env.PRUSIK_S3_ACCOUNT_ID?.trim();
  const accessKeyId = env.PRUSIK_S3_ACCESS_KEY_ID?.trim();
  const secretAccessKey = env.PRUSIK_S3_SECRET_ACCESS_KEY?.trim();
  const bucketName = env.PRUSIK_S3_BUCKET?.trim();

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
  const contactEmail = env.PRUSIK_CONTACT_EMAIL?.trim();
  const privacyPolicyUrl = env.PRUSIK_PRIVACY_POLICY_URL?.trim();
  const termsOfServiceUrl = env.PRUSIK_TERMS_OF_SERVICE_URL?.trim();
  const plcUrl = env.PRUSIK_PLC_URL?.trim();
  const legacyAdminSecret = env.PRUSIK_LEGACY_ADMIN_SECRET?.trim();
  const sshGatewaySecret = env.PRUSIK_SSH_GATEWAY_SECRET?.trim();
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
    plc_url: plcUrl && plcUrl.length > 0 ? plcUrl : undefined,
    default_object_format: defaultObjectFormat,
    admission,
    crawlers: splitCsv(env.PRUSIK_CRAWLERS),
    contact_email: contactEmail && contactEmail.length > 0 ? contactEmail : null,
    privacy_policy_url:
      privacyPolicyUrl && privacyPolicyUrl.length > 0 ? privacyPolicyUrl : null,
    terms_of_service_url:
      termsOfServiceUrl && termsOfServiceUrl.length > 0 ? termsOfServiceUrl : null,
    compute_offload_enabled: isComputeOffloadEnabled(env),
    runtime_profile: "wasm",
  };

  if (legacyAdminSecret && legacyAdminSecret.length > 0) {
    config.legacy_admin_secret = legacyAdminSecret;
  }
  if (sshGatewaySecret && sshGatewaySecret.length > 0) {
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
  if (minL0Packs !== null || maxL0Bytes !== null || retireGraceSecs !== null) {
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
    config.compaction_policy = policy;
  }

  return config;
}

export function requireSigningKeyHex(env: Env): string {
  const key = env.PRUSIK_SIGNING_KEY_HEX?.trim();
  if (!key) {
    throw new Error("PRUSIK_SIGNING_KEY_HEX secret is not configured");
  }
  return key;
}
