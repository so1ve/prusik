import type { ObjectFormatStr } from "./types.js";

type AdmissionPolicyStr = "closed" | "open";

interface StorageQuotaDto {
  max_repo_bytes: number | null;
  max_owner_bytes: number | null;
}

interface CompactionPolicyDto {
  min_l0_packs: number;
  max_l0_bytes: number;
  retire_grace_secs: number;
}

export interface R2S3Credentials {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
  /** Optional custom S3 endpoint origin (defaults to `https://<accountId>.r2.cloudflarestorage.com`). */
  endpointOrigin?: string;
  region?: string;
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
  inline_pack_threshold_bytes?: number;
  storage_quota?: StorageQuotaDto;
  legacy_admin_secret?: string | null;
  trusted_indexers?: string[];
  compute_offload_threshold_bytes?: number;
  compute_offload_enabled?: boolean;
  compaction_policy?: CompactionPolicyDto;
}

const DEFAULT_MIN_L0_PACKS = 16;
const DEFAULT_MAX_L0_BYTES = 32 * 1024 * 1024;
const DEFAULT_RETIRE_GRACE_SECS = 900;

function splitCsv(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseOptionalNonNegativeInt(raw: string | undefined): number | null {
  const trimmed = raw?.trim();
  if (!trimmed) {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return null;
  }
  return parsed;
}

export function resolveComputeSecret(env: Env): string | null {
  const secret = env.COMPUTE_OFFLOAD_SECRET?.trim();
  return secret && secret.length > 0 ? secret : null;
}

export function resolveComputeOffloadUrl(env: Env): string | null {
  const raw = env.COMPUTE_OFFLOAD_URL?.trim();
  return raw && raw.length > 0 ? raw : null;
}

/**
 * Returns `true` when either an external HTTP compute offload backend
 * (`COMPUTE_OFFLOAD_URL`) or a Cloudflare Containers Durable Object binding
 * (`COMPUTE_CONTAINER`) is configured.
 */
export function isComputeOffloadEnabled(env: Env): boolean {
  return resolveComputeOffloadUrl(env) !== null || env.COMPUTE_CONTAINER !== undefined;
}

export function isLoopbackFetchAllowed(env: Env): boolean {
  return env.ALLOW_INSECURE_LOOPBACK_FETCH === "true";
}

export function extractR2S3Credentials(env: {
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_BUCKET_NAME?: string;
}): R2S3Credentials | null {
  const accountId = env.R2_ACCOUNT_ID?.trim();
  const accessKeyId = env.R2_ACCESS_KEY_ID?.trim();
  const secretAccessKey = env.R2_SECRET_ACCESS_KEY?.trim();
  const bucketName = env.R2_BUCKET_NAME?.trim();

  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    return null;
  }
  return { accountId, accessKeyId, secretAccessKey, bucketName };
}

export function buildKnotConfig(env: Env): WasmKnotConfig {
  const formatRaw = (env.KNOT_OBJECT_FORMAT ?? "sha256").trim().toLowerCase();
  const defaultObjectFormat: ObjectFormatStr = formatRaw === "sha1" ? "sha1" : "sha256";
  const openAdmission = (env.KNOT_OPEN_ADMISSION ?? "false").trim().toLowerCase() === "true";
  const admission: AdmissionPolicyStr = openAdmission ? "open" : "closed";
  const contactEmail = env.KNOT_CONTACT_EMAIL?.trim();
  const privacyPolicyUrl = env.KNOT_PRIVACY_POLICY_URL?.trim();
  const termsOfServiceUrl = env.KNOT_TERMS_OF_SERVICE_URL?.trim();
  const plcUrl = env.KNOT_PLC_URL?.trim();
  const legacyAdminSecret = env.KNOT_LEGACY_ADMIN_SECRET?.trim();
  const trustedIndexers = splitCsv(env.KNOT_TRUSTED_INDEXERS);

  const maxRepoBytes = parseOptionalNonNegativeInt(env.KNOT_QUOTA_REPO_BYTES);
  const maxOwnerBytes = parseOptionalNonNegativeInt(env.KNOT_QUOTA_OWNER_BYTES);
  const storageQuota: StorageQuotaDto | undefined =
    maxRepoBytes !== null || maxOwnerBytes !== null
      ? { max_repo_bytes: maxRepoBytes, max_owner_bytes: maxOwnerBytes }
      : undefined;

  const offloadThreshold = parseOptionalNonNegativeInt(env.COMPUTE_OFFLOAD_THRESHOLD_BYTES);

  const config: WasmKnotConfig = {
    hostname: env.KNOT_HOSTNAME,
    service_url: env.KNOT_SERVICE_URL,
    admins: splitCsv(env.KNOT_ADMINS),
    plc_url: plcUrl && plcUrl.length > 0 ? plcUrl : undefined,
    default_object_format: defaultObjectFormat,
    admission,
    crawlers: splitCsv(env.KNOT_CRAWLERS),
    contact_email: contactEmail && contactEmail.length > 0 ? contactEmail : null,
    privacy_policy_url:
      privacyPolicyUrl && privacyPolicyUrl.length > 0 ? privacyPolicyUrl : null,
    terms_of_service_url:
      termsOfServiceUrl && termsOfServiceUrl.length > 0 ? termsOfServiceUrl : null,
    compute_offload_enabled: isComputeOffloadEnabled(env),
  };

  if (legacyAdminSecret && legacyAdminSecret.length > 0) {
    config.legacy_admin_secret = legacyAdminSecret;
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
  const minL0Packs = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_MIN_L0_PACKS);
  const maxL0Bytes = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_MAX_L0_BYTES);
  const retireGraceSecs = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_RETIRE_GRACE_SECS);
  if (minL0Packs !== null || maxL0Bytes !== null || retireGraceSecs !== null) {
    config.compaction_policy = {
      min_l0_packs: minL0Packs ?? DEFAULT_MIN_L0_PACKS,
      max_l0_bytes: maxL0Bytes ?? DEFAULT_MAX_L0_BYTES,
      retire_grace_secs: retireGraceSecs ?? DEFAULT_RETIRE_GRACE_SECS,
    };
  }

  return config;
}

export function requireSigningKeyHex(env: Env): string {
  const key = env.KNOT_SIGNING_KEY_HEX?.trim();
  if (!key) {
    throw new Error("KNOT_SIGNING_KEY_HEX secret is not configured");
  }
  return key;
}
