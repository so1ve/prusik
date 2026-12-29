import { isComputeOffloadEnabled } from "./offload.js";
import type {
  AdmissionPolicyStr,
  CompactionPolicyDto,
  ObjectFormatStr,
  StorageQuotaDto,
  WasmKnotConfig,
} from "./types.js";

const OFFLOAD_MAX_PACK_BYTES = 64 * 1024 * 1024;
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

export function resolveComputeOffloadThresholdBytes(env: Env): number | undefined {
  const parsed = parseOptionalNonNegativeInt(env.COMPUTE_OFFLOAD_THRESHOLD_BYTES);
  return parsed !== null ? parsed : undefined;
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

  const offloadEnabled = isComputeOffloadEnabled(env);
  const offloadThreshold = resolveComputeOffloadThresholdBytes(env);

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
    compute_offload_enabled: offloadEnabled,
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
  if (offloadThreshold !== undefined) {
    config.compute_offload_threshold_bytes = offloadThreshold;
  }
  const minL0Packs = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_MIN_L0_PACKS);
  const maxL0Bytes = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_MAX_L0_BYTES);
  const retireGraceSecs = parseOptionalNonNegativeInt(env.KNOT_COMPACTION_RETIRE_GRACE_SECS);
  if (minL0Packs !== null || maxL0Bytes !== null || retireGraceSecs !== null) {
    const policy: CompactionPolicyDto = {
      min_l0_packs: minL0Packs ?? DEFAULT_MIN_L0_PACKS,
      max_l0_bytes: maxL0Bytes ?? DEFAULT_MAX_L0_BYTES,
      retire_grace_secs: retireGraceSecs ?? DEFAULT_RETIRE_GRACE_SECS,
    };
    config.compaction_policy = policy;
  }
  if (offloadEnabled) {
    // Allow heavy packs above the 8 MiB WASM fast-path ceiling to reach
    // `ComputeOffload::ingest_heavy_pack` up to the Worker request cap.
    config.pack_limits = { max_pack_bytes: OFFLOAD_MAX_PACK_BYTES };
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
