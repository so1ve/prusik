import { parseKnotSettingsEnv } from "./runtime/wasm.js";

export interface R2S3Credentials {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
}

export const DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES = 8 * 1024 * 1024;
const DEFAULT_COMPUTE_POOL_SIZE = 4;

const WORKER_SHELL_ONLY_ENV_KEYS = new Set([
  "PRUSIK_SIGNING_KEY_HEX",
  "PRUSIK_COMPUTE_SECRET",
  "PRUSIK_S3_ACCOUNT_ID",
  "PRUSIK_S3_ACCESS_KEY_ID",
  "PRUSIK_S3_SECRET_ACCESS_KEY",
  "PRUSIK_S3_BUCKET",
]);

function trimmedOrNull(raw: string | undefined): string | null {
  const trimmed = raw?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : null;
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

/**
 * Delegates all shared `PRUSIK_*` setting parsing and validation to
 * `prusik_core::KnotSettings::from_env_map(..., RuntimeProfile::Wasm)` inside
 * `prusik-wasm`, returning canonical `KnotSettings` JSON.
 */
export function buildKnotConfigJson(env: Env): string {
  const vars: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith("PRUSIK_") && !WORKER_SHELL_ONLY_ENV_KEYS.has(key) && typeof value === "string") {
      vars[key] = value;
    }
  }
  return parseKnotSettingsEnv(JSON.stringify(vars));
}

export function requireSigningKeyHex(env: Env): string {
  const key = trimmedOrNull(env.PRUSIK_SIGNING_KEY_HEX);
  if (key === null) {
    throw new Error("PRUSIK_SIGNING_KEY_HEX secret is not configured");
  }
  return key;
}
