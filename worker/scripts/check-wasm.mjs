import { readdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

if (process.env.PRUSIK_SKIP_WASM_CHECK === "1") {
  process.exit(0);
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const wasmPath = path.join(repoRoot, "worker/src/wasm-pkg/prusik_wasm_bg.wasm");

let wasmMtimeNs;
try {
  wasmMtimeNs = statSync(wasmPath, { bigint: true }).mtimeNs;
} catch (err) {
  if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") {
    console.error("WASM bundle missing; run `just build-wasm` from repo root");
  } else {
    console.error(`Failed to inspect WASM bundle at ${wasmPath}:`, err);
  }
  process.exit(1);
}

let newestPath = null;
let newestMtimeNs = 0n;

function record(filePath) {
  const mtimeNs = statSync(filePath, { bigint: true }).mtimeNs;
  if (mtimeNs > newestMtimeNs) {
    newestMtimeNs = mtimeNs;
    newestPath = filePath;
  }
}

function walk(dir, excludeDir = null) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (fullPath === excludeDir || entry.name === "target") continue;
      walk(fullPath);
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".rs") || entry.name === "Cargo.toml" || entry.name === "Cargo.lock")
    ) {
      record(fullPath);
    }
  }
}

record(path.join(repoRoot, "Cargo.toml"));
record(path.join(repoRoot, "Cargo.lock"));
walk(path.join(repoRoot, "crates"), path.join(repoRoot, "crates/prusik-server"));

if (newestPath !== null && newestMtimeNs > wasmMtimeNs) {
  const rel = path.relative(repoRoot, newestPath);
  console.error(`WASM bundle is stale (${rel} is newer); run \`just build-wasm\` from repo root`);
  process.exit(1);
}
