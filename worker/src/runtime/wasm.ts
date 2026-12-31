import { initSync } from "../wasm-pkg/prusik_wasm.js";
import wasmModule from "../wasm-pkg/prusik_wasm_bg.wasm";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export * from "../wasm-pkg/prusik_wasm.js";
