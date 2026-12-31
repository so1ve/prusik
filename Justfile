set shell := ["bash", "-euo", "pipefail", "-c"]

wasm_crates := "-p prusik-types -p prusik-ports -p prusik-atrepo -p prusik-atproto -p prusik-protocol -p prusik-git -p prusik-reads -p prusik-social -p prusik-sqlite -p prusik-core -p prusik-wasm"

# List available recipes
default:
    @just --list

# Format Rust, Nix, and TOML files
fmt:
    cargo fmt --all
    treefmt *.nix
    tombi format

# Format Nix files
nixfmt:
    treefmt *.nix

# Check Nix formatting
nixfmt-check:
    treefmt --ci *.nix

# Format TOML files
tombi-fmt:
    tombi format

# Check TOML formatting and lint TOML files
tombi:
    tombi format --check
    tombi lint

# Lint GitHub Actions workflows
actionlint:
    actionlint

# Check formatting and run Clippy across the workspace
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings

# Typecheck the entire native workspace
check:
    cargo check --workspace --all-targets --locked

# Verify WASM compatibility and Clippy across all 11 portable crates
check-wasm:
    cargo check --locked {{wasm_crates}} --target wasm32-unknown-unknown
    cargo clippy --locked {{wasm_crates}} --target wasm32-unknown-unknown -- -D warnings

alias wasm-check := check-wasm

# Build prusik-wasm for Cloudflare Workers (--target web + wasm-opt)
build-wasm:
    #!/usr/bin/env bash
    set -euo pipefail
    command -v wasm-bindgen >/dev/null 2>&1 || { echo "error: wasm-bindgen not found in PATH" >&2; exit 1; }
    command -v wasm-opt >/dev/null 2>&1 || { echo "error: wasm-opt (binaryen) not found in PATH" >&2; exit 1; }
    cargo build --locked -p prusik-wasm --target wasm32-unknown-unknown --release
    mkdir -p worker/src/wasm-pkg
    wasm-bindgen --target web --out-dir worker/src/wasm-pkg target/wasm32-unknown-unknown/release/prusik_wasm.wasm
    wasm-opt -Os --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals --enable-reference-types --enable-multivalue --enable-simd -o worker/src/wasm-pkg/prusik_wasm_bg.wasm worker/src/wasm-pkg/prusik_wasm_bg.wasm
    raw_bytes=$(wc -c < worker/src/wasm-pkg/prusik_wasm_bg.wasm)
    gzip_bytes=$(gzip -c worker/src/wasm-pkg/prusik_wasm_bg.wasm | wc -c)
    echo "prusik_wasm_bg.wasm: ${raw_bytes} B raw, ${gzip_bytes} B gzip"

# Run workspace unit and integration tests
test:
    cargo test --workspace --locked

# Run Worker typecheck, tests, build, and dry-run deploy (requires built WASM bundle)
worker-ci:
    pnpm --dir worker run typecheck
    pnpm --dir worker test
    pnpm --dir worker exec cf build
    pnpm --dir worker exec cf deploy --prebuilt --dry-run

# Run Rust, Nix, TOML, GitHub Actions, and WASM compile checks
ci-rust: lint nixfmt-check tombi actionlint check-wasm test

# Run full local CI checks (Rust + WASM build + Worker)
ci: ci-rust build-wasm worker-ci
