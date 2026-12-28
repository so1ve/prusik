set shell := ["bash", "-euo", "pipefail", "-c"]

wasm_crates := "-p prusik-types -p prusik-ports -p prusik-atrepo -p prusik-atproto -p prusik-git -p prusik-reads -p prusik-lfs -p prusik-social -p prusik-core -p prusik-wasm"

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
    cargo clippy --workspace --all-targets -- -D warnings

# Typecheck the entire native workspace
check:
    cargo check --workspace --all-targets

# Verify WASM compatibility and Clippy across all 10 portable crates
check-wasm:
    cargo check {{wasm_crates}} --target wasm32-unknown-unknown
    cargo clippy {{wasm_crates}} --target wasm32-unknown-unknown -- -D warnings

alias wasm-check := check-wasm

# Build prusik-wasm for Cloudflare Workers (--target web + wasm-opt)
build-wasm:
    cargo build -p prusik-wasm --target wasm32-unknown-unknown --release
    mkdir -p workers/cf-edge/src/wasm-pkg
    wasm-bindgen --target web --out-dir workers/cf-edge/src/wasm-pkg target/wasm32-unknown-unknown/release/prusik_wasm.wasm
    if command -v wasm-opt >/dev/null 2>&1; then wasm-opt -Os --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals --enable-reference-types --enable-multivalue --enable-simd -o workers/cf-edge/src/wasm-pkg/prusik_wasm_bg.wasm workers/cf-edge/src/wasm-pkg/prusik_wasm_bg.wasm; fi
    wc -c workers/cf-edge/src/wasm-pkg/prusik_wasm_bg.wasm
    gzip -c workers/cf-edge/src/wasm-pkg/prusik_wasm_bg.wasm | wc -c

# Run workspace unit and integration tests
test:
    cargo test --workspace

# Run full local CI checks
ci: lint nixfmt-check tombi actionlint check-wasm test
