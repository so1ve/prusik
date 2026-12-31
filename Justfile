set shell := ["bash", "-euo", "pipefail", "-c"]

wasm_crates := "-p prusik-types -p prusik-ports -p prusik-atproto -p prusik-protocol -p prusik-git -p prusik-reads -p prusik-sqlite -p prusik-core -p prusik-wasm"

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

# Verify WASM compatibility and Clippy across all 9 portable crates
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

# Typecheck and build the read-only SvelteKit web UI into web/build/
web-ci:
    pnpm --dir web run check
    pnpm --dir web run build

# Build the read-only SvelteKit web UI into web/build/
build-web:
    pnpm --dir web run build

# Run Worker typecheck, tests, build, and dry-run deploy (requires built WASM and web bundles)
worker-ci:
    pnpm --dir worker run typecheck
    pnpm --dir worker test
    pnpm --dir worker exec cf build
    pnpm --dir worker exec cf deploy --prebuilt --dry-run

# Run Rust, Nix, TOML, GitHub Actions, and WASM compile checks
ci-rust: lint nixfmt-check tombi actionlint check-wasm test

# Run full local CI checks (Rust + WASM build + Web UI + Worker)
ci: ci-rust build-wasm web-ci worker-ci

# Regenerate CHANGELOG.md using git-cliff (optionally previewing a release tag like 0.2.0)
changelog version="":
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    if [ -n "$ver" ]; then
        ver="${ver#v}"
        git-cliff --tag "v${ver}" -o CHANGELOG.md
    else
        git-cliff --bump -o CHANGELOG.md
    fi

# Bump workspace + worker version and update CHANGELOG.md (does not commit or tag)
bump version:
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    ver="${ver#v}"
    if [[ ! "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
        echo "error: invalid SemVer version '$ver'" >&2
        exit 1
    fi
    node -e '
      const fs = require("fs");
      const ver = process.argv[1];
      const cargo = fs.readFileSync("Cargo.toml", "utf8");
      const updated = cargo.replace(
        /(\[workspace\.package\][\s\S]*?^version = ")[^"]+(")/m,
        `$1${ver}$2`
      );
      if (updated === cargo && !cargo.includes(`version = "${ver}"`)) {
        throw new Error("failed to update workspace.package.version in Cargo.toml");
      }
      fs.writeFileSync("Cargo.toml", updated);
      for (const pkgPath of ["worker/package.json", "web/package.json"]) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
        pkg.version = ver;
        fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
      }
    ' "$ver"
    cargo update --workspace --offline
    git-cliff --tag "v${ver}" -o CHANGELOG.md
    echo "Updated Cargo.toml, Cargo.lock, worker/package.json, web/package.json, and CHANGELOG.md to ${ver}."
    echo "Next: review diff, then run:"
    echo "  git add Cargo.toml Cargo.lock worker/package.json web/package.json CHANGELOG.md"
    echo "  git commit -m \"chore(release): v${ver}\""
    echo "  just tag ${ver}"
    echo "  git push origin main v${ver}"

# Print plain-text release notes for a Tangled annotated tag
tag-notes version="":
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    args=(--latest --strip header)
    if [ -n "$ver" ]; then
        args=(--tag "v${ver#v}" "${args[@]}")
    fi
    git-cliff "${args[@]}" --body 'Release {{{{ version }} ({{{{ timestamp | date(format="%Y-%m-%d") }})
    {% for group, commits in commits | group_by(attribute="group") %}
    {{{{ group | striptags | trim | upper_first }}:
    {% for commit in commits %}- {% if commit.scope %}{{{{ commit.scope }}: {% endif %}{% if commit.breaking %}[breaking] {% endif %}{{{{ commit.message | upper_first }} ({{{{ commit.id | truncate(length=7, end="") }})
    {% endfor %}{% endfor %}'

# Create an annotated release tag with plain-text git-cliff notes (for Tangled /tags)
tag version:
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    ver="${ver#v}"
    just tag-notes "$ver" | git tag -a --cleanup=verbatim "v${ver}" -F -
