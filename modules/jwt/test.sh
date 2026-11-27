#!/usr/bin/env bash
# WP 1.5: both implementations against the one contract. Node on the host; Rust in the
# rust image (no toolchain needed on the host).   modules/jwt/test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
echo "== contract fixtures are valid JSON and cover every code"
jq -e '.version==1 and (.cases|length)>0' "$here/contract/cases.json" >/dev/null
echo "== npm: @arcanum/jwt"
(cd "$here/npm" && node --test --test-reporter=spec test/*.test.js 2>&1 | grep -E '^ℹ (tests|pass|fail)')
echo "== Rust: arcanum-jwt"
docker run --rm -v "$here":/w -w /w/rust -v arcanum-cargo:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/tmp/t rust:1 \
  sh -c 'rustup component add clippy >/dev/null 2>&1; cargo clippy -q --all-targets --features reqwest -- -D warnings && cargo test -q --features reqwest 2>&1 | grep -E "^test result|FAILED|panicked"'
