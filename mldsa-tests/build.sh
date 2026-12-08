#!/usr/bin/env bash
# Build everything the e2e runs need (release):
#   tachyon-test-validator, the mldsa_e2e_full example (native accounts),
#   and mldsa-localnet-tool (precompile / syscall / register / hybrid scenarios).
# Usage: mldsa-tests/build.sh   (env: see lib/common.sh)
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
export CARGO_PROFILE_RELEASE_DEBUG=${CARGO_PROFILE_RELEASE_DEBUG:-0}
export CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}
mkdir -p "$X1_MLDSA_OUT/build"
L="$X1_MLDSA_OUT/build"
cd "$REPO"
git rev-parse HEAD > "$L/head.txt" 2>/dev/null || true

step() { echo "[$(ts)] $*" | tee -a "$L/build.log"; }

step "validator"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR" cargo_locked cargo build --locked --release \
  -p agave-validator --bin tachyon-test-validator > "$L/validator.log" 2>&1
step "mldsa_e2e_full example"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR" cargo_locked cargo build --locked --release \
  -p x1-mldsa-account --example mldsa_e2e_full > "$L/example.log" 2>&1
step "mldsa-cli"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR" cargo_locked cargo build --locked --release \
  -p x1-mldsa-cli --bin mldsa-cli > "$L/mldsa-cli.log" 2>&1
step "ledger-tool (replay checks of the anchor runs)"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR" cargo_locked cargo build --locked --release \
  --manifest-path dev-bins/Cargo.toml -p agave-ledger-tool --bin agave-ledger-tool > "$L/ledger-tool.log" 2>&1
step "localnet tool"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR/localnet-tool" cargo_locked cargo build --locked --release \
  --manifest-path "$MLDSA_TESTS_DIR/localnet-tool/Cargo.toml" > "$L/localnet-tool.log" 2>&1
sha256sum "$VALIDATOR_BIN" "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$MLDSA_CLI" "$LEDGER_TOOL" \
  "$VERIFY_EXAMPLE_DIR"/x1_mldsa_verify_example*.so | sed "s#$X1_MLDSA_REL_TARGET_DIR#<rel-target>#; s#$REPO/##" > "$L/sha256.txt"
step "BUILD-DONE"
