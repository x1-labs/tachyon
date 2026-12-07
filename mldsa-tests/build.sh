#!/usr/bin/env bash
# Build everything the e2e runs need (release):
#   tachyon-test-validator, the mldsa_e2e_full example (native accounts),
#   mldsa-localnet-tool (precompile / syscall / register / hybrid scenarios),
#   mldsa-vault-e2e (vault driver) and both SBF builds of the vault program.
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
step "localnet tool"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR/localnet-tool" cargo_locked cargo build --locked --release \
  --manifest-path "$MLDSA_TESTS_DIR/localnet-tool/Cargo.toml" > "$L/localnet-tool.log" 2>&1
step "vault e2e driver"
CARGO_TARGET_DIR="$X1_MLDSA_REL_TARGET_DIR/vault-cli" cargo_locked cargo build --locked --release \
  --manifest-path "$REPO/programs/mldsa-vault-cli/Cargo.toml" > "$L/vault-cli.log" 2>&1
step "vault SBF (default + syscall), cluster $X1_MLDSA_VAULT_CLUSTER"
(
  cd "$REPO/programs/mldsa-vault"
  export CARGO_TARGET_DIR="$X1_MLDSA_SBF_TARGET_DIR"
  # shellcheck disable=SC2086
  cargo_locked $X1_MLDSA_CARGO_BUILD_SBF --arch v3 --sbf-out-dir "$X1_MLDSA_SBF_TARGET_DIR/deploy-default" -- --locked
  # shellcheck disable=SC2086
  cargo_locked $X1_MLDSA_CARGO_BUILD_SBF --arch v3 --features syscall --sbf-out-dir "$X1_MLDSA_SBF_TARGET_DIR/deploy-syscall" -- --locked
) > "$L/vault-sbf.log" 2>&1
sha256sum "$VALIDATOR_BIN" "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$VAULT_E2E" "$VAULT_SO_DEFAULT" "$VAULT_SO_SYSCALL" \
  "$VERIFY_EXAMPLE_DIR"/x1_mldsa_verify_example*.so | sed "s#$X1_MLDSA_REL_TARGET_DIR#<rel-target>#; s#$X1_MLDSA_SBF_TARGET_DIR#<sbf-target>#; s#$REPO/##" > "$L/sha256.txt"
step "BUILD-DONE"
