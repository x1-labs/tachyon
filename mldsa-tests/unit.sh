#!/usr/bin/env bash
# Rust unit/integration tests and clippy for every crate the ML-DSA work
# touches, plus the stand-alone crates (vault, vault CLI, localnet tool,
# verify-example), the JS SDK tests and a rustfmt check.
#
# Usage: mldsa-tests/unit.sh [test|clippy|js|fmt|standalone|all]   (default all)
# Env: see lib/common.sh. Results: $X1_MLDSA_OUT/unit/.
# Exit status: 1 if any step failed. Test failures are judged by
# py/parse_unit.py: the only accepted failures are tests that failed with
# ENOMEM in the parallel run and passed in the 1-thread re-run. The stable
# workspace rustfmt check is reported but not counted (rustfmt.toml needs
# nightly); with nightly installed it counts.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
WHAT=${1:-all}
OUT="$X1_MLDSA_OUT/unit"
mkdir -p "$OUT"
export CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR" RUST_BACKTRACE=1
cd "$REPO"
git rev-parse HEAD > "$OUT/head.txt" 2>/dev/null || true
log() { echo "[$(ts)] $*" | tee -a "$OUT/progress.log"; }
RC=0
fail() { RC=1; log "FAIL: $*"; }

# Workspace crates changed by the ML-DSA work (git diff --name-only
# origin/v4.1...HEAD, mapped to packages). solana-core's `snapshots`
# integration test is run on its own (it hangs under parallel test threads).
PKGS="solana-core solana-cost-model solana-entry agave-feature-set solana-fee solana-ledger
x1-mldsa-account x1-mldsa-program x1-mldsa-verify solana-perf agave-precompiles
agave-reserved-account-keys solana-rpc solana-rpc-client solana-runtime solana-runtime-transaction
agave-scheduling-utils solana-streamer solana-svm-feature-set solana-syscalls solana-test-validator
x1-mldsa-cli agave-transaction-view agave-validator"
CORE_TESTS="--test fork-selection --test scheduler_cost_adjustment --test unified_scheduler"

pk=(); feats=""
meta=$(cargo metadata --no-deps --format-version 1 --offline 2>/dev/null)
for p in $PKGS; do
  pk+=(-p "$p")
  if echo "$meta" | python3 -c "import json,sys;m=json.load(sys.stdin);sys.exit(0 if any(x['name']=='$p' and 'agave-unstable-api' in x['features'] for x in m['packages']) else 1)"; then
    feats="$feats,$p/agave-unstable-api"
  fi
done
feats=${feats#,}; F=(); [ -n "$feats" ] && F=(--features "$feats")
nocore=(); for p in $PKGS; do [ "$p" = solana-core ] || nocore+=(-p "$p"); done
corefeat=(); [[ ",$feats," == *",solana-core/agave-unstable-api,"* ]] && corefeat=(--features solana-core/agave-unstable-api)
nocorefeat=(); f2=$(echo "$feats" | tr ',' '\n' | grep -v '^solana-core/' | paste -sd, -); [ -n "$f2" ] && nocorefeat=(--features "$f2")

run_tests() {
  log "build tests"
  cargo_locked cargo test --locked "${pk[@]}" "${F[@]}" --lib --bins --tests --no-run > "$OUT/build.log" 2>&1
  local rc=$?; log "build exit $rc"; [ $rc -eq 0 ] || fail "test build"
  log "run tests (all but solana-core tests/snapshots.rs), 4 threads"
  cargo_locked cargo test --locked "${nocore[@]}" "${nocorefeat[@]}" --lib --bins --tests --no-fail-fast -- --test-threads=4 > "$OUT/test.log" 2>&1
  log "test exit $?"
  # shellcheck disable=SC2086
  cargo_locked cargo test --locked -p solana-core "${corefeat[@]}" --lib --bins $CORE_TESTS --no-fail-fast -- --test-threads=4 > "$OUT/test-core.log" 2>&1
  log "core test exit $?"
  cargo_locked cargo test --locked -p solana-core "${corefeat[@]}" --test snapshots -- --test-threads=1 > "$OUT/test-core-snapshots.log" 2>&1
  rc=$?; log "core snapshots (1 thread) exit $rc"; [ $rc -eq 0 ] || fail "solana-core tests/snapshots.rs"
  rm -f "$OUT/rerun.log"
  names=$(cat "$OUT/test.log" "$OUT/test-core.log" | grep -E "^test .* FAILED$" | awk '{print $2}' | sort -u | tr '\n' ' ')
  if [ -n "$names" ]; then
    log "failed in the parallel run, re-running with 1 thread: $names"
    # shellcheck disable=SC2086
    cargo_locked cargo test --locked "${pk[@]}" "${F[@]}" --lib --bins --tests --no-fail-fast -- --test-threads=1 $names > "$OUT/rerun.log" 2>&1
    log "rerun exit $? (which failures are acceptable is decided by parse_unit.py)"
    grep -E "^test .* FAILED$" "$OUT/rerun.log" | tee -a "$OUT/progress.log"
  fi
}

# The stand-alone crates have their own Cargo.lock files with different
# versions of shared dependencies (e.g. solana-address); each gets its own
# target subdirectory so one never links another's stale artifacts.
run_standalone() {
  for v in "" "--features syscall"; do
    tag=${v:+-syscall}
    # shellcheck disable=SC2086
    (cd programs/mldsa-vault && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/mldsa-vault" cargo_locked cargo test --locked $v) > "$OUT/vault$tag-test.log" 2>&1
    rc=$?; log "mldsa-vault test ${v:-default} exit $rc"; [ $rc -eq 0 ] || fail "mldsa-vault test ${v:-default}"
  done
  (cd programs/mldsa-vault-cli && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/mldsa-vault-cli" cargo_locked cargo test --locked) > "$OUT/vault-cli-test.log" 2>&1
  rc=$?; log "mldsa-vault-cli test exit $rc"; [ $rc -eq 0 ] || fail "mldsa-vault-cli test"
  (cd mldsa-tests/localnet-tool && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/localnet-tool" cargo_locked cargo build --locked) > "$OUT/localnet-tool-build.log" 2>&1
  rc=$?; log "localnet-tool build exit $rc"; [ $rc -eq 0 ] || fail "localnet-tool build"
}

run_clippy() {
  log "clippy -D warnings (workspace crates; benches need nightly and are skipped)"
  cargo_locked cargo clippy --locked "${pk[@]}" "${F[@]}" --lib --bins --tests --examples -- -D warnings > "$OUT/clippy.log" 2>&1
  local rc=$?; log "clippy exit $rc"; [ $rc -eq 0 ] || fail "clippy (workspace)"
  for v in "" "--features syscall"; do
    tag=${v:+-syscall}
    # shellcheck disable=SC2086
    (cd programs/mldsa-vault && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/mldsa-vault" cargo_locked cargo clippy --locked --all-targets $v -- -D warnings) > "$OUT/clippy-vault$tag.log" 2>&1
    rc=$?; log "clippy mldsa-vault ${v:-default} exit $rc"; [ $rc -eq 0 ] || fail "clippy mldsa-vault ${v:-default}"
  done
  (cd programs/mldsa-vault-cli && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/mldsa-vault-cli" cargo_locked cargo clippy --locked --all-targets -- -D warnings) > "$OUT/clippy-vault-cli.log" 2>&1
  rc=$?; log "clippy mldsa-vault-cli exit $rc"; [ $rc -eq 0 ] || fail "clippy mldsa-vault-cli"
  (cd mldsa-tests/localnet-tool && CARGO_TARGET_DIR="$X1_MLDSA_TARGET_DIR/localnet-tool" cargo_locked cargo clippy --locked --all-targets -- -D warnings) > "$OUT/clippy-localnet-tool.log" 2>&1
  rc=$?; log "clippy localnet-tool exit $rc"; [ $rc -eq 0 ] || fail "clippy localnet-tool"
}

run_js() {
  (cd tools/mldsa-js && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm test) > "$OUT/js-test.log" 2>&1
  local rc=$?
  log "mldsa-js npm test exit $rc ($(grep -E '^ℹ (pass|fail)' "$OUT/js-test.log" | tr '\n' ' '))"
  [ $rc -eq 0 ] || fail "mldsa-js npm test"
}

run_fmt() {
  # rustfmt.toml uses nightly-only options; use nightly when installed.
  if rustup toolchain list 2>/dev/null | grep -q nightly; then
    cargo +nightly fmt --all --check > "$OUT/fmt.log" 2>&1
    rc=$?; log "fmt (nightly) exit $rc"; [ $rc -eq 0 ] || fail "rustfmt (nightly)"
  else
    cargo fmt --all --check > "$OUT/fmt.log" 2>&1
    log "fmt (stable; inconclusive, not counted: rustfmt.toml needs nightly) exit $?"
  fi
  for d in programs/mldsa-vault programs/mldsa-vault-cli mldsa-tests/localnet-tool; do
    (cd "$d" && cargo fmt --check) >> "$OUT/fmt.log" 2>&1
    rc=$?; log "fmt $d exit $rc"; [ $rc -eq 0 ] || fail "rustfmt $d"
  done
}

case $WHAT in
  test) run_tests ;;
  standalone) run_standalone ;;
  clippy) run_clippy ;;
  js) run_js ;;
  fmt) run_fmt ;;
  all) run_tests; run_standalone; run_clippy; run_js; run_fmt ;;
  *) echo "usage: $0 [test|clippy|js|fmt|standalone|all]"; exit 2 ;;
esac
if [ "$WHAT" = test ] || [ "$WHAT" = standalone ] || [ "$WHAT" = all ]; then
  python3 "$MLDSA_TESTS_DIR/py/parse_unit.py" "$OUT" > "$OUT/summary.txt" 2>&1 || fail "unit tests (see $OUT/summary.txt)"
fi
log "DONE $WHAT exit $RC"
exit "$RC"
