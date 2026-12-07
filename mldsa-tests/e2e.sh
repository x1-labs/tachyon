#!/usr/bin/env bash
# ML-DSA localnet e2e: the feature-gate matrix, one tachyon-test-validator at a
# time (stopped after every run), real transactions over JSON-RPC, and a
# getTransaction capture (json / jsonParsed / base64) of every landed tx.
#
# Usage: mldsa-tests/e2e.sh [run ...]
#   runs: on mldsa87-off tx8k-off accts-off all-off register-on register-mldsa87-off
#   (default: all seven). Build first with mldsa-tests/build.sh.
# Exit status: 0 only if every row of every run passed (summarize_e2e.py) and
# no validator is left running.
# Env: see lib/common.sh (X1_MLDSA_E2E_LOCK serializes validators per host).
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"

if [ -n "$X1_MLDSA_E2E_LOCK" ] && [ -z "${X1_MLDSA_E2E_LOCKED:-}" ]; then
  export X1_MLDSA_E2E_LOCKED=1
  exec flock "$X1_MLDSA_E2E_LOCK" "$0" "$@"
fi

RUNS=${*:-"on mldsa87-off tx8k-off accts-off all-off register-on register-mldsa87-off"}
OUT="$X1_MLDSA_OUT/e2e"
EXPLORER="$X1_MLDSA_OUT/explorer"
mkdir -p "$OUT" "$EXPLORER" "$X1_MLDSA_LEDGER_ROOT"
for b in "$VALIDATOR_BIN" "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$VAULT_E2E" "$VAULT_SO_DEFAULT" "$VAULT_SO_SYSCALL"; do
  [ -x "$b" ] || [ -f "$b" ] || { echo "missing $b (run mldsa-tests/build.sh)"; exit 2; }
done
if pgrep -f tachyon-test-validator >/dev/null; then
  echo "a tachyon-test-validator is already running on this host; refusing to start another"; exit 2
fi
rm -rf "$X1_MLDSA_KEYS_DIR"; mkdir -p -m 700 "$X1_MLDSA_KEYS_DIR"

PROGS=(--bpf-program "$V0" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example.so"
       --upgradeable-program "$V3" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example_v3.so" "$UPGRADE_AUTH"
       --upgradeable-program "$VAULT_DEFAULT_ID" "$VAULT_SO_DEFAULT" "$UPGRADE_AUTH"
       --upgradeable-program "$VAULT_SYSCALL_ID" "$VAULT_SO_SYSCALL" "$UPGRADE_AUTH")

PROGS_DEFAULT_VAULT_ONLY=(--upgradeable-program "$VAULT_DEFAULT_ID" "$VAULT_SO_DEFAULT" "$UPGRADE_AUTH")
RUN_PROGS=("${PROGS[@]}")

PID=
stop_validator() {
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    for _ in $(seq 1 60); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
    kill -9 "$PID" 2>/dev/null || true
  fi
  PID=
}
cleanup() { stop_validator; rm -rf "$X1_MLDSA_KEYS_DIR"; }
trap cleanup EXIT

start_validator() { # run-label [validator args]
  local label=$1; shift
  LEDGER="$X1_MLDSA_LEDGER_ROOT/$label"
  rm -rf "$LEDGER"; mkdir -p "$LEDGER"
  echo "tachyon-test-validator --ledger <ledger> --bind-address 127.0.0.1 --rpc-port $X1_MLDSA_RPC_PORT ... ${RUN_PROGS[*]} $*" \
    | sed "s#$REPO/##g; s#$X1_MLDSA_SBF_TARGET_DIR#<sbf-target>#g" > "$OUT/validator-cmd-$label.txt"
  RUST_LOG="warn,solana_metrics=info,solana_cost_model=info" \
  "$VALIDATOR_BIN" --ledger "$LEDGER" --bind-address 127.0.0.1 \
    --rpc-port "$X1_MLDSA_RPC_PORT" --faucet-port "$X1_MLDSA_FAUCET_PORT" --gossip-port "$X1_MLDSA_GOSSIP_PORT" \
    --dynamic-port-range "$X1_MLDSA_DYNAMIC_PORTS" --limit-ledger-size 200000 \
    "${RUN_PROGS[@]}" "$@" > "$OUT/validator-$label.out" 2>&1 &
  PID=$!
  for _ in $(seq 1 180); do
    if rpc getHealth | grep -q '"ok"'; then echo "[$(ts)] [$label] validator up"; sleep 3; return 0; fi
    kill -0 "$PID" 2>/dev/null || { echo "[$label] validator exited"; tail -20 "$OUT/validator-$label.out"; return 1; }
    sleep 1
  done
  return 1
}

collect() { # run-label
  grep -h "cost_tracker_stats" "$LEDGER"/validator*.log "$OUT/validator-$1.out" 2>/dev/null | tail -50 > "$OUT/cost-$1.txt" || true
  rpc getVersion > "$OUT/version-$1.json" || true
  for f in $G_TX_V1 $G_TX_V1_8K $G_PRECOMPILE $G_ACCOUNTS $G_FEE_MODEL $G_SYSCALL $G_MLDSA_87; do
    rpc getAccountInfo "[\"$f\",{\"encoding\":\"base64\"}]" \
      | python3 -c "import sys,json; v=json.load(sys.stdin)['result']['value']; print('$f', 'active' if v else 'inactive')"
  done > "$OUT/features-$1.txt" 2>&1 || true
}

RUN=
status() { echo "$(ts) [$RUN] $*" >> "$OUT/rows.log"; }

check() { # run-label id pass(0/1) scenario expect details: one checked row in checks-<run>.jsonl
  python3 -c 'import json,sys; print(json.dumps({"id": sys.argv[1], "pass": sys.argv[2] == "1", "scenario": sys.argv[3], "expect": sys.argv[4], "details": sys.argv[5]}))' \
    "$2" "$3" "$4" "$5" "$6" >> "$OUT/checks-$1.jsonl"
}

# Start a validator that is expected to refuse to start; pass if it exits
# within 120 s and its output contains <needle>. It is never left running.
expect_start_failure() { # run-label id needle scenario [validator args]
  local run=$1 id=$2 needle=$3 scenario=$4; shift 4
  local label="$run-$id"
  LEDGER="$X1_MLDSA_LEDGER_ROOT/$label"; rm -rf "$LEDGER"; mkdir -p "$LEDGER"
  "$VALIDATOR_BIN" --ledger "$LEDGER" --bind-address 127.0.0.1 \
    --rpc-port "$X1_MLDSA_RPC_PORT" --faucet-port "$X1_MLDSA_FAUCET_PORT" --gossip-port "$X1_MLDSA_GOSSIP_PORT" \
    --dynamic-port-range "$X1_MLDSA_DYNAMIC_PORTS" "${RUN_PROGS[@]}" "$@" > "$OUT/validator-$label.out" 2>&1 &
  PID=$!
  local exited=0
  for _ in $(seq 1 120); do kill -0 "$PID" 2>/dev/null || { exited=1; break; }; sleep 1; done
  stop_validator
  local found=0; grep -qF "$needle" "$OUT/validator-$label.out" && found=1
  local line; line=$(grep -F "$needle" "$OUT/validator-$label.out" | head -1 | cut -c1-200)
  check "$run" "$id" "$([ $exited = 1 ] && [ $found = 1 ] && echo 1 || echo 0)" "$scenario" \
    "validator refuses to start with: $needle" "exited=$exited; $line"
  status "$run $id expected-start-failure exited=$exited found=$found"
}

accounts() { # run-label mode
  "$E2E_ACCOUNTS" --url "$URL" --mode "$2" --keys-dir "$X1_MLDSA_KEYS_DIR/$1" --out "$OUT/accounts-$1.jsonl" \
    > "$OUT/accounts-$1.log" 2>&1
  status "$1 accounts mode=$2 exit=$?"
}

TOOL_OUT=
tool() { # row-label program level scenarios [extra]
  local label=$1 prog=$2 level=$3 sc=$4; shift 4
  "$LOCALNET_TOOL" --url "$URL" --label "$label" --program "$prog" --level "$level" --out "$TOOL_OUT" \
    --scenarios "$sc" "$@" >> "${TOOL_OUT%.jsonl}.log" 2>&1
  status "$label tool level=$level exit=$?"
}

vault() { # run-label row program cu-limit [driver args]
  local run=$1 row=$2 prog=$3 cu=$4; shift 4
  local d="$OUT/vault-$run-$row"; mkdir -p "$d"
  "$VAULT_E2E" --url "$URL" --program-id "$prog" --cu-limit "$cu" --cluster "$X1_MLDSA_VAULT_CLUSTER" \
    --out-dir "$d" "$@" > "$d/driver.log" 2>&1
  status "$run vault-$row exit=$?"
}

capture() { # run-label files...
  local run=$1; shift
  python3 "$MLDSA_TESTS_DIR/py/capture.py" "$run" "$URL" "$EXPLORER/$run" "$@" >> "$OUT/capture.log" 2>&1
}

ALL44=precompile,precompile-bad-sig,precompile-wrong-message,zero-sig,zero-cu,v1-cbix,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-bad-mldsa
ALL87=precompile,precompile-bad-sig,precompile-wrong-message,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-32
# Vault CU limits: built-in verifier up to ~1.07M (RotateKey); syscall build ~20-50k.
CU_DEFAULT=1400000
CU_SYSCALL=200000

for RUN in $RUNS; do
  TOOL_OUT="$OUT/tool-$RUN.jsonl"; rm -f "$TOOL_OUT" "${TOOL_OUT%.jsonl}.log" "$OUT/accounts-$RUN".* "$OUT/checks-$RUN.jsonl"
  # Forget this run's rows from an earlier invocation.
  [ -f "$OUT/rows.log" ] && sed -i "/ \[$RUN\] /d" "$OUT/rows.log"
  rm -rf "$OUT/vault-$RUN-"* "$EXPLORER/$RUN"
  case $RUN in
    on)
      start_validator on || { status "on validator failed"; stop_validator; continue; }
      accounts on on
      tool on-v0-44 "$V0" 44 "$ALL44"
      tool on-v0-87 "$V0" 87 "$ALL87"
      tool on-v3-44 "$V3" 44 register,syscall-only,syscall-only-bad-sig
      tool on-v3-87 "$V3" 87 register,syscall-only,syscall-only-bad-sig
      vault on 44-default "$VAULT_DEFAULT_ID" $CU_DEFAULT
      vault on 44-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL
      vault on 87-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL --scenario mldsa87
      ;;
    mldsa87-off)
      start_validator mldsa87-off --deactivate-feature "$G_MLDSA_87" || { status "mldsa87-off validator failed"; stop_validator; continue; }
      accounts mldsa87-off mldsa87-off
      tool m87off-v0-44 "$V0" 44 precompile,register,syscall-only
      tool m87off-v0-87 "$V0" 87 precompile,register --expect-reject
      tool m87off-v3-87 "$V3" 87 register --expect-reject
      vault mldsa87-off 44-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL
      vault mldsa87-off 87-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL --scenario mldsa87 --mldsa87-gate off
      ;;
    tx8k-off)
      start_validator tx8k-off --deactivate-feature "$G_TX_V1_8K" || { status "tx8k-off validator failed"; stop_validator; continue; }
      accounts tx8k-off tx8k-off
      tool tx8koff-v0-44 "$V0" 44 precompile,register,syscall-only
      tool tx8koff-v0-87 "$V0" 87 precompile,register,syscall-only --expect-reject-for precompile,syscall-only
      vault tx8k-off 44-default "$VAULT_DEFAULT_ID" $CU_DEFAULT --tx-8k off
      vault tx8k-off 87-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL --scenario mldsa87 --tx-8k off
      ;;
    accts-off)
      start_validator accts-off --deactivate-feature "$G_ACCOUNTS" || { status "accts-off validator failed"; stop_validator; continue; }
      accounts accts-off accts-off
      tool acctsoff-v0-44 "$V0" 44 precompile,register,syscall-only
      tool acctsoff-v0-87 "$V0" 87 precompile
      vault accts-off 44-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL
      vault accts-off 87-syscall "$VAULT_SYSCALL_ID" $CU_SYSCALL --scenario mldsa87
      ;;
    all-off)
      # Every ML-DSA gate off (precompile, syscall, fee model, accounts, -87,
      # 8 KB); enable_tx_v1 stays on so each ML-DSA gate has to refuse on its
      # own (with v1 off too, every ML-DSA transaction is refused earlier as
      # an unsupported version or too large; bank and RPC tests cover that).
      ALLOFF=(--deactivate-feature "$G_PRECOMPILE" --deactivate-feature "$G_SYSCALL"
              --deactivate-feature "$G_FEE_MODEL" --deactivate-feature "$G_ACCOUNTS"
              --deactivate-feature "$G_MLDSA_87" --deactivate-feature "$G_TX_V1_8K")
      # 1. Programs that call sol_mldsa_verify (verify-example, the vault's
      #    syscall build) cannot be loaded while the syscall does not exist:
      #    the validator refuses its genesis programs.
      RUN_PROGS=("${PROGS[@]}")
      expect_start_failure all-off S1 "Unresolved symbol (sol_mldsa_verify)" \
        "all ML-DSA gates OFF: genesis programs that call sol_mldsa_verify are refused" "${ALLOFF[@]}"
      # 2. The run proper, with only the default-build vault (its own
      #    ML-DSA-44 verifier; it needs v1 transactions, no ML-DSA gate).
      RUN_PROGS=("${PROGS_DEFAULT_VAULT_ONLY[@]}")
      start_validator all-off "${ALLOFF[@]}" || { status "all-off validator failed"; stop_validator; RUN_PROGS=("${PROGS[@]}"); continue; }
      RUN_PROGS=("${PROGS[@]}")
      accounts all-off all-off
      # The precompile scenario is a precompile instruction alone (no program).
      tool alloff-44 "$V0" 44 precompile --expect-reject
      tool alloff-87 "$V0" 87 precompile --expect-reject
      # Precompile-mode step is > 4 KB and refused, as with tx8k-off.
      vault all-off 44-default "$VAULT_DEFAULT_ID" $CU_DEFAULT --tx-8k off
      ;;
    register-on)
      start_validator register-on || { status "register-on validator failed"; stop_validator; continue; }
      tool reg-on-v0-44 "$V0" 44 register,syscall-only
      tool reg-on-v3-44 "$V3" 44 register,syscall-only
      tool reg-on-v0-87 "$V0" 87 register,syscall-only
      tool reg-on-v3-87 "$V3" 87 register,syscall-only
      ;;
    register-mldsa87-off)
      start_validator register-mldsa87-off --deactivate-feature "$G_MLDSA_87" || { status "register-mldsa87-off validator failed"; stop_validator; continue; }
      tool reg-m87off-v0-44 "$V0" 44 register,syscall-only
      tool reg-m87off-v0-87 "$V0" 87 register --expect-reject
      tool reg-m87off-v3-87 "$V3" 87 register --expect-reject
      ;;
    *) echo "unknown run $RUN"; continue ;;
  esac
  sleep 3; collect "$RUN"
  capture "$RUN" "$OUT/accounts-$RUN.jsonl" "$TOOL_OUT" "$OUT"/vault-"$RUN"-*/results.json
  stop_validator
  status "$RUN done"
done
rm -rf "$X1_MLDSA_KEYS_DIR"
python3 "$MLDSA_TESTS_DIR/py/summarize_e2e.py" "$X1_MLDSA_OUT" | tee "$X1_MLDSA_OUT/e2e-summary.txt"
rc=${PIPESTATUS[0]}
if pgrep -f tachyon-test-validator >/dev/null; then
  echo "WARNING: a tachyon-test-validator is still running"; rc=1
fi
echo "e2e finished (exit $rc)"
exit "$rc"
