#!/usr/bin/env bash
# ML-DSA localnet e2e: the feature-gate matrix, one tachyon-test-validator at a
# time (stopped after every run), real transactions over JSON-RPC, and a
# getTransaction capture (json / jsonParsed / base64) of every landed tx.
#
# Usage: mldsa-tests/e2e.sh [run ...]
#   runs: on mldsa87-off tx8k-off accts-off fee-off all-off none tx-v1-only
#         register-on register-mldsa87-off identity-on identity-off
#   (default: all twelve). Build first with mldsa-tests/build.sh.
# Exit status: 0 only if every row of every run passed (summarize_e2e.py) and
# no validator is left running.
# Env: see lib/common.sh (X1_MLDSA_E2E_LOCK serializes validators per host).
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"

if [ -n "$X1_MLDSA_E2E_LOCK" ] && [ -z "${X1_MLDSA_E2E_LOCKED:-}" ]; then
  export X1_MLDSA_E2E_LOCKED=1
  exec flock "$X1_MLDSA_E2E_LOCK" "$0" "$@"
fi

RUNS=${*:-"on mldsa87-off tx8k-off accts-off fee-off all-off none tx-v1-only register-on register-mldsa87-off identity-on identity-off"}
OUT="$X1_MLDSA_OUT/e2e"
EXPLORER="$X1_MLDSA_OUT/explorer"
mkdir -p "$OUT" "$EXPLORER" "$X1_MLDSA_LEDGER_ROOT"
for b in "$VALIDATOR_BIN" "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$MLDSA_CLI"; do
  [ -x "$b" ] || [ -f "$b" ] || { echo "missing $b (run mldsa-tests/build.sh)"; exit 2; }
done
if pgrep -f tachyon-test-validator >/dev/null; then
  echo "a tachyon-test-validator is already running on this host; refusing to start another"; exit 2
fi
rm -rf "$X1_MLDSA_KEYS_DIR"; mkdir -p -m 700 "$X1_MLDSA_KEYS_DIR"

PROGS=(--bpf-program "$V0" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example.so"
       --upgradeable-program "$V3" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example_v3.so" "$UPGRADE_AUTH")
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
    | sed "s#$REPO/##g" > "$OUT/validator-cmd-$label.txt"
  RUST_LOG="warn,solana_metrics=info,solana_cost_model=info,solana_core::mldsa_identity_service=info" \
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
  for f in $G_TX_V1 $G_X1_TX_V1_FEES $G_TX_V1_8K $G_PRECOMPILE $G_ACCOUNTS $G_FEE_MODEL $G_SYSCALL $G_MLDSA_87 $G_IDENTITY_BINDING; do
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

capture() { # run-label files...
  local run=$1; shift
  python3 "$MLDSA_TESTS_DIR/py/capture.py" "$run" "$URL" "$EXPLORER/$run" "$@" >> "$OUT/capture.log" 2>&1
}

ALL44=precompile,precompile-bad-sig,precompile-wrong-message,zero-sig,zero-cu,v1-cbix,legacy-precompile,v0-precompile,reserved-context,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-bad-mldsa
ALL87=precompile,precompile-bad-sig,precompile-wrong-message,reserved-context,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-32

# checked row: every legacy / v0 precompile row of a tool run was refused by
# simulation with UnsupportedVersion and never landed.
check_v1_only() { # run-label id tool-row-label-prefix
  local res
  res=$(python3 - "$TOOL_OUT" "$3" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
rows = [r for r in rows if str(r.get("validator", "")).startswith(sys.argv[2])
        and r.get("scenario") in ("legacy-precompile", "v0-precompile")]
ok = len(rows) == 2 and all("UnsupportedVersion" in str(r.get("simulate", {}).get("err"))
                            and r.get("ok") is not True for r in rows)
print(("1 " if ok else "0 ") + "; ".join(f"{r['scenario']}: simulate={r.get('simulate')} landed={r.get('ok')}" for r in rows))
PY
)
  check "$1" "$2" "${res%% *}" "ML-DSA precompile instruction in legacy and v0 transactions"     "refused (UnsupportedVersion), never lands, no fee" "${res#* }"
}

for RUN in $RUNS; do
  TOOL_OUT="$OUT/tool-$RUN.jsonl"; rm -f "$TOOL_OUT" "${TOOL_OUT%.jsonl}.log" "$OUT/accounts-$RUN".* "$OUT/checks-$RUN.jsonl"
  # Forget this run's rows from an earlier invocation.
  [ -f "$OUT/rows.log" ] && sed -i "/ \[$RUN\] /d" "$OUT/rows.log"
  rm -rf "$EXPLORER/$RUN"
  case $RUN in
    on)
      start_validator on || { status "on validator failed"; stop_validator; continue; }
      accounts on on
      tool on-v0-44 "$V0" 44 "$ALL44"
      tool on-v0-87 "$V0" 87 "$ALL87"
      tool on-v3-44 "$V3" 44 register,syscall-only,syscall-only-bad-sig
      tool on-v3-87 "$V3" 87 register,syscall-only,syscall-only-bad-sig
      check_v1_only on V1 on-v0-44
      ;;
    mldsa87-off)
      start_validator mldsa87-off --deactivate-feature "$G_MLDSA_87" || { status "mldsa87-off validator failed"; stop_validator; continue; }
      accounts mldsa87-off mldsa87-off
      tool m87off-v0-44 "$V0" 44 precompile,register,syscall-only
      tool m87off-v0-87 "$V0" 87 precompile,register --expect-reject
      tool m87off-v3-87 "$V3" 87 register --expect-reject
      ;;
    tx8k-off)
      start_validator tx8k-off --deactivate-feature "$G_TX_V1_8K" || { status "tx8k-off validator failed"; stop_validator; continue; }
      accounts tx8k-off tx8k-off
      tool tx8koff-v0-44 "$V0" 44 precompile,register,syscall-only
      tool tx8koff-v0-87 "$V0" 87 precompile,register,syscall-only --expect-reject-for precompile,syscall-only
      ;;
    accts-off)
      start_validator accts-off --deactivate-feature "$G_ACCOUNTS" || { status "accts-off validator failed"; stop_validator; continue; }
      accounts accts-off accts-off
      tool acctsoff-v0-44 "$V0" 44 precompile,register,syscall-only
      tool acctsoff-v0-87 "$V0" 87 precompile
      ;;
    fee-off)
      # Precompile on, fee model off: v1 ML-DSA transactions are priced by the
      # v1 fee rules (enable_x1_tx_v1_fees), legacy / v0 transactions with a
      # precompile instruction are refused (v1 only).
      start_validator fee-off --deactivate-feature "$G_FEE_MODEL" || { status "fee-off validator failed"; stop_validator; continue; }
      tool feeoff-v0-44 "$V0" 44 precompile,v1-cbix,zero-sig,legacy-precompile,v0-precompile,reserved-context
      tool feeoff-v0-87 "$V0" 87 precompile,reserved-context
      check_v1_only fee-off V1 feeoff-v0-44
      ;;
    all-off)
      # Every ML-DSA gate off (precompile, syscall, fee model, accounts, -87,
      # 8 KB); enable_tx_v1 stays on so each ML-DSA gate has to refuse on its
      # own (with v1 off too, every ML-DSA transaction is refused earlier as
      # an unsupported version or too large; bank and RPC tests cover that).
      ALLOFF=(--deactivate-feature "$G_PRECOMPILE" --deactivate-feature "$G_SYSCALL"
              --deactivate-feature "$G_FEE_MODEL" --deactivate-feature "$G_ACCOUNTS"
              --deactivate-feature "$G_MLDSA_87" --deactivate-feature "$G_TX_V1_8K")
      # 1. Programs that call sol_mldsa_verify (verify-example) cannot be
      #    loaded while the syscall does not exist: the validator refuses its
      #    genesis programs.
      RUN_PROGS=("${PROGS[@]}")
      expect_start_failure all-off S1 "Unresolved symbol (sol_mldsa_verify)" \
        "all ML-DSA gates OFF: genesis programs that call sol_mldsa_verify are refused" "${ALLOFF[@]}"
      # 2. The run proper, with no genesis programs.
      RUN_PROGS=()
      start_validator all-off "${ALLOFF[@]}" || { status "all-off validator failed"; stop_validator; RUN_PROGS=("${PROGS[@]}"); continue; }
      RUN_PROGS=("${PROGS[@]}")
      accounts all-off all-off
      # The precompile scenario is a precompile instruction alone (no program).
      tool alloff-44 "$V0" 44 precompile,legacy-precompile --expect-reject
      tool alloff-87 "$V0" 87 precompile --expect-reject
      ;;
    none|tx-v1-only)
      # none: every gate off (enable_tx_v1, enable_x1_tx_v1_fees and the six
      # ML-DSA / 8 KB gates), the state this binary ships in.
      # tx-v1-only: enable_tx_v1 alone (enable_x1_tx_v1_fees and every ML-DSA
      # gate off): v1 is not accepted without the v1 fee gate.
      # In both: native ML-DSA and Ed25519 v1 transfers refused, the
      # precompile refused, Ed25519 legacy transfers work as before. No
      # genesis programs (they call sol_mldsa_verify, see all-off).
      V1OFF=(--deactivate-feature "$G_X1_TX_V1_FEES" --deactivate-feature "$G_PRECOMPILE"
             --deactivate-feature "$G_SYSCALL" --deactivate-feature "$G_FEE_MODEL"
             --deactivate-feature "$G_ACCOUNTS" --deactivate-feature "$G_MLDSA_87"
             --deactivate-feature "$G_TX_V1_8K")
      [ "$RUN" = none ] && V1OFF+=(--deactivate-feature "$G_TX_V1")
      RUN_PROGS=()
      start_validator "$RUN" "${V1OFF[@]}" || { status "$RUN validator failed"; stop_validator; RUN_PROGS=("${PROGS[@]}"); continue; }
      RUN_PROGS=("${PROGS[@]}")
      accounts "$RUN" "$RUN"
      tool "$RUN-44" "$V0" 44 precompile,legacy-precompile --expect-reject
      tool "$RUN-87" "$V0" 87 precompile --expect-reject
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
    identity-on|identity-off)
      # ML-DSA validator identity key (--mldsa-identity). identity-on: the
      # binding gate active (as every gate in the test validator), the
      # binding is published to gossip, assembled, verified (AWS-LC) and
      # cached, and transactions work as before. identity-off: the gate
      # deactivated, the key is loaded and checked but nothing is published.
      # Both: a non-ML-DSA key file stops the validator at start-up.
      IDKEY="$X1_MLDSA_KEYS_DIR/$RUN-identity.json"
      mkdir -p -m 700 "$X1_MLDSA_KEYS_DIR"
      "$MLDSA_CLI" identity-keygen --out "$IDKEY" > "$OUT/identity-keygen-$RUN.txt" 2>&1
      short=$(sed -n 's/^identity key: //p' "$OUT/identity-keygen-$RUN.txt")
      IDARGS=(--mldsa-identity "$IDKEY")
      [ "$RUN" = identity-off ] && IDARGS+=(--deactivate-feature "$G_IDENTITY_BINDING")
      EDKEY="$X1_MLDSA_KEYS_DIR/$RUN-ed25519.json"
      "$MLDSA_CLI" ed25519-keygen --out "$EDKEY" > /dev/null 2>&1
      expect_start_failure "$RUN" I0 "Error: ML-DSA identity key" \
        "--mldsa-identity with an Ed25519 keypair file" --mldsa-identity "$EDKEY"
      start_validator "$RUN" "${IDARGS[@]}" || { status "$RUN validator failed"; stop_validator; continue; }
      accounts "$RUN" on
      sleep 5
      # The validator log (validator.log may be a link to validator-<ts>.log).
      log="$OUT/identity-log-$RUN.txt"
      cat "$(ls "$LEDGER"/validator*.log | head -1)" "$OUT/validator-$RUN.out" 2>/dev/null \
        | grep -E "ML-DSA identity|mldsa_identity" > "$log"
      loaded=$(grep -c "ML-DSA identity key $short (ML-DSA-87) loaded" "$log")
      published=$(grep -c "published ML-DSA identity binding $short" "$log")
      verified=$(grep -c "verified ML-DSA identity binding: .* -> $short" "$log")
      refused=$(grep -c "ML-DSA identity binding of .* refused" "$log")
      check "$RUN" I1 "$([ "$loaded" -ge 1 ] && echo 1 || echo 0)" "--mldsa-identity <ML-DSA-87 key file>" \
        "key loaded and checked, short form logged ($short)" "loaded lines=$loaded"
      if [ "$RUN" = identity-on ]; then
        check "$RUN" I2 "$([ "$published" -ge 1 ] && echo 1 || echo 0)" "enable_mldsa_identity_binding active" \
          "binding published in gossip (8 chunks)" "$(grep -m1 "published ML-DSA identity binding" "$log" | sed 's/.*published/published/' | cut -c1-160)"
        check "$RUN" I3 "$([ "$verified" -ge 1 ] && [ "$refused" = 0 ] && echo 1 || echo 0)" "binding read back from gossip" \
          "assembled, verified (AWS-LC), cached; nothing refused" "verified=$verified refused=$refused"
      else
        check "$RUN" I2 "$([ "$published" = 0 ] && [ "$verified" = 0 ] && echo 1 || echo 0)" "enable_mldsa_identity_binding inactive" \
          "nothing published or accepted" "published=$published verified=$verified"
      fi
      ;;
    *) echo "unknown run $RUN"; continue ;;
  esac
  sleep 3; collect "$RUN"
  capture "$RUN" "$OUT/accounts-$RUN.jsonl" "$TOOL_OUT"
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
