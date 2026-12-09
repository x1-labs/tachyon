#!/usr/bin/env bash
# ML-DSA localnet e2e: the feature-gate matrix, one tachyon-test-validator at a
# time (stopped after every run), real transactions over JSON-RPC, and a
# getTransaction capture (json / jsonParsed / base64) of every landed tx.
#
# Usage: mldsa-tests/e2e.sh [run ...]
#   runs: on mldsa87-off tx8k-off accts-off fee-off all-off none tx-v1-only
#         register-on register-mldsa87-off identity-on identity-off
#         anchor-on anchor-nokey anchor-off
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

RUNS=${*:-"on mldsa87-off tx8k-off accts-off fee-off all-off none tx-v1-only register-on register-mldsa87-off identity-on identity-off anchor-on anchor-nokey anchor-off"}
OUT="$X1_MLDSA_OUT/e2e"
EXPLORER="$X1_MLDSA_OUT/explorer"
mkdir -p "$OUT" "$EXPLORER" "$X1_MLDSA_LEDGER_ROOT"
for b in "$VALIDATOR_BIN" "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$MLDSA_CLI" "$LEDGER_TOOL"; do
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
  RUST_LOG="warn,solana_metrics=info,solana_cost_model=info,solana_core::mldsa_identity_service=info,solana_turbine::broadcast_stage::standard_broadcast_run=info" \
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
  for f in $G_TX_V1 $G_X1_TX_V1_FEES $G_TX_V1_8K $G_PRECOMPILE $G_ACCOUNTS $G_FEE_MODEL $G_SYSCALL $G_MLDSA_87 $G_IDENTITY_BINDING $G_IDENTITY_ANCHOR $G_SLOT_SIGNATURES; do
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

# ---- ML-DSA identity anchor + slot signature helpers (anchor-* runs) ----
anchor_cli() { # run-label row-label [identity-anchor args]: one identity-anchor tx, JSON row appended
  local run=$1 row=$2; shift 2
  "$MLDSA_CLI" identity-anchor --url "$URL" --vote-account "$VOTE" "$@" --json \
    > "$OUT/anchor-$run-$row.json" 2> "$OUT/anchor-$run-$row.err"
  echo $?
}
anchor_show() { # -> "<anchored> <current> <level> <sequence>"
  "$MLDSA_CLI" identity-anchor-show --url "$URL" --vote-account "$VOTE" --json \
    | python3 -c 'import sys,json; v=json.load(sys.stdin); print(v["anchored"], v["current"], v["level"], v["sequence"])'
}
anchor_slot() { # -> the record's anchored slot (the block that executed the set; kept by rotations)
  "$MLDSA_CLI" identity-anchor-show --url "$URL" --vote-account "$VOTE" --json \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["anchored_slot"])'
}
tx_slot() { # json-file -> slot the transaction landed in
  python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["slot"])' "$1" 2>/dev/null
}
change_cli() { # run-label row-label subcommand [args]: identity-change / vote-close tx, exit code
  local run=$1 row=$2 cmd=$3; shift 3
  "$MLDSA_CLI" "$cmd" --url "$URL" --vote-account "$VOTE" "$@" --json \
    > "$OUT/anchor-$run-$row.json" 2> "$OUT/anchor-$run-$row.err"
  echo $?
}
needs_sig() { # run-label row-label -> 1 if the tx was refused for a missing (ML-DSA) signature
  grep -qi "missing required signature" "$OUT/anchor-$1-$2.err" "$OUT/anchor-$1-$2.json" 2>/dev/null && echo 1 || echo 0
}
simulate_b64() { # base64 tx -> RPC simulateTransaction err (null = would succeed)
  rpc simulateTransaction "[\"$1\",{\"encoding\":\"base64\",\"sigVerify\":true,\"commitment\":\"confirmed\"}]" \
    | python3 -c 'import sys,json; v=json.load(sys.stdin); print(json.dumps(v["result"]["value"]["err"]) if "result" in v else "rpc-error")'
}
wait_slots() { # n: wait until the cluster advanced n slots
  local start now; start=$(rpc getSlot | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"])')
  for _ in $(seq 1 120); do
    now=$(rpc getSlot | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"])')
    [ $((now - start)) -ge "$1" ] && break; sleep 1
  done
  echo "$now"
}
# Replay the whole ledger from genesis with agave-ledger-tool (the same
# confirm_full_slot path a follower uses), stopping at the first invalid
# block. Prints "<exit> <invalid-slot-signature lines> <frozen-banks>".
replay_ledger() { # run-label
  local log="$OUT/ledger-replay-$1.txt"
  RUST_LOG=warn,solana_ledger::blockstore_processor=info "$LEDGER_TOOL" --ledger "$LEDGER" --ignore-ulimit-nofile-error verify \
    --no-snapshot --abort-on-invalid-block > "$log" 2>&1
  local rc=$?
  echo "$rc $(grep -c "ML-DSA slot signature of leader" "$log") $(grep -c "ledger processed" "$log")"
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
    anchor-on|anchor-nokey|anchor-off)
      # On-chain ML-DSA identity anchor (enable_mldsa_identity_anchor) and
      # per-slot ML-DSA leader signatures in a trailing FEC set
      # (enable_mldsa_slot_signatures), single node; the replay checks run
      # agave-ledger-tool over the ledger afterwards (follower code path).
      # anchor-on: --mldsa-identity K1 --mldsa-identity-next K2, both gates
      #   on: every slot is signed, the anchor is set (both signatures),
      #   negative anchor txs refused, then rotated K1 -> K2: the leader
      #   signs with K2 from the block after the rotation's block (activation
      #   delay one block, no epoch boundary), and the whole ledger replays.
      # anchor-nokey: no --mldsa-identity, both gates on: the anchor is set
      #   and rotated; the leader's later slots carry no signature, so replay
      #   rejects the first one: exactly the block after the anchor's block
      #   (dead: missing ML-DSA slot signature).
      # anchor-on / anchor-nokey A6: the anchored vote account's node
      #   identity change and close need the anchored key (refused without
      #   it, with the rotated-away key, or tampered; the signed identity
      #   change simulates clean; nothing lands).
      # anchor-off: both gates off, --mldsa-identity: no signature sets, the
      #   anchor instruction is an unknown vote instruction, ledger replays.
      mkdir -p -m 700 "$X1_MLDSA_KEYS_DIR"
      K1="$X1_MLDSA_KEYS_DIR/$RUN-id1.json"; K2="$X1_MLDSA_KEYS_DIR/$RUN-id2.json"; K3="$X1_MLDSA_KEYS_DIR/$RUN-id3.json"
      for k in 1 2 3; do "$MLDSA_CLI" identity-keygen --out "$X1_MLDSA_KEYS_DIR/$RUN-id$k.json" > "$OUT/anchor-keygen-$RUN-$k.txt" 2>&1; done
      EDOTHER="$X1_MLDSA_KEYS_DIR/$RUN-other-ed25519.json"
      "$MLDSA_CLI" ed25519-keygen --out "$EDOTHER" > /dev/null 2>&1
      ARGS=()
      [ "$RUN" != anchor-nokey ] && ARGS+=(--mldsa-identity "$K1")
      [ "$RUN" = anchor-on ] && ARGS+=(--mldsa-identity-next "$K2")
      [ "$RUN" = anchor-off ] && ARGS+=(--deactivate-feature "$G_IDENTITY_ANCHOR" --deactivate-feature "$G_SLOT_SIGNATURES")
      start_validator "$RUN" "${ARGS[@]}" || { status "$RUN validator failed"; stop_validator; continue; }
      IDKP="$LEDGER/validator-keypair.json"
      VOTE=$("$MLDSA_CLI" ed25519-keygen --show "$LEDGER/vote-account-keypair.json")
      # The vote account's authorized withdrawer is the vote keypair
      # (genesis); a set or rotation needs its signature too.
      VOTEWD="$LEDGER/vote-account-keypair.json"
      ID=(--identity "$IDKP" --withdrawer "$VOTEWD" --payer "$IDKP")
      wait_slots 4 > /dev/null
      log="$OUT/anchor-log-$RUN.txt"
      signed_line() { cat "$(ls "$LEDGER"/validator*.log | head -1)" "$OUT/validator-$RUN.out" 2>/dev/null \
        | grep -m1 "ML-DSA slot signature for slot" | sed 's/.*ML-DSA slot signature/ML-DSA slot signature/' | cut -c1-220; }
      if [ "$RUN" = anchor-off ]; then
        rc=$(anchor_cli "$RUN" set "${ID[@]}" --key "$K1")
        err=$(grep -o "invalid instruction data" "$OUT/anchor-$RUN-set.err" "$OUT/anchor-$RUN-set.json" 2>/dev/null | head -1)
        read -r anchored _ _ _ <<< "$(anchor_show)"
        check "$RUN" A1 "$([ "$rc" != 0 ] && [ -n "$err" ] && [ "$anchored" = False ] && echo 1 || echo 0)" \
          "anchor instruction with enable_mldsa_identity_anchor inactive" \
          "refused like any unknown vote instruction (invalid instruction data); vote account unchanged" "exit=$rc; $err; anchored=$anchored"
        wait_slots 8 > /dev/null
        line=$(signed_line)
        check "$RUN" A2 "$([ -z "$line" ] && echo 1 || echo 0)" "enable_mldsa_slot_signatures inactive, --mldsa-identity" \
          "no slot signature FEC set produced" "${line:-none}"
      else
        # A7: the node identity alone cannot anchor: another key in the
        # withdrawer's place is refused (missing signature), nothing set.
        r_nowd=$(anchor_cli "$RUN" set-wrong-withdrawer --identity "$IDKP" --withdrawer "$EDOTHER" --payer "$IDKP" --key "$K1")
        read -r anchored7 _ _ _ <<< "$(anchor_show)"
        why7=$(needs_sig "$RUN" set-wrong-withdrawer)
        check "$RUN" A7 "$([ "$r_nowd" != 0 ] && [ "$why7" = 1 ] && [ "$anchored7" = False ] && echo 1 || echo 0)" \
          "identity-anchor set signed by the node identity and the ML-DSA key, but not by the vote account's authorized withdrawer" \
          "refused (missing required signature); nothing anchored" "exit=$r_nowd missing-signature=$why7 anchored=$anchored7"
        # A1: set the anchor (node identity + withdrawer Ed25519, ML-DSA
        # precompile).
        rc=$(anchor_cli "$RUN" set "${ID[@]}" --key "$K1")
        read -r anchored current level seq <<< "$(anchor_show)"
        SET_SLOT=$(anchor_slot)
        check "$RUN" A1 "$([ "$rc" = 0 ] && [ "$anchored" = True ] && [ "$current" = True ] && [ "$seq" = 1 ] && echo 1 || echo 0)" \
          "identity-anchor set: node identity + withdrawer + ML-DSA-87 key, v1 8 KB tx" "anchored in the vote account, sequence 1" \
          "exit=$rc anchored=$anchored current=$current level=$level sequence=$seq $(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); print("cu=%s fee=%s size=%s" % (v.get("compute_units"), v.get("fee"), v.get("size")))' "$OUT/anchor-$RUN-set.json" 2>/dev/null)"
        # A2: negative anchor transactions; the record must not move.
        r_replay=$(anchor_cli "$RUN" replay-set "${ID[@]}" --key "$K1" --sequence 0)
        r_tamper=$(anchor_cli "$RUN" tampered "${ID[@]}" --key "$K2" --new-key "$K3" --tamper)
        r_wrongkey=$(anchor_cli "$RUN" wrong-key "${ID[@]}" --key "$K2" --new-key "$K3")
        r_wrongid=$(anchor_cli "$RUN" wrong-identity --identity "$EDOTHER" --withdrawer "$VOTEWD" --payer "$IDKP" --key "$K1" --new-key "$K2")
        # A rotation signed for another life of the account (another
        # anchored slot; review F-2).
        r_life=$(anchor_cli "$RUN" other-life "${ID[@]}" --key "$K1" --new-key "$K2" --anchored-slot $((SET_SLOT + 1)))
        read -r _ _ _ seq2 <<< "$(anchor_show)"
        check "$RUN" A2 "$([ "$r_replay" != 0 ] && [ "$r_tamper" != 0 ] && [ "$r_wrongkey" != 0 ] && [ "$r_wrongid" != 0 ] && [ "$r_life" != 0 ] && [ "$seq2" = 1 ] && echo 1 || echo 0)" \
          "replayed set, tampered ML-DSA signature, rotation not signed by the anchored key, wrong node identity, rotation signed for another anchored slot" \
          "all refused; record unchanged (sequence 1)" "exits=$r_replay/$r_tamper/$r_wrongkey/$r_wrongid/$r_life sequence=$seq2"
        # A3: rotation signed by the anchored key, then its replay.
        r_rot=$(anchor_cli "$RUN" rotate "${ID[@]}" --key "$K1" --new-key "$K2")
        read -r _ _ level3 seq3 <<< "$(anchor_show)"
        ROT_SLOT=$(tx_slot "$OUT/anchor-$RUN-rotate.json")
        ANCHORED_SLOT=$(anchor_slot)
        r_rot_replay=$(anchor_cli "$RUN" replay-rotate "${ID[@]}" --key "$K1" --new-key "$K2" --sequence 1)
        read -r _ _ _ seq4 <<< "$(anchor_show)"
        check "$RUN" A3 "$([ "$r_rot" = 0 ] && [ "$seq3" = 2 ] && [ "$r_rot_replay" != 0 ] && [ "$seq4" = 2 ] && [ "$ANCHORED_SLOT" = "$SET_SLOT" ] && [ -n "$ROT_SLOT" ] && echo 1 || echo 0)" \
          "rotation: the anchored key signs the successor's commitment; replay of it" \
          "rotated (sequence 2), anchored slot kept (pin), replay refused" "rotate exit=$r_rot slot=$ROT_SLOT sequence=$seq3 level=$level3 anchored-slot=$ANCHORED_SLOT (set $SET_SLOT); replay exit=$r_rot_replay sequence=$seq4"
        # A6: identity change / close of the anchored vote account (owner
        # decision 2): withdrawer = the vote keypair (genesis).
        WD=(--withdrawer "$LEDGER/vote-account-keypair.json" --payer "$IDKP")
        c_nokey=$(change_cli "$RUN" change-nokey identity-change "${WD[@]}" --new-identity "$EDOTHER")
        c_oldkey=$(change_cli "$RUN" change-oldkey identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$K1")
        c_tamper=$(change_cli "$RUN" change-tampered identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$K2" --tamper)
        c_close=$(change_cli "$RUN" close-nokey vote-close "${WD[@]}" --recipient "$("$MLDSA_CLI" ed25519-keygen --show "$IDKP")")
        change_cli "$RUN" change-signed identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$K2" --dry-run > /dev/null
        sim=$(simulate_b64 "$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["base64"])' "$OUT/anchor-$RUN-change-signed.json" 2>/dev/null)")
        read -r _ current6 _ seq6 <<< "$(anchor_show)"
        why="$(needs_sig "$RUN" change-nokey)$(needs_sig "$RUN" change-oldkey)$(needs_sig "$RUN" close-nokey)"
        check "$RUN" A6 "$([ "$c_nokey" != 0 ] && [ "$c_oldkey" != 0 ] && [ "$c_tamper" != 0 ] && [ "$c_close" != 0 ] && [ "$why" = 111 ] && [ "$sim" = null ] && [ "$current6" = True ] && [ "$seq6" = 2 ] && echo 1 || echo 0)" \
          "anchored vote account: UpdateValidatorIdentity without ML-DSA, with the rotated-away key, tampered; full withdraw without ML-DSA; signed by the anchored key (simulated)" \
          "all refused, record unchanged (sequence 2); the signed identity change simulates clean" \
          "exits=$c_nokey/$c_oldkey/$c_tamper/$c_close missing-signature=$why simulate-signed=$sim current=$current6 sequence=$seq6"
        wait_slots 8 > /dev/null
        line=$(signed_line)
        if [ "$RUN" = anchor-on ]; then
          check "$RUN" A4 "$([ -n "$line" ] && echo 1 || echo 0)" "leader with --mldsa-identity, enable_mldsa_slot_signatures active" \
            "slots end with the ML-DSA slot signature FEC set" "$line"
          # A5: the leader switched to K2 exactly one block after the
          # rotation's block (its next slot on a single node).
          k2short=$(sed -n 's/^identity key: //p' "$OUT/anchor-keygen-$RUN-2.txt")
          sw=$(cat "$(ls "$LEDGER"/validator*.log | head -1)" "$OUT/validator-$RUN.out" 2>/dev/null \
            | grep -m1 "signing key changed" | sed 's/.*ML-DSA slot signature for slot \([0-9]*\) by .*: key \([^,]*\),.*/\1 \2/')
          read -r sw_slot sw_key <<< "$sw"
          check "$RUN" A5 "$([ -n "$sw_slot" ] && [ "$sw_slot" = $((ROT_SLOT + 1)) ] && [ "$sw_key" = "$k2short" ] && echo 1 || echo 0)" \
            "rotation K1 -> K2 landed in block r; leader runs with --mldsa-identity K1 --mldsa-identity-next K2" \
            "signs with K2 from slot r+1 (activation delay one block, mid-epoch)" "rotation slot $ROT_SLOT; first K2 slot ${sw_slot:-none} key ${sw_key:-none} (K2 $k2short)"
        else
          check "$RUN" A4 "$([ -z "$line" ] && echo 1 || echo 0)" "leader without --mldsa-identity" \
            "no slot signature FEC set produced" "${line:-none}"
        fi
      fi
      ;;
    *) echo "unknown run $RUN"; continue ;;
  esac
  sleep 3; collect "$RUN"
  capture "$RUN" "$OUT/accounts-$RUN.jsonl" "$TOOL_OUT"
  stop_validator
  case $RUN in
    anchor-on|anchor-off)
      read -r rc bad frozen <<< "$(replay_ledger "$RUN")"
      check "$RUN" R1 "$([ "$rc" = 0 ] && [ "$bad" = 0 ] && echo 1 || echo 0)" \
        "replay of the whole ledger from genesis (agave-ledger-tool verify --abort-on-invalid-block)" \
        "every block valid ($([ "$RUN" = anchor-on ] && echo "slot signatures verified against the anchor" || echo "gates off: unchanged"))" \
        "exit=$rc invalid-slot-signature=$bad $(grep -m1 -o "ledger processed.*" "$OUT/ledger-replay-$RUN.txt" | cut -c1-120)"
      ;;
    anchor-nokey)
      read -r rc bad frozen <<< "$(replay_ledger "$RUN")"
      line=$(grep -m1 "ML-DSA slot signature of leader" "$OUT/ledger-replay-$RUN.txt" | sed 's/.*slot \([0-9]*\): ML-DSA/slot \1: ML-DSA/' | cut -c1-200)
      dead_slot=$(sed -n 's/^slot \([0-9]*\): .*/\1/p' <<< "$line")
      check "$RUN" R1 "$([ "$rc" != 0 ] && [ "$bad" -ge 1 ] && grep -q "missing ML-DSA slot signature" "$OUT/ledger-replay-$RUN.txt" && [ "$dead_slot" = $((SET_SLOT + 1)) ] && echo 1 || echo 0)" \
        "replay of a leader whose anchor was set in block a (mid-epoch) and whose slots carry no slot signature" \
        "slots up to a accepted; slot a+1 rejected (dead: missing ML-DSA slot signature): activation delay one block" "anchor slot $SET_SLOT; exit=$rc; $line"
      ;;
  esac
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
