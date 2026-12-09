#!/usr/bin/env bash
# Smoke test for mldsa-cli against a running ML-DSA-enabled validator
# (enable_tx_v1 + enable_mldsa_precompile active). The key is ML-DSA-87 by
# default, which also needs enable_mldsa_87 and enable_tx_v1_8k (8 KB v1);
# MLDSA_SMOKE_PARAM=44 uses an ML-DSA-44 key (fits 4096-byte v1).
#
#   tools/mldsa-cli/scripts/smoke.sh [RPC_URL] [OUT_DIR]
#
# Sends: verify-send (positive), verify-send --tamper (must fail),
# hybrid-send (positive), hybrid-send --tamper (must fail).
# Appends one JSON object per tx to OUT_DIR/results.jsonl; exits 1 if any
# outcome differs from the expected one.
# Keys are throwaway files created in OUT_DIR/keys (mode 0600, never printed).
set -euo pipefail

URL=${1:-http://127.0.0.1:18899}
OUT=${2:-$(pwd)/mldsa-smoke}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CLI=${MLDSA_CLI:-$ROOT/target/debug/mldsa-cli}
[ -x "$CLI" ] || { echo "build first: cargo build -p x1-mldsa-cli" >&2; exit 1; }

mkdir -p "$OUT/keys"
chmod 700 "$OUT/keys"
K=$OUT/keys
[ -f "$K/mldsa.json" ] || "$CLI" keygen --param "${MLDSA_SMOKE_PARAM:-87}" --out "$K/mldsa.json" >/dev/null
[ -f "$K/payer.json" ] || "$CLI" ed25519-keygen --out "$K/payer.json" >/dev/null
[ -f "$K/ed.json" ] || "$CLI" ed25519-keygen --out "$K/ed.json" >/dev/null

PAYER=$("$CLI" ed25519-keygen --show "$K/payer.json")

rpc() { curl -s -m 10 "$URL" -H 'content-type: application/json' -d "$1"; }
echo "rpc:    $URL ($(rpc '{"jsonrpc":"2.0","id":1,"method":"getVersion"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["solana-core"])'))"
echo "payer:  $PAYER"
echo "native: $("$CLI" native-address --key "$K/mldsa.json")"

bal=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getBalance\",\"params\":[\"$PAYER\"]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["value"])')
if [ "$bal" -lt 100000000 ]; then
  sig=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"requestAirdrop\",\"params\":[\"$PAYER\",1000000000]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])')
  for _ in $(seq 60); do
    st=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSignatureStatuses\",\"params\":[[\"$sig\"]]}" | python3 -c 'import json,sys; v=json.load(sys.stdin)["result"]["value"][0]; print((v or {}).get("confirmationStatus") or "")')
    [ "$st" = confirmed ] || [ "$st" = finalized ] && break
    sleep 1
  done
  echo "airdrop: $sig"
fi

. "$HERE/lib.sh"
run() {
  local label=$1 expect=$2; shift 2
  local out
  out=$("$CLI" "$@" --url "$URL" --payer "$K/payer.json" --key "$K/mldsa.json" --json --skip-preflight 2>&1) || true
  record "$label" "$expect" "$URL" "$out"
}

run verify-send          ok   verify-send
run verify-send-tampered custom:2 verify-send --tamper
run hybrid-send          ok   hybrid-send --ed25519 "$K/ed.json" --msg-hex 78312d6d6c647361
run hybrid-send-tampered custom:2 hybrid-send --ed25519 "$K/ed.json" --msg-hex 78312d6d6c647361 --tamper
finish
