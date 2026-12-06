#!/usr/bin/env bash
# Smoke test for mldsa-cli against a running ML-DSA-enabled validator
# (enable_tx_v1 + enable_mldsa_precompile active; RPC accepting 4096-byte v1).
#
#   tools/mldsa-cli/scripts/smoke.sh [RPC_URL] [OUT_DIR]
#
# Sends: verify-send (positive), verify-send --tamper (must fail),
# hybrid-send (positive), hybrid-send --tamper (must fail).
# Appends one JSON object per tx to OUT_DIR/results.jsonl and prints a table.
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
[ -f "$K/mldsa.json" ] || "$CLI" keygen --out "$K/mldsa.json" >/dev/null
[ -f "$K/payer.json" ] || "$CLI" ed25519-keygen --out "$K/payer.json" >/dev/null
[ -f "$K/ed.json" ] || "$CLI" ed25519-keygen --out "$K/ed.json" >/dev/null

payer_pubkey() {
  python3 - "$1" <<'PY'
import json, sys
k = json.load(open(sys.argv[1]))
A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
n = int.from_bytes(bytes(k[32:]), 'big'); s = ''
while n: n, r = divmod(n, 58); s = A[r] + s
print('1' * (len(k[32:]) - len(bytes(k[32:]).lstrip(b'\0'))) + s)
PY
}
PAYER=$(payer_pubkey "$K/payer.json")

rpc() { curl -s -m 10 "$URL" -H 'content-type: application/json' -d "$1"; }
echo "rpc:    $URL ($(rpc '{"jsonrpc":"2.0","id":1,"method":"getVersion"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["solana-core"])'))"
echo "payer:  $PAYER"
echo "vault:  $("$CLI" vault-address --key "$K/mldsa.json" 2>/dev/null)"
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

run() {
  local label=$1; shift
  local out
  if out=$("$CLI" "$@" --url "$URL" --payer "$K/payer.json" --key "$K/mldsa.json" --json --skip-preflight 2>&1); then :; fi
  local line
  line=$(printf '%s\n' "$out" | grep '^{' | tail -1 || true)
  if [ -z "$line" ]; then line=$(python3 -c 'import json,sys; print(json.dumps({"error": sys.argv[1]}))' "$out"); fi
  python3 -c 'import json,sys; d=json.loads(sys.argv[2]); d["case"]=sys.argv[1]; d["url"]=sys.argv[3]; print(json.dumps(d))' "$label" "$line" "$URL" | tee -a "$OUT/results.jsonl"
}

run verify-send          verify-send
run verify-send-tampered verify-send --tamper
run hybrid-send          hybrid-send --ed25519 "$K/ed.json" --msg-hex 78312d6d6c647361
run hybrid-send-tampered hybrid-send --ed25519 "$K/ed.json" --msg-hex 78312d6d6c647361 --tamper
