#!/usr/bin/env bash
# Vault end-to-end smoke test against a validator with the ML-DSA vault
# program (BRh9YB57…) deployed (agent C's localnet: 127.0.0.1:38899).
#
#   tools/mldsa-cli/scripts/vault-smoke.sh [RPC_URL] [OUT_DIR]
#
# create+fund -> transfer -> replay (stale nonce, must fail) -> tampered sig
# (must fail) -> rotate -> transfer with the new key (old key must fail).
# Appends JSON lines to OUT_DIR/results.jsonl. Keys: OUT_DIR/keys (0600).
set -euo pipefail
URL=${1:-http://127.0.0.1:38899}
OUT=${2:-$(pwd)/mldsa-vault-smoke}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CLI=${MLDSA_CLI:-$ROOT/target/debug/mldsa-cli}
mkdir -p "$OUT/keys"; chmod 700 "$OUT/keys"; K=$OUT/keys
"$CLI" keygen --out "$K/vault-key.json" --force >/dev/null
"$CLI" keygen --out "$K/vault-key2.json" --force >/dev/null
[ -f "$K/payer.json" ] || "$CLI" ed25519-keygen --out "$K/payer.json" >/dev/null
[ -f "$K/dest.json" ] || "$CLI" ed25519-keygen --out "$K/dest.json" >/dev/null
PAYER=$("$CLI" ed25519-keygen --show "$K/payer.json")
DEST=$("$CLI" ed25519-keygen --show "$K/dest.json")
VAULT=$("$CLI" vault-address --key "$K/vault-key.json" 2>/dev/null)
rpc() { curl -s -m 10 "$URL" -H 'content-type: application/json' -d "$1"; }
echo "payer $PAYER  vault $VAULT  dest $DEST"
sig=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"requestAirdrop\",\"params\":[\"$PAYER\",5000000000]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])')
for _ in $(seq 60); do
  st=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSignatureStatuses\",\"params\":[[\"$sig\"]]}" | python3 -c 'import json,sys; v=json.load(sys.stdin)["result"]["value"][0]; print((v or {}).get("confirmationStatus") or "")')
  { [ "$st" = confirmed ] || [ "$st" = finalized ]; } && break; sleep 1
done

run() {
  local label=$1 expect=$2; shift 2
  local out line
  out=$("$CLI" "$@" --url "$URL" --payer "$K/payer.json" --json --skip-preflight 2>&1) || true
  line=$(printf '%s\n' "$out" | grep '^{' | tail -1 || true)
  [ -n "$line" ] || line=$(python3 -c 'import json,sys; print(json.dumps({"error": sys.argv[1]}))' "$out")
  python3 -c 'import json,sys; d=json.loads(sys.argv[2]); d["case"]=sys.argv[1]; d["expect"]=sys.argv[3]; d["url"]=sys.argv[4]; print(json.dumps(d))' "$label" "$line" "$expect" "$URL" | tee -a "$OUT/results.jsonl"
}

run vault-create            ok   vault create --key "$K/vault-key.json" --fund 1000000000
prep() {  # Prepare until the key cache is complete; one results row per tx
  local label=$1; shift
  "$CLI" vault prepare --url "$URL" --payer "$K/payer.json" --skip-preflight --json "$@" | while read -r line; do
    python3 -c 'import json,sys; d=json.loads(sys.argv[2]); d["case"]=sys.argv[1]; d["expect"]="ok"; d["url"]=sys.argv[3]; print(json.dumps(d))' "$label" "$line" "$URL"
  done | tee -a "$OUT/results.jsonl" || true
}
prep vault-prepare --key "$K/vault-key.json"
run vault-transfer          ok   vault transfer --key "$K/vault-key.json" --to "$DEST" --lamports 100000000
run vault-transfer-replay   fail vault transfer --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --nonce 0
run vault-transfer-tampered fail vault transfer --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --tamper
run vault-rotate            ok   vault rotate --key "$K/vault-key.json" --new-key "$K/vault-key2.json"
prep vault-prepare-after-rotate --key "$K/vault-key2.json" --vault "$VAULT"
run vault-transfer-newkey   ok   vault transfer --key "$K/vault-key2.json" --vault "$VAULT" --to "$DEST" --lamports 100000000
"$CLI" vault show --url "$URL" --key "$K/vault-key2.json" --vault "$VAULT"
