#!/usr/bin/env bash
# Vault end-to-end smoke test against a validator with the ML-DSA vault
# program (BRh9YB57…) deployed (agent C's localnet: 127.0.0.1:38899).
#
#   tools/mldsa-cli/scripts/vault-smoke.sh [RPC_URL] [OUT_DIR]
#
# create+fund -> transfer -> replay (stale nonce, must fail) -> tampered sig
# (must fail) -> wrong --cluster (refused before signing) -> expired
# valid_until_slot (refused by the client; with the hidden test-only
# --unsafe-skip-validity-check: Custom 15 on chain) -> cancel -> rotate -> prepare -> confirm the
# rotation (cancel signed by the new key) -> transfer with the new key (the
# old key is refused). Appends JSON lines to OUT_DIR/results.jsonl
# and exits 1 if any outcome differs from the expected one. Keys:
# OUT_DIR/keys (0600). CLUSTER (default x1-localnet) is the cluster name the
# vault program was built with.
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

. "$HERE/lib.sh"
CL=(--cluster "${CLUSTER:-x1-localnet}")
run() {
  local label=$1 expect=$2; shift 2
  local out
  out=$("$CLI" "$@" --url "$URL" --payer "$K/payer.json" --json --skip-preflight 2>&1) || true
  record "$label" "$expect" "$URL" "$out"
}

run vault-create            ok   vault create --key "$K/vault-key.json" --fund 1000000000
prep() {  # Prepare until the key cache is complete; one results row per tx
  local label=$1 line; shift
  local outs
  outs=$("$CLI" vault prepare --url "$URL" --payer "$K/payer.json" --skip-preflight --json "$@" 2>&1) || true
  printf '%s\n' "$outs" | grep -v '^{' >&2 || true
  if ! printf '%s\n' "$outs" | grep -q '^{'; then record "$label" ok "$URL" "$outs"; return; fi
  while read -r line; do record "$label" ok "$URL" "$line"; done < <(printf '%s\n' "$outs" | grep '^{')
}
prep vault-prepare --key "$K/vault-key.json"
run vault-transfer          ok      vault transfer "${CL[@]}" --key "$K/vault-key.json" --to "$DEST" --lamports 100000000
run vault-transfer-replay   custom:5 vault transfer "${CL[@]}" --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --nonce 0
run vault-transfer-tampered custom:5 vault transfer "${CL[@]}" --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --tamper
run vault-wrong-cluster     "error:refusing to sign" vault transfer --cluster x1-mainnet --key "$K/vault-key.json" --to "$DEST" --lamports 100000000
# An expired valid_until_slot is refused by the client before signing; the
# hidden test-only override signs it anyway so the program's Expired check runs.
run vault-transfer-expired-refused "error:refusing to sign: valid_until_slot 1" vault transfer "${CL[@]}" --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --valid-until-slot 1
run vault-transfer-expired  custom:15 vault transfer "${CL[@]}" --key "$K/vault-key.json" --to "$DEST" --lamports 100000000 --valid-until-slot 1 --unsafe-skip-validity-check
run vault-cancel            ok      vault cancel "${CL[@]}" --key "$K/vault-key.json"
run vault-rotate            ok      vault rotate "${CL[@]}" --key "$K/vault-key.json" --new-key "$K/vault-key2.json"
prep vault-prepare-after-rotate --key "$K/vault-key2.json" --vault "$VAULT"
run vault-confirm-rotation  ok      vault cancel "${CL[@]}" --key "$K/vault-key2.json" --vault "$VAULT"
run vault-revert-none       "error:no rotation is pending" vault revert-rotate --vault "$VAULT"
run vault-transfer-newkey   ok      vault transfer "${CL[@]}" --key "$K/vault-key2.json" --vault "$VAULT" --to "$DEST" --lamports 100000000
run vault-transfer-oldkey   "error:not the vault's current ML-DSA key" vault transfer "${CL[@]}" --key "$K/vault-key.json" --vault "$VAULT" --to "$DEST" --lamports 100000000
"$CLI" vault show --url "$URL" --key "$K/vault-key2.json" --vault "$VAULT"
finish
