#!/usr/bin/env bash
# Native ML-DSA account smoke test (enable_mldsa_accounts active), e.g. the
# native-accounts localnet on 127.0.0.1:48899; optional gate-off RPC as $3.
# Exits 1 if any outcome differs from the expected one.
#
#   tools/mldsa-cli/scripts/native-smoke.sh [RPC_URL] [OUT_DIR] [GATE_OFF_URL]
set -euo pipefail
URL=${1:-http://127.0.0.1:48899}
OUT=${2:-$(pwd)/mldsa-native-smoke}
OFF=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CLI=${MLDSA_CLI:-$ROOT/target/debug/mldsa-cli}
mkdir -p "$OUT/keys"; chmod 700 "$OUT/keys"; K=$OUT/keys
[ -f "$K/native.json" ] || "$CLI" keygen --out "$K/native.json" >/dev/null
[ -f "$K/dest.json" ] || "$CLI" ed25519-keygen --out "$K/dest.json" >/dev/null
DEST=$("$CLI" ed25519-keygen --show "$K/dest.json")
echo "native: $("$CLI" native-address --key "$K/native.json")  dest: $DEST"

. "$HERE/lib.sh"
run() {
  local label=$1 expect=$2 url=$3; shift 3
  local out
  out=$("$CLI" account transfer --url "$url" --key "$K/native.json" --to "$DEST" --json "$@" 2>&1) || true
  record "$label" "$expect" "$url" "$out"
}

"$CLI" account airdrop --url "$URL" --key "$K/native.json" --lamports 2000000000
run native-transfer                ok   "$URL" --lamports 1000000 --skip-preflight
run native-transfer-preflight      ok   "$URL" --lamports 1000001
run native-transfer-tampered       "error:not confirmed" "$URL" --lamports 1000002 --skip-preflight --tamper
"$CLI" account show --url "$URL" --key "$K/native.json"
if [ -n "$OFF" ]; then
  "$CLI" account airdrop --url "$OFF" --key "$K/native.json" --lamports 2000000000 || true
  run native-transfer-gate-off     "error:not active" "$OFF" --lamports 1000003 --skip-preflight
fi
finish
