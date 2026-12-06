#!/usr/bin/env bash
# Native ML-DSA account smoke test (enable_mldsa_accounts active), e.g. the
# native-accounts localnet on 127.0.0.1:48899; optional gate-off RPC as $3.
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

run() {
  local label=$1 expect=$2 url=$3; shift 3
  local out line
  out=$("$CLI" account transfer --url "$url" --key "$K/native.json" --to "$DEST" --json "$@" 2>&1) || true
  line=$(printf '%s\n' "$out" | grep '^{' | tail -1 || true)
  [ -n "$line" ] || line=$(python3 -c 'import json,sys; print(json.dumps({"error": sys.argv[1].strip().splitlines()[-1]}))' "$out")
  python3 -c 'import json,sys; d=json.loads(sys.argv[2]); d["case"]=sys.argv[1]; d["expect"]=sys.argv[3]; d["url"]=sys.argv[4]; print(json.dumps(d))' "$label" "$line" "$expect" "$url" | tee -a "$OUT/results.jsonl"
}

"$CLI" account airdrop --url "$URL" --key "$K/native.json" --lamports 2000000000
run native-transfer                ok   "$URL" --lamports 1000000 --skip-preflight
run native-transfer-preflight      ok   "$URL" --lamports 1000001
run native-transfer-tampered       fail "$URL" --lamports 1000002 --skip-preflight --tamper
"$CLI" account show --url "$URL" --key "$K/native.json"
if [ -n "$OFF" ]; then
  "$CLI" account airdrop --url "$OFF" --key "$K/native.json" --lamports 2000000000 || true
  run native-transfer-gate-off     fail "$OFF" --lamports 1000003 --skip-preflight
fi
