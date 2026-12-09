#!/usr/bin/env bash
# Native ML-DSA account smoke test (enable_mldsa_accounts active), e.g. the
# native-accounts localnet on 127.0.0.1:48899; optional gate-off RPC as $3.
# Exits 1 if any outcome differs from the expected one.
#
#   tools/mldsa-cli/scripts/native-smoke.sh [--level 87|44] [RPC_URL] [OUT_DIR] [GATE_OFF_URL]
#
# --level 44 uses an ML-DSA-44 key (4000-byte transfer).
# --level 87 (default) uses an ML-DSA-87 key (7487-byte transfer, scheme tag 3): the
# cluster needs enable_mldsa_87 and enable_tx_v1_8k (v1 up to 8192 bytes) as
# well. For 87 the gate-off RPC is any cluster where one of the three gates is
# off; the expected outcome there is a rejection (override the error text
# with GATE_OFF_EXPECT, default "error:not active" for 44; for 87 the default
# "error:" accepts any failure, so pass a specific text once it is known).
# Fees are not checked here; the CLI reports the charged fee (getTransaction).
set -euo pipefail
LEVEL=87
if [ "${1:-}" = "--level" ]; then
  LEVEL=${2:?--level needs 44 or 87}
  shift 2
fi
case "$LEVEL" in
  44|87) ;;
  *) echo "native accounts support ML-DSA-44 and ML-DSA-87 (got --level $LEVEL)" >&2; exit 2 ;;
esac
URL=${1:-http://127.0.0.1:48899}
OUT=${2:-$(pwd)/mldsa-native-smoke}
OFF=${3:-}
if [ "$LEVEL" = 44 ]; then
  KEY_NAME=native.json   # unchanged key file and labels for existing -44 runs
  SUFFIX=
  GATE_OFF_EXPECT=${GATE_OFF_EXPECT:-error:not active}
else
  KEY_NAME=native-$LEVEL.json
  SUFFIX=-$LEVEL
  GATE_OFF_EXPECT=${GATE_OFF_EXPECT:-error:}
fi
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CLI=${MLDSA_CLI:-$ROOT/target/debug/mldsa-cli}
mkdir -p "$OUT/keys"; chmod 700 "$OUT/keys"; K=$OUT/keys
[ -f "$K/$KEY_NAME" ] || "$CLI" keygen --param "$LEVEL" --out "$K/$KEY_NAME" >/dev/null
[ -f "$K/dest.json" ] || "$CLI" ed25519-keygen --out "$K/dest.json" >/dev/null
DEST=$("$CLI" ed25519-keygen --show "$K/dest.json")
echo "level: ML-DSA-$LEVEL  native: $("$CLI" native-address --key "$K/$KEY_NAME")  dest: $DEST"

. "$HERE/lib.sh"
run() {
  local label=$1 expect=$2 url=$3; shift 3
  local out
  out=$("$CLI" account transfer --url "$url" --key "$K/$KEY_NAME" --to "$DEST" --json "$@" 2>&1) || true
  record "$label$SUFFIX" "$expect" "$url" "$out"
}

"$CLI" account airdrop --url "$URL" --key "$K/$KEY_NAME" --lamports 2000000000
run native-transfer                ok   "$URL" --lamports 1000000 --skip-preflight
run native-transfer-preflight      ok   "$URL" --lamports 1000001
run native-transfer-tampered       "error:not confirmed" "$URL" --lamports 1000002 --skip-preflight --tamper
"$CLI" account show --url "$URL" --key "$K/$KEY_NAME"
if [ -n "$OFF" ]; then
  "$CLI" account airdrop --url "$OFF" --key "$K/$KEY_NAME" --lamports 2000000000 || true
  run native-transfer-gate-off     "$GATE_OFF_EXPECT" "$OFF" --lamports 1000003 --skip-preflight
fi
finish
