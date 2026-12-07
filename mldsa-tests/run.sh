#!/usr/bin/env bash
# One-command runner for the ML-DSA test suite. See mldsa-tests/README.md.
#
#   mldsa-tests/run.sh unit      Rust tests of every touched crate + vault/CLI
#   mldsa-tests/run.sh clippy    clippy -D warnings (workspace + stand-alone crates)
#   mldsa-tests/run.sh js        tools/mldsa-js npm test
#   mldsa-tests/run.sh fmt       rustfmt check
#   mldsa-tests/run.sh build     release validator, drivers, vault SBF builds
#   mldsa-tests/run.sh e2e [run ...]  localnet gate matrix (+ getTransaction capture)
#   mldsa-tests/run.sh analyze   decode captured txs (analysis/*.json, explorer links)
#   mldsa-tests/run.sh all       everything above, in that order
#
# Results go to $X1_MLDSA_OUT (default mldsa-tests/out/); see lib/common.sh
# for every setting (target dirs, locks, ports, ledger dir).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/common.sh"
cmd=${1:-all}; shift || true
mkdir -p "$X1_MLDSA_OUT"
case $cmd in
  unit) bash "$HERE/unit.sh" test; bash "$HERE/unit.sh" standalone ;;
  clippy) bash "$HERE/unit.sh" clippy ;;
  js) bash "$HERE/unit.sh" js ;;
  fmt) bash "$HERE/unit.sh" fmt ;;
  build) bash "$HERE/build.sh" ;;
  e2e) bash "$HERE/e2e.sh" "$@"; python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT" && python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT" ;;
  analyze) python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT" && python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT" ;;
  all)
    bash "$HERE/unit.sh" all
    bash "$HERE/build.sh" && bash "$HERE/e2e.sh" && python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT" && python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT"
    ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
