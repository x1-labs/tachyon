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
#   mldsa-tests/run.sh selfcheck checks that the runners report failures (no cargo, no validator)
#
# Exit status: 0 only if every step passed (see unit.sh and e2e.sh for what
# counts as a pass).
#
# Results go to $X1_MLDSA_OUT (default mldsa-tests/out/); see lib/common.sh
# for every setting (target dirs, locks, ports, ledger dir).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/common.sh"
cmd=${1:-all}; shift || true
mkdir -p "$X1_MLDSA_OUT"
RC=0
step() { "$@" || RC=1; }
case $cmd in
  unit) step bash "$HERE/unit.sh" test; step bash "$HERE/unit.sh" standalone ;;
  clippy) step bash "$HERE/unit.sh" clippy ;;
  js) step bash "$HERE/unit.sh" js ;;
  fmt) step bash "$HERE/unit.sh" fmt ;;
  build) step bash "$HERE/build.sh" ;;
  e2e) step bash "$HERE/e2e.sh" "$@"; step python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT"
       step python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT" ;;
  analyze) step python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT"; step python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT" ;;
  selfcheck) step python3 "$HERE/py/selfcheck.py" ;;
  all)
    step bash "$HERE/unit.sh" all
    if bash "$HERE/build.sh"; then
      step bash "$HERE/e2e.sh"
      step python3 "$HERE/py/analyze.py" "$X1_MLDSA_OUT"
      step python3 "$HERE/py/onchain_guide.py" "$X1_MLDSA_OUT"
    else
      RC=1
    fi
    ;;
  *) sed -n '2,19p' "$0"; exit 2 ;;
esac
echo "run.sh $cmd: exit $RC"
exit "$RC"
