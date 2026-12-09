# Shared settings for mldsa-tests/*.sh (sourced, not executed).
# Every path and port can be overridden from the environment; nothing here
# holds a key. See mldsa-tests/README.md.

MLDSA_TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REPO=$(cd "$MLDSA_TESTS_DIR/.." && pwd)

# ---- builds ----
# Debug/test/clippy target dir and release target dir (validator, examples,
# drivers). Defaults: the repository's own target/.
: "${X1_MLDSA_TARGET_DIR:=$REPO/target}"
: "${X1_MLDSA_REL_TARGET_DIR:=$REPO/target}"
# Optional lock file: when set, every cargo invocation runs under
# `flock $X1_MLDSA_BUILD_LOCK` (one cargo job at a time on shared machines).
: "${X1_MLDSA_BUILD_LOCK:=}"

# ---- e2e ----
# Optional lock file held for the whole e2e run (one test validator per host).
: "${X1_MLDSA_E2E_LOCK:=}"
: "${X1_MLDSA_RPC_PORT:=61899}"
: "${X1_MLDSA_FAUCET_PORT:=61910}"
: "${X1_MLDSA_GOSSIP_PORT:=61902}"
: "${X1_MLDSA_DYNAMIC_PORTS:=61920-61990}"
# Ledgers (contain the validator's identity keypair: never ship them) and the
# scratch dir for the e2e key files (secret seeds, 0600; deleted at the end).
: "${X1_MLDSA_LEDGER_ROOT:=${TMPDIR:-/tmp}/x1-mldsa-tests-ledgers}"
: "${X1_MLDSA_KEYS_DIR:=$X1_MLDSA_LEDGER_ROOT/keys}"
# Results (safe to publish: no ledgers, no key files).
: "${X1_MLDSA_OUT:=$MLDSA_TESTS_DIR/out}"

URL="http://127.0.0.1:$X1_MLDSA_RPC_PORT"
REL="$X1_MLDSA_REL_TARGET_DIR/release"
VALIDATOR_BIN="$REL/tachyon-test-validator"
E2E_ACCOUNTS="$REL/examples/mldsa_e2e_full"
LOCALNET_TOOL="$X1_MLDSA_REL_TARGET_DIR/localnet-tool/release/mldsa-localnet-tool"
MLDSA_CLI="$REL/mldsa-cli"
LEDGER_TOOL="$REL/agave-ledger-tool"
VERIFY_EXAMPLE_DIR="$REPO/mldsa-program/verify-example"

# ---- feature gates (public ids, feature-set/src/lib.rs) ----
G_TX_V1=4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv
G_TX_V1_8K=AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf
G_PRECOMPILE=5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP
G_ACCOUNTS=J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh
G_FEE_MODEL=DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8
G_SYSCALL=AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9
G_MLDSA_87=GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB
G_X1_TX_V1_FEES=8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ
G_IDENTITY_BINDING=D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz
G_IDENTITY_ANCHOR=HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj
G_SLOT_SIGNATURES=36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u

# ---- programs loaded at genesis (addresses only; no keypairs needed) ----
# verify-example (sol_mldsa_verify consumer): SBPF v0 build as a BPF loader v2
# program, SBPF v3 build as an upgradeable program.
V0=54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU
V3=7cj8VrDhHvBLm5J6qaqzxa8nLUBQaiT47cQPhvgpuBi3
# Upgrade authority recorded for the upgradeable programs (a public key; the
# tests never upgrade them).
UPGRADE_AUTH=HrmKxjvh47gqmz3AWhcUuRjAue18Ajoq5J1X3RHcwJHE

cargo_locked() {
  if [ -n "$X1_MLDSA_BUILD_LOCK" ]; then
    flock "$X1_MLDSA_BUILD_LOCK" "$@"
  else
    "$@"
  fi
}

ts() { date -u +%FT%TZ; }

rpc() { # method params-json
  curl -s -m 30 -X POST -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$URL"
}
