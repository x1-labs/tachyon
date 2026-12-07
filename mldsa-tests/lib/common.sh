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
: "${X1_MLDSA_SBF_TARGET_DIR:=$REPO/target/sbf}"
# cargo-build-sbf with platform-tools >= v1.54 (SBPF v3). Default: `cargo build-sbf`.
: "${X1_MLDSA_CARGO_BUILD_SBF:=cargo build-sbf}"
# Optional lock file: when set, every cargo invocation runs under
# `flock $X1_MLDSA_BUILD_LOCK` (one cargo job at a time on shared machines).
: "${X1_MLDSA_BUILD_LOCK:=}"
# Cluster name compiled into the vault program (X1_MLDSA_VAULT_CLUSTER).
: "${X1_MLDSA_VAULT_CLUSTER:=x1-localnet}"
export X1_MLDSA_VAULT_CLUSTER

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
VAULT_E2E="$X1_MLDSA_REL_TARGET_DIR/vault-cli/release/mldsa-vault-e2e"
VAULT_SO_DEFAULT="$X1_MLDSA_SBF_TARGET_DIR/deploy-default/x1_mldsa_vault.so"
VAULT_SO_SYSCALL="$X1_MLDSA_SBF_TARGET_DIR/deploy-syscall/x1_mldsa_vault.so"
VERIFY_EXAMPLE_DIR="$REPO/mldsa-program/verify-example"

# ---- feature gates (public ids, feature-set/src/lib.rs) ----
G_TX_V1=4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv
G_TX_V1_8K=CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg
G_PRECOMPILE=7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb
G_ACCOUNTS=A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo
G_FEE_MODEL=AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q
G_SYSCALL=5co3FDpRTR5MPsakzHoy3Gi1XcTAXHqZEJHiBiyPKgy4
G_MLDSA_87=CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q

# ---- programs loaded at genesis (addresses only; no keypairs needed) ----
# verify-example (sol_mldsa_verify consumer): SBPF v0 build as a BPF loader v2
# program, SBPF v3 build as an upgradeable program.
V0=54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU
V3=7cj8VrDhHvBLm5J6qaqzxa8nLUBQaiT47cQPhvgpuBi3
# Upgrade authority recorded for the upgradeable programs (a public key; the
# tests never upgrade them).
UPGRADE_AUTH=HrmKxjvh47gqmz3AWhcUuRjAue18Ajoq5J1X3RHcwJHE
# ML-DSA vault: default build (built-in ML-DSA-44 verifier) at the program's
# placeholder id, `--features syscall` build at a second address.
VAULT_DEFAULT_ID=BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm
VAULT_SYSCALL_ID=5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW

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
