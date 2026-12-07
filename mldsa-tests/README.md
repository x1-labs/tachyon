# mldsa-tests — ML-DSA test suite

Unit, lint and localnet end-to-end tests for X1's ML-DSA support (precompile,
`sol_mldsa_verify` syscall, native ML-DSA accounts, ML-DSA-87, 8 KB v1
transactions, the vault program). Design: `docs/mldsa/TECH-DESIGN-GUIDE.md`.

Nothing in this directory is a workspace member: the localnet tool has its own
`Cargo.lock`, and the scripts are plain bash + python3.

```
mldsa-tests/
  run.sh                one-command runner (below)
  unit.sh               cargo test / clippy / fmt / npm test
  build.sh              release validator, drivers, vault SBF builds
  e2e.sh                gate matrix on a local tachyon-test-validator
  lib/common.sh         every setting (env overridable), gate and program ids
  localnet-tool/        precompile / syscall / register / hybrid driver (Rust)
  py/capture.py         getTransaction json/jsonParsed/base64 + account infos
  py/analyze.py         decode captured txs; explorer links; one example per tx type
  py/summarize_e2e.py   pass/fail per run and row
  py/parse_unit.py      pass/fail/ignored per crate
```

The other drivers live with their crates: `mldsa-account/examples/mldsa_e2e_full.rs`
(native accounts, both levels) and `programs/mldsa-vault-cli` (`mldsa-vault-e2e`).

## Prerequisites

* Rust toolchain from `rust-toolchain.toml` (1.95.0); `cargo-build-sbf` with
  platform-tools **v1.54** (SBPF v3; set `X1_MLDSA_CARGO_BUILD_SBF` if the one on
  `PATH` is older — 2.x/v1.43 cannot build `--arch v3`).
* `python3`, `curl`, `flock` (util-linux), Node.js >= 20.19 for `tools/mldsa-js`.
* Disk: ~25 GB for debug + release targets. Memory: the validator plus a release
  build fit in 16 GB.
* Free localhost ports 61899/61902/61910 and 61920-61990 (configurable).

## Usage

```sh
mldsa-tests/run.sh unit      # cargo test of every touched crate + vault (both builds) + vault CLI
mldsa-tests/run.sh clippy    # clippy -D warnings: workspace crates (--lib --bins --tests --examples) + stand-alone crates
mldsa-tests/run.sh js        # tools/mldsa-js: npm test
mldsa-tests/run.sh fmt       # rustfmt check
mldsa-tests/run.sh build     # release builds for the e2e
mldsa-tests/run.sh e2e       # all six validator runs, then analyze
mldsa-tests/run.sh e2e on tx8k-off   # selected runs only
mldsa-tests/run.sh all
```

Settings (all optional, see `lib/common.sh`):

| variable | default | meaning |
|---|---|---|
| `X1_MLDSA_TARGET_DIR` | `target` | debug/test/clippy target dir |
| `X1_MLDSA_REL_TARGET_DIR` | `target` | release target dir (validator, drivers) |
| `X1_MLDSA_SBF_TARGET_DIR` | `target/sbf` | vault SBF builds (`deploy-default/`, `deploy-syscall/`) |
| `X1_MLDSA_CARGO_BUILD_SBF` | `cargo build-sbf` | cargo-build-sbf command (platform-tools v1.54) |
| `X1_MLDSA_BUILD_LOCK` | – | if set, every cargo call runs under `flock` on this file |
| `X1_MLDSA_E2E_LOCK` | – | if set, the whole e2e holds `flock` on this file (one validator per host) |
| `X1_MLDSA_LEDGER_ROOT` | `$TMPDIR/x1-mldsa-tests-ledgers` | fresh ledger per run (holds validator keypairs: never publish) |
| `X1_MLDSA_KEYS_DIR` | `$X1_MLDSA_LEDGER_ROOT/keys` | e2e key files (0600), deleted when the e2e ends |
| `X1_MLDSA_OUT` | `mldsa-tests/out` | results (git-ignored; safe to publish: no ledgers, no keys) |
| `X1_MLDSA_RPC_PORT` / `_FAUCET_PORT` / `_GOSSIP_PORT` / `_DYNAMIC_PORTS` | 61899 / 61910 / 61902 / 61920-61990 | validator ports |
| `X1_MLDSA_VAULT_CLUSTER` | `x1-localnet` | cluster name compiled into the vault |
| `CARGO_BUILD_JOBS` | cargo default | parallel jobs |

`e2e.sh` refuses to start if any `tachyon-test-validator` is already running,
starts exactly one per run, and stops it (and deletes the key dir) on exit,
including on Ctrl-C.

## The e2e gate matrix

Every run starts a fresh `tachyon-test-validator` (all features active, minus
the ones listed) with the verify-example program (SBPF v0 at `54Ys…63ahU`,
SBPF v3 upgradeable at `7cj8…uBi3`) and the vault program (default build at
`BRh9…8cJm`, `--features syscall` build at `5v7g…EHmW`) loaded at genesis.

| run | deactivated | what it proves |
|---|---|---|
| `on` | – | everything works: native accounts (-44/-87, transfers, cross-level, 12 sequential transfers reconciled against `getFeeForMessage`, negatives), precompile -44/-87 incl. bad signature / wrong message / zero-signature / zero-CU / CPI-introspection, `sol_mldsa_verify` (v0 and v3 programs) incl. tampered signature and wrong message, hybrid Ed25519 + ML-DSA, registered keys; vault -44 full scenario on both builds, vault -87 scenario |
| `mldsa87-off` | `enable_mldsa_87` | -44 unchanged; **level 87 rejected** by the precompile, the syscall (invalid parameter set) and native accounts (RPC names the gate); vault -87 actions fail with `SyscallFailed` (Custom 12) |
| `tx8k-off` | `enable_tx_v1_8k` | v1 capped at 4,096 bytes: ML-DSA-44 account transfers (4,000 B) work, the 4,114-byte hybrid and every -87 tx are refused by RPC; vault -44 works except precompile mode (> 4 KB, refused); every signed vault -87 action is refused |
| `accts-off` | `enable_mldsa_accounts` | native accounts rejected at both levels; precompile, syscall and vault unaffected |
| `register-on` | – | verify-example Register + syscall verify for -44/-87 on v0 and v3 programs |
| `register-mldsa87-off` | `enable_mldsa_87` | Register of a level-87 key rejected (level gate on Register); -44 unaffected |

Each driver marks every step with the expected outcome for the run's gates
(`pass` = outcome as expected, including expected rejections). Expected counts
(all passing, at the PR head; 611 in total):

| run | accounts | localnet tool | vault |
|---|---|---|---|
| `on` | 91 | 27 | -44 default 56, -44 syscall 56, -87 19 |
| `mldsa87-off` | 36 | 6 | -44 syscall 56, -87 19 |
| `tx8k-off` | 36 | 6 | -44 default 56, -87 19 |
| `accts-off` | 37 | 4 | -44 syscall 56, -87 19 |
| `register-on` | – | 8 | – |
| `register-mldsa87-off` | – | 4 | – |

(Vault counts include the state-check rows. See `out/e2e-summary.txt` for the
exact numbers of a run.)

## Reading the results

```
out/
  e2e-summary.txt / .json   pass/fail per run and row (exit 1 if any failure)
  e2e/rows.log              driver exit codes, in order
  e2e/accounts-<run>.jsonl  native-account steps (one JSON object per step)
  e2e/tool-<run>.jsonl      localnet-tool steps (size, fee, CU, logs, simulate, getFeeForMessage)
  e2e/vault-<run>-<row>/    results.json, results-table.md, driver.log
  e2e/features-<run>.txt    which gates were active (on-chain feature accounts)
  e2e/cost-<run>.txt        cost_tracker_stats lines (block CU / bytes)
  e2e/validator-cmd-<run>.txt
  explorer/<run>/           <name>.{json,jsonParsed,base64}.json + .accounts.json, index.jsonl
  analysis/all.json         decoded transactions
  analysis/tx-types.json    one landed (and one failed) example per transaction type
  analysis/explorer-links.md  explorer.solana.com links (custom RPC; restart that ledger first)
  unit/progress.log         exit codes of every cargo/npm step
  unit/summary.txt, unit.json  pass/fail/ignored per crate
```

## Known-OK failures

* Two snapshot tests in `solana-runtime` fail with `ENOMEM` under a small memlock
  limit (io_uring; e.g. an 8 MB sandbox): `snapshot_bank_utils::tests::test_bank_fields_from_snapshot::storageaccess_file_expects`
  and `snapshot_bank_utils::tests::test_incremental_snapshots_handle_zero_lamport_accounts`.
  v4.1 fails them identically there; they pass with a normal memlock limit.
* `solana-core`'s `tests/snapshots.rs` can hang under parallel test threads;
  `unit.sh` runs it on its own with `--test-threads=1`.
* `cargo fmt --check` on stable prints warnings for the nightly-only options in
  `rustfmt.toml`; the check is only conclusive with a nightly toolchain.
* Benches (`--all-targets`) need nightly (`#![feature(test)]`); clippy covers
  `--lib --bins --tests --examples`.
* The vault SBF build prints a stack-frame warning for `mldsa44::verify_cached`
  (default build only matters); it predates this branch and the on-chain runs pass.
