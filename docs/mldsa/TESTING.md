# ML-DSA testing: matrix, results, how to rerun

The test suite lives in `mldsa-tests/` (details: `mldsa-tests/README.md`). This page records what was run for
PR #71, on which code, with which gate setup, and what came out. All runs are local, on x86_64, the only
supported validator architecture.

**Code under test.** The full runs below were made at code head `80f2ecdf2e` (2026-12-07). Later commits change
only docs, test scripts and test names, plus one non-consensus metrics field (`d77263f6ca`: the AWS-LC
unexpected-failure count in the sigverify datapoints), for which the affected tests were rerun (see
[Since the full run](#since-the-full-run)).

## Summary

| what | result |
|---|---|
| localnet e2e gate matrix (`run.sh e2e`) | **336 / 336 rows pass** over 10 validator runs, 0 validators left running |
| Rust unit tests (`run.sh unit`, 25 workspace crates + the localnet tool build) | **3,056 pass, 0 fail, 12 ignored**; 6 accepted `ENOMEM` snapshot failures in the 4-thread run, each passed alone at 1 thread |
| JavaScript SDK (`run.sh js`, `tools/mldsa-js`) | **29 / 29** |
| differential AWS-LC vs RustCrypto (`ci/test-mldsa-differential.sh`) | x86_64 dispatched SIMD path: 11 unit + 7 differential pass; portable C path (SIMD masked): 11 + 7 pass; optional extra check, aarch64 under qemu-user: 11 + 6 pass. ACVP 45, Wycheproof 631, tampered 13,112 inputs agree |
| clippy (`run.sh clippy`, repository flags) | clean |
| CI-local checks | `cargo sort --workspace --check` (every lockfile workspace), every tracked `Cargo.lock` with `--locked`, `ci/nits.sh`, `ci/order-crates-for-publishing.py`, `ci/check-dev-context-only-utils.sh tree`: pass |
| result-judge self-check (`run.sh selfcheck`) | 20 / 20 |
| secret scan of the diff and the docs | 0 hits |

## e2e gate matrix

Each run starts one fresh `tachyon-test-validator` (all features active, minus the ones listed), runs the
native-account driver (`mldsa-account/examples/mldsa_e2e_full.rs`) and the localnet tool
(`mldsa-tests/localnet-tool`: precompile, syscall, register, hybrid), plus scripted checks, and stops the
validator. Every step carries the outcome expected for the run's gates; "pass" means the outcome matched,
including expected rejections. The active gates of every run were read back from the on-chain feature accounts.

| # | run | deactivated gates | accounts rows | tool rows | checks | total | what it proves |
|---|---|---|---:|---:|---:|---:|---|
| 1 | `on` | – | 93 | 31 | 1 | 125 | everything works: native accounts -44/-87 (transfers, cross-level, 12 sequential transfers reconciled against `getFeeForMessage`, negatives, resend and **re-sign** of a landed transfer both `AlreadyProcessed` with one debit), precompile -44/-87 (bad signature, wrong message, zero signatures, zero CU, CPI introspection, reserved context refused), legacy / v0 precompile refused (`UnsupportedVersion`), `sol_mldsa_verify` on SBPF v0 and v3, hybrid Ed25519 + ML-DSA, registered keys |
| 2 | `mldsa87-off` | `enable_mldsa_87` | 36 | 6 | – | 42 | -44 unchanged; level 87 refused by the precompile, the syscall and native accounts |
| 3 | `tx8k-off` | `enable_tx_v1_8k` | 36 | 6 | – | 42 | v1 capped at 4,096 bytes: -44 native transfers (4,000 B) work; the 4,114-byte hybrid and every -87 transaction refused by RPC |
| 4 | `accts-off` | `enable_mldsa_accounts` | 37 | 4 | – | 41 | native accounts refused at both levels; precompile and syscall unaffected |
| 5 | `fee-off` | `enable_mldsa_fee_model` | – | 8 | 1 | 9 | precompile on, fee model off: v1 ML-DSA priced per signature by the v1 fee rules, compute-budget instruction in v1 ignored; legacy / v0 precompile refused; reserved context refused |
| 6 | `all-off` | every ML-DSA gate and `enable_tx_v1_8k` (`enable_tx_v1`, `enable_x1_tx_v1_fees` on) | 39 | 3 | 1 | 43 | validator refuses to start with genesis programs that call the missing `sol_mldsa_verify`; then native ML-DSA refused, precompile refused (`ProgramAccountNotFound`), Ed25519 legacy and v1 transfers at 1,500 lamports |
| 7 | `none` | every gate, `enable_tx_v1` and `enable_x1_tx_v1_fees` included | 8 | 3 | – | 11 | the state the binary ships in: every ML-DSA and v1 transaction refused, never landed, no balance change; Ed25519 legacy transfer at 1,500 lamports |
| 8 | `tx-v1-only` | every gate except `enable_tx_v1` | 8 | 3 | – | 11 | `enable_tx_v1` alone accepts no v1 transaction (needs `enable_x1_tx_v1_fees`): same outcomes as `none` |
| 9 | `register-on` | – | – | 8 | – | 8 | verify-example Register + syscall verify for -44/-87 on SBPF v0 and v3 |
| 10 | `register-mldsa87-off` | `enable_mldsa_87` | – | 4 | – | 4 | Register of a level-87 key refused; -44 unaffected |
| | **total** | | **257** | **76** | **3** | **336** | **336 pass, 0 fail** |

Not covered by a validator run (covered by unit and bank tests instead): single-gate-off runs for
`enable_mldsa_precompile`, `enable_mldsa_verify_syscall` and `enable_x1_tx_v1_fees` (the last one's outcome,
v1 refused, is what `tx-v1-only` shows); an original and its re-signed copy in the same banking batch (a
localnet run cannot force one batch: covered by runtime, banking consumer, `process_entries` and unified
scheduler tests); a mixed-binary cluster (see [`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)).

The landed transactions were captured with `getTransaction` (json, jsonParsed, base64) and decoded; the
per-type table (sizes, fees, CU) is in [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md) §15, regenerated from this
run.

## Rust unit tests

`mldsa-tests/run.sh unit` (= `unit.sh test`) builds exactly what it runs and runs `cargo test` for every crate
the ML-DSA work touches, with 4 test threads; `solana-core`'s `tests/snapshots.rs` runs alone at 1 thread.

| crate | pass | fail | ignored |
|---|---:|---:|---:|
| `agave-feature-set` | 305 | 0 | 0 |
| `agave-precompiles` | 43 | 0 | 0 |
| `agave-reserved-account-keys` | 4 | 0 | 0 |
| `agave-scheduling-utils` | 29 | 0 | 0 |
| `agave-transaction-view` | 99 | 0 | 0 |
| `agave-validator` | 157 | 0 | 0 |
| `solana-core` | 666 | 0 | 4 |
| `solana-cost-model` | 58 | 0 | 0 |
| `solana-entry` | 25 | 0 | 0 |
| `solana-fee` | 80 | 0 | 0 |
| `solana-ledger` | 338 | 0 | 3 |
| `solana-perf` | 78 | 0 | 0 |
| `solana-rpc` | 119 | 0 | 0 |
| `solana-rpc-client` | 21 | 0 | 0 |
| `solana-runtime` | 704 | 0 | 3 |
| `solana-runtime-transaction` | 35 | 0 | 0 |
| `solana-streamer` | 74 | 0 | 0 |
| `solana-svm-feature-set` | 0 | 0 | 0 |
| `solana-syscalls` | 79 | 0 | 0 |
| `solana-test-validator` | 9 | 0 | 0 |
| `solana-unified-scheduler-pool` | 30 | 0 | 0 |
| `x1-mldsa-account` | 36 | 0 | 1 |
| `x1-mldsa-cli` | 34 | 0 | 1 |
| `x1-mldsa-program` | 15 | 0 | 0 |
| `x1-mldsa-verify` | 18 | 0 | 0 |
| **total** | **3,056** | **0** | **12** |

**Accepted failures (known environment limit).** Six `solana-runtime` snapshot tests failed with `ENOMEM` in the
4-thread run (io_uring under the sandbox's small locked-memory limit) and passed when re-run alone at 1 thread:
`accounts_lt_hash::tests::test_snapshots::all_features`,
`accounts_lt_hash::tests::test_verify_accounts_lt_hash_at_startup::features_all_indexlimit_minimal_expects`,
`snapshot_bank_utils::tests::test_bank_fields_from_snapshot::_allow_deprecated_storageaccess_mmap_expects`,
`snapshot_bank_utils::tests::test_bank_fields_from_snapshot::storageaccess_file_expects`,
`snapshot_bank_utils::tests::test_bank_from_latest_snapshot_archives`,
`snapshot_bank_utils::tests::test_roundtrip_bank_to_and_from_full_snapshot_simple`. `v4.1` fails them the same
way in such a sandbox. The judge (`mldsa-tests/py/parse_unit.py`) accepts only `ENOMEM` failures that pass or
fail with `ENOMEM` again when re-run alone; any other failure, a compile error, an abnormal test-binary exit or
a log without a result line fails the run.

Tests added by this work include: re-signed native transaction `AlreadyProcessed` (-44/-87) across batches and
in the same batch (bank, banking consumer, `process_entries`, unified scheduler; the bank and consumer tests
fail without the fix), legacy / v0 precompile rejection with precompile on and fee model off, the 8-signature
cap in fee and signature details, the byte budget from `enable_tx_v1` (bank and replay), `accepts_tx_v1`,
`enable_x1_tx_v1_fees` vs `enable_tx_v1`, reserved context (precompile, syscall, CLI, JS), syscall -87 gate
order, AWS-LC unexpected-failure handling and its counter.

## Other checks

* **JavaScript SDK:** `npm test` in `tools/mldsa-js` (Node.js ≥ 20.19): 29 / 29, including byte-identical
  transactions against the Rust CLI, shared address vectors, the -87 default, deterministic-only signing, the
  reserved context and the 8,192 / 8,193-byte boundary. Rerun for this documentation update: 29 / 29.
* **Differential tests** (`mldsa-verify/tests/differential.rs`): AWS-LC against RustCrypto `ml-dsa` on random
  keys and messages, tampered inputs, ACVP and Wycheproof vectors, at every parameter set. The Buildkite PR
  pipeline runs `ci/test-mldsa-differential.sh` (x86_64: dispatched path, then portable path with every SIMD
  extension masked). `--aarch64-qemu` cross-builds the same tests and runs them under qemu-user: an optional
  extra check (X1 validators are x86_64 only), run once for this release.
* **clippy** `-D warnings` with the repository's lint flags (`default_trait_access`, `arithmetic_side_effects`,
  `manual_let_else`, `uninlined-format-args`, `used_underscore_binding`) on `--lib --bins --tests --examples` of
  the touched crates, and on the stand-alone localnet tool: clean.
* **Formatting:** stable rustfmt shows no diff in any file the work touches; the repository's `rustfmt.toml`
  needs nightly, which was not installed locally, so the nightly check runs in CI only. `shellcheck` was not
  installed locally.
* **Secret scan** of the PR diff and the docs: 0 hits (no keypairs, seeds or tokens; feature keypairs are kept
  off-repo).

## Since the full run

| commit | change | rerun |
|---|---|---|
| `5ee1ca32a3`, `f91294b8d9`, `f117f67148` | docs, test-suite README, regenerated HTML | self-check |
| `d77263f6ca` | `mldsa_unexpected_failures_total` field in the `tpu-verifier` / `tpu-vote-verifier` datapoints (metrics only) | `solana-core` `sigverify_stage` 15 / 15, `x1-mldsa-verify` 11 + 7, clippy |
| `c3106d8bd1` | test renamed (`test_mldsa_accounts_gate_off_in_batch_upstream_results`) | `solana-runtime` `test_mldsa` 25 / 25 |
| documentation commits after `c3106d8bd1` | docs, comments in `ci/test-mldsa-differential.sh` | `run.sh selfcheck`, CI-local checks |

## How to rerun

```sh
# from the repository root; every path and port is configurable (mldsa-tests/lib/common.sh)
mldsa-tests/run.sh selfcheck   # the result judges (no cargo, no validator)
mldsa-tests/run.sh unit        # cargo test of every touched crate + localnet tool build
mldsa-tests/run.sh clippy
mldsa-tests/run.sh js
mldsa-tests/run.sh build       # release validator and drivers for the e2e
mldsa-tests/run.sh e2e         # all ten runs (one validator at a time), then the analysis
mldsa-tests/run.sh e2e on none # selected runs only
ci/test-mldsa-differential.sh  # differential tests (add --aarch64-qemu for the optional qemu run)
```

Every command exits non-zero if anything it ran failed. Results go to `mldsa-tests/out/` (no ledgers, no keys):
`e2e-summary.txt` per run and row, `e2e/features-<run>.txt` (active gates), `e2e/cost-<run>.txt`,
`analysis/onchain-identification.md`, `unit/summary.txt`. Resources: ~25 GB of disk for the debug and release
targets; the validator plus a release build fit in 16 GB of memory.
