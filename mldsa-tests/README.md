# mldsa-tests — ML-DSA test suite

Unit, lint and localnet end-to-end tests for X1's ML-DSA support (precompile,
`sol_mldsa_verify` syscall, native ML-DSA accounts, ML-DSA-87, 8 KB v1
transactions). Design: `docs/mldsa/TECH-DESIGN-GUIDE.md`.

Nothing in this directory is a workspace member: the localnet tool has its own
`Cargo.lock`, and the scripts are plain bash + python3.

```
mldsa-tests/
  run.sh                one-command runner (below)
  unit.sh               cargo test / clippy / fmt / npm test
  build.sh              release validator and drivers
  e2e.sh                gate matrix on a local tachyon-test-validator
  lib/common.sh         every setting (env overridable), gate and program ids
  localnet-tool/        precompile / syscall / register / hybrid driver (Rust)
  py/capture.py         getTransaction json/jsonParsed/base64 + account infos
  py/analyze.py         decode captured txs; explorer links; one example per tx type
  py/summarize_e2e.py   pass/fail per run and row
  py/parse_unit.py      pass/fail/ignored per crate; decides which test failures are known-OK
  py/onchain_guide.py   per-type "how to identify it on chain" guide from the captures
  py/selfcheck.py       checks that the result judges report failures (run.sh selfcheck)
```

The native-account driver lives with its crate:
`mldsa-account/examples/mldsa_e2e_full.rs` (native accounts, both levels).

## Prerequisites

* Rust toolchain from `rust-toolchain.toml` (1.95.0). The verify-example
  programs are checked in as `.so` files; rebuilding them needs `cargo-build-sbf`
  with platform-tools v1.54 (see `mldsa-program/verify-example/README.md`).
* `python3`, `curl`, `flock` (util-linux), Node.js >= 20.19 for `tools/mldsa-js`.
* Disk: ~25 GB for debug + release targets. Memory: the validator plus a release
  build fit in 16 GB.
* Free localhost ports 61899/61902/61910 and 61920-61990 (configurable).

## Usage

```sh
mldsa-tests/run.sh unit      # cargo test of every touched crate + the localnet tool build
mldsa-tests/run.sh clippy    # clippy -D warnings: workspace crates (--lib --bins --tests --examples) + stand-alone crates
mldsa-tests/run.sh js        # tools/mldsa-js: npm test
mldsa-tests/run.sh fmt       # rustfmt check
mldsa-tests/run.sh build     # release builds for the e2e
mldsa-tests/run.sh e2e       # all fifteen validator runs, then analyze
mldsa-tests/run.sh e2e on tx8k-off   # selected runs only
mldsa-tests/run.sh selfcheck # the result judges report failures (no cargo, no validator)
mldsa-tests/run.sh all
```

**Exit status.** Every command exits 0 only if everything it ran passed, so CI can
rely on it:

* `unit` / `clippy` / `js` / `fmt`: non-zero if any cargo or npm step failed. Unit
  test failures are judged by `py/parse_unit.py`; the only accepted failures are
  tests that failed with `ENOMEM` in the 4-thread run and, when re-run alone,
  passed or failed with `ENOMEM` again, and a scheduler-pool test hang that passes on
  its one re-run (see Known-OK failures). A test that fails in parallel for any other
  reason fails the run even if it passes on the re-run (reported as FLAKY). The test
  step builds exactly what it runs and records each cargo test run's exit status
  (`unit/exit-codes.txt`); a run that exited non-zero fails unless all its failures
  are accepted, and a compile error, a test binary that did not exit normally
  (`process didn't exit successfully`, any status or signal) or a log without a
  `test result:` line fails it. The stable workspace rustfmt check is reported
  but not counted (`rustfmt.toml` needs nightly); with nightly installed it counts.
* `e2e`: non-zero if any row of any run did not have its expected outcome, a
  driver exited non-zero, a validator failed to start, or a validator is still
  running at the end.
* `selfcheck` feeds synthetic logs to the two judges and checks they fail and
  pass where they should.

Settings (all optional, see `lib/common.sh`):

| variable | default | meaning |
|---|---|---|
| `X1_MLDSA_TARGET_DIR` | `target` | debug/test/clippy target dir |
| `X1_MLDSA_REL_TARGET_DIR` | `target` | release target dir (validator, drivers) |
| `X1_MLDSA_BUILD_LOCK` | – | if set, every cargo call runs under `flock` on this file |
| `X1_MLDSA_E2E_LOCK` | – | if set, the whole e2e holds `flock` on this file (one validator per host) |
| `X1_MLDSA_LEDGER_ROOT` | `$TMPDIR/x1-mldsa-tests-ledgers` | fresh ledger per run (holds validator keypairs: never publish) |
| `X1_MLDSA_KEYS_DIR` | `$X1_MLDSA_LEDGER_ROOT/keys` | e2e key files (0600), deleted when the e2e ends |
| `X1_MLDSA_OUT` | `mldsa-tests/out` | results (git-ignored; safe to publish: no ledgers, no keys) |
| `X1_MLDSA_RPC_PORT` / `_FAUCET_PORT` / `_GOSSIP_PORT` / `_DYNAMIC_PORTS` | 61899 / 61910 / 61902 / 61920-61990 | validator ports |
| `CARGO_BUILD_JOBS` | cargo default | parallel jobs |

`e2e.sh` refuses to start if any `tachyon-test-validator` is already running,
starts exactly one per run, and stops it (and deletes the key dir) on exit,
including on Ctrl-C.

## The e2e gate matrix

Every run starts a fresh `tachyon-test-validator` (all features active, minus
the ones listed) with the verify-example program (SBPF v0 at `54Ys…63ahU`,
SBPF v3 upgradeable at `7cj8…uBi3`) loaded at genesis.

| run | deactivated | what it proves |
|---|---|---|
| `on` | – | everything works: native accounts (-44/-87, transfers, cross-level, 12 sequential transfers reconciled against `getFeeForMessage`, negatives, resending the same signed transaction and **re-signing the same payload** both rejected as `AlreadyProcessed` with one debit), precompile -44/-87 incl. bad signature / wrong message / zero-signature / zero-CU / CPI-introspection / the **reserved context** `x1-mldsa-account-v1` refused, **legacy and v0 transactions with a precompile instruction refused** (`UnsupportedVersion`), `sol_mldsa_verify` (v0 and v3 programs) incl. tampered signature and wrong message, hybrid Ed25519 + ML-DSA, registered keys |
| `mldsa87-off` | `enable_mldsa_87` | -44 unchanged; **level 87 rejected** by the precompile, the syscall (invalid parameter set) and native accounts (RPC names the gate) |
| `tx8k-off` | `enable_tx_v1_8k` | v1 capped at 4,096 bytes: ML-DSA-44 account transfers (4,000 B) work, the 4,114-byte hybrid and every -87 tx are refused by RPC |
| `accts-off` | `enable_mldsa_accounts` | native accounts rejected at both levels; precompile and syscall unaffected |
| `fee-off` | `enable_mldsa_fee_model` | precompile on, fee model off: v1 ML-DSA transactions priced per signature by the v1 fee rules (`enable_x1_tx_v1_fees`), a compute-budget instruction in the v1 message ignored; legacy / v0 transactions with a precompile instruction refused (`UnsupportedVersion`, no fee); reserved context refused |
| `all-off` | every ML-DSA gate: `enable_mldsa_precompile`, `enable_mldsa_verify_syscall`, `enable_mldsa_fee_model`, `enable_mldsa_accounts`, `enable_mldsa_87`, `enable_tx_v1_8k` (`enable_tx_v1` and `enable_x1_tx_v1_fees` stay on) | the state this release ships in, apart from v1. First the validator is started with the verify-example programs and must refuse to start (`Unresolved symbol (sol_mldsa_verify)`: programs that call the syscall cannot be loaded while it does not exist). Then, without them: native ML-DSA transfers refused at both levels (RPC names the gate for -44; -87 is over 4,096 bytes), the precompile refused in v1 and legacy transactions (`ProgramAccountNotFound`, charged like an unknown program), Ed25519 legacy and v1 transfers work at 1,500 lamports as before |
| `none` | every gate, `enable_tx_v1` and `enable_x1_tx_v1_fees` included | the state this binary ships in: native ML-DSA transfers (both levels), an Ed25519 v1 transfer and the precompile refused, never landed, no balance change; Ed25519 legacy transfer works at 1,500 lamports. No genesis programs (see `all-off`) |
| `tx-v1-only` | every gate except `enable_tx_v1` | `enable_tx_v1` alone does not accept v1 (needs `enable_x1_tx_v1_fees` too): same rows and outcomes as `none` (small v1 refused as an unsupported version, large v1 by the RPC size guard) |
| `register-on` | – | verify-example Register + syscall verify for -44/-87 on v0 and v3 programs |
| `register-mldsa87-off` | `enable_mldsa_87` | Register of a level-87 key rejected (level gate on Register); -44 unaffected |
| `identity-on` | – (started with `--mldsa-identity`, key from `mldsa-cli identity-keygen`) | an Ed25519 keypair file as `--mldsa-identity` stops the validator at start-up; the ML-DSA-87 identity key is loaded, its binding is published in gossip, read back, verified and cached (validator log); native-account rows as in `on` |
| `identity-off` | `enable_mldsa_identity_binding` (started with `--mldsa-identity`) | key loaded and checked, nothing published or accepted; native-account rows as in `on` |
| `anchor-on` | – (started with `--mldsa-identity K1 --mldsa-identity-next K2`) | a set without the vote account's withdrawer is refused (A7); the identity anchor is set in the vote account (`mldsa-cli identity-anchor`, node identity and withdrawer signing); replayed, tampered, non-anchored-key, wrong-identity and other-anchored-slot anchors refused; rotated K1 -> K2 (anchored slot kept: the pin); the anchored vote account's identity change and close refused without the anchored key, with the rotated-away key or tampered, and the signed identity change simulates clean (`mldsa-cli identity-change`, `vote-close`); the leader's slots carry the signature FEC set and switch to K2 in the block right after the rotation's block (one-block activation); `agave-ledger-tool verify` replays the ledger from genesis |
| `anchor-nokey` | – (no `--mldsa-identity`) | a set without the withdrawer refused, anchor set and rotated, replayed rotation refused; identity change and close need the anchored key (as in `anchor-on`); no signature sets, and the ledger replay rejects exactly the block after the anchor's block (one-block activation) |
| `anchor-off` | `enable_mldsa_identity_anchor`, `enable_mldsa_slot_signatures` (started with `--mldsa-identity`) | the anchor instruction is refused (invalid instruction data), no signature sets, the ledger replays |

Each driver marks every step with the expected outcome for the run's gates
(`pass` = outcome as expected, including expected rejections). Expected counts
(all passing, at the PR head; 545 in total over fifteen runs):

| run | accounts | localnet tool | checked rows |
|---|---|---|---|
| `on` | 93 | 31 | 1 (legacy / v0 precompile refused) |
| `mldsa87-off` | 36 | 6 | – |
| `tx8k-off` | 36 | 6 | – |
| `accts-off` | 37 | 4 | – |
| `fee-off` | – | 8 | 1 (legacy / v0 precompile refused) |
| `all-off` | 39 | 3 | 1 (start-up refusal) |
| `none` | 8 | 3 | – |
| `tx-v1-only` | 8 | 3 | – |
| `register-on` | – | 8 | – |
| `register-mldsa87-off` | – | 4 | – |
| `identity-on` | 93 | – | 4 (start-up refusal, key loaded, binding published, binding verified) |
| `identity-off` | 93 | – | 3 (start-up refusal, key loaded, nothing published) |
| `anchor-on` | – | – | 8 (set without the withdrawer refused, anchor set, negatives, rotation, identity change and close need the anchored key, signature sets, key switch one block after the rotation, ledger replay) |
| `anchor-nokey` | – | – | 7 (set without the withdrawer refused, anchor set, negatives, rotation, identity change and close need the anchored key, no signature sets, replay rejects the block after the anchor) |
| `anchor-off` | – | – | 3 (anchor refused, no signature sets, ledger replay) |

See `out/e2e-summary.txt` for the exact numbers of a run.

## Not covered by the matrix

* Single-gate-off runs for `enable_mldsa_precompile`, `enable_mldsa_verify_syscall`
  and `enable_x1_tx_v1_fees` (the last one is covered by `tx-v1-only`'s outcome: v1
  refused). Each gate's off behaviour is covered by unit and bank tests
  (`solana-fee`, `solana-cost-model`, `agave-precompiles`, `solana-syscalls`,
  `solana-runtime`, `solana-rpc`), not by a validator run.
* An original and a re-signed native copy in the same banking batch: a localnet
  run cannot force two transactions into one batch. Covered by runtime, banking
  consumer, `process_entries` and unified-scheduler tests (copy `AlreadyProcessed`).
* The verify-example programs in `all-off`: they cannot be loaded without
  `sol_mldsa_verify`; the run checks that the validator refuses them, instead of
  running their instructions.
* A mixed-binary cluster (v4.1 validators next to this release): left for later.
* Other architectures: X1 validators are x86_64 only, and the e2e runs on x86_64.
  As an optional extra check the differential tests were run once for aarch64
  under qemu-user (`ci/test-mldsa-differential.sh --aarch64-qemu`).

## Reading the results

```
out/
  e2e-summary.txt / .json   pass/fail per run and row (exit 1 if any failure)
  e2e/rows.log              driver exit codes, in order
  e2e/accounts-<run>.jsonl  native-account steps (one JSON object per step)
  e2e/tool-<run>.jsonl      localnet-tool steps (size, fee, CU, logs, simulate, getFeeForMessage)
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

* Snapshot tests in `solana-runtime` (`accounts_lt_hash::tests::test_snapshots*`,
  `test_verify_accounts_lt_hash_at_startup*`, `snapshot_bank_utils::tests::*snapshot*`,
  `snapshot_minimizer::tests::*`) fail with `ENOMEM` under a small memlock limit
  (io_uring; e.g. an 8 MB sandbox), most of them only under parallel threads;
  `test_bank_fields_from_snapshot::storageaccess_file_expects` can fail even alone.
  v4.1 fails them identically there; they pass with a normal memlock limit.
  `unit.sh` re-runs them with 1 thread and accepts them only if the failure is
  `ENOMEM` (any other failure, in either run, counts).
* `solana-core`'s `tests/snapshots.rs` can hang under parallel test threads;
  `unit.sh` runs it on its own with `--test-threads=1`.
* The `solana-unified-scheduler-pool` lib tests can deadlock under parallel test
  threads (upstream checkpoint-ordering race in its `sleepless_testing` tests, about
  1 run in 10 at 4 threads, at this branch's head and before the ML-DSA identity
  work alike). `unit.sh` kills only that test binary after `USP_TIMEOUT` seconds
  (default 600) and re-runs the same binary once; `parse_unit.py` accepts the hang
  only if the re-run passes (KNOWN-OK HANG), and counts the crate from the re-run.
* `cargo fmt --check` on stable prints warnings for the nightly-only options in
  `rustfmt.toml`; the check is only conclusive with a nightly toolchain.
* Benches (`--all-targets`) need nightly (`#![feature(test)]`); clippy covers
  `--lib --bins --tests --examples`.
