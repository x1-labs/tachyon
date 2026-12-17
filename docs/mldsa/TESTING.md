# ML-DSA testing: matrix, results, how to rerun

The test suite lives in `mldsa-tests/` (details: `mldsa-tests/README.md`). This page records what was run for
PR #71, on which code, with which gate setup, and what came out. All runs are local, on x86_64, the only
supported validator architecture.

**Code under test.** Everything below except the JS SDK and the differential tests ran on the code of
`2048f2bedd` (2026-12-09, R9: replay walks every shred's merkle proof except in live replay of another leader's
slot, change-plus-set size measured, withdrawer-absent case on the local cluster; on top of R8: anchor set and
rotate need the vote account's withdrawer, anchor message v3 with the anchored slot, release-build vote-state size
guard; and R7: the pin, identity change and close needing the anchored key, the FEC-set chain, the genesis hash;
[`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)). The release build (e2e) and the first local-cluster run were built from
`17675e413e`; `2048f2bedd` changes one test's code only (a clippy lint), after which clippy, the unit suite and the
gate-off local-cluster run were done. The replay cost timings are from R8 (`ef75949c51`): the walks themselves did
not change in R9, only which one replay uses where. The JS SDK and differential results are from code head
`80f2ecdf2e`; neither the SDK nor the verifier changed since.

## Summary

| what | result |
|---|---|
| localnet e2e gate matrix (`run.sh e2e`) | **547 / 547 rows pass** over 15 validator runs (12 earlier runs + `anchor-on`, `anchor-nokey`, `anchor-off`, each ending with a ledger replay from genesis; a set without the withdrawer refused (A7), one-block anchor activation, a rotation with both keys that keeps the anchored slot, a rotation signed for another anchored slot refused, and identity change / close refused without the anchored key asserted), 0 validators left running |
| three-node local cluster (`local-cluster/tests/mldsa_slot_signatures.rs`) | gate on and gate off: pass (gate off on its re-run: the first run's six fresh clusters never rooted a slot, the known start-up flake, see below); a set without the withdrawer, its account present or absent, is refused; an anchor set mid-epoch is enforced from the next block; an anchored vote account's identity change is refused without the ML-DSA signature (see below) |
| Rust unit tests (`run.sh unit`, 29 workspace crates + the localnet tool build) | **3,619 pass, 1 fail, 23 ignored as the runner counts after its 1-thread re-run; 3,620 / 0 with the last test run alone** (judge: `RESULT OK`). Stated plainly: the 4-thread run exited 101 with 8 `solana-runtime` snapshot tests failing on `ENOMEM`; the 1-thread re-run also exited 101 (7 passed, `test_bank_fields_from_snapshot::storageaccess_file_expects` hit `ENOMEM` again), and that test passed when run alone. No other failure. The scheduler-pool tests did not hang (known upstream hang, see below) |
| replay cost timing (release build, `x1_measure_*`, six runs, R8; warm reads) | pin lookup 0.18-0.36 ms at 10k vote accounts, 2.3-3.9 ms at 100k; a full-size signed slot (32,096 data shreds): second read and chain walk 16-22 ms in live replay (one proof per FEC set); 55-63 ms with one proof per shred, which start-up replay, the ledger tool and the node's own slots use since R9; see [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §6 "Costs" |
| JavaScript SDK (`run.sh js`, `tools/mldsa-js`) | **29 / 29** |
| differential AWS-LC vs RustCrypto (`ci/test-mldsa-differential.sh`) | x86_64 dispatched SIMD path: 11 unit + 7 differential pass; portable C path (SIMD masked): 11 + 7 pass; optional extra check, aarch64 under qemu-user: 11 + 6 pass. ACVP 45, Wycheproof 631, tampered 13,112 inputs agree |
| clippy (`run.sh clippy`, repository flags) | clean |
| CI-local checks | `cargo sort --workspace --check` (every lockfile workspace), every tracked `Cargo.lock` with `--locked`, `ci/nits.sh`, `ci/order-crates-for-publishing.py`, `ci/check-dev-context-only-utils.sh tree`: pass |
| result-judge self-check (`run.sh selfcheck`) | 25 / 25 (adds the scheduler-pool hang cases) |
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
| 11 | `identity-on` | – (`--mldsa-identity <ML-DSA-87 key>`) | 93 | – | 4 | 97 | an Ed25519 keypair file given as `--mldsa-identity` stops the validator at start-up; the ML-DSA-87 key is loaded (short form logged); the binding is published in gossip (7,262 B, 8 chunks), read back, assembled, verified with AWS-LC and cached, nothing refused; every native-account row as in `on` |
| 12 | `identity-off` | `enable_mldsa_identity_binding` (`--mldsa-identity` given) | 93 | – | 3 | 96 | key loaded and checked, but nothing published or accepted; every native-account row as in `on` |
| 13 | `anchor-on` | – (`--mldsa-identity K1 --mldsa-identity-next K2`, ML-DSA-87) | – | – | 8 | 8 | a set signed by the node identity and the key but not by the vote account's withdrawer is refused (missing signature, A7); the identity anchor is set in the vote account in slot 36 with the node identity and the withdrawer signing (7,772-byte transaction, fee 441,680 lamports, level 87, sequence 1); a replayed set, a tampered signature, a non-anchored key, a wrong node identity and a rotation signed for another anchored slot are refused, record unchanged; rotation K1 -> K2 (sequence 2, anchored slot still 36), its replay refused; `UpdateValidatorIdentity` without the ML-DSA signature, with the rotated-away key K1 and tampered, and a full withdraw without it, are refused (missing signature) with the record unchanged, and the identity change signed by K2 simulates clean; the leader's slots carry the signature FEC set (64 shreds) and switch to K2 in the block right after the rotation's block (rotation in slot 38, first K2 slot 39); `agave-ledger-tool verify` replays the ledger from genesis with every block valid |
| 14 | `anchor-nokey` | – (no `--mldsa-identity`) | – | – | 7 | 7 | a set without the withdrawer refused (A7), anchor set and rotated (sequence 2, anchored slot kept), replayed rotation refused, identity change and close refused without the anchored key (as in `anchor-on`), no signature sets; the ledger replay accepts every slot up to the anchor's block (36) and rejects exactly the next one (37: "slot leader has an ML-DSA identity anchor but the slot has no signature"): one-block activation |
| 15 | `anchor-off` | `enable_mldsa_identity_anchor`, `enable_mldsa_slot_signatures` (`--mldsa-identity` given) | – | – | 3 | 3 | the anchor instruction fails as invalid instruction data (as before the change), no signature sets, the ledger replays |
| | **total** | | **443** | **76** | **28** | **547** | **547 pass, 0 fail** |

Not covered by a validator run (covered by unit and bank tests instead): single-gate-off runs for
`enable_mldsa_precompile`, `enable_mldsa_verify_syscall` and `enable_x1_tx_v1_fees` (the last one's outcome,
v1 refused, is what `tx-v1-only` shows); an original and its re-signed copy in the same banking batch (a
localnet run cannot force one batch: covered by runtime, banking consumer, `process_entries` and unified
scheduler tests); a mixed-binary cluster (see [`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)). Several leaders are covered by
the three-node local cluster below, not by the single-validator matrix.

## Three-node local cluster

`cargo test -p solana-local-cluster --test mldsa_slot_signatures` (debug build): three staked validators, each
nodes 0 and 1 run with an ML-DSA-87 key, node 2 without one; all three get an anchor through the vote program. Node 0
also runs with an ML-DSA-44 next key (`--mldsa-identity-next`) and rotates to it after the anchors.

* `test_mldsa_slot_signatures_three_nodes` (both gates on, pass, R9 run, first attempt failed to root and was
  restarted once): an anchor set signed by node 0's identity without its withdrawer (the vote keypair), simulated, is
  refused (`InstructionError(1, MissingRequiredSignature)`), with the withdrawer's account present but not signing
  and (R9) absent from the instruction; the anchors are then set signed by both. Before the anchors, every leader's
  slots are rooted (nodes 0 and 1 sign, 59 and 52; node 2's 21 unsigned slots are accepted: no anchor, no
  requirement). Node 2's anchor landed **mid-epoch** in slot 140 (epoch 2). Its slots built on slot 140 or a rooted
  descendant (141, 164, 176, 192, 224, 252, 260, 272) are all dead on node 0, the first of them, 141, right after the
  anchor's block: **activation one block after the anchor**. None of its 31 scheduled slots after the anchor is
  rooted (the rest build on dead ones). Node 0 rotated in slot 190 (its anchored slot stays 73: the pin); its next
  leader slot was signed with the new key ("signing key changed"), and its rooted slots split 74 (first key) / 21
  (next key), all valid. Nodes 0 and 1 kept rooting signed slots (36 and 68 after the anchors). Owner decision of
  2026-12-08 2:08 PM: an `UpdateValidatorIdentity` of node 1's anchored vote account, simulated against the
  cluster, is refused without the anchored key's ML-DSA signature (`InstructionError(0, MissingRequiredSignature)`)
  and succeeds with it.
* `test_mldsa_slot_signatures_three_nodes_gate_off` (`enable_mldsa_slot_signatures` deactivated, pass on its
  re-run): no signature sets, node 2's slots are rooted after its anchor (21 / 21 scheduled), nothing dead; the
  withdrawer (both cases) and identity-change checks give the same result (they belong to the anchor gate, which is
  on). In the first run of this round all six fresh clusters of this variant failed to root a slot within 60 s and
  the test failed ("no cluster rooted a slot in six attempts"), before any anchor or ML-DSA check ran; run again
  alone, it started on the first attempt and passed (`notes` logs `lc-run-1.log`, `lc-run.log`).
* Not run as a cluster: stake moved to a second, unanchored vote account of the same leader. New stake activates
  over several epoch boundaries (stake warm-up) and the test cluster's epochs double in length each time, so the
  scenario would add tens of minutes to a test that already restarts clusters; and the pin has no stake input at
  all. It is covered by `x1_anchor_lookup::test_x1_anchor_pinned_to_the_first_anchored_vote_account`: the leader's
  second vote account, with five times the stake and no anchor, stays ignored.

Harness fix found by this test: `ValidatorTpuConfig::new_for_tests` used the QUIC default of 1,232 bytes per
stream, so every local-cluster transaction over 1,232 bytes (any ML-DSA transaction) was dropped silently; the
test TPU now takes `enable_tx_v1_8k::MAX_TRANSACTION_SIZE` (8,192). Test-only code. A freshly started cluster
sometimes never confirms a slot, with or without the gate (seen on `v4.1` code paths: 2 of 3 gate-off control
starts in this sandbox); the test restarts the cluster up to 6 times (60 s each) before failing.

The landed transactions were captured with `getTransaction` (json, jsonParsed, base64) and decoded; the
per-type table (sizes, fees, CU) is in [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md) §15, regenerated from this
run.

## Rust unit tests

`mldsa-tests/run.sh unit` (= `unit.sh test`) builds exactly what it runs and runs `cargo test` for every crate
the ML-DSA work touches, with 4 test threads; `solana-core`'s `tests/snapshots.rs` runs alone at 1 thread.

| crate | pass | fail | ignored |
|---|---:|---:|---:|
| `agave-feature-set` | 308 | 0 | 0 |
| `agave-precompiles` | 43 | 0 | 0 |
| `agave-reserved-account-keys` | 4 | 0 | 0 |
| `agave-scheduling-utils` | 29 | 0 | 0 |
| `agave-transaction-view` | 99 | 0 | 0 |
| `agave-validator` | 158 | 0 | 0 |
| `solana-core` | 674 | 0 | 4 |
| `solana-cost-model` | 58 | 0 | 0 |
| `solana-entry` | 25 | 0 | 0 |
| `solana-fee` | 80 | 0 | 0 |
| `solana-gossip` | 229 | 0 | 9 |
| `solana-ledger` | 372 | 0 | 5 |
| `solana-perf` | 78 | 0 | 0 |
| `solana-rpc` | 119 | 0 | 0 |
| `solana-rpc-client` | 21 | 0 | 0 |
| `solana-runtime` | 707 (706 in the runner's count) | 0 (8 `ENOMEM` in parallel: 7 passed in the 1-thread re-run, the other one hit `ENOMEM` again there and passed when run alone afterwards) | 3 |
| `solana-runtime-transaction` | 35 | 0 | 0 |
| `solana-streamer` | 74 | 0 | 0 |
| `solana-svm-feature-set` | 0 | 0 | 0 |
| `solana-syscalls` | 79 | 0 | 0 |
| `solana-test-validator` | 9 | 0 | 0 |
| `solana-turbine` | 42 | 0 | 0 |
| `solana-unified-scheduler-pool` | 30 | 0 | 0 |
| `solana-vote-program` | 212 | 0 | 0 |
| `x1-mldsa-account` | 36 | 0 | 1 |
| `x1-mldsa-cli` | 35 | 0 | 1 |
| `x1-mldsa-identity` | 26 | 0 | 0 |
| `x1-mldsa-program` | 20 | 0 | 0 |
| `x1-mldsa-verify` | 18 | 0 | 0 |
| **total** | **3,620** (3,619 in the runner's count) | **0** (1 in the runner's count, `ENOMEM`, passed alone) | **23** |

**Accepted failures (known environment limit).** The 4-thread run exits 101: eight `solana-runtime` snapshot tests
failed with `ENOMEM` (io_uring under the sandbox's small locked-memory limit). The 1-thread re-run of those eight also
exits 101: seven passed, and `test_bank_fields_from_snapshot::storageaccess_file_expects` hit `ENOMEM` again; it
passed when run alone (`cargo test -p solana-runtime --lib -- --exact ...`, R9 run). The counts above are therefore
after re-runs, not from a single clean parallel run. (R8: eleven in parallel, ten passed at 1 thread, one alone.) Two
of the known memlock tests (`test_bank_fields_from_snapshot::storageaccess_file_expects`,
`test_roundtrip_bank_to_and_from_incremental_snapshot`) have also failed with `ENOMEM` at 1 thread in earlier runs;
`v4.1` fails them the same way in such a sandbox, and they pass with a normal memlock limit. The judge (`mldsa-tests/py/parse_unit.py`) accepts only `ENOMEM` failures that pass, or fail with `ENOMEM` again,
when re-run alone. Any other failure, a compile error, an abnormal test-binary exit or a log without a result line
fails the run.

**Known upstream hang: `solana-unified-scheduler-pool`.** In the first R5 unit run the scheduler-pool lib test
binary hung (`test_scheduler_schedule_execution_failure_without_extra_tx`, over 35 minutes) and was killed. Run alone
that test passes in 0.03 s. The binary's tests force an order of checkpoints between the test thread and the pool's
cleaner and timeout threads (`sleepless_testing`; cleaner interval and timeout 1 ms). A background thread that reaches a
later checkpoint first, e.g. reports one expired timeout listener before it has reported none, waits forever. The same
build command (`cargo test -p solana-unified-scheduler-pool --features solana-unified-scheduler-pool/agave-unstable-api
--lib`) at this head and at `9dab8a22b5` (before the identity-anchor and slot-signature commits), whole binary at 4
threads, 100 s timeout, the two runs interleaved:

| code | runs | hangs | hung tests |
|---|---:|---:|---|
| this head | 44 | 5 | `test_scheduler_active_after_stale` (4), `test_scheduler_schedule_execution_failure_without_extra_tx` |
| `9dab8a22b5` | 44 | 4 | `test_scheduler_active_after_stale` (2), `..._failure_without_extra_tx`, `..._failure_with_extra_tx` |

The hang predates this work and does not involve ML-DSA code (the pool's tests run no slot-signature or anchor
path). `test_scheduler_drop_overgrown` and `test_scheduler_drop_stale` hung too in other runs of the head binary.
`unit.sh` now kills only that binary after 600 s and re-runs it once; the hang is accepted only if the re-run passes
(`parse_unit.py`, KNOWN-OK HANG; covered by the self-check). An earlier comparison was discarded: its baseline binary was built
without `agave-unstable-api`, which compiles the pool's library (and its tests) out, so it ran 0 tests.

Identity anchor and slot signatures ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)), tests added in this revision:

* `x1-mldsa-program` `identity_anchor`, 5 tests: layout constants (record at bytes 3,634..3,762 of the vote
  account), record encode / decode and rejections (magic, check hash, level), the record in a vote account, the
  instruction and its signed message, finding the ML-DSA signature among precompile instructions.
* `solana-vote-program` `vote_processor::tests::mldsa_identity_anchor_record`, 3 tests: the largest V4 state ends
  1,293 bytes before the record; the record survives TowerSync, Authorize, UpdateCommission, a partial Withdraw and
  UpdateValidatorIdentity at that size; V3 -> V4 conversion leaves no record.
* `solana-runtime` bank tests, 2: anchor set, rotation, replayed / tampered / wrong-key / wrong-identity anchors
  refused, sizes (ML-DSA-87 7,763 B and ML-DSA-44 4,276 B with a separate fee payer); with the gate off the
  instruction fails as before and the bank hash is unchanged.
* `solana-ledger`: `shred::mldsa_slot_root` (record round trip, sizes and header; the signature FEC set round trip
  and its checks) and `blockstore_processor::test_process_blockstore_mldsa_slot_signature` (10 cases: gate on / off,
  anchored or not, signed by the anchored key, another key, over another root, or unsigned).
* `solana-turbine` `test_slot_finish_with_mldsa_slot_signature` (signed and unsigned leader);
  `solana-core` `test_dead_fork_invalid_last_tick` (gate on: the bank is held, not dead; gate off: `InvalidLastTick`).
* `x1-mldsa-identity`: set / rotate instructions verify; an on-chain anchor takes precedence over gossip.
* `solana-local-cluster` `mldsa_slot_signatures` (gate on, gate off; see above).

Replay fails closed, first-set note, change-plus-set size (R9, third independent review;
[`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §5 "Exception: a first set", "Identity change: the gap", §6 "What binds the
signature to the block"), tests added or changed:

* `solana-ledger` `shred::mldsa_slot_root::tests::blockstore_one_merkle_root_per_fec_set_every_untrusted_path`: the
  blockstore keeps one merkle root per FEC set when the set's first shred is a coding shred, when both versions
  arrive in one batch, when the other version arrives first, and when the other version's coding shreds arrive (no
  data of it recovered); recovery of the right version gives its root by both walks; a trusted insert stores a
  mixed set, which the per-shred walk refuses (`InconsistentFecSet`) and the per-set walk does not see.
* `solana-ledger` `blockstore_processor::test_process_blockstore_mldsa_slot_signature`, now 16 cases:
  `on_anchored_trusted_mixed_set`, `on_unanchored_trusted_mixed_set` (a signed slot whose data shred 1 is another
  version's, with the same entry bytes, stored by a trusted insert) are dead at start-up ("shreds of FEC set 0
  disagree on its merkle root"), while the per-set walk would have returned the signed root.
* `solana-core` `consensus::progress_map::test_mldsa_slot_root_per_fec_set_only_for_other_leaders`: the replay
  stage takes one proof per FEC set only for banks this node did not create as leader (it tests `ForkProgress::new`;
  the identity comparison is in `new_from_bank`). No unit test drives `confirm_slot` with the flag true: the live
  per-set branch is exercised by the three-node local cluster (gate on); an inverted flag would fail the two
  `trusted_mixed_set` cases.
* R9b: the runtime test also builds the -44 change + set with the new identity as the withdrawer: 8,166 B, under
  8,192 (asserted; 15,140 B at -87, over).
* `solana-runtime` `test_mldsa_identity_anchor_set_rotate_and_rejections`: also builds (does not send) an identity
  change plus the new identity's set in one transaction and asserts it is over 8,192 bytes with a separate
  withdrawer: 15,236 B at -87, 8,262 B at -44.
* local cluster: a set whose instruction omits the withdrawer's account is refused as well (simulated, both
  variants).

Withdrawer, anchor life and replay cost (R8, second independent review; [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §5
"Signatures", "Life binding", "Lockouts", §6 "Costs"), tests added or changed:

* `solana-runtime` `test_mldsa_identity_anchor_set_rotate_and_rejections`: the withdrawer not signing, absent from
  the instruction or replaced by another key: `MissingRequiredSignature`; a rotation with another anchored slot or
  without the withdrawer refused; the set and close of a re-created account (life 2), then life 3 in a later block
  with the same key and sequence: life 2's close authorization refused, life 3's own close accepted; set
  transaction sizes printed (7,804 / 7,900 B at -87, 4,317 / 4,413 B at -44).
* `solana-vote-program` `vote_state_never_overwrites_the_record`: a state that would grow into the record fails
  with `AccountDataTooSmall` on an account with an active or retired record (release builds too) and is written as
  upstream on one without.
* `solana-ledger` `signed_slot_root_walks_the_chain`: replay's one-proof-per-set variant gives the same verdict in
  every case; `blockstore_keeps_one_merkle_root_per_fec_set`; `x1_anchor_lookup` fixtures sign with the withdrawer;
  `x1_measure_leader_identity_anchors_cost`, `x1_measure_signed_slot_root_cost` (ignored; release timing).
* `x1-mldsa-program` / `x1-mldsa-identity`: message v3 layout (anchored slot), the withdrawer reader, the withdrawer
  as instruction account 2.
* local cluster: a set without the withdrawer refused (simulated). e2e: A7 (set without the withdrawer refused) and
  A2 (rotation signed for another anchored slot refused).

Pin, identity change and the independent review of the identity work (R7, [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)
§5 "Ending an anchor", §6 "What binds the signature to the block", §6a "The pin"), tests added or changed:

* `solana-ledger` `blockstore_processor::test_process_blockstore_mldsa_slot_signature`, now 14 cases: the leader's
  valid signature record on another block of the same slot (`*_reused_record`) and a block whose second entry FEC
  set does not chain to the first (`*_broken_middle_link`), anchored and unanchored: all four dead. With the R6 code
  (root taken from the trailer) the four slots were frozen (checked by temporarily restoring the old root source).
  Every case also checks that the record's range yields no entries (`get_entries_in_data_block`).
* `solana-ledger` `shred::mldsa_slot_root::tests::signed_slot_root_walks_the_chain`: the recomputed root over one,
  three and multi-FEC-set batches, in any shred order; broken middle link, another block's trailing set, no FEC set
  0, and a trailing set after an entry set that does not end a data range: refused.
* `solana-ledger` `x1_anchor_lookup`, 8 tests, rewritten for the pin (the leader has two vote accounts from genesis,
  1,000 and 5,000 SOL): first anchored account pinned (the larger, unanchored one ignored; anchoring it later does
  not move the pin), same-slot tie on address, rotation keeps the pin, signed identity change and close hand over
  to the next anchored account, pointing back does not revive, no snapshot floor, the same pin after a restart from
  a snapshot archive (genesis hash restored too); delay boundary, rotation in the leader's own slot and diverging
  forks as before.
* `solana-runtime` `test_mldsa_identity_anchor_set_rotate_and_rejections` (extended) and the new
  `test_mldsa_identity_change_gate_off_unchanged`: a set signed for another cluster refused; the anchored slot kept
  by a rotation; `UpdateValidatorIdentity` without the ML-DSA instruction, with the rotated-away key, for another
  identity or another cluster refused; full withdraw without it, with the wrong key or for another recipient
  refused; partial withdraw allowed; the signed change retires the record (sequence 3), pointing back does not
  revive it, a new set gives sequence 4; the signed close removes the account; gate off: identity change and full
  withdraw succeed with no ML-DSA instruction.
* `solana-vote-program` `mldsa_identity_anchor_record`: the gated identity change and full withdraw are refused
  without the ML-DSA signature; a same-identity update is allowed.
* `solana-turbine` `test_slot_finish_with_mldsa_slot_signature`: the root the leader signed equals the root
  `signed_slot_root` recomputes from the stored shreds.
* `x1-mldsa-program` / `x1-mldsa-identity`: record v2 and message v2 layouts, identity-change and close
  authorizations; `key_file_readable_by_others_is_refused`; `chunks::newest_complete_set_wins` (same-wallclock tie
  in either order); cache capacity frees room after `retain_identities`.
* `solana-core` `mldsa_identity_service::publishes_the_anchored_key_and_evicts_unstaked`.
* local cluster: identity change of an anchored vote account refused without the ML-DSA signature, accepted with it;
  the rotation keeps the anchored slot. e2e: `anchor-on` / `anchor-nokey` A3 (anchored slot kept) and A6 (identity
  change and close need the anchored key).

Anchor activation one block after the change (R6, [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §6a), tests added:

* `solana-ledger` `blockstore_processor::tests::x1_anchor_lookup`, 8 tests (anchors set and rotated by real v1
  transactions through the vote program and the ML-DSA precompile): the delay boundary (block of the set: no
  anchor; its child and grandchild, and a child after skipped slots: the anchor), a rotation in the leader's own
  slot (judged by the old key, the child only by the new one), diverging forks, an Ed25519-only vote account for the
  leader ignored, the snapshot record as a floor (identity changed, record erased, account closed), and the same
  anchor for the child of a bank rebuilt from a snapshot archive.
* `solana-ledger` `shred::mldsa_slot_root::tests::test_select_slot_signing_key`: the leader's key choice and
  replay's check agree.
* `agave-validator`: `--mldsa-identity-next` is passed on and requires `--mldsa-identity`.
* local cluster and e2e: one-block activation and a rotation with both keys (below and in the e2e table).

Validator identity keys, tests added by the previous revision:

* `x1-mldsa-identity`, 22 tests: key files (0600, levels, mismatched public key, seed hidden from `Debug`), binding
  encode / decode / verify, rotation, chunk split and assemble, cache pin / refresh / rotation / replay / capacity,
  and the slot-root record.
* `solana-gossip` `cluster_info::mldsa_identity_tests`, 6 tests:
  * a chunk value fits one packet, sanitizes and verifies;
  * the message split isolates chunks and is unchanged without them;
  * an unknown variant drops the whole packet (old-node behaviour);
  * an unknown ContactInfo extension is dropped on relay (why ContactInfo is not the carrier);
  * the gate controls produce, accept and forward;
  * chunks are staked-only.
* `solana-ledger` `shred::mldsa_slot_root`, 4 tests: sign and verify over real chained merkle shreds; a tampered
  root, a broken or incomplete chain, the wrong leader key or a missing binding are rejected.
* `solana-core` `mldsa_identity_service`, 4 tests: key loading; gate off produces nothing; gate on publishes and
  verifies own and peer bindings; refresh, identity change, a forged re-bind refused, a signed rotation accepted.
* `agave-validator`: `--mldsa-identity` parsing. `mldsa-cli`: `identity-keygen` levels and file mode; the identity
  contexts are refused by `sign`.

Tests added by earlier revisions include: re-signed native transaction `AlreadyProcessed` (-44/-87) across batches and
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
* **Formatting:** CI's pinned nightly (`nightly-2026-02-28`, `ci/rust-version.sh`) is now installed locally:
  `scripts/cargo-for-all-lock-files.sh -- +nightly-2026-02-28 fmt --all -- --check` passes in all six lockfile
  workspaces. It had found import grouping and long-string diffs in eleven files of earlier revisions, fixed in
  `0229c1f5be` (formatting only). `shellcheck` was not installed locally.
* **Secret scan** of the PR diff and the docs: 0 hits (no keypairs, seeds or tokens; feature keypairs are kept
  off-repo).

## Since the e2e run

Every result on this page except JS, differential and the replay cost timings is from the R9 code (`2048f2bedd`).
The two commits after it change three test comments and the docs only.

Earlier revisions' full runs (code head `ef75949c51`: e2e 547 / 547 over 15 runs, Rust 3,616 pass; code head `4f1fdcd811`: e2e 545 / 545 over 15 runs, Rust 3,612 pass; code head `0229c1f5be`: e2e 543 / 543 over 15 runs, Rust 3,605 pass; code head `c2a7bb5514`: e2e 541 / 541 over 15 runs, Rust 3,596 pass at `a3a37e6ed1`;
code head `3d59bba6be`: e2e 529 / 529 over 12 runs, Rust 3,316 pass; code head `80f2ecdf2e`: e2e 336 / 336 over 10
runs, Rust 3,056 pass) are in the history of this file.

## How to rerun

```sh
# from the repository root; every path and port is configurable (mldsa-tests/lib/common.sh)
mldsa-tests/run.sh selfcheck   # the result judges (no cargo, no validator)
mldsa-tests/run.sh unit        # cargo test of every touched crate + localnet tool build
mldsa-tests/run.sh clippy
mldsa-tests/run.sh js
mldsa-tests/run.sh build       # release validator and drivers for the e2e
mldsa-tests/run.sh e2e         # all fifteen runs (one validator at a time), then the analysis
mldsa-tests/run.sh e2e on none # selected runs only
ci/test-mldsa-differential.sh  # differential tests (add --aarch64-qemu for the optional qemu run)
```

Every command exits non-zero if anything it ran failed. Results go to `mldsa-tests/out/` (no ledgers, no keys):
`e2e-summary.txt` per run and row, `e2e/features-<run>.txt` (active gates), `e2e/cost-<run>.txt`,
`analysis/onchain-identification.md`, `unit/summary.txt`. Resources: ~25 GB of disk for the debug and release
targets; the validator plus a release build fit in 16 GB of memory.
