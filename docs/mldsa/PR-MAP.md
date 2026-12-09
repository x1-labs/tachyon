# Old PRs #62-#70 → PR #71

PR #71 (branch `feat/mldsa-v41-combined`) carries all of the ML-DSA work that was split over PRs #62 to #70. This
page maps each old PR to where its work lives now and records the coverage check that was made for it.

**Status of the old PRs.** Superseded by #71. #68 and #69 were merged into the #67 and #63 branches before #71
existed. #62-#67 and #70 are still open drafts with their branches untouched; closing them is left to the
repository owner (not done by the authors of #71). Merging #71 is not being pursued for now.

## Map

| PR | title (short) | head | where its work lives in #71 | status of the work |
|---|---|---|---|---|
| [#62](https://github.com/x1-labs/tachyon/pull/62) | ML-DSA precompile | `92c56aded0` | `precompiles/src/mldsa.rs`, `mldsa-program/` (id, layout, prices), `cost-model` (block cost), `feature-set` (`enable_mldsa_precompile`), `reserved-account-keys`, `runtime-transaction` (signature counts); docs [`DESIGN.md`](DESIGN.md), [`WALLET_API.md`](WALLET_API.md), [`WHITEPAPER.md`](WHITEPAPER.md) | in #71; changed: v1-only, ≤ 8 signatures counted, reserved context, level 87 behind `enable_mldsa_87`, new gate id |
| [#63](https://github.com/x1-labs/tachyon/pull/63) | tx v1 RPC / 4 KB | `886b6edad2` | `rpc/src/rpc.rs` (v1 size caps, decode guard), `perf` / `core` sigverify, `streamer` + `validator` + `test-validator` (QUIC limits), `fee` (v1 fee rules), `cost-model` (block byte budget), `ledger`, `runtime`, `transaction-view`, `scheduling-utils`, `rpc-client` | in #71; changed: v1 accepted only with `enable_tx_v1` **and** `enable_x1_tx_v1_fees` (`accepts_tx_v1`), fee rules on their own gate, byte budget from `enable_tx_v1` on v1 bytes only |
| [#64](https://github.com/x1-labs/tachyon/pull/64) | mldsa-cli + JS SDK | `869ec77fe0` | `tools/mldsa-cli/` (keygen, pubkey, native-address, sign, verify, verify-send, hybrid-send, account airdrop/transfer/show, smoke scripts), `tools/mldsa-js/` (`x1-mldsa-sdk` + tests) | in #71; changed: vault commands/helpers removed, ML-DSA-87 default, deterministic signing only, reserved context refused, transaction cap raised to 8 KB |
| [#65](https://github.com/x1-labs/tachyon/pull/65) | ML-DSA vault | `2f960a0806` | – | **removed** on owner decision (2026-12-07): program, vault CLI, CLI/SDK vault parts, tests, docs. Its shared base (precompile, RPC) is in #71 through #62/#63 |
| [#66](https://github.com/x1-labs/tachyon/pull/66) | core fixes: fee model, syscall, RPC | `ff44cdec25` | `fee` (`enable_mldsa_fee_model`, 1,500 minimum), `syscalls/src/lib.rs` + `mldsa-program/src/syscall.rs` (`sol_mldsa_verify`, key read from account data), `mldsa-program/verify-example` (SBPF v0 and v3 `.so`), `rpc` follow-ups, `svm-feature-set`; doc [`rollout.md`](rollout.md) | in #71; changed: reserved context, -87 gate checked before length checks, new gate ids |
| [#67](https://github.com/x1-labs/tachyon/pull/67) | native ML-DSA accounts | `78d3b1c08c` | `mldsa-account/` (marker slot, auth data, address derivation v2, signing payload, builder, examples), `precompiles/src/mldsa_account.rs` (auth program), `runtime` (`check_transactions`, status cache), `entry`, `ledger`, `perf`, `core`; doc [`native-accounts.md`](native-accounts.md) | in #71; changed: signing-payload dedup (status cache + in-batch), no level-less `from_seed`, new gate id |
| [#68](https://github.com/x1-labs/tachyon/pull/68) | AWS-LC backend (merged into #67's branch) | `6f8ca11c35` | `mldsa-verify/` (`aws_lc.rs`, `lib.rs`, `tests/differential.rs`), `.cargo/config.toml`, crate wiring | in #71; changed: AWS-LC is the **only** consensus backend on every architecture; `src/rustcrypto.rs` (RustCrypto consensus backend) dropped, RustCrypto kept as dev-only oracle; reject + log + count on unexpected errors; CI differential step |
| [#69](https://github.com/x1-labs/tachyon/pull/69) | 8 KB v1 (merged into #63's branch) | `fe0f14a067` | `feature-set` (`enable_tx_v1_8k`), `fee` (10 lamports/byte above 4,096), `streamer` (8 KB streams, large-transaction limiter), `validator` flag, banking buffers | in #71; changed: new gate id; byte budget moved to `enable_tx_v1` |
| [#70](https://github.com/x1-labs/tachyon/pull/70) | ML-DSA-87 (integration of #63, #64, #66, #67 + #68, #69) | `73ae843636` | `enable_mldsa_87` across precompile, syscall, native accounts, fee, cost; `mldsa-account/examples/mldsa_e2e_full.rs`; doc [`mldsa-87.md`](mldsa-87.md) | in #71; changed: ML-DSA-87 default in SDKs/CLI, new gate id |

Added in #71 itself (not in any old PR): the test suite `mldsa-tests/` (runners, `localnet-tool`, capture and
analysis), `ci/test-mldsa-differential.sh` and its Buildkite step, the new gate `enable_x1_tx_v1_fees`, the review
fixes ([`REVIEWS.md`](REVIEWS.md)), [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md),
[`WALLET-EXTENSION-GUIDE.md`](WALLET-EXTENSION-GUIDE.md) and the rest of this documentation set.

ML-DSA validator identity keys (owner decisions, 2026-12-07 and 2026-12-08; [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)),
also only in #71:

| part | where |
|---|---|
| key type, key file, binding record, chunking, pin / rotation cache, per-slot signature record | `mldsa-identity/` (crate `x1-mldsa-identity`) |
| `mldsa-cli identity-keygen`; identity contexts refused by `sign` | `tools/mldsa-cli/` |
| `--mldsa-identity` flag, `ValidatorConfig::mldsa_identity` | `validator/`, `test-validator/`, `core/src/validator.rs` |
| gates `enable_mldsa_identity_binding`, `enable_mldsa_identity_anchor`, `enable_mldsa_slot_signatures` | `feature-set/src/lib.rs`, `svm-feature-set/src/lib.rs` |
| identity anchor bytes (record, instruction, signed message, commitment, precompile parse) | `mldsa-program/src/identity_anchor.rs` |
| identity anchor instruction in the vote program | `programs/vote/src/{mldsa_identity_anchor,vote_processor}.rs` |
| anchor record kept by the Alpenglow vote-reward writer | `runtime/src/block_component_processor/vote_reward.rs` |
| anchor client (set / rotate instructions, identity-change / close authorizations), `mldsa-cli identity-anchor`, `identity-anchor-show`, `identity-change`, `vote-close` | `mldsa-identity/src/anchor.rs`, `tools/mldsa-cli/` |
| identity change / close of an anchored vote account need the anchored key; record retired on identity change | `programs/vote/src/{mldsa_identity_anchor,vote_processor}.rs` |
| set / rotate need the authorized withdrawer's signature; signed message v3 with the stored record's anchored slot (rotation, identity change and close bound to one life of the account; a first set is not) | `programs/vote/src/mldsa_identity_anchor.rs`, `mldsa-program/src/identity_anchor.rs` (`RecordPosition`, `vote_account_authorized_withdrawer`), `mldsa-identity/src/anchor.rs` (`AnchorTarget`), `tools/mldsa-cli/` (`--withdrawer`) |
| genesis hash in the anchor message (`InvokeContextCallback::get_genesis_hash`, `Bank::genesis_hash`) | `svm-callback/src/lib.rs`, `program-runtime/src/invoke_context.rs`, `runtime/src/bank.rs` |
| the vote state never reaches the record: enforced in release builds (`AccountDataTooSmall` for an account holding a record) and checked by the anchor instruction | `programs/vote/src/vote_state/handler.rs`, `programs/vote/src/mldsa_identity_anchor.rs` |
| key files: refuse group / world-readable, zeroize seeds | `mldsa-identity/src/keypair.rs` |
| on-chain anchors pin the gossip cache (precedence); unstaked identities evicted; rotation binding for `--mldsa-identity-next`; deterministic chunk assembly | `mldsa-identity/src/{cache,chunks}.rs`, `core/src/mldsa_identity_service.rs` |
| trailing signature FEC set at the leader; signer handle on `ClusterInfo` | `turbine/src/broadcast_stage{,/standard_broadcast_run}.rs`, `gossip/src/cluster_info.rs`, `core/src/validator.rs` |
| slot signature record, replay check (signed root recomputed from the FEC-set chain, `signed_slot_root`), blockstore split of the record (no entries for it in `get_entries_in_data_block`), `verify_ticks`, block errors | `ledger/src/shred/mldsa_slot_root.rs`, `ledger/src/{blockstore,blockstore_processor,block_error}.rs` |
| replay's proof choice (R9): one merkle proof per FEC set only in live replay of another leader's slot, every shred's proof at start-up, in the ledger tool and for the node's own slots (`ConfirmationProgress::mldsa_slot_root_per_fec_set`); comments at the blockstore's merkle-root consistency check | `ledger/src/blockstore_processor.rs`, `core/src/consensus/progress_map.rs`, `ledger/src/blockstore.rs`, `ledger/src/shred/mldsa_slot_root.rs` |
| freeze only after the slot signature check | `core/src/replay_stage.rs` |
| anchor lookup: pinned primary vote account (first anchored), key from the parent bank (one-block activation) | `ledger/src/blockstore_processor.rs` (`leader_identity_anchors`, tests `x1_anchor_lookup`) |
| release-build timing of the replay costs (ignored tests `x1_measure_*`) | `ledger/src/blockstore_processor.rs`, `ledger/src/shred/mldsa_slot_root.rs` |
| leader key choice per slot, `--mldsa-identity-next` (rotation) | `ledger/src/shred/mldsa_slot_root.rs` (`select_slot_signing_key`), `turbine/src/broadcast_stage/standard_broadcast_run.rs`, `gossip/src/cluster_info.rs` (`MlDsaSlotSigner`), `core/src/validator.rs`, `validator/src/{cli.rs,commands/run/,bin/solana-test-validator.rs}`, `test-validator/src/lib.rs`, `local-cluster/src/validator_configs.rs` |
| bank tests (anchor, gate-off bank hash), three-node local cluster | `runtime/src/bank/tests.rs`, `local-cluster/tests/mldsa_slot_signatures.rs` |
| anchor record vs. vote-state writes at the largest V4 size (TowerSync, Authorize, UpdateCommission, Withdraw, V3 -> V4) | `programs/vote/src/vote_processor.rs` (`tests::mldsa_identity_anchor_record`) |
| local-cluster test TPU takes 8 KB transactions; `ClusterConfig::deactivated_features` | `core/src/validator.rs` (`ValidatorTpuConfig::new_for_tests`), `local-cluster/src/local_cluster.rs` |
| `MlDsaIdentityBindingChunk` CRDS value, gate filters, one chunk per packet | `gossip/src/{crds_data,crds_value,crds_filter,cluster_info,protocol}.rs` |
| publish / verify / cache service | `core/src/mldsa_identity_service.rs` |
| slot-root signing and verification over real merkle shreds | `ledger/src/shred/mldsa_slot_root.rs` |
| e2e runs `identity-on`, `identity-off`, `anchor-on`, `anchor-nokey`, `anchor-off` (ledger-tool replay checks) | `mldsa-tests/{e2e.sh,build.sh,lib/common.sh}` |
| unit runner: watchdog and one re-run for the upstream scheduler-pool test hang; self-check cases | `mldsa-tests/{unit.sh,py/parse_unit.py,py/selfcheck.py}` |

## Coverage check

Made on 2026-12-07 against #71 head `c3106d8bd1`, read-only. For each old PR the changed files were taken from
`git diff --name-status <merge-base with v4.1> <PR head>` (all PRs branch from `v4.1` at `c9c029de7b`; heads
fetched from the PR branches and matched to the PR head commits). For every file the PR touched, the #71 version
was compared with the PR head version; where they differ, every line the PR added that does not appear in #71's
version of the file was listed and read. #71 squashed the history, so commits were compared by content, not by
patch id.

| PR | files changed | identical in #71 | present, changed in #71 | absent from #71 | absent files explained |
|---|---:|---:|---:|---:|---|
| #62 | 32 | 3 | 29 | 0 | – |
| #63 | 45 | 18 | 27 | 0 | – |
| #64 | 54 | 9 | 43 | 2 | `tools/mldsa-cli/src/vault.rs`, `scripts/vault-smoke.sh`: vault (removed) |
| #65 | 44 | 6 | 25 | 13 | `programs/mldsa-vault/**`, `programs/mldsa-vault-cli/**`: vault (removed) |
| #66 | 50 | 9 | 41 | 0 | – |
| #67 | 87 | 30 | 56 | 1 | `mldsa-verify/src/rustcrypto.rs`: RustCrypto consensus backend (AWS-LC only) |
| #68 | 85 | 24 | 60 | 1 | same |
| #69 | 35 | 16 | 19 | 0 | – |
| #70 | 131 | 57 | 71 | 3 | vault CLI files and `rustcrypto.rs`, as above |

What the "changed in #71" lines are, by kind (each one read):

| kind | examples | reason |
|---|---|---|
| vault code and references | CLI `vault` / `vault-address` commands and tests; JS `vault*`, `findProgramAddress`, ATA / token helpers used only by vault transfers; vault rows in docs | vault removed (owner, 2026-12-07) |
| old gate ids and descriptions | `CE7PWv…`, `7SRDB3…`, `AEWwXh…`, `5co3FD…`, `A27ygq…`, `CHeGhZ…`; feature names | new ids for every ML-DSA gate (external review, risk 5) |
| v1 acceptance and size API | `max_v1_transaction_size(feature_set)`, `enable_tx_v1` checks in sigverify, RPC, bank | replaced by `FeatureSnapshot::accepts_tx_v1` and the gate-aware size helpers (second internal review F-3, see [`REVIEWS.md`](REVIEWS.md)); the size tests exist in the new form (`test_verify_packet_tx_v1_size`, `test_verify_packet_tx_v1_feature_gate`) |
| block byte budget under `enable_tx_v1_8k` | `if enable_tx_v1_8k { MAX_BLOCK_TX_BYTES }`, `transaction_wire_size` | budget from `enable_tx_v1`, v1 bytes only (risk 1); test `test_check_block_cost_limit_tx_bytes` now parameterized over both gates |
| fee rules on `enable_tx_v1` | `v1_fee_rules = enable_tx_v1 || …` | moved to `enable_x1_tx_v1_fees` (risk 5) |
| level-less constructors and hedged signing | `MlDsaAccountKeypair::from_seed`, hedged `sign` | removed (second internal review F-8, see [`REVIEWS.md`](REVIEWS.md), deterministic signing only) |
| RustCrypto backend selection | `cfg(all(feature = "aws-lc", target_arch = "x86_64"))` dispatch, `aws-lc` cargo feature, `mod rustcrypto` | AWS-LC only, on every architecture (risk 2) |
| AWS-LC abort on unexpected errors | `internal_failure(…) -> !` after start-up | unexpected errors after start-up reject the signature, are logged and counted; only the start-up self-check aborts (risk 2, second internal review F-9, see [`REVIEWS.md`](REVIEWS.md)) |
| refactors | precompile `resolve` call shape, syscall gate order, test helpers using `Default::default()` | same behaviour plus the reserved-context and -87-first checks; clippy with the repository flags |
| documentation | DESIGN, WALLET_API, WHITEPAPER, rollout, native-accounts, mldsa-87, READMEs, `mldsa-docs.html` | rewritten for the combined state |
| lockfiles | `dev-bins/Cargo.lock`, `programs/sbf/Cargo.lock`, `Cargo.lock` | regenerated for the combined dependency set (`--locked` checks pass) |

Explicit checks, each found in #71:

| item | where in #71 |
|---|---|
| v1 RPC / TPU acceptance at 4 KB; test-validator QUIC limits | `rpc/src/rpc.rs` (size guard via `accepts_tx_v1`), `perf/src/sigverify.rs`, `test-validator/src/lib.rs`, `validator/src/commands/run/execute.rs` |
| 8 KB cap, byte surcharge, per-connection large-transaction flag | `feature-set` `enable_tx_v1_8k::MAX_TRANSACTION_SIZE`, `fee` `V1_LARGE_TRANSACTION_LAMPORTS_PER_BYTE`, `--tpu-max-large-transactions-in-flight-per-connection` (`streamer/src/quic.rs`, default 64) |
| precompile crate, default fee / CU | `precompiles/src/mldsa.rs`, `mldsa-program` `MLDSA_VERIFY_COMPUTE_UNITS` (14,400), `MLDSA_87_VERIFY_COMPUTE_UNITS` (38,400) |
| `sol_mldsa_verify` + verify-example programs (SBPF v0 / v3) | `syscalls/src/lib.rs`, `mldsa-program/src/syscall.rs`, `mldsa-program/verify-example/x1_mldsa_verify_example{,_v3}.so` |
| native accounts: auth program, marker slot, address derivation v2, builder | `precompiles/src/mldsa_account.rs`, `mldsa-account/src/lib.rs` (`ADDRESS_DOMAIN = "x1-mldsa-account-v2"`, `derive_address`), `mldsa-account/src/builder.rs` |
| -87 everywhere | `enable_mldsa_87` in precompile, syscall, native accounts, fee, cost model; CLI / SDK default |
| `mldsa-cli` (keygen, address, sign, send, native transfers), JS SDK + tests | `tools/mldsa-cli/` (34 tests), `tools/mldsa-js/` (29 tests) |
| localnet tooling | `mldsa-tests/localnet-tool/`, `mldsa-account/examples/mldsa_e2e_full.rs`, `tools/mldsa-cli/scripts/{smoke,native-smoke}.sh` |
| docs from each PR | `docs/mldsa/` (DESIGN, WALLET_API, WHITEPAPER, rollout, native-accounts, mldsa-87), `tools/mldsa-cli/README.md`, `tools/mldsa-js/README.md`, `mldsa-program/verify-example/README.md` |
| CI scripts, Cargo / feature wiring, genesis / feature set | `ci/test-mldsa-differential.sh` + Buildkite step; workspace members and lockfiles; `feature-set/src/lib.rs` (`FEATURE_NAMES`, `FeatureSnapshot`), test-validator activates all gates by default |

**Result: nothing legitimate is missing.** Every file or hunk of #62-#70 is in #71, or was deliberately removed or
replaced for a documented reason (vault removal, AWS-LC-only backend, new gate ids and the separate v1 fee gate,
ML-DSA-87 default, deterministic-only signing, review fixes). Nothing was ported in this pass.
