# ML-DSA review history

PR #71 went through four review passes on 2026-12-07: an internal review of the first combined head, an external
review, a second internal review of the revised head, and an internal re-review of the fixes. Each finding is
listed with how it was resolved and the commit that resolved it (`git log` on `feat/mldsa-v41-combined`).
Earlier reviews of the individual PRs #62-#70 are reflected in those PRs and in the state #71 started from.
The later independent reviews of the validator identity work (the first to the fifth, rounds R7 to R9b) are not
repeated here: see [`REVIEW-ANSWERS.md`](REVIEW-ANSWERS.md) §15 and, for the decisions, [`DECISIONS.md`](DECISIONS.md).

| pass | reviewed head | verdict | findings |
|---|---|---|---|
| internal review, round 1 | `a011041233` | APPROVE | 0 high, 0 medium, 4 low, 4 info (F-1..F-8) |
| external review | PR #71 as of 2026-12-07 | five consensus risks, three compatibility concerns | addressed in revision 2 |
| internal review, round 2 | `952a650d97` | NEEDS-CHANGES | 1 high, 3 low, 5 info (F-1..F-9) |
| internal re-review | `f117f67148` (fixes `952a650d97..f117f67148`) | APPROVE | F-1..F-9 fixed or documented; 2 new info notes (N-1, N-2), both fixed |

## Round 1: internal review of the first combined head (`a011041233`, APPROVE)

| id | severity | finding | resolution | commit |
|---|---|---|---|---|
| F-1 | LOW | the test runners returned exit status 0 even when tests, rows or drivers failed; a test that failed only in parallel was recorded as a pass after its 1-thread re-run | every runner exits non-zero on any failure; only `ENOMEM` snapshot failures are accepted, per test, by `parse_unit.py`; self-check of the judges | `5c0b7d15d6` |
| F-2 | LOW | switching the vault program back to its default build would freeze ML-DSA-87 vaults | documented (one-way switch) with a test; **moot since the vault was removed** (`cbb26c0b4c`) | `c95967c695` |
| F-3 | LOW | the e2e gate matrix had no run with every gate off, and no attached artifacts | `all-off` run added; the remaining single-gate-off gaps documented; later `none`, `tx-v1-only` and `fee-off` runs (round 2) | `5c0b7d15d6` |
| F-4 | LOW (inherited from #63) | bytes up to 4,096 are not surcharged, so the 16 MiB block byte budget is cheaper to fill than the compute budget | fee semantics deliberately unchanged; documented as a known limit and follow-up with the numbers ([`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)) | `37a597a90e` |
| F-5 | INFO | "every change is gated" holds for consensus only (QUIC limits, start-up AWS-LC check, Ed25519 check path change with the binary) | "every consensus change" wording; the binary-only changes listed in `rollout.md` | `37a597a90e` |
| F-6 | INFO | existing gates changed meaning in place | release rule documented; later resolved by new ids for every ML-DSA gate and a separate fee gate (external review, risk 5) | `37a597a90e`, `665f5e5460` |
| F-7 | INFO | dev-team gate keys (and the vault's placeholder program id) must change before a public release | documented; the vault id is gone with the vault; gate-key rotation stays a known limit | `37a597a90e` |
| F-8 | INFO | documentation nits (an impossible ML-DSA-87-without-8 KB exception, a loose fee comment, an unlisted vault limit) | corrected | `ce1b313c4f`, `37a597a90e` |

## External review: five consensus risks and three compatibility concerns

An external review of PR #71 identified five consensus risks. Summarized in our own words, with what was done:

| # | risk (our summary) | what was done | commits |
|---|---|---|---|
| 1 | **Byte-cap start gate.** The per-block byte budget only started with `enable_tx_v1_8k`, so once v1 transactions were enabled blocks could carry v1 bytes without any byte bound. | The 16 MiB budget applies from `enable_tx_v1` and counts v1 wire bytes only, so every block that was valid before stays valid (bank and replay tests). | `cbacdf104b`, `da62362787` |
| 2 | **CPU-dependent verification.** x86_64 used AWS-LC and other architectures used RustCrypto, so the verdict could depend on the validator's CPU; an unexpected AWS-LC error could abort the process. | AWS-LC is the only consensus backend on every architecture; RustCrypto is a dev-only oracle in a differential test that runs in CI; an unexpected AWS-LC error after start-up rejects the signature and is logged (and counted), only the start-up self-check aborts. X1 validators are x86_64 only (owner decision). | `9803ef93d5`, `956629037b`, `d77263f6ca` |
| 3 | **Re-sign double execution.** Duplicate detection keyed on a message hash that includes the ML-DSA signature, so the same native transaction re-signed (randomized signature) was a new transaction and could execute twice. | Processed native ML-DSA transactions are also keyed on a hash of their signing payload in the status cache, and a batch rejects a second transaction with the same signing payload; SDKs sign deterministically only; wallets resend, never re-sign. | `182fd0ee4e`, `c9f125e29a`, `90fa629146` |
| 4 | **Unpriced signatures during rollout.** With the precompile on and the fee model off, legacy / v0 transactions could get ML-DSA verification counted in compute without paying for it, and the counted signature number was unbounded. | ML-DSA precompile instructions are rejected in legacy / v0 messages once the precompile is active (`UnsupportedVersion`, no fee); fee and cost models count at most 8 signatures per instruction; no builtins-default-costs entry (rejection instead). | `22cf67f187` |
| 5 | **Gates changing meaning in place.** The X1 v1 fee rules were switched on by the upstream `enable_tx_v1` gate, and several ML-DSA gates had changed behavior across PR heads under the same id. | New gate `enable_x1_tx_v1_fees` for the X1 v1 fee rules; new ids for all six ML-DSA gates; v1 accepted only while `enable_tx_v1` and `enable_x1_tx_v1_fees` are both active; `enable_tx_v1`'s remaining change of meaning documented and covered by the release rule. | `665f5e5460`, `9ae6600073` |

The review closed with 16 questions; they are answered one by one in [`REVIEW-ANSWERS.md`](REVIEW-ANSWERS.md).

The review also raised compatibility concerns in three areas, i.e. formats that become hard to change once a
gate is active on a public cluster. Our summary, with the owner's response (2026-12-07):

| area | concern (our summary) | response |
|---|---|---|
| account format | on-chain account layouts and address derivations are permanent once funds sit under them | the vault program and its account layout were removed entirely; funds under an ML-DSA key live in native ML-DSA accounts (plain system accounts at a v2 off-curve address); no key registry or other registry-like account; level-less key derivation removed so a key's level is always explicit |
| program interface | program ids, instruction layouts and syscall ABI become fixed for every program built against them | the interface was reduced to the precompile (Ed25519-precompile-style layout, v1 only), the `sol_mldsa_verify` syscall and the native-account auth program; the protocol context `x1-mldsa-account-v1` is reserved; ML-DSA-87 is the default, ML-DSA-44 explicit |
| transaction format and fees | the v1 transaction size, its fee rules and the ML-DSA prices become part of what every client must reproduce | the X1 v1 fee rules have their own gate; every gate stays inactive until all validators run the release; prices, caps and the byte surcharge are documented and covered by tests ([`README.md`](README.md#fees-compute-units-and-bytes)) |

## Round 2: internal review of the revised head (`952a650d97`, NEEDS-CHANGES)

| id | severity | finding | resolution | commit |
|---|---|---|---|---|
| F-1 | HIGH | the signing-payload key was missing from the in-batch duplicate check: banking could execute an original and a re-signed copy in one batch, while replay (one transaction at a time) rejects the copy and marks the leader's block dead | per-batch signing-payload dedup in `try_lock_accounts_with_results` under `enable_mldsa_accounts` (gate read once per batch); tests for bank (-44/-87, entry, child bank, slot deltas, gate off), banking consumer, `process_entries`, unified scheduler; bank and consumer tests fail without the fix | `c9f125e29a`, `80f2ecdf2e` |
| F-2 | LOW | the unit runner could report OK on a compile error, an abnormal test-binary exit or an empty log | `unit.sh` builds exactly what it runs and records every exit status; `parse_unit.py` fails on all of those cases (self-check 20/20) | `1b21bf95bd` |
| F-3 | LOW | "activate `enable_x1_tx_v1_fees` no later than `enable_tx_v1`" was enforced only in the docs | v1 accepted only while both gates are active (`FeatureSnapshot::accepts_tx_v1`: bank verify, `check_transactions`, sigverify, RPC size guard) | `9ae6600073` |
| F-4 | LOW | AWS-LC's aarch64 code path was the consensus verifier there but never differential-tested | optional `--aarch64-qemu` run (11 + 6 pass); later the owner decided X1 validators are x86_64 only, so this is an optional extra check, not a requirement | `2fd42302ad` |
| F-5 | INFO | the v1-only byte budget no longer bounds total block bytes, but its comment gave the slot-capacity rationale | comment and docs: it bounds v1 bytes only | `da62362787`, `5ee1ca32a3` |
| F-6 | INFO | `enable_tx_v1` does change meaning (byte budget, needs the fee gate) | documented in `rollout.md` and the PR description, under the release rule; the feature account was checked absent on mainnet and testnet | `5ee1ca32a3` |
| F-7 | INFO | the `all-off` run kept the v1 gates on; the shipping state (everything off) had no validator run | e2e runs `none` (every gate off) and `tx-v1-only` | `8f24ae59d5` |
| F-8 | INFO | `MlDsaAccountKeypair::from_seed` silently changed from ML-DSA-44 to ML-DSA-87 | level-less `from_seed` removed: callers name the level (`from_seed_87`, `from_seed_44`) | `494de0e1a3` |
| F-9 | INFO | reject-and-log means a node-local AWS-LC failure yields a verdict that differs from the cluster's | failures counted and rate-limit logged; recovery procedure in `rollout.md` | `956629037b`, `5ee1ca32a3` |

## Re-review of the round-2 fixes (`f117f67148`, APPROVE)

All of F-1..F-9 confirmed fixed or documented; the reviewer reproduced the F-1 case against the fix
(`[Ok, AlreadyProcessed]` on both the batch and the per-transaction path) and found no new consensus issue.
Conditions carried forward were the release rule, re-checking `enable_tx_v1` before deploy, and (since dropped
by the x86_64-only decision) a run on real aarch64 hardware. A mixed-binary cluster test is still not done.

| id | severity | note | resolution | commit |
|---|---|---|---|---|
| N-1 | INFO | the AWS-LC unexpected-failure counter was never reported by the validator | reported as `mldsa_unexpected_failures_total` in the `tpu-verifier` / `tpu-vote-verifier` datapoints (metrics only) | `d77263f6ca` |
| N-2 | INFO | the gate-off in-batch test proved less than its name suggested | renamed `test_mldsa_accounts_gate_off_in_batch_upstream_results`, comment cites the short-circuit | `c3106d8bd1` |
