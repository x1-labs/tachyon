# ML-DSA known limits and follow-ups

What is not done, not tested, or deliberately limited in PR #71. Items marked **before activation** must be
settled before any ML-DSA gate (or `enable_tx_v1`) is activated on a cluster. Everything here is also reflected
in the design guide (§17) or the rollout notes where it belongs.

## Before any activation

* **Release rule.** No gate, `enable_tx_v1` included, is activated on mainnet, testnet or any long-lived devnet
  until every validator runs this release ([`rollout.md`](rollout.md)). Rolling a gate back is not possible once
  it is active; rolling the binary back is only safe while every gate is inactive.
* **Re-check that `enable_tx_v1` is inactive** on every X1 cluster before the binary is deployed. It keeps its
  v4.1 id but changes meaning in this release (v1 needs `enable_x1_tx_v1_fees`; 16 MiB v1 byte budget per
  block). On 2026-12-07 its feature account did not exist on mainnet or testnet; the check (a read-only
  `getAccountInfo`, command in `rollout.md`) must be redone right before deploy.
* **Rotate the dev gate keys.** Every gate id except `enable_tx_v1` is an X1 dev-team key held off-repo; replace
  them with custody-held keys before any public cluster.
* **Mixed-binary cluster not tested.** No run had v4.1 validators next to this release (all gates off). By
  design they compute the same bank hashes while every gate is off; this is covered by unit and bank tests
  and the `none` e2e run, not by a cluster test.
* **Security audit.** A formal audit of the parsers (precompile records, native auth data, v1 messages), the
  verify path and the AWS-LC integration before any non-dev activation (a follow-up since #67) has not been
  done; the reviews so far are in [`REVIEWS.md`](REVIEWS.md).

## Protocol limits (by design, for now)

* **One ML-DSA signer per native transaction** (`MAX_AUTH_ENTRIES = 1`). More signers would need a
  signature-independent dedup key at every message-hash call site; ML-DSA multisig needs a program (syscall)
  today.
* **Resend, never re-sign.** A re-signed copy of a processed native transaction is `AlreadyProcessed` while the
  original is in the status cache or in the same batch. On a fork without the original, or after its blockhash
  expired, a re-signed copy is a new transaction. The SDKs sign deterministically only; wallets must resend the
  same bytes.
* **No in-place level change.** The same seed gives a different key and address at each level; moving from -44
  to -87 means moving funds to the new address.
* **ML-DSA-65** is verify-only (precompile, syscall); there are no native ML-DSA-65 accounts (scheme tag 2 is
  reserved).
* **Every ML-DSA-87 transaction that carries a signature needs `enable_tx_v1_8k`** (the signature alone is 4,627
  bytes; a syscall verify of a 32-byte message is 4,875 bytes). Only a program that reads a stored signature
  from account data could stay under 4,096 bytes.
* **The precompile runs only in v1 transactions**; legacy / v0 transactions referencing it are rejected once it
  is active. There is no builtins-default-costs entry for it (rejection instead of pricing).
* **Legacy / v0 transactions stay at 1,232 bytes**; v1 has no address lookup tables.
* **Consensus signatures** (votes, validator identity, gossip, shreds) stay Ed25519.
* **Validators are x86_64 only** (owner decision). Other architectures are not supported validator targets; the
  optional qemu aarch64 differential run is an extra check, not a validation of aarch64.

## Economic follow-ups

* **The block byte budget is cheaper to fill than the compute budget** (inherited from #63). Only bytes above
  4,096 are surcharged. 4,096 minimum-fee v1 transactions of 4,096 bytes (1,500 lamports each, 6,144,000
  lamports ≈ 0.006 XNT) fill the 16 MiB budget, while filling 60M CU at 10 lamports per CU costs 0.6 XNT.
  Fee payers still outrank such transactions in the scheduler, so an attacker must add priority fees. A byte-full
  block is reported as `WouldExceedMaxBlockCostLimit`. Follow-up: price every v1 byte (a small term below
  4,096) or include bytes in scheduler priority, and add a byte-full metric. The 16 MiB value itself is a
  policy value that may need tuning after measuring turbine / repair bandwidth on a multi-node cluster.
* **Per-connection large-transaction memory.** The QUIC limit of 64 in-flight transactions over 1,232 bytes per
  connection × 8 KiB bounds memory at 512 KiB per connection; with thousands of staked connections, tune
  `--tpu-max-large-transactions-in-flight-per-connection` if needed (from #69).

## Wallets and clients

* **Wallet error code 4204 `ReservedContext`** in [`WALLET_API.md`](WALLET_API.md) and
  [`WALLET-EXTENSION-GUIDE.md`](WALLET-EXTENSION-GUIDE.md) is a proposal, like the other wallet error codes
  there; no wallet implements it yet.
* **Hardware wallets** have no ML-DSA support yet.
* **`x1-mldsa-sdk` is not published** to npm.
* The SDKs sign deterministically only (see above); hedged signing exists only as a test helper
  (`resign_hedged`, behind `dev-context-only-utils`).

## Testing gaps

* **Single-gate-off e2e runs** for `enable_mldsa_precompile`, `enable_mldsa_verify_syscall` and
  `enable_x1_tx_v1_fees` are not in the localnet matrix (unit and bank tests cover them; `tx-v1-only` shows
  v1 refused without `enable_x1_tx_v1_fees`).
* **Same-batch re-sign** is tested below the e2e level only (runtime, banking consumer, `process_entries`,
  unified scheduler), because a localnet run cannot force two transactions into one batch.
* **No nightly rustfmt and no shellcheck locally**; CI covers them.
* **Committed `.so` files.** The two `mldsa-program/verify-example/*.so` builds are checked in for the bank
  tests; the build is reproducible with the commands in `mldsa-program/verify-example/README.md`.

## CI

* **Buildkite is the CI.** The GitHub Actions workflows are guarded by `github.repository == 'anza-xyz/agave'`
  and do not run in this fork; that guard is left as is. The differential test step is in the Buildkite PR
  pipeline (`ci/test-mldsa-differential.sh`, x86_64).
