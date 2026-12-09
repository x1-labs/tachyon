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
  them with custody-held keys before any public cluster. **Owner decision (R9b): rotated at activation, not in
  #71** ([`rollout.md`](rollout.md), activation checklist).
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
* **Consensus signatures**: votes and gossip values are still verified as Ed25519 only. Shreds keep their Ed25519
  signatures and, with `enable_mldsa_slot_signatures`, a slot carries one ML-DSA leader signature in a trailing
  FEC set, enforced for leaders with an on-chain anchor. See [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) and the next
  section.

## Validator identity keys

What is built and what is phased, with reasons and numbers: [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md). Owner
decisions of Dec 8: durable anchor yes (built), trailing signature FEC set (built), votes wait for a post-quantum
Alpenglow certificate (decided, not built); later on Dec 8: slot-signature bandwidth kept as is (decided), anchored
keys effective one block after the change (built, section 6a); at 2:08 PM: the primary vote account is pinned to the
first anchored one (built, section 6a) and an anchored account's identity change or close needs the anchored key
(built, section 5). Round R8: a set or rotation also needs the vote account's authorized withdrawer (built); the
lost-key and anchor-first lockouts are kept as they are (decided).

* **Slot-signature bandwidth (DECIDED 2026-12-08: kept as is).** One extra FEC set per slot: 77,792 B on the wire,
  about 194 KB/s (1.6 Mbit/s) received per node at 400 ms slots, plus retransmit fan-out. Packing the record into
  the last entry FEC set is not planned.

* **Votes stay Ed25519 (DECIDED).** Per-vote ML-DSA-87 would be about 7.5 KB and 38,400 CU per vote: 38.4 M CU per
  slot at 1,000 validators, above `MAX_VOTE_UNITS`. The owner decided to wait for a post-quantum Alpenglow
  certificate instead of building a per-node aggregate.
* **Slot signatures on the Alpenglow block path are phased.** The trailing set and the replay rule apply to
  TowerBFT blocks; once `alpenglow` is active, blocks are built from block components with a double-merkle block id,
  which would need a marker variant. From the `alpenglow` activation on (also for TowerBFT blocks before the
  migration slot) no slot signature is produced or checked; each node logs this once.
* **Leaders without an anchor are not required to sign** (by design in this phase), so their blocks stay as
  forgeable as Ed25519. There is no cutoff epoch after which an anchor is mandatory.
* **Anchor-first lockout (DECIDED R8: kept).** Whoever first anchors a key for an unanchored vote account decides
  the key; if that is not the validator, its slots are dead from the next block, with no recovery but a new identity
  and vote account. Since R8 a set needs the node identity **and the authorized withdrawer** (plus the new key's
  proof of possession), so the hot node identity key alone, stolen or misused, can no longer do it. An Ed25519
  forger forges both and still can: against the quantum threat, anchoring early is the protection
  ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 5, "Lockouts").
* **Gossip pins are not used to reject blocks** (confirmed by the owner, R9b). Only on-chain anchors are
  (deterministic on every node); a gossip binding is cross-checked against the anchor and otherwise
  trust-on-first-use.
* **Anchor activation is one block** (section 6a): a set or rotation applies from the next block on the same fork,
  and a rotation revokes the old key at once. A leader that rotates must run with both keys
  (`--mldsa-identity-next`) or it loses its slots from that block on.
* **Primary vote account: the first anchored one (DECIDED 2026-12-08, built).** Stake does not move it. A successor
  becomes primary only after the pinned account's anchor is ended with its anchored key (identity change or close).
  The race for the very first anchor of an identity is decided by block order and, within a block, by address.
* **A lost anchored key cannot be recovered on its vote account** (decision of 2026-12-08: identity change and close
  need the anchored key; DECIDED R8: kept). No rotation, identity change or close is possible, and the leader's slots on it stay dead.
  Recovery: a new node identity and vote account, anchored with a new key, stake redelegated (slots from the first
  epoch whose leader schedule includes the new identity). Back up the key. A withdrawer-authorized reset is
  **deferred (owner decision R9b)** until withdrawers can be ML-DSA accounts.
* **An anchored leader that runs without its key loses its slots** (dead on every other node). Operators run with
  `--mldsa-identity` before anchoring. The keys are not hot-swappable: loading the next key for a rotation
  (`--mldsa-identity-next`) needs a restart, before the rotation is sent.
* **A vote account's withdrawer** can no longer change the node identity of an anchored vote account or close it
  without the anchored key (decision of 2026-12-08). It can still withdraw down to the rent-exempt minimum and
  change the identity of an account that was never anchored; protecting the lamports with ML-DSA is the
  native-account path, unchanged here.
* **Identity change gap.** After a node identity change (with the anchored key): the old identity's remaining leader
  slots (current and next epoch) are unprotected, since no vote account names it any more; the new identity is
  unanchored until its own set lands; and change + set do not fit in one 8 KB transaction (two self-contained
  precompile signatures, about 7.4 KB each at ML-DSA-87; built and measured: 15,236 B at -87, 8,262 B at -44 with a
  separate withdrawer, both over 8,192; at -44 with the new identity also the withdrawer it is 8,166 B and fits).
  Send the set right after the change; keep the old keys two epochs. **Owner decision (R9b): stays documented**, no
  combined instruction; a back-to-back CLI helper is optional future work ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)
  section 5).
* **Anchor messages bind one life of the vote account** (message version 3: the stored record's anchored slot), so a
  rotation, identity change or close authorized in an earlier life of a re-created account is refused. Two lives
  anchored in the same block are not told apart. **A first set is not bound to a life** (R9, third independent review,
  F-2): with no record the position is (0, 0) in every life, so a signed first set can land again on a re-created
  account; it needs the node identity's and the withdrawer's signatures again, so its impact is the anchor-first
  lockout above. **Owner decision (R9b): stays accepted, no message version 4.**
* **Multisig or program withdrawers** reach the anchor, identity change and close through CPI (the precompile
  instruction is found at the top level; not tested), but at ML-DSA-87 the ML-DSA part is about 7.3 KB of the 8 KB
  transaction, leaving under 400 bytes for the multisig program; ML-DSA-44 leaves about 3.8 KB.
* **Test clusters that activated `enable_mldsa_identity_anchor` on an older build must be reset**: record version 2
  and message versions 2 and 3 replaced earlier layouts under the same gate id.
* **The vote-state size guard is not behind the gate.** `set_vote_account_state` refuses a state that would reach the
  record of an account holding one (keyed on the record magic at the tail). With the gate off no record can be
  written, and no real instruction grows a V4 state past 2,341 B, so gate-off behaviour is unchanged in practice.
* **Replay costs per slot (review F-4, measured in a release build).** The pin lookup scans every vote
  account of the parent bank: 0.18-0.36 ms at 10k vote accounts, 2.3-3.9 ms at 100k (kept; creating vote accounts
  costs rent). A signed slot's data shreds are read a second time and its FEC-set chain is walked: on a full-size
  block (32,096 data shreds) 55-63 ms with one merkle proof per shred, 16-22 ms with one proof per FEC set; the
  rest is the second read, measured warm (right after the shreds were written, as in replay; a cold read was not
  measured). Live replay of another leader's slot uses one proof per FEC set, relying on the blockstore's rule that
  untrusted inserts keep one merkle root per FEC set; start-up replay, `agave-ledger-tool verify` and the node's own
  slots walk every shred (R9, third independent review, F-1: fail closed where trusted inserts or the rule's cleanup
  escape could be in play). Details: [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 6, "What binds the signature to
  the block" and "Costs".
* **An Ed25519 forger can delay an anchored leader's slot, not forge it** (R9b note). The blockstore keeps the first
  version of a FEC set that arrives, so a forger who gets one shred of another version to a node first can keep that
  node from replaying the genuine slot until the duplicate-slot handling (dump and repair) resolves it: suppression,
  a liveness effect, not a forged block. Votes are still Ed25519, which gives such a forger stronger means anyway.
* **The slot signature covers the last entry FEC set's root, not the block id** (the trailing set's root). Under
  TowerBFT a re-wrapped trailing set is a duplicate-block nuisance with the same entries; an Alpenglow port must sign
  the block id instead.
* **Signature set that does not fit** (`TooManyShreds`, more than 32,736 data shreds of entries): the slot ends
  without a last-in-slot shred and is skipped, while the leader keeps broadcasting it. Documented, not fixed (a fix
  reserves one FEC set in the shredder's budget).
* **Gossip values stay Ed25519.** Per-value ML-DSA does not fit a gossip packet; it needs an aggregation design.
* **An ML-DSA authorized voter** voting through v1 transactions works on chain. Fork choice and the vote listener
  do not see those votes, since the vote parsers read only the first instruction. No dedicated test.
* **QUIC TLS identity, repair requests, ping / pong** stay Ed25519.
* **The validator binary links RustCrypto `ml-dsa`** to sign with the identity key (deterministic signing). Every
  verification still goes through AWS-LC.
* **v4.1 nodes after activation** drop the gossip packets that hold a binding chunk. Each chunk travels alone, so
  nothing else is lost. After `enable_mldsa_identity_anchor` or `enable_mldsa_slot_signatures` they fork off
  (consensus gates; release rule). No mixed-binary cluster test, as for the other gates.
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
* **Upstream hang in the `solana-unified-scheduler-pool` tests (not ML-DSA code).** Its lib test binary
  sometimes deadlocks at 4 test threads: the tests force an order of checkpoints between the test thread
  and the pool's cleaner / timeout threads (`sleepless_testing`, cleaner interval and timeout 1 ms), and a
  background thread that reaches a later checkpoint first (e.g. reports one expired timeout listener
  before reporting none) waits forever. Seen in `test_scheduler_active_after_stale`,
  `test_scheduler_schedule_execution_failure_{with,without}_extra_tx`, `test_scheduler_drop_overgrown` and
  `test_scheduler_drop_stale`. Same build command, interleaved, 44 runs each: 5 hangs at this branch's head,
  4 at `9dab8a22b5` (before the identity-anchor and slot-signature work), so it predates this work; each
  test passes when run alone. `mldsa-tests/unit.sh` kills only that binary after 600 s and re-runs it once;
  the hang is accepted only if the re-run passes. Not fixed here (upstream test code).
* **No nightly rustfmt and no shellcheck locally**; CI covers them.
* **Committed `.so` files.** The two `mldsa-program/verify-example/*.so` builds are checked in for the bank
  tests; the build is reproducible with the commands in `mldsa-program/verify-example/README.md`.

## CI

* **Buildkite is the CI.** The GitHub Actions workflows are guarded by `github.repository == 'anza-xyz/agave'`
  and do not run in this fork; that guard is left as is. The differential test step is in the Buildkite PR
  pipeline (`ci/test-mldsa-differential.sh`, x86_64).
