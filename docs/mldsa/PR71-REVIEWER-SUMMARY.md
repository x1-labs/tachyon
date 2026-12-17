# PR #71 reviewer summary: ML-DSA validator identity keys and slot signatures

* **PR:** [x1-labs/tachyon #71](https://github.com/x1-labs/tachyon/pull/71), branch `feat/mldsa-v41-combined`, base `v4.1`
* **Head reviewed here:** `7f931f9811` (80 commits, draft, mergeable). 204 files changed, +54,999 / -381 lines, including docs and tests.
* **Status:** holds all of X1's ML-DSA (FIPS 204) work and replaces #62 to #70. Merging is not being pursued for now.

## 1. TL;DR

1. Anyone who breaks Ed25519 could forge a validator's gossip, the blocks it produces as leader, and its votes.
2. The PR adds a separate **ML-DSA identity key** per validator (ML-DSA-87 by default, -44 optional) and binds it to the node's Ed25519 identity while Ed25519 still holds.
3. The binding is **durable on chain**: a 128-byte commitment in the validator's vote account, set and rotated with three signatures (node identity, authorized withdrawer, ML-DSA key).
4. An **anchored leader signs every slot** with its ML-DSA key. The signature rides in one extra trailing FEC set, and replay recomputes the signed root from the slot's own FEC-set chain.
5. Everything new is behind feature gates that are off by default. With all gates off, bank hashes, fees and block costs are those of v4.1.

## 2. Scope

**Features F1 to F8.** **F1** ML-DSA precompile `MLDSASigVerify111…` (levels 44/65/87, v1 transactions only), `sol_mldsa_verify` syscall and native ML-DSA accounts (AWS-LC is the only consensus verifier; RustCrypto is a dev-only differential oracle). **F2** 8 KB v1 transactions and fees. **F3** client tools (`mldsa-cli`, JS SDK). **F4** gossip identity binding. **F5** vote-account anchor (vote instruction `0x58314941`, 128-byte record in the tail of the 3,762-byte vote account). **F6** slot signatures (trailing signature FEC set, enforced in replay for anchored leaders). **F7** all gates off = v4.1 behaviour. **F8** size guards, CU and costs.

### Feature gates (all inactive by default)

| Step | Gate | Public key | Enables |
|---|---|---|---|
| 1 | `enable_x1_tx_v1_fees` | `8oRe69f7…QLZ` | X1 v1 fee rules |
| 1 | `enable_tx_v1` (v4.1 id, meaning extended) | `4uvXM3ge…YHv` | v1 up to 4,096 B, accepted only together with the fee gate; 16 MiB byte budget |
| 1 | `enable_mldsa_fee_model` | `DPuiwamJ…ec8` | per-signature price and 1,500-lamport minimum |
| 2 | `enable_mldsa_precompile` | `5TBRDATk…XSP` | the precompile |
| 2-3 | `enable_mldsa_verify_syscall` | `AHanGrTu…iE9` | `sol_mldsa_verify` |
| 4 | `enable_mldsa_accounts` | `J8YeiSAM…BUh` | native ML-DSA signers |
| 4 | `enable_tx_v1_8k` | `AXdmPqqv…HSXf` | v1 up to 8,192 B |
| 5 | `enable_mldsa_87` | `GzxqSKRL…ayVB` | level 87 |
| 6 | `enable_mldsa_identity_binding` | `D1MQRyXT…pdz` | gossip bindings |
| 7 | `enable_mldsa_identity_anchor` | `HpAdT1iX…pZj` | the on-chain anchor, and the identity-change / close rule |
| 8 | `enable_mldsa_slot_signatures` | `36uSbzAU…m5u` | slot signatures, the replay check and the pin lookup |

**Release rule.** No gate is activated on mainnet, testnet or any long-lived devnet until every validator runs this release. Gates are then activated in step order, one epoch or more apart. **New ids:** every ML-DSA gate changed behaviour across earlier heads of this PR, so all got new ids.

**Gate-off behaviour.** With the anchor gate off, the anchor instruction is rejected exactly as an unknown vote instruction, and the bank hash is unchanged (tested). With the slot-signature gate off, shreds are byte-identical and no signature set is produced or required. With the gossip gate off, gossip bytes are identical to a node without this code.

## 3. Design walkthrough

### 3.1 Identity key

* The key file is the `mldsa-cli` key file: the 32-byte FIPS 204 seed, mode 0600 (a file readable by group or others is refused), zeroized on drop.
* Validator flag `--mldsa-identity <KEYFILE>`; `--mldsa-identity-next <KEYFILE>` loads the successor key during a rotation. Loading the next key needs a restart.
* Each use has its own FIPS 204 context: `x1-mldsa-identity-binding-v1`, `x1-mldsa-identity-rotation-v1`, `x1-mldsa-slot-root-v1`, `x1-mldsa-identity-anchor-v1`.

### 3.2 Gossip binding (`enable_mldsa_identity_binding`)

* The record is signed by the ML-DSA key (proof of possession). It travels in Ed25519-signed gossip values from the node identity, and the cache requires the chunk signer to equal the binding's identity.
* ContactInfo extensions were rejected as the carrier: a v4.1 node strips unknown TLV extensions when it relays, which breaks the signature at the next hop. Each new-variant chunk travels in a packet of its own, so a v4.1 node that cannot decode it drops only that packet.
* Cache: trust on first use, then refreshed; a different key is accepted only as a rotation signed by the pinned key. Unstaked identities are evicted when the root moves.
* **Consensus never reads the gossip cache.** See decision 3 in section 4.

### 3.3 Vote-account anchor (`enable_mldsa_identity_anchor`)

* **Where.** The record occupies bytes 3,634 to 3,762 of the vote account. A V4 state is at most 2,341 B, which leaves 1,293 B of margin (tested). The vote-state serialization, the account size and every client parser are unchanged. The record carries a magic and a check hash and is read only from a V4 account.
* **Commitment.** `SHA-256("x1-mldsa-identity-anchor-commitment-v1" || level || ML-DSA public key || node identity || vote account)`.
* **Signed message (147 B, version 3).** It carries the genesis hash (so it is valid on one cluster only) and the stored record's sequence and anchored slot. Rotation, identity change and close are therefore bound to one life of the vote account. A **first set** is the same message in every life (decision 2).
* **Who signs set and rotate.**
  * The node identity (Ed25519).
  * The vote account's **authorized withdrawer** (Ed25519), as instruction account 2.
  * The ML-DSA key, through an ML-DSA precompile instruction in the same transaction. For a set, the new key signs its own commitment (proof of possession). For a rotation, the anchored key signs the successor.
* **Identity change and close.** While the record is active, `UpdateValidatorIdentity` to another identity and a full withdraw (close, and the first step of the withdraw / transfer / `InitializeAccount` reset path) also need the anchored key's ML-DSA signature. An identity change retires the record for good.
* **Size.** A set is 7,772 B at -87 in e2e (7,804 B in the bank test with the node identity paying, 7,900 B with a separate payer), so it needs `enable_tx_v1_8k`.

### 3.4 Slot-signature FEC set (`enable_mldsa_slot_signatures`)

* The leader signs the merkle root of the slot's **last entry FEC set**: `payload = version || slot || leader || merkle_root`, context `x1-mldsa-slot-root-v1`.
* It then shreds one more data payload, the slot signature record, as the slot's final FEC set with last-in-slot. These are ordinary merkle shreds signed with Ed25519, so turbine, sigverify, retransmit, repair and the blockstore carry them unchanged.
* The record is 7,263 B at -87 and 3,776 B at -44. One FEC set of 32 data plus 32 coding shreds is 77,792 B per slot, about 194 KB/s per node at 400 ms slots (bandwidth kept as is, by owner decision).
* The blockstore hides the record from entry readers (`getBlock`, ledger-tool, purge).

### 3.5 Replay rule (fail closed)

Once a slot is full, in `confirm_slot_with_entries` (live replay, start-up replay and ledger-tool alike):

* the leader's anchor comes from **bank state only** (section 3.6);
* **record present:** the signed root is **recomputed from the slot's data shreds** and never taken from the trailer's own `chained_merkle_root` claim. The record must decode strictly and verify over (slot, leader, that root). If the leader is anchored, the key must be the anchored one;
* **record missing:** accepted if the leader has no anchor, otherwise the slot is dead;
* the chain walk requires every FEC set to chain to the previous one, and requires the trailing set to hold only the record;
* any failure marks the slot dead (`MissingMlDsaSlotSignature` / `InvalidMlDsaSlotSignature`) through the existing `mark_dead_slot` path. The check does not depend on `validate_chained_block_id`.

**Which merkle proofs are walked** (round R9):

| Replay context | Walk | Why it is sound |
|---|---|---|
| Live replay of a slot this node did **not** lead (`signed_slot_root_of_stored`) | one merkle proof per FEC set | These shreds come through the blockstore's untrusted insert path (turbine, repair, erasure recovery), which stores a data shred only if its proven root is the root recorded for its FEC set. |
| Start-up replay, `agave-ledger-tool verify`, and slots this node led (`signed_slot_root`) | **every shred's** proof | Trusted inserts (the leader's own broadcast) skip the consistency check, and the check has a cleanup escape below the root. |

The choice is `ConfirmationProgress::mldsa_slot_root_per_fec_set`. It defaults to false (every shred) and is set to `!is_leader_slot` only in `ForkProgress::new`. Slots that hold trusted inserts after a restart under another identity, or in a copied ledger, can hold a FEC set with mixed roots that the cheaper walk accepts; section 7 names what soundness rests on there (the fifth review's LOW wording item, now corrected).

### 3.6 Parent-bank anchor lookup, pin and rotation timing

* `leader_identity_anchors` (in `ledger/src/blockstore_processor.rs`) reads the slot's **parent bank**. The candidates are the vote accounts naming the leader that hold an active record made for it.
* **Pin:** of the candidates, the one anchored first wins, meaning the smallest `(anchored slot, address)`. Stake is not an input, so delegating stake to another vote account of the leader, or a later anchor by a forger, cannot switch enforcement off. The pin moves only when its anchored key ends it.
* **Activation delay D = 1 block.** A set or rotation in block `a` applies to every block built on `a`. Block `a` itself, and other forks, use the state before it. D = 0 would make the key depend on the block being judged; a larger D would only keep a revoked key valid longer.
* **Safety argument:** the verdict depends only on the fork (the leader schedule and the parent bank's state). Every honest node replays a slot on the same parent, including after a snapshot restart and in ledger-tool.
* **Leader side:** the broadcast stage calls the same lookup on the same bank (`select_slot_signing_key`) and signs with the configured key that is anchored.
## 4. Owner decisions (Dec 8, 2026, 8:43 PM)

| # | Decision | Reason recorded |
|---|---|---|
| 1 | **The identity-change gap stays documented.** No combined change-and-set instruction. | The gap is short and operational: send the set right after the change, keep the old keys two epochs. Combined size: 15,236 B at -87 and 8,262 B at -44 with a separate withdrawer (both over 8 KB); 8,166 B at -44 when the new identity is also the withdrawer (fits, size only). |
| 2 | **A reused first set stays accepted; no message v4.** | Landing it again needs the node identity and the withdrawer; its impact equals the anchor-first lockout. |
| 3 | **Gossip pins never decide block validity; only on-chain anchors do.** | A gossip pin is one node's view. Consensus must be deterministic on every node. |
| 4 | **The dev gate keys are rotated at activation**, before any public cluster, not in this PR. | Key custody belongs to activation. |
| 5 | **A withdrawer-authorized lost-key reset is deferred** until withdrawers can be ML-DSA accounts. | With an Ed25519 withdrawer, a reset would let an Ed25519 forger move the anchor. |

Earlier Dec 8 decisions, all built: durable anchor yes; trailing signature FEC set; anchored keys effective one block after the change; the primary vote account pinned to the first anchored one; identity change or close of an anchored account needs the anchored key; a set or rotation also needs the withdrawer. Votes: wait for a post-quantum Alpenglow certificate (decided, not built).

## 5. Where to look (by review priority)

Paths and counts are from `git diff --numstat v4.1...HEAD` at the branch head (the comment-only wording fixes after the reviewed head add a few lines).

### Priority 1: consensus-critical

| File | Change | What to check |
|---|---|---|
| `ledger/src/blockstore_processor.rs` | +1,229 / -9 | `leader_identity_anchors` (parent-bank pin lookup, line ~1846), `check_mldsa_slot_signature` (~1882): record present / missing, anchored-key match, dead-slot marking |
| `ledger/src/shred/mldsa_slot_root.rs` (new) | +1,486 | record format; `signed_slot_root` (every shred, ~190) and `signed_slot_root_of_stored` (per FEC set, ~210); chain checks; `select_slot_signing_key` (~414); `check_slot_signature` (~454) |
| `ledger/src/blockstore.rs` | +119 / -15 | one root per FEC set on untrusted inserts, and the comments on trusted inserts; the record hidden from entry readers |
| `core/src/replay_stage.rs` | +71 / -23 | no freeze until the slot is full and the signature is checked; the walk choice passed down |
| `core/src/consensus/progress_map.rs` | +48 / -3 | `mldsa_slot_root_per_fec_set = !is_leader_slot`, and the comment naming what the per-set walk rests on (section 7) |
| `turbine/src/broadcast_stage/standard_broadcast_run.rs` | +242 / -3 | producing the trailing set; last-in-slot placement; `TooManyShreds` path |
| `programs/vote/src/mldsa_identity_anchor.rs` (new) | +263 | signer checks (node identity, withdrawer, ML-DSA precompile instruction found at top level); set / rotate / identity change / close |
| `programs/vote/src/vote_processor.rs` | +518 / -1 | dispatch of the new instruction; identity change and full withdraw gated on an active record |
| `programs/vote/src/vote_state/handler.rs` | +24 / -1 | release-build size guard that protects the record (not behind a gate) |
| `mldsa-program/src/identity_anchor.rs` (new) | +846 | single specification of the record and message bytes, versions and domain tags |

### Priority 2: gossip and identity key (not consensus)

`mldsa-identity/src/{anchor,binding,cache,keypair,chunks,slot_root}.rs` (+186 to +453 each), `core/src/mldsa_identity_service.rs` (+670), `gossip/src/{cluster_info,crds_data,protocol}.rs`.

### Priority 3: earlier stack

Precompile (`precompiles/src/mldsa.rs`), `mldsa-verify/` (AWS-LC backend, start-up self-check), `mldsa-account/`, syscall (`syscalls/src/lib.rs`), fees and cost model (`fee/`, `cost-model/`), 8 KB caps (RPC, streamer, `transaction-view/`), feature ids (`feature-set/`), validator flags (`validator/src/commands/run/args.rs`, `core/src/validator.rs`).

### Tests and docs

`local-cluster/tests/mldsa_slot_signatures.rs` (+641), `runtime/src/bank/tests.rs` (+3,226 / -15, includes the anchor and combined-size tests), `mldsa-tests/` (e2e matrix). Docs: `docs/mldsa/IDENTITY-KEYS.md` (the design, sections 4 to 6a), `WHITEPAPER.md` section 8, `rollout.md`, `DECISIONS.md`, `KNOWN-LIMITS.md`, `TESTING.md`, `REVIEWS.md`.

## 6. Test results (full run at head `7f931f9811`, 2026-12-09)

No bug in the PR was found. All runs are local, on x86_64.

| Area | Result | Reruns and caveats |
|---|---|---|
| Unit (`mldsa-tests/unit.sh test`, 29 crates) | **3,620 passed / 0 failed / 23 ignored after re-runs** | The runner's own verdict was RESULT FAIL: in the 4-thread run, 9 `solana-runtime` snapshot tests failed (8 with `ENOMEM` from io_uring memlock, 1 with "wrong error", in a file the PR does not change). All 9 passed in the 1-thread re-run; the "wrong error" test passed 3 of 3 alone. |
| e2e (`mldsa-tests/e2e.sh`, 15 validator runs) | **547 / 547** rows pass | none |
| Three-node local cluster, gate on | pass (re-run) | The first run timed out (exit 124) while the host was thrashing memory. The re-run passed after two start-up attempts that did not root (known start-up flake). Node 2 was anchored in slot 140 with no key, and all 8 of its enforced slots were dead. Node 0 rotated in slot 190: 74 rooted slots with the first key, 21 with the next. |
| Three-node local cluster, gate off | pass (re-run) | same re-run; no signature sets; all three leaders rooted |
| Live validator, every gate on (11 / 11) | 11 / 11 checks | Run 2: 127 of 127 slots signed, K1 for slots 1 to 42, K2 from 43 (rotation landed in 42). `agave-ledger-tool verify --abort-on-invalid-block` from genesis: exit 0, 0 invalid. |
| Live run 3 (spare vote accounts) | identity change and close with the anchored key landed; no-key and wrong-key refused | Runs 1 and 2 failed these steps because of a harness error (unfunded node identities), not the PR. |
| JS SDK, CLI, differential, lint | JS 29 / 29; CLI 35 passed / 0 failed / 1 ignored; differential pass (AVX2 and portable C); lint clean |

**Benchmarks (release, 3 runs):**

| Measurement | ML-DSA-87 | ML-DSA-44 |
|---|---|---|
| Precompile verify, 32-byte message | 62.2 to 67.7 µs | 22.8 to 26.3 µs |
| Ed25519 precompile (reference) | 41.2 to 42.1 µs |
| Slot-root sign / verify | 895 to 915 µs / 66 to 72 µs | 477 to 557 µs / 26 to 34 µs |
| Signed full-size block (32,096 data shreds), live replay (read + per FEC set) | 18.7 to 18.8 ms |
| Same, start-up and own slots (read + per shred) | 59.6 to 60.9 ms |
| Leader anchor lookup, 100,002 vote accounts | 2.9 to 3.9 ms |

The block reads are warm; a cold read was not measured.

**Sizes:**

| Transaction | ML-DSA-87 | ML-DSA-44 |
|---|---|---|
| Anchor set, node identity pays / separate payer | 7,804 / 7,900 B | 4,317 / 4,413 B |
| Identity change + set, separate withdrawer | 15,236 B (over 8 KB) | 8,262 B (over 8 KB) |
| Identity change + set, new identity is the withdrawer | 15,140 B (over 8 KB) | 8,166 B (fits; size only, never executed) |
| Slot signature record | 7,263 B | 3,776 B |
## 7. Independent review status

Three independent review rounds of the identity work all **approved**:

| Round | Head | Verdict | Main points |
|---|---|---|---|
| Third (R8 scope) | `24997ace3c` | APPROVE | The withdrawer on set and rotate is enforced in the vote program. Message v3 binds the anchored slot. LOW: the per-FEC-set shortcut rested on a blockstore rule with two exceptions. This was fixed in R9 (fail closed). |
| Fourth (R9 scope) | `1be9d8441a` | APPROVE | All four leftovers handled. INFO only: what the per-set walk depends on; the -44 change-plus-set size with one signer fewer; forger suppression not stated. |
| Fifth (R9b scope) | `7f931f9811` | APPROVE | Code part is comment-only and test-only. One LOW wording item (below) and INFO notes. |

**LOW item (wording only, no code change needed for safety; corrected).** A comment in `core/src/consensus/progress_map.rs` and `docs/mldsa/IDENTITY-KEYS.md` section 6 said "a leader never starts a slot that already has shreds", so no trusted insert lands in a set that already holds another root. The first part holds only for **data** shreds, and the second does not follow. With one coding shred of another version stored first, a trusted insert can land in a set whose recorded root is the other version's, and a mixed set that the per-set walk accepts can be stored. This was built in a throwaway test during the review.

The review found this cannot become an accepted forged block: a conflicting shred marks an unfinished slot dead (`mark_slot_dead_if_not_full`), the entries are bound by the chained roots and PoH, and every restart and ledger-tool run walks every shred.

What remains is the delay the docs already state, plus a possible split verdict on that one node (accepted live, dead at start-up) in a case the review could not construct. The wording is corrected as the review suggested: the comment and IDENTITY-KEYS section 6 now say "data shreds", drop the claim that no trusted insert lands in a set holding another root, and name these three rules instead (comments and docs only, no behaviour change).

**INFO items:**
* The combined change-plus-set transaction is built for its size but never executed. The set is signed for the record position before the change, so it would be refused if sent. "Fits" is a size statement only.
* Two older doc lines gave "both over 8 KB" without "with a separate withdrawer" (REVIEW-ANSWERS, TESTING); the qualifier is now added.
* The -44 layout that fits makes the new node identity the withdrawer, which puts the withdraw authority on the hot key.

The LOW wording item and the size qualifier are fixed in docs and comments only.

## 8. Known limitations and not covered

* **Mixed-binary cluster:** no test ran v4.1 validators next to this release. **Cold cache:** the replay cost reads are warm only.
* **Leader's own vote account:** the live identity change ran on a non-voting spare vote account, not on the running leader's own vote account.
* **Alpenglow:** slot signatures apply to TowerBFT blocks only. Once `alpenglow` is active they are neither produced nor checked, and each node logs this once. The signature covers the last entry FEC set's root, not the block id, so an Alpenglow port must sign the block id.
* **Votes stay Ed25519** (decided: wait for a post-quantum Alpenglow certificate). Gossip values, QUIC TLS identity, repair and ping / pong also stay Ed25519.
* **User wallets:** none implements ML-DSA yet (error code 4204 is a proposal; no hardware-wallet support).
* **Leaders without an anchor** are not required to sign. An Ed25519 forger can anchor first on an unanchored validator and lock it out (kept by decision). A lost anchored key cannot be recovered on its vote account.
* **Identity-change gap:** after an identity change, the old identity's remaining slots and the new identity until its own set are unprotected (documented, decision 1).
* **Security audit** of the parsers, the verify path and the AWS-LC integration: not done.
* **Validators are x86_64 only.**

## 9. Suggested review checklist and questions

### Checklist

1. **Replay verdict determinism:** `check_mldsa_slot_signature` reads only the parent bank and the slot's stored shreds, never gossip, arrival order or local timing.
2. **Signed-root recomputation:** replay never trusts the trailer's `chained_merkle_root`; a reused record or broken chain makes the slot dead on every path.
3. **Walk choice:** only live replay of another leader's slot gets the per-FEC-set walk (every `ConfirmationProgress` creator); assess the coding-shred counter-case (section 7).
4. **Pin rule:** tie-break (smallest anchored slot, then address); rotations keep the anchored slot; retire and close remove a candidate.
5. **Vote program signers:** set and rotate need node identity + withdrawer + ML-DSA precompile; identity change and full withdraw of an anchored account need the anchored key; top-level precompile scan (also via CPI).
6. **Message binding:** genesis hash, sequence and anchored slot in message v3; the first-set exception.
7. **Record safety:** no vote-state write reaches bytes 3,634 to 3,762, including Alpenglow vote rewards; the release-build size guard.
8. **Gate-off equivalence:** no new wire bytes, account change or bank-hash change with all gates off.
9. **Leader production:** last-in-slot placement, the `TooManyShreds` path, key selection with `--mldsa-identity-next`.
10. **Gossip:** the new CRDS variant does not break packets shared with other values on v4.1 nodes; the cache is never consulted by consensus.

### Questions for the reviewer

1. Is the fail-closed walk choice ("my leader slot or not") the right criterion, or should it be "the slot holds no trusted insert"?
2. Is the one-block activation delay acceptable for operator rotations, given that a leader must restart to load the next key?
3. Is marking a slot **dead** (rather than holding it incomplete) the right response to a missing or invalid slot signature?
4. Are the kept lockouts (anchor-first, lost key) acceptable until withdrawers can be ML-DSA accounts?
5. Could the TowerBFT slot-signature design conflict with a later Alpenglow port?
