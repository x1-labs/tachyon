# Answers to the external review questions

The external review of PR #71 ended with 16 questions for me. Below, each question is paraphrased in a sentence,
followed by my answer and pointers to where the details are. Points I still have to settle are marked
**[Jack to confirm]**. The review's findings themselves and what we did about them are in [`REVIEWS.md`](REVIEWS.md).

## Summary

| # | question (paraphrased) | answer | status |
|---|---|---|---|
| 1 | Hold off on our account format until Anza publishes its design and registry? | No registry; native accounts stay X1-specific, everything gated and inactive, so we can compare before any activation | Decision; registry on testnet [Jack to confirm] |
| 2 | Are all four components needed in the first release? | Vault removed; the other three stay in #71, each behind its own gate, activated in order | Decision; precompile stance [Jack to confirm] |
| 3 | Which level should be the default? | ML-DSA-87 everywhere; -44 explicit option; -65 verify-only | Done in #71 |
| 4 | How do accounts survive a weaker lattice scheme; several keys per account? | Scheme tag per signature, new level or scheme = new address; no multi-key accounts | Decision; agility plan [Jack to confirm] |
| 5 | Same verifier everywhere, pure-Rust first; vote refusal on mismatch? | Other direction: AWS-LC only, RustCrypto as CI oracle, x86_64 validators only | Decision |
| 6 | AWS-LC failure: reject instead of abort? | Reject, log, count; only the start-up self-check aborts | Done in #71 |
| 7 | Fix for re-signed copies executing twice? | Signing-payload key in the status cache plus in-batch dedup; deterministic signing only | Done in #71 |
| 8 | Unpriced precompile use in legacy / v0 messages? | Rejected in legacy / v0 once the precompile is on; priced per signature in v1, at most 8 counted | Done in #71 |
| 9 | Which gate turns on the block byte limit? | `enable_tx_v1`, counting v1 bytes only | Done in #71 |
| 10 | Separate fee gate; fresh ids for changed gates? | `enable_x1_tx_v1_fees`; new ids for all six ML-DSA gates | Done in #71 |
| 11 | Passing CI, with the differential test in it? | Named failures fixed locally, differential step in the Buildkite pipeline; Buildkite has not reported yet | Done in #71; Buildkite green [Jack to confirm] |
| 12 | Justification and economics of 8 KB transactions and the block byte limit? | 8 KB behind its own late gate, budget counts v1 bytes only; economic changes not decided | Decision; open items [Jack to confirm] |
| 13 | Protocol contexts usable through general signing APIs? | `x1-mldsa-account-v1` reserved in precompile, syscall, Rust and JS SDKs, wallet API; vault part n/a | Done in #71 |
| 14 | Open vault design items? | Vault removed entirely | Removed (n/a) |
| 15 | Post-quantum plan for validator-level signatures? | Decided: validator identity keys move to ML-DSA. Built in #71: binding in gossip, the on-chain anchor in the vote account (both signatures), and the trailing slot-signature FEC set enforced in replay for anchored leaders (primary vote account pinned to the first anchored one; identity change needs the anchored key). Votes: decided to wait for a post-quantum Alpenglow certificate. Gossip signing and the Alpenglow block path are phased | Decisions; built in #71 |
| 16 | Smaller PRs, tools elsewhere, leftover agent notes? | One PR by decision; vault gone; no agent notes left in the tree | Decision; separate repo [Jack to confirm] |

## 1. Anza's design and the key registry

*Anza is working on its own post-quantum account design with a key registry. Would it be better to hold our account
format back, align with theirs, and trial their registry on testnet?*

We decided on Dec 7 not to add a key registry or anything registry-like ([`DECISIONS.md`](DECISIONS.md)). Native
accounts stay X1-specific: an ML-DSA key controls a new, plain system account at an off-curve address derived from
the level and the public key (`x1-mldsa-account-v2`), and the scheme tag sits in the marker signature slot
([`native-accounts.md`](native-accounts.md)). As I understand a registry, it links a post-quantum key to an address
that already exists; with native accounts the holder keeps no old address, the funds move to the new one
([`WHITEPAPER.md`](WHITEPAPER.md) §8). Every gate is inactive by default, so nothing is locked in before
activation; if Anza's design lands first we can compare before turning anything on. Trying the registry on testnet: **[Jack to confirm]** (no decision recorded; today's decision
is not to add it).

## 2. Precompile, syscall, native accounts and vault at once

*Is it necessary to introduce every component in one go, given upstream's dislike of new precompiles, or
could a smaller first step (syscall on 4 KB v1 transactions) come first?*

The vault is removed entirely, so it is not part of the question any more (native accounts hold funds; programs
verify through the precompile or the syscall). Precompile, syscall and native accounts stay together in #71 (one
PR, no split), but each has its own gate, all inactive, activated in the order in [`rollout.md`](rollout.md). The
syscall alone on 4 KB v1 is possible by gating: an ML-DSA-44 syscall verify is 2,668 bytes, while a -87 verify
carrying its signature is 4,875 bytes and needs `enable_tx_v1_8k`. The precompile is an X1-only interface; our
stance on the upstream objection to new precompiles: **[Jack to confirm]**.

## 3. ML-DSA-87 as the default

*In light of recent cryptanalysis, which security level should wallets and tools use unless told otherwise, and
should the lowest level stay at all?*

ML-DSA-87, and ML-DSA-44 stays. ML-DSA-87 is the default in the Rust SDK, the CLI (`keygen --param 87` by default), the JS SDK and the wallet
API; ML-DSA-44 stays an explicit option; ML-DSA-65 is verify-only (precompile and syscall, no native accounts).
Commit `90fa629146`; [`DECISIONS.md`](DECISIONS.md).

## 4. Agility if lattices weaken

*If lattice-based signatures lose more security margin, how does an account move on, and could one account be
bound to keys of more than one scheme (for example a hash-based one next to ML-DSA)?*

Today the scheme is tagged in each marker signature slot (1 = ML-DSA-44, 3 = ML-DSA-87, 2 reserved for -65), and the
address is derived from level and key. A new level or scheme therefore means a new address, and funds move; there
is no in-place level change ([`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)). Native accounts do not commit to several keys,
and the vault part of the question no longer applies. A concrete agility plan, including SLH-DSA: **[Jack to
confirm]** (no decision recorded).

## 5. A single verification backend

*Would it be safer for all nodes to share a single implementation (pure Rust to start, AWS-LC later under its own
gate), and should a node whose backend differs from everyone else's sit out of voting?*

We went the other way: AWS-LC is the only consensus verifier on every architecture, RustCrypto `ml-dsa` is a
dev-only oracle in a differential test that runs in CI on x86_64 (dispatched SIMD and portable C paths), and X1
validators are x86_64 only. With a single backend there is no fleet with mixed backends, so the refuse-to-vote case
does not arise; a mis-built binary is stopped by the start-up version and self-check. Commits `9803ef93d5`,
`956629037b`, `d77263f6ca`; [`DECISIONS.md`](DECISIONS.md), [`TESTING.md`](TESTING.md).

## 6. Unexpected AWS-LC errors

*If AWS-LC ever returns an error nobody expected, should that just fail the signature, so that a library upgrade
cannot take the whole cluster down?*

Done. After start-up, an unexpected AWS-LC error rejects the signature, is logged (rate-limited) and counted
(metric field `mldsa_unexpected_failures_total`); only the start-up self-check aborts. The remaining risk, that
such a node-local failure gives a verdict different from the cluster's, is documented with the recovery steps in
[`rollout.md`](rollout.md) (review finding F-9 in [`REVIEWS.md`](REVIEWS.md)). Commits `9803ef93d5`, `956629037b`,
`d77263f6ca`.

## 7. Re-sign double execution

*Native transactions could run twice when signed again with fresh randomness; what is the fix?*

Done. Under `enable_mldsa_accounts`, a processed native ML-DSA transaction is also keyed on the hash of its signing
payload in the status cache, and a batch rejects a second transaction with the same signing payload, so a
re-signed copy is `AlreadyProcessed` in a later batch and in the same batch (the in-batch part was the HIGH
finding of the second internal review). The SDKs sign deterministically only (hedged signing is only a test
helper), one ML-DSA signer per transaction, and `WALLET_API.md` says resend, never re-sign. Residual case: on a
fork without the original, or after its blockhash expired, a re-signed copy is a new transaction
([`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)). Commits `182fd0ee4e`, `c9f125e29a`, `90fa629146`.

## 8. Pricing the precompile in every message version

*Legacy and v0 messages could carry precompile instructions without paying for verification; should these be
charged, or not allowed at all?*

Both are done. Once `enable_mldsa_precompile` is active, a legacy or v0 transaction with an ML-DSA precompile
instruction is rejected (`UnsupportedVersion`, no fee). In v1, each signature costs 14,400 CU (38,400 for -87 with
`enable_mldsa_87`), at most 8 are counted per instruction in the fee and the block cost (the fee charges a 0-signature instruction as 1; the precompile rejects both cases). There is
no builtins-default-costs entry; the rejection makes one unnecessary. Commit `22cf67f187`;
[`rollout.md`](rollout.md).

## 9. Byte budget from `enable_tx_v1`

*The per-block byte limit only started with the 8 KB gate; should it start as soon as v1 transactions exist?*

Done. The 16 MiB `MAX_BLOCK_TX_BYTES` budget applies from `enable_tx_v1` and counts the wire bytes of v1
transactions only; legacy, v0 and vote transactions count 0, so every block that was valid before stays valid.
Commits `cbacdf104b`, `da62362787`.

## 10. Own fee gate and new feature ids

*Reusing the upstream v1 gate for X1's pricing changes its meaning; should pricing have a gate of its own, and
should gates whose behavior changed get new ids before anything ships?*

Done. The X1 v1 fee rules have their own gate, `enable_x1_tx_v1_fees`, and v1 is accepted only while it and
`enable_tx_v1` are both active (enforced in code: `FeatureSnapshot::accepts_tx_v1`). All six ML-DSA gates have new
ids. `enable_tx_v1` keeps its v4.1 id but changes meaning; that is covered by the release rule, and its feature
account was absent on mainnet and testnet on Dec 7 (to be re-checked before deploy). The gate keys are dev keys
held off-repo and get rotated before any public cluster. Commits `665f5e5460`, `9ae6600073`;
[`rollout.md`](rollout.md).

## 11. CI

*The CI run stopped early on formatting, lockfile and lint checks; can those be fixed so the test jobs run, and
the backend comparison test with them?*

The three named failures are gone: the vault CLI was removed, and `cargo sort --workspace --check` and `--locked`
pass on every lockfile workspace; `ci/nits.sh` passes. The differential test (`ci/test-mldsa-differential.sh`) is a
step in the Buildkite PR pipeline. Honest status: Buildkite had not reported any status on the PR head at my last
check, so a green Buildkite run is not confirmed yet: **[Jack to confirm]**. The GitHub Actions workflows only run
in `anza-xyz/agave` and are skipped in this fork. Local results: [`TESTING.md`](TESTING.md).

## 12. 8 KB transactions and the 16 MiB budget

*Are 8 KB transactions and a 16 MiB per-block limit warranted while the related upstream proposal (SIMD-0742) is a
draft, and if they stay, should pricing and scheduling of bytes change (earlier surcharge, protected space for
votes, bytes in prioritization, a lower limit)?*

Decided: 8 KB stays behind its own gate, `enable_tx_v1_8k`, activated late (step 4); every ML-DSA-87 transaction
that carries a signature needs it. The byte budget applies from `enable_tx_v1` and counts v1 bytes only, so votes
do not share it. Bytes above 4,096 cost 10 lamports each. Not decided: charging bytes from 1,232 rather than 4,096, keeping block
space aside for votes, weighting bytes when the scheduler orders transactions, lowering the limit, and the
16 MiB number itself: **[Jack to confirm]** for each. The economics (4,096 minimum-fee v1 transactions fill 16 MiB for about 0.006 XNT, against 0.6 XNT for
60M CU) are a documented follow-up in [`KNOWN-LIMITS.md`](KNOWN-LIMITS.md). Our docs only build on SIMD-0385 (v1
transactions); I make no claim about SIMD-0742 beyond the review's note that it is a draft.

## 13. Reserved signing contexts

*Could a general-purpose signing call be tricked into producing a signature that the protocol accepts for an
account transaction?*

Done, except the vault part, which is gone with the vault. The native-account context `x1-mldsa-account-v1` is
reserved: the precompile refuses it, the syscall returns `ReservedContext` (6), the JS SDK's signing functions throw
for it (`RESERVED_SIGNING_CONTEXTS`, `isReservedSigningContext`), `mldsa-cli sign` refuses it, and the Rust
builder's `sign()` only signs a v1 signing payload and refuses anything else. `WALLET_API.md` requires wallets to
refuse `signMldsa` with a reserved context; the error code 4204 there is a proposal, and no wallet implements it
yet. Commits `a7701a0c2b`, `90fa629146`.

## 14. Vault details

*The vault left several design items open: how key rotation and its reversal work, closing an account,
cluster-specific deployment, and running the test vectors on the on-chain build.*

Not applicable any more: we removed the vault entirely (program, CLI, SDK parts, tests, docs and the placeholder
program id), so the rotation, Close and per-cluster id questions fall away with it. Commits `cbb26c0b4c`,
`2771262206`; [`DECISIONS.md`](DECISIONS.md). The registered-key account of the syscall example program is that
example program's own data, not a protocol account.

## 15. Consensus keys

*Validator-level signatures are still Ed25519; how will those move to post-quantum security, for example together
with Alpenglow?*

Decided on Dec 7: validator identity keys move to ML-DSA, because anyone who breaks Ed25519 could forge a
validator's gossip, its shreds as leader and its votes. The design, with measured costs, is in
[`IDENTITY-KEYS.md`](IDENTITY-KEYS.md). What #71 contains now:

* **Identity key** (built): `mldsa-cli identity-keygen` (ML-DSA-87 default, -44 option) and
  `--mldsa-identity <KEYFILE>` on the validator and the test validator.
* **Binding** (built): the ML-DSA key signs the node identity, and the node identity signs the gossip values that
  carry the record. The record travels as 8 chunk values (ML-DSA-87), one per packet, behind the new gate
  `enable_mldsa_identity_binding`. Every node verifies with AWS-LC and pins the first binding. A key change needs
  a rotation signed by the pinned ML-DSA key, so a later Ed25519 break cannot re-bind a pinned validator.
* **Durable anchor** (built, decided Dec 8, gate `enable_mldsa_identity_anchor`): a commitment to the ML-DSA key
  in the last 128 bytes of the vote account (the vote-state serialization and every client parser are unchanged),
  set by the new key and rotated by the anchored key, always with the Ed25519 signatures of the node identity and
  (since R8) the vote account's authorized withdrawer; the ML-DSA signature is a precompile instruction in the same
  transaction, verified by AWS-LC. Anchors are read from
  the bank, so they survive restarts and are the same on every node; they take precedence over gossip pins.
* **Shreds** (built, decided Dec 8, gate `enable_mldsa_slot_signatures`): the leader ends each slot with a
  trailing signature FEC set holding one ML-DSA signature over the merkle root of the last entry FEC set, which
  chains to every FEC set of the slot. Turbine, sigverify, repair and the blockstore carry it as ordinary shreds.
  Replay marks dead a full slot whose leader has an on-chain anchor and no valid signature (TowerBFT blocks;
  leaders without an anchor are accepted in this phase). Cost per slot: one 866 µs sign at the leader, one 62 µs
  verify and one extra FEC set per node (77,792 B, about 194 KB/s per node; decided 2026-12-08: kept as is).
  Tested in unit tests, a three-node local cluster and the localnet e2e.
* **Anchor activation** (built, decided 2026-12-08): a set or rotation applies from the next block on the same
  fork. Replay reads the anchor from the slot's parent bank, so every node reaches the same verdict, after restarts
  too. The leader signs each slot with whichever configured key is anchored for it (`--mldsa-identity-next` during a
  rotation).
* **Pin and identity changes** (built, decided 2026-12-08 2:08 PM): the leader's primary vote account is the first
  vote account that anchored a key for its identity (smallest anchored slot, then address), so moving stake does not
  switch enforcement off. Changing an anchored vote account's node identity, or closing it, needs the anchored
  key's ML-DSA signature as well, so Ed25519 keys alone (node identity, withdrawer) can no longer move an anchor.
* **Independent review of the identity work** (F-1 to F-9): replay now recomputes the signed root from the slot's
  FEC-set chain instead of the trailing set's claim (a signature record copied onto another block is dead); the
  anchor message names the genesis hash; key files must be 0600 and seeds are zeroized; the gossip cache evicts
  unstaked identities, publishes a rotation binding for the next key and assembles deterministically; the record's
  range yields no entries for `CompletedDataSetsService`; the Alpenglow switch-off is logged once. Signing stays
  deterministic (a fixed design decision of #71); key loss and the forger
  lock-out of unanchored validators are documented as limits.
* **Second independent review** (round R8, F-1 to F-6): a set or rotation needs the vote account's authorized
  withdrawer too, so the hot node identity key alone cannot anchor a key; the anchor messages carry the stored
  record's anchored slot (message version 3), so a rotation, identity change or close authorized in an earlier life
  of a re-created vote account is refused; the vote-state size guard is enforced in release builds; the per-slot replay costs (vote-account scan,
  second read and chain walk of a signed slot's shreds) are measured in a release build
  ([`KNOWN-LIMITS.md`](KNOWN-LIMITS.md)); the identity-change gap, the block-id note for Alpenglow, the oversize
  signature set and multisig withdrawers are documented. The lost-key and anchor-first lockouts are kept by
  decision.
* **Third independent review** (round R9, verdict approve, leftovers F-1 to F-4): replay fails closed where
  the blockstore's one-merkle-root-per-FEC-set rule may not hold (start-up replay, `agave-ledger-tool verify` and
  the node's own slots walk every shred's proof; live replay of other leaders' slots keeps one proof per set), with
  tests for every untrusted insert path and for a mixed set stored by a trusted insert; a reused first set is
  documented as accepted (it needs the node identity and the withdrawer again); the change-plus-set transaction is
  built and measured (15,236 B at -87, 8,262 B at -44, both over 8 KB with a separate withdrawer); the size guard's gate-off path, the warm
  timing read and the parallel unit run's `ENOMEM` failures are stated.
* **Fourth independent review** (round R9b, verdict approve, four INFO notes, all docs): the per-set walk's
  dependence on two more blockstore / PoH rules is named; the -44 change-plus-set fits when the new identity is
  also the withdrawer (8,166 B, asserted in the runtime test); an Ed25519 forger can delay, not forge, an anchored
  leader's slot; the live per-set branch is covered by the local cluster only. The owner decided the five open
  items the same evening ([`DECISIONS.md`](DECISIONS.md), R9b).
* **Fifth independent review** (round R9b scope, verdict approve, one LOW wording item, INFO notes, docs and comments
  only): of the two rules named after the fourth review, "a leader never starts a slot that already has shreds"
  holds only for data shreds, so the conclusion that no trusted insert lands in a set holding another root does not
  follow (one coding shred of another version stored first is enough). Corrected in the `progress_map.rs` comment,
  [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §6 and the PR body, which now name what soundness rests on there: a
  conflicting untrusted shred marks an unfinished slot dead, the entries are bound by the chained roots and PoH,
  and start-up replay and `agave-ledger-tool verify` walk every shred. The "over 8 KB" sizes now say "with a
  separate withdrawer" everywhere.
* **Gossip signing** (phased): per-value ML-DSA does not fit a packet, and batched roots cost about 690 KB/s per
  node at 1,000 validators. ML-DSA stays on the binding, with ContactInfo later.
* **Votes** (decided Dec 8: wait for a post-quantum Alpenglow certificate; not built): per-vote ML-DSA-87 at 1,000
  validators would be 38.4 M CU per slot (above `MAX_VOTE_UNITS`) and about 19 MB/s per node. An ML-DSA authorized
  voter works on chain through v1 today, but fork choice does not see those votes.

The owner decisions (anchor: yes; transport: trailing signature FEC set; votes: wait; bandwidth kept; activation one
block after the change; pin to the first anchored vote account; identity change needs the anchored key; set and
rotate need the withdrawer; lockouts kept) are
recorded in
[`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) and [`DECISIONS.md`](DECISIONS.md).

## 16. Splitting #71 and cleaning it up

*The PR is very large; could it be cut into pieces that are easier to review, with client tooling kept outside the
validator repository, and with leftover agent notes cleaned out?*

We decided on Dec 7 to keep one combined PR, without a split, and not to pursue a merge for now; #62-#70 are
superseded and mapped in [`PR-MAP.md`](PR-MAP.md). The vault is gone. Agent notes: I checked the files this branch
changes against v4.1; no agent notes, task files or work-machine paths are left (the only hits for "notes" are the
`notes` field of the Wycheproof test-vector files). Moving the CLI and SDK to their own repository: **[Jack to
confirm]** (no decision recorded).
