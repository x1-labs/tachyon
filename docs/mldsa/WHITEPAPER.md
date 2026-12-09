# Post-quantum signatures for X1

### ML-DSA (FIPS 204) in the X1 validator: precompile, syscall, native accounts

*Version 1.1 (2026-12-08; adds the validator identity keys, §8). Describes the combined implementation in PR x1-labs/tachyon#71 (branch `feat/mldsa-v41-combined`,
targeting `v4.1`), which folds in PRs #62 #63 #64 #66 #67 #68 #69 #70 (the #65 vault was removed; map: [`PR-MAP.md`](PR-MAP.md)). Every number
below was checked against the code and the localnet test run listed in §12. Statements about other
blockchains summarize public proposals at the time of writing and may be out of date. The engineering
reference is [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md).*

---

## 1. Summary

X1 accounts are controlled by Ed25519 keys, and an X1 address *is* an Ed25519 public key. A large
quantum computer running Shor's algorithm could recover any of those private keys from data that is
already public. This release adds the NIST post-quantum signature standard **ML-DSA (FIPS 204)** to the
validator, opt-in and behind feature gates, in three forms that build on each other:

| component | what it gives you | parameter sets |
|---|---|---|
| **ML-DSA precompile** (`MLDSASigVerify1111…`) | any transaction can carry ML-DSA verifications that the runtime checks; programs read the result through the instructions sysvar | 44, 65, 87 |
| **`sol_mldsa_verify` syscall** | an on-chain program verifies a signature against a public key it keeps in account data (the key never travels in the transaction) | 44, 65, 87 |
| **Native ML-DSA accounts** | an address controlled by an ML-DSA key that signs and pays fees itself; no Ed25519 key anywhere in the transaction | 44, 87 |

They rest on two transport changes: **v1 transactions** (SIMD-0385) accepted through RPC and QUIC at up to
**4,096 bytes** with a per-block byte budget, and up to **8,192 bytes** behind `enable_tx_v1_8k` with a
per-byte surcharge above 4,096. v1 messages are priced under the X1 **v1 fee rules**
(`enable_x1_tx_v1_fees`, §6). All signature verification in the validator goes through one crate,
`x1-mldsa-verify`, backed by **AWS-LC** on every architecture (the pure-Rust RustCrypto `ml-dsa` crate is
not on the consensus path; it signs in the SDKs and tests and is the differential test oracle).

The same release starts moving **validator identity keys** to ML-DSA (§8): each validator's ML-DSA key is
bound to its node identity in gossip and anchored in its vote account, and anchored leaders sign every block
with it, so a forged Ed25519 identity can no longer produce their blocks. Votes stay Ed25519 until a
post-quantum Alpenglow certificate exists.

Everything is inactive until the cluster activates the gates, and the gates may only be activated once
every validator runs this release (§10).

## 2. The problem

1. **Every public key is already published.** Some Bitcoin outputs hide the key behind a hash until it is
   spent. On X1, every account address is a raw Ed25519 public key, so the whole account set is already
   "harvested": an attacker with a cryptographically relevant quantum computer (CRQC) does not have to wait
   for users to transact.
2. **Migration takes years.** Wallets, custodians, programs, exchanges and users all have to move, and assets
   have to move to new controls. That must finish *before* a CRQC exists, not start when it appears.
3. **It is not only user accounts.** Program upgrade authorities, mint and freeze authorities, multisig
   members and stake authorities are all Ed25519 keys.

No one knows when, or whether, such a machine will exist. The cost of being early is small (an opt-in
feature nobody has to use); the cost of being late is unbounded.

## 3. Design goals

| goal | how |
|---|---|
| Opt-in, non-breaking | Every consensus change is behind a feature gate; Ed25519 users, existing transactions and existing fees are unchanged. (Network limits change with the binary: QUIC accepts 8,192-byte streams, and start-up checks the AWS-LC backend.) Native ML-DSA signers are encoded *inside* the existing v1 wire format. |
| Standard cryptography | NIST FIPS 204 ML-DSA (pure mode, context string), tested against NIST ACVP vectors; one verification crate for every validator path. |
| Defense in depth | Hybrid modes everywhere: an Ed25519 co-signer next to a native ML-DSA signer, precompile + Ed25519 precompile in one transaction. |
| Small consensus surface | One verifier crate, length checks before any cryptography, deterministic per-signature pricing, every gate default-off. |
| Honest about limits | Post-quantum signatures are large and expensive to verify. Sizes, fees and what does not fit are stated exactly (§5, §6, §11). |

## 4. What ships

### 4.1 Verification backend

`x1-mldsa-verify` is the only ML-DSA verifier the validator calls (precompile, syscall, native-account
signers in sigverify, replay, bank and RPC preflight). On every architecture it links **AWS-LC**
(5.12.0) through `aws-lc-sys =0.47.0`, always built from the vendored source (`.cargo/config.toml` forbids
linking a system AWS-LC) and checked at start-up by a known-answer self-test and a version check
(`x1_mldsa_verify::init`, the only place that aborts the validator). After start-up, an unexpected AWS-LC
error rejects the signature and is logged. AWS-LC dispatches to AVX2 or portable C; a differential test
(`ci/test-mldsa-differential.sh`, a CI step) compares it with RustCrypto `ml-dsa =0.1.2`, including NIST
ACVP and Wycheproof vectors, with the portable code path forced on x86_64. RustCrypto is a test and
signing dependency only, never a verify backend. Lengths and the context length are checked before AWS-LC
sees the input. On-chain programs (SBF) verify through the precompile or the `sol_mldsa_verify` syscall.

Measured on one core (AWS-LC, median of 60 batches over 64 keys): ML-DSA-44 verify **~26 µs**, ML-DSA-87
**~65–70 µs**, Ed25519 precompile verify ~43–47 µs. The ML-DSA-87 / ML-DSA-44 ratio is **2.41–2.65**.

### 4.2 Precompile

`MLDSASigVerify11111111111111111111111111111` works like the Ed25519 and secp256r1 precompiles: the
instruction carries up to 8 signature records (`parameter_set`, offsets of signature, public key, message
and context, each in this or another instruction). The runtime verifies all of them before execution; a
single failure fails the transaction. Programs check "this key signed this message" by reading the
instructions sysvar. The precompile is **v1-only**: while it is active, a legacy or v0 transaction with an
instruction to it is rejected before execution (`UnsupportedVersion`, no fee) on the banking, replay and
simulation paths. The context `x1-mldsa-account-v1`, reserved for native-account signatures, is refused
(`InvalidSignature`), so a native-account signature is never accepted as an application signature. Gate:
`enable_mldsa_precompile`; level 87 additionally `enable_mldsa_87`.

### 4.3 `sol_mldsa_verify` syscall

A program passes `(signature, public key, message, context, parameter_set)` and receives 0 or an error code.
The public key comes from program memory, typically an account the program owns ("registered key"), so a
transaction carries only the signature and the message: 2,668 bytes for an ML-DSA-44 verification instead
of 3,970 with the precompile. It costs 14,400 CU plus 1 CU per 2 bytes of message and context, plus 24,000 CU for level 87, charged
before verification whatever the outcome. Level 87 while `enable_mldsa_87` is inactive returns
`InvalidParameterSet` before any length check, and the reserved context `x1-mldsa-account-v1` returns
`ReservedContext` (6).
Gate: `enable_mldsa_verify_syscall`; level 87 additionally `enable_mldsa_87`.

### 4.4 Native ML-DSA accounts

An ML-DSA key controls an ordinary address that can hold XNT, own token accounts, sign instructions and pay
fees, with no Ed25519 key involved:

* **Address** = the first `sha256("x1-mldsa-account-v2" || level || public_key || [bump])`, bump 255→0, that
  is **not** a valid Ed25519 point. No Ed25519 private key exists for it, even for an attacker who can
  compute discrete logs. Levels are domain-separated (44 and 87 give unrelated addresses).
* **Wire format** unchanged: the signer's 64-byte signature slot holds `commitment(sig) || scheme || "x1mldsa"`
  (scheme 1 = ML-DSA-44, 3 = ML-DSA-87, 2 reserved), and the key and signature travel in one instruction to
  `MLDSAAccountAuth111111111111111111111111111`. A node without the feature sees a non-canonical Ed25519
  signature that fails, never a parse error.
* **Signed bytes:** the serialized v1 message with the auth signature bytes zeroed, context
  `"x1-mldsa-account-v1"` (both levels). It binds the fee payer, all keys, the blockhash, the config and every
  instruction.
* **Verified** on the CPU in TPU sigverify, replay, `Bank::verify_transaction`, RPC preflight, and gated again in
  `check_transactions`, before any fee is charged. Exactly one ML-DSA signer per transaction (more would allow
  replay by re-signing); Ed25519 co-signers are allowed.
* **Re-signing cannot double-execute.** The ML-DSA signature sits inside the v1 message, so a re-signed copy
  of the same payload has a new message hash and transaction id. The bank therefore also records each
  processed native ML-DSA transaction in the status cache under
  `sha256("x1-mldsa-signing-payload-v1" || signing_payload)`, and a batch rejects a second transaction with
  the same signing payload, so a re-signed copy is rejected `AlreadyProcessed` in a later batch and in the
  same batch alike (banking and replay reach the same verdict). The SDKs sign deterministically. Wallets retry by resending the same signed bytes and
  never re-sign.

Gate: `enable_mldsa_accounts`; ML-DSA-87 signers also `enable_mldsa_87` and, because of their size,
`enable_tx_v1_8k`.

### 4.5 Larger v1 transactions

* `enable_tx_v1` (in the v4.1 base; X1 changes its meaning, see §10): v1 transactions up to 4,096 bytes,
  accepted only while `enable_x1_tx_v1_fees` is active as well; this
  release makes RPC `sendTransaction` / `simulateTransaction` and the TPU QUIC servers accept them. From
  this gate on, a per-block budget `MAX_BLOCK_TX_BYTES` = 16 MiB applies to the wire size of the v1
  transactions in a block (legacy and v0 count 0, so no block that was valid before changes).
* `enable_x1_tx_v1_fees`: prices v1 messages under the v1 fee rules (§6).
* `enable_tx_v1_8k`: v1 up to **8,192 bytes** and a surcharge of **10 lamports per byte above 4,096**.
  Legacy and v0 stay at 1,232 bytes.

## 5. Sizes

| | public key | signature | precompile verify tx | native transfer tx |
|---|---:|---:|---:|---:|
| Ed25519 | 32 | 64 | – | ~215 |
| ML-DSA-44 (NIST category 2) | 1,312 | 2,420 | 3,970 B | **4,000 B** (fits 4 KB) |
| ML-DSA-65 (category 3) | 1,952 | 3,309 | verify only | not supported |
| ML-DSA-87 (category 5) | 2,592 | 4,627 | 7,457 B | **7,487 B** (needs 8 KB) |

Other measured sizes (bytes): syscall verify with a registered key 2,668 (-44) / 4,875 (-87); native
ML-DSA-44 + Ed25519 co-signer 4,096–4,146 (needs 8 KB above 4,096); native ML-DSA-87 + Ed25519 co-signer
7,583–7,601.

## 6. Fees and costs

X1 fees are compute-unit based: **10 lamports per CU** (`BASE_FEE_MULTIPLIER`), with a 1,500-lamport
minimum (`MINIMUM_BASE_FEE`). While `enable_x1_tx_v1_fees` is active (or `enable_mldsa_fee_model` or
`enable_mldsa_precompile`), v1 messages are priced under the **v1 fee rules**: the configured
`compute_unit_limit` prices non-builtin instructions (unset = 0), compute-budget instructions inside a v1
message are ignored, the fee is at least 1,500 lamports, and ML-DSA verifications are priced per signature
(at most 8 counted per precompile instruction, the precompile maximum). `enable_tx_v1` itself selects no fee
rules. Legacy and v0 pricing changes only with `enable_mldsa_fee_model`.

| item | ML-DSA-44 (and 65) | ML-DSA-87 |
|---|---:|---:|
| verify price, fee and block cost (`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`) | **14,400 CU** | **38,400 CU** (= 14,400 × 8/3) |
| `sol_mldsa_verify` CU charged at execution | 14,400 + ⌊(message + context bytes) / 2⌋ | the same + 24,000 = 38,400 + ⌊…/2⌋ |
| v1 size surcharge (`enable_tx_v1_8k`) | 10 lamports × (billable bytes − 4,096), if positive | same |

**Why 38,400 CU.** ML-DSA-44 keeps its existing price, which is already well above its measured cost
(~26 µs, about 0.6× an Ed25519 verify). ML-DSA-87 is that price times 8/3 ≈ 2.67, rounded up from the highest measured ratio (2.65), so
it is over-priced by the same margin, never under-priced.

Fees measured on localnet (all gates on; the landed fee equals `getFeeForMessage` and the simulation fee):

| transaction | ML-DSA-44 | ML-DSA-87 | how |
|---|---:|---:|---|
| native transfer | **145,500** (4,000 B) | **419,330** (7,487 B) | (150 + 14,400 / 38,400) × 10, + 33,830 surcharge for -87 |
| precompile verify (one record, 32-byte message) | **144,000** (3,970 B) | **417,530** (7,457 B) | 14,400 / 38,400 × 10, + 33,530 surcharge for -87 |
| syscall verify, registered key | **400,000** (2,668 B) | **1,007,710** (4,875 B) | the client's CU limit (40,000 / 100,000) × 10, + 7,710 surcharge for -87; actual use ~15,000 / ~39,000 CU |
| create + register a key account (verify-example) | **201,500** | **1,001,500** | (20,000 / 100,000 CU limit + 150) × 10; level-87 Register probes the syscall |

Syscall-based transactions pay for the compute-unit limit the client sets, so a wallet that sets a tight
limit pays less: ~15,000 CU (-44) or ~39,000 CU (-87) suffices for one verification.

**Block limits.** ML-DSA signatures count toward block cost at the same per-signature price, only while the
matching gate is active (at most 8 per precompile instruction). The per-block byte budget (16 MiB, from
`enable_tx_v1`, v1 wire bytes only) is, with 8 KB transactions, not the binding
constraint: a block of ML-DSA-87 transfers is limited by compute first (1,410 transfers, ~10.6 MB), the byte
budget alone would allow 2,237.

## 7. Threat model

* **Adversary:** can observe all public data, submit transactions, and (eventually) compute Ed25519 discrete
  logs with a CRQC. Cannot break ML-DSA (Module-LWE / Module-SIS) or SHA-256 preimages.
* **Protected:** funds and authority held by native ML-DSA accounts, and any program logic that requires an
  ML-DSA verification (precompile or syscall).
* **Protected for validators that anchored an ML-DSA identity key** (§8): their blocks. A slot of an anchored
  leader needs a valid ML-DSA signature over its entries, so a forged Ed25519 identity cannot produce them. It can
  still delay them on a node (§8.6).
* **Not protected by this release:** Ed25519-only accounts (they must migrate, §9); votes and gossip values,
  which are still signed and verified as Ed25519; the blocks of validators without an anchor (§8.6); the
  upgrade authority of
  a program that verifies ML-DSA until it is made immutable or PQ-controlled; Ed25519 fee-payer keys in
  precompile or syscall transactions (they hold only fee balances).
* **Implementation risks and mitigations:** a new consensus-critical parser and verifier (bounds-checked,
  length checks before cryptography, fuzzable; AWS-LC differentially tested against RustCrypto); DoS through
  expensive verifications (per-signature fee and block cost, at most 8 signatures counted and verified per
  precompile instruction, verification before fee charging only after cheap structural checks); re-signing by
  the key holder (one ML-DSA signer per transaction, a signing-payload status-cache key so a re-signed copy is
  `AlreadyProcessed`, deterministic signing in the SDKs, clients resend the same bytes and never re-sign);
  cross-scheme confusion (marker slots are non-canonical Ed25519 signatures, addresses are off-curve and
  domain-separated by level, and the native-account signing context is refused by the precompile and the
  syscall).

## 8. Validator identity keys

*The overview. Design, exact bytes, every measured number and the tests: [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md).*

**Why.** A validator's node identity is an Ed25519 key. It signs the validator's gossip messages, its blocks as
leader (every shred carries the leader's signature) and its votes. Whoever can forge Ed25519 signatures can
therefore produce blocks in any validator's leader slots and speak for it in gossip. Moving funds to ML-DSA
accounts (§4.4) does not protect the chain itself. So each validator also gets an **ML-DSA identity key**
(ML-DSA-87 by default, ML-DSA-44 as an option; `mldsa-cli identity-keygen`, validator flag `--mldsa-identity`),
bound to its node identity **while Ed25519 still holds**, and anchored leaders sign every block with it.

### 8.1 What is built

| part | what it does | gate |
|---|---|---|
| **gossip binding** | a validator with an ML-DSA key publishes a record that binds the key to its node identity, signed in both directions (the ML-DSA key signs the identity: proof of possession), 7,262 B in 8 chunk values at -87, about once an hour; nodes keep staked identities only, pin the first key they see (an on-chain anchor overrides it) and accept another key only as a rotation signed by the pinned one | `enable_mldsa_identity_binding` |
| **vote-account anchor** | a SHA-256 commitment to the key (level, public key, node identity, vote account) in a 128-byte record in the last bytes of the validator's 3,762-byte vote account | `enable_mldsa_identity_anchor` |
| **slot signatures** | the leader ends each slot with one extra FEC set that holds its ML-DSA signature over the slot; replay rejects a slot of an anchored leader without a valid one | `enable_mldsa_slot_signatures` |

Only the on-chain anchor decides whether a block is valid (an owner decision). A gossip binding is one node's view
and may differ between nodes; it is pinned, logged and cross-checked against the anchor, never used in consensus.

### 8.2 The anchor in the vote account

* **Where.** The record sits at offset 3,634, the last 128 bytes of the vote account. The vote state is serialized
  from offset 0 and is at most 2,341 bytes, so no vote instruction reaches the record: no change to the vote-state
  layout, the account size or any client parser. A release-build check refuses any vote-state write that would
  reach a record.
* **Set and rotate** are one new vote-program instruction plus an ML-DSA precompile signature in the same
  transaction. A **set** needs three signatures: the node identity's and the vote account's **authorized
  withdrawer**'s (both Ed25519), and the new ML-DSA key's (proof of possession). A **rotation** needs the same two
  Ed25519 signatures and the **anchored** key's ML-DSA signature over the new commitment.
* **Replay protection.** The signed message carries the cluster's genesis hash, the vote account, the node
  identity, and the stored record's sequence and anchored slot. A signed rotation, identity change or close is
  therefore valid for one change of one life of one vote account on one cluster. A first set (no record yet) is
  the same message in every life of the account, but landing it again needs the node identity and the
  withdrawer again.
* **Ending an anchor.** While a record is active, changing the vote account's node identity
  (`UpdateValidatorIdentity`) or withdrawing its whole balance (which closes the account) also needs the anchored
  key's ML-DSA signature. An identity change retires the record for good.
* **Size and fee.** An ML-DSA-87 set is a 7,804-byte transaction (it needs `enable_tx_v1_8k`), an ML-DSA-44 set
  4,317 bytes; the fee at -87 is about 441,680 lamports, once per validator.

### 8.3 Slot signatures and the replay rule

The leader signs the merkle root of the slot's last entry FEC set and ships the signature record (7,263 bytes at
-87) as one more FEC set at the end of the slot: 32 data and 32 coding shreds, 77,792 bytes on the wire per slot,
about 194 KB/s per node at 400 ms slots. These are ordinary Ed25519-signed merkle shreds, so turbine, repair,
retransmit and the blockstore carry them unchanged.

Replay never trusts the trailing set's claim about what it signs. It recomputes the signed root from the slot's own
data shreds: every FEC set must chain to the one before it, and the trailing set must hold the record and nothing
else. Each shred is tied to its FEC set's root by a merkle proof and each root commits to the one before it, all
SHA-256, so a valid ML-DSA signature covers every entry the node replays and does not rest on Ed25519. A full slot
whose chain does not hold, or whose leader has an anchor and no valid signature, is **dead** on every node, in live
replay, start-up replay and `agave-ledger-tool verify` alike. Leaders without an anchor are accepted in this phase.

### 8.4 Which key, from which block

* **One block.** The key a slot must be signed with is read from the slot's **parent bank**. A set or rotation in
  block *a* applies to every block built on *a*; *a* itself and other forks use the state before it. The verdict
  depends only on the fork, so every honest node reaches the same one, also after a restart from a snapshot.
* **The pin.** Of the vote accounts that name the leader and hold an active record, the one anchored **first**
  (smallest anchored slot, then address) speaks for the leader. Stake is not an input, so moving stake to another
  vote account, or anchoring a further one (for example by a forger), never switches the key.
* **Rotation without a window.** During a rotation the leader runs with both keys (`--mldsa-identity-next`) and
  signs each slot with whichever is anchored for it.

### 8.5 Votes and gossip

Votes stay Ed25519 **until a post-quantum Alpenglow certificate** exists: a per-vote ML-DSA-87 signature at 1,000
validators would cost 38.4 M CU per slot (above the vote compute limit) and about 19 MB/s per node. Gossip values
also stay Ed25519; a per-value ML-DSA signature does not fit a gossip packet. The slot signatures do not depend on
either.

### 8.6 Gates, lockouts and limits

**Gates.** The three gates are new and inactive by default. While they are inactive, gossip, shreds, vote
accounts and bank hashes are identical to a node without this code (tested: the bank hash with the anchor gate
off). Mixed clusters are safe while they are off; like every gate here they are activated only after every
validator runs this release (§10).

**Lockouts (kept by decision).**

* **Lost key.** If the anchored key is lost, the anchor cannot be rotated or ended and the leader's slots on that
  vote account stay dead. Recovery is a new node identity and vote account. Back up the key. A
  withdrawer-authorized reset is deferred until withdrawers can be ML-DSA accounts.
* **Anchor first.** Whoever first anchors a key for an unanchored vote account decides the key. Because a set
  needs the authorized withdrawer, a thief of the validator's hot node identity key alone can no longer do it; an
  attacker who can forge Ed25519 forges the withdrawer too. Anchoring **early**, while Ed25519 holds, is the
  protection.

**Known limits.**

* **Identity-change gap.** After a node identity change, the old identity's remaining leader slots (current and
  next epoch) and the new identity's slots until its own set lands need no signature. Change and set do not fit
  one transaction with a separate withdrawer: 15,236 bytes at -87 and 8,262 bytes at -44, both over 8,192 (at -44
  with the new identity also the withdrawer it is 8,166 bytes and fits). Send the set right after the change and
  keep the old keys two epochs. Decided: the gap stays documented; no combined instruction.
* **Delay, not forgery.** The blockstore keeps the first version of a FEC set that arrives, so an Ed25519 forger
  who gets one shred of another version to a node first can delay that node's replay of an anchored leader's
  genuine slot until duplicate handling resolves it. Votes are still Ed25519, so such a forger has stronger means
  against liveness anyway.
* **8 KB transactions.** An ML-DSA-87 set leaves under 400 bytes; multisig or program withdrawers (through CPI)
  have little room at -87, about 3.8 KB at -44.
* **Alpenglow.** Slot signatures are produced and checked on TowerBFT blocks only. The signature covers the last
  entry FEC set's root, not the block id (the trailing set's root); a port to Alpenglow, which certifies block
  ids, must sign the block id.
* **Costs** (release build): signing 866 µs per own slot at the leader, one 62 µs verify per slot at every node.
  Replay of a full-size signed slot (32,096 data shreds) adds 16-22 ms for the second read of its shreds and the
  chain walk with one merkle proof per FEC set (a warm read; start-up replay and a node's own slots use one proof
  per shred, 55-63 ms). Finding the leader's anchor scans the parent bank's vote accounts: 0.18-0.36 ms at 10,000
  vote accounts, 2.3-3.9 ms at 100,000.
* **Test clusters** that activated the anchor gate on an earlier build of this PR must be reset: record and
  message versions changed under the same gate ids.

## 9. Why this is quantum-safe, and how to migrate

**Why quantum-safe.** ML-DSA's security rests on lattice problems (Module-LWE / Module-SIS) for which no
efficient quantum algorithm is known; it is NIST's primary standardized PQ signature. A native ML-DSA
account address is off the Ed25519 curve, so there is no Ed25519 key to recover; spending requires an
ML-DSA signature. ML-DSA-44 targets NIST category 2 (at least as hard as a SHA-256 collision search); ML-DSA-87
targets category 5 (AES-256 key search) for long-lived, high-value holdings.

**Migration.** Existing Ed25519 addresses cannot be re-keyed (the address *is* the key), so assets move:

1. **Generate an ML-DSA key** (`mldsa-cli keygen`, or `x1-mldsa-sdk` in JavaScript; ML-DSA-87 by default,
   ML-DSA-44 with `--param 44` / `new MlDsaKeypair(44, …)`); derive its native address.
2. **Move funds** with an ordinary Ed25519 transfer to the native ML-DSA address. Deposits need no ML-DSA
   signature.
3. **Spend** with native ML-DSA transactions (7,487 bytes for an ML-DSA-87 transfer, which needs
   `enable_tx_v1_8k` and `enable_mldsa_87`; 4,000 bytes for ML-DSA-44), optionally with an Ed25519 co-signer
   during the transition (hybrid, defense in depth).
4. **Authorities** (mint, freeze, upgrade, stake) are re-assigned to a native ML-DSA address.
   A native address signs like any signer, so exercising those authorities needs no program changes.
5. **Timing:** all of this must happen while Ed25519 is still trusted. Once a key is breakable, anything
   still under Ed25519-only control can be stolen — including the migration transaction itself.

The native ML-DSA account is the way to hold funds under an ML-DSA key. Programs that need ML-DSA
authorization of their own (multisigs, registries) verify through the precompile (instruction introspection)
or the `sol_mldsa_verify` syscall.

## 10. Activation and the release rule

| gate | public key | enables |
|---|---|---|
| `enable_tx_v1` (v4.1 base) | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` | v1 transactions ≤ 4,096 B, per-block byte budget on v1 bytes |
| `enable_x1_tx_v1_fees` | `8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ` | the v1 fee rules for every v1 message |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | per-signature ML-DSA price and the minimum fee also for legacy / v0, and the v1 fee rules |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | the precompile (levels 44, 65; v1 only) and its block cost, and the v1 fee rules |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | `sol_mldsa_verify` (levels 44, 65) |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA-44 accounts, signing-payload status-cache key |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 ≤ 8,192 B, per-byte surcharge |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | level 87 in the precompile, the syscall and native accounts, at 38,400 CU |
| `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | ML-DSA validator identity bindings in gossip (gossip only; [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)) |
| `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | ML-DSA identity key commitment in the vote account, set / rotated with the node identity's, the withdrawer's and the ML-DSA key's signatures |
| `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | trailing ML-DSA slot-signature FEC set, enforced in replay for anchored leaders |

The feature keypairs are X1 dev-team keys kept off-repo; only public keys are committed, and the team
rotates them before any public release.

**Release rule.** Binaries with and without these fee, cost and verification rules disagree on bank hashes as
soon as any of the gates is active, so all of them (and `enable_tx_v1`) stay **inactive on every cluster**
(mainnet, testnet, every long-lived devnet) **until every validator runs this release.** No gate changes
meaning in place:

* every ML-DSA gate (`enable_tx_v1_8k`, `enable_mldsa_precompile`, `enable_mldsa_fee_model`,
  `enable_mldsa_verify_syscall`, `enable_mldsa_accounts`, `enable_mldsa_87`) has a new id in this release, so
  nothing activated under an id of the original PRs can carry the current behavior;
* the v1 fee rules have their own new gate, `enable_x1_tx_v1_fees`; `enable_tx_v1` keeps its id but gains
  the per-block v1 byte budget and accepts v1 transactions only while `enable_x1_tx_v1_fees` is active as
  well. Neither change affects a block that was valid before it is active (v1 transactions cannot exist
  before). It is inactive on X1 mainnet and testnet (checked 2026-12-07) and must be checked again before
  the binary is deployed.

Recommended order afterwards: `enable_x1_tx_v1_fees` and `enable_tx_v1` (in either order: v1 transactions
are accepted only once both are active, so they are never priced from compute-budget instructions) and
`enable_mldsa_fee_model` →
`enable_mldsa_precompile` and `enable_mldsa_verify_syscall` → `enable_mldsa_accounts` and `enable_tx_v1_8k`
→ `enable_mldsa_87`. The identity gates follow: `enable_mldsa_identity_binding` at any point (gossip only),
`enable_mldsa_identity_anchor` once the precompile, v1 and `enable_tx_v1_8k` are active, then
`enable_mldsa_slot_signatures` after validators have had time to anchor (§8). Details: [`rollout.md`](rollout.md).

## 11. Known limits

* One native ML-DSA signer per transaction; ML-DSA multisig is a program design (precompile or syscall).
* ML-DSA-65 is verify-only (precompile, syscall); there are no ML-DSA-65 native accounts.
* ML-DSA-87 native accounts (the default level of the tooling) need 8 KB transactions.
* Legacy and v0 transactions stay at 1,232 bytes; ML-DSA always uses v1.
* Votes and gossip values are still signed as Ed25519. ML-DSA slot signatures are enforced for anchored leaders
  on TowerBFT blocks only; the validator identity limits (identity-change gap, lockouts, 8 KB transactions,
  Alpenglow) are in §8.6 and [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md).
* Hardware wallets need ML-DSA signing and v1 display flows; none exists yet.
* Only bytes above 4,096 are surcharged, so the 16 MiB per-block byte budget (from `enable_tx_v1`) is the
  cheapest block resource to fill: about 0.006 XNT of minimum fees (4,096 transactions of 4,096 bytes at
  1,500 lamports) versus 0.6 XNT for the 60M-CU compute limit. Fee rules are unchanged here; pricing every v1 byte
  (or counting bytes in scheduler priority) is a follow-up.
* Feature-gate keys are development keys; they are rotated at activation, before any public cluster.
* Not yet run: a mixed cluster of v4.1 validators and validators running this release.

## 12. How it was tested

The in-repo suite `mldsa-tests/` runs the Rust tests of every touched crate, clippy, the JS SDK tests, and a
localnet **gate matrix** (all gates on; `enable_mldsa_87` off; `enable_tx_v1_8k` off;
`enable_mldsa_accounts` off; Register with the level-87 gate on and off; every ML-DSA gate off; every gate off
including v1; `enable_tx_v1` alone, where v1 is rejected; precompile on with the fee model off, where legacy /
v0 precompile transactions are rejected) with native-account,
precompile, syscall and hybrid transactions at both levels, plus a re-signed duplicate of a native transaction
that is rejected. Each step is checked against the outcome expected for that run's gates, and every landed
transaction is captured with `getTransaction`. The step and transaction counts of the run for this release are
in `mldsa-tests/README.md`. The validator identity keys have their own runs (binding on / off; anchor with a
key, without a key, gates off; each replayed afterwards with `agave-ledger-tool verify`) and a three-node local
cluster with the slot-signature gate on and off ([`TESTING.md`](TESTING.md)). The AWS-LC / RustCrypto differential test runs in CI on x86_64
(`ci/test-mldsa-differential.sh`); X1 validators are x86_64 only. An optional qemu-user run for aarch64 also
passed once (an extra check, not a requirement).
See `mldsa-tests/README.md`, §14 of the technical design guide for the unit-test and e2e results, and its
§15 for how to recognize each ML-DSA transaction type on chain.

## 13. How this compares to other chains

*Summaries of public proposals as reported; not endorsements, details may have changed.*

* **Bitcoin (BIP-360 and related).** A draft output type without the quantum-vulnerable key-path spend; it
  does not itself mandate a PQ signature algorithm, and no activation is reported. Like X1 it is opt-in and
  requires users to move coins. Unlike X1, Bitcoin's hashed outputs hide keys until spent, while X1
  addresses are public keys, so moving into a PQ-controlled account is the only protection.
* **Ethereum.** A dedicated post-quantum effort with draft precompiles for ML-DSA (EIP-8051) and Falcon
  (EIP-8052), later drafts covering ML-DSA-44/65/87, and account abstraction so accounts choose their scheme;
  reported timelines run to about 2029. X1's precompile + syscall is the analogous design, and native
  ML-DSA accounts go a step further by making the ML-DSA key the account's own signer at the protocol
  level. Falcon (FN-DSA, FIPS 206 draft) has much smaller signatures and could be added later.

---

*References:* NIST FIPS 204 (https://csrc.nist.gov/pubs/fips/204/final); SIMD-0385 (v1 transactions);
BIP-360 discussion (https://groups.google.com/g/bitcoindev/c/oQKezDOc4us); Ethereum post-quantum
(https://pq.ethereum.org/); EIP-8051/8052 overview (https://pq.ethereum.org/blog/pq-precompiles-eip-8051-8052/).
Engineering details: [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md).
