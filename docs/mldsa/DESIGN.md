# ML-DSA (FIPS 204) signature verification precompile: design

| | |
|---|---|
| Status | Implemented on branch `feat/mldsa-precompile` (commit `c49ffac`, PR x1-labs/tachyon#62). **Feature-gated and inactive by default.** |
| Program id | `MLDSASigVerify11111111111111111111111111111` |
| Feature gate | `enable_mldsa_precompile` = `7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb` (placeholder; see [Open issues](#16-open-issues)) |
| Algorithm | Pure ML-DSA (`ML-DSA.Verify`, FIPS 204 Algorithm 3), ML-DSA-44 / 65 / 87 |
| Verifier | RustCrypto [`ml-dsa`](https://crates.io/crates/ml-dsa) `=0.1.2`, `default-features = false`, `alloc` |
| SDK crate | `x1-mldsa-program` (`mldsa-program/`) |
| Code | `precompiles/src/mldsa.rs`, `mldsa-program/src/lib.rs`, `cost-model/src/block_cost_limits.rs`, `runtime-transaction/src/signature_details.rs`, `reserved-account-keys/src/lib.rs`, `feature-set/src/lib.rs`, `runtime/src/bank/tests.rs` |

Everything below describes code that exists on the branch unless it is marked **PROPOSED** or listed under open issues and future work.

---

## 1. Motivation

Every X1 account authority today is an Ed25519 key. Ed25519 security rests on the hardness of the discrete logarithm on Curve25519. A large enough fault-tolerant quantum computer running Shor's algorithm would solve that problem. Anyone could then recover the private key of any account whose public key is known. On X1, an account's address *is* its public key, so every public key is known.

ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) is NIST's primary standardized post-quantum signature scheme. It is lattice-based, and no efficient quantum attack against it is known. This change gives X1 programs a cheap, native way to require an ML-DSA signature. A wallet or vault program can then guard assets with a post-quantum key, or with a hybrid Ed25519 + ML-DSA policy. Neither the transaction format nor validator consensus has to change.

The design deliberately follows the existing `ed25519` / `secp256k1` / `secp256r1` precompiles. Their instruction-introspection pattern is well understood by tooling and program authors.

## 2. Threat model

| Threat | Relevance | What this change does |
|---|---|---|
| **Quantum key recovery of Ed25519.** A cryptographically relevant quantum computer (CRQC) derives the private key from a public key, which on X1 is the account address. | Breaks every Ed25519-controlled account: wallets, token authorities, program upgrade authorities, stake/vote authorities. | Lets *opt-in* programs (vaults) require an ML-DSA signature that a CRQC cannot forge. Assets moved into such a vault stay safe even if Ed25519 falls. |
| **Harvest now, forge later.** An adversary records public keys and signed transactions today and attacks once a CRQC exists. | For signatures, the harvesting part is trivial: addresses already *are* public keys. The risk is the future forgery, not exposure of historic plaintext. (The classic "harvest-now-decrypt-later" concern applies to *encryption*. For signatures the analogue is that every account key ever published is a future target.) | Migration has to happen **before** a CRQC exists. The precompile makes migration possible now. |
| **Transition-period weakness of a new scheme.** ML-DSA is young: implementation bugs, side channels, or future cryptanalysis. | Real. Lattice schemes have far less deployment history than ECC. | Encourages **hybrid** policies (Ed25519 AND ML-DSA). An attacker must break both. |
| **Verifier bugs causing consensus divergence.** | Any precompile is consensus-critical. | Exact crate pin (`=0.1.2`), NIST ACVP known-answer tests, deterministic parse-then-verify structure, feature gate. |
| **DoS through expensive verification.** | ML-DSA-87 verification is ~6x Ed25519 (measured). | Block-cost accounting at 14,400 CU per signature. Fee-side pricing is an open issue (§16). |

Out of scope for this threat model: quantum attacks on validator vote/identity keys, PoH/hash functions (SHA-256 keeps adequate security against Grover at 256-bit output), and TLS/QUIC transport.

## 3. Scope and non-goals

**In scope**

* A native precompile that verifies 1..=8 ML-DSA signatures per instruction, over any of the three FIPS 204 parameter sets, with an optional FIPS 204 context string.
* Feature-gated registration, reserved-account handling, signature counting, cost model, metrics.
* An SDK crate (`x1-mldsa-program`) with the program id, layout constants and instruction builders.

**Non-goals**

* Replacing Ed25519 transaction signatures. The fee payer and every native `is_signer` are still Ed25519.
* PQ vote, identity or stake keys.
* HashML-DSA (pre-hash variant). Only pure ML-DSA is supported.
* ML-DSA *signing* on-chain, or key generation in the runtime.
* Reading public keys from accounts. A precompile cannot do this by construction (§9.3). That is future work (a syscall, §17).
* The vault / wallet program itself. It is a separate program (future work, §17).
* Changes to the fee formula (open issue, §16).

## 4. Program id and registration

* Program id `MLDSASigVerify11111111111111111111111111111` is declared with `solana_pubkey::declare_id!` in `x1-mldsa-program`. It is a valid 32-byte base58 key in the same vanity style as `Ed25519SigVerify111…`.
* `precompiles/src/lib.rs` registers:

  ```rust
  Precompile::new(
      x1_mldsa_program::id(),
      Some(agave_feature_set::enable_mldsa_precompile::id()),
      mldsa::verify,
  )
  ```

* **Gate off.** `is_precompile` / `get_precompile` / `verify_if_precompile` treat the id as an ordinary non-existent program. No account exists, and an instruction to it fails with `ProgramAccountNotFound` whatever its data (bank test `test_mldsa_precompile_feature_gate`). It also carries no ML-DSA signature cost in the cost model (§10.1), so block cost is unchanged.
* **Gate on.** `Bank::apply_feature_activations` already iterates feature-gated precompiles and calls `add_precompile`, which creates a native-loader-owned account. No bank code changed. `reserved-account-keys` lists the id as `ReservedAccount::new_pending(mldsa_id, enable_mldsa_precompile)`, so once the feature is active it can no longer be write-locked.

## 5. Feature gate

```rust
// feature-set/src/lib.rs
pub mod enable_mldsa_precompile {
    //! X1: enable the ML-DSA (FIPS 204) signature verification precompile
    solana_pubkey::declare_id!("7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb");
}
// FEATURE_NAMES: "X1: enable ML-DSA (FIPS 204) signature verification precompile"
```

Activation creates the precompile account and therefore changes the bank hash. `test_bank_hash_consistency` gained an ML-DSA axis: the existing golden hashes are unchanged with the gate off, and two new golden hashes pin the gate-on case.

## 6. Instruction layout

All multi-byte integers are **little-endian**. Serialization is explicit (`to_le_bytes`), with no `repr(C)` or unaligned reads.

### 6.1 Header

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `num_signatures` | `1..=8` (`MAX_SIGNATURES_PER_INSTRUCTION`) |
| 1 | 1 | padding | must be `0` |
| 2 | 22 × n | `MlDsaSignatureOffsets[n]` | see below |
| 2 + 22n | … | free-form data referenced by the offsets | |

Constants: `SIGNATURE_OFFSETS_START = 2`, `SIGNATURE_OFFSETS_SERIALIZED_SIZE = 22`, `DATA_START = 24` (first payload byte of a single-signature instruction).

### 6.2 `MlDsaSignatureOffsets` (22 bytes)

| Offset | Size | Type | Field | Rule |
|---:|---:|---|---|---|
| 0 | 1 | u8 | `parameter_set` | `44`, `65` or `87`; anything else is rejected |
| 1 | 1 | u8 | `reserved` | must be `0` |
| 2 | 2 | u16 | `signature_offset` | |
| 4 | 2 | u16 | `signature_instruction_index` | `0xFFFF` = this instruction |
| 6 | 2 | u16 | `public_key_offset` | |
| 8 | 2 | u16 | `public_key_instruction_index` | |
| 10 | 2 | u16 | `message_data_offset` | |
| 12 | 2 | u16 | `message_data_size` | 0..=65535 |
| 14 | 2 | u16 | `message_instruction_index` | |
| 16 | 2 | u16 | `context_offset` | |
| 18 | 2 | u16 | `context_size` | `0..=255` |
| 20 | 2 | u16 | `context_instruction_index` | |

* Signature and public-key **lengths are implied by the parameter set** (table §8). Message and context lengths are explicit.
* `*_instruction_index` selects an instruction of the same transaction (0-based, any program). `CURRENT_INSTRUCTION_INDEX = u16::MAX` means the ML-DSA instruction itself, as in this repo's ed25519 precompile.
* The bytes can live in another instruction's data. A message can, for example, sit inside the consuming program's instruction so it is not duplicated (§10.2, case D).

### 6.3 Canonical single-signature layout

`new_mldsa_instruction_with_signature(set, msg, sig, pk, ctx)` produces:

```
[0]                 0x01                      num_signatures
[1]                 0x00                      padding
[2..24]             offsets (all indexes = 0xFFFF)
[24 .. 24+pk]       public key
[.. +sig]           signature
[.. +ctx]           context (may be empty)
[.. +msg]           message
```

The total length must fit in u16 (`DataTooLarge` otherwise). Example: ML-DSA-44, 32-byte message, empty context = 24 + 1312 + 2420 + 32 = **3788 bytes** of instruction data.

## 7. Verification semantics

`precompiles/src/mldsa.rs::verify(data, instruction_datas, _feature_set)` runs in two passes.

**Pass 1: parse and bounds-check everything (cheap).**

1. `data.len() < 2` → `InvalidInstructionDataSize`.
2. `num_signatures == 0 || > 8` → `InvalidInstructionDataSize`.
3. `data[1] != 0` → `InvalidInstructionDataSize`.
4. `data.len() < 2 + 22·n` → `InvalidInstructionDataSize`.
5. For each record:
   * unknown `parameter_set` → `InvalidDataOffsets`
   * `reserved != 0` → `InvalidDataOffsets`
   * `context_size > 255` → `InvalidDataOffsets`
   * each of signature, public key, message and context resolved with `get_data_slice`. An instruction index out of range, or `offset + size` past the end of that instruction's data, gives `InvalidDataOffsets`.

**Pass 2: verify (expensive).** For each request, in order:

* `EncodedVerifyingKey::try_from(pk)` then `VerifyingKey::decode`. Every byte string of the correct length is a valid ML-DSA public key (`pkDecode` cannot fail). The length was already fixed in pass 1, so the `InvalidPublicKey` branch is unreachable in practice.
* `Signature::decode` (`sigDecode`) rejects malformed hints or out-of-range `z` → `InvalidSignature`.
* `verify_with_context(message, context, &sig)` false → `InvalidSignature`.

All signatures must verify. The first failure aborts. Because pass 1 completes before pass 2 starts, a malformed record anywhere in the instruction is rejected before any lattice arithmetic runs (test `test_offsets_checked_before_verification`).

**What is signed.** Pure ML-DSA verifies over `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M`, which is exactly what `ML-DSA.Sign(sk, M, ctx)` produces. Signers that do not support contexts are compatible with `context_size = 0`.

**Where it runs.** Precompile instructions are verified during transaction execution (`InvokeContext::process_precompile` → `Bank::process_precompile`). A failing precompile makes the transaction fail with `InstructionError(index, Custom(code))` (§12). The transaction is still committed as failed and the fee is charged.

## 8. Parameter sets

| Set | Byte | NIST category | Public key | Signature | pk + sig |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | `44` | 2 | 1312 | 2420 | 3732 |
| ML-DSA-65 | `65` | 3 | 1952 | 3309 | 5261 |
| ML-DSA-87 | `87` | 5 | 2592 | 4627 | 7219 |

The sizes are constants in `x1-mldsa-program`. The test `test_sizes_match_crate` checks them against `ml-dsa`'s encoded types. All three sets are implemented. Only ML-DSA-44 fits in a transaction today (§10).

## 9. Context strings

### 9.1 Semantics

* 0..=255 bytes (`MAX_CONTEXT_LEN`). They are referenced like the message (offset, size, instruction index).
* The empty context is the default.
* Tests cover verification with empty, short and 255-byte contexts, and rejection when the context is changed or dropped.

### 9.2 Recommended use (PROPOSED convention)

The context is FIPS 204's domain-separation mechanism. A signature made for one context never verifies under another. Programs that consume ML-DSA signatures **should** require a fixed, program-specific context so that a signature produced for one application cannot be replayed in another, for example `b"x1-pq-vault:v1"`. Wallets should show the context to the user. See `WALLET_API.md`.

### 9.3 What offsets can and cannot reference

The precompile receives only `data` (its own instruction data) and `instruction_datas` (the data of every instruction in the same transaction). It has **no access** to account data, address lookup tables, or other transactions. Public keys, signatures, messages and contexts must therefore travel inside the transaction. This constraint drives the size analysis below and the syscall proposal in §17.

## 10. Cost model and transaction size

### 10.1 Cost model

Measured with `RUSTC_BOOTSTRAP=1 cargo bench -p agave-precompiles --bench …` (release, one core, 8-core dev box; bench file `precompiles/benches/mldsa_instructions.rs`):

| Verify (32-byte msg unless noted) | ns/iter | vs ed25519 | Current CU price |
|---|---:|---:|---:|
| ed25519 | 39,706 | 1.0x | 80 × 30 = 2,400 |
| secp256r1 | 87,417 | 2.2x | 160 × 30 = 4,800 |
| secp256k1 | 136,897 | 3.4x | 223 × 30 = 6,690 |
| ML-DSA-44 | 95,609 | 2.4x | 14,400 |
| ML-DSA-44, 256-byte msg | 95,740 | | 14,400 |
| ML-DSA-44, 32 KiB msg | 161,964 | | 14,400 |
| ML-DSA-65 | 148,757 | 3.7x | 14,400 |
| ML-DSA-87 | 236,751 | 6.0x | 14,400 |

```rust
// cost-model/src/block_cost_limits.rs
pub const MLDSA_VERIFY_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 480; // = 14,400
```

* **Pricing.** One flat price per signature, sized for the most expensive set (ed25519's 80 × ~6.0). This overprices ML-DSA-44 by about 2.5x, deliberately on the conservative side.
* **Counting.** `runtime-transaction` counts signatures from `data[0]` of every instruction whose program id is the ML-DSA id, the same way as for the other precompiles. The count is kept in a new field `num_mldsa_instruction_signatures` (on `PrecompileSignatureDetails` / `CachedTransactionMeta`), because `solana_message::TransactionSignatureDetails` is an external type with fixed counters. It is exposed through `TransactionMeta::num_mldsa_instruction_signatures()`.
* **Charging is gated.** `CostModel::get_signature_cost` adds `num_mldsa × MLDSA_VERIFY_COST` only while `enable_mldsa_precompile` is active (`CostModel::mldsa_signature_cost_enabled`). With the gate off an instruction to the ML-DSA id adds no signature cost, so the block cost of every transaction is identical to that computed by a validator without ML-DSA support. The test `test_cost_model_mldsa_signature_cost` checks that, with the gate on, three ML-DSA signatures plus one ed25519 signature are charged `SIGNATURE_COST + ED25519_VERIFY_STRICT_COST + 3 × 14,400`; `test_cost_model_mldsa_signature_cost_gate_off` checks that with the gate off the same transaction is charged only `SIGNATURE_COST + ED25519_VERIFY_STRICT_COST`. `test_cost_model_mldsa_gate_off_replay_cost` checks the replay path (`calculate_cost_for_executed_transaction`) with the gate off: 17 instructions each declaring 255 signatures cost exactly as much as the same instructions to an ordinary program id.
* **Metric.** `CostTracker` reports `mldsa_instruction_signature_count`.
* **Counting is raw; pricing is gated.** As for the other precompiles, counting reads the raw `data[0]` byte and does not check the record contents, and `runtime-transaction` counts regardless of the gate (it has no feature set). The cost model must therefore apply the gate itself: unlike ed25519/secp256k1/secp256r1, which are always enabled, this precompile has an off state, and charging block cost for it while the gate is off would make upgraded and non-upgraded validators disagree on block cost during the release window (step 2 of §15), which is consensus-relevant because replay checks block cost limits. Once the gate is active, an instruction that claims up to 255 signatures is charged block cost for 255 and then fails at execution, as for the other precompiles. The `mldsa_instruction_signature_count` metric still reports the raw count; it does not affect consensus.
* **Fees.** X1's fee is compute-unit based (`fee/src/lib.rs`: base fee = CU × `BASE_FEE_MULTIPLIER` (10), floor `MINIMUM_BASE_FEE` = 1,500 when `enforce_minimum_transaction_fee` is active). It does **not** look at precompile signature counts, for any precompile. The ML-DSA id is not in the fee builtins list, so like secp256r1 it is charged as a non-builtin instruction: its CU limit is the default per-instruction limit or what the transaction requests. In a v1 transaction that is `compute_unit_limit` in the config. See open issue 4 in §16.

### 10.2 Transaction size: what fits

Limits in this repo:

* Legacy and v0 transactions: `PACKET_DATA_SIZE` = **1232** bytes.
* v1 transactions (SIMD-0385, feature `enable_tx_v1` = `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv`): `solana_message::v1::MAX_TRANSACTION_SIZE` = **4096** bytes.
  * Bank: `verify_transaction_with_serialized_message` allows 4096 for v1 when the gate is active.
  * TPU and TPU-forward QUIC endpoints: `max_stream_data_bytes = 4096` (`validator/src/commands/run/execute.rs`).

**Legacy / v0: nothing fits.** A bare ML-DSA-44 signature alone (2420 bytes) exceeds 1232.

**v1: exactly one ML-DSA-44 public key and signature inline** (several offsets records may still reference them; see §16, item 4). Measured serialized sizes (`wincode::serialized_size` of a signed `VersionedTransaction::V1` with one Ed25519 fee payer, a 32-byte message, empty context, and a config setting `compute_unit_limit` and `loaded_accounts_data_size_limit`; v1 defaults both to 0, so a real transaction must set them):

| Case | Instructions | Size (bytes) | Fits 4096? |
|---|---|---:|---|
| A | ML-DSA-44 only (bank test `test_mldsa_precompile_transaction_size`) | **3970** | yes, 126 left |
| B | A + minimal consumer (program + 1 writable account + 8 data bytes); also in the bank test | **4047** | yes, 49 left |
| C | A + vault-style consumer (program + vault account + instructions sysvar + 8 data bytes) | **4080** | yes, 16 left |
| D | ML-DSA-44 referencing a 32-byte message stored in the vault instruction (vault account + instructions sysvar) | **4072** | yes, 24 left |
| E | A + separate ed25519 precompile instruction (own copy of the message) | **4150** | **no** |
| F | E + vault-style consumer | **4260** | **no** |
| G | C with a 14-byte context (`x1-pq-vault:v1`) | **4094** | yes, 2 left |
| H | A + vault-style consumer with a third account (e.g. a recipient), no context | **4113** | **no** |
| I | H with a 14-byte context | **4127** | **no** |

A and B are asserted by the bank test. C–I were measured for this document with a scratch binary built against `x1-mldsa-program` and the workspace's locked `solana-message 4.1.1` / `solana-transaction 4.1.1`. The same harness reproduces A = 3970 and B = 4047.

Consequences:

* **ML-DSA-65 (5261 bytes of pk + sig) and ML-DSA-87 (signature alone 4627) do not fit at all.**
* **Hybrid Ed25519 + ML-DSA must use the native transaction signature for the Ed25519 half**: the vault requires its Ed25519 owner to be an `is_signer` of the transaction. A second ed25519 *precompile* instruction does not fit next to a full ML-DSA-44 verification (E, F). The precompile test `test_hybrid_ed25519_and_mldsa_same_message` shows the two precompiles can share message bytes. That only becomes usable once transactions are larger.
* Moving the 32-byte message into the consumer's instruction saves its duplicate (D vs C).
* Splitting key and signature across instructions does not help: every byte still has to be in the same transaction.
* **v1 has no address lookup tables** (per the `solana-message` v1 module docs). Every extra account costs 32 bytes, plus one index byte per instruction reference. With a full ML-DSA-44 verification, the consuming instruction can therefore reference **at most the fee payer, the vault account and the instructions sysvar** (C, D, G). A vault transfer to a *third-party* recipient account does not fit (H, I). Practical flows today:
  * withdraw to the owner (the fee payer, already in the account list);
  * change policy;
  * rotate key (register the new key's 32-byte hash, not the 1,312-byte key).

  Paying a third party takes two transactions (vault → owner, then owner → recipient). The second leg is protected by Ed25519 only.

## 11. RPC and client changes needed

| Component | Today | Needed |
|---|---|---|
| TPU / TPU-forward (QUIC) | Accepts 4096-byte v1 streams. Sigverify drops v1 until `enable_tx_v1` is active. | Nothing. Clients can send v1 ML-DSA transactions straight to the leader's TPU (e.g. `tpu-client-next`). |
| JSON-RPC `sendTransaction` / `simulateTransaction` | `rpc/src/rpc.rs::decode_and_deserialize` rejects anything larger than `PACKET_DATA_SIZE` (1232), with golden encoded limits `MAX_BASE58_SIZE = 1683` and `MAX_BASE64_SIZE = 1644`. | **Follow-up (not in this PR):** allow up to `v1::MAX_TRANSACTION_SIZE` for v1 transactions, recompute the base58/base64 limits for 4096 bytes, and make sure the RPC's preflight/sanitize path accepts v1 end to end (not verified in this work). |
| RPC transaction forwarding | Forwards to the TPU. | Must forward v1 packets of up to 4096 bytes (to verify). |
| Transaction-status / explorer parsers | No parser for the new program id. | Optional: a parsed instruction view (`parameter_set`, offsets, key fingerprint). |
| Client SDKs | `x1-mldsa-program` (Rust) exists. | TypeScript builder: reference implementation in `WALLET_API.md` (PROPOSED package). v1 transaction building in JS SDKs: to be checked per SDK. |

## 12. Errors

`PrecompileError` (from `solana-precompile-error` 3.0.0) is converted with `InstructionError::from` (via `ToPrimitive`) into `InstructionError::Custom(n)`, where `n` is the variant's discriminant:

| `Custom(n)` | `PrecompileError` | Raised by the ML-DSA verifier when |
|---:|---|---|
| 0 | `InvalidPublicKey` | not reachable in practice (pk length fixed in pass 1) |
| 1 | `InvalidRecoveryId` | never (secp256k1 only) |
| 2 | `InvalidSignature` | malformed signature encoding, or verification failure |
| 3 | `InvalidDataOffsets` | unknown parameter set; reserved ≠ 0; context_size > 255; instruction index out of range; referenced bytes out of bounds |
| 4 | `InvalidInstructionDataSize` | data < 2 bytes; `num_signatures` 0 or > 8; padding ≠ 0; data shorter than the offsets table |

Observed in the bank test: a tampered signature fails with `TransactionError::InstructionError(0, InstructionError::Custom(2))`. With the gate off, the error is `ProgramAccountNotFound`.

The SDK builders have their own client-side errors (`MlDsaInstructionError`): `InvalidPublicKeyLength`, `InvalidSignatureLength`, `ContextTooLong`, `DataTooLarge`, `InvalidNumberOfSignatures`.

## 13. Security considerations

1. **The precompile only says "these bytes verify".** It does not say which key the consuming program trusts. A consuming program **must** introspect the instructions sysvar and check all of the following:
   * the ML-DSA instruction's program id is `MLDSASigVerify111…`;
   * `num_signatures` and the offsets record it relies on;
   * `parameter_set` is the one the vault expects;
   * the public key bytes the record points at equal the vault's stored key, or its hash;
   * the message bytes equal the exact payload the program expects, bound to program id, vault, action, amount/recipient and a nonce;
   * the context equals the program's fixed context.

   Checking the offsets' *instruction indexes* matters: the record can point at bytes in any instruction. This is the same class of pitfall as with ed25519 introspection. A reference checker is future work (§17).
2. **Replay.** ML-DSA signatures are not bound to a transaction. The signed message must include a vault nonce or sequence number, or a recent blockhash/slot, plus the vault address and the program id. The program has to enforce it.
3. **Signature malleability.** For a given key and message, several valid ML-DSA signatures can exist (hedged signing). Never use the signature bytes as a unique identifier or a replay key.
4. **Strictness.** `sigDecode` rejects non-canonical hints and out-of-range `z`. Public keys need no validation. Behaviour is pinned by `ml-dsa = "=0.1.2"` and checked against NIST ACVP vectors. Upgrading the crate is a consensus change that must be gated.
5. **Determinism.** The verifier has no randomness and no floating point, and is `no_std` with `forbid(unsafe_code)` upstream. Rejection of malformed input does not depend on the order in which validators verify (pass 1 checks everything first).
6. **Side channels.** Verification uses only public data. The only RustSec advisory for `ml-dsa` (RUSTSEC-2025-0144, a timing issue in *signing*) is fixed in the pinned version and does not apply to verification.
7. **DoS.** Up to 8 signatures per instruction, and block cost of 14,400 CU per claimed signature. Fee-side pricing is weak today (§16, item 4).
8. **Supply chain.** New crates (all RustCrypto, Apache-2.0/MIT): `ml-dsa 0.1.2`, `module-lattice 0.2.4`, `shake 0.1.0`, `sponge-cursor 0.1.0`, `keccak 0.2.2`, `signature 3.0.0`. Advisories were checked by hand against rustsec/advisory-db. `ci/do-audit.sh` was not run.
9. **The fee payer stays Ed25519.** In a post-CRQC world an attacker could drain *fee payer* balances, but not vault assets guarded by ML-DSA. Vault designs should let any fee payer or relayer submit transactions (see `WHITEPAPER.md`).

## 14. Testing

| Suite | Result on the branch |
|---|---|
| `cargo test -p x1-mldsa-program` | 7 passed: id, sizes vs crate, parameter-set round-trip, offsets byte layout, builder errors, builder layout |
| `cargo test -p agave-precompiles --features agave-unstable-api` | 38 passed (12 new ML-DSA tests) |
| `cargo test -p solana-runtime-transaction --features agave-unstable-api` | 31 passed (3 new) |
| `cargo test -p solana-cost-model --features agave-unstable-api` | 48 passed (1 new) |
| `cargo test -p agave-reserved-account-keys --features agave-unstable-api` | 3 passed (1 new) |
| `cargo test -p agave-feature-set --features agave-unstable-api` | 296 passed |
| `cargo test -p solana-runtime --lib mldsa` | 2 passed |
| `cargo test -p solana-runtime --lib test_bank_hash_consistency` | 4 passed |

The 12 ML-DSA precompile tests cover:

* NIST ACVP sigVer (14 vectors, 4 valid / 10 invalid) and keyGen (3 vectors) KATs;
* every parameter set × {empty, short, 255-byte} context, plus an empty message;
* wrong message, key or context, a dropped context, a tampered signature, and all-zero / all-0xFF signatures;
* a 44 signature reinterpreted as 65;
* header errors and offsets errors, with offsets checked before verification;
* multiple signatures across instructions;
* hybrid ed25519 + ML-DSA over the same bytes;
* a `Signer`-trait (randomized) signature;
* feature gate on/off.

In this sandbox, 15 snapshot-archive tests in the full runtime lib suite fail with ENOMEM (memlock limit). They fail identically on the base commit. Not run: workspace-wide suites, local-cluster, frozen-abi, `ci/do-audit.sh`.

Additional check for these docs: the TypeScript reference builder in `WALLET_API.md` was run against bytes produced by the Rust crate. It is byte-identical for `new_mldsa_instruction_with_signature` and `offsets_to_mldsa_instruction`. `@noble/post-quantum` 0.5.2 `ml_dsa44.keygen(seed)` and deterministic `sign(…, {context, extraEntropy:false})` also reproduce RustCrypto's `from_seed` public key and `sign_deterministic` signature exactly.

## 15. Rollout and activation plan

1. **Before merge:** replace the feature id with a keypair held by X1 feature-activation custody (§16, item 1), and run CI (nightly fmt, audit, frozen-abi).
2. **Release** the gated code in a validator release. Wait until a supermajority of stake runs it. During this window upgraded and non-upgraded validators must agree on everything, block cost included: with `enable_mldsa_precompile` off the new binary charges no ML-DSA signature cost (§10.1), so both compute the same cost for any transaction naming the ML-DSA id.
3. **Testnet:** activate `enable_tx_v1` (prerequisite, as no ML-DSA transaction fits otherwise), then `enable_mldsa_precompile`. Exercise with TPU-direct submission and a reference vault program.
4. **RPC follow-up:** ship the v1 RPC size increase (§11) so wallets can use ordinary RPC.
5. **Mainnet:** activate after testnet soak and an external review of the verifier integration.

The two gates are independent. `enable_mldsa_precompile` without `enable_tx_v1` is safe but useless, since no transaction can carry a signature.

## 16. Open issues

1. **Feature id ownership.** `7SRDB38V…ferb` comes from a locally generated keypair. Swap in a custody-held key before merge.
2. **RPC 1232-byte cap** on `sendTransaction`/`simulateTransaction` (§11).
3. **Only ML-DSA-44 fits**, with 2–126 bytes of headroom depending on the consumer (§10.2). A vault instruction can reference only the fee payer, the vault and the instructions sysvar. A third-party recipient does not fit (cases H, I).
4. **Fees do not price precompile verification.** X1's CU-based fee ignores precompile signature counts (ed25519 is even a zero-CU builtin). A transaction with a tiny CU limit pays the minimum fee for all of its ML-DSA verifications. The cap of 8 signatures is per instruction, not per transaction, and verifications are not limited to one per transaction by size: only one ML-DSA-44 public key and signature fit, but several offsets records (in one instruction, or across several ML-DSA instructions) may point at the same key, signature and message, and each is verified. Six records over one ML-DSA-44 key and signature fit within the 126-byte headroom of §10.2. Block cost is charged per declared signature, so block space is priced correctly; only the fee is not. Consider adding `num_mldsa × MLDSA_VERIFY_COST`-derived CU to `fee::get_transaction_cost`, behind a gate.
5. **Flat pricing.** It overprices ML-DSA-44 about 2.5x. See per-parameter pricing in §17.
6. Nightly `rustfmt` import ordering may differ (stable fmt was used).
7. No transaction-status/explorer parser for the program id.
8. Only a subset of ACVP vectors is vendored (14 sigVer + 3 keyGen of the full sets).
9. `ci/do-audit.sh` / `cargo deny` not run.

## 17. Future work

* **`sol_mldsa_verify` syscall with account-stored keys (PROPOSED, needs a SIMD).** A syscall callable from BPF programs could verify against a public key the program reads from an account, or a key whose hash is stored there. The transaction then carries only signature + message: ML-DSA-44 2420 bytes, leaving about 1.6 KB in a v1 transaction. Larger sets become reachable together with bigger transactions or buffer accounts. The precompile cannot do this (§9.3).
* **Per-parameter-set pricing.** Read each record's `parameter_set` during signature counting and price 44/65/87 separately, e.g. about 200/310/480 × 30 CU based on the measured ratios. Needs a new counter shape and a gate.
* **Hybrid PQ vault program (PROPOSED).** A reference on-chain program with:
  * a vault PDA holding the vault account's SOL and token accounts;
  * a policy of Ed25519-only (legacy), **Ed25519 AND ML-DSA** (default), or ML-DSA-only (emergency);
  * a nonce, domain-separated messages and a fixed context;
  * a reference instruction-sysvar checker (§13.1);
  * key rotation signed by the current ML-DSA key.
* **Larger v1 transactions** (protocol change: QUIC stream limits, sigverify/banking buffers, shred packing). The instruction format already handles 65/87 with u16 offsets.
* **Buffer-account staging** for keys or signatures that are too large, combined with the syscall.
* Explorer/RPC parsed instruction support; full ACVP vector set; external audit.
