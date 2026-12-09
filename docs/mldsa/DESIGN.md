# ML-DSA (FIPS 204) signature verification precompile: specification

| | |
|---|---|
| Status | Part of the combined ML-DSA release (PR #71, branch `feat/mldsa-v41-combined`; originally PR #62). **Feature-gated and inactive by default.** |
| Program id | `MLDSASigVerify11111111111111111111111111111` |
| Feature gates | `enable_mldsa_precompile` = `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP`; parameter set 87 also `enable_mldsa_87` = `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` |
| Algorithm | Pure ML-DSA (`ML-DSA.Verify`, FIPS 204 Algorithm 3), ML-DSA-44 / 65 / 87, context 0..=255 bytes |
| Verifier | `x1-mldsa-verify`: AWS-LC (`aws-lc-sys =0.47.0`, AWS-LC 5.12.0) on every architecture; RustCrypto `ml-dsa =0.1.2` only as the test oracle |
| SDK crate | `x1-mldsa-program` (`mldsa-program/`) |
| Code | `precompiles/src/mldsa.rs`, `mldsa-program/src/lib.rs`, `mldsa-verify/`, `fee/src/lib.rs`, `cost-model/src/cost_model.rs`, `runtime-transaction/src/signature_details.rs`, `reserved-account-keys/src/lib.rs`, `feature-set/src/lib.rs` |

This is the reference for the precompile alone. The system around it (syscall, native accounts,
fees, sizes, activation) is described in [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md); the rationale and
threat model in [`WHITEPAPER.md`](WHITEPAPER.md).

## 1. Scope

* A native precompile that verifies 1..=8 ML-DSA signatures per instruction, over any of the three FIPS 204
  parameter sets (87 only with `enable_mldsa_87`), with an optional context string, in v1 transactions only.
* Feature-gated registration, reserved-account handling, signature counting, fee and block cost.
* Not in scope: HashML-DSA, on-chain signing, reading keys from accounts (that is the `sol_mldsa_verify`
  syscall), replacing transaction signatures (that is native ML-DSA accounts).

## 2. Program id and registration

* Program id `MLDSASigVerify11111111111111111111111111111` is declared with `solana_pubkey::declare_id!` in `x1-mldsa-program`. It is a valid 32-byte base58 key in the same vanity style as `Ed25519SigVerify111…`.
* `precompiles/src/lib.rs` registers:

  ```rust
  Precompile::new(
      x1_mldsa_program::id(),
      Some(agave_feature_set::enable_mldsa_precompile::id()),
      mldsa::verify,
  )
  ```

* **Gate off.** `is_precompile` / `get_precompile` / `verify_if_precompile` treat the id as an ordinary non-existent program. No account exists, and an instruction to it fails with `ProgramAccountNotFound` whatever its data (bank test `test_mldsa_precompile_feature_gate`). It also carries no ML-DSA signature cost in the cost model, so block cost is unchanged.
* **Gate on.** `Bank::apply_feature_activations` already iterates feature-gated precompiles and calls `add_precompile`, which creates a native-loader-owned account. No bank code changed. `reserved-account-keys` lists the id as `ReservedAccount::new_pending(mldsa_id, enable_mldsa_precompile)`, so once the feature is active it can no longer be write-locked.

## 3. Feature gates

`enable_mldsa_precompile` registers the program (levels 44 and 65). Activation creates the precompile account
and therefore changes the bank hash; `test_bank_hash_consistency` pins the gate-on and gate-off hashes.
Parameter set 87 is accepted only while `enable_mldsa_87` is also active; before that a record with parameter
set 87 fails the whole instruction with `InvalidDataOffsets` in pass 1, before any verification. **This differs
from PR #62 alone, which accepted 87 under its precompile gate.** `enable_mldsa_precompile` and `enable_mldsa_87`
have new ids, so nothing activated under an id of the original PRs can carry this behavior (`rollout.md`).

**v1 only.** While `enable_mldsa_precompile` is active, a legacy or v0 transaction with an instruction to the
precompile is rejected before execution with `UnsupportedVersion` (not processed, no fee) on the banking, replay
and simulation paths. The precompile therefore never runs in a legacy / v0 transaction and needs no
builtin-default-costs entry. With the gate off the program id does not exist, as above.

## 4. Instruction layout

All multi-byte integers are **little-endian**. Serialization is explicit (`to_le_bytes`), with no `repr(C)` or unaligned reads.

### 4.1 Header

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `num_signatures` | `1..=8` (`MAX_SIGNATURES_PER_INSTRUCTION`) |
| 1 | 1 | padding | must be `0` |
| 2 | 22 × n | `MlDsaSignatureOffsets[n]` | see below |
| 2 + 22n | … | free-form data referenced by the offsets | |

Constants: `SIGNATURE_OFFSETS_START = 2`, `SIGNATURE_OFFSETS_SERIALIZED_SIZE = 22`, `DATA_START = 24` (first payload byte of a single-signature instruction).

### 4.2 `MlDsaSignatureOffsets` (22 bytes)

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

* Signature and public-key **lengths are implied by the parameter set** (table §6). Message and context lengths are explicit.
* `*_instruction_index` selects an instruction of the same transaction (0-based, any program). `CURRENT_INSTRUCTION_INDEX = u16::MAX` means the ML-DSA instruction itself, as in this repo's ed25519 precompile.
* The bytes can live in another instruction's data. A message can, for example, sit inside the consuming program's instruction so it is not duplicated.

### 4.3 Canonical single-signature layout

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

## 5. Verification semantics

`precompiles/src/mldsa.rs::verify(data, instruction_datas, _feature_set)` runs in two passes.

**Pass 1: parse and bounds-check everything (cheap).**

1. `data.len() < 2` → `InvalidInstructionDataSize`.
2. `num_signatures == 0 || > 8` → `InvalidInstructionDataSize`.
3. `data[1] != 0` → `InvalidInstructionDataSize`.
4. `data.len() < 2 + 22·n` → `InvalidInstructionDataSize`.
5. For each record:
   * unknown `parameter_set`, or `87` while `enable_mldsa_87` is inactive → `InvalidDataOffsets`
   * `reserved != 0` → `InvalidDataOffsets`
   * `context_size > 255` → `InvalidDataOffsets`
   * each of signature, public key, message and context resolved with `get_data_slice`. An instruction index out of range, or `offset + size` past the end of that instruction's data, gives `InvalidDataOffsets`.

**Pass 2: verify (expensive).** For each request, in order: a reserved context (§7.1) is `InvalidSignature`
without verifying; otherwise `x1_mldsa_verify::verify(level, pk, msg, ctx, sig)` (AWS-LC on every architecture;
the same crate serves the syscall and native accounts). Lengths were fixed in pass 1. A malformed signature
encoding (hints, out-of-range `z`) or a failed verification is `InvalidSignature`; an unexpected AWS-LC error
after start-up is also `InvalidSignature` and is logged. Every byte string of the right length is a valid public
key, so `InvalidPublicKey` is unreachable in practice.

All signatures must verify. The first failure aborts. Because pass 1 completes before pass 2 starts, a malformed record anywhere in the instruction is rejected before any lattice arithmetic runs (test `test_offsets_checked_before_verification`).

**What is signed.** Pure ML-DSA verifies over `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M`, which is exactly what `ML-DSA.Sign(sk, M, ctx)` produces. Signers that do not support contexts are compatible with `context_size = 0`.

**Where it runs.** Precompile instructions are verified during transaction execution (`InvokeContext::process_precompile` → `Bank::process_precompile`). A failing precompile makes the transaction fail with `InstructionError(index, Custom(code))` (§9). The transaction is still committed as failed and the fee is charged. Only v1 transactions get this far (§3).

## 6. Parameter sets

| Set | Byte | NIST category | Public key | Signature | pk + sig | canonical ix data (32-byte msg) | fits |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | `44` | 2 | 1312 | 2420 | 3732 | 3,788 | 4 KB v1 (3,970-byte tx) |
| ML-DSA-65 | `65` | 3 | 1952 | 3309 | 5261 | 5,317 | 8 KB v1 |
| ML-DSA-87 | `87` | 5 | 2592 | 4627 | 7219 | 7,275 | 8 KB v1 (7,457-byte tx) |

The sizes are constants in `x1-mldsa-program`; `test_sizes_match_crate` checks them against `ml-dsa`.

## 7. Context strings

### 7.1 Semantics

* 0..=255 bytes (`MAX_CONTEXT_LEN`). They are referenced like the message (offset, size, instruction index).
* The empty context is the default.
* **Reserved context.** `x1-mldsa-account-v1` (`x1_mldsa_program::RESERVED_CONTEXTS`), the signing context of
  native ML-DSA accounts, is refused with `InvalidSignature` even under a valid signature, so a native-account
  transaction signature can never be accepted as an application signature (test
  `test_reserved_context_refused`). `sol_mldsa_verify` refuses it too (`ReservedContext`).
* Tests cover verification with empty, short and 255-byte contexts, and rejection when the context is changed or dropped.

### 7.2 Recommended use

The context is FIPS 204's domain-separation mechanism. A signature made for one context never verifies under another. Programs that consume ML-DSA signatures **should** require a fixed, program-specific context so that a signature produced for one application cannot be replayed in another, for example `b"x1-myapp-transfer:v1"`. Wallets should show the context to the user. See `WALLET_API.md`.

### 7.3 What offsets can and cannot reference

The precompile receives only `data` (its own instruction data) and `instruction_datas` (the data of every instruction in the same transaction). It has **no access** to account data, address lookup tables, or other transactions. Public keys, signatures, messages and contexts must therefore travel inside the transaction. That is why the `sol_mldsa_verify` syscall exists: it verifies against a key the program reads from an account, so the transaction carries only the signature and message (`TECH-DESIGN-GUIDE.md` §4.3).

## 8. Fee and block cost

Each declared signature costs `MLDSA_VERIFY_COMPUTE_UNITS` = 14,400 CU, or `MLDSA_87_VERIFY_COMPUTE_UNITS` =
38,400 CU for a parameter-set-87 record once `enable_mldsa_87` is active; an instruction declaring 0 signatures is
charged as 1, and one declaring more than 8 as 8 (the precompile rejects both). The fee charges it at 10 lamports per CU when the precompile is active and the fee model or the v1
fee rules (`enable_x1_tx_v1_fees`) apply; block cost charges it whenever the precompile is active (`cost_model.rs`). The precompile
itself consumes 0 compute units. An ML-DSA-44 verify of a 32-byte message costs 144,000 lamports; ML-DSA-87
costs 417,530 including the 8 KB size surcharge. Details: `TECH-DESIGN-GUIDE.md` §7.

## 9. Errors

`PrecompileError` (from `solana-precompile-error` 3.0.0) is converted with `InstructionError::from` (via `ToPrimitive`) into `InstructionError::Custom(n)`, where `n` is the variant's discriminant:

| `Custom(n)` | `PrecompileError` | Raised by the ML-DSA verifier when |
|---:|---|---|
| 0 | `InvalidPublicKey` | not reachable in practice (pk length fixed in pass 1) |
| 1 | `InvalidRecoveryId` | never (secp256k1 only) |
| 2 | `InvalidSignature` | malformed signature encoding, verification failure, or a reserved context (§7.1) |
| 3 | `InvalidDataOffsets` | unknown parameter set; parameter set 87 while `enable_mldsa_87` is inactive; reserved ≠ 0; context_size > 255; instruction index out of range; referenced bytes out of bounds |
| 4 | `InvalidInstructionDataSize` | data < 2 bytes; `num_signatures` 0 or > 8; padding ≠ 0; data shorter than the offsets table |

Observed in the bank test: a tampered signature fails with `TransactionError::InstructionError(0, InstructionError::Custom(2))`. With the gate off, the error is `ProgramAccountNotFound`. With the gate on, a legacy or v0 transaction that invokes the precompile fails with `TransactionError::UnsupportedVersion` before execution (§3).

The SDK builders have their own client-side errors (`MlDsaInstructionError`): `InvalidPublicKeyLength`, `InvalidSignatureLength`, `ContextTooLong`, `DataTooLarge`, `InvalidNumberOfSignatures`.

## 10. Security considerations

1. **The precompile only says "these bytes verify".** It does not say which key the consuming program trusts. A consuming program **must** introspect the instructions sysvar and check all of the following:
   * the ML-DSA instruction's program id is `MLDSASigVerify111…`;
   * `num_signatures` and the offsets record it relies on;
   * `parameter_set` is the one the program expects;
   * the public key bytes the record points at equal the program's stored key, or its hash;
   * the message bytes equal the exact payload the program expects, bound to program id, account, action, amount/recipient and a nonce;
   * the context equals the program's fixed context.

   Checking the offsets' *instruction indexes* matters: the record can point at bytes in any instruction. This is the same class of pitfall as with ed25519 introspection.
2. **Replay.** ML-DSA signatures are not bound to a transaction. The signed message must include a nonce or sequence number kept by the program, or a recent blockhash/slot, plus the account address and the program id. The program has to enforce it.
3. **Signature malleability.** For a given key and message, several valid ML-DSA signatures can exist (hedged signing). Never use the signature bytes as a unique identifier or a replay key.
4. **Strictness.** Malformed hints and out-of-range `z` are rejected. Public keys need no validation. Behaviour is pinned by `aws-lc-sys =0.47.0` (AWS-LC 5.12.0, version-checked and self-tested at start-up by `x1_mldsa_verify::init`, which aborts start-up on a mismatch), the only verify backend on every architecture. A differential test against RustCrypto `ml-dsa =0.1.2` and NIST ACVP and Wycheproof vectors, with the portable AWS-LC code path forced on x86_64, runs in CI (`ci/test-mldsa-differential.sh`, `mldsa-verify/tests`). Changing the AWS-LC version is a consensus change that must be gated. An unexpected AWS-LC error after start-up rejects the signature and is logged; it never aborts the validator.
5. **Determinism.** The verifier has no randomness and no floating point. Rejection of malformed input does not depend on the order in which validators verify (pass 1 checks everything first).
6. **Side channels.** Verification uses only public data. The RustSec advisory RUSTSEC-2025-0144 for `ml-dsa` concerns *signing* timing; `ml-dsa` is not on the verify path.
7. **DoS.** Up to 8 signatures per instruction. Each declared signature costs 14,400 CU (38,400 for parameter set 87 with `enable_mldsa_87`) in the fee and in block cost; a 0-signature instruction is charged as 1, and at most 8 are counted per instruction.
8. **Supply chain.** The verify path links `aws-lc-sys 0.47.0` (vendored C source; `.cargo/config.toml` forbids linking a system AWS-LC). RustCrypto crates (`ml-dsa 0.1.2`, `module-lattice`, `shake`, `sponge-cursor`, `keccak`, `signature`; Apache-2.0/MIT) are used for signing in the SDKs and tests and as the differential test oracle, not by the precompile.
9. **The fee payer stays Ed25519** in precompile-only designs. A post-CRQC attacker could drain fee-payer balances, but not assets guarded by ML-DSA. Native ML-DSA accounts remove the Ed25519 fee payer entirely.

## 11. Testing

Unit tests in `agave-precompiles` (NIST ACVP sigVer/keyGen KATs; every parameter set × empty / short / 255-byte
context; wrong message, key or context; tampered, all-zero and all-0xFF signatures; header and offset errors,
offsets checked before verification; multiple signatures across instructions; hybrid Ed25519 + ML-DSA; feature
gate on/off; `test_mldsa_87_feature_gate`; reserved context), `x1-mldsa-program`, `x1-mldsa-verify`
(differential AWS-LC vs RustCrypto, ACVP, Wycheproof; in CI via `ci/test-mldsa-differential.sh`), bank tests
(including legacy / v0 rejection and precompile on with the fee model off), and the localnet e2e (`mldsa-tests/`,
precompile rows at both levels, including bad signature, wrong message, zero signatures, CPI introspection, and a
run with the precompile on and the fee model off in which legacy / v0 precompile transactions are rejected). Results:
`TECH-DESIGN-GUIDE.md` §14.
