# X1 ML-DSA technical design guide

*For engineers working on, reviewing, integrating with or operating X1's ML-DSA (FIPS 204) support.
PR x1-labs/tachyon#71, branch `feat/mldsa-v41-combined` → `v4.1`. The rationale and threat model are in
[`WHITEPAPER.md`](WHITEPAPER.md); this guide is the reference for how it works. Code references are
`path:line` at the branch head and may drift by a few lines.*

Contents: 1 Architecture · 2 Crate map · 3 Feature gates · 4 Transaction formats · 5 Addresses ·
6 Signing payloads · 7 Fees and costs · 8 Verification paths · 9 RPC · 10 QUIC/TPU · 11 Holding funds and
verifying ML-DSA in programs · 12 CLI and JS SDK · 13 Test suite · 14 Test results · 15 Identifying ML-DSA
transactions on chain · 16 Upgrade and activation · 17 Known limits · 18 Related documents

---

## 1. Architecture

```
            wallet / CLI / JS SDK (mldsa-cli, x1-mldsa-sdk)
                         | v1 transaction (<= 4,096 B, <= 8,192 B with enable_tx_v1_8k)
          +--------------+---------------+
          | RPC sendTransaction /        |  TPU QUIC (streams up to 8,192 B,
          | simulateTransaction          |  per-connection large-tx limiter)
          | size caps, gate checks,      |
          | sanitize, preflight sigverify+--+
          +--------------+---------------+  |
                         v                  v
                 core sigverify stage (perf::sigverify)
                 Ed25519 + native ML-DSA signers --------------+
                         v                                     |
                 banking stage -> Bank                         |   x1-mldsa-verify
                 check_transactions (gates, ML-DSA filter,     +-> (AWS-LC, every
                   v1-only precompile, status cache)           |    architecture)
                 fee (solana-fee), cost (cost-model)           |
                 execution:                                    |
                   precompiles: MLDSASigVerify1111 ------------+
                                MLDSAAccountAuth111 (structure only)
                   programs:    sol_mldsa_verify syscall ------+
                                (verify-example)
                 replay: entry::UnverifiedSignatures::verify --+
                         Bank::verify_transaction -------------+
```

Every validator-side ML-DSA verification goes through `x1_mldsa_verify::verify(level, pk, msg, ctx, sig)`.
SBF programs cannot link it: they check an ML-DSA signature either through the precompile (instruction
introspection of a `MLDSASigVerify1111…` instruction in the same transaction) or by calling `sol_mldsa_verify`.

## 2. Crate map

| crate (path) | role |
|---|---|
| `x1-mldsa-verify` (`mldsa-verify/`) | the verifier: AWS-LC (`aws-lc-sys =0.47.0`, AWS-LC 5.12.0, vendored, version-checked and self-tested at start-up) is the only consensus backend, on every architecture. RustCrypto `ml-dsa =0.1.2` is a dev/test dependency only: test signing and the differential oracle (`tests/differential.rs`: random, tampered, ACVP, Wycheproof; run in CI by `ci/test-mldsa-differential.sh` with the portable AWS-LC code path forced on x86_64) |
| `x1-mldsa-program` (`mldsa-program/`) | precompile id and instruction layout (`MlDsaSignatureOffsets`), builders, the one place for prices (`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`, `verify_compute_units`), `MAX_SIGNATURES_PER_INSTRUCTION` (8), `RESERVED_CONTEXTS`, the syscall ABI (`syscall.rs`: params, cost, return codes, registered-key layout) |
| `mldsa-program/verify-example` (stand-alone) | example SBF program using `sol_mldsa_verify` with a registered key (Register / Verify / Consume); `.so` builds for SBPF v0 and v3 are checked in |
| `agave-precompiles` (`precompiles/`) | `mldsa.rs` (precompile verify: parse all records, then verify; reserved context refused), `mldsa_account.rs` (auth precompile: structure only) |
| `solana-syscalls` (`syscalls/`) | `sol_mldsa_verify` (`syscalls/src/lib.rs:983`), registered under `enable_mldsa_verify_syscall` |
| `x1-mldsa-account` (`mldsa-account/`) | native accounts: address derivation, signature-slot layout, auth-data parser, signing payload, signature checks used by every path, `AuthSignatureCount` pricing, builder (feature `builder`; `MlDsaAccountKeypair::from_seed_87` / `from_seed_44`, level always explicit, `DEFAULT_PARAMETER_SET` = 87; `resign_hedged` test helper under `dev-context-only-utils`), examples `mldsa_account_smoke`, `mldsa_e2e_full` |
| `agave-feature-set`, `solana-svm-feature-set` | the eight gates, `max_transaction_size(is_v1, enable_tx_v1_8k)` |
| `solana-fee` (`fee/`) | v1 fee rules, ML-DSA per-signature pricing, v1 size surcharge |
| `solana-cost-model` (`cost-model/`) | block cost per ML-DSA signature, `MAX_BLOCK_TX_BYTES` |
| `solana-runtime-transaction` | signature counters (`num_mldsa_*_signatures`, `num_mldsa_87_*`; at most 8 per precompile instruction) |
| `solana-perf`, `solana-core` (sigverify stage), `solana-entry`, `solana-ledger` | TPU and replay signature verification, v1 size per gate |
| `solana-runtime` (`bank.rs`, `bank/check_transactions.rs`) | `verify_transaction`, gate filters, v1-only precompile, signing-payload status-cache key, fee for message, block byte limit |
| `solana-rpc`, `solana-rpc-client` | v1 size caps, gate errors, sanitize then preflight, wincode serialization |
| `solana-streamer`, `agave-validator`, `solana-test-validator` | QUIC stream sizes, large-transaction limiter, CLI flag, test-validator TPU config |
| `agave-transaction-view`, `agave-scheduling-utils`, `agave-reserved-account-keys` | v1 parsing, scheduling, reserved ids for the two new program ids |
| `x1-mldsa-cli` (`tools/mldsa-cli/`) | `mldsa-cli` command-line client (keys, addresses, sign/verify, precompile, hybrid, native accounts) |
| `x1-mldsa-sdk` (`tools/mldsa-js/`) | JavaScript SDK + `x1-mldsa` CLI, byte-identical to the Rust CLI |
| `mldsa-tests/` (stand-alone) | the test suite: runner scripts, `localnet-tool`, capture/analysis (§13) |

## 3. Feature gates

All in `feature-set/src/lib.rs` (`enable_tx_v1` and the X1 gates declared after it). All are inactive by default; `tachyon-test-validator`
activates all of them unless `--deactivate-feature` is given. Every gate except `enable_tx_v1` has a new id in
this release ([`rollout.md`](rollout.md) lists the replaced ids), so nothing activated under an earlier id can
take on the current behaviour.

| gate | public key | enables | requires |
|---|---|---|---|
| `enable_tx_v1` (v4.1 base) | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` | v1 transactions ≤ 4,096 B, accepted only together with `enable_x1_tx_v1_fees` (`FeatureSnapshot::accepts_tx_v1`); `MAX_BLOCK_TX_BYTES` 16 MiB on the wire size of the v1 transactions in a block | `enable_x1_tx_v1_fees` (v1 needs both) |
| `enable_x1_tx_v1_fees` | `8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ` | the v1 fee rules (§7) for every v1 message | – |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | ML-DSA per-signature price and the 1,500-lamport minimum also for legacy / v0 messages; the v1 fee rules | – |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | `MLDSASigVerify1111…` (levels 44, 65) in v1 transactions only (legacy / v0 with an instruction to it → `UnsupportedVersion`, no fee); ML-DSA block cost; per-signature fee (at most 8 counted per instruction); the v1 fee rules; reserved context refused | `enable_tx_v1` (to fit) |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | `sol_mldsa_verify` (levels 44, 65); reserved context refused (`ReservedContext`, 6) | – |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA-44 signers, `MLDSAAccountAuth111…`, their fee and block cost; signing-payload status-cache key | `enable_tx_v1` |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 ≤ 8,192 B, 10 lamports/byte above 4,096 (the block byte budget also applies) | `enable_tx_v1` |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | level 87 in the precompile, the syscall and native accounts (tag 3), priced at 38,400 CU per signature | `enable_tx_v1_8k` for every ML-DSA-87 transaction that carries a signature (4,627 bytes): native, precompile, syscall verify |
| `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | ML-DSA validator identity bindings in gossip (`MlDsaIdentityBindingChunk`, [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md)); gossip only, no bank-hash effect | – |
| `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | vote-program instruction: ML-DSA identity key commitment in the last 128 bytes of the vote account, set / rotated with the Ed25519 signatures of the node identity and the vote account's withdrawer and an ML-DSA precompile signature ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) §5) | `enable_mldsa_precompile`, `enable_tx_v1_8k` |
| `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | leaders append a trailing ML-DSA slot-signature FEC set; replay marks dead the slots of anchored leaders without a valid one (TowerBFT blocks, §6) | after `enable_mldsa_identity_anchor` |

**Gate-off behaviour that matters.** With `enable_mldsa_87` inactive, a precompile record with
parameter set 87 fails the instruction with `InvalidDataOffsets`, and `sol_mldsa_verify` with level 87 returns
`InvalidParameterSet` (1) after charging base + variable cost and before any length check. PRs #62 / #66 on their
own accepted level 87 under their own gates; the combined release rejects it until `enable_mldsa_87`. Native
tag-3 signers were already rejected and stay rejected (`SignatureFailure`, no fee). With `enable_mldsa_precompile`
active, a legacy or v0 transaction with an instruction to `MLDSASigVerify1111…` is rejected (`UnsupportedVersion`,
not processed, no fee) on the banking, replay and simulation paths; before the gate the id is an ordinary account
without a program, as on v4.1.

**Programs that call `sol_mldsa_verify` cannot be loaded before `enable_mldsa_verify_syscall`.** The syscall is
not registered while the gate is off, so the ELF loader rejects such programs (`Unresolved symbol
(sol_mldsa_verify)`): they cannot be deployed, and a test validator given them at genesis refuses to start
(checked by the `all-off` e2e run).

Activation order and the release rule: §16.

## 4. Transaction formats and byte layouts

### 4.1 v1 transactions (SIMD-0385)

```
0x81 (V1_PREFIX) | message | signatures (64 B each, after the message)
message = header (3) | config mask (4) | lifetime (32) | num_instructions (1) | num_addresses (1)
        | addresses (32 each) | config values (priority fee u64, CU limit u32, loaded-data limit u32, heap u32; present per mask)
        | instructions (program index u8, num accounts u8, data len u16, accounts, data)
```

No address lookup tables. `TransactionConfig.compute_unit_limit` and `loaded_accounts_data_size_limit`
default to **0** when unset, so every v1 client must set them. Compute-budget instructions inside a v1
message are ignored (execution and, under the v1 fee rules, fee). Size limit: `max_transaction_size(is_v1,
enable_tx_v1_8k)` = 1,232 (legacy/v0), 4,096 (v1), 8,192 (v1 + `enable_tx_v1_8k`). v1 payloads must deserialize
exactly (no trailing bytes). Clients serialize v1 with `wincode` (the message precedes the signatures;
`rpc-client` overrides `serialize_to_wire` for `VersionedTransaction`, `rpc-client/src/rpc_client.rs:119`).

### 4.2 Precompile instruction (`MLDSASigVerify11111111111111111111111111111`)

```
0   1   num_signatures (1..=8, MAX_SIGNATURES_PER_INSTRUCTION)
1   1   padding = 0
2   22 × n   MlDsaSignatureOffsets records:
        0  u8   parameter_set (44 | 65 | 87)
        1  u8   reserved = 0
        2  u16  signature_offset       4  u16 signature_instruction_index
        6  u16  public_key_offset      8  u16 public_key_instruction_index
        10 u16  message_data_offset    12 u16 message_data_size     14 u16 message_instruction_index
        16 u16  context_offset         18 u16 context_size (<= 255) 20 u16 context_instruction_index
24.. data (canonical single-signature layout: public key | signature | message | context)
```

All little-endian; `u16::MAX` as an instruction index means "this instruction". All records are parsed
(and level 87 gate-checked) before any signature is verified. Errors: `InvalidInstructionDataSize` (header,
count, short data), `InvalidDataOffsets` (unknown or gated parameter set, reserved ≠ 0, context > 255, slice
out of range), `InvalidSignature` (also for a reserved context, `x1-mldsa-account-v1`, see §6) /
`InvalidPublicKey`. The precompile uses no compute units; its price is in the fee and block cost. It runs only
in v1 transactions (§3). Canonical sizes: 3,788 B of data for ML-DSA-44 with a 32-byte message, 7,275 B for
ML-DSA-87.

### 4.3 `sol_mldsa_verify` syscall

```
fn sol_mldsa_verify(params: *const SolMlDsaVerifyParams) -> u64    // 72-byte #[repr(C)], 8-byte aligned
  0 signature_addr  8 signature_len  16 pubkey_addr  24 pubkey_len  32 message_addr  40 message_len
  48 context_addr   56 context_len   64 parameter_set                (all u64 LE)
returns 0 = ok | 1 InvalidParameterSet (also level 87 while gated) | 2 InvalidSignatureLength
        | 3 InvalidPublicKeyLength | 4 ContextTooLong | 5 InvalidSignature | 6 ReservedContext
        (bad pointers abort the program)
cost: 14,400 + (message_len + context_len) / 2 CU before any check; + 24,000 for level 87 after the length check
```

Order of checks (`syscalls/src/lib.rs`): base cost; read the params; variable cost; level 87 while
`enable_mldsa_87` is inactive → `InvalidParameterSet`, before any length is looked at; length checks; the
ML-DSA-87 extra cost; translate the buffers; a reserved context (`x1-mldsa-account-v1`) → `ReservedContext`;
verify.

Declare it with `solana_define_syscall::define_syscall!` (static syscalls on SBPF v3; a plain `extern "C"`
does not resolve there). **Registered public-key account** (`x1_mldsa_program::syscall`): an 8-byte header
`version = 1 | parameter_set | flags u16 = 0 | reserved u32 = 0` followed by exactly the public key
(1,320 / 1,960 / 2,600 bytes); trailing bytes are rejected by `parse_registered_public_key`.

verify-example (`mldsa-program/verify-example/src/lib.rs`): `0x00 Register [0, parameter_set, pk]` (key
account writable + signer + owned, exactly 8 + pk bytes, not yet registered; level 87 probes the syscall and
fails `Custom(1)` while gated), `0x01 Verify [1, sig, msg]` (empty context, `Custom(code)` on failure),
`0x02 Consume [2, payload]`.

### 4.4 Native ML-DSA signer

Signature slot of the ML-DSA signer (64 bytes, where an Ed25519 signature would be):

```
0   56  sha256(sig) || sha256(0x01 || sig)[..24]      commitment to the ML-DSA signature
56  1   scheme: 1 = ML-DSA-44, 3 = ML-DSA-87 (2 reserved for ML-DSA-65; 0 = Ed25519, never in a marker)
57  7   "x1mldsa" (78 31 6d 6c 64 73 61)
```

The last magic byte forces the Ed25519 scalar `S` ≥ L, so a marker slot is never a canonical Ed25519
signature. The commitment comes first because the status cache indexes a 20-byte window at a random offset.

Auth instruction to `MLDSAAccountAuth111111111111111111111111111` (no accounts):

```
0  1  num_entries = 1 (MAX_AUTH_ENTRIES)
1  1  version = 1
2  .. entry: signer_index u8 | scheme u8 | public key | signature
         ML-DSA-44: 2 + 1,312 + 2,420 = 3,734 B   ML-DSA-87: 2 + 2,592 + 4,627 = 7,221 B
```

Exactly one ML-DSA signer per transaction (`MAX_AUTH_ENTRIES = 1`); Ed25519 co-signers are allowed (they sign
the full message, including the ML-DSA signature). An ML-DSA-87 native transfer is 7,487 bytes (needs
`enable_tx_v1_8k` and `enable_mldsa_87`); ML-DSA-44 is 4,000.

**Re-signing cannot execute a payment twice.** ML-DSA signing may be randomized, and the native ML-DSA
signature sits inside the v1 message, so a re-signed copy of the same payload has a different message hash
and transaction id. With `enable_mldsa_accounts` active the bank therefore also records a processed native
ML-DSA transaction under `sha256("x1-mldsa-signing-payload-v1" ‖ signing_payload)` in the status cache
(`Bank::update_transaction_statuses`, looked up in `check_transactions.rs` `get_processed_slot`); a re-signed
copy of a processed transaction is rejected `AlreadyProcessed`. Within one batch the same key is checked next to
the message hash (`Bank::try_lock_accounts_with_results`): the second copy is `AlreadyProcessed`, so banking
never executes both copies of a pair that replay (one transaction at a time, unified scheduler) would reject.
The gate is read once per batch. The Rust and JS SDKs sign deterministically.
Wallet rule: **to retry, resend the same signed bytes; never re-sign.**

## 5. Addresses

| object | derivation |
|---|---|
| native account (v2) | first `sha256("x1-mldsa-account-v2" ‖ level ‖ pk ‖ [bump])`, bump 255→0, that is **not** a valid Ed25519 point (`level` = 44 or 87) |
| registered key account | any account owned by the consuming program (verify-example: created by the client, registered by `Register`) |

Domains do not overlap: native addresses hash a 19-byte ASCII domain and are forced off-curve; PDAs hash
`seeds ‖ program_id ‖ "ProgramDerivedAddress"` and are off-curve by definition; levels are separated by
the level byte. Vectors: `mldsa-account/tests/native-address-v2-vectors.json` (shared with
`tools/mldsa-cli/testdata/` and `mldsa-js`), e.g. seed `a75a61c0…cb09317`:

| level | address | bump |
|---|---|---|
| 87 | `4vwb4eG8cWiJvdZKrksrgyahG7GAp8rQbd39M4q5teea` | 254 |
| 44 | `hyJqcmdLoMy1j1cmCHtaaeyRGbQfanLz1wWRdpsTjAm` | 254 |

## 6. Signing payloads and context strings

All ML-DSA here is **pure ML-DSA** (FIPS 204 Algorithm 3): `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ msg`. HashML-DSA and
external-mu are not exposed.

| use | message | context |
|---|---|---|
| native account signer (87 and 44) | serialized v1 message (`VersionedMessage::serialize()`, with the `0x81` prefix) with every auth-entry signature byte zeroed | `"x1-mldsa-account-v1"` (reserved) |
| precompile / syscall | whatever the program defines; the instruction carries the context (≤ 255 B) | caller-chosen, not a reserved context |

The level is bound to a native signature three ways: the scheme byte and full public key are in the signed
bytes, the address hashes the level, and key/signature sizes differ per level.

**Reserved context.** `x1-mldsa-account-v1` (`x1_mldsa_program::RESERVED_CONTEXTS`) is refused by the
precompile (`InvalidSignature`) and by `sol_mldsa_verify` (`ReservedContext`, 6), so a native-account signature
can never be accepted as an application signature. The Rust SDK's `MlDsaAccountKeypair::sign` signs only v1
signing payloads; `mldsa-cli` and the JS SDK refuse reserved contexts for generic signing
(`RESERVED_SIGNING_CONTEXTS`, `isReservedSigningContext`), and a wallet's generic `signMldsa` must refuse them
too.

## 7. Fees and costs

Constants live in **`x1-mldsa-program`** (`mldsa-program/src/lib.rs:152,168`) and are re-exported by
`solana-fee` (`fee/src/lib.rs:237`), `solana-cost-model` (`block_cost_limits.rs:27-34`), `x1-mldsa-account`
(`MLDSA_SIGNER_VERIFY_COMPUTE_UNITS`) and the syscall (`syscall.rs:97-102`).

| quantity | value | where |
|---|---|---|
| lamports per CU | 10 (`BASE_FEE_MULTIPLIER`) | `fee/src/lib.rs:34` |
| minimum fee | 1,500 (`MINIMUM_BASE_FEE`) | `fee/src/lib.rs:44` |
| ML-DSA-44/65 verify | 14,400 CU (`MLDSA_VERIFY_COMPUTE_UNITS`, = 30 × 480) | precompile per declared signature (0 declared counts as 1, more than 8 as 8), native signer, block cost, syscall base |
| ML-DSA-87 verify (`enable_mldsa_87`) | 38,400 CU = 14,400 × 8/3 (`MLDSA_87_VERIFY_COMPUTE_UNITS`); +24,000 extra | precompile record, native signer, block cost, syscall |
| syscall variable cost | ⌊(message + context) / 2⌋ CU | `syscall.rs:115` |
| v1 size surcharge (`enable_tx_v1_8k`) | 10 lamports × (billable size − 4,096); max 40,960 | `fee/src/lib.rs:166,205` |
| billable size | wire size minus `TransactionConfig` values (≤ 20 B) | `v1_billable_transaction_size`, `fee/src/lib.rs:179` |
| block byte budget (`enable_tx_v1`, also with `enable_tx_v1_8k`) | `MAX_BLOCK_TX_BYTES` = 16 MiB of v1 wire bytes (legacy / v0 count 0) | `block_cost_limits.rs:81`, `cost_tracker.rs` |

**v1 fee rules** (`FeeFeatures::v1_fee_rules = enable_x1_tx_v1_fees || enable_mldsa_fee_model ||
enable_mldsa_precompile`; `enable_tx_v1` does not select them): the configured CU limit prices non-builtin
instructions (unset = 0); compute-budget instructions in v1 are ignored; the 1,500-lamport floor applies.
v1 transactions are accepted only while `enable_x1_tx_v1_fees` and `enable_tx_v1` are both active
(`FeatureSnapshot::accepts_tx_v1`), so these rules always price them (§16). ML-DSA precompile signatures are priced
when the precompile is active; the precompile runs only in v1 messages, so legacy / v0 never pay for it (and
`solana-builtins-default-costs` needs no entry for it). Fee and cost models count at most 8 signatures per
precompile instruction (the precompile rejects more). Native signers are priced as a builtin at 14,400 /
38,400 CU when `enable_mldsa_accounts` is active. The precompile and native signer prices are additive.
Block cost counts ML-DSA signatures only while the matching gate is active, so validators with the gate off
compute exactly the block cost of a validator without ML-DSA support. The block byte budget counts only v1
transactions, which cannot exist before `enable_tx_v1`, so replay of blocks that were valid before is unaffected.

Worked fees (localnet, all gates on; equal to `getFeeForMessage` and the simulation fee):

| transaction | bytes | fee | formula |
|---|---:|---:|---|
| native ML-DSA-87 transfer | 7,487 | 419,330 | (150 + 38,400) × 10 + (7,487 − 8 − 4,096) × 10 |
| native ML-DSA-44 transfer | 4,000 | 145,500 | (150 + 14,400) × 10 |
| precompile ML-DSA-87, 32-byte message | 7,457 | 417,530 | 38,400 × 10 + 3,353 × 10 |
| precompile ML-DSA-44, 32-byte message | 3,970 | 144,000 | 14,400 × 10 |
| syscall verify -87 (CU limit 100,000) | 4,875 | 1,007,710 | 100,000 × 10 + 771 × 10 (uses ~38,974 CU) |
| syscall verify -44 (CU limit 40,000) | 2,668 | 400,000 | 40,000 × 10 (uses ~14,970 CU) |
| create + Register -87 (CU limit 100,000) | 2,963 | 1,001,500 | (100,000 + 150) × 10 (probe ~39,244 CU) |
| create + Register -44 (CU limit 20,000) | 1,683 | 201,500 | (20,000 + 150) × 10 |

## 8. Verification paths

| path | where | gate off |
|---|---|---|
| TPU sigverify | `perf/src/sigverify.rs:97` (`x1_mldsa_account::verify_transaction_signatures`), features from the working bank (`core/src/sigverify.rs:286`); v1 size per `SigverifyFeatures::max_v1_transaction_size` | v1 dropped without `enable_tx_v1`; ML-DSA slots fail |
| replay / entry | `entry/src/entry.rs:223-250` (ML-DSA transactions split from the batched Ed25519 ones), from `ledger/src/blockstore_processor.rs` | fails |
| `Bank::verify_transaction` | `runtime/src/bank.rs:5087` | `SignatureFailure` (all verification modes); v1 without `enable_tx_v1` → `UnsupportedVersion` |
| `check_transactions` | `runtime/src/bank/check_transactions.rs` (every execution path): ML-DSA signer filter; `filter_legacy_mldsa_precompile_transactions` (legacy / v0 with a precompile instruction → `UnsupportedVersion` while `enable_mldsa_precompile` is active); status cache incl. the signing-payload key (`get_processed_slot`) | an ML-DSA signer → `SignatureFailure`, no fee; gate on: an auth instruction without a marker slot is rejected too |
| RPC preflight | `rpc/src/rpc.rs:4571` (`verify_transaction_signatures` over `message.serialize()`, after sanitizing) | gate errors are returned even with `skipPreflight` (§9) |
| auth precompile | `precompiles/src/mldsa_account.rs` (structure only, 0 CU; level 87 rejected while gated) | program id does not exist |

The verifier runs all structural and hash checks for every slot first, then Ed25519, then ML-DSA (the
expensive step). AWS-LC is the only verify backend, on every architecture. The process aborts at start-up
(`x1_mldsa_verify::init`, `core/src/validator.rs:729`) if the AWS-LC version or its known-answer self-check is
wrong; that is the only abort. An unexpected AWS-LC (EVP) error after start-up rejects the signature and is
logged.

## 9. RPC

* **Size caps before decoding** (`rpc/src/rpc.rs:4417`): raw limit 1,232 without `enable_tx_v1`, 4,096 with
  it, 8,192 with `enable_tx_v1_8k`; encoded caps `⌈n·1.365659⌉` base58 / `⌈n/3⌉·4` base64 (11,188 / 10,924
  characters at 8,192). Errors: `"base58 encoded {T} too large: {len} bytes (max: encoded/raw {enc}/{raw})"`,
  `"decoded {T} too large: {n} bytes (max: {m} bytes)"`.
* **Gate errors** (`check_mldsa_accounts_gate`, `rpc.rs:4588`), on `sendTransaction` and `simulateTransaction`
  even with `skipPreflight`: `"transaction has a native ML-DSA signer but feature enable_mldsa_accounts
  (J8Ye…) is not active"` and the ML-DSA-87 / `enable_mldsa_87` variant.
* **Order:** decode, gate check, sanitize, then verify signatures; a transaction that fails to sanitize is
  refused before any (expensive) ML-DSA verification.
* **Preflight** verifies Ed25519 and native ML-DSA signatures (`SignatureFailure` on failure); skipped with
  `skipPreflight` or `sigVerify: false`. Simulation with `sigVerify: false` accepts an unsigned ML-DSA
  transaction (all-zero slot) so wallets can preview fees before signing.
* **`getFeeForMessage`** (`rpc.rs:4319` → `Bank::get_fee_for_message`) prices v1 from the message header (priority
  fee, CU limit) under the same rules as execution, including the ML-DSA and size terms.

## 10. QUIC / TPU

* TPU and TPU-forward streams accept up to 8,192 bytes (`validator/src/commands/run/execute.rs:1103,1131`);
  the streamer does not see the feature set, so sigverify / banking / bank / RPC enforce 4,096 vs 8,192 by gate.
* Streams over 1,232 bytes take a slot in a per-connection `LargeTransactionLimiter`
  (`streamer/src/nonblocking/quic.rs:135-176`); new flag `--tpu-max-large-transactions-in-flight-per-connection`
  (default 64, i.e. ≤ 512 KiB pinned per connection). Over the limit the stream gets `STOP_SENDING` code 6;
  the connection stays open. Over `max_stream_data_bytes` the connection is closed (`invalid_stream`, code 5).
  The slot is held until the last reference to the packet bytes is dropped (sigverify and banking included).
* `tachyon-test-validator` uses 8,192-byte TPU limits (`test-validator/src/lib.rs:796`).

## 11. Holding funds and verifying ML-DSA in programs

* **Funds under an ML-DSA key:** a native ML-DSA account (`enable_mldsa_accounts`, §4.4,
  [`native-accounts.md`](native-accounts.md)). Its address is derived from the public key (§5); the key signs
  the v1 transaction itself and pays the fee, with no program involved.
* **ML-DSA in a program:** either put a `MLDSASigVerify1111…` instruction in the same v1 transaction and
  check it from the program through the instructions sysvar (instruction introspection; the program must check
  the precompile's public key, message and context itself), or call `sol_mldsa_verify` (§4.3) with a key the
  program stores, as `mldsa-program/verify-example` does. A program must use its own context string; the
  reserved `x1-mldsa-account-v1` is refused by both (§6).

## 12. CLI and JS SDK

`mldsa-cli` (`tools/mldsa-cli`, `cargo build -p x1-mldsa-cli`):

```sh
mldsa-cli keygen --out k87.json                    # ML-DSA-87 (default); --param 44 for ML-DSA-44
mldsa-cli native-address --key k87.json            # v2 off-curve address
mldsa-cli account airdrop  --url http://127.0.0.1:8899 --key k87.json --lamports 2000000000
mldsa-cli account transfer --url http://127.0.0.1:8899 --key k87.json --to <ADDR> --lamports 1000   # the ML-DSA key pays the fee
mldsa-cli verify-send  --url … --key k87.json --payer payer.json --msg-hex 68656c6c6f               # precompile, 7,457 B (-44: 3,970 B)
mldsa-cli hybrid-send  --url … --key k87.json --ed25519 ed.json --payer payer.json --msg-hex …       # ML-DSA + Ed25519 precompiles
```

Common flags: `--cu-limit`, `--loaded-data-limit`, `--priority-fee`, `--skip-preflight`, `--dry-run`,
`--json`. Key files are JSON, mode 0600, holding the 32-byte FIPS 204 seed; the CLI never prints it. `verify
--param` also defaults to 87. `mldsa-cli sign` refuses reserved contexts (§6). ML-DSA-87 native transactions
are larger than 4,096 bytes and need `enable_tx_v1_8k` and `enable_mldsa_87`; use an ML-DSA-44 key
(`--param 44`) on a cluster without them.

`x1-mldsa-sdk` (`tools/mldsa-js`, Node ≥ 20.19, `@noble/post-quantum`):

```js
import { MlDsaKeypair, buildNativeTransferTx, Rpc, needsTxV1_8k } from 'x1-mldsa-sdk';
const keypair = MlDsaKeypair.generate();           // ML-DSA-87 (DEFAULT_PARAMETER_SET); generate(44) for ML-DSA-44
const from = keypair.nativeAddress();              // off-curve v2 address; fund it first
const rpc = new Rpc('http://127.0.0.1:8899');
const tx = buildNativeTransferTx({ keypair, to, lamports: 1000n, recentBlockhash: await rpc.latestBlockhash() });
if (needsTxV1_8k(tx.size)) console.log(`${tx.size} B: needs enable_tx_v1_8k`);   // ML-DSA-87: 7,487 B
console.log(await rpc.feeForMessage(tx));          // getFeeForMessage, e.g. 419330n
await rpc.sendWire(tx.wire);                       // to retry, resend tx.wire; never re-sign
console.log(await rpc.confirm(tx.signature));
```

Signing is deterministic (`keypair.sign(message, context?)`; reserved contexts throw). The CLI `x1-mldsa`
(`bin/x1-mldsa.js`) has `keygen`, `addresses`, `verify-send`, `hybrid-send`, `account-transfer`. The SDK
produces byte-identical transactions to the Rust CLI (its tests check vectors generated by `mldsa-cli`). Exact
signatures: `tools/mldsa-js/src/index.d.ts`.

## 13. Test suite

`mldsa-tests/` (README there): `run.sh unit | clippy | js | fmt | build | e2e | analyze | selfcheck | all`.
Every path, port and lock is an environment variable (`lib/common.sh`); results go to `mldsa-tests/out/` (no
ledgers, no keys). The e2e runs one `tachyon-test-validator` at a time (refuses to start if one is running),
stops it after each run and deletes the key directory on exit.

Gate matrix: all on (`on`); `mldsa87-off`; `tx8k-off`; `accts-off`; `register-on` and `register-mldsa87-off`
(Register with -87 off); `all-off` (every ML-DSA gate off, `enable_tx_v1` on); `none` (every gate off,
`enable_tx_v1` and `enable_x1_tx_v1_fees` included: the state the binary ships in); `tx-v1-only` (`enable_tx_v1`
alone: v1 rejected without the fee gate); and precompile on with the fee model off (legacy / v0 precompile
transactions rejected). Drivers: `mldsa_e2e_full` (native accounts, including
a re-signed duplicate of a landed transfer, rejected) and `mldsa-localnet-tool` (precompile, syscall, register,
hybrid, zero-sig, zero-CU, CPI introspection). Each step has an expected outcome per gate combination; "pass"
means the outcome matched, including expected rejections. Every landed transaction is captured with
`getTransaction` (json, jsonParsed, base64) and decoded by `py/analyze.py`. Remaining gaps (mixed-binary
clusters, single-gate-off runs not in this list) are in §17. The re-signed-copy case inside one batch is
covered below the e2e level, where batches can be controlled: runtime (`prepare_sanitized_batch`, entry, child
bank), banking consumer, `process_entries` and the unified scheduler, all `AlreadyProcessed` for the copy.

The AWS-LC vs RustCrypto differential test (`mldsa-verify/tests/differential.rs`, incl. Wycheproof and ACVP
vectors, with the portable AWS-LC code path forced on x86_64) runs in CI (`ci/test-mldsa-differential.sh`,
Buildkite step, x86_64). X1 validators are x86_64 only. As an optional extra check (not a release requirement),
`ci/test-mldsa-differential.sh --aarch64-qemu` runs it for aarch64 under qemu-user (done once for this release,
all agree).

Every command exits non-zero if anything it ran failed. The only accepted unit-test failures are tests that
fail with `ENOMEM` in the 4-thread run (the locked-memory limit of small sandboxes) and, re-run alone, pass or
fail with `ENOMEM` again; any other failure in the parallel run fails the suite even if the re-run passes. A
cargo test run that exits non-zero without only such failures, a compile error, a test binary that does not exit
normally and a log without a `test result:` line all fail the suite. `run.sh selfcheck` checks the
two result judges (`parse_unit.py`, `summarize_e2e.py`) against synthetic passing and failing logs.

## 14. Test results

The results of this head (e2e 336/336 over ten runs, 3,056 unit tests, JS 29/29, differential, clippy, CI-local
checks) are recorded in [`TESTING.md`](TESTING.md); expected per-run counts are in
[`mldsa-tests/README.md`](../../mldsa-tests/README.md). "pass" means the step's outcome matched what the run's gate combination
should produce, including expected rejections. Every landed transaction is captured (json, jsonParsed, base64)
and no validator is left running. The `all-off` run also checks that the validator refuses to start with
genesis programs that call `sol_mldsa_verify` while that syscall does not exist.

Known-OK unit-test failures: snapshot tests in `solana-runtime` (`accounts_lt_hash::tests::test_snapshots*`,
`test_verify_accounts_lt_hash_at_startup*`, `snapshot_bank_utils::tests::*snapshot*`) can fail in the 4-thread
run with `ENOMEM` (the sandbox's locked-memory limit for io_uring); they are re-run with 1 thread, and v4.1 fails
the same ones identically in such a sandbox. Benches need nightly and are not built.

* **clippy** `-D warnings` (`--lib --bins --tests --examples` on the workspace crates and `localnet-tool`).
* **JS** `npm test` in `tools/mldsa-js`.
* **rustfmt** (stable): the ML-DSA files are formatted; 3 files outside this work (`cli/src/address_lookup_table.rs`,
  `local-cluster/src/integration_tests.rs`, `rpc/src/rpc_subscriptions.rs`) differ only under stable rustfmt, as
  the repository's `rustfmt.toml` needs nightly.

## 15. Identifying ML-DSA transactions on chain

What to look for (values from the full e2e matrix of §13 at code head `80f2ecdf2e`, 2026-12-07: ten runs, 336/336 rows; the table and excerpts below are regenerated from that capture):

* **Precompile verify:** an instruction with program id `MLDSASigVerify11111111111111111111111111111` and no
  accounts, in a v1 transaction; data byte 0 = number of records, byte 2 = parameter set (`0x2C` = 44, `0x57` =
  87). Precompiles do not log and consume 0 CU; the fee shows the per-signature price.
* **Native ML-DSA signer:** an instruction to `MLDSAAccountAuth111111111111111111111111111`; the signer's
  signature (base58 in `transaction.signatures`) decodes to 64 bytes ending in `<scheme> 78 31 6d 6c 64 73 61`
  ("x1mldsa"), scheme 1 = ML-DSA-44, 3 = ML-DSA-87. Auth data byte 3 is the scheme; the entry's public key
  re-derives the signer address.
* **Syscall verify:** an instruction to a program that calls `sol_mldsa_verify` (verify-example logs
  `Program log: ML-DSA signature verified`); the transaction carries the signature and message but no public
  key, which sits in a registered key account. CU consumed ~14,970 (-44) / ~38,974 (-87) for a 32-byte
  message; the signature length (2,420 / 4,627 bytes) shows the level.
* **8 KB v1:** `version: 1` and a wire size above 4,096 bytes (base64 length > 5,464).

The landed transactions were fetched with `getTransaction` in `json`, `jsonParsed` and `base64` encodings and
decoded by `mldsa-tests/py/analyze.py`; `mldsa-tests/py/onchain_guide.py` groups them by type.
"landed ok / total" counts successful vs all landed transactions of that type (failed ones are the expected
rejections of the test matrix). Size, fee and CU are from the first successful example. Keys other than
well-known program ids are shortened; long values are truncated.

| transaction type | level | landed ok / total | size (B) | fee (lamports) | CU |
|---|---|---|---|---|---|
| ML-DSA precompile verify | – | 0 / 5 | 184 | 144,000 | 0 |
| ML-DSA precompile verify | 44 | 7 / 12 | 3,970 | 144,000 | 0 |
| ML-DSA precompile verify | 87 | 3 / 8 | 7,457 | 417,530 | 0 |
| native ML-DSA account transaction | 44 | 18 / 18 | 4,000 | 145,500 | 150 |
| native ML-DSA account transaction | 87 | 17 / 17 | 7,487 | 419,330 | 150 |
| native ML-DSA account transaction + Ed25519 co-signer (hybrid) | 44 | 1 / 1 | 4,096 | 145,500 | 150 |
| native ML-DSA account transaction + Ed25519 co-signer (hybrid) | 87 | 1 / 1 | 7,583 | 420,290 | 150 |
| syscall program Consume | – | 0 / 1 | 191 | 1,500 | 0 |
| syscall program Consume + Ed25519 + ML-DSA precompiles | 44 | 0 / 1 | 4,195 | 244,910 | 0 |
| syscall program Consume + Ed25519 + ML-DSA precompiles | 87 | 1 / 1 | 7,682 | 519,780 | 531 |
| syscall program Register | 44 | 8 / 8 | 1,683 | 201,500 | 759 |
| syscall program Register | 87 | 5 / 9 | 2,963 | 1,001,500 | 39,244 |
| syscall program Verify (sol_mldsa_verify) | 44 | 8 / 11 | 2,668 | 400,000 | 14,970 |
| syscall program Verify (sol_mldsa_verify) | 87 | 4 / 7 | 4,875 | 1,007,710 | 38,974 |
| syscall program Verify (sol_mldsa_verify) + Ed25519 precompile (hybrid) | 44 | 1 / 1 | 2,861 | 400,000 | 15,501 |
| syscall program Verify (sol_mldsa_verify) + Ed25519 precompile (hybrid) | 87 | 1 / 1 | 5,068 | 1,009,640 | 39,505 |

Selected excerpts (the full set is in the test results, `analysis/onchain-identification.md`):

#### ML-DSA precompile verify, ML-DSA-44

Run `on`, `on-v0-44:precompile`, slot 479, v1, 3,970 bytes, fee 144,000, CU 0, status ok.

* ix 0: **MLDSASigVerify11111111111111111111111111111** — mldsa-precompile (num_signatures=1, padding=0, data_len=3788)
  * record: parameter_set=44, sig 2420 B @ 1336 (ix 65535), pk 1312 B @ 24 (ix 65535), msg 32 B @ 3756 (ix 65535), ctx 0 B

```json
{
 "slot": 479,
 "version": 1,
 "transaction": {
  "signatures": [
   "3zoKeLURH9kg…gh7Z7zHm (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "C12B..zUmH",
    "MLDSASigVerify11111111111111111111111111111"
   ],
   "transactionConfig": {
    "computeUnitLimit": 10000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 262144,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 1,
     "accounts": [],
     "data": "Mqgmsbs5z3NBxkHn…a5fmjt7j (5172 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 144000,
  "computeUnitsConsumed": 0,
  "costUnits": 16375,
  "logMessages": []
 }
}
```

#### ML-DSA precompile verify, ML-DSA-87

Run `on`, `on-v0-87:precompile`, slot 705, v1, 7,457 bytes, fee 417,530, CU 0, status ok.

* ix 0: **MLDSASigVerify11111111111111111111111111111** — mldsa-precompile (num_signatures=1, padding=0, data_len=7275)
  * record: parameter_set=87, sig 4627 B @ 2616 (ix 65535), pk 2592 B @ 24 (ix 65535), msg 32 B @ 7243 (ix 65535), ctx 0 B

```json
{
 "slot": 705,
 "version": 1,
 "transaction": {
  "signatures": [
   "4gWLwz4EvmKX…pUYE6oQZ (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "5b2t..aYJ4",
    "MLDSASigVerify11111111111111111111111111111"
   ],
   "transactionConfig": {
    "computeUnitLimit": 10000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 262144,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 1,
     "accounts": [],
     "data": "SaNuppvnHdeWKwPt…hGzvH3u3 (9934 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 417530,
  "computeUnitsConsumed": 0,
  "costUnits": 41246,
  "logMessages": []
 }
}
```

#### native ML-DSA account transaction, ML-DSA-44

Run `on`, `44-T2`, slot 27, v1, 4,000 bytes, fee 145,500, CU 150, status ok.

* ix 0: **11111111111111111111111111111111** — system (data_len=12, sys_ix=2)
* ix 1: **MLDSAAccountAuth111111111111111111111111111** — mldsa-account-auth (num_entries=1, version=1, data_len=3736)
  * auth entry: signer_index=0, scheme=1 (ML-DSA-44), pk 1312 B, sig 2420 B, address 6axK..bMer re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0178316d6c647361` (scheme 1, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 27,
 "version": 1,
 "transaction": {
  "signatures": [
   "4kK6YqCsSKa5…utb4Ddrg (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "6axK..bMer",
    "EEa6..g83q",
    "11111111111111111111111111111111",
    "MLDSAAccountAuth111111111111111111111111111"
   ],
   "transactionConfig": {
    "computeUnitLimit": 1000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 65536,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 2,
     "accounts": [
      0,
      1
     ],
     "data": "3Bxs3zvX19cRxrhM"
    },
    {
     "programIdIndex": 3,
     "accounts": [],
     "data": "LjXKu6MhRnTZ5oiz…XavizMt2 (5101 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 145500,
  "computeUnitsConsumed": 150,
  "costUnits": 16815,
  "logMessages": [
   "Program 11111111111111111111111111111111 invoke [1]",
   "Program 11111111111111111111111111111111 success"
  ]
 }
}
```

#### native ML-DSA account transaction, ML-DSA-87

Run `on`, `87-T2`, slot 238, v1, 7,487 bytes, fee 419,330, CU 150, status ok.

* ix 0: **11111111111111111111111111111111** — system (data_len=12, sys_ix=2)
* ix 1: **MLDSAAccountAuth111111111111111111111111111** — mldsa-account-auth (num_entries=1, version=1, data_len=7223)
  * auth entry: signer_index=0, scheme=3 (ML-DSA-87), pk 2592 B, sig 4627 B, address Xdwj..54ix re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0378316d6c647361` (scheme 3, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 238,
 "version": 1,
 "transaction": {
  "signatures": [
   "2thWohgFq9cR…Tf2zfQC8 (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "Xdwj..54ix",
    "EEa6..g83q",
    "11111111111111111111111111111111",
    "MLDSAAccountAuth111111111111111111111111111"
   ],
   "transactionConfig": {
    "computeUnitLimit": 1000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 65536,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 2,
     "accounts": [
      0,
      1
     ],
     "data": "3Bxs3zvX19cRxrhM"
    },
    {
     "programIdIndex": 3,
     "accounts": [],
     "data": "RCiLDXbTs4hhxFC2…u54pwjv9 (9863 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 419330,
  "computeUnitsConsumed": 150,
  "costUnits": 41686,
  "logMessages": [
   "Program 11111111111111111111111111111111 invoke [1]",
   "Program 11111111111111111111111111111111 success"
  ]
 }
}
```

#### native ML-DSA account transaction + Ed25519 co-signer (hybrid), ML-DSA-87

Run `on`, `87-T6`, slot 242, v1, 7,583 bytes, fee 420,290, CU 150, status ok.

* ix 0: **11111111111111111111111111111111** — system (data_len=12, sys_ix=2)
* ix 1: **MLDSAAccountAuth111111111111111111111111111** — mldsa-account-auth (num_entries=1, version=1, data_len=7223)
  * auth entry: signer_index=0, scheme=3 (ML-DSA-87), pk 2592 B, sig 4627 B, address Xdwj..54ix re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0378316d6c647361` (scheme 3, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 242,
 "version": 1,
 "transaction": {
  "signatures": [
   "gXKieGyMdJMY…T9FEtJ32 (87 chars)",
   "5fNpRZGCZzS6…7VpfRxyV (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 2
   },
   "accountKeys": [
    "Xdwj..54ix",
    "EEa6..g83q",
    "HnDE..wZsP",
    "11111111111111111111111111111111",
    "MLDSAAccountAuth111111111111111111111111111"
   ],
   "transactionConfig": {
    "computeUnitLimit": 1000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 65536,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 3,
     "accounts": [
      1,
      2
     ],
     "data": "3Bxs411Dtc7pkFQj"
    },
    {
     "programIdIndex": 4,
     "accounts": [],
     "data": "RCiLDXbTs4hhxFC2…GtahyKRe (9863 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 420290,
  "computeUnitsConsumed": 150,
  "costUnits": 42706,
  "logMessages": [
   "Program 11111111111111111111111111111111 invoke [1]",
   "Program 11111111111111111111111111111111 success"
  ]
 }
}
```

#### syscall program Verify (sol_mldsa_verify), ML-DSA-44

Run `on`, `on-v0-44:syscall-only`, slot 699, v1, 2,668 bytes, fee 400,000, CU 14,970, status ok.

* ix 0: **54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU** — verify-example Verify (sol_mldsa_verify) (tag=1, data_len=2453, sig_plus_msg=2452)

```json
{
 "slot": 699,
 "version": 1,
 "transaction": {
  "signatures": [
   "iQYuciDt13Zt…RQfBM5Ak (87 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "C12B..zUmH",
    "54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU",
    "AVDY..JmGW"
   ],
   "transactionConfig": {
    "computeUnitLimit": 40000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 262144,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 1,
     "accounts": [
      2
     ],
     "data": "FL1SzoAfJCSbc7Be…jfqdv8UZ (3349 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 400000,
  "computeUnitsConsumed": 14970,
  "costUnits": 16611,
  "logMessages": [
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU invoke [1]",
   "Program log: ML-DSA signature verified",
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU consumed 14970 of 40000 compute units",
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU success"
  ]
 }
}
```

#### syscall program Verify (sol_mldsa_verify), ML-DSA-87

Run `on`, `on-v0-87:syscall-only`, slot 710, v1, 4,875 bytes, fee 1,007,710, CU 38,974, status ok.

* ix 0: **54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU** — verify-example Verify (sol_mldsa_verify) (tag=1, data_len=4660, sig_plus_msg=4659)

```json
{
 "slot": 710,
 "version": 1,
 "transaction": {
  "signatures": [
   "4XyvPbepHY8Y…PZ2RDtDh (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "5b2t..aYJ4",
    "54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU",
    "6tyU..TtnY"
   ],
   "transactionConfig": {
    "computeUnitLimit": 100000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 262144,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 1,
     "accounts": [
      2
     ],
     "data": "H6DZhND8jteFmyZS…MFt5qJ8h (6363 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 1007710,
  "computeUnitsConsumed": 38974,
  "costUnits": 41167,
  "logMessages": [
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU invoke [1]",
   "Program log: ML-DSA signature verified",
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU consumed 38974 of 100000 compute units",
   "Program 54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU success"
  ]
 }
}
```

## 16. Upgrade and activation plan

1. **Release.** Ship this combined release (PR #71 carries the work of #62, #63, #64, #66, #67, #68, #69 and #70
   together, see [`PR-MAP.md`](PR-MAP.md); the #65 vault was removed; no release may contain the precompile or the
   syscall without the #66 fee/cost rules and the #70 level gate).
2. **Wait** until every validator on the cluster runs it. All gates stay inactive until then, on mainnet,
   testnet and every long-lived devnet (release rule, [`rollout.md`](rollout.md)).
3. **Activate**, one epoch or more apart, checking metrics in between:
   1. `enable_x1_tx_v1_fees`, `enable_tx_v1` and `enable_mldsa_fee_model` (v1 transactions are accepted once
      `enable_x1_tx_v1_fees` and `enable_tx_v1` are both active, in either order: enforced in code);
   2. `enable_mldsa_precompile`, and `enable_mldsa_verify_syscall` with it or later;
   3. `enable_mldsa_accounts` and `enable_tx_v1_8k`;
   4. `enable_mldsa_87`, with or after `enable_mldsa_accounts` and `enable_tx_v1_8k` (before `enable_tx_v1_8k` a
      native ML-DSA-87 transaction is simply too large).
4. **Feature keys** are dev-team keys held off-repo; rotate them before any public cluster.

**What changes with the binary, not with a gate.** Every consensus change is gated: with all gates inactive a
validator computes the same bank hashes, fees and block costs as one without this release. Some non-consensus
behaviour changes as soon as the binary runs: TPU and TPU-forward QUIC streams accept up to 8,192 bytes (oversized
packets are dropped later, by gate, in sigverify) with a per-connection limit on transactions over 1,232 bytes;
ML-DSA verification uses AWS-LC on every architecture, and `x1_mldsa_verify::init` aborts start-up if the linked
AWS-LC version or its self-check is wrong (an unexpected AWS-LC error after start-up rejects the signature and
is logged, rate-limited and counted, it never aborts; [`rollout.md`](rollout.md) says what that log line means
and how to recover); Ed25519 signature checks go through `x1_mldsa_account::check_transaction_signatures`,
which runs the same per-signer `Signature::verify` as before for transactions without an ML-DSA marker slot; and
RPC `sendTransaction` / `simulateTransaction` sanitize a transaction before verifying its signatures.

**Gate ids and meanings.** `enable_tx_v1` (v4.1 base) keeps its id, but its meaning changes: it also switches on
the per-block v1 byte budget, and v1 transactions are accepted only while `enable_x1_tx_v1_fees` is active as well
(it does not select the v1 fee rules itself). Neither change can affect a block that was valid before it is
active (v1 transactions cannot exist before), and it is inactive on every X1 cluster (feature account absent on
mainnet and testnet, checked 2026-12-07); a v4.1 binary and this one disagree once it is active, so it is under
the release rule.
Every ML-DSA gate and `enable_x1_tx_v1_fees` have new ids in this release, so no cluster can have activated them
under their current behaviour. Binaries with and without this release still disagree on bank hashes as soon as
any of these gates is active, so safety rests on the release rule; confirm that `enable_tx_v1` is inactive on
mainnet and testnet before deploying the binary.

**Order constraints.** Every ML-DSA price is enforced in code from the moment its gate is active. The one order
that opens a cheap window is `enable_tx_v1` before `enable_x1_tx_v1_fees`: v1 transactions would then be priced
from compute-budget instructions (a `SetComputeUnitLimit(0)` instruction would buy a 1,400,000-CU transaction for
1,500 lamports). With the precompile on and the fee model off, v1 ML-DSA transactions pay 14,400 CU per signature
plus the configured limit, the same as with the fee model, and legacy / v0 transactions with a precompile
instruction are rejected. Rolling back a gate is not possible once it is active; rolling back the binary is only
safe while all ML-DSA gates are inactive.

## 17. Known limits

* One native ML-DSA signer per transaction (`MAX_AUTH_ENTRIES = 1`; more would allow replay by re-signing);
  ML-DSA multisig needs a program (syscall) or a signature-independent dedup key (future work).
* A wallet that re-signs instead of resending the same bytes gets `AlreadyProcessed` while the first copy is
  in the status cache, or in the same batch (in-batch signing-payload check, so a leader never executes both); on a fork without the first copy, or after its blockhash has expired, the re-signed
  copy is a new transaction. Wallets must resend the same signed bytes (§4.4).
* ML-DSA-65: precompile and syscall only.
* Every ML-DSA-87 transaction that carries a signature needs 8 KB transactions (the signature alone is 4,627
  bytes; a syscall verify of a 32-byte message is 4,875 bytes). Only a program that reads a stored signature
  from account data could stay under 4,096 bytes.
* The ML-DSA precompile runs only in v1 transactions; legacy / v0 transactions that reference it are rejected
  once it is active.
* **Block byte budget is cheap to fill (follow-up, inherited from #63).** Only bytes above 4,096 are surcharged.
  Once `enable_tx_v1` is active, 4,096 minimum-fee v1 transactions of 4,096 bytes (1,500 lamports each,
  6,144,000 lamports ≈ 0.006 XNT in base fees) fill the 16 MiB `MAX_BLOCK_TX_BYTES` budget, while filling the
  block compute limit at 10 lamports/CU costs 0.6 XNT (60M CU; 1 XNT at 100M CU). Normal fee payers still
  outrank such transactions in the scheduler, so an attacker has to add priority fees, but bytes remain the
  cheapest block resource, and a byte-full block is reported as `WouldExceedMaxBlockCostLimit`. Fee semantics are
  unchanged in this release; a follow-up should either price every v1 byte (a small per-byte term below 4,096)
  or include bytes in the scheduler's priority, and add a byte-full metric.
* Not every gate combination has a localnet run: the matrix covers the setups in §13 (including every gate off
  and `enable_tx_v1` alone). Single-gate-off runs for `enable_mldsa_precompile`, `enable_mldsa_verify_syscall` and `enable_x1_tx_v1_fees`,
  and a mixed-binary run (base v4.1 binary next to this one, gates off), are covered only by unit and bank tests
  (left for later).
* Validators are x86_64 only (owner decision); the differential tests run on x86_64 in CI. aarch64 is not a
  supported validator architecture; an optional qemu-user run of the differential tests passed once.
* Legacy/v0 transactions stay at 1,232 bytes; there are no lookup tables in v1.
* Votes and gossip values are still verified as Ed25519 only (votes: wait for a post-quantum Alpenglow
  certificate, decided). ML-DSA validator identity keys (`--mldsa-identity`, binding in gossip behind
  `enable_mldsa_identity_binding`, on-chain anchor behind `enable_mldsa_identity_anchor`, a trailing per-slot
  signature FEC set enforced in replay behind `enable_mldsa_slot_signatures`) are described in
  [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md), with what is phased.
* Hardware-wallet support does not exist yet.

## 18. Related documents

* [`README.md`](README.md) — index of the ML-DSA documentation; gates, fees and tools at a glance.
* [`WHITEPAPER.md`](WHITEPAPER.md) — rationale, threat model, migration.
* [`native-accounts.md`](native-accounts.md) — native-account design notes and risks.
* [`mldsa-87.md`](mldsa-87.md) — ML-DSA-87 decisions, price method, sizes, block byte cap.
* [`rollout.md`](rollout.md) — gates, v1 fee rules, release rule.
* [`DESIGN.md`](DESIGN.md) — precompile specification.
* [`WALLET_API.md`](WALLET_API.md) — wallet integration notes.
* [`WALLET-EXTENSION-GUIDE.md`](WALLET-EXTENSION-GUIDE.md) — building ML-DSA support into a wallet extension.
* [`TESTING.md`](TESTING.md) — test matrix and results; [`REVIEWS.md`](REVIEWS.md) — review history;
  [`DECISIONS.md`](DECISIONS.md) — decisions log; [`KNOWN-LIMITS.md`](KNOWN-LIMITS.md) — known limits and
  follow-ups; [`PR-MAP.md`](PR-MAP.md) — old PRs #62-#70 mapped to PR #71.
* `tools/mldsa-cli/README.md`, `tools/mldsa-js/README.md`, `mldsa-tests/README.md`.
