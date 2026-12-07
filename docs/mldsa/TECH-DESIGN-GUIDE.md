# X1 ML-DSA technical design guide

*For engineers working on, reviewing, integrating with or operating X1's ML-DSA (FIPS 204) support.
PR x1-labs/tachyon#71, branch `feat/mldsa-v41-combined` → `v4.1`. The rationale and threat model are in
[`WHITEPAPER.md`](WHITEPAPER.md); this guide is the reference for how it works. Code references are
`path:line` at the branch head and may drift by a few lines.*

Contents: 1 Architecture · 2 Crate map · 3 Feature gates · 4 Transaction formats · 5 Addresses ·
6 Signing payloads · 7 Fees and costs · 8 Verification paths · 9 RPC · 10 QUIC/TPU · 11 Vault program ·
12 CLI and JS SDK · 13 Test suite · 14 Test results · 15 Identifying ML-DSA transactions on chain ·
16 Upgrade and activation · 17 Known limits · 18 Related documents

---

## 1. Architecture

```
            wallet / CLI / JS SDK (mldsa-cli, x1-mldsa-sdk, mldsa-vault-e2e)
                         | v1 transaction (<= 4,096 B, <= 8,192 B with enable_tx_v1_8k)
          +--------------+---------------+
          | RPC sendTransaction /        |  TPU QUIC (streams up to 8,192 B,
          | simulateTransaction          |  per-connection large-tx limiter)
          | size caps, gate checks,      |
          | preflight sigverify ---------+--+
          +--------------+---------------+  |
                         v                  v
                 core sigverify stage (perf::sigverify)
                 Ed25519 + native ML-DSA signers --------------+
                         v                                     |
                 banking stage -> Bank                         |   x1-mldsa-verify
                 check_transactions (gates, ML-DSA filter)     +-> (AWS-LC on x86_64,
                 fee (solana-fee), cost (cost-model)           |    RustCrypto oracle /
                 execution:                                    |    other arches)
                   precompiles: MLDSASigVerify1111 ------------+
                                MLDSAAccountAuth111 (structure only)
                   programs:    sol_mldsa_verify syscall ------+
                                (verify-example, mldsa-vault syscall build)
                 replay: entry::UnverifiedSignatures::verify --+
                         Bank::verify_transaction -------------+
```

Every validator-side ML-DSA verification goes through `x1_mldsa_verify::verify(level, pk, msg, ctx, sig)`.
SBF programs cannot link it: the vault's default build carries its own ML-DSA-44 verifier
(`programs/mldsa-vault/src/mldsa44.rs`), and its syscall build calls `sol_mldsa_verify`.

## 2. Crate map

| crate (path) | role |
|---|---|
| `x1-mldsa-verify` (`mldsa-verify/`) | the verifier: AWS-LC (`aws-lc-sys =0.47.0`, vendored, version-checked and self-tested at start-up) on x86_64, RustCrypto `ml-dsa =0.1.2` elsewhere and as differential oracle (`tests/differential.rs`: random, tampered, ACVP, Wycheproof) |
| `x1-mldsa-program` (`mldsa-program/`) | precompile id and instruction layout (`MlDsaSignatureOffsets`), builders, the one place for prices (`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`, `verify_compute_units`), the syscall ABI (`syscall.rs`: params, cost, return codes, registered-key layout) |
| `mldsa-program/verify-example` (stand-alone) | example SBF program using `sol_mldsa_verify` with a registered key (Register / Verify / Consume); `.so` builds for SBPF v0 and v3 are checked in |
| `agave-precompiles` (`precompiles/`) | `mldsa.rs` (precompile verify: parse all records, then verify), `mldsa_account.rs` (auth precompile: structure only) |
| `solana-syscalls` (`syscalls/`) | `sol_mldsa_verify` (`syscalls/src/lib.rs:983`), registered under `enable_mldsa_verify_syscall` |
| `x1-mldsa-account` (`mldsa-account/`) | native accounts: address derivation, signature-slot layout, auth-data parser, signature checks used by every path, `AuthSignatureCount` pricing, builder (feature `builder`), examples `mldsa_account_smoke`, `mldsa_e2e_full` |
| `agave-feature-set`, `solana-svm-feature-set` | the seven gates, `max_transaction_size(is_v1, enable_tx_v1_8k)` |
| `solana-fee` (`fee/`) | v1 fee rules, ML-DSA per-signature pricing, v1 size surcharge |
| `solana-cost-model` (`cost-model/`) | block cost per ML-DSA signature, `MAX_BLOCK_TX_BYTES` |
| `solana-runtime-transaction` | signature counters (`num_mldsa_*_signatures`, `num_mldsa_87_*`) |
| `solana-perf`, `solana-core` (sigverify stage), `solana-entry`, `solana-ledger` | TPU and replay signature verification, v1 size per gate |
| `solana-runtime` (`bank.rs`, `bank/check_transactions.rs`) | `verify_transaction`, gate filters, fee for message, block byte limit |
| `solana-rpc`, `solana-rpc-client` | v1 size caps, gate errors, preflight, wincode serialization |
| `solana-streamer`, `agave-validator`, `solana-test-validator` | QUIC stream sizes, large-transaction limiter, CLI flag, test-validator TPU config |
| `agave-transaction-view`, `agave-scheduling-utils`, `agave-reserved-account-keys` | v1 parsing, scheduling, reserved ids for the two new program ids |
| `x1-mldsa-cli` (`tools/mldsa-cli/`) | `mldsa-cli` command-line client (keys, addresses, precompile, hybrid, vault, native accounts) |
| `x1-mldsa-sdk` (`tools/mldsa-js/`) | JavaScript SDK + `x1-mldsa` CLI, byte-identical to the Rust CLI |
| `x1-mldsa-vault` (`programs/mldsa-vault/`, stand-alone) | the vault program (default and `syscall` builds) |
| `x1-mldsa-vault-cli` (`programs/mldsa-vault-cli/`, stand-alone) | `mldsa-vault-e2e`, the vault's localnet driver |
| `mldsa-tests/` (stand-alone) | the test suite: runner scripts, `localnet-tool`, capture/analysis (§13) |

## 3. Feature gates

All in `feature-set/src/lib.rs` (lines 1708–1855). All are inactive by default; `tachyon-test-validator`
activates all of them unless `--deactivate-feature` is given.

| gate | public key | enables | requires |
|---|---|---|---|
| `enable_tx_v1` (v4.1 base) | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` | v1 transactions ≤ 4,096 B; v1 fee rules | – |
| `enable_mldsa_fee_model` | `AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q` | ML-DSA per-signature price and the 1,500-lamport minimum also for legacy / v0 messages | – |
| `enable_mldsa_precompile` | `7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb` | `MLDSASigVerify1111…` (levels 44, 65); ML-DSA block cost; per-signature fee under the v1 rules | `enable_tx_v1` (to fit) |
| `enable_mldsa_verify_syscall` | `5co3FDpRTR5MPsakzHoy3Gi1XcTAXHqZEJHiBiyPKgy4` | `sol_mldsa_verify` (levels 44, 65) | – |
| `enable_mldsa_accounts` | `A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo` | native ML-DSA-44 signers, `MLDSAAccountAuth111…`, their fee and block cost | `enable_tx_v1` |
| `enable_tx_v1_8k` | `CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg` | v1 ≤ 8,192 B, 10 lamports/byte above 4,096, `MAX_BLOCK_TX_BYTES` 16 MiB | `enable_tx_v1` |
| `enable_mldsa_87` | `CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q` | level 87 in the precompile, the syscall and native accounts (tag 3), priced 38,400 CU 8 KB for every ML-DSA-87 transaction that carries a signature (4,627 bytes): native, precompile, syscall verify, vault |

**Gate-off behaviour that matters (F-1).** With `enable_mldsa_87` inactive, a precompile record with
parameter set 87 fails the instruction with `InvalidDataOffsets`, and `sol_mldsa_verify` with level 87 returns
`InvalidParameterSet` (1) after charging base + variable cost. PRs #62 / #66 on their own accepted level 87
under their own gates; the combined release rejects it until `enable_mldsa_87`. Native tag-3 signers were
already rejected and stay rejected (`SignatureFailure`, no fee).

**Programs that call `sol_mldsa_verify` cannot be loaded before `enable_mldsa_verify_syscall`.** The syscall is
not registered while the gate is off, so the ELF loader rejects such programs (`Unresolved symbol
(sol_mldsa_verify)`): they cannot be deployed, and a test validator given them at genesis refuses to start
(checked by the `all-off` e2e run). The vault's `syscall` build is such a program; deploy it only after the gate.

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
message are ignored (execution and fee). Size limit: `max_transaction_size(is_v1, enable_tx_v1_8k)` = 1,232
(legacy/v0), 4,096 (v1), 8,192 (v1 + `enable_tx_v1_8k`). v1 payloads must deserialize exactly (no trailing
bytes). Clients serialize v1 with `wincode` (the message precedes the signatures; `rpc-client` overrides
`serialize_to_wire` for `VersionedTransaction`, `rpc-client/src/rpc_client.rs:119`).

### 4.2 Precompile instruction (`MLDSASigVerify11111111111111111111111111111`)

```
0   1   num_signatures (1..=8)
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
out of range), `InvalidSignature` / `InvalidPublicKey`. The precompile uses no compute units; its price is in
the fee and block cost. Canonical sizes: 3,788 B of data for ML-DSA-44 with a 32-byte message, 7,275 B for
ML-DSA-87.

### 4.3 `sol_mldsa_verify` syscall

```
fn sol_mldsa_verify(params: *const SolMlDsaVerifyParams) -> u64    // 72-byte #[repr(C)], 8-byte aligned
  0 signature_addr  8 signature_len  16 pubkey_addr  24 pubkey_len  32 message_addr  40 message_len
  48 context_addr   56 context_len   64 parameter_set                (all u64 LE)
returns 0 = ok | 1 InvalidParameterSet (also level 87 while gated) | 2 InvalidSignatureLength
        | 3 InvalidPublicKeyLength | 4 ContextTooLong | 5 InvalidSignature   (bad pointers abort the program)
cost: 14,400 + (message_len + context_len) / 2 CU before any check; + 24,000 for level 87 after the length check
```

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

Exactly one ML-DSA signer per transaction; Ed25519 co-signers are allowed (they sign the full message,
including the ML-DSA signature). An ML-DSA-44 native transfer is 4,000 bytes; ML-DSA-87 is 7,487.

### 4.5 Vault instructions (`programs/mldsa-vault/src/instruction.rs`)

```
Create        0x00 | parameter_set u8 | pubkey [N]
Transfer      0x01 | mode | valid_until u64 | lamports u64                              | [sig]
TransferToken 0x02 | mode | valid_until u64 | amount u64                                | [sig]
RotateKey     0x03 | mode | valid_until u64 | new_parameter_set u8 | new_pubkey [N]     | [sig]
SetPolicy     0x04 | mode | valid_until u64 | policy u8 | hybrid_ed25519 [32]           | [sig]
Prepare       0x05 | row_mask u8                      (permissionless; built-in verifier cache)
Cancel        0x06 | mode | valid_until u64                                             | [sig]
RevertRotate  0x07                                    (permissionless, after 216,000 slots)
mode: 0 = signature inline (verified against the key in the vault), 1 = precompile introspection (no sig)
N = 1,312 (ML-DSA-44) or 2,592 (ML-DSA-87, syscall build); sig = 2,420 or 4,627
```

Accounts: `Create payer(s,w) vault(w) system`; `Transfer fee_payer(s) vault(w) destination(w)
[instructions_sysvar] [hybrid(s)]`; `TransferToken fee_payer(s) vault(w) token_program mint source(w) dest(w) …`;
`RotateKey`/`SetPolicy`/`Cancel fee_payer(s) vault(w) …`; `Prepare`/`RevertRotate vault(w)`. Errors are
`Custom(n)` with `n` from `programs/mldsa-vault/src/error.rs` (0 InvalidInstruction, 1 UnsupportedParameterSet,
3 AlreadyInitialized, 5 SignatureInvalid, 7 HybridSignerMissing, 12 SyscallFailed, 13 CacheNotReady,
15 Expired, 16 RevertTooEarly, 17 NoPendingRotation, 19 ValidityTooLong, …).

Account layout (version 3): `version | parameter_set | policy | bump | nonce u64 | rotation u64 |
hybrid_ed25519 [32] | pubkey [N] | seed_hash [32] | cluster_id [32] | previous_pubkey [N] | rotated_slot u64 |
cache_flags | rotation_pending | reserved [2] | key cache` — 23,296 bytes for ML-DSA-44 (20,544-byte cache),
5,312 bytes for ML-DSA-87 (no cache).

## 5. Addresses

| object | derivation |
|---|---|
| native account (v2) | first `sha256("x1-mldsa-account-v2" ‖ level ‖ pk ‖ [bump])`, bump 255→0, that is **not** a valid Ed25519 point (`level` = 44 or 87) |
| vault | PDA of the vault program, seeds `[b"mldsa-vault", sha256(parameter_set ‖ initial_pk)]` |
| registered key account | any account owned by the consuming program (verify-example: created by the client, registered by `Register`) |

Domains do not overlap: native addresses hash a 19-byte ASCII domain and are forced off-curve; PDAs hash
`seeds ‖ program_id ‖ "ProgramDerivedAddress"` and are off-curve by definition; levels are separated by
the level byte in both. Vectors: `mldsa-account/tests/native-address-v2-vectors.json` (shared with
`tools/mldsa-cli/testdata/` and `mldsa-js`), e.g. seed `a75a61c0…cb09317`:

| level | address | bump |
|---|---|---|
| 44 | `hyJqcmdLoMy1j1cmCHtaaeyRGbQfanLz1wWRdpsTjAm` | 254 |
| 87 | `4vwb4eG8cWiJvdZKrksrgyahG7GAp8rQbd39M4q5teea` | 254 |

## 6. Signing payloads and context strings

All ML-DSA here is **pure ML-DSA** (FIPS 204 Algorithm 3): `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ msg`. HashML-DSA and
external-mu are not exposed.

| use | message | context |
|---|---|---|
| native account signer (44 and 87) | serialized v1 message (`VersionedMessage::serialize()`, with the `0x81` prefix) with every auth-entry signature byte zeroed | `"x1-mldsa-account-v1"` |
| vault action | `"x1-mldsa-vault-v3" ‖ cluster_id ‖ vault ‖ nonce u64 ‖ valid_until_slot u64 ‖ tag ‖ payload`, `cluster_id = sha256("x1-mldsa-vault-cluster" ‖ name)` | empty |
| precompile / syscall | whatever the program defines; the instruction carries the context (≤ 255 B) | caller-chosen |

The level is bound to a native signature three ways: the scheme byte and full public key are in the signed
bytes, the address hashes the level, and key/signature sizes differ per level.

## 7. Fees and costs

Constants live in **`x1-mldsa-program`** (`mldsa-program/src/lib.rs:153,169`) and are re-exported by
`solana-fee` (`fee/src/lib.rs:237`), `solana-cost-model` (`block_cost_limits.rs:27-34`), `x1-mldsa-account`
(`MLDSA_SIGNER_VERIFY_COMPUTE_UNITS`) and the syscall (`syscall.rs:97-102`).

| quantity | value | where |
|---|---|---|
| lamports per CU | 10 (`BASE_FEE_MULTIPLIER`) | `fee/src/lib.rs:34` |
| minimum fee | 1,500 (`MINIMUM_BASE_FEE`) | `fee/src/lib.rs:44` |
| ML-DSA-44/65 verify | 14,400 CU (`MLDSA_VERIFY_COMPUTE_UNITS`, = 30 × 480) | precompile per declared signature (0 declared counts as 1), native signer, block cost, syscall base |
| ML-DSA-87 verify (`enable_mldsa_87`) | 38,400 CU = 14,400 × 8/3 (`MLDSA_87_VERIFY_COMPUTE_UNITS`); +24,000 extra | precompile record, native signer, block cost, syscall |
| syscall variable cost | ⌊(message + context) / 2⌋ CU | `syscall.rs:115` |
| v1 size surcharge (`enable_tx_v1_8k`) | 10 lamports × (billable size − 4,096); max 40,960 | `fee/src/lib.rs:166,205` |
| billable size | wire size minus `TransactionConfig` values (≤ 20 B) | `v1_billable_transaction_size`, `fee/src/lib.rs:177` |
| block byte budget (`enable_tx_v1_8k`) | `MAX_BLOCK_TX_BYTES` = 16 MiB | `block_cost_limits.rs:77`, `cost_tracker.rs:222` |

**v1 fee rules** (`FeeFeatures::v1_fee_rules = enable_tx_v1 || enable_mldsa_fee_model || enable_mldsa_precompile`):
the configured CU limit prices non-builtin instructions (unset = 0); compute-budget instructions in v1 are
ignored; the 1,500-lamport floor applies. ML-DSA precompile signatures are priced when the precompile is
active and either the fee model or the v1 rules apply. Native signers are priced as a builtin at 14,400 /
38,400 CU when `enable_mldsa_accounts` is active. The precompile and native signer prices are additive.
Block cost counts ML-DSA signatures only while the matching gate is active, so validators with the gate off
compute exactly the block cost of a validator without ML-DSA support.

Worked fees (localnet, all gates on; equal to `getFeeForMessage` and the simulation fee):

| transaction | bytes | fee | formula |
|---|---:|---:|---|
| native ML-DSA-44 transfer | 4,000 | 145,500 | (150 + 14,400) × 10 |
| native ML-DSA-87 transfer | 7,487 | 419,330 | (150 + 38,400) × 10 + (7,487 − 8 − 4,096) × 10 |
| precompile ML-DSA-44, 32-byte message | 3,970 | 144,000 | 14,400 × 10 |
| precompile ML-DSA-87, 32-byte message | 7,457 | 417,530 | 38,400 × 10 + 3,353 × 10 |
| syscall verify -44 (CU limit 40,000) | 2,668 | 400,000 | 40,000 × 10 (uses ~14,970 CU) |
| syscall verify -87 (CU limit 100,000) | 4,875 | 1,007,710 | 100,000 × 10 + 771 × 10 (uses ~38,974 CU) |
| create + Register -44 (CU limit 20,000) | 1,683 | 201,500 | (20,000 + 150) × 10 |
| create + Register -87 (CU limit 100,000) | 2,963 | 1,001,500 | (100,000 + 150) × 10 (probe ~39,244 CU) |

Vault fees: §11.

## 8. Verification paths

| path | where | gate off |
|---|---|---|
| TPU sigverify | `perf/src/sigverify.rs:97` (`x1_mldsa_account::verify_transaction_signatures`), features from the working bank (`core/src/sigverify.rs:286`); v1 size per `SigverifyFeatures::max_v1_transaction_size` | v1 dropped without `enable_tx_v1`; ML-DSA slots fail |
| replay / entry | `entry/src/entry.rs:223-250` (ML-DSA transactions split from the batched Ed25519 ones), from `ledger/src/blockstore_processor.rs` | fails |
| `Bank::verify_transaction` | `runtime/src/bank.rs:5135` | `SignatureFailure` (all verification modes); v1 without `enable_tx_v1` → `UnsupportedVersion` |
| `check_transactions` | `runtime/src/bank/check_transactions.rs:151-183` (every execution path) | an ML-DSA signer → `SignatureFailure`, no fee; gate on: an auth instruction without a marker slot is rejected too |
| RPC preflight | `rpc/src/rpc.rs:4569` (`verify_transaction_signatures` over `message.serialize()`) | gate errors are returned even with `skipPreflight` (§9) |
| auth precompile | `precompiles/src/mldsa_account.rs` (structure only, 0 CU; level 87 rejected while gated) | program id does not exist |

The verifier runs all structural and hash checks for every slot first, then Ed25519, then ML-DSA (the
expensive step). The process aborts at start-up (`x1_mldsa_verify::init`, `core/src/validator.rs:730`) if the
AWS-LC version or its known-answer self-check is wrong.

## 9. RPC

* **Size caps before decoding** (`rpc/src/rpc.rs:4417`): raw limit 1,232 without `enable_tx_v1`, 4,096 with
  it, 8,192 with `enable_tx_v1_8k`; encoded caps `⌈n·1.365659⌉` base58 / `⌈n/3⌉·4` base64 (11,188 / 10,924
  characters at 8,192). Errors: `"base58 encoded {T} too large: {len} bytes (max: encoded/raw {enc}/{raw})"`,
  `"decoded {T} too large: {n} bytes (max: {m} bytes)"`.
* **Gate errors** (`check_mldsa_accounts_gate`, `rpc.rs:4586`), on `sendTransaction` and `simulateTransaction`
  even with `skipPreflight`: `"transaction has a native ML-DSA signer but feature enable_mldsa_accounts
  (A27ygq…) is not active"` and the ML-DSA-87 / `enable_mldsa_87` variant.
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

## 11. Vault program

Design summary (details: `programs/mldsa-vault/README.md`):

* PDA wallet, key stored in the account (transactions carry only the signature), nonce per action,
  `valid_until_slot` ≤ slot + 216,000, `Cancel` voids an outstanding signature, `cluster_id` fixed at build
  time (`X1_MLDSA_VAULT_CLUSTER`, distinct per cluster; clients derive it locally and refuse to sign on a
  mismatch), two-step key rotation with proof of possession and permissionless revert after 216,000 slots,
  optional hybrid Ed25519 co-signer (top-level instruction only), SPL Token / Token-2022 (no transfer hook)
  via `TransferChecked`.
* **Default build:** built-in ML-DSA-44 verifier with an on-chain key cache (20.5 KB, two `Prepare`
  calls after Create / RotateKey), ~0.7M CU per action (RotateKey ~1.07M). Use on localnet/test clusters.
* **`syscall` build:** `sol_mldsa_verify`; ML-DSA-44 and **ML-DSA-87** vaults. Same instruction format,
  accounts and signed message for ML-DSA-44, and the same account size, so while only ML-DSA-44 vaults exist a
  cluster can switch builds in either direction (after switching back to the built-in verifier, two `Prepare`
  calls rebuild the cache). **Once any ML-DSA-87 vault exists the switch is one-way:** the default build refuses
  every instruction on an ML-DSA-87 vault with `UnsupportedParameterSet` (Custom 1), freezing its funds until the
  `syscall` build is back (test `mldsa87_vault_frozen_in_default_build`). Only the `syscall` build may then be
  made immutable.
* **ML-DSA-87 decision.** The vault already verified through the syscall in its `syscall` build and stores
  the parameter set per vault, so ML-DSA-87 is a clean extension once 8 KB transactions exist: parameter set 87,
  2,592-byte key, 4,627-byte signature, 5,312-byte account without a cache, rotation within the same
  parameter set (a `RotateKey` from ML-DSA-44 to ML-DSA-87 or back is refused, so a vault cannot be upgraded to a
  higher level in place: create a new vault and transfer). It is **not** added to the default build (the built-in verifier would need an ML-DSA-87
  implementation and far more CU). With `enable_mldsa_87` off every signed action of an ML-DSA-87 vault fails
  with `SyscallFailed` (12); with `enable_tx_v1_8k` off it does not fit. `Create` verifies nothing, so clients
  must not create or fund an ML-DSA-87 vault before `enable_mldsa_87` is active.
* **No collisions** with the rest of the design: the vault uses the precompile/syscall parameter-set byte
  (44/87), not the native scheme tags (1/3); its PDA domain (`mldsa-vault` seeds under the program id) cannot
  produce a native-account address; its signed messages carry their own `x1-mldsa-vault-v3` prefix with an
  empty context, distinct from the native `x1-mldsa-account-v1` context; it is priced by the CU it uses (the
  syscall charges per level) plus the v1 size surcharge.

Measured on localnet (this run; CU and fee per landed transaction): see §14 for the full table.

## 12. CLI and JS SDK

`mldsa-cli` (`tools/mldsa-cli`, `cargo build -p x1-mldsa-cli`):

```sh
mldsa-cli keygen --out k44.json                    # ML-DSA-44 (default); --param 87 for ML-DSA-87
mldsa-cli native-address --key k44.json            # v2 off-curve address
mldsa-cli account airdrop  --url http://127.0.0.1:8899 --key k44.json --lamports 2000000000
mldsa-cli account transfer --url http://127.0.0.1:8899 --key k44.json --to <ADDR> --lamports 1000   # the ML-DSA key pays the fee
mldsa-cli verify-send  --url … --key k44.json --payer payer.json --msg-hex 68656c6c6f               # precompile, 3,970 B
mldsa-cli hybrid-send  --url … --key k44.json --ed25519 ed.json --payer payer.json --msg-hex …       # ML-DSA + Ed25519 precompiles
mldsa-cli vault create|prepare|transfer|transfer-token|rotate|set-policy|cancel|revert-rotate …      # ML-DSA-44 vaults
```

Common flags: `--cu-limit`, `--loaded-data-limit`, `--priority-fee`, `--skip-preflight`, `--dry-run`,
`--json`. Key files are JSON, mode 0600, holding the 32-byte FIPS 204 seed; the CLI never prints it.
`mldsa-cli vault` handles ML-DSA-44 vaults; for ML-DSA-87 vaults use the `x1_mldsa_vault::instruction`
builders (as `mldsa-vault-e2e --scenario mldsa87` does).

`x1-mldsa-sdk` (`tools/mldsa-js`, Node ≥ 20.19, `@noble/post-quantum`):

```js
import { MlDsaKeypair, buildNativeTransferTx, Rpc, needsTxV1_8k } from 'x1-mldsa-sdk';
const keypair = MlDsaKeypair.generate(87);         // or 44 (default)
const from = keypair.nativeAddress();              // off-curve v2 address; fund it first
const rpc = new Rpc('http://127.0.0.1:8899');
const tx = buildNativeTransferTx({ keypair, to, lamports: 1000n, recentBlockhash: await rpc.latestBlockhash() });
if (needsTxV1_8k(tx.size)) console.log(`${tx.size} B: needs enable_tx_v1_8k`);   // ML-DSA-87: 7,487 B
console.log(await rpc.feeForMessage(tx));          // getFeeForMessage, e.g. 419330n
await rpc.sendWire(tx.wire);
console.log(await rpc.confirm(tx.signature));
```

The CLI `x1-mldsa` (`bin/x1-mldsa.js`) has `keygen`, `addresses`, `verify-send`, `hybrid-send`,
`account-transfer`. The SDK produces byte-identical transactions to the Rust CLI (its tests check vectors
generated by `mldsa-cli`). Exact signatures: `tools/mldsa-js/src/index.d.ts`.

## 13. Test suite

`mldsa-tests/` (README there): `run.sh unit | clippy | js | fmt | build | e2e | analyze | selfcheck | all`.
Every path, port and lock is an environment variable (`lib/common.sh`); results go to `mldsa-tests/out/` (no
ledgers, no keys). The e2e runs one `tachyon-test-validator` at a time (refuses to start if one is running),
stops it after each run and deletes the key directory on exit.

Gate matrix: `on`, `mldsa87-off`, `tx8k-off`, `accts-off`, `all-off` (every ML-DSA gate off, `enable_tx_v1` on),
`register-on`, `register-mldsa87-off`; drivers `mldsa_e2e_full` (native accounts), `mldsa-localnet-tool`
(precompile, syscall, register, hybrid, zero-sig, zero-CU, CPI introspection) and `mldsa-vault-e2e` (vault -44
full scenario on both builds, vault -87 scenario). Each step has an expected outcome per gate combination;
"pass" means the outcome matched, including expected rejections. Every landed transaction is captured with
`getTransaction` (json, jsonParsed, base64) and decoded by `py/analyze.py`. Gaps (single-gate-off runs for the
precompile, syscall, fee-model and v1 gates; mixed-binary clusters) are listed in §17.

Every command exits non-zero if anything it ran failed. The only accepted unit-test failures are tests that
fail with `ENOMEM` in the 4-thread run (the locked-memory limit of small sandboxes) and, re-run alone, pass or
fail with `ENOMEM` again; any other failure in the parallel run fails the suite even if the re-run passes. `run.sh selfcheck` checks the
two result judges (`parse_unit.py`, `summarize_e2e.py`) against synthetic passing and failing logs.

## 14. Test results

Run of 2026-12-07 at the branch head (`mldsa-tests/run.sh build` then `run.sh e2e`; release binaries, vault
built for cluster `x1-localnet`). "pass" means the step's outcome matched what the run's gate combination
should produce, including expected rejections.

### 14.1 Localnet e2e matrix

| run | row | pass | fail |
|---|---|---:|---:|
| `on` | accounts (mldsa_e2e_full) | 91 | 0 |
| `on` | tool on-v0-44 | 12 | 0 |
| `on` | tool on-v0-87 | 9 | 0 |
| `on` | tool on-v3-44 | 3 | 0 |
| `on` | tool on-v3-87 | 3 | 0 |
| `on` | vault 44-default (full) | 56 | 0 |
| `on` | vault 44-syscall (full) | 56 | 0 |
| `on` | vault 87-syscall (mldsa87) | 19 | 0 |
| `mldsa87-off` | accounts (mldsa_e2e_full) | 36 | 0 |
| `mldsa87-off` | tool m87off-v0-44 | 3 | 0 |
| `mldsa87-off` | tool m87off-v0-87 | 2 | 0 |
| `mldsa87-off` | tool m87off-v3-87 | 1 | 0 |
| `mldsa87-off` | vault 44-syscall (full) | 56 | 0 |
| `mldsa87-off` | vault 87-syscall (mldsa87) | 19 | 0 |
| `tx8k-off` | accounts (mldsa_e2e_full) | 36 | 0 |
| `tx8k-off` | tool tx8koff-v0-44 | 3 | 0 |
| `tx8k-off` | tool tx8koff-v0-87 | 3 | 0 |
| `tx8k-off` | vault 44-default (full) | 56 | 0 |
| `tx8k-off` | vault 87-syscall (mldsa87) | 19 | 0 |
| `accts-off` | accounts (mldsa_e2e_full) | 37 | 0 |
| `accts-off` | tool acctsoff-v0-44 | 3 | 0 |
| `accts-off` | tool acctsoff-v0-87 | 1 | 0 |
| `accts-off` | vault 44-syscall (full) | 56 | 0 |
| `accts-off` | vault 87-syscall (mldsa87) | 19 | 0 |
| `all-off` | accounts (mldsa_e2e_full) | 39 | 0 |
| `all-off` | checks (e2e.sh) | 1 | 0 |
| `all-off` | tool alloff-44 | 1 | 0 |
| `all-off` | tool alloff-87 | 1 | 0 |
| `all-off` | vault 44-default (full) | 56 | 0 |
| `register-on` | tool reg-on-v0-44 | 2 | 0 |
| `register-on` | tool reg-on-v0-87 | 2 | 0 |
| `register-on` | tool reg-on-v3-44 | 2 | 0 |
| `register-on` | tool reg-on-v3-87 | 2 | 0 |
| `register-mldsa87-off` | tool reg-m87off-v0-44 | 2 | 0 |
| `register-mldsa87-off` | tool reg-m87off-v0-87 | 1 | 0 |
| `register-mldsa87-off` | tool reg-m87off-v3-87 | 1 | 0 |
| **total** | | **709** | **0** |

All 462 landed transactions were captured (json, jsonParsed, base64). No validator was left running. The
`all-off` run (added after review) also checks that the validator refuses to start with genesis programs that call
`sol_mldsa_verify` while that syscall does not exist (`checks (e2e.sh)` row).

### 14.2 Unit tests, clippy, JS

`mldsa-tests/run.sh unit` (`cargo test --lib --bins --tests` of every touched workspace crate, debug, 4 test
threads; `solana-core`'s `tests/snapshots.rs` alone with 1 thread) plus the stand-alone vault and vault-CLI
crates:

| crate | passed | failed | ignored |
|---|---:|---:|---:|
| `agave-feature-set` | 303 | 0 | 0 |
| `agave-precompiles` | 42 | 0 | 0 |
| `agave-reserved-account-keys` | 4 | 0 | 0 |
| `agave-scheduling-utils` | 29 | 0 | 0 |
| `agave-transaction-view` | 99 | 0 | 0 |
| `agave-validator` | 157 | 0 | 0 |
| `solana-cost-model` | 57 | 0 | 0 |
| `solana-entry` | 25 | 0 | 0 |
| `solana-fee` | 79 | 0 | 0 |
| `solana-ledger` | 335 | 0 | 3 |
| `solana-perf` | 78 | 0 | 0 |
| `solana-rpc` | 119 | 0 | 0 |
| `solana-rpc-client` | 21 | 0 | 0 |
| `solana-runtime` | 690 | 2 | 3 |
| `solana-runtime-transaction` | 33 | 0 | 0 |
| `solana-streamer` | 74 | 0 | 0 |
| `solana-svm-feature-set` | 0 | 0 | 0 |
| `solana-syscalls` | 78 | 0 | 0 |
| `solana-test-validator` | 9 | 0 | 0 |
| `x1-mldsa-account` | 34 | 0 | 1 |
| `x1-mldsa-cli` | 60 | 0 | 1 |
| `x1-mldsa-program` | 15 | 0 | 0 |
| `x1-mldsa-verify` | 17 | 0 | 0 |
| `solana-core` | 661 | 0 | 4 |
| `x1-mldsa-vault` (default build) | 35 | 0 | 0 |
| `x1-mldsa-vault` (syscall build) | 34 | 0 | 0 |
| `x1-mldsa-vault-cli` | 3 | 0 | 0 |
| **total** | **3,091** | **2** | **12** |

The 2 failures are known-OK: 14 snapshot tests in `solana-runtime` (`accounts_lt_hash::tests::test_snapshots*`,
`test_verify_accounts_lt_hash_at_startup*`, `snapshot_bank_utils::tests::*snapshot*`) failed in the 4-thread run with
`ENOMEM` (the sandbox's locked-memory limit for io_uring). Re-run with 1 thread, 12 passed and are counted as passed;
2 (`test_bank_fields_from_snapshot::storageaccess_file_expects`, `test_incremental_snapshots_handle_zero_lamport_accounts`)
failed with `ENOMEM` again and are the 2 failures above. v4.1 fails them identically in this sandbox. `unit.sh` exited 0.
Benches need nightly and are not built.

* **clippy** `-D warnings` (`--lib --bins --tests --examples` on the workspace crates, the vault in both builds, the
  vault CLI and `localnet-tool`): clean.
* **JS** `npm test` in `tools/mldsa-js`: 37 / 37 passed.
* **rustfmt** (stable): the ML-DSA files are formatted; 3 files outside this work (`cli/src/address_lookup_table.rs`,
  `local-cluster/src/integration_tests.rs`, `rpc/src/rpc_subscriptions.rs`) differ only under stable rustfmt, as
  the repository's `rustfmt.toml` needs nightly.

## 15. Identifying ML-DSA transactions on chain

What to look for (all values from the run in §14):

* **Precompile verify:** an instruction with program id `MLDSASigVerify11111111111111111111111111111` and no
  accounts; data byte 0 = number of records, byte 2 = parameter set (`0x2C` = 44, `0x57` = 87). Precompiles
  do not log and consume 0 CU; the fee shows the per-signature price.
* **Native ML-DSA signer:** an instruction to `MLDSAAccountAuth111111111111111111111111111`; the signer's
  signature (base58 in `transaction.signatures`) decodes to 64 bytes ending in `<scheme> 78 31 6d 6c 64 73 61`
  ("x1mldsa"), scheme 1 = ML-DSA-44, 3 = ML-DSA-87. Auth data byte 3 is the scheme; the entry's public key
  re-derives the signer address.
* **Syscall verify:** an instruction to a program that calls `sol_mldsa_verify` (verify-example logs
  `Program log: ML-DSA signature verified`); the transaction carries the signature and message but no public
  key, which sits in a registered key account. CU consumed ~14,970 (-44) / ~38,974 (-87) for a 32-byte
  message; the signature length (2,420 / 4,627 bytes) shows the level.
* **Vault:** an instruction to the vault program id; data byte 0 = tag (1 Transfer … 6 Cancel), byte 1 =
  mode, bytes 2..10 = `valid_until_slot`, the signature is the last 2,420 / 4,627 bytes (mode 0); logs
  `Program log: mldsa-vault: …`. A syscall-build action uses ~16,000–20,000 CU (-44) or ~40,000–42,000 CU (-87);
  the default build uses ~0.7–1.07M CU.
* **8 KB v1:** `version: 1` and a wire size above 4,096 bytes (base64 length > 5,464).

All 462 landed transactions of the run in §14 were fetched with `getTransaction` in `json`, `jsonParsed` and
`base64` encodings and decoded by `mldsa-tests/py/analyze.py`; `mldsa-tests/py/onchain_guide.py` groups them by type.
"landed ok / total" counts successful vs all landed transactions of that type (failed ones are the expected
rejections of the test matrix). Size, fee and CU are from the first successful example. Keys other than
well-known program ids are shortened; long values are truncated.

| transaction type | level | landed ok / total | size (B) | fee (lamports) | CU |
|---|---|---|---|---|---|
| ML-DSA precompile verify | – | 0 / 1 | 184 | 144,000 | 0 |
| ML-DSA precompile verify | 44 | 5 / 8 | 3,970 | 144,000 | 0 |
| ML-DSA precompile verify | 87 | 2 / 5 | 7,457 | 417,530 | 0 |
| mldsa-vault (default build) Cancel | 44 | 3 / 6 | 2,646 | 14,000,000 | 703,916 |
| mldsa-vault (default build) Create | 44 | 6 / 9 | 1,563 | 14,000,000 | 266,884 |
| mldsa-vault (default build) Prepare | 44 | 24 / 24 | 217 | 14,000,000 | 587,116 |
| mldsa-vault (default build) RevertRotate | 44 | 0 / 9 | 216 | 14,000,000 | 736 |
| mldsa-vault (default build) RotateKey | 44 | 6 / 6 | 3,959 | 14,000,000 | 1,066,143 |
| mldsa-vault (default build) SetPolicy | 44 | 6 / 6 | 2,776 | 14,000,000 | 704,011 |
| mldsa-vault (default build) Transfer | 44 | 12 / 48 | 2,687 | 14,000,000 | 704,353 |
| mldsa-vault (default build) Transfer (precompile mode) + ML-DSA precompile | 44 | 1 / 1 | 4,230 | 14,145,260 | 3,635 |
| mldsa-vault (default build) TransferToken | 44 | 3 / 12 | 2,786 | 14,000,000 | 718,782 |
| mldsa-vault (syscall build) Cancel | 44 | 3 / 6 | 2,646 | 2,000,000 | 16,154 |
| mldsa-vault (syscall build) Cancel | 87 | 2 / 3 | 4,853 | 2,007,490 | 40,373 |
| mldsa-vault (syscall build) Create | 44 | 6 / 9 | 1,563 | 2,000,000 | 7,989 |
| mldsa-vault (syscall build) Create | 87 | 4 / 4 | 2,843 | 2,000,000 | 14,620 |
| mldsa-vault (syscall build) Prepare | 44 | 24 / 24 | 217 | 2,000,000 | 650 |
| mldsa-vault (syscall build) Prepare | 87 | 4 / 4 | 217 | 2,000,000 | 544 |
| mldsa-vault (syscall build) RevertRotate | 44 | 0 / 9 | 216 | 2,000,000 | 749 |
| mldsa-vault (syscall build) RotateKey | 44 | 6 / 6 | 3,959 | 2,000,000 | 17,339 |
| mldsa-vault (syscall build) RotateKey | 87 | 2 / 3 | 7,446 | 2,033,420 | 41,980 |
| mldsa-vault (syscall build) SetPolicy | 44 | 6 / 6 | 2,776 | 2,000,000 | 16,821 |
| mldsa-vault (syscall build) SetPolicy | 87 | 2 / 3 | 4,983 | 2,008,790 | 40,821 |
| mldsa-vault (syscall build) Transfer | 44 | 12 / 52 | 2,687 | 2,000,000 | 17,242 |
| mldsa-vault (syscall build) Transfer | 87 | 4 / 18 | 4,894 | 2,007,900 | 41,237 |
| mldsa-vault (syscall build) Transfer (precompile mode) + ML-DSA precompile | 44 | 3 / 3 | 4,230 | 2,145,260 | 3,687 |
| mldsa-vault (syscall build) Transfer (precompile mode) + ML-DSA precompile | 87 | 2 / 3 | 7,717 | 2,420,130 | 3,693 |
| mldsa-vault (syscall build) TransferToken | 44 | 3 / 12 | 2,786 | 2,000,000 | 20,183 |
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

Selected excerpts (the full set of 41 types is in the test results, `analysis/onchain-identification.md`):

#### ML-DSA precompile verify, ML-DSA-44

Run `on`, `on-v0-44:precompile`, slot 435, v1, 3,970 bytes, fee 144,000, CU 0, status ok.

* ix 0: **MLDSASigVerify11111111111111111111111111111** — mldsa-precompile (num_signatures=1, padding=0, data_len=3788)
  * record: parameter_set=44, sig 2420 B @ 1336 (ix 65535), pk 1312 B @ 24 (ix 65535), msg 32 B @ 3756 (ix 65535), ctx 0 B

```json
{
 "slot": 435,
 "version": 1,
 "transaction": {
  "signatures": [
   "4x4sM8Ewft8P…453Hjdas (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "2TQx..VEg8",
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

Run `on`, `on-v0-87:precompile`, slot 448, v1, 7,457 bytes, fee 417,530, CU 0, status ok.

* ix 0: **MLDSASigVerify11111111111111111111111111111** — mldsa-precompile (num_signatures=1, padding=0, data_len=7275)
  * record: parameter_set=87, sig 4627 B @ 2616 (ix 65535), pk 2592 B @ 24 (ix 65535), msg 32 B @ 7243 (ix 65535), ctx 0 B

```json
{
 "slot": 448,
 "version": 1,
 "transaction": {
  "signatures": [
   "65mjVfPMCkrt…bVCbx4Jk (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "6ryL..iKnh",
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
  * auth entry: signer_index=0, scheme=1 (ML-DSA-44), pk 1312 B, sig 2420 B, address 9oV5..gnp3 re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0178316d6c647361` (scheme 1, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 27,
 "version": 1,
 "transaction": {
  "signatures": [
   "z37gygc7Nhm1…tEJviSpY (87 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "9oV5..gnp3",
    "4N5w..iAcZ",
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
     "data": "LjXKnZDFcVuC7Ycx…rqZdb5Cc (5101 chars)"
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

Run `on`, `87-T2`, slot 218, v1, 7,487 bytes, fee 419,330, CU 150, status ok.

* ix 0: **11111111111111111111111111111111** — system (data_len=12, sys_ix=2)
* ix 1: **MLDSAAccountAuth111111111111111111111111111** — mldsa-account-auth (num_entries=1, version=1, data_len=7223)
  * auth entry: signer_index=0, scheme=3 (ML-DSA-87), pk 2592 B, sig 4627 B, address CwMc..CSwd re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0378316d6c647361` (scheme 3, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 218,
 "version": 1,
 "transaction": {
  "signatures": [
   "2ZkQwMssbsmy…yZEQUiba (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "CwMc..CSwd",
    "4N5w..iAcZ",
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
     "data": "RCiLMXis27AzdZes…rucXk2vX (9863 chars)"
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

Run `on`, `87-T6`, slot 222, v1, 7,583 bytes, fee 420,290, CU 150, status ok.

* ix 0: **11111111111111111111111111111111** — system (data_len=12, sys_ix=2)
* ix 1: **MLDSAAccountAuth111111111111111111111111111** — mldsa-account-auth (num_entries=1, version=1, data_len=7223)
  * auth entry: signer_index=0, scheme=3 (ML-DSA-87), pk 2592 B, sig 4627 B, address CwMc..CSwd re-derived with bump 255
* signature slot 0: marker, bytes 56..64 = `0378316d6c647361` (scheme 3, then ASCII "x1mldsa"); commitment matches the auth signature: True

```json
{
 "slot": 222,
 "version": 1,
 "transaction": {
  "signatures": [
   "2ubWzW52ZwGi…YVy1wdLL (88 chars)",
   "5X2x8bXSDkZw…LbuFfYs6 (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 2
   },
   "accountKeys": [
    "CwMc..CSwd",
    "4N5w..iAcZ",
    "DUN6..PDvt",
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
     "data": "RCiLMXis27AzdZes…sTvgKj7Z (9863 chars)"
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

Run `on`, `on-v0-44:syscall-only`, slot 442, v1, 2,668 bytes, fee 400,000, CU 14,970, status ok.

* ix 0: **54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU** — verify-example Verify (sol_mldsa_verify) (tag=1, data_len=2453, sig_plus_msg=2452)

```json
{
 "slot": 442,
 "version": 1,
 "transaction": {
  "signatures": [
   "34ipY8ru8YUK…bU64cC5B (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "2TQx..VEg8",
    "54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU",
    "6oPh..Cj89"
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

Run `on`, `on-v0-87:syscall-only`, slot 452, v1, 4,875 bytes, fee 1,007,710, CU 38,974, status ok.

* ix 0: **54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU** — verify-example Verify (sol_mldsa_verify) (tag=1, data_len=4660, sig_plus_msg=4659)

```json
{
 "slot": 452,
 "version": 1,
 "transaction": {
  "signatures": [
   "5vuqmfW5isSb…7yDcKcxn (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 2,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "6ryL..iKnh",
    "54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU",
    "7Y2j..qzxc"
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

#### mldsa-vault (syscall build) Transfer, ML-DSA-44

Run `on`, `vault-on-44-syscall:8`, slot 534, v1, 2,687 bytes, fee 2,000,000, CU 17,242, status ok.

* ix 0: **5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW** — mldsa-vault Transfer (tag=1, data_len=2438, mode=0, mode_name=inline signature, valid_until_slot=1133, sig_len=2420, level=44, fields_plus_sig=2428)

```json
{
 "slot": 534,
 "version": 1,
 "transaction": {
  "signatures": [
   "o1ii679UJwjR…oyrs3Jeq (87 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "3UBZ..PVQz",
    "CAwF..SiGP",
    "HMnp..qfWs",
    "5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW"
   ],
   "transactionConfig": {
    "computeUnitLimit": 200000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 4194304,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 3,
     "accounts": [
      0,
      2,
      1
     ],
     "data": "2ZVCpwL6skoE87Hy…cBnPxdU7 (3329 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 2000000,
  "computeUnitsConsumed": 17242,
  "costUnits": 19503,
  "logMessages": [
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW invoke [1]",
   "Program log: mldsa-vault: transfer 1000000000 lamports, nonce 0",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW consumed 17242 of 200000 compute units",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW success"
  ]
 }
}
```

#### mldsa-vault (syscall build) Transfer, ML-DSA-87

Run `on`, `vault-on-87-syscall:6`, slot 596, v1, 4,894 bytes, fee 2,007,900, CU 41,237, status ok.

* ix 0: **5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW** — mldsa-vault Transfer (tag=1, data_len=4645, mode=0, mode_name=inline signature, valid_until_slot=1195, sig_len=4627, level=87, fields_plus_sig=4635)

```json
{
 "slot": 596,
 "version": 1,
 "transaction": {
  "signatures": [
   "4hkThFvbnWyW…N2bbCHTC (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 1,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "Hbiq..gjCN",
    "3tkp..zdcU",
    "A5pH..3Vc1",
    "5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW"
   ],
   "transactionConfig": {
    "computeUnitLimit": 200000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 4194304,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 3,
     "accounts": [
      0,
      2,
      1
     ],
     "data": "2cTepVTspkCPQ5Qd…oMozR8Pq (6343 chars)"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 2007900,
  "computeUnitsConsumed": 41237,
  "costUnits": 44042,
  "logMessages": [
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW invoke [1]",
   "Program log: mldsa-vault: transfer 1000000000 lamports, nonce 0",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW consumed 41237 of 200000 compute units",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW success"
  ]
 }
}
```

#### mldsa-vault (syscall build) Transfer (precompile mode) + ML-DSA precompile, ML-DSA-87

Run `on`, `vault-on-87-syscall:11`, slot 600, v1, 7,717 bytes, fee 2,420,130, CU 3,693, status ok.

* ix 0: **MLDSASigVerify11111111111111111111111111111** — mldsa-precompile (num_signatures=1, padding=0, data_len=7381)
  * record: parameter_set=87, sig 4627 B @ 24 (ix 65535), pk 2592 B @ 4651 (ix 65535), msg 138 B @ 7243 (ix 65535), ctx 0 B
* ix 1: **5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW** — mldsa-vault Transfer (tag=1, data_len=18, mode=1, mode_name=precompile introspection, valid_until_slot=1199, fields_plus_sig=8)

```json
{
 "slot": 600,
 "version": 1,
 "transaction": {
  "signatures": [
   "3QBCvRkKBDkc…gJq838t5 (88 chars)"
  ],
  "message": {
   "header": {
    "numReadonlySignedAccounts": 0,
    "numReadonlyUnsignedAccounts": 3,
    "numRequiredSignatures": 1
   },
   "accountKeys": [
    "Hbiq..gjCN",
    "3tkp..zdcU",
    "A5pH..3Vc1",
    "MLDSASigVerify11111111111111111111111111111",
    "Sysvar1nstructions1111111111111111111111111",
    "5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW"
   ],
   "transactionConfig": {
    "computeUnitLimit": 200000,
    "heapSize": null,
    "loadedAccountsDataSizeLimit": 4194304,
    "priorityFee": null
   },
   "instructions": [
    {
     "programIdIndex": 3,
     "accounts": [],
     "data": "AeHDkmPzE7Qnajq2…KNsV5mJP (10079 chars)"
    },
    {
     "programIdIndex": 5,
     "accounts": [
      0,
      2,
      1,
      4
     ],
     "data": "3RStXKFm8pJTgz8aHbgrrJJj"
    }
   ]
  }
 },
 "meta": {
  "err": null,
  "fee": 2420130,
  "computeUnitsConsumed": 3693,
  "costUnits": 45586,
  "logMessages": [
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW invoke [1]",
   "Program log: mldsa-vault: transfer 1000000000 lamports, nonce 1",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW consumed 3693 of 200000 compute units",
   "Program 5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW success"
  ]
 }
}
```

## 16. Upgrade and activation plan

1. **Release.** Ship this combined release (it contains #62, #63, #64, #65, #66, #67, #68, #69 and #70 together;
   no release may contain the precompile or the syscall without the #66 fee/cost rules and the #70 level gate).
2. **Wait** until every validator on the cluster runs it. All gates stay inactive until then, on mainnet,
   testnet and every long-lived devnet (release rule; F-1, §3).
3. **Activate**, one epoch or more apart, checking metrics in between:
   1. `enable_tx_v1` with (or after) `enable_mldsa_fee_model`;
   2. `enable_mldsa_precompile`, and `enable_mldsa_verify_syscall` with it or later;
   3. `enable_mldsa_accounts`;
   4. `enable_tx_v1_8k`;
   5. `enable_mldsa_87` (with or after accounts and 8 KB).
4. **Deploy the vault** (`--features syscall` build, built with the cluster's `X1_MLDSA_VAULT_CLUSTER`, under
   a program key the team controls; `BRh9YB57…88cJm` in `programs/mldsa-vault/src/lib.rs` is a placeholder id
   whose keypair lives on a dev box), then make it immutable or hand its upgrade authority to a PQ-controlled
   key. Once any ML-DSA-87 vault exists, never redeploy the default build (§11).
5. **Feature keys** are dev-team keys held off-repo; rotate them, and the placeholder vault program id, before
   any public cluster.

**What changes with the binary, not with a gate.** Every consensus change is gated: with all gates inactive a
validator computes the same bank hashes, fees and block costs as one without this release. Some non-consensus
behaviour changes as soon as the binary runs: TPU and TPU-forward QUIC streams accept up to 8,192 bytes (oversized
packets are dropped later, by gate, in sigverify) with a per-connection limit on transactions over 1,232 bytes;
`x1_mldsa_verify::init` aborts start-up if the linked AWS-LC version or its self-check is wrong; and Ed25519
signature checks go through `x1_mldsa_account::check_transaction_signatures`, which runs the same per-signer
`Signature::verify` as before for transactions without an ML-DSA marker slot.

**Gates that changed meaning in place.** `enable_tx_v1` (v4.1 base) now selects the v1 fee rules, and
`enable_mldsa_precompile` / `enable_mldsa_verify_syscall` now reject level 87 until `enable_mldsa_87`. Binaries with
and without this release disagree as soon as one of them is active, so safety rests on the release rule: none of
the three may be active on any cluster before every validator runs this release. Confirm that against mainnet and
testnet before deploying the binary.

Every price is enforced in code from the moment its gate is active, so no activation order opens a cheap
window. Rolling back a gate is not possible once it is active; rolling back the binary is only safe while all
ML-DSA gates are inactive.

## 17. Known limits

* One native ML-DSA signer per transaction (more would allow replay by re-signing); ML-DSA multisig needs a
  program (syscall) or a signature-independent dedup key (future work).
* ML-DSA-65: precompile and syscall only.
* Every ML-DSA-87 transaction that carries a signature needs 8 KB transactions (the signature alone is 4,627
  bytes; a syscall verify of a 32-byte message is 4,875 bytes). Only a program that reads a stored signature
  from account data could stay under 4,096 bytes.
* Vault: a `RotateKey` between ML-DSA-44 and ML-DSA-87 is refused (no in-place level upgrade); the default build
  cannot serve ML-DSA-87 vaults, so the switch to the `syscall` build is one-way once one exists (§11).
* **Block byte budget is cheap to fill (follow-up, inherited from #63).** Only bytes above 4,096 are surcharged.
  Once `enable_tx_v1_8k` is active, 4,096 minimum-fee transactions of 4,096 bytes (1,500 lamports each,
  6,144,000 lamports ≈ 0.006 XNT in base fees) fill the 16 MiB `MAX_BLOCK_TX_BYTES` budget, while filling the
  block compute limit at 10 lamports/CU costs 0.6 XNT (60M CU; 1 XNT at 100M CU). Normal fee payers still
  outrank such transactions in the scheduler, so an attacker has to add priority fees, but bytes remain the
  cheapest block resource, and a byte-full block is reported as `WouldExceedMaxBlockCostLimit`. Fee semantics are
  unchanged in this release; before activating `enable_tx_v1_8k`, either price every v1 byte (a small per-byte
  term below 4,096) or include bytes in the scheduler's priority, and add a byte-full metric.
* Not every gate combination has a localnet run: the matrix turns `enable_mldsa_87`, `enable_tx_v1_8k` and
  `enable_mldsa_accounts` off one at a time and all ML-DSA gates off together (§13). Single-gate-off runs for
  `enable_mldsa_precompile`, `enable_mldsa_verify_syscall`, `enable_mldsa_fee_model` and `enable_tx_v1`, and a
  mixed-binary run (base binary next to this one), are covered only by unit and bank tests.
* The vault default build is ML-DSA-44 only and expensive (~0.7M CU/action); `mldsa-cli vault` and the JS
  vault builders handle ML-DSA-44 only.
* Legacy/v0 transactions stay at 1,232 bytes; there are no lookup tables in v1.
* AWS-LC is used on x86_64 only; other architectures use RustCrypto. Do not mix backends on a cluster while
  ML-DSA gates are active without the differential tests passing for both.
* Consensus signatures (votes, identity, gossip, shreds) are unchanged (Ed25519).
* Hardware-wallet support does not exist yet.

## 18. Related documents

* [`WHITEPAPER.md`](WHITEPAPER.md) — rationale, threat model, migration.
* [`native-accounts.md`](native-accounts.md) — native-account design notes and risks.
* [`mldsa-87.md`](mldsa-87.md) — ML-DSA-87 decisions, price method, sizes, block byte cap.
* [`rollout.md`](rollout.md) — gates, v1 fee rules, release rule.
* [`DESIGN.md`](DESIGN.md) — precompile specification.
* [`WALLET_API.md`](WALLET_API.md) — wallet integration notes.
* `programs/mldsa-vault/README.md`, `tools/mldsa-cli/README.md`, `tools/mldsa-js/README.md`, `mldsa-tests/README.md`.
