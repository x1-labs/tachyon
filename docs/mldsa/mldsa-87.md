# ML-DSA-87 (`enable_mldsa_87`)

ML-DSA-87 (FIPS 204, NIST category 5) next to ML-DSA-44 in every place where
ML-DSA is accepted: the precompile, `sol_mldsa_verify` and registered keys,
native ML-DSA accounts (address, auth instruction, signing payload, sigverify,
replay, `Bank::verify_transaction`, RPC), the fee model, the cost model and
`getFeeForMessage`, and the tooling (`x1-mldsa-account` builder and smoke
example, `mldsa-cli`, `mldsa-js`).

ML-DSA-87 is the **default level of the tooling**: `builder::DEFAULT_PARAMETER_SET` (`from_seed_87`; there is no level-less `from_seed`) in the Rust SDK,
`DEFAULT_PARAMETER_SET = 87` in `mldsa-js`, `mldsa-cli keygen` / `verify --param` and the wallet API all
default to 87. ML-DSA-44 is an explicit option (`from_seed_44`, `new MlDsaKeypair(44, seed)`,
`--param 44`).

Everything is behind a new feature gate:

| gate | id |
|---|---|
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` |

The X1 dev team generated this key. The keypair is kept off-repo, and only
the public key is committed. The team rotates it like the other X1 gate keys
before any public release (see `rollout.md`).

A native ML-DSA-87 transaction is larger than 4,096 bytes, so it also needs
`enable_tx_v1_8k`. v1 messages are priced under the X1 v1 fee rules once
`enable_x1_tx_v1_fees` (or an ML-DSA fee gate) is active. The full gate table
with ids is in `rollout.md`.

ML-DSA-44 is byte-for-byte unchanged in addresses, wire format, signing
payload, prices and test vectors. ML-DSA-65 is unchanged in the precompile
and the syscall. Native accounts support ML-DSA-44 and ML-DSA-87 only.

## Design decisions

### Scheme tags

The scheme tag sits in the marker slot and in the auth entry:

| tag | scheme | native accounts |
|---|---|---|
| 1 | ML-DSA-44 | yes (`enable_mldsa_accounts`) |
| 2 | reserved for ML-DSA-65 | rejected (`UnsupportedScheme`) |
| 3 | ML-DSA-87 | yes (`enable_mldsa_accounts` + `enable_mldsa_87`) |

### Address

The address keeps the v2 off-curve derivation. The parameter-set byte is the
domain separator between levels:

`sha256("x1-mldsa-account-v2" || 87 || ml_dsa_87_public_key || [bump])`

- The same seed gives unrelated ML-DSA-44 and ML-DSA-87 addresses.
- An ML-DSA-87 key presented as ML-DSA-44 (or the other way round) derives a
  different address. Such a transaction fails with `AddressMismatch` before
  any ML-DSA verification.
- Vectors: `vectors_87` in `mldsa-account/tests/native-address-v2-vectors.json`.
  The same file is copied to `tools/mldsa-cli/testdata/`, and `mldsa-js` reads
  it. The `vectors` (ML-DSA-44) entries are unchanged.

### Auth entry

An ML-DSA-87 auth entry is `signer_index u8 | scheme u8 | pk (2592) | sig (4627)`,
which is 7,221 bytes. With the 2-byte header, the auth data is 7,223 bytes.

- There is still exactly one entry and one ML-DSA signer per transaction.
- The parser takes the entry size from the scheme byte.
- An unknown scheme, a reserved scheme or a length mismatch is a structural
  error.

### Signing context (decision)

Both levels sign with the same context, `"x1-mldsa-account-v1"`, over the
same payload: the serialized v1 message with every auth signature byte zeroed.

A per-level context is not needed, because the level is already bound three
ways:

1. **Signed bytes.** The payload contains the entry's scheme byte and its
   full public key, both still present after the signature bytes are zeroed.
2. **Address.** The address hashes the level byte, so a cross-level
   substitution changes the address and fails `derive_address(pk) == account_keys[i]`.
3. **Key and signature sizes.** ML-DSA-44 and ML-DSA-87 keys and signatures
   differ in size and cannot be parsed as each other.

Keeping one context means wallets and verifiers use a single constant. The
tooling also keeps the ML-DSA-44 signing path exactly as it was.

These negative cross-level tests exist:

- `mldsa-account` `test_wrong_level_87`: an ML-DSA-87 signature under an
  ML-DSA-44 tag, and a mismatched key or level.
- `mldsa-cli` and `mldsa-js` verify tests.
- The precompile and syscall reject a public key or signature of the wrong
  length for the declared level.

## Gate behaviour

| object | `enable_mldsa_87` off | on |
|---|---|---|
| Precompile record with parameter set 87 | instruction fails (`InvalidDataOffsets`); **a change from #62, which accepted it** | verified |
| `sol_mldsa_verify` level 87 | returns `InvalidParameterSet` (1) after base + variable cost, before any length check; **a change from #66, which verified it** | verified, plus 24,000 CU |
| Registered key, verify-example `Register` level 87 | `Custom(1)` (the program probes the syscall, for level 87 only) | registered |
| Native signer slot with tag 3 | sigverify drops it; bank / replay `SignatureFailure` (no fee); RPC `InvalidParams` "transaction has a native ML-DSA-87 signer but feature enable_mldsa_87 (…) is not active" | verified |
| Auth instruction with a scheme-3 entry | instruction fails (`InvalidInstructionDataSize`) | structure re-checked |
| Fee and cost of ML-DSA-87 signatures | priced like ML-DSA-44 (as before the gate) | per-level price (below) |

With the gate off, ML-DSA-44 and ML-DSA-65 behave exactly as before, and
pricing stays exactly as before.

**ML-DSA-87 is not "as before" with the gate off.** #62 (precompile) and #66
(`sol_mldsa_verify`) accepted parameter set 87 under their own gates. This PR
rejects it until `enable_mldsa_87` is active, because the owner asked for
ML-DSA-87 behind a new gate.

- Every ML-DSA gate, including `enable_mldsa_precompile`,
  `enable_mldsa_verify_syscall` and `enable_mldsa_87`, has a new id in the
  combined release, so a gate activated under an id of #62 or #66 can never
  select this behavior. (`enable_tx_v1` keeps its id but changes meaning,
  see `rollout.md`.)
- The release rule in `rollout.md` still applies: no gate is activated on
  any cluster until every validator runs the combined release.
- Tests pin the gate-off rejection: `precompiles` `test_mldsa_87_feature_gate`,
  `syscalls` `test_syscall_mldsa_verify_87_gate`, and the bank test
  `test_mldsa_verify_syscall_mldsa_87` (v0 and v3).

Native tag 3 was rejected before #70 as well (`UnsupportedScheme`), and
it is still rejected with the gate off (`MlDsa87Disabled`). Both map to
`SignatureFailure` on every verifying path.

One difference appears on paths that skip signature verification, such as
replay with verification disabled and test helpers. There, a tag-3
transaction is now rejected in `check_transactions` with `SignatureFailure`
(no fee). Before, it reached execution and failed in the auth precompile,
paying a fee. Verifying validators agree either way. Ledger tools that replay
without verification across the binary change can see the different result.

The verify-example `Register` instruction calls `sol_mldsa_verify` (the gate
probe) only for an ML-DSA-87 key. ML-DSA-44 registration does not call the
syscall and costs what it did before (~760 CU; bank test
`test_mldsa_verify_syscall_mldsa_87` asserts < 2,000).

## Price per level

The constants are defined in one place, `x1-mldsa-program`:

| constant | value |
|---|---|
| `MLDSA_VERIFY_COMPUTE_UNITS` (ML-DSA-44, ML-DSA-65) | 14,400 CU = 144,000 lamports |
| `MLDSA_87_VERIFY_COMPUTE_UNITS` = 14,400 × 8 / 3 | 38,400 CU = 384,000 lamports |
| `MLDSA_87_EXTRA_COMPUTE_UNITS` | 24,000 CU |
| `verify_compute_units(parameter_set, enable_mldsa_87)` | per-level lookup |

These constants are used by:

- **Fee model** (`solana-fee`):
  - Precompile: declared signatures × 14,400, plus 24,000 per parameter-set-87
    record.
  - Native signer: `x1_mldsa_account::AuthSignatureCount::compute_units`.
  - `getFeeForMessage` and simulation go through the same function.
- **Cost model:** `block_cost_limits::MLDSA_87_VERIFY_COST` =
  `x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS`, with counters
  `num_mldsa_87_instruction_signatures` and `num_mldsa_87_account_signatures`
  in `solana-runtime-transaction`.
- **Syscall:** `MLDSA_VERIFY_SYSCALL_87_EXTRA_COST`.

### Method

`cargo run --release -p agave-precompiles --example mldsa_verify_bench` was
run on one core with the AWS-LC backend, the one in use. Each row cycles 64
distinct keys and signatures over 60 timed batches; the tables give the
median per verify.

| row | run 1 | run 2 | run 3 | run 4 |
|---|---|---|---|---|
| ML-DSA-44 verify (32 B) | 26.0 µs | 26.9 µs | 26.4 µs | 26.5 µs |
| ML-DSA-87 verify (32 B) | 68.1 µs | 64.8 µs | 69.9 µs | 69.0 µs |
| ratio | 2.62 | 2.41 | 2.65 | 2.60 |
| ML-DSA-44 account path (ctx, 4,000 B msg) | 33.8 | 33.3 | 34.5 | 34.3 |
| ML-DSA-87 account path (ctx, 7,400 B msg) | – | – | 87.4 | 84.2 |
| ratio | | | 2.53 | 2.45 |
| ed25519 precompile verify (32 B) | 42.9 | 44.1 | 46.6 | 47.4 |

The precompile rows match the plain-verify rows to within 1 µs
(ML-DSA-87: 67.6 / 67.9 / 69.1 / 68.3 µs).

The earlier RustCrypto measurement gave a 2.24× ratio (123.2 vs 276.5 µs,
`x1-mldsa-bench`).

The ML-DSA-87 price keeps the existing ML-DSA-44 price and scales it by a
ratio rounded **up** from the highest measurement: 8/3 ≈ 2.67, against a
maximum measured ratio of 2.65.

- ML-DSA-44 stays the anchor, so it is not repriced.
- The existing 14,400-CU ML-DSA-44 price is already above its measured cost
  (~26 µs, about 0.6× an Ed25519 verify).
- So ML-DSA-87 at 38,400 CU is over-priced by the same margin, never under.

### Worked fee

A native ML-DSA-87 transfer is 7,487 bytes. With all gates on, the fee is:

| part | lamports |
|---|---|
| (150 system + 38,400) CU × 10 | 385,500 |
| v1 size surcharge: (7,487 − 8 config bytes − 4,096) × 10 | 33,830 |
| **total** (= `getFeeForMessage` = simulation fee) | **419,330** |

The surcharge counts the billable size above 4,096 bytes. The `solana-fee`
test `test_native_transfer_fee_per_level` and the bank test
`test_mldsa_87_native_account_transfer` check the total against
`get_fee_for_message`, the simulation fee and the balance change.

The ML-DSA-44 native transfer is unchanged: (150 + 14,400) × 10 = 145,500
lamports, with no surcharge (4,000 bytes).

## Sizes (4,096 / 8,192)

| transaction | bytes | `enable_tx_v1` (4,096) | `enable_tx_v1_8k` (8,192) |
|---|---|---|---|
| native ML-DSA-44 transfer | 4,000 | fits | fits |
| native ML-DSA-44 + Ed25519 co-signer (hybrid; size depends on the instructions: 4,096 with one Ed25519 → new-account transfer, 4,114 in the `mldsa-account` test, 4,146 with two transfers) | 4,096–4,146 | too large | fits |
| ML-DSA-44 precompile verify + send | 3,970 | fits | fits |
| native ML-DSA-87 transfer | 7,487 | too large | fits (705 bytes headroom) |
| native ML-DSA-87 + Ed25519 co-signer (hybrid; 7,583 in the e2e run, 7,601 in the `mldsa-account` test) | 7,583–7,601 | too large | fits |
| ML-DSA-87 precompile verify (7,275 B instruction data, one Ed25519 payer) | 7,457 | too large | fits |
| `sol_mldsa_verify` level 87 (signature + 32-byte message, key in account) | 4,875 | too large | fits |

With `enable_tx_v1_8k` off, every ML-DSA-87 transaction above is rejected as
too large (`SanitizeFailure` at the bank, dropped at sigverify, RPC "too
large"). ML-DSA-44 at up to 4,096 bytes is unaffected.

These boundaries are tested:

- 4,096 / 4,097 / 8,192 / 8,193 bytes: `solana-perf`, `solana-rpc`,
  `solana-fee`, `mldsa-cli` and `mldsa-js`.

## Block byte cap

`MAX_BLOCK_TX_BYTES` (16 MiB) bounds the v1 bytes per block. It applies from
`enable_tx_v1` (and therefore also with `enable_tx_v1_8k`) and counts only the
wire size of v1 transactions; legacy and v0 transactions count 0, so replay of
blocks that were valid before is unaffected.
`cost_tracker::test_block_tx_bytes_limit_mldsa_87_block`
checks it with real ML-DSA-87 transfers:

- **Byte budget alone:** 2,237 transfers fit and the next one gets
  `WouldExceedBlockTxBytesLimit`. The cost tracker charges v1 transactions an
  upper bound of the wire size, 7,499 bytes here.
- **Default limits:** the block compute limit binds first, at 1,410 transfers
  (about 10.6 MB), because of the 38,400-CU signer price. The byte cap is not
  the binding constraint for ML-DSA-87 and needs no change.

## Known limits

- There is one ML-DSA signer per transaction (unchanged,
  `MAX_AUTH_ENTRIES = 1`). A transaction with an ML-DSA-87 signer cannot also
  carry a second native ML-DSA signer.
- Re-signing protection is the same at both levels: a processed native
  ML-DSA transaction is keyed on its signing payload in the status cache, so
  a re-signed copy is rejected `AlreadyProcessed`. The SDKs sign
  deterministically; wallets resend the same signed bytes and never re-sign.
- ML-DSA-65 native accounts are not supported. Tag 2 is reserved.
- `enable_mldsa_87` gates all three entry points (precompile, syscall,
  native) together. They cannot be activated separately.
