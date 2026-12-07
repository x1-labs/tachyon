# ML-DSA feature rollout

Four X1 feature gates are involved in ML-DSA support:

| gate | what it does |
|---|---|
| `enable_tx_v1` | v1 (SIMD-0385) transactions, up to 4,096 bytes |
| `enable_mldsa_precompile` | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures |
| `enable_mldsa_fee_model` | prices ML-DSA signatures at 14,400 CU each, prices a v1 transaction's non-builtin instructions from its `TransactionConfig.compute_unit_limit`, and sets a 1,500-lamport minimum fee |
| `enable_mldsa_verify_syscall` | the `sol_mldsa_verify` syscall (public key read from account data) |

## Required order

1. `enable_tx_v1`.
2. **`enable_mldsa_fee_model` no later than `enable_mldsa_precompile`.** Activate it in the same epoch or an earlier one.
3. `enable_mldsa_verify_syscall` at the same time as the precompile, or later.

Why the fee model must not trail the precompile:

- **Block cost.** It charges 14,400 CU per ML-DSA signature as soon as the precompile is active, whatever the fee-model state. So blocks cannot be packed with unmetered verifications.
- **v1 compute-unit limit.** Without the fee model, a v1 transaction's `compute_unit_limit` is not priced. Every non-builtin instruction is charged the 200,000-CU default, but the transaction may run with a configured limit of up to 1,400,000 CU.
- **Compute-budget instructions.** Before either ML-DSA gate is active, a `SetComputeUnitLimit` instruction inside a v1 message still sets the fee, even though it does not set the execution limit. This is the existing behavior, kept for consensus compatibility. Once either gate is active, such instructions are ignored for the fee.

## Feature keys

The feature ids of `enable_mldsa_fee_model` and `enable_mldsa_verify_syscall` were generated locally during development. Replace them with keys the maintainers control before merge.
