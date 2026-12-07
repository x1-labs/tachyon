# ML-DSA feature rollout

Four X1 feature gates are involved in ML-DSA support:

| gate | from | what it does |
|---|---|---|
| `enable_tx_v1` | #63 | v1 (SIMD-0385) transactions, up to 4,096 bytes; v1 messages are priced under the **v1 fee rules** (below) |
| `enable_mldsa_precompile` | #62 | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures; block cost charges 14,400 CU per ML-DSA signature; v1 messages price ML-DSA signatures at 14,400 CU each |
| `enable_mldsa_fee_model` | #66 | the per-signature price and the 1,500-lamport minimum fee also for legacy / v0 messages |
| `enable_mldsa_verify_syscall` | #66 | the `sol_mldsa_verify` syscall (public key read from account data) |

## v1 fee rules

The v1 fee rules apply to every v1 message whenever `enable_tx_v1` is active. They also apply when either ML-DSA fee gate is active. See `solana_fee::FeeFeatures::v1_fee_rules`. Under these rules:

- The configured `TransactionConfig.compute_unit_limit` prices the non-builtin instructions. An unset limit is 0.
- Compute-budget instructions inside the v1 message are ignored for the fee, just as they are ignored for execution limits.
- The fee is at least `MINIMUM_BASE_FEE` (1,500 lamports).
- Once `enable_mldsa_precompile` is active, each ML-DSA precompile signature costs 14,400 CU (144,000 lamports). A 0-signature instruction is charged as 1.

Legacy and v0 pricing is unchanged by `enable_tx_v1` and `enable_mldsa_precompile`. Only `enable_mldsa_fee_model` changes it.

## Activation order

The rules are enforced in code, so no order opens a cheap window:

- **`enable_tx_v1` alone.** v1 transactions already pay for their configured limit. A `SetComputeUnitLimit(0)` instruction no longer gets a 1,400,000-CU transaction for 1,500 lamports.
- **Precompile on, fee model off.** v1 ML-DSA transactions pay 14,400 CU per signature plus the configured limit, the same as with the fee model.
- **Block cost.** ML-DSA signatures enter block cost exactly when the precompile verifies them.

Recommended order:

1. `enable_tx_v1` and `enable_mldsa_fee_model`, in the same epoch or with the fee model first.
2. `enable_mldsa_precompile`.
3. `enable_mldsa_verify_syscall`, at the same time as the precompile or later.

## Release rule: #62 and #63 must not ship without #66 (fork risk)

This PR (#66) changes what the #62 gate (`enable_mldsa_precompile`) and the #63 gate (`enable_tx_v1`) do to fees and block cost. A binary built from #62 and/or #63 without #66 computes different fees and block costs once those gates are active:

- **#62 alone.** It counts ML-DSA block cost even before the precompile is active. After activation it honors `SetComputeUnitLimit` in v1 messages.
- **#63 alone.** It prices v1 messages from compute-budget instructions and ignores the configured limit.

If validators ran both kinds of binary when a gate activates, their bank hashes would diverge. So #62, #63 and #66 must merge and ship in the same release. No release may contain `enable_mldsa_precompile` or `enable_tx_v1` without the #66 fee and cost rules. This holds unless neither gate can be activated on any cluster that runs the release.

## Feature keys

The feature ids of `enable_mldsa_fee_model` and `enable_mldsa_verify_syscall` were generated locally during development. Replace them with keys the maintainers control before merge.
