# ML-DSA feature rollout

All of the PRs named below ship together in the combined ML-DSA release (`feat/mldsa-combined`). Gate public keys and the recommended activation order: [TECH-DESIGN-GUIDE.md](TECH-DESIGN-GUIDE.md) §3 and §16.

These X1 feature gates are involved in ML-DSA support:

| gate | from | what it does |
|---|---|---|
| `enable_tx_v1` | base (v4.1; #63 adds the 4 KB RPC/size work) | v1 (SIMD-0385) transactions, up to 4,096 bytes; v1 messages are priced under the **v1 fee rules** (below) |
| `enable_mldsa_precompile` | #62 | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures; block cost charges 14,400 CU per ML-DSA signature; v1 messages price ML-DSA signatures at 14,400 CU each |
| `enable_mldsa_fee_model` | #66 | the per-signature price and the 1,500-lamport minimum fee also for legacy / v0 messages |
| `enable_mldsa_verify_syscall` | #66 | the `sol_mldsa_verify` syscall (public key read from account data) |
| `enable_mldsa_accounts` | #67 | native ML-DSA accounts (`native-accounts.md`) |
| `enable_tx_v1_8k` | #63 | v1 transactions up to 8,192 bytes, 10 lamports per byte above 4,096, `MAX_BLOCK_TX_BYTES` |
| `enable_mldsa_87` | #70 | ML-DSA-87 in the precompile, `sol_mldsa_verify` and native accounts, priced at 38,400 CU per signature (`mldsa-87.md`) |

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

## Release rule (fork risk), confirmed by the owner

#66 changes what two existing gates do to fees and block cost:

- **`enable_tx_v1`.** It is already in the v4.1 base; #63 does not add it. Every pre-#66 binary prices v1 messages the old way: it honors compute-budget instructions, charges 200,000 CU per non-builtin instruction, ignores the configured limit, and applies no 1,500-lamport floor without `enforce_minimum_transaction_fee`. #66 prices them under the v1 fee rules.
- **`enable_mldsa_precompile` (#62).** A #62 binary without #66 counts ML-DSA block cost even before the precompile is active. After activation it honors `SetComputeUnitLimit` in v1 messages.

Once either gate is active, binaries with and without #66 compute different fees for the same v1 transaction, and their bank hashes diverge. Therefore:

1. **`enable_tx_v1` must be inactive on every cluster when #66 ships.** That means mainnet, testnet and every long-lived devnet. The owner has confirmed this. If it were active anywhere, the v1 fee change would need its own new feature gate.
2. `enable_tx_v1` and `enable_mldsa_precompile` must not be activated until all validators run a release that contains #66.
3. #62 and #66 ship in the same release. No release may contain `enable_mldsa_precompile` without the #66 fee and cost rules.

## Feature keys

The X1 dev team holds the feature keys of `enable_mldsa_fee_model` (`AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q`) and `enable_mldsa_verify_syscall` (`5co3FDpRTR5MPsakzHoy3Gi1XcTAXHqZEJHiBiyPKgy4`). The keypairs are kept off-repo. This is dev code, and the team can rotate the keys before any public release.

`enable_mldsa_87` (`CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q`) is held the same way.

### Release rule for #70 (`enable_mldsa_87`)

#70 changes what two existing gates do. With `enable_mldsa_87` inactive:

- `enable_mldsa_precompile` (#62) now rejects ML-DSA-87 records.
- `enable_mldsa_verify_syscall` (#66) now returns `InvalidParameterSet` for
  level 87.

Binaries with and without #70 therefore disagree on any level-87 instruction
once either older gate is active. So:

1. **#70 ships in the same release as #62, #66 and #67.** No release contains
   the ML-DSA precompile or `sol_mldsa_verify` without the #70 level gate.
2. **`enable_mldsa_precompile` and `enable_mldsa_verify_syscall` stay
   inactive on every cluster until all validators run a release containing
   #70.** This covers mainnet, testnet and every long-lived devnet. All these
   gate keys are X1 dev-team keys, and none of them is activated on any
   cluster.
3. `enable_mldsa_87` itself is activated only after every validator runs that
   release (rule below).

### `enable_mldsa_87` activation

`enable_mldsa_87` changes fees and block cost of ML-DSA-87 signatures only once active (inactive: priced exactly as before), so it follows the same release rule: activate it only after every validator runs a release containing it. Activate it with or after `enable_mldsa_accounts` and `enable_tx_v1_8k`; before `enable_tx_v1_8k` a native ML-DSA-87 transaction is simply too large.

