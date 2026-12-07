# ML-DSA feature rollout

All of the PRs named below ship together in the combined ML-DSA release (PR #71, branch `feat/mldsa-v41-combined`). Recommended activation order: below and [TECH-DESIGN-GUIDE.md](TECH-DESIGN-GUIDE.md) §16.

## Gates and keys

| gate | public key | what it does |
|---|---|---|
| `enable_tx_v1` | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` (v4.1 base) | v1 (SIMD-0385) transactions, up to 4,096 bytes; the per-block budget `MAX_BLOCK_TX_BYTES` (16 MiB) on the wire size of the v1 transactions in a block |
| `enable_x1_tx_v1_fees` | `8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ` | the **v1 fee rules** (below) for every v1 message |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 transactions up to 8,192 bytes, 10 lamports per byte above 4,096 |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures, in v1 transactions only (a legacy / v0 transaction with an instruction to it is rejected, `UnsupportedVersion`, no fee); block cost and the v1 fee charge 14,400 CU per ML-DSA signature (at most 8 counted per instruction); the reserved context `x1-mldsa-account-v1` is refused |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | the per-signature price and the 1,500-lamport minimum fee for every message, and the v1 fee rules |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | the `sol_mldsa_verify` syscall (public key read from account data); refuses the reserved context (`ReservedContext`, 6) |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA accounts ([native-accounts.md](native-accounts.md)); a processed native ML-DSA transaction is also keyed on its signing payload in the status cache, so a re-signed copy is `AlreadyProcessed` |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | ML-DSA-87 in the precompile, `sol_mldsa_verify` and native accounts, priced at 38,400 CU per signature ([mldsa-87.md](mldsa-87.md)) |

The X1 dev team holds every key except `enable_tx_v1` (v4.1 base). The keypairs are kept off-repo. This is dev code: rotate the keys before any public cluster.

### New ids in this revision

Every ML-DSA gate changed behavior between earlier heads of PR #71 and this one, so each was given a new id (and a new keypair), and nothing activated under an old id can mean the new behavior:

| gate | old id | why |
|---|---|---|
| `enable_x1_tx_v1_fees` | (new gate) | the v1 fee rules used to be switched on by `enable_tx_v1`, changing an existing gate's meaning in place |
| `enable_tx_v1_8k` | `CE7PWv…` | the block byte budget moved to `enable_tx_v1` and counts v1 bytes only |
| `enable_mldsa_precompile` | `7SRDB3…` | v1 only; at most 8 signatures counted per instruction; reserved context |
| `enable_mldsa_fee_model` | `AEWwXh…` | at most 8 signatures counted per instruction |
| `enable_mldsa_verify_syscall` | `5co3FD…` | reserved context; level-87 gate checked before the length checks |
| `enable_mldsa_accounts` | `A27ygq…` | signing-payload status-cache key |
| `enable_mldsa_87` | `CHeGhZ…` | its -87 handling changed across PR heads |

`enable_tx_v1` keeps its id and its upstream meaning. Its only addition here, the per-block byte budget, counts v1 transactions only, and those cannot exist before it is active, so it cannot change any block that was valid before.

## v1 fee rules

The v1 fee rules apply to every v1 message while `enable_x1_tx_v1_fees` is active. They also apply when either ML-DSA fee gate (`enable_mldsa_fee_model`, `enable_mldsa_precompile`) is active. See `solana_fee::FeeFeatures::v1_fee_rules`. Under these rules:

- The configured `TransactionConfig.compute_unit_limit` prices the non-builtin instructions. An unset limit is 0.
- Compute-budget instructions inside the v1 message are ignored for the fee, just as they are ignored for execution limits.
- The fee is at least `MINIMUM_BASE_FEE` (1,500 lamports).
- Once `enable_mldsa_precompile` is active, each ML-DSA precompile signature costs 14,400 CU (144,000 lamports; ML-DSA-87 38,400 CU with `enable_mldsa_87`). A 0-signature instruction is charged as 1, an instruction declaring more than 8 as 8 (the precompile rejects both).

Legacy and v0 pricing is unchanged by `enable_tx_v1`, `enable_x1_tx_v1_fees` and `enable_mldsa_precompile`. Only `enable_mldsa_fee_model` changes it. ML-DSA precompile instructions never run in legacy / v0 messages (rejected while the precompile is active), so the precompile needs no builtin-cost entry for them.

## Activation order

- **`enable_x1_tx_v1_fees` no later than `enable_tx_v1`.** Otherwise there is a window in which v1 transactions exist and are priced from compute-budget instructions (a `SetComputeUnitLimit(0)` instruction would buy a 1,400,000-CU transaction for 1,500 lamports).
- **Precompile on, fee model off.** v1 ML-DSA transactions pay 14,400 CU per signature plus the configured limit, the same as with the fee model; legacy / v0 transactions with a precompile instruction are rejected.
- **Block cost.** ML-DSA signatures enter block cost exactly when the precompile verifies them.

Recommended order:

1. `enable_x1_tx_v1_fees` (with or before `enable_tx_v1`) and `enable_mldsa_fee_model`.
2. `enable_mldsa_precompile`.
3. `enable_mldsa_verify_syscall`, at the same time as the precompile or later.
4. `enable_mldsa_accounts` and `enable_tx_v1_8k`.
5. `enable_mldsa_87`, with or after `enable_mldsa_accounts` and `enable_tx_v1_8k` (before `enable_tx_v1_8k` a native ML-DSA-87 transaction is simply too large).

## Release rule (fork risk)

Binaries with and without these fee, cost and verification rules disagree on bank hashes as soon as any of the gates above is active. Therefore none of them (and `enable_tx_v1`) may be activated on any cluster (mainnet, testnet, every long-lived devnet) until every validator runs a release that contains this work. All gate ids except `enable_tx_v1` are new in this revision, so no cluster can have activated them; `enable_tx_v1` must still be checked to be inactive on mainnet and testnet before the binary is deployed.

## Not gated: what changes with the binary

Every consensus change is behind a gate: with all gates inactive, this release computes the same bank hashes,
fees and block costs as v4.1. These changes take effect as soon as a validator runs the binary:

- TPU and TPU-forward QUIC streams accept up to 8,192 bytes (oversized transactions are dropped later in
  sigverify according to the gates), with a per-connection limit on transactions larger than 1,232 bytes in
  flight (`--tpu-max-large-transactions-in-flight-per-connection`, default 64).
- ML-DSA verification uses AWS-LC on every architecture. `x1_mldsa_verify::init` aborts start-up if the linked
  AWS-LC version or its known-answer self-check is wrong (fail-fast for a mis-built binary); an unexpected AWS-LC
  error after start-up rejects the signature and is logged, it never aborts the validator.
- Ed25519 signature checks run through `x1_mldsa_account::check_transaction_signatures`; for transactions without
  an ML-DSA marker slot it performs the same per-signer verification as before.
- RPC `sendTransaction` / `simulateTransaction` sanitize a transaction before verifying its signatures.
