# ML-DSA feature rollout

All of the PRs named below ship together in the combined ML-DSA release (PR #71, branch `feat/mldsa-v41-combined`). Recommended activation order: below and [TECH-DESIGN-GUIDE.md](TECH-DESIGN-GUIDE.md) §16.

## Gates and keys

The single gate table (checked against `feature-set/src/lib.rs`: ids, `FEATURE_NAMES`, `FeatureSnapshot::accepts_tx_v1`). "activation step" refers to the recommended order below.

| gate | public key | what it does | requires | activation step |
|---|---|---|---|---|
| `enable_tx_v1` | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` (v4.1 base) | v1 (SIMD-0385) transactions, up to 4,096 bytes, **accepted only while `enable_x1_tx_v1_fees` is active as well** (X1); the per-block budget `MAX_BLOCK_TX_BYTES` (16 MiB) on the wire size of the v1 transactions in a block | `enable_x1_tx_v1_fees` (enforced in code: v1 is accepted only while both are active) | 1 |
| `enable_x1_tx_v1_fees` | `8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ` | the **v1 fee rules** (below) for every v1 message; v1 transactions are rejected (`UnsupportedVersion`) unless it is active together with `enable_tx_v1` | `enable_tx_v1` (on its own it accepts nothing) | 1 |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 transactions up to 8,192 bytes, 10 lamports per byte above 4,096 | `enable_tx_v1` + `enable_x1_tx_v1_fees` (the size applies to v1 only) | 4 |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures, in v1 transactions only (a legacy / v0 transaction with an instruction to it is rejected, `UnsupportedVersion`, no fee); block cost and the v1 fee charge 14,400 CU per ML-DSA signature (at most 8 counted per instruction); the reserved context `x1-mldsa-account-v1` is refused | v1 accepted (`enable_tx_v1` + `enable_x1_tx_v1_fees`): the precompile runs in v1 only | 2 |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | the per-signature price and the 1,500-lamport minimum fee for every message, and the v1 fee rules | – | 1 |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | the `sol_mldsa_verify` syscall (public key read from account data); refuses the reserved context (`ReservedContext`, 6) | – in code; in practice v1, since a signature carried in the transaction (2,420 / 4,627 B) does not fit a 1,232-byte legacy one | 2 or 3 (with the precompile or later) |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA accounts ([native-accounts.md](native-accounts.md)); a processed native ML-DSA transaction is also keyed on its signing payload in the status cache, and a batch also rejects a second transaction with the same signing payload, so a re-signed copy is `AlreadyProcessed` in a later batch and in the same batch (banking and replay agree) | v1 accepted (native signers exist only in v1) | 4 |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | ML-DSA-87 in the precompile, `sol_mldsa_verify` and native accounts, priced at 38,400 CU per signature ([mldsa-87.md](mldsa-87.md)) | `enable_tx_v1_8k` for every ML-DSA-87 transaction that carries a signature; acts through the precompile, the syscall and `enable_mldsa_accounts` | 5 |
| `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | validators started with `--mldsa-identity` publish the binding of their ML-DSA identity key to their node identity in gossip (`MlDsaIdentityBindingChunk` values, one per packet); every node assembles, verifies (AWS-LC) and caches the bindings ([IDENTITY-KEYS.md](IDENTITY-KEYS.md)). Not a consensus rule: no bank-hash effect. While inactive, nothing is produced, accepted or forwarded | – | 6 (any time after the release rule; independent of the others) |
| `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | the vote program accepts the ML-DSA identity anchor instruction (tag `0x58314941`): a commitment to the validator's ML-DSA identity key in the last 128 bytes of its vote account, set by the new key (proof of possession) and rotated by the anchored key, always with the Ed25519 signatures of the node identity and of the vote account's authorized withdrawer; the ML-DSA signature is an ML-DSA precompile instruction in the same transaction; replay-safe (sequence, and the anchored slot for a re-created account) and bound to the cluster (genesis hash in the signed message). While a vote account holds an active anchor, `UpdateValidatorIdentity` to another identity and a withdraw of the whole balance (close, and so the withdraw / re-initialize reset) also need the anchored key's ML-DSA signature (decision of 2026-12-08). Before activation the instruction fails like any unknown vote instruction; vote accounts and bank hashes are unchanged. Anchors also pin the gossip binding cache ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §5) | `enable_mldsa_precompile`, v1 accepted, `enable_tx_v1_8k` (the transaction is 4.3-7.9 KB); `enable_mldsa_87` for an ML-DSA-87 key | 7 |
| `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | leaders started with `--mldsa-identity` end each slot with a trailing signature FEC set (the ML-DSA signature over the merkle root of the slot's last entry FEC set); replay (TowerBFT blocks) recomputes the signed root from the slot's FEC-set chain and marks dead a full slot whose leader has an anchor and no valid signature, or that carries an invalid one or a broken chain; the leader's anchor is that of its first anchored vote account (the pin) in the parent bank; leaders without an anchor are accepted. Block-format change: before activation nothing is produced and a slot ending with the set is dead ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §6) | – in code; useful after `enable_mldsa_identity_anchor` (without anchors nobody is required to sign) | 8 |

The X1 dev team holds every key except `enable_tx_v1` (v4.1 base). The keypairs are kept off-repo. This is dev code: rotate the keys before any public cluster (owner decision 2026-12-08, R9b: at activation, not in #71; see the activation checklist below).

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

`enable_tx_v1` keeps its id, but **its meaning changes** in this release: it also switches on the per-block v1 byte budget, and v1 transactions are accepted only while `enable_x1_tx_v1_fees` is active as well. A v4.1 binary and this binary therefore disagree once it is active (for example on a block with more than 16 MiB of v1 transactions, or on any v1 transaction while `enable_x1_tx_v1_fees` is inactive), which is why it is under the release rule below. It keeps its id because neither change can affect a block that was valid before it is active (v1 transactions cannot exist before), and because it is inactive on every X1 cluster: on 2026-12-07 its feature account did not exist on mainnet (`rpc.mainnet.x1.xyz`, v4.1.3) or testnet (`rpc.testnet.x1.xyz`, v4.2.2).

## v1 fee rules

The v1 fee rules apply to every v1 message while `enable_x1_tx_v1_fees` is active. They also apply when either ML-DSA fee gate (`enable_mldsa_fee_model`, `enable_mldsa_precompile`) is active. See `solana_fee::FeeFeatures::v1_fee_rules`. Under these rules:

- The configured `TransactionConfig.compute_unit_limit` prices the non-builtin instructions. An unset limit is 0.
- Compute-budget instructions inside the v1 message are ignored for the fee, just as they are ignored for execution limits.
- The fee is at least `MINIMUM_BASE_FEE` (1,500 lamports).
- Once `enable_mldsa_precompile` is active, each ML-DSA precompile signature costs 14,400 CU (144,000 lamports; ML-DSA-87 38,400 CU with `enable_mldsa_87`). A 0-signature instruction is charged as 1, an instruction declaring more than 8 as 8 (the precompile rejects both).

Legacy and v0 pricing is unchanged by `enable_tx_v1`, `enable_x1_tx_v1_fees` and `enable_mldsa_precompile`. Only `enable_mldsa_fee_model` changes it. ML-DSA precompile instructions never run in legacy / v0 messages (rejected while the precompile is active), so the precompile needs no builtin-cost entry for them.

## Activation order

- **`enable_x1_tx_v1_fees` and `enable_tx_v1`: either order, enforced in code.** v1 transactions are accepted only while both are active (`FeatureSnapshot::accepts_tx_v1`: bank verification, `check_transactions`, sigverify, RPC). Without this a v1 transaction could execute while priced from compute-budget instructions (a `SetComputeUnitLimit(0)` instruction would buy a 1,400,000-CU transaction for 1,500 lamports). Activating `enable_tx_v1` alone therefore enables nothing but the byte budget (e2e run `tx-v1-only`).
- **Precompile on, fee model off.** v1 ML-DSA transactions pay 14,400 CU per signature plus the configured limit, the same as with the fee model; legacy / v0 transactions with a precompile instruction are rejected.
- **Block cost.** ML-DSA signatures enter block cost exactly when the precompile verifies them.

Recommended order:

1. `enable_x1_tx_v1_fees` and `enable_tx_v1` (v1 is accepted once both are active) and `enable_mldsa_fee_model`.
2. `enable_mldsa_precompile`.
3. `enable_mldsa_verify_syscall`, at the same time as the precompile or later.
4. `enable_mldsa_accounts` and `enable_tx_v1_8k`.
5. `enable_mldsa_87`, with or after `enable_mldsa_accounts` and `enable_tx_v1_8k` (before `enable_tx_v1_8k` a native ML-DSA-87 transaction is simply too large).
6. `enable_mldsa_identity_binding`, independent of steps 1-5. It changes gossip only, not bank hashes. It still waits for the release rule: a v4.1 node cannot decode a binding chunk and drops each packet that holds one (one chunk per packet, so nothing else is lost). Operators first add `--mldsa-identity <KEYFILE>` (from `mldsa-cli identity-keygen`).
7. `enable_mldsa_identity_anchor`, after steps 2, 4 and 5 (the anchor transaction is an ML-DSA precompile transaction over 4,096 bytes). A vote-program change: it changes bank hashes once used. Validators then run with `--mldsa-identity` and anchor their key (`mldsa-cli identity-anchor`, signed by the node identity and the vote account's withdrawer), early: an anchored validator cannot be locked out by an Ed25519 forger, an unanchored one can. A test cluster on which an older build activated this gate must be reset first (the record and message layouts changed under the same id). Operators back up the anchored key: changing the vote account's node identity or closing it needs it from then on (`mldsa-cli identity-change`, `vote-close`), and a lost key cannot be replaced on that vote account. Key files must be mode 0600 (refused otherwise).
8. `enable_mldsa_slot_signatures`, after step 7 and once the validators that anchored run with their key (an anchored leader that does not sign loses its slots). A block-format change: a node without this release marks every signed slot dead. Once it is active, an anchor set or rotated later is enforced from the next block on the same fork ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §6a): operators load the key before anchoring it, and both keys (`--mldsa-identity` + `--mldsa-identity-next`) before rotating. The trailing signature set costs 77,792 B per slot, about 194 KB/s per node (decided 2026-12-08: kept as is). Votes stay Ed25519 by decision (wait for a post-quantum Alpenglow certificate, [IDENTITY-KEYS.md](IDENTITY-KEYS.md) §8).

### Activation checklist

Before the first gate is activated on any public cluster:

1. **Rotate the dev gate keys** (owner decision 2026-12-08, R9b: done at activation, not in #71): generate
   custody-held keypairs for every gate except `enable_tx_v1`, put their public keys into `feature-set/src/lib.rs`
   in a release that every validator then runs, and update the ids in these docs. Never activate a gate under a
   dev key.
2. Every validator runs that release (release rule below).
3. Re-check that `enable_tx_v1` is inactive on the cluster (command below).
4. Activate in the order above, one epoch or more apart.

## Release rule (fork risk)

Binaries with and without these fee, cost and verification rules disagree on bank hashes as soon as any of the gates above is active. Therefore none of them (and `enable_tx_v1`) may be activated on any cluster (mainnet, testnet, every long-lived devnet) until every validator runs a release that contains this work. All gate ids except `enable_tx_v1` are new in this revision, so no cluster can have activated them. `enable_tx_v1` was checked on 2026-12-07 (feature account absent on mainnet and testnet, so neither active nor pending); check again before the binary is deployed:

```sh
for url in https://rpc.mainnet.x1.xyz https://rpc.testnet.x1.xyz; do
  curl -s "$url" -H 'content-type: application/json' -d \
    '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv",{"encoding":"base64"}]}'
done   # "value":null = not activated or pending
```

Architectures: **X1 validators are x86_64 only** (owner decision, 2026-12-07: X1 will not run ARM / aarch64 validators). The differential tests (AWS-LC against RustCrypto `ml-dsa`, ACVP, Wycheproof, random and tampered inputs) run in CI on x86_64, on AWS-LC's dispatched SIMD path and, SIMD masked, on its portable C path. As an optional extra check, not a release requirement, `ci/test-mldsa-differential.sh --aarch64-qemu` runs the same tests for aarch64 under qemu-user (run once for this release: all agree).

## Not gated: what changes with the binary

Every consensus change is behind a gate: with all gates inactive, this release computes the same bank hashes,
fees and block costs as v4.1. These changes take effect as soon as a validator runs the binary:

- TPU and TPU-forward QUIC streams accept up to 8,192 bytes (oversized transactions are dropped later in
  sigverify according to the gates), with a per-connection limit on transactions larger than 1,232 bytes in
  flight (`--tpu-max-large-transactions-in-flight-per-connection`, default 64).
- ML-DSA verification uses AWS-LC on every architecture. `x1_mldsa_verify::init` aborts start-up if the linked
  AWS-LC version or its known-answer self-check is wrong (fail-fast for a mis-built binary); an unexpected AWS-LC
  error after start-up rejects the signature and is logged, it never aborts the validator.

  **`x1-mldsa-verify: unexpected AWS-LC failure in <step> (<code>) …`** (error log; rate-limited to the first 16
  occurrences, then every power of two). Every failure is counted: the validator reports the count since start-up
  as the metrics field `mldsa_unexpected_failures_total` of the sigverify-stage datapoints (`tpu-verifier`,
  `tpu-vote-verifier`; every 2 s while packets arrive), so alert on it being non-zero. The
  node hit a node-local AWS-LC failure (allocation failure or an AWS-LC error code other than "invalid
  signature") and treated a signature as invalid that the rest of the cluster most likely accepted. Its verdict
  can then differ from the cluster's: on the native-account path its replay marks that slot dead, on the
  precompile and syscall paths it computes a different bank hash. Either way the node stops following the
  cluster's fork, not the cluster. Recovery: check the host (memory pressure, OOM-killer, hardware errors,
  `dmesg`), restart the validator (start-up re-runs the AWS-LC self-check, and replay recomputes the verdict),
  and let it repair the duplicate-confirmed block from the cluster; if the line repeats on a healthy host, keep
  the node out of the leader schedule and report the step and code with the transaction (possible AWS-LC
  regression). With every ML-DSA gate inactive no consensus path calls the verifier.
- Ed25519 signature checks run through `x1_mldsa_account::check_transaction_signatures`; for transactions without
  an ML-DSA marker slot it performs the same per-signer verification as before.
- RPC `sendTransaction` / `simulateTransaction` sanitize a transaction before verifying its signatures.
