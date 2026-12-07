# Post-quantum signatures for X1

### ML-DSA (FIPS 204) in the X1 validator: precompile, syscall, native accounts, vault

*Version 1.0 (2026-12-07). Describes the combined implementation in PR x1-labs/tachyon#71 (branch `feat/mldsa-v41-combined`,
targeting `v4.1`), which folds in PRs #62 #63 #64 #65 #66 #67 #68 #69 #70. Every number
below was checked against the code and the localnet test run listed in §11. Statements about other
blockchains summarize public proposals at the time of writing and may be out of date. The engineering
reference is [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md).*

---

## 1. Summary

X1 accounts are controlled by Ed25519 keys, and an X1 address *is* an Ed25519 public key. A large
quantum computer running Shor's algorithm could recover any of those private keys from data that is
already public. This release adds the NIST post-quantum signature standard **ML-DSA (FIPS 204)** to the
validator, opt-in and behind feature gates, in four forms that build on each other:

| component | what it gives you | parameter sets |
|---|---|---|
| **ML-DSA precompile** (`MLDSASigVerify1111…`) | any transaction can carry ML-DSA verifications that the runtime checks; programs read the result through the instructions sysvar | 44, 65, 87 |
| **`sol_mldsa_verify` syscall** | an on-chain program verifies a signature against a public key it keeps in account data (the key never travels in the transaction) | 44, 65, 87 |
| **Native ML-DSA accounts** | an address controlled by an ML-DSA key that signs and pays fees itself; no Ed25519 key anywhere in the transaction | 44, 87 |
| **ML-DSA vault program** | a PDA wallet controlled by an ML-DSA key, with nonce replay protection, expiry, key rotation and an optional Ed25519 co-signer, on top of the unchanged account model | 44 (both builds), 87 (syscall build) |

They rest on two transport changes: **v1 transactions** (SIMD-0385) accepted through RPC and QUIC at up to
**4,096 bytes**, and up to **8,192 bytes** behind `enable_tx_v1_8k` with a per-byte surcharge above
4,096 and a per-block byte budget. All signature verification in the validator goes through one crate,
`x1-mldsa-verify`, backed by **AWS-LC** (the pure-Rust RustCrypto `ml-dsa` crate is kept as the
differential test oracle and as the backend on non-x86_64 targets).

Everything is inactive until the cluster activates the gates, and the gates may only be activated once
every validator runs this release (§9).

## 2. The problem

1. **Every public key is already published.** Some Bitcoin outputs hide the key behind a hash until it is
   spent. On X1, every account address is a raw Ed25519 public key, so the whole account set is already
   "harvested": an attacker with a cryptographically relevant quantum computer (CRQC) does not have to wait
   for users to transact.
2. **Migration takes years.** Wallets, custodians, programs, exchanges and users all have to move, and assets
   have to move to new controls. That must finish *before* a CRQC exists, not start when it appears.
3. **It is not only user accounts.** Program upgrade authorities, mint and freeze authorities, multisig
   members and stake authorities are all Ed25519 keys.

No one knows when, or whether, such a machine will exist. The cost of being early is small (an opt-in
feature nobody has to use); the cost of being late is unbounded.

## 3. Design goals

| goal | how |
|---|---|
| Opt-in, non-breaking | Every consensus change is behind a feature gate; Ed25519 users, existing transactions and existing fees are unchanged. (Network limits change with the binary: QUIC accepts 8,192-byte streams, and start-up checks the AWS-LC backend.) Native ML-DSA signers are encoded *inside* the existing v1 wire format. |
| Standard cryptography | NIST FIPS 204 ML-DSA (pure mode, context string), tested against NIST ACVP vectors; one verification crate for every validator path. |
| Defense in depth | Hybrid modes everywhere: an Ed25519 co-signer next to a native ML-DSA signer, the vault's hybrid policy, precompile + Ed25519 precompile in one transaction. |
| Small consensus surface | One verifier crate, length checks before any cryptography, deterministic per-signature pricing, every gate default-off. |
| Honest about limits | Post-quantum signatures are large and expensive to verify. Sizes, fees and what does not fit are stated exactly (§5, §6, §10). |

## 4. What ships

### 4.1 Verification backend

`x1-mldsa-verify` is the only ML-DSA verifier the validator calls (precompile, syscall, native-account
signers in sigverify, replay, bank and RPC preflight). On x86_64 it links **AWS-LC** through
`aws-lc-sys =0.47.0`, always built from the vendored source (`.cargo/config.toml` forbids linking a system
AWS-LC) and checked at start-up by a known-answer self-test and a version check. AWS-LC dispatches to AVX2
or portable C; both paths are differentially tested against RustCrypto `ml-dsa =0.1.2`. Other architectures
use RustCrypto until a differential CI job exists for them. Lengths and the context length are checked
before either backend sees the input, so both backends only ever see well-sized data. On-chain programs
(SBF) cannot link AWS-LC; the vault's default build carries its own small ML-DSA-44 verifier,
cross-checked against RustCrypto.

Measured on one core (AWS-LC, median of 60 batches over 64 keys): ML-DSA-44 verify **~26 µs**, ML-DSA-87
**~65–70 µs**, Ed25519 precompile verify ~43–47 µs. The ML-DSA-87 / ML-DSA-44 ratio is **2.41–2.65**.

### 4.2 Precompile

`MLDSASigVerify11111111111111111111111111111` works like the Ed25519 and secp256r1 precompiles: the
instruction carries up to 8 signature records (`parameter_set`, offsets of signature, public key, message
and context, each in this or another instruction). The runtime verifies all of them before execution; a
single failure fails the transaction. Programs check "this key signed this message" by reading the
instructions sysvar. Gate: `enable_mldsa_precompile`; level 87 additionally `enable_mldsa_87`.

### 4.3 `sol_mldsa_verify` syscall

A program passes `(signature, public key, message, context, parameter_set)` and receives 0 or an error code.
The public key comes from program memory, typically an account the program owns ("registered key"), so a
transaction carries only the signature and the message: 2,668 bytes for an ML-DSA-44 verification instead
of 3,970 with the precompile. It costs 14,400 CU plus 1 CU per 2 bytes of message and context, plus 24,000 CU for level 87, charged
before verification whatever the outcome.
Gate: `enable_mldsa_verify_syscall`; level 87 additionally `enable_mldsa_87`.

### 4.4 Native ML-DSA accounts

An ML-DSA key controls an ordinary address that can hold XNT, own token accounts, sign instructions and pay
fees, with no Ed25519 key involved:

* **Address** = the first `sha256("x1-mldsa-account-v2" || level || public_key || [bump])`, bump 255→0, that
  is **not** a valid Ed25519 point. No Ed25519 private key exists for it, even for an attacker who can
  compute discrete logs. Levels are domain-separated (44 and 87 give unrelated addresses).
* **Wire format** unchanged: the signer's 64-byte signature slot holds `commitment(sig) || scheme || "x1mldsa"`
  (scheme 1 = ML-DSA-44, 3 = ML-DSA-87, 2 reserved), and the key and signature travel in one instruction to
  `MLDSAAccountAuth111111111111111111111111111`. A node without the feature sees a non-canonical Ed25519
  signature that fails, never a parse error.
* **Signed bytes:** the serialized v1 message with the auth signature bytes zeroed, context
  `"x1-mldsa-account-v1"` (both levels). It binds the fee payer, all keys, the blockhash, the config and every
  instruction.
* **Verified** on the CPU in TPU sigverify, replay, `Bank::verify_transaction`, RPC preflight, and gated again in
  `check_transactions`, before any fee is charged. Exactly one ML-DSA signer per transaction (more would allow
  replay by re-signing); Ed25519 co-signers are allowed.

Gate: `enable_mldsa_accounts`; ML-DSA-87 signers also `enable_mldsa_87` and, because of their size,
`enable_tx_v1_8k`.

### 4.5 ML-DSA vault program

`programs/mldsa-vault` is the *no-fork* path: an ordinary SBF program, a PDA wallet
(`[b"mldsa-vault", sha256(parameter_set || initial_public_key)]`) controlled by an ML-DSA key stored in the
account. Every action (Transfer, TransferToken, RotateKey, SetPolicy, Cancel) carries a signature over
`"x1-mldsa-vault-v3" || cluster_id || vault || nonce || valid_until_slot || tag || payload`; the nonce
stops replay, `cluster_id` stops cross-cluster replay, `valid_until_slot` (≤ 216,000 slots ahead) bounds how
long an unused signature stays valid. Key rotation is two-step with proof of possession, and an optional
hybrid policy requires an Ed25519 co-signer. Two builds:

* **default build:** its own ML-DSA-44 verifier on chain (~0.7M CU per action, with a 20.5 KB key cache filled
  by two permissionless `Prepare` calls). Runs on any cluster with v1 transactions; meant for testing and
  clusters with CU-based fees.
* **`syscall` build (recommended for public clusters):** verifies with `sol_mldsa_verify` (~16–50k CU per
  action) and also supports **ML-DSA-87 vaults** (5,312-byte account, no cache), which need
  `enable_tx_v1_8k` and `enable_mldsa_87`.

The vault program's upgrade authority is an Ed25519 key, so the vault is only as quantum-safe as that key
until the program is made immutable or its authority moves to a PQ-controlled key.

### 4.6 Larger v1 transactions

* `enable_tx_v1` (in the v4.1 base): v1 transactions up to 4,096 bytes; this release makes RPC
  `sendTransaction` / `simulateTransaction` and the TPU QUIC servers accept them and prices v1 under the v1
  fee rules (§6).
* `enable_tx_v1_8k`: v1 up to **8,192 bytes**, a surcharge of **10 lamports per byte above 4,096**, and a
  per-block budget `MAX_BLOCK_TX_BYTES` = 16 MiB. Legacy and v0 stay at 1,232 bytes.

## 5. Sizes

| | public key | signature | precompile verify tx | native transfer tx |
|---|---:|---:|---:|---:|
| Ed25519 | 32 | 64 | – | ~215 |
| ML-DSA-44 (NIST category 2) | 1,312 | 2,420 | 3,970 B | **4,000 B** (fits 4 KB) |
| ML-DSA-65 (category 3) | 1,952 | 3,309 | verify only | not supported |
| ML-DSA-87 (category 5) | 2,592 | 4,627 | 7,457 B | **7,487 B** (needs 8 KB) |

Other measured sizes (bytes): syscall verify with a registered key 2,668 (-44) / 4,875 (-87); native
ML-DSA-44 + Ed25519 co-signer 4,096–4,146 (needs 8 KB above 4,096); native ML-DSA-87 + Ed25519 co-signer
7,583–7,601; vault Transfer 2,687 (-44) / 4,894 (-87, needs 8 KB); vault Cancel 2,646 / 4,853; vault RotateKey
3,959 (-44) / 7,446 (-87); vault precompile-mode Transfer 4,230 (-44) / 7,717 (-87), both needing 8 KB.

## 6. Fees and costs

X1 fees are compute-unit based: **10 lamports per CU** (`BASE_FEE_MULTIPLIER`), with a 1,500-lamport
minimum (`MINIMUM_BASE_FEE`). v1 messages are priced under the **v1 fee rules**: the configured
`compute_unit_limit` prices non-builtin instructions (unset = 0), compute-budget instructions inside a v1
message are ignored, and ML-DSA verifications are priced per signature:

| item | ML-DSA-44 (and 65) | ML-DSA-87 |
|---|---:|---:|
| verify price, fee and block cost (`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`) | **14,400 CU** | **38,400 CU** (= 14,400 × 8/3) |
| `sol_mldsa_verify` CU charged at execution | 14,400 + ⌊(message + context bytes) / 2⌋ | the same + 24,000 = 38,400 + ⌊…/2⌋ |
| v1 size surcharge (`enable_tx_v1_8k`) | 10 lamports × (billable bytes − 4,096), if positive | same |

**Why 38,400 CU.** ML-DSA-44 keeps its existing price, which is already well above its measured cost
(~26 µs, about 0.6× an Ed25519 verify). ML-DSA-87 is that price times 8/3 ≈ 2.67, rounded up from the highest measured ratio (2.65), so
it is over-priced by the same margin, never under-priced.

Fees measured on localnet (all gates on; the landed fee equals `getFeeForMessage` and the simulation fee):

| transaction | ML-DSA-44 | ML-DSA-87 | how |
|---|---:|---:|---|
| native transfer | **145,500** (4,000 B) | **419,330** (7,487 B) | (150 + 14,400 / 38,400) × 10, + 33,830 surcharge for -87 |
| precompile verify (one record, 32-byte message) | **144,000** (3,970 B) | **417,530** (7,457 B) | 14,400 / 38,400 × 10, + 33,530 surcharge for -87 |
| syscall verify, registered key | **400,000** (2,668 B) | **1,007,710** (4,875 B) | the client's CU limit (40,000 / 100,000) × 10, + 7,710 surcharge for -87; actual use ~15,000 / ~39,000 CU |
| create + register a key account (verify-example) | **201,500** | **1,001,500** | (20,000 / 100,000 CU limit + 150) × 10; level-87 Register probes the syscall |
| vault Transfer, `syscall` build (e2e driver's CU limit 200,000) | **2,000,000** (2,687 B) | **2,007,900** (4,894 B) | 200,000 × 10, + 7,900 surcharge for -87; actual use ~17,000 / ~41,000 CU |
| vault Transfer, precompile mode | **2,145,260** (4,230 B) | **2,420,130** (7,717 B) | 200,000 × 10 + 14,400 / 38,400 × 10 + surcharge (1,260 / 36,130) |

Syscall-based transactions (including the vault) pay for the compute-unit limit the client sets, so a wallet
that sets a tight limit pays less: ~15,000 CU (-44) or ~39,000 CU (-87) suffices for one verification, ~17,000 /
~42,000 for a vault action.

**Block limits.** ML-DSA signatures count toward block cost at the same per-signature price, only while the
matching gate is active. With 8 KB transactions the per-block byte budget (16 MiB) is not the binding
constraint: a block of ML-DSA-87 transfers is limited by compute first (1,410 transfers, ~10.6 MB), the byte
budget alone would allow 2,237.

## 7. Threat model

* **Adversary:** can observe all public data, submit transactions, and (eventually) compute Ed25519 discrete
  logs with a CRQC. Cannot break ML-DSA (Module-LWE / Module-SIS) or SHA-256 preimages.
* **Protected:** funds and authority held by native ML-DSA accounts and by ML-DSA vaults, and any program
  logic that requires an ML-DSA verification (precompile or syscall).
* **Not protected by this release:** Ed25519-only accounts (they must migrate, §8); validator identity,
  vote and gossip signatures (consensus stays Ed25519 — a separate, larger design); the vault program's
  upgrade authority until it is made immutable or PQ-controlled; fee-payer keys in vault transactions (they
  hold only fee balances).
* **Implementation risks and mitigations:** a new consensus-critical parser and verifier (bounds-checked,
  length checks before cryptography, fuzzable; AWS-LC differentially tested against RustCrypto); DoS through
  expensive verifications (per-signature fee and block cost, verification before fee charging only after
  cheap structural checks); signature malleability by the key holder (one ML-DSA signer per transaction,
  clients must resend the same bytes and never re-sign); cross-scheme confusion (marker slots are
  non-canonical Ed25519 signatures, addresses are off-curve and domain-separated by level).

## 8. Why this is quantum-safe, and how to migrate

**Why quantum-safe.** ML-DSA's security rests on lattice problems (Module-LWE / Module-SIS) for which no
efficient quantum algorithm is known; it is NIST's primary standardized PQ signature. A native ML-DSA
account address is off the Ed25519 curve, so there is no Ed25519 key to recover; spending requires an
ML-DSA signature. A vault requires an ML-DSA signature for every action; the fee payer is irrelevant to
custody. ML-DSA-44 targets NIST category 2 (at least as hard as a SHA-256 collision search); ML-DSA-87
targets category 5 (AES-256 key search) for long-lived, high-value holdings.

**Migration.** Existing Ed25519 addresses cannot be re-keyed (the address *is* the key), so assets move:

1. **Generate an ML-DSA key** (`mldsa-cli keygen`, or `x1-mldsa-sdk` in JavaScript); derive its native
   address.
2. **Move funds** with an ordinary Ed25519 transfer to the native ML-DSA address (or into a vault). Deposits
   need no ML-DSA signature.
3. **Spend** with native ML-DSA transactions (4,000 bytes for an ML-DSA-44 transfer), optionally with an
   Ed25519 co-signer during the transition (hybrid, defense in depth).
4. **Authorities** (mint, freeze, upgrade, stake) are re-assigned to a native ML-DSA address or a vault PDA.
   A native address signs like any signer, so exercising those authorities needs no program changes.
5. **Timing:** all of this must happen while Ed25519 is still trusted. Once a key is breakable, anything
   still under Ed25519-only control can be stolen — including the migration transaction itself.

The vault is the option for clusters or users that want post-quantum custody without relying on the native
account feature, and the syscall is the building block for PQ-aware programs (multisigs, registries).

## 9. Activation and the release rule

| gate | public key | enables |
|---|---|---|
| `enable_tx_v1` (v4.1 base) | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` | v1 transactions ≤ 4,096 B, v1 fee rules |
| `enable_mldsa_fee_model` | `AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q` | per-signature ML-DSA price and the minimum fee also for legacy / v0 |
| `enable_mldsa_precompile` | `7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb` | the precompile (levels 44, 65) and its block cost |
| `enable_mldsa_verify_syscall` | `5co3FDpRTR5MPsakzHoy3Gi1XcTAXHqZEJHiBiyPKgy4` | `sol_mldsa_verify` (levels 44, 65) |
| `enable_mldsa_accounts` | `A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo` | native ML-DSA-44 accounts |
| `enable_tx_v1_8k` | `CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg` | v1 ≤ 8,192 B, per-byte surcharge, block byte budget |
| `enable_mldsa_87` | `CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q` | level 87 in the precompile, the syscall and native accounts, at 38,400 CU |

The feature keypairs are X1 dev-team keys kept off-repo; only public keys are committed, and the team
rotates them before any public release.

**Release rule.** All gates stay **inactive on every cluster** (mainnet, testnet, every long-lived devnet)
**until every validator runs this release.** The rule exists because this release changes what earlier,
never-activated gates of the original PRs would have done:

* v1 pricing (#66) differs from a pre-#66 binary once `enable_tx_v1` or `enable_mldsa_precompile` is active;
* **F-1:** with `enable_mldsa_87` **inactive**, level 87 is now **rejected** by the precompile
  (`InvalidDataOffsets`) and by `sol_mldsa_verify` (`InvalidParameterSet`). In #62 and #66 alone it was
  **accepted** under their own gates. A mixed cluster with the precompile or syscall gate active would fork on
  a level-87 instruction.

Hence #62, #63, #66, #67 and #70 ship together (this combined release), and no gate is activated before the
whole cluster runs it. Recommended order afterwards: `enable_tx_v1` with (or after) `enable_mldsa_fee_model`
→ `enable_mldsa_precompile` and `enable_mldsa_verify_syscall` → `enable_mldsa_accounts` → `enable_tx_v1_8k`
→ `enable_mldsa_87`. No order opens a cheap window: every price is enforced in code from the moment its gate
is active.

## 10. Known limits

* One native ML-DSA signer per transaction; ML-DSA multisig is a program (syscall) or a vault design.
* ML-DSA-65 is verify-only (precompile, syscall); there are no ML-DSA-65 native accounts or vaults.
* ML-DSA-87 native accounts, ML-DSA-87 vault actions and the -44 precompile-mode vault need 8 KB transactions.
* Legacy and v0 transactions stay at 1,232 bytes; ML-DSA always uses v1.
* Consensus (votes, identity, gossip, shreds) remains Ed25519.
* Hardware wallets need ML-DSA signing and v1 display flows; none exists yet.
* The vault's default (built-in verifier) build costs ~0.7M CU per action and should not run on a public
  cluster without CU-proportional fees; the `syscall` build should be deployed instead. Once any ML-DSA-87 vault
  exists the program must stay on the `syscall` build (the default build would freeze those vaults), and a vault
  cannot change its level in place (`RotateKey` between 44 and 87 is refused).
* Only bytes above 4,096 are surcharged, so once `enable_tx_v1_8k` is active the 16 MiB per-block byte budget is
  the cheapest block resource to fill: about 0.006 XNT of minimum fees (4,096 transactions of 4,096 bytes at
  1,500 lamports) versus 0.6 XNT for the 60M-CU compute limit. Fee rules are unchanged here; pricing every v1 byte
  (or counting bytes in scheduler priority) is a follow-up before `enable_tx_v1_8k` is activated.
* Feature-gate keys and the vault program id are development keys and must be replaced before any public
  cluster.

## 11. How it was tested

The in-repo suite `mldsa-tests/` runs the Rust tests of every touched crate, clippy, the JS SDK tests, and a
localnet **gate matrix** (all gates on; `enable_mldsa_87` off; `enable_tx_v1_8k` off;
`enable_mldsa_accounts` off; every ML-DSA gate off; Register with level gate on/off) with native-account, precompile, syscall,
hybrid and vault transactions at both levels, each step checked against the outcome expected for that run's
gates, and every landed transaction captured with `getTransaction`. In the run for this release all 709
e2e steps over 7 gate combinations, including one with every ML-DSA gate off, matched their expected outcome
(462 landed transactions of 41 types).
See `mldsa-tests/README.md`, §14 of the technical design guide for the unit-test and e2e results, and its
§15 for how to recognize each ML-DSA transaction type on chain.

## 12. How this compares to other chains

*Summaries of public proposals as reported; not endorsements, details may have changed.*

* **Bitcoin (BIP-360 and related).** A draft output type without the quantum-vulnerable key-path spend; it
  does not itself mandate a PQ signature algorithm, and no activation is reported. Like X1 it is opt-in and
  requires users to move coins. Unlike X1, Bitcoin's hashed outputs hide keys until spent, while X1
  addresses are public keys, so moving into a PQ-controlled account is the only protection.
* **Ethereum.** A dedicated post-quantum effort with draft precompiles for ML-DSA (EIP-8051) and Falcon
  (EIP-8052), later drafts covering ML-DSA-44/65/87, and account abstraction so accounts choose their scheme;
  reported timelines run to about 2029. X1's precompile + syscall + vault is the analogous design, and native
  ML-DSA accounts go a step further by making the ML-DSA key the account's own signer at the protocol
  level. Falcon (FN-DSA, FIPS 206 draft) has much smaller signatures and could be added later.

---

*References:* NIST FIPS 204 (https://csrc.nist.gov/pubs/fips/204/final); SIMD-0385 (v1 transactions);
BIP-360 discussion (https://groups.google.com/g/bitcoindev/c/oQKezDOc4us); Ethereum post-quantum
(https://pq.ethereum.org/); EIP-8051/8052 overview (https://pq.ethereum.org/blog/pq-precompiles-eip-8051-8052/).
Engineering details: [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md).
