# Post-quantum security for X1

### Opt-in ML-DSA vaults and hybrid signatures

*Version 0.1 (draft, 2026-12-05). This paper describes the ML-DSA precompile implemented on branch `feat/mldsa-precompile` (x1-labs/tachyon PR #62) and the migration design built around it. Components not yet implemented are marked **PROPOSED**. Statements about other blockchains are summaries of public proposals as reported at the time of writing. They were not independently verified and may be out of date.*

---

## 1. The problem

Every X1 account is controlled by an Ed25519 key, and an account's address *is* its Ed25519 public key. Ed25519 is secure against classical computers. Against a large, fault-tolerant quantum computer running Shor's algorithm, it is not: such a machine could compute the private key from the public key.

No one knows when, or whether, such a machine will exist. Two facts still make it worth acting now:

1. **Every public key is already published.** On Bitcoin, coins in some output types stay hidden behind a hash until spent. On X1, every account address is a raw public key. An attacker does not need to wait for a user to transact. The whole account set is already "harvested".
2. **Migration takes years.** Wallets, custody providers, programs, exchanges and users all have to move, and assets have to physically move to new controls. That work must be finished before a cryptographically relevant quantum computer (CRQC) appears, not started when it does.

The same model affects program upgrade authorities, token mint/freeze authorities, multisig members and stake authorities. All are Ed25519 keys.

## 2. Design goals

| Goal | Meaning |
|---|---|
| **Opt-in, non-breaking** | Nothing changes for users who do nothing. No new transaction format, no change to consensus or vote signatures. |
| **Standardized cryptography** | Use NIST FIPS 204 ML-DSA, the primary standardized post-quantum signature, with its official test vectors. |
| **Defense in depth** | During the transition, require *both* the classical and the post-quantum signature (hybrid). A break of either alone is not enough. |
| **Small consensus surface** | A single, isolated, feature-gated verifier modeled on existing precompiles. |
| **Honest about limits** | Post-quantum signatures are large. State exactly what fits today, and what does not. |

## 3. The approach

### 3.1 Building block: the ML-DSA precompile (implemented)

X1 adds a native program, `MLDSASigVerify11111111111111111111111111111`, that verifies ML-DSA signatures. It works exactly like the existing Ed25519 and secp256r1 signature-verification precompiles:

* A transaction includes an instruction to the precompile carrying `(public key, signature, message, context)`, or pointers to those bytes elsewhere in the transaction.
* The runtime verifies it. If verification fails, the whole transaction fails.
* Any on-chain program in the same transaction can read the instructions sysvar, see that this verification happened, and check that it was for the key and message the program expects.

All three FIPS 204 parameter sets (ML-DSA-44, -65 and -87) are supported. The verifier is the RustCrypto `ml-dsa` crate, pinned to an exact version and tested against NIST ACVP vectors. The precompile is behind the feature gate `enable_mldsa_precompile` and does nothing until the cluster activates it.

Measured cost on a development machine: one ML-DSA-44 verification takes about **96 µs**, roughly 2.4× an Ed25519 verification (~40 µs). ML-DSA-87 takes about 237 µs (6×). The cost model charges a flat 14,400 compute units of block cost per ML-DSA signature, sized for the most expensive set.

### 3.2 Post-quantum vaults (PROPOSED)

The precompile alone protects nothing. A program has to *require* it. The proposed design is a **PQ vault program**:

* A user creates a vault. It is a program-derived account (PDA) that holds SOL and owns the user's token accounts.
* At creation, the vault records:
  * the owner's Ed25519 key;
  * the owner's ML-DSA public key (or its hash);
  * a policy;
  * a nonce.
* Every withdrawal, transfer or policy change must come in a transaction that also contains an ML-DSA precompile instruction. That instruction must verify the vault's key over a message encoding *this exact action*: vault address, action, amount, recipient, nonce, and a fixed domain-separation context such as `x1-pq-vault:v1`.

Policies:

| Policy | Requires | Use |
|---|---|---|
| `Ed25519AndMlDsa` **(default)** | The owner's Ed25519 key signs the transaction **and** a valid ML-DSA signature from the vault key | The transition period. An attacker must break both schemes. |
| `MlDsaOnly` | Only the ML-DSA signature; any fee payer may submit | Emergency mode if Ed25519 is considered broken. Also enables relayers. |
| `Ed25519Only` | Legacy behaviour | Not recommended. Only for vaults not yet upgraded. |

**Why hybrid uses the transaction signature.** ML-DSA data is large. A v1 transaction (4,096 bytes) has room for one ML-DSA-44 verification and a small vault instruction (measured: 4,080 bytes with the vault account and the instructions sysvar). It has **no** room for an additional Ed25519 *precompile* instruction (measured: 4,150 bytes without even a vault instruction). The Ed25519 half of the hybrid therefore comes from the transaction's own native signature: the vault simply requires the owner key to be a signer.

### 3.3 Why the fee payer can stay classical

Every X1 transaction still needs an Ed25519 fee payer. In a post-CRQC world an attacker could forge the fee payer's signature and steal *the fee payer's* balance. Vault assets would still be safe, because moving them requires an ML-DSA signature the attacker cannot produce.

Users in `MlDsaOnly` mode should therefore keep only small fee balances in Ed25519 accounts, or use a relayer.

## 4. What fits today: the size constraint

| | Public key | Signature | Fits in a legacy/v0 tx (1,232 B)? | Fits in a v1 tx (4,096 B)? |
|---|---:|---:|---|---|
| Ed25519 | 32 | 64 | yes | yes |
| ML-DSA-44 (NIST cat. 2) | 1,312 | 2,420 | **no** | **one**, with a small vault instruction |
| ML-DSA-65 (cat. 3) | 1,952 | 3,309 | no | no |
| ML-DSA-87 (cat. 5) | 2,592 | 4,627 | no | no |

Implications:

1. **v1 transactions are a prerequisite.** X1's codebase includes the v1 transaction format (SIMD-0385, 4,096 bytes) behind its own feature gate `enable_tx_v1`. Both gates must be active.
2. **ML-DSA-44 is the practical choice today.** It targets NIST security category 2, defined by NIST as at least as hard to break as finding a SHA-256 collision. The higher sets are implemented and become usable without any format change once transactions are larger.
3. **Vault instructions must be minimal.** v1 transactions have no address lookup tables, and with an ML-DSA-44 verification inline there is room for exactly the fee payer, the vault and the instructions sysvar. Measured: 4,080 bytes, or 4,094 with a 14-byte context. Adding a recipient account gives 4,113 bytes, which does not fit. Withdraw-to-owner, policy changes and key rotation fit. A payment to a third party needs a second, Ed25519-only transaction, or the future syscall below.
4. **RPC must catch up.** Validators' TPU ports already accept 4,096-byte transactions. The JSON-RPC `sendTransaction` endpoint still rejects anything over 1,232 bytes. Until a follow-up raises that limit, wallets must send ML-DSA transactions directly to the current leader's TPU over QUIC.

A future **syscall** (PROPOSED, needs a SIMD) would let a program verify against a public key stored in an account. Transactions would then carry only the signature. That frees 1,312 bytes for ML-DSA-44, enough for recipients, token accounts and richer instructions, and opens a path to stronger parameter sets.

## 5. Migration path

### 5.1 For users

1. **Generate an ML-DSA key** in a supporting wallet. The proposed derivation ties it to the existing recovery phrase, so no new backup is needed (see `WALLET_API.md`).
2. **Create a PQ vault** (hybrid policy by default). This is one transaction, signed by the user's existing Ed25519 key, that registers the ML-DSA public key hash.
3. **Move assets into the vault.** Deposits are ordinary transfers and need no ML-DSA signature.
4. **Withdraw with both signatures.** The wallet builds each vault transaction with the ML-DSA instruction automatically. The user approves once and the wallet produces both signatures. Today a withdrawal goes to the owner's own account, which is also the fee payer (see §4).
5. **If Ed25519 is ever considered broken,** switch the vault to `MlDsaOnly`. That switch itself requires an ML-DSA signature, so an attacker cannot do it. Withdrawals then go to whichever fee-payer account submits the transaction, ideally a fresh one.

**Timing matters.** Migration must complete *before* an adversary can break Ed25519. Once a key is breakable, anything still under Ed25519-only control can be stolen. That includes the "create vault and move assets" step itself.

### 5.2 For assets and programs

"Fits today" means: in one v1 transaction alongside an inline ML-DSA-44 verification, given that v1 has no lookup tables and each extra account costs 32 bytes (measured budget in `DESIGN.md` §10.2).

| Asset / authority | Path | Fits today? |
|---|---|---|
| SOL balances | Transfer into the vault PDA. Withdraw to the owner/fee payer. | **Yes** (4,080–4,094 bytes) |
| SPL tokens | Token accounts owned by the vault PDA, moved by the vault program via CPI to the token program. | **No.** Needs the token program and two token accounts. Custody works (deposits are ordinary transfers), but PQ-authorized withdrawal needs the syscall (§7, phase 5) or larger transactions. |
| Token mint / freeze authorities | Authority set to a vault PDA or a PQ-aware multisig program. | **No** (same reason). Holding the authority works. Exercising it under ML-DSA needs phase 5. |
| Program upgrade authorities | Upgrade authority set to a PQ vault PDA. | **No.** An upgrade CPI references several accounts. Phase 5. |
| Stake accounts | Staker/withdrawer authority set to a vault PDA (stake authorities may be PDAs signing via CPI). | **No.** Phase 5. |
| Validator vote / identity keys | **Not covered.** Consensus signatures stay Ed25519. A separate, longer-term research topic. | — |

**Read this table carefully.** Today's precompile secures **SOL vaults**. Everything else can be *parked* under a PQ vault, but using it under post-quantum authorization requires the account-stored-key syscall (which saves 1,312 bytes per transaction) or larger transactions. That is why the syscall is the highest-priority follow-up.

### 5.3 For wallets and dApps

* Wallets implement ML-DSA key derivation and signing, v1 transaction building, and TPU or (later) RPC submission. A wallet-standard extension (`x1:mldsa`, PROPOSED) lets dApps request ML-DSA signatures without handling keys.
* dApps that interact with vault-held assets go through the vault program's CPI interface.

## 6. How this compares to other chains

These are summaries of public proposals as reported. They are not endorsements, and the details may have changed.

### 6.1 Bitcoin (BIP-360 and related)

* As reported, **BIP-360** was merged into the BIPs repository as a *draft* in early 2026. It was originally titled "Pay to Quantum Resistant Hash" (P2QRH), and public discussion shows later renames of the proposed output type (reports mention "Pay-to-Merkle-Root" and "Pay-to-Tapscript-Hash"). It defines a new Taproot-like output type **without the quantum-vulnerable key-path spend**. As reported, it does **not** itself mandate a post-quantum signature algorithm. A companion proposal (reported as BIP-361) discusses a more aggressive migration timeline.
* No activation is reported. Inclusion in the BIPs repository documents a proposal and does not mean adoption.
* **Similarities:** Bitcoin's approach is also *opt-in* with migration. Users move coins to a new output type, much as X1 users move assets into a PQ vault. Both face the same timing problem: funds that are not migrated stay exposed.
* **Differences:** X1 can add verification natively through a feature-gated precompile and enforce policy in ordinary programs, without a new address type. Bitcoin's hashed outputs hide public keys until spend. X1 addresses are public keys, so for X1 migration *into* a PQ-controlled account is the only protection.

### 6.2 Ethereum

* As reported, the Ethereum Foundation has a dedicated post-quantum effort (pq.ethereum.org). Public drafts include **EIP-8051** (an ML-DSA verification precompile) and **EIP-8052** (a Falcon verification precompile). A later draft, **EIP-8355**, argues for covering ML-DSA-44, -65 and -87 rather than only ML-DSA-44. Ethereum's stated direction leans on **account abstraction** so accounts can choose their own signature schemes. Timelines reported for core PQ infrastructure run to around 2029. These are planning targets.
* **Similarities:** The X1 design is closely analogous: a verification precompile plus programmable accounts (vault programs, much like smart accounts) that decide which signatures to require.
* **Differences:** Ethereum's discussion weighs Falcon, whose signatures are much smaller (useful under tight size limits), against ML-DSA. X1 chose ML-DSA for this first step: it is NIST's primary standard and has a mature, `no_std`, `unsafe`-free Rust implementation. A Falcon (FN-DSA) precompile could be a later addition if its standard (FIPS 206) is finalized and size pressure demands it.

## 7. Roadmap

| Phase | Contents | Status |
|---|---|---|
| 0 | ML-DSA precompile, feature gate, cost model, SDK crate, tests (NIST KATs) | **Implemented** (PR #62, gate inactive) |
| 1 | Custody-held feature key, CI hardening, external review | To do |
| 2 | Testnet: activate `enable_tx_v1`, then `enable_mldsa_precompile`. TPU-direct client tooling. | PROPOSED |
| 3 | RPC accepts 4,096-byte v1 transactions. TypeScript SDK and wallet-standard `x1:mldsa` extension. Reference **PQ vault program**. | PROPOSED |
| 4 | Mainnet activation. Wallet rollout. Migration campaign for authorities (upgrade, mint, stake). | PROPOSED |
| 5 | `sol_mldsa_verify` syscall with account-stored keys. Per-parameter-set pricing. Fee-side pricing of precompile verification. | PROPOSED (needs SIMD) |
| 6 | Larger transactions (ML-DSA-65/87 inline), possibly native PQ transaction signatures; research on PQ consensus keys | Research |

## 8. Summary

X1 can start offering post-quantum protection **now**, without changing the transaction format or consensus. It adds an opt-in, feature-gated ML-DSA verifier and builds vault programs that require it, combined with the existing Ed25519 signature for defense in depth. Today's constraint is size:

* only ML-DSA-44 fits;
* only in v1 transactions;
* only with a minimal vault instruction, which in practice means PQ-authorized **SOL** withdrawals to the owner;
* only through direct TPU submission until RPC limits are raised.

Tokens, authorities and stake can be parked under PQ vaults, but exercising them under ML-DSA needs the account-stored-key syscall or larger transactions. The roadmap addresses each of these steps in turn.

---

*References*

* NIST FIPS 204, Module-Lattice-Based Digital Signature Standard: https://csrc.nist.gov/pubs/fips/204/final
* BIP-360 discussion (bitcoindev mailing list): https://groups.google.com/g/bitcoindev/c/oQKezDOc4us
* Ethereum post-quantum: https://pq.ethereum.org/ and https://ethereum.org/roadmap/security/quantum-resistance/
* EIP-8051/8052 overview: https://pq.ethereum.org/blog/pq-precompiles-eip-8051-8052/
* EIP-8355: https://eips.ethereum.org/EIPS/eip-8355
* Implementation details: `DESIGN.md` (this directory)
