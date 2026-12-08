# ML-DSA wallet integration

*Status: matches the combined ML-DSA release (PR #71, branch `feat/mldsa-v41-combined`). Implemented: the precompile, the
`sol_mldsa_verify` syscall, native ML-DSA accounts (ML-DSA-44 and -87), the Rust crates, the `mldsa-cli`
command-line client and the JavaScript SDK `x1-mldsa-sdk` (`tools/mldsa-js`). Marked 📝 PROPOSAL: the
recovery-phrase key derivation (§2.2) and the wallet-standard extension (§5), which no wallet implements yet.*

Byte layouts, fees and gates are specified in [`TECH-DESIGN-GUIDE.md`](TECH-DESIGN-GUIDE.md); this document covers
what a wallet has to do.

---

## 1. What a wallet does

| account model | what the user holds | transaction | needs |
|---|---|---|---|
| **native ML-DSA account** (recommended) | an ML-DSA key; the account address is derived from it (off-curve) | ML-DSA marker in the signature slot + `MLDSAAccountAuth111…` instruction; the ML-DSA key pays the fee, no Ed25519 key involved | `enable_tx_v1`, `enable_mldsa_accounts`; ML-DSA-87 also `enable_tx_v1_8k`, `enable_mldsa_87` |
| **program-defined** | an ML-DSA key registered in a program's account | program instruction + `sol_mldsa_verify` or a precompile instruction (v1 transactions only) | `enable_mldsa_verify_syscall` / `enable_mldsa_precompile` (+ `enable_tx_v1`) |

A wallet holds funds under an ML-DSA key with a **native ML-DSA account** ([`native-accounts.md`](native-accounts.md)).
Programs that need ML-DSA authorization verify signatures themselves, with the precompile (instruction
introspection) or `sol_mldsa_verify`.

**ML-DSA-87 is the default parameter set** for key generation, account creation and the examples in this document
(JS `DEFAULT_PARAMETER_SET = 87`, `MlDsaKeypair.generate()`, `mldsa-cli keygen`, Rust
`MlDsaAccountKeypair::from_seed_87` / `builder::DEFAULT_PARAMETER_SET`). ML-DSA-44 is an explicit option (`MlDsaKeypair.generate(44)`,
`new MlDsaKeypair(44, seed)`, `mldsa-cli keygen --param 44`, `MlDsaAccountKeypair::from_seed_44`). A native ML-DSA-87
transaction is larger than 4,096 bytes, so it needs `enable_tx_v1_8k` and `enable_mldsa_87`; on a cluster where those
are not active yet, only ML-DSA-44 accounts can send.

Steps for a native account:

1. Generate and store an ML-DSA seed (§2).
2. Show the address `nativeAddress(level, pk)` (`TECH-DESIGN-GUIDE.md` §5) and its balance.
3. Build a v1 transaction with the ML-DSA signer as fee payer, set `compute_unit_limit` and
   `loaded_accounts_data_size_limit` in the v1 config (they default to 0).
4. Price it with `getFeeForMessage` (ML-DSA-44 transfer 145,500 lamports, ML-DSA-87 419,330); preview with
   `simulateTransaction` and `sigVerify: false` before asking the user to sign.
5. Sign the message (deterministically, §2.4) with all auth-entry signature bytes zeroed under context
   `"x1-mldsa-account-v1"`, insert the signature and the marker slot, send with `sendTransaction` (JSON-RPC accepts v1 up to the gate limit).

`x1-mldsa-sdk` does steps 2–5 (`MlDsaKeypair`, `buildNativeTransferTx`, `buildNativeTx`, `Rpc`), see
`tools/mldsa-js/README.md`; `mldsa-cli account …` does the same from the shell.

Sizes: an ML-DSA-87 native transfer is 7,487 bytes (8 KB v1 only), ML-DSA-44 is 4,000 bytes (fits 4 KB v1). Legacy
and v0 transactions (1,232 bytes) cannot carry an ML-DSA signature.

## 2. Key generation and storage

### 2.1 Background

The FIPS 204 key generation `ML-DSA.KeyGen_internal(ξ)` is deterministic in a **32-byte seed ξ**. Both RustCrypto `ml-dsa` (`SigningKey::<P>::from_seed`) and `@noble/post-quantum` (`ml_dsa44.keygen(seed)`) expose it. We checked that the two produce identical public keys from the same ξ. Wallets therefore only need to store ξ.

### 2.2 Derivation from the existing recovery phrase (PROPOSAL)

```
bip39_seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048, 64)   // standard BIP-39
ξ = HMAC-SHA512(key  = "X1 ML-DSA seed v1",
                data = bip39_seed (64) || u8(parameter_set) || u32be(account) || u32be(index))[0..32]
(sk, pk) = ML-DSA-<parameter_set>.KeyGen_internal(ξ)
```

* `parameter_set` ∈ {44, 65, 87}. Use **87** by default (44 as an explicit option; native accounts support 44 and 87). Including it means a key at one level is never related to a key at another level.
* `account`, `index`: unsigned 32-bit integers, analogous to BIP-44 account/index. All derived keys are independent: there is no public derivation and no hierarchy.
* **Why this is safe against a quantum adversary.** A quantum attacker who breaks a user's Ed25519 key with Shor's algorithm learns the Ed25519 *secret scalar* of that one key. With SLIP-0010 Ed25519 derivation, which is hardened-only and hash-based, the attacker does *not* learn the BIP-39 seed. The ML-DSA seed sits behind a separate HMAC branch of that seed, so it stays secret. If the BIP-39 seed itself is exposed, the attacker has both keys anyway.
* **Why not BIP-32/SLIP-0010 paths?** Those define elliptic-curve child derivation. ML-DSA has no use for it, and a flat domain-separated HMAC is simpler to audit. Wallets may present it in their UI as a path, e.g. `x1-mldsa/44/account'/index'`.

**Test vector** (parameter set 44; computed with RustCrypto `ml-dsa` and checked with `@noble/post-quantum`. A PROPOSAL vector, not a standard):

| Input | Value |
|---|---|
| mnemonic | `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about` (no passphrase) |
| bip39_seed | `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4` |
| ξ (set 44, account 0, index 0) | `7a5f3b5889507896f3407fc016e034d4ef22decb7f64b1d721b71107f87265ac` |
| SHA-256(pk) | `b81bb166ec9511ec7f0f5e43c2f0a8f26f5f01567a94c6cd307ae2987a9a6ad1` |
| ξ (set 44, account 1, index 0) | `c14717be706d52da86a75e44777e685c82db2a587c91215b91d43c27490b461c` |
| SHA-256(pk) | `52adec13a84294e861fd4a54889583b33fdd6c915b7651da10f169d98d00b94a` |

### 2.3 Storage

* Store **only ξ (32 bytes)**, encrypted with the same protection as Ed25519 seeds. Re-derive the expanded signing key in memory when needed, and zeroize it after signing.
* The public key (2,592 bytes for ML-DSA-87, 1,312 for ML-DSA-44) and its SHA-256 **fingerprint** may be cached in plaintext. Show users the fingerprint as the key identity, for example the first 8 bytes of SHA-256(pk) in base58.
* **Never export** expanded secret keys. Export or backup is either the recovery phrase (when derived) or ξ.
* Hardware wallets: ML-DSA signing needs noticeably more RAM and time than Ed25519. Support depends on the device and is out of scope here.

### 2.4 Signing mode

* Sign **deterministically** only. The Rust SDK, `mldsa-cli` and `x1-mldsa-sdk` have no randomized (hedged) mode
  (JS `MlDsaKeypair.sign(message, context)` takes no options argument). The chain would accept a hedged signature,
  but a wallet must not produce one.
* **To retry, resend the same signed bytes; never re-sign.** A re-signed copy of the same transaction is a different
  transaction id (the ML-DSA signature, and the marker derived from it, are part of the transaction). While the first
  copy is in the status cache, the cluster rejects a re-signed copy as `AlreadyProcessed`, because with
  `enable_mldsa_accounts` a processed native ML-DSA transaction is also keyed on its signing payload. Wallets must not
  rely on that: a re-signed copy has a transaction id the wallet never saw confirmed, so a wallet that re-signs loses
  track of what landed, and on a fork where the first copy did not land the two copies compete for the same intent.
  Resending the identical bytes keeps one transaction id everywhere.
* Signature bytes are not a stable identity for an intent. Never use them as an identifier or a replay key.

## 3. Native-account signing details

* Message: `VersionedMessage::serialize()` (with the `0x81` v1 prefix) where every signature byte in the auth entry is
  zero; context `"x1-mldsa-account-v1"`.
* Marker slot (64 bytes): `sha256(sig) || sha256(0x01 || sig)[..24] || scheme || "x1mldsa"`, scheme 1 = ML-DSA-44,
  3 = ML-DSA-87. The transaction id (first signature) is this marker.
* **Exactly one ML-DSA signer per transaction** (`MAX_AUTH_ENTRIES = 1`); a transaction with two ML-DSA signers is
  rejected. Ed25519 co-signers are allowed and sign the final message after the ML-DSA signature is in.

## 4. Rust SDK

`x1-mldsa-program` (`mldsa-program/`): program id, `MlDsaParameterSet`, sizes, `MlDsaSignatureOffsets`,
`new_mldsa_instruction_with_signature`, `offsets_to_mldsa_instruction`, prices
(`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`, `verify_compute_units`) and the syscall ABI
(`syscall` module), and `RESERVED_CONTEXTS` / `is_reserved_context`. `x1-mldsa-account` (feature `builder`):
native-account address derivation and transaction building; `MlDsaAccountKeypair::from_seed_87` is ML-DSA-87,
`from_seed_44` ML-DSA-44 (there is no level-less `from_seed`: a seed derives a different key at each level, so the
level is always named), and `MlDsaAccountKeypair::sign` only signs v1 signing payloads.

## 5. Wallet-standard extension (📝 PROPOSAL)

Wallet-standard features are namespaced `"<chain>:<feature>"`. Proposed feature: **`x1:mldsa`**, version `1.0.0`.

```ts
import type { WalletAccount } from "@wallet-standard/base";

export const X1Mldsa = "x1:mldsa" as const;

export type X1MldsaFeature = {
  readonly [X1Mldsa]: {
    readonly version: "1.0.0";
    readonly supportedParameterSets: readonly (44 | 65 | 87)[];   // native accounts: 44, 87
    getMldsaPublicKey(input: X1MldsaGetPublicKeyInput): Promise<X1MldsaGetPublicKeyOutput>;
    signMldsa(...inputs: readonly X1MldsaSignInput[]): Promise<readonly X1MldsaSignOutput[]>;
    signAndSendHybridTransaction?(input: X1MldsaHybridInput): Promise<X1MldsaHybridOutput>;
  };
};

export interface X1MldsaGetPublicKeyInput {
  account: WalletAccount;            // the Ed25519 account this PQ key is paired with
  parameterSet?: 44 | 65 | 87;       // default 87
  index?: number;                    // default 0 (PROPOSAL §2.2)
}
export interface X1MldsaGetPublicKeyOutput {
  parameterSet: 44 | 65 | 87;
  publicKey: Uint8Array;             // 1312 / 1952 / 2592 bytes
  fingerprint: string;               // base58(SHA-256(publicKey)[0..8]) for display
}

export interface X1MldsaSignInput {
  account: WalletAccount;
  parameterSet?: 44 | 65 | 87;       // default 87
  message: Uint8Array;               // keep short: every byte is in the transaction
  context: Uint8Array;               // 0..=255 bytes, not a reserved context; wallet displays it
  display?: { title: string; details: Record<string, string> };  // human-readable action
}
export interface X1MldsaSignOutput {
  signature: Uint8Array;             // 2420 / 3309 / 4627 bytes
  publicKey: Uint8Array;
  instructionData: Uint8Array;       // ready-made precompile instruction data (DESIGN.md §4.3)
}

export interface X1MldsaHybridInput {
  account: WalletAccount;            // Ed25519 fee payer / owner
  transaction: Uint8Array;           // unsigned v1 message; must contain exactly one ML-DSA ix
                                     // (exactly one ML-DSA signer per transaction)
                                     // whose signature bytes are zero placeholders
  mldsa: { parameterSet: 44 | 87; message: Uint8Array; context: Uint8Array };
  submit: { via: "rpc" | "tpu"; endpoint?: string };
}
export interface X1MldsaHybridOutput {
  signature: string;                 // base58 Ed25519 tx signature
  wireTransaction: Uint8Array;
}
```

**Wallet obligations**

* Refuse `signMldsa` if `context.length > 255`, the parameter set is not supported, or the context is a **reserved
  context** (`x1-mldsa-account-v1`, the native-account transaction context; JS `RESERVED_SIGNING_CONTEXTS` /
  `isReservedSigningContext`, Rust `x1_mldsa_program::is_reserved_context`). A signature under that context would
  authorize native-account transactions, so a dApp must never get one. The precompile (`InvalidSignature`) and
  `sol_mldsa_verify` (`ReservedContext`, 6) refuse that context anyway, but a wallet must refuse it before signing.
* Sign deterministically (§2.4).
* Show the context and the decoded action, and warn when a dApp asks to sign under a context that belongs to a program it is not interacting with.
* `signAndSendHybridTransaction` fills in the ML-DSA signature, re-checks that the precompile instruction's public key, message and context match `mldsa`, then signs with Ed25519, so both halves cover the same intent. It also rejects transactions larger than the cluster's v1 limit (4,096 bytes, or 8,192 with `enable_tx_v1_8k`).

**Errors** (📝 PROPOSED, wallet-standard style `{ code, message }`):

| Code | Name | When |
|---:|---|---|
| 4001 | `UserRejected` | the user declined |
| 4100 | `Unauthorized` | the account is not connected |
| 4200 | `UnsupportedParameterSet` | not in `supportedParameterSets` |
| 4201 | `ContextTooLong` | context > 255 bytes |
| 4202 | `TransactionTooLarge` | over the cluster's v1 limit (4,096 / 8,192 bytes) |
| 4203 | `ClusterFeatureInactive` | a gate the transaction needs (`enable_tx_v1`, `enable_mldsa_precompile`, `enable_mldsa_accounts`, `enable_tx_v1_8k`, `enable_mldsa_87`) is not active |
| 4204 | `ReservedContext` | `signMldsa` asked for a reserved context (`x1-mldsa-account-v1`) |

Gate ids and the full list (including `enable_x1_tx_v1_fees`, the X1 v1 fee rules, and `enable_mldsa_fee_model`,
which a transaction does not need but which change its fee) are in [`rollout.md`](rollout.md).

---

## 6. Error codes

### 6.1 Precompile

A failing precompile fails the transaction with `TransactionError::InstructionError(ix_index, InstructionError::Custom(n))`. `n` is the `solana_precompile_error::PrecompileError` discriminant (via `InstructionError: From<T: ToPrimitive>`):

| `Custom(n)` | `PrecompileError` | ML-DSA cause | Wallet message (suggested) |
|---:|---|---|---|
| 0 | `InvalidPublicKey` | not reachable for ML-DSA (key length fixed by parameter set) | — |
| 1 | `InvalidRecoveryId` | never | — |
| 2 | `InvalidSignature` | malformed signature encoding, verification failed (wrong key/message/context), or a reserved context (`x1-mldsa-account-v1`) | "Post-quantum signature rejected" |
| 3 | `InvalidDataOffsets` | parameter set not 44/65/87, or 87 while `enable_mldsa_87` is inactive; reserved ≠ 0; context > 255; instruction index out of range; offset + length past end | "Malformed ML-DSA instruction (offsets)" |
| 4 | `InvalidInstructionDataSize` | < 2 bytes; `num_signatures` 0 or > 8; padding ≠ 0; truncated offsets table | "Malformed ML-DSA instruction (size)" |

### 6.2 Other errors wallets will see

| Error | Meaning |
|---|---|
| `ProgramAccountNotFound` | the precompile's (or auth program's) gate is not active |
| `UnsupportedVersion` | `enable_tx_v1` is not active, or a legacy / v0 transaction calls the ML-DSA precompile while `enable_mldsa_precompile` is active (the precompile is v1-only; no fee is charged) |
| `SignatureFailure` | a native ML-DSA signature is invalid, or `enable_mldsa_accounts` (or, for ML-DSA-87, `enable_mldsa_87`) is not active; no fee is charged |
| RPC `transaction has a native ML-DSA signer but feature enable_mldsa_accounts (…) is not active` | the cluster does not accept native ML-DSA signers yet (also returned with `skipPreflight`) |
| RPC `decoded … too large: N bytes (max: M bytes)` | over the cluster's size limit: 1,232 without `enable_tx_v1`, 4,096 with it, 8,192 with `enable_tx_v1_8k` |
| `AlreadyProcessed` | the transaction, or a re-signed copy of the same native ML-DSA signing payload, is already in the status cache (§2.4) |
| syscall program `Custom(n)` | `sol_mldsa_verify` return code: 1 InvalidParameterSet (also level 87 while `enable_mldsa_87` is inactive), 2 signature length, 3 key length, 4 context too long, 5 InvalidSignature, 6 ReservedContext |

### 6.3 Client-side builder errors (`x1-mldsa-program`)

| Rust `MlDsaInstructionError` | Cause |
|---|---|
| `InvalidPublicKeyLength` | pk length ≠ parameter-set size |
| `InvalidSignatureLength` | sig length ≠ parameter-set size |
| `ContextTooLong` | ctx > 255 |
| `DataTooLarge` | instruction data > 65,535 bytes, or a u16 field out of range (TS) |
| `InvalidNumberOfSignatures` | 0 or > 8 records |
