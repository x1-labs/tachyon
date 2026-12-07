# ML-DSA wallet support: API specification

*Status: draft, 2026-12-05.*

**Implemented** in the codebase (branch `feat/mldsa-precompile`, PR #62):

* the on-chain precompile;
* the Rust crate `x1-mldsa-program`.

Everything else in this document is **PROPOSED**: the TypeScript SDK, the key derivation, the wallet-standard extension, the vault message format and the vault program interface. The TypeScript instruction builder in §4.2 is a reference implementation. It is not a published package, but it **was verified byte-for-byte** against the Rust crate (§4.2.1).

Legend: ✅ implemented · 🧪 reference code verified in this document · 📝 PROPOSED

---

## 1. Overview

A wallet that supports X1 post-quantum vaults has to do five things:

1. **Generate and store** an ML-DSA key (📝 §2).
2. **Sign** messages with ML-DSA, with a context string (🧪 §4.3).
3. **Build** the precompile instruction that carries public key, signature, context and message (✅ Rust §6, 🧪 TS §4.2).
4. **Build a v1 transaction** (4,096 bytes) containing that instruction plus the consuming program's instruction (📝 §4.5). Legacy/v0 transactions (1,232 bytes) cannot carry any ML-DSA signature.
5. **Submit** it, for now **directly to the leader's TPU over QUIC**. JSON-RPC `sendTransaction` still rejects transactions larger than 1,232 bytes; a follow-up will raise the limit (📝 §4.6).

### Prerequisites on the cluster

* Feature `enable_tx_v1` (`4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv`) is active.
* Feature `enable_mldsa_precompile` (`7SRDB38VRAiYsUmFEgroXDQPzvmRVouGbmyj7ms8ferb` on the PR branch; the id may change before merge) is active.

### Size budget (measured, see DESIGN §10.2)

| Transaction content | Bytes | of 4,096 |
|---|---:|---:|
| ML-DSA-44 verify only (32-byte msg, empty ctx) | 3,970 | 126 left |
| + minimal consumer (1 account, 8 data bytes) | 4,047 | 49 left |
| + vault-style consumer (vault + instructions sysvar, 8 data bytes) | 4,080 | 16 left |
| message moved into the vault instruction (D) | 4,072 | 24 left |
| C + 14-byte context | 4,094 | 2 left |
| + vault consumer with a third account (recipient) | 4,113 | **does not fit** |
| + separate ed25519 precompile instruction | 4,150 | **does not fit** |

The context string and message length come out of this budget. A 14-byte context such as `x1-pq-vault:v1` costs 14 bytes. **Sign a 32-byte digest, not a long message**, and keep contexts short. Only **ML-DSA-44** fits. v1 has no address lookup tables, so the consuming instruction can reference only the fee payer, the vault and the instructions sysvar. **Third-party recipients do not fit.** Supported single-transaction actions are withdraw-to-owner (owner = fee payer), set policy, and rotate key (by hash). Hybrid Ed25519 + ML-DSA uses the transaction's *native* Ed25519 signature for the classical half.

---

## 2. Key generation and storage (📝 PROPOSAL)

### 2.1 Background

The FIPS 204 key generation `ML-DSA.KeyGen_internal(ξ)` is deterministic in a **32-byte seed ξ**. Both RustCrypto `ml-dsa` (`SigningKey::<P>::from_seed`) and `@noble/post-quantum` (`ml_dsa44.keygen(seed)`) expose it. We checked that the two produce identical public keys from the same ξ. Wallets therefore only need to store ξ.

### 2.2 Derivation from the existing recovery phrase (PROPOSAL)

```
bip39_seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048, 64)   // standard BIP-39
ξ = HMAC-SHA512(key  = "X1 ML-DSA seed v1",
                data = bip39_seed (64) || u8(parameter_set) || u32be(account) || u32be(index))[0..32]
(sk, pk) = ML-DSA-<parameter_set>.KeyGen_internal(ξ)
```

* `parameter_set` ∈ {44, 65, 87}. Use **44** today. Including it means a 65/87 key is never related to a 44 key.
* `account`, `index`: unsigned 32-bit integers, analogous to BIP-44 account/index. All derived keys are independent: there is no public derivation and no hierarchy.
* **Why this is safe against a quantum adversary.** A quantum attacker who breaks a user's Ed25519 key with Shor's algorithm learns the Ed25519 *secret scalar* of that one key. With SLIP-0010 Ed25519 derivation, which is hardened-only and hash-based, the attacker does *not* learn the BIP-39 seed. The ML-DSA seed sits behind a separate HMAC branch of that seed, so it stays secret. If the BIP-39 seed itself is exposed, the attacker has both keys anyway.
* **Why not BIP-32/SLIP-0010 paths?** Those define elliptic-curve child derivation. ML-DSA has no use for it, and a flat domain-separated HMAC is simpler to audit. Wallets may present it in their UI as a path, e.g. `x1-mldsa/44/account'/index'`.

**Test vector** (computed with the reference code in §4.3. A PROPOSAL vector, not a standard):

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
* The public key (1,312 bytes) and its SHA-256 **fingerprint** may be cached in plaintext. Show users the fingerprint as the key identity, for example the first 8 bytes of SHA-256(pk) in base58.
* **Never export** expanded secret keys. Export or backup is either the recovery phrase (when derived) or ξ.
* Hardware wallets: ML-DSA-44 signing needs noticeably more RAM and time than Ed25519. Support depends on the device and is out of scope here.

### 2.4 Signing mode

* FIPS 204 defines **hedged** signing (fresh randomness mixed in) and **deterministic** signing. Both produce signatures the precompile accepts.
* Recommendation: use **hedged** signing in production, because it is more robust against fault and side-channel attacks. Use deterministic signing only for tests and reproducible vectors.
* Signatures are not unique. Never use signature bytes as an identifier or a replay key.

---

## 3. Vault message format (📝 PROPOSAL)

The precompile verifies arbitrary bytes. Binding them to an action is the job of the consuming (vault) program. Proposed format, shared by wallets and the reference vault program:

```
context = "x1-pq-vault:v1"                                  (14 bytes, FIPS 204 ctx)
message = SHA-256(
    "x1-pq-vault-msg:v1"          // 18 bytes, ASCII
 || vault_program_id              // 32
 || vault_address                 // 32
 || u64le(nonce)                  // 8, vault's current nonce, incremented on use
 || u8(action_tag)                // 1, e.g. 0 = transfer SOL, 1 = transfer token, 2 = set policy, 3 = rotate key
 || SHA-256(action_payload)       // 32, borsh-serialized action arguments
)                                 // = 32-byte message signed by ML-DSA
```

* The program recomputes `message` from its instruction arguments and account state. It accepts only if the ML-DSA instruction carries exactly this message, the stored key and the fixed context (see the checker in §6.3).
* The nonce gives replay protection. The vault and program ids give cross-vault and cross-program separation. The context gives cross-application separation.
* Wallets **must** show the decoded action (not the hash) to the user before signing.

---

## 4. TypeScript SDK (📝 PROPOSED package `@x1/mldsa`)

### 4.1 Constants and types

```ts
export const MLDSA_PROGRAM_ID = "MLDSASigVerify11111111111111111111111111111";
export type MlDsaParameterSet = 44 | 65 | 87;
// sizes: 44 → pk 1312 / sig 2420; 65 → 1952 / 3309; 87 → 2592 / 4627
```

### 4.2 Instruction builder (🧪 reference implementation)

This mirrors `x1-mldsa-program` exactly: same field order, little-endian u16 fields, same payload order `[header][offsets][pk][sig][ctx][msg]`, all instruction indexes `0xFFFF`, the same validation, and the same error names as `MlDsaInstructionError`.

```ts
// Reference TypeScript builder for the X1 ML-DSA precompile instruction data.
// Byte layout mirrors x1-mldsa-program (mldsa-program/src/lib.rs).
export const MLDSA_PROGRAM_ID = "MLDSASigVerify11111111111111111111111111111";
export const SIGNATURE_OFFSETS_START = 2;
export const SIGNATURE_OFFSETS_SERIALIZED_SIZE = 22;
export const DATA_START = SIGNATURE_OFFSETS_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE; // 24
export const MAX_SIGNATURES_PER_INSTRUCTION = 8;
export const MAX_CONTEXT_LEN = 255;
export const CURRENT_INSTRUCTION_INDEX = 0xffff;

export type MlDsaParameterSet = 44 | 65 | 87;
export const MLDSA_SIZES: Record<MlDsaParameterSet, { publicKey: number; signature: number }> = {
  44: { publicKey: 1312, signature: 2420 },
  65: { publicKey: 1952, signature: 3309 },
  87: { publicKey: 2592, signature: 4627 },
};

export interface MlDsaSignatureOffsets {
  parameterSet: MlDsaParameterSet;
  signatureOffset: number;
  signatureInstructionIndex: number;
  publicKeyOffset: number;
  publicKeyInstructionIndex: number;
  messageDataOffset: number;
  messageDataSize: number;
  messageInstructionIndex: number;
  contextOffset: number;
  contextSize: number;
  contextInstructionIndex: number;
}

export type MlDsaInstructionErrorCode =
  | "InvalidPublicKeyLength" | "InvalidSignatureLength" | "ContextTooLong"
  | "DataTooLarge" | "InvalidNumberOfSignatures";
export class MlDsaInstructionError extends Error {
  constructor(public readonly code: MlDsaInstructionErrorCode) { super(code); }
}

const u16 = (v: number): number => {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new MlDsaInstructionError("DataTooLarge");
  return v;
};

export function encodeMlDsaSignatureOffsets(o: MlDsaSignatureOffsets): Uint8Array {
  const out = new Uint8Array(SIGNATURE_OFFSETS_SERIALIZED_SIZE);
  const dv = new DataView(out.buffer);
  out[0] = o.parameterSet;
  out[1] = 0; // reserved
  [
    o.signatureOffset, o.signatureInstructionIndex,
    o.publicKeyOffset, o.publicKeyInstructionIndex,
    o.messageDataOffset, o.messageDataSize, o.messageInstructionIndex,
    o.contextOffset, o.contextSize, o.contextInstructionIndex,
  ].forEach((v, i) => dv.setUint16(2 + 2 * i, u16(v), true));
  return out;
}

/** Mirrors offsets_to_mldsa_instruction(): header + offsets, no payload. */
export function offsetsToMlDsaInstructionData(offsets: MlDsaSignatureOffsets[]): Uint8Array {
  if (offsets.length < 1 || offsets.length > MAX_SIGNATURES_PER_INSTRUCTION)
    throw new MlDsaInstructionError("InvalidNumberOfSignatures");
  const out = new Uint8Array(SIGNATURE_OFFSETS_START + offsets.length * SIGNATURE_OFFSETS_SERIALIZED_SIZE);
  out[0] = offsets.length; out[1] = 0;
  offsets.forEach((o, i) => out.set(encodeMlDsaSignatureOffsets(o), SIGNATURE_OFFSETS_START + i * SIGNATURE_OFFSETS_SERIALIZED_SIZE));
  return out;
}

/** Mirrors new_mldsa_instruction_with_signature(): [hdr][offsets][pk][sig][ctx][msg]. */
export function buildMlDsaVerifyInstructionData(args: {
  parameterSet: MlDsaParameterSet; message: Uint8Array; signature: Uint8Array;
  publicKey: Uint8Array; context?: Uint8Array;
}): Uint8Array {
  const { parameterSet, message, signature, publicKey } = args;
  const context = args.context ?? new Uint8Array();
  const sizes = MLDSA_SIZES[parameterSet];
  if (publicKey.length !== sizes.publicKey) throw new MlDsaInstructionError("InvalidPublicKeyLength");
  if (signature.length !== sizes.signature) throw new MlDsaInstructionError("InvalidSignatureLength");
  if (context.length > MAX_CONTEXT_LEN) throw new MlDsaInstructionError("ContextTooLong");
  const publicKeyOffset = DATA_START;
  const signatureOffset = publicKeyOffset + publicKey.length;
  const contextOffset = signatureOffset + signature.length;
  const messageDataOffset = contextOffset + context.length;
  const total = messageDataOffset + message.length;
  u16(total); // whole instruction must stay addressable by u16 offsets
  const data = new Uint8Array(total);
  data[0] = 1; data[1] = 0;
  data.set(encodeMlDsaSignatureOffsets({
    parameterSet,
    signatureOffset, signatureInstructionIndex: CURRENT_INSTRUCTION_INDEX,
    publicKeyOffset, publicKeyInstructionIndex: CURRENT_INSTRUCTION_INDEX,
    messageDataOffset, messageDataSize: message.length, messageInstructionIndex: CURRENT_INSTRUCTION_INDEX,
    contextOffset, contextSize: context.length, contextInstructionIndex: CURRENT_INSTRUCTION_INDEX,
  }), SIGNATURE_OFFSETS_START);
  data.set(publicKey, publicKeyOffset);
  data.set(signature, signatureOffset);
  data.set(context, contextOffset);
  data.set(message, messageDataOffset);
  return data;
}
```

#### 4.2.1 Verification against Rust

A scratch program built against `x1-mldsa-program` (path dependency on this branch) and `ml-dsa =0.1.2` produced, for ML-DSA-44 with seed `[42; 32]`, message `"x1 pq vault: withdraw 1000 to ABC"` and context `"x1-vault-v1"`:

* the public key;
* a `sign_deterministic` signature;
* `new_mldsa_instruction_with_signature(...).data` (3,800 bytes);
* `offsets_to_mldsa_instruction(&[o65, o44]).data` for two cross-instruction records.

The TypeScript code above, run with Bun and `@noble/post-quantum@0.5.2`, reproduced all of it:

| Check | Result |
|---|---|
| `ml_dsa44.keygen(seed)` public key == Rust `SigningKey::from_seed(seed)` | ✅ identical |
| `ml_dsa44.sign(msg, sk, {context, extraEntropy:false})` == Rust `sign_deterministic(msg, ctx)` | ✅ identical |
| noble verifies the Rust signature | ✅ |
| `buildMlDsaVerifyInstructionData` == Rust `new_mldsa_instruction_with_signature` | ✅ byte-identical (3,800 bytes) |
| `offsetsToMlDsaInstructionData` == Rust `offsets_to_mldsa_instruction` | ✅ byte-identical |

The first 24 bytes of that instruction (header + offsets), annotated:

```
01 00                 num_signatures = 1, padding
2c 00                 parameter_set = 44, reserved = 0
38 05  ff ff          signature_offset = 1336,  signature_instruction_index = 0xFFFF
18 00  ff ff          public_key_offset = 24,   public_key_instruction_index = 0xFFFF
b7 0e  21 00  ff ff   message_data_offset = 3767, message_data_size = 33, message_instruction_index = 0xFFFF
ac 0e  0b 00  ff ff   context_offset = 3756, context_size = 11, context_instruction_index = 0xFFFF
```

### 4.3 Keys and signing (🧪 code verified, 📝 API PROPOSED)

```ts
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const IMPLS = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 } as const;
const DOMAIN = new TextEncoder().encode("X1 ML-DSA seed v1");

/** PROPOSAL §2.2 */
export function deriveMlDsaSeed(bip39Seed: Uint8Array, parameterSet: MlDsaParameterSet,
                                account = 0, index = 0): Uint8Array {
  if (bip39Seed.length !== 64) throw new Error("expected 64-byte BIP-39 seed");
  const data = new Uint8Array(73);
  const dv = new DataView(data.buffer);
  data.set(bip39Seed, 0);
  data[64] = parameterSet;
  dv.setUint32(65, account >>> 0, false);
  dv.setUint32(69, index >>> 0, false);
  return hmac(sha512, DOMAIN, data).slice(0, 32);
}

export interface MlDsaKeypair { parameterSet: MlDsaParameterSet; publicKey: Uint8Array; secretKey: Uint8Array }

export function mldsaKeypairFromSeed(parameterSet: MlDsaParameterSet, seed: Uint8Array): MlDsaKeypair {
  const { publicKey, secretKey } = IMPLS[parameterSet].keygen(seed); // FIPS 204 KeyGen_internal(ξ)
  return { parameterSet, publicKey, secretKey };
}

export interface SignMldsaOptions {
  context?: Uint8Array;        // 0..=255 bytes, default empty
  deterministic?: boolean;     // default false (hedged)
}

export function signMldsa(kp: MlDsaKeypair, message: Uint8Array, opts: SignMldsaOptions = {}): Uint8Array {
  const context = opts.context ?? new Uint8Array();
  if (context.length > 255) throw new MlDsaInstructionError("ContextTooLong");
  return IMPLS[kp.parameterSet].sign(message, kp.secretKey, {
    context,
    ...(opts.deterministic ? { extraEntropy: false } : {}),
  });
}

export function verifyMldsa(parameterSet: MlDsaParameterSet, publicKey: Uint8Array, message: Uint8Array,
                            signature: Uint8Array, context = new Uint8Array()): boolean {
  return IMPLS[parameterSet].verify(signature, message, publicKey, { context });
}
```

`@noble/post-quantum` 0.5.x signature order is `sign(msg, secretKey, opts)` and `verify(sig, msg, publicKey, opts)`. Pin the exact version: the argument order differs between major versions of that library.

### 4.4 Instruction helpers (📝 PROPOSED)

The SDK is framework-agnostic. It returns a plain instruction shape that adapters convert to `@solana/web3.js` `TransactionInstruction` or `@solana/kit` `IInstruction`:

```ts
export interface X1Instruction {
  programAddress: string;                       // base58
  accounts: { address: string; isSigner: boolean; isWritable: boolean }[];
  data: Uint8Array;
}

/** One self-contained ML-DSA verification (key, sig, ctx, msg inline). No accounts. */
export function buildMldsaVerifyInstruction(args: {
  parameterSet: MlDsaParameterSet; publicKey: Uint8Array; signature: Uint8Array;
  message: Uint8Array; context?: Uint8Array;
}): X1Instruction {
  return { programAddress: MLDSA_PROGRAM_ID, accounts: [], data: buildMlDsaVerifyInstructionData(args) };
}

/** Sign and build in one step. */
export function signAndBuildMldsaVerifyInstruction(kp: MlDsaKeypair, message: Uint8Array,
                                                   opts: SignMldsaOptions = {}): X1Instruction {
  const signature = signMldsa(kp, message, opts);
  return buildMldsaVerifyInstruction({ parameterSet: kp.parameterSet, publicKey: kp.publicKey,
                                       signature, message, context: opts.context });
}

/** Cross-instruction form: message lives in another instruction (e.g. the vault ix at index 1). */
export function buildMldsaVerifyInstructionWithExternalMessage(args: {
  parameterSet: MlDsaParameterSet; publicKey: Uint8Array; signature: Uint8Array;
  messageInstructionIndex: number; messageOffset: number; messageSize: number;
  context?: Uint8Array;
}): X1Instruction;   // header+offsets via offsetsToMlDsaInstructionData, then pk || sig || ctx
```

#### Hybrid helpers (📝 PROPOSED, for the vault of WHITEPAPER §3.2)

```ts
export interface VaultAction { tag: 0 | 1 | 2 | 3; payload: Uint8Array /* borsh */ }

/** §3 message: SHA-256("x1-pq-vault-msg:v1" || program || vault || u64le(nonce) || tag || SHA-256(payload)) */
export function vaultActionMessage(vaultProgram: string, vault: string, nonce: bigint, action: VaultAction): Uint8Array;

export const VAULT_CONTEXT = new TextEncoder().encode("x1-pq-vault:v1");

/**
 * Returns [mldsaVerifyIx, vaultIx]. vaultIx lists `owner` (the Ed25519 key) as a signer: the
 * transaction's native signature is the classical half of the hybrid; the ML-DSA instruction is
 * the post-quantum half. The ML-DSA ix must stay at the index the vault program expects (0).
 */
export function buildHybridVaultInstructions(args: {
  vaultProgram: string; vault: string; owner: string /* Ed25519, signer */;
  mldsa: MlDsaKeypair; nonce: bigint; action: VaultAction;
  extraAccounts: X1Instruction["accounts"];
}): X1Instruction[];
```

### 4.5 v1 transaction building (📝 PROPOSED)

ML-DSA requires the **v1** transaction format (SIMD-0385, `solana_message::v1`). In Rust this is `v1::Message::try_compile_with_config(payer, &instructions, blockhash, config)` and `VersionedTransaction::try_new(VersionedMessage::V1(msg), &[signers])` (used by the bank tests). Whether a given JavaScript SDK already serializes v1 messages was **not checked**. The SDK defines an interface and ships an adapter per library:

```ts
export interface V1TransactionConfig {
  computeUnitLimit: number;              // REQUIRED in practice: v1 defaults to 0
  loadedAccountsDataSizeLimit: number;   // REQUIRED in practice: v1 defaults to 0
  priorityFeeLamports?: bigint;
}

export interface BuildV1TransactionArgs {
  feePayer: string;                      // Ed25519
  recentBlockhash: string;
  instructions: X1Instruction[];
  config: V1TransactionConfig;
}

export interface V1TransactionBuilder {
  /** Compile the v1 message and return bytes to sign. */
  compileMessage(args: BuildV1TransactionArgs): Uint8Array;
  /** Attach Ed25519 signatures and return the wire transaction. */
  assemble(message: Uint8Array, signatures: Uint8Array[]): Uint8Array;
}

export const MAX_V1_TRANSACTION_SIZE = 4096;
export const MAX_LEGACY_TRANSACTION_SIZE = 1232;
/** Throws TransactionTooLarge if wire.length > 4096. */
export function assertFitsV1(wire: Uint8Array): void;
```

### 4.6 Submission (📝 PROPOSED)

| Path | Status | API |
|---|---|---|
| Direct to leader TPU over QUIC | Works today once the gates are active. Validators accept 4,096-byte streams. | Rust: `tpu-client-next` in this repo. JS: `sendViaTpu(wire, { leaderSchedule, quicEndpoint })`. Browser wallets need a relay service or a native helper, since browsers cannot open raw QUIC connections. |
| JSON-RPC `sendTransaction` / `simulateTransaction` | **Rejected today** (> 1,232 bytes; `rpc/src/rpc.rs::decode_and_deserialize`). | After the follow-up: unchanged API, `encoding: "base64"`, up to 4,096 raw bytes. |
| X1 relay (PROPOSED service) | Not built | `POST /v1/transactions` with a base64 body. The relay forwards to the TPU. The relay **cannot** alter the transaction, which is fully signed. |

```ts
export interface SubmitOptions { skipPreflight?: boolean; maxRetries?: number }
export async function sendMldsaTransaction(wire: Uint8Array, via: "rpc" | "tpu" | "relay",
                                           endpoint: string, opts?: SubmitOptions): Promise<string /* signature */>;
```

Preflight simulation is unavailable through RPC until the RPC limit is raised. Wallets should run the local checks first: size, byte layout, and a local `verifyMldsa`.

---

## 5. Wallet-standard extension (📝 PROPOSED)

Wallet-standard features are namespaced `"<chain>:<feature>"`. Proposed feature: **`x1:mldsa`**, version `1.0.0`.

```ts
import type { WalletAccount } from "@wallet-standard/base";

export const X1Mldsa = "x1:mldsa" as const;

export type X1MldsaFeature = {
  readonly [X1Mldsa]: {
    readonly version: "1.0.0";
    readonly supportedParameterSets: readonly (44 | 65 | 87)[];   // today: [44]
    getMldsaPublicKey(input: X1MldsaGetPublicKeyInput): Promise<X1MldsaGetPublicKeyOutput>;
    signMldsa(...inputs: readonly X1MldsaSignInput[]): Promise<readonly X1MldsaSignOutput[]>;
    signAndSendHybridTransaction?(input: X1MldsaHybridInput): Promise<X1MldsaHybridOutput>;
  };
};

export interface X1MldsaGetPublicKeyInput {
  account: WalletAccount;            // the Ed25519 account this PQ key is paired with
  parameterSet: 44 | 65 | 87;
  index?: number;                    // default 0 (PROPOSAL §2.2)
}
export interface X1MldsaGetPublicKeyOutput {
  parameterSet: 44 | 65 | 87;
  publicKey: Uint8Array;             // 1312 / 1952 / 2592 bytes
  fingerprint: string;               // base58(SHA-256(publicKey)[0..8]) for display
}

export interface X1MldsaSignInput {
  account: WalletAccount;
  parameterSet: 44 | 65 | 87;
  message: Uint8Array;               // SHOULD be a 32-byte digest (size budget)
  context: Uint8Array;               // 0..=255 bytes; wallet displays it
  display?: { title: string; details: Record<string, string> };  // human-readable action
}
export interface X1MldsaSignOutput {
  signature: Uint8Array;             // 2420 / 3309 / 4627 bytes
  publicKey: Uint8Array;
  instructionData: Uint8Array;       // ready-made precompile instruction data (§4.2)
}

export interface X1MldsaHybridInput {
  account: WalletAccount;            // Ed25519 fee payer / owner
  transaction: Uint8Array;           // unsigned v1 message; must contain exactly one ML-DSA ix
                                     // whose signature bytes are zero placeholders
  mldsa: { parameterSet: 44; message: Uint8Array; context: Uint8Array };
  submit: { via: "rpc" | "tpu" | "relay"; endpoint?: string };
}
export interface X1MldsaHybridOutput {
  signature: string;                 // base58 Ed25519 tx signature
  wireTransaction: Uint8Array;
}
```

**Wallet obligations**

* Refuse `signMldsa` if `context.length > 255` or the parameter set is not supported.
* Show the context and the decoded action, and warn when a dApp asks to sign under a context that belongs to a vault program it is not interacting with.
* `signAndSendHybridTransaction` fills in the ML-DSA signature, re-checks that the precompile instruction's public key, message and context match `mldsa`, then signs with Ed25519, so both halves cover the same intent. It also rejects transactions larger than 4,096 bytes.

**Errors** (📝 PROPOSED, wallet-standard style `{ code, message }`):

| Code | Name | When |
|---:|---|---|
| 4001 | `UserRejected` | the user declined |
| 4100 | `Unauthorized` | the account is not connected |
| 4200 | `UnsupportedParameterSet` | not in `supportedParameterSets` |
| 4201 | `ContextTooLong` | context > 255 bytes |
| 4202 | `TransactionTooLarge` | > 4,096 bytes |
| 4203 | `ClusterFeatureInactive` | `enable_tx_v1` or `enable_mldsa_precompile` is not active on the target cluster |
| 4204 | `SubmissionPathUnavailable` | RPC would reject (> 1,232 bytes) and no TPU/relay path is configured |

---

## 6. Rust SDK: `x1-mldsa-program` (✅ implemented)

Crate `x1-mldsa-program`, at `mldsa-program/` in the tachyon workspace. Dependencies: `solana-instruction` (`std`) and `solana-pubkey` only.

### 6.1 API (exact)

```rust
solana_pubkey::declare_id!("MLDSASigVerify11111111111111111111111111111");   // id(), ID

pub const SIGNATURE_OFFSETS_START: usize = 2;
pub const SIGNATURE_OFFSETS_SERIALIZED_SIZE: usize = 22;
pub const DATA_START: usize = SIGNATURE_OFFSETS_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE; // 24
pub const MAX_SIGNATURES_PER_INSTRUCTION: u8 = 8;
pub const MAX_CONTEXT_LEN: usize = 255;
pub const CURRENT_INSTRUCTION_INDEX: u16 = u16::MAX;

pub const ML_DSA_44_PUBLIC_KEY_SIZE: usize = 1312;
pub const ML_DSA_44_SIGNATURE_SIZE: usize = 2420;
pub const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;
pub const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_SIZE: usize = 2592;
pub const ML_DSA_87_SIGNATURE_SIZE: usize = 4627;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MlDsaParameterSet { MlDsa44 = 44, MlDsa65 = 65, MlDsa87 = 87 }
impl MlDsaParameterSet {
    pub const ALL: [Self; 3];
    pub const fn from_u8(value: u8) -> Option<Self>;
    pub const fn public_key_size(self) -> usize;
    pub const fn signature_size(self) -> usize;
}
impl From<MlDsaParameterSet> for u8;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MlDsaSignatureOffsets {
    pub parameter_set: u8,
    pub reserved: u8,
    pub signature_offset: u16,
    pub signature_instruction_index: u16,
    pub public_key_offset: u16,
    pub public_key_instruction_index: u16,
    pub message_data_offset: u16,
    pub message_data_size: u16,
    pub message_instruction_index: u16,
    pub context_offset: u16,
    pub context_size: u16,
    pub context_instruction_index: u16,
}
impl MlDsaSignatureOffsets {
    pub fn to_bytes(&self) -> [u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE];
    pub fn from_bytes(bytes: &[u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE]) -> Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaInstructionError {
    InvalidPublicKeyLength, InvalidSignatureLength, ContextTooLong, DataTooLarge, InvalidNumberOfSignatures,
}
impl fmt::Display for MlDsaInstructionError;  impl std::error::Error for MlDsaInstructionError;

/// Header + offsets only (no payload); 1..=8 records, else InvalidNumberOfSignatures.
pub fn offsets_to_mldsa_instruction(offsets: &[MlDsaSignatureOffsets])
    -> Result<Instruction, MlDsaInstructionError>;

/// Self-contained instruction: [1,0][offsets][pk][sig][ctx][msg], all indexes = u16::MAX.
pub fn new_mldsa_instruction_with_signature(
    parameter_set: MlDsaParameterSet, message: &[u8], signature: &[u8], public_key: &[u8], context: &[u8],
) -> Result<Instruction, MlDsaInstructionError>;
```

Notes:

* The builders do **not** check that the signature is valid. They only check lengths, context ≤ 255 and total size ≤ 65,535.
* `offsets_to_mldsa_instruction` does not validate `parameter_set`/`reserved`. The precompile does.
* The returned `Instruction` has `program_id = id()` and no accounts.

### 6.2 Client example (🧪 compiles and runs against the real crate)

```rust
use {
    ml_dsa::{KeyExport, MlDsa44, SigningKey},
    solana_instruction::Instruction,
    x1_mldsa_program::{
        new_mldsa_instruction_with_signature, offsets_to_mldsa_instruction, MlDsaInstructionError,
        MlDsaParameterSet, MlDsaSignatureOffsets, CURRENT_INSTRUCTION_INDEX, DATA_START,
    },
};

const VAULT_CONTEXT: &[u8] = b"x1-pq-vault:v1"; // PROPOSED convention

fn build_verify_ix(seed: &[u8; 32], message: &[u8]) -> Result<Instruction, MlDsaInstructionError> {
    let signing_key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
    let public_key = signing_key.as_ref().to_bytes(); // 1312 bytes
    let signature = signing_key
        .expanded_key()
        .sign_deterministic(message, VAULT_CONTEXT)    // or sign_randomized(.., rng) with `rand_core`
        .expect("context <= 255 bytes")
        .encode(); // 2420 bytes
    new_mldsa_instruction_with_signature(
        MlDsaParameterSet::MlDsa44, message, &signature, &public_key, VAULT_CONTEXT,
    )
}

/// Message stored in instruction `message_ix` (e.g. the vault instruction's data).
fn build_verify_ix_external_message(
    public_key: &[u8], signature: &[u8], message_ix: u16, message_offset: u16, message_len: u16,
) -> Result<Instruction, MlDsaInstructionError> {
    let pk_off = DATA_START as u16;
    let sig_off = pk_off + public_key.len() as u16;
    let offsets = MlDsaSignatureOffsets {
        parameter_set: MlDsaParameterSet::MlDsa44.into(),
        reserved: 0,
        signature_offset: sig_off,
        signature_instruction_index: CURRENT_INSTRUCTION_INDEX,
        public_key_offset: pk_off,
        public_key_instruction_index: CURRENT_INSTRUCTION_INDEX,
        message_data_offset: message_offset,
        message_data_size: message_len,
        message_instruction_index: message_ix,
        context_offset: 0,
        context_size: 0,
        context_instruction_index: CURRENT_INSTRUCTION_INDEX,
    };
    let mut ix = offsets_to_mldsa_instruction(&[offsets])?; // header + offsets only
    ix.data.extend_from_slice(public_key);
    ix.data.extend_from_slice(signature);
    Ok(ix)
}
```

Building and sending a v1 transaction (APIs as used in `runtime/src/bank/tests.rs`):

```rust
use solana_message::{v1, VersionedMessage};
use solana_transaction::versioned::VersionedTransaction;

let config = v1::TransactionConfig {
    compute_unit_limit: Some(10_000),                 // v1 defaults to 0: must be set
    loaded_accounts_data_size_limit: Some(64 * 1024), // v1 defaults to 0: must be set
    ..v1::TransactionConfig::empty()
};
let message = v1::Message::try_compile_with_config(&payer.pubkey(), &[mldsa_ix, vault_ix], blockhash, config)?;
let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer])?;
assert!(wincode::serialized_size(&tx)? as usize <= v1::MAX_TRANSACTION_SIZE); // 4096
// Submit via tpu-client-next (QUIC) until RPC accepts > 1232 bytes.
```

### 6.3 On-chain check (📝 PROPOSED reference; 🧪 the function below compiles and passes its tests)

A consuming program loads the ML-DSA instruction from the instructions sysvar (`solana_instructions_sysvar::load_instruction_at_checked`), checks `program_id == x1_mldsa_program::id()`, then applies a **strict** policy: one signature, the expected parameter set, and *every* field inside that same instruction.

```rust
fn check_mldsa_ix(
    program_id_ok: bool, data: &[u8],
    expected_pk: &[u8], expected_msg: &[u8], expected_ctx: &[u8],
) -> Result<(), CheckError> {
    if !program_id_ok { return Err(CheckError::WrongProgram); }
    if data.len() < SIGNATURE_OFFSETS_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE || data[0] != 1 {
        return Err(CheckError::BadHeader);
    }
    let rec: &[u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE] = data
        [SIGNATURE_OFFSETS_START..SIGNATURE_OFFSETS_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE]
        .try_into().unwrap();
    let o = MlDsaSignatureOffsets::from_bytes(rec);
    if o.parameter_set != u8::from(MlDsaParameterSet::MlDsa44)
        || [o.signature_instruction_index, o.public_key_instruction_index,
            o.message_instruction_index, o.context_instruction_index]
            .iter().any(|i| *i != CURRENT_INSTRUCTION_INDEX)
    {
        return Err(CheckError::BadRecord);
    }
    let slice = |off: u16, len: usize|
        data.get(off as usize..off as usize + len).ok_or(CheckError::BadRecord);
    if slice(o.public_key_offset, expected_pk.len())? != expected_pk
        || o.message_data_size as usize != expected_msg.len()
        || slice(o.message_data_offset, expected_msg.len())? != expected_msg
        || o.context_size as usize != expected_ctx.len()
        || slice(o.context_offset, expected_ctx.len())? != expected_ctx
    {
        return Err(CheckError::Mismatch);
    }
    Ok(())
}
```

If the vault stores only `SHA-256(pk)`, hash the referenced 1,312 bytes with the `sol_sha256` syscall and compare instead. A program that accepts cross-instruction references (to save the 32 message bytes, case D) must resolve each `*_instruction_index` itself and check it points at the instruction it expects.

---

## 7. Error codes

### 7.1 On-chain (✅ real mapping)

A failing precompile fails the transaction with `TransactionError::InstructionError(ix_index, InstructionError::Custom(n))`. `n` is the `solana_precompile_error::PrecompileError` discriminant (via `InstructionError: From<T: ToPrimitive>`):

| `Custom(n)` | `PrecompileError` | ML-DSA cause | Wallet message (suggested) |
|---:|---|---|---|
| 0 | `InvalidPublicKey` | not reachable for ML-DSA (key length fixed by parameter set) | — |
| 1 | `InvalidRecoveryId` | never | — |
| 2 | `InvalidSignature` | malformed signature encoding or verification failed (wrong key/message/context) | "Post-quantum signature rejected" |
| 3 | `InvalidDataOffsets` | parameter set not 44/65/87; reserved ≠ 0; context > 255; instruction index out of range; offset + length past end | "Malformed ML-DSA instruction (offsets)" |
| 4 | `InvalidInstructionDataSize` | < 2 bytes; `num_signatures` 0 or > 8; padding ≠ 0; truncated offsets table | "Malformed ML-DSA instruction (size)" |

Other errors wallets will see:

| Error | Meaning |
|---|---|
| `ProgramAccountNotFound` | `enable_mldsa_precompile` is not active on this cluster (bank test) |
| `UnsupportedVersion` | `enable_tx_v1` is not active (v1 transactions are discarded) |
| RPC `invalid params: … too large: N bytes (max: … 1232)` | sent a > 1,232-byte transaction through JSON-RPC (§4.6) |

### 7.2 Client-side builder errors

| Rust `MlDsaInstructionError` ✅ | TS `MlDsaInstructionError.code` 🧪 | Cause |
|---|---|---|
| `InvalidPublicKeyLength` | `"InvalidPublicKeyLength"` | pk length ≠ parameter-set size |
| `InvalidSignatureLength` | `"InvalidSignatureLength"` | sig length ≠ parameter-set size |
| `ContextTooLong` | `"ContextTooLong"` | ctx > 255 |
| `DataTooLarge` | `"DataTooLarge"` | instruction data > 65,535 bytes, or a u16 field out of range (TS) |
| `InvalidNumberOfSignatures` | `"InvalidNumberOfSignatures"` | 0 or > 8 records |

---

## 8. End-to-end example (TypeScript, 📝 PROPOSED APIs)

Withdraw from the vault **to the owner** (the owner is also the fee payer). This is the shape that fits (measured case G: 4,094 bytes with the 14-byte context).

```ts
// 1. key (once)
const xi = deriveMlDsaSeed(bip39Seed, 44, 0, 0);
const kp = mldsaKeypairFromSeed(44, xi);

// 2. intent → 32-byte message
const nonce = await fetchVaultNonce(vault);                      // vault account state
const action = { tag: 0, payload: borshWithdrawToOwner(1_000_000n) } as const;
const message = vaultActionMessage(VAULT_PROGRAM, vault, nonce, action);

// 3. instructions: [ML-DSA verify (ix 0), vault withdraw (ix 1): accounts = owner(signer, writable),
//    vault(writable), instructions sysvar]. No other accounts fit.
const ixs = buildHybridVaultInstructions({ vaultProgram: VAULT_PROGRAM, vault, owner: ownerPubkey,
  mldsa: kp, nonce, action, extraAccounts: [] });

// 4. v1 transaction (must set CU + loaded-data limits)
const msgBytes = v1Builder.compileMessage({ feePayer: ownerPubkey, recentBlockhash, instructions: ixs,
  config: { computeUnitLimit: 30_000, loadedAccountsDataSizeLimit: 64 * 1024 } });
const wire = v1Builder.assemble(msgBytes, [ed25519Sign(ownerSecret, msgBytes)]);
assertFitsV1(wire);                                              // ≤ 4096

// 5. submit (TPU or relay today; RPC after the limit is raised)
const sig = await sendMldsaTransaction(wire, "relay", RELAY_URL);
```

A payment to a third party currently takes a second transaction from the owner's Ed25519 account. Adding the recipient to the vault instruction makes the transaction 4,113 bytes (no context) or 4,127 bytes (14-byte context), over the 4,096 limit. Always run `assertFitsV1`. This tight budget is the main argument for the account-stored-key syscall (DESIGN §17), which removes the 1,312-byte public key from every transaction.
