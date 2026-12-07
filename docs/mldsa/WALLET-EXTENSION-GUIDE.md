# X1 wallet extension: ML-DSA integration guide

*For the X1 browser wallet extension team. Based only on [x1-labs/tachyon PR #71](https://github.com/x1-labs/tachyon/pull/71) (branch `feat/mldsa-v41-combined`, head `37a597a`), 7 Dec 2026.*

**How to read the labels**

- **In PR #71**: implemented in the combined PR: the validator, the `x1-mldsa-sdk` JavaScript SDK and `mldsa-cli`.
- **📝 PROPOSED**: not in the PR. This is a suggestion for the wallet, mostly taken from `docs/mldsa/WALLET_API.md`, which marks the same items as proposals.

All code snippets use the real exports of `x1-mldsa-sdk` (`tools/mldsa-js/src/index.d.ts`). I ran the snippets that can run offline against the SDK at `37a597a`. The conformance snippets reproduce all 20 shared address vectors and both recovery-phrase proposal vectors.

## 1. What changes for a wallet

| | Ed25519 account (today) | Native ML-DSA account (PR #71) |
|---|---|---|
| Key the user holds | 32-byte Ed25519 key | 32-byte ML-DSA **seed** ξ; the expanded key and the public key are derived from it |
| Public key | 32 B | 1,312 B (ML-DSA-44) or 2,592 B (ML-DSA-87) |
| Signature | 64 B | 2,420 B (-44) or 4,627 B (-87) |
| Address | the public key itself | 32-byte **off-curve hash** of the level and the public key |
| Transaction format | legacy / v0 (1,232 B) | **v1 only** (4,096 B, or 8,192 B with `enable_tx_v1_8k`) |
| Where the signature sits | signature slot | a 64-byte **marker** in the slot; the real signature sits in an auth instruction |
| Simple transfer size | about 200 B | 4,000 B (-44) / 7,487 B (-87) |
| Simple transfer fee | 1 signature × 5,000 lamports base | 145,500 (-44) / 419,330 (-87) |
| Quantum-safe | no | yes (NIST FIPS 204) |

The main idea to carry into the UI: **a native ML-DSA address is an ordinary 32-byte address**. Anyone can send XNT to it with a normal transfer, and the sender never needs the ML-DSA public key. The full key is only revealed when the owner spends from the address.

PR #71 has three account models (`docs/mldsa/WALLET_API.md` §1):

1. **Native ML-DSA account (recommended for a wallet).** The ML-DSA key is the fee payer and signs, and no Ed25519 key appears in the transaction.
2. **Vault (optional, advanced).** A PDA wallet program that stores the ML-DSA key on chain. It has nonces, key rotation, an optional Ed25519 co-signer and SPL token transfers.
3. **Program-defined.** A program verifies an ML-DSA signature through the `MLDSASigVerify111…` precompile or the `sol_mldsa_verify` syscall.

This guide covers (1) in full and (2) in section 11.

## 2. Account model and address derivation (In PR #71)

The address is the first candidate, starting at bump 255 and counting down, that is **not** a valid compressed Ed25519 point:

```
for bump in 255, 254, ..., 0:
    h = sha256( "x1-mldsa-account-v2" || u8(level) || ml_dsa_public_key || u8(bump) )
    if h is not a valid Ed25519 point:   # same check as Pubkey::is_on_curve
        return (base58(h), bump)
```

- `level` is 44 or 87, as one byte. Native accounts support only these two. Level 65 exists only in the precompile and the syscall.
- Because the address is off the curve, **no Ed25519 private key exists for it**. The first prototype used a raw digest without a bump, and about half of those digests were valid curve points. That would have let a quantum attacker spend from the address with an Ed25519 signature (`docs/mldsa/native-accounts.md`).
- The bump is **not on the wire**. Verifiers recompute it from the public key carried in the auth instruction.
- The same seed used at both levels gives **different addresses**, because the level byte is part of the hash.
- SDK: `nativeAddress(p, publicKey)`, `nativeAddressWithBump(p, publicKey)` returns `{ address, bump }`, and `isOnCurve(bytes32)`. Do **not** use `nativeAddressGrindUnchecked`, which skips key-length checks.

### 2.1 Conformance vectors

These come from `mldsa-account/tests/native-address-v2-vectors.json`, which is also copied to `tools/mldsa-cli/testdata/` and `tools/mldsa-js`. Each vector is a 32-byte FIPS 204 **seed**. The key pair is `ML-DSA-<level>.KeyGen_internal(seed)`, and the -44 and -87 rows use the same seed. The SDK reproduced all 20 addresses and bumps.

| seed (hex) | ML-DSA-44 address | bump | ML-DSA-87 address | bump |
|---|---|---|---|---|
| `a75a61c00b0ba9f31cda8596886b400fbdeaf5d46133cd3d14ac95070cb09317` | `hyJqcmdLoMy1j1cmCHtaaeyRGbQfanLz1wWRdpsTjAm` | 254 | `4vwb4eG8cWiJvdZKrksrgyahG7GAp8rQbd39M4q5teea` | 254 |
| `dc8af85ea46f512ea2398796f4b9131c11025935a37eb6c5f45afb2b897fe7d2` | `E8v1Da8Ydkg4eYqXv6MVMBev5RtNVeTkfidUyTP5mrcB` | 253 | `3Z6vh3aDD2mtHcSnRmCMJzezAM3WtpcPjWVzwzrfydLM` | 255 |
| `8b829abed8296faf1ba3aa623dd3d1c0fbbd8fe409ee3d11c24893e37db38fc5` | `A7sCmzbU1H4RwMurpYPbGHN2tkuuPBsDg5tzcVfjqzqv` | 249 | `CLC4tNyqxQiKfu44bqTRP1ZhXkzR46ARY3EE3mT7CJQX` | 255 |
| `77caf1972b041dd23fddb1aff872649072f3cb5999af7af7a7e1a0c8dc10989f` | `9kQnSk9Ub6ypJMWvxkjRzoep7Q3iCk8NiRUDQrErkw7V` | 255 | `715rfCAxoSuCQwUZHKLCsCDLvZgxYWtPqcVkDg3XXAey` | 255 |
| `de37b97b4d458b100159d0c22478ae1b0161a1be645b9be7cb10b9d108b0be00` | `DZETYfKo84mJiEg8gZWZA2QzAz8gKEH6GE3YV3GjxTMR` | 254 | `BTtiM1op6yt4MjoxcJbujNmCZZzQg7QhvRPKn14oZQam` | 252 |
| `a94786c6367578dfd767c9fc26405cdc34329d0d13a90f398934aba9d1297e8a` | `C3wBmMQWbCzPWvTz4NVEBMaP9mACkbAUsn7CZLTEmCE1` | 255 | `8LQsckT3EzBndrr4Frf9izYubM1UzeGAa1CHddXwtRr7` | 255 |
| `951e71c8a9b2625737ad91400249765f9a0310cae9438f2cae1440e496228ad2` | `7vba4UUtdvo3jaKj4THm4wBjyB9QTWJCTbsD8bmGznny` | 254 | `4JcJg5hCUUjY6CVMNbrELVUyY4kbW4fdzCYPP2c37i5d` | 255 |
| `b8d1ce049c3fcafcafe9140dba24a280df4abafba44171b4220a809345ea0db8` | `D4Q7KCkra9e2fD3YFZZdonB8uFcM3TVDwaUwXoURaxRs` | 254 | `64XZ6WPAz2jAN7o29TUtmLTx9KT5PaonhnCqLhW22sBz` | 255 |
| `c121c5c61e7f7bdd4b074e25b6a01daa6df33020e46be9eb50cbc3919874ba12` | `FNHTXdsr8QyKWrqXGBAtjE1N4Zq9XG3nyXfCKGxL7HSh` | 253 | `GtbXgnMGnNBGz1374DwA32ca8TGrYeCtvRTXi1KhLv6x` | 255 |
| `aae20591623fef4f94a8cd6caf9c381bf7fe18c97833199d64320f476a1a6a5d` | `39fZExVn22mGbpPJa377So262nvdoCoCy7Ck89pb9t9g` | 255 | `CofdQZaNKKgfw7AZ5PjjRhZAevqgEvXE3cVBdnyKgCCH` | 251 |

Conformance test (TypeScript):

```ts
import { MlDsaKeypair, nativeAddressWithBump, fromHex, toHex } from 'x1-mldsa-sdk';
import { sha256 } from '@noble/hashes/sha2.js';
import vectors from './native-address-v2-vectors.json';

for (const [level, rows] of [[44, vectors.vectors], [87, vectors.vectors_87]] as const) {
  for (const v of rows) {
    const kp = new MlDsaKeypair(level, fromHex(v.seed_hex));
    const { address, bump } = nativeAddressWithBump(level, kp.publicKey);
    if (address !== v.address || String(bump) !== String(v.bump)) throw new Error('address vector mismatch');
    if (toHex(sha256(kp.publicKey)) !== v.pk_sha256) throw new Error('public key vector mismatch');
  }
}
```

The first -87 vector's public-key SHA-256 starts with `0c2b94406e9c975d`. That is the full 2,592-byte test key shared earlier; it is a public test key.

## 3. Key generation, storage and backup in the extension

### 3.1 Seed vs expanded key (In PR #71)

FIPS 204 key generation is deterministic from a **32-byte seed ξ**. The JS SDK uses `@noble/post-quantum` 0.7.1 (`ml_dsa44` / `ml_dsa65` / `ml_dsa87`), and `WALLET_API.md` §2.1 says RustCrypto `ml-dsa` gives the same public keys from the same ξ. **Store only the 32-byte seed.**

`MlDsaKeypair`:

- `new MlDsaKeypair(parameterSet, seed)` expands the key. `seed` and `secretKey` are **non-enumerable**, so `console.log`, spread and `JSON.stringify` never show them.
- `MlDsaKeypair.generate(level)` uses `crypto.getRandomValues`.
- `keypair.publicKey`, `keypair.nativeAddress()` and `keypair.sign(message, context, { hedged })`.
- Key file: `{ kind: 'x1-mldsa-key', version: 1, parameter_set, seed: hex, public_key?: hex }`. `toKeyFile()` returns it and contains the secret. `MlDsaKeypair.fromJSON()` checks that `public_key` matches the seed.

```ts
import { MlDsaKeypair } from 'x1-mldsa-sdk';

const kp = MlDsaKeypair.generate(44);     // 44 or 87
const address = kp.nativeAddress();        // show this to the user
// persist: encrypt ONLY kp.seed (32 bytes) with the wallet's existing vault encryption
```

### 3.2 Encryption at rest (📝 PROPOSED for the wallet; the PR only says "same protection as Ed25519 seeds")

- Store ξ in the extension's existing encrypted key store, under the same password-derived key and KDF parameters as Ed25519 secrets. Add a record type such as `{ type: 'mldsa', level: 44 | 87, seedEnc, address, pkFingerprint }`.
- Expand the key only inside the background or service-worker context, sign, then drop the references. JavaScript cannot guarantee zeroization, so keep the expanded key short-lived and never send it to content scripts or pages.
- Cache in plaintext: the address, the level, and a **fingerprint** `base58(sha256(pk)[0..8])` for display (`WALLET_API.md` §2.3).
- Export and backup: either the recovery phrase (below) or the 32-byte seed. **Never export expanded secret keys.**

### 3.3 Recovery phrase (📝 PROPOSED, `WALLET_API.md` §2.2)

The ML-DSA seed is derived from the existing BIP-39 seed through a separate HMAC branch:

```
bip39_seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048, 64)
ξ = HMAC-SHA512(key  = "X1 ML-DSA seed v1",
                data = bip39_seed (64) || u8(parameter_set) || u32be(account) || u32be(index))[0..32]
(sk, pk) = ML-DSA-<parameter_set>.KeyGen_internal(ξ)
```

The level is included so a -87 key is never related to a -44 key. All derived keys are independent. This is safe against an attacker who breaks one Ed25519 key with Shor's algorithm, because SLIP-0010 Ed25519 derivation is hardened and hash-based, so that attacker does not learn the BIP-39 seed.

Proposal test vectors (reproduced with the SDK):

| input | value |
|---|---|
| mnemonic | `abandon abandon … about` (11 × "abandon" + "about"), no passphrase |
| bip39_seed | `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4` |
| ξ (-44, account 0, index 0) | `7a5f3b5889507896f3407fc016e034d4ef22decb7f64b1d721b71107f87265ac` |
| sha256(pk) | `b81bb166ec9511ec7f0f5e43c2f0a8f26f5f01567a94c6cd307ae2987a9a6ad1` |
| ξ (-44, account 1, index 0) | `c14717be706d52da86a75e44777e685c82db2a587c91215b91d43c27490b461c` |
| sha256(pk) | `52adec13a84294e861fd4a54889583b33fdd6c915b7651da10f169d98d00b94a` |

```ts
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { MlDsaKeypair, concatBytes } from 'x1-mldsa-sdk';

const enc = new TextEncoder();
const u32be = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };

export function deriveMldsaSeed(mnemonic: string, passphrase: string, level: 44 | 87, account: number, index: number) {
  const bip39 = pbkdf2(sha512, enc.encode(mnemonic.normalize('NFKD')), enc.encode(('mnemonic' + passphrase).normalize('NFKD')),
                       { c: 2048, dkLen: 64 });
  return hmac(sha512, enc.encode('X1 ML-DSA seed v1'),
              concatBytes(bip39, Uint8Array.of(level), u32be(account), u32be(index))).slice(0, 32);
}
const kp = new MlDsaKeypair(44, deriveMldsaSeed(mnemonic, '', 44, 0, 0));
```

### 3.4 Signing mode (In PR #71)

`keypair.sign()` is **deterministic** by default, byte-identical to the Rust CLI. Pass `{ hedged: true }` for the randomized (hedged) variant, which the chain also accepts. `WALLET_API.md` §2.4 recommends **hedged in production**, because it is more robust against fault and side-channel attacks. Deterministic signing is for tests and vectors only.

**Important consequence:** ML-DSA signatures are not unique. The SDK builder `buildNativeTx` signs deterministically. For production, either add a hedged signing option to the wallet's builder, or treat the transaction ID as "one of several valid IDs". See section 4.4 on retries.

## 4. Building and signing native ML-DSA transactions (In PR #71)

### 4.1 v1 transaction layout (`TECH-DESIGN-GUIDE.md` §4.1)

```
0x81 (V1_PREFIX) | message | signatures (64 B each, AFTER the message)
message = header (3) | config mask (4) | lifetime (32) | num_instructions (1) | num_addresses (1)
        | addresses (32 each) | config values (priority fee u64, CU limit u32, loaded-data limit u32, heap u32)
        | instructions (program index u8, num accounts u8, data len u16, accounts, data)
```

- There are **no address lookup tables** in v1, and legacy and v0 transactions (1,232 B) cannot carry an ML-DSA signature.
- In the v1 config, `compute_unit_limit` and `loaded_accounts_data_size_limit` **default to 0** when unset, so every v1 client must set them. Compute-budget instructions inside a v1 message are ignored.
- The SDK's `NATIVE_DEFAULT_CONFIG` is `{ computeUnitLimit: 1_000, loadedAccountsDataSizeLimit: 65_536 }`. The e2e native -44 transfer ran with `computeUnitLimit: 1000` and `loadedAccountsDataSizeLimit: 65536` and used 150 CU.
- Size limit: 1,232 B for legacy/v0, 4,096 B for v1, and 8,192 B for v1 with `enable_tx_v1_8k`.

### 4.2 Signature-slot marker (`TECH-DESIGN-GUIDE.md` §4.4)

The ML-DSA signer's 64-byte slot (where an Ed25519 signature would be) is a **marker**:

| offset | bytes | field |
|---|---|---|
| 0 | 32 | `sha256(ML-DSA signature)` |
| 32 | 24 | `sha256(0x01 \|\| ML-DSA signature)[0..24]` |
| 56 | 1 | scheme tag: **1 = ML-DSA-44, 3 = ML-DSA-87** (2 reserved for -65, rejected) |
| 57 | 7 | `"x1mldsa"` = `78 31 6d 6c 64 73 61` |

The magic forces the Ed25519 scalar S ≥ L, so a marker can never be mistaken for a valid Ed25519 signature. The marker is the **transaction ID**. SDK: `nativeSignatureSlot(sig, scheme)`, `nativeSlotScheme(slot)`.

### 4.3 Auth instruction `MLDSAAccountAuth111111111111111111111111111` (no accounts)

| offset | bytes | field |
|---|---|---|
| 0 | 1 | `num_entries = 1` (`MAX_AUTH_ENTRIES`) |
| 1 | 1 | `version = 1` |
| 2 | 1 | `signer_index` (index of the ML-DSA signer in the account keys; 0 when it is the fee payer) |
| 3 | 1 | scheme (1 or 3) |
| 4 | 1,312 / 2,592 | ML-DSA public key |
| 4+pk | 2,420 / 4,627 | ML-DSA signature |

The entry is 3,734 B (-44) or 7,221 B (-87), and the data is 3,736 / 7,223 B. SDK: `nativeAuthData(level, publicKey, signerIndex)` builds it with a **zeroed** signature.

### 4.4 Signed bytes, context and co-signers

- **Message signed:** the serialized v1 message (with the `0x81` prefix), with **every auth-entry signature byte zeroed**.
- **Context:** `"x1-mldsa-account-v1"` (`NATIVE_SIGNING_CONTEXT`). The same context is used for -44 and -87. The level is bound in three ways: the scheme byte and the full public key are in the signed bytes, the address hashes the level, and the key and signature sizes differ per level.
- All ML-DSA here is **pure ML-DSA** (FIPS 204 Algorithm 3): `M' = 0x00 || len(ctx) || ctx || msg`.
- **Exactly one ML-DSA signer per transaction.** Ed25519 co-signers are allowed; they sign the **final** message, which includes the ML-DSA signature. With two ML-DSA signers, either one could re-sign and replay.
- **Retries:** the sole ML-DSA signer could create several valid transactions from one intent by re-signing (hedged signing makes each one different). **On retry, resend the same signed bytes and never re-sign an unexpired transaction** (`native-accounts.md`).

### 4.5 Builder flow in the SDK (what `buildNativeTx` does, `tools/mldsa-js/src/index.js`)

1. `payer = keypair.nativeAddress()`; build `auth = { programId: NATIVE_AUTH_PROGRAM_ID, accounts: [], data: nativeAuthData(level, pk) }`.
2. `compileV1Message(payer, [...instructions, auth], recentBlockhash, config)`, and check that `accountKeys[0] === payer`.
3. Sign `msg.bytes` with `keypair.sign(msg.bytes, NATIVE_SIGNING_CONTEXT)` while the signature bytes are still zero, then write the signature into the auth data.
4. Put `nativeSignatureSlot(sig, scheme)` in slot 0, and sign with the Ed25519 co-signers over the final message.
5. `wire = message || slots`, then `checkSize` refuses anything over 8,192 B.

```ts
import { MlDsaKeypair, buildNativeTx, buildNativeTransferTx, verifyNativeTx, needsTxV1_8k, Rpc } from 'x1-mldsa-sdk';

const rpc = new Rpc('https://<x1-rpc>');
const recentBlockhash = await rpc.latestBlockhash();

// Simple XNT transfer from the ML-DSA account (4,000 B for -44, 7,487 B for -87)
const tx = buildNativeTransferTx({ keypair: kp, to: recipient, lamports: 1_000_000n, recentBlockhash });

// Any instruction list, optional Ed25519 co-signers
const tx2 = buildNativeTx({ keypair: kp, instructions: [myInstruction], recentBlockhash, ed25519Signers: [] });

// Local check that mirrors the validator's native-signer checks; throws on failure
const { parameterSet, signerIndex } = verifyNativeTx(tx.wire);

if (needsTxV1_8k(tx.size)) { /* cluster must have enable_tx_v1_8k (every -87 tx) */ }
const fee = await rpc.feeForMessage(tx);          // getFeeForMessage, bigint | null
const sig = await rpc.sendWire(tx.wire);          // sendTransaction (base64)
await rpc.confirm(sig);
```

I ran both levels offline with the SDK: -44 gave 4,000 B and -87 gave 7,487 B, and `verifyNativeTx` passed for both.

For dApp-built transactions, the extension must insert the auth instruction and marker **itself**. A dApp cannot produce the ML-DSA signature. See section 9.

## 5. Size limits, fees and CU budget (In PR #71)

| transaction | bytes | fee (lamports) | formula |
|---|---:|---:|---|
| native ML-DSA-44 transfer | 4,000 | 145,500 | (150 + 14,400) × 10 |
| native ML-DSA-87 transfer | 7,487 | 419,330 | (150 + 38,400) × 10 + (7,487 − 8 − 4,096) × 10 |
| native -44 + Ed25519 co-signer | 4,096 | 145,500 | fits 4 KB exactly |
| native -87 + Ed25519 co-signer | 7,583 | 420,290 | 8 KB only |

- The verify price is **14,400 CU per ML-DSA-44 signature** and **38,400 CU per ML-DSA-87 signature** (14,400 × 8/3). The fee is 10 lamports per CU. The price constants live in `x1-mldsa-program` (`MLDSA_VERIFY_COMPUTE_UNITS`, `MLDSA_87_VERIFY_COMPUTE_UNITS`).
- **v1 size surcharge** (`enable_tx_v1_8k`): 10 lamports × (billable size − 4,096). The billable size is the wire size minus the `TransactionConfig` values.
- Compute-unit budget: the auth instruction is a builtin priced at 14,400 / 38,400 CU for **fees**, but a native transfer **consumed 150 CU** in the e2e run. Keep the SDK default `computeUnitLimit: 1_000` for plain transfers, and raise it when the transaction calls programs.
- **Always show the fee from `getFeeForMessage`** (or from `simulateTransaction` with `sigVerify: false`, which accepts an unsigned ML-DSA transaction with an all-zero slot). Both equal the charged fee.

## 6. Feature-gate detection and fallback (In PR #71: gates and errors; 📝 PROPOSED: the wallet logic)

| gate | public key | what the wallet needs it for |
|---|---|---|
| `enable_tx_v1` | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` | any v1 transaction (≤ 4,096 B) |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA signers and the auth program |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 up to 8,192 B (every -87 transaction) |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | level 87 anywhere (native tag 3, precompile, syscall) |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | precompile verifications |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | `sol_mldsa_verify`, vault syscall build |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | ML-DSA pricing for legacy/v0 messages |

The SDK exports `ENABLE_MLDSA_ACCOUNTS_FEATURE`, `ENABLE_MLDSA_87_FEATURE`, `ENABLE_TX_V1_8K_FEATURE` and `ENABLE_MLDSA_FEE_MODEL_FEATURE`. `enable_tx_v1` is not exported; hard-code `4uvX…QYHv`.

**Reading a gate over RPC.** A feature account is owned by the feature program, and its data is bincode `Feature { activated_at: Option<u64> }` (9 bytes: byte 0 = 1 when activated, bytes 1..9 = activation slot, little-endian).

```ts
async function gateActive(rpc: Rpc, gate: string, currentSlot: bigint): Promise<boolean> {
  const acc = await rpc.call<{ value: { data: [string, string] } | null }>('getAccountInfo', [gate, { encoding: 'base64' }]);
  if (!acc.value) return false;                         // pending / not created
  const data = fromBase64(acc.value.data[0]);
  if (data.length < 9 || data[0] !== 1) return false;   // None
  let slot = 0n;
  for (let i = 8; i >= 1; i--) slot = (slot << 8n) | BigInt(data[i]);
  return slot <= currentSlot;                           // active from that slot
}
```

📝 PROPOSED wallet rules:

- Cache the gate status per cluster. Refresh it every few minutes and on every cluster switch. Gates are activated at epoch boundaries, and once active they are not rolled back.
- **Native -44** needs `enable_tx_v1` and `enable_mldsa_accounts`. **Native -87** also needs `enable_tx_v1_8k` and `enable_mldsa_87`.
- **Fallback when the gates are off:**
  - Keep showing the ML-DSA address and its balance. **Receiving always works**, because it is a normal transfer.
  - Disable "Send" from ML-DSA accounts, with the message: "Post-quantum sending is not enabled on this network yet."
  - Do not let users create or fund an ML-DSA-87 vault or account before `enable_mldsa_87` is active (`TECH-DESIGN-GUIDE.md` §11 warns about this for vaults).
  - Never silently fall back to signing with an Ed25519 key for an ML-DSA address. That is impossible anyway, because the address is off the curve.
- Errors to map to UI text (`WALLET_API.md` §7.2):
  - RPC `transaction has a native ML-DSA signer but feature enable_mldsa_accounts (…) is not active`, and the `enable_mldsa_87` variant. Both are returned even with `skipPreflight`.
  - `SignatureFailure`: invalid ML-DSA signature, or the accounts gate (or -87 gate) is inactive. No fee is charged.
  - `UnsupportedVersion`: `enable_tx_v1` is inactive.
  - RPC `decoded … too large: N bytes (max: M bytes)`: over the size limit (1,232 / 4,096 / 8,192).
  - `ProgramAccountNotFound`: the auth program's gate is inactive.

## 7. Receiving, display and account discovery

### 7.1 Receiving (In PR #71 semantics)

Sending XNT **to** an ML-DSA address is an ordinary system transfer to a 32-byte address. The sender can be Ed25519 or ML-DSA, and nothing about the receiver's key is checked. If the account does not exist yet, the transfer creates it. The full public key stays hidden until the owner spends. It works like Bitcoin pay-to-hash.

### 7.2 Display (📝 PROPOSED)

- Label the account type in the UI: "Post-quantum (ML-DSA-44)" or "Post-quantum (ML-DSA-87)". The address alone does **not** say which scheme it uses. The wallet knows the level only for its own keys, or after it has seen a spend (marker tag 1 or 3).
- Show the fingerprint `base58(sha256(pk)[0..8])` next to the address for the user's own keys.
- When a user pastes a recipient, the wallet cannot tell whether it is an ML-DSA address or an Ed25519 one. Show a neutral warning only if needed: "Make sure this is the address the recipient gave you." Being off-curve only proves that no Ed25519 key can sign for it; PDAs are off-curve too.
- QR codes: a base58 32-byte address works unchanged in any existing QR format.

### 7.3 Account discovery (📝 PROPOSED)

Because there is no public derivation, the wallet must scan:

1. For each level in {44, 87} and account 0..N, derive ξ (section 3.3), compute `nativeAddress(level, pk)`, and call `getBalance` or `getAccountInfo`.
2. Stop after a gap limit, for example 5 unused addresses in a row per level, as BIP-44 gap limits do.
3. Store found addresses with their level, account and index.

## 8. Token (SPL) transfers from native accounts

The e2e suite covers native **XNT** transfers and vault `TransferToken` (SPL Token / Token-2022 through the vault, `TECH-DESIGN-GUIDE.md` §11). It does **not** include an SPL token transfer signed by a native ML-DSA account. 📝 PROPOSED: build it with `buildNativeTx({ instructions: [tokenTransferIx] })`, where the ML-DSA address is the owner/signer in the token instruction, and test it on localnet before shipping. Account for the extra instruction bytes in the size budget.

## 9. dApp provider API (📝 PROPOSED unless noted)

PR #71 defines no wallet or dApp API. `WALLET_API.md` §6 proposes a wallet-standard feature **`x1:mldsa`** v1.0.0. For a native-account wallet I suggest extending it as follows. Everything in this section is a proposal.

### 9.1 Account metadata

Extend the wallet-standard `WalletAccount` that `connect` returns:

```ts
type X1AccountFeatures =
  | 'solana:signTransaction' | 'solana:signAndSendTransaction' | 'solana:signMessage';

interface X1MldsaAccountInfo {          // 📝 PROPOSED
  scheme: 'ed25519' | 'mldsa-44' | 'mldsa-87';
  address: string;                       // 32-byte base58 (hash for ML-DSA)
  mldsaPublicKey?: Uint8Array;           // optional; large (1,312 / 2,592 B)
  fingerprint?: string;                  // base58(sha256(pk)[0..8])
}
```

For `connect`, a dApp can detect an ML-DSA account by `scheme !== 'ed25519'`. A dApp that only understands Ed25519 must be told to skip ML-DSA accounts instead of failing later.

### 9.2 signTransaction

A dApp sends an **unsigned v1 message** without the auth instruction. The wallet:

1. Parses it with `parseV1Transaction` (or parses the message), and checks that the ML-DSA address is a required signer and the fee payer if that is intended.
2. Checks the gates for the account's level (section 6).
3. Decodes and displays every instruction (transfer, program call) **before** asking the user. There is no separate "ML-DSA message"; the signed bytes are the whole v1 message.
4. Appends the auth instruction, signs under `"x1-mldsa-account-v1"` with hedged signing, writes the marker slot, and runs `verifyNativeTx(wire)` locally.
5. Returns the signed wire bytes. For `signAndSendTransaction`, sends them and returns the marker (transaction ID).

```ts
// 📝 PROPOSED provider method
interface X1SignTransactionInput {
  account: WalletAccount;
  transaction: Uint8Array;     // unsigned v1 message/tx built by the dApp (no auth ix)
  options?: { skipPreflight?: boolean };
}
interface X1SignTransactionOutput {
  signedTransaction: Uint8Array;   // v1 wire with auth ix + marker slot
  signature: string;               // base58 marker = tx id
}
```

### 9.3 signMessage

- The native context `"x1-mldsa-account-v1"` is **reserved for transactions**. Never let a dApp get a signature under it on arbitrary bytes.
- 📝 PROPOSED: for off-chain messages, sign with a distinct wallet context such as `"x1-wallet-signmessage-v1"`, and prefix the message with a domain string, as Solana's off-chain message format does. The context is at most 255 bytes.
- Show the context and a decoded view to the user.

### 9.4 Proposed `x1:mldsa` wallet-standard feature (from `WALLET_API.md` §6)

```ts
export const X1Mldsa = 'x1:mldsa' as const;
export type X1MldsaFeature = {
  readonly [X1Mldsa]: {
    readonly version: '1.0.0';
    readonly supportedParameterSets: readonly (44 | 65 | 87)[];   // native accounts: 44, 87
    getMldsaPublicKey(input: { account: WalletAccount; parameterSet: 44 | 65 | 87; index?: number })
      : Promise<{ parameterSet: 44 | 65 | 87; publicKey: Uint8Array; fingerprint: string }>;
    signMldsa(...inputs: readonly { account: WalletAccount; parameterSet: 44 | 65 | 87;
      message: Uint8Array; context: Uint8Array;
      display?: { title: string; details: Record<string, string> } }[])
      : Promise<readonly { signature: Uint8Array; publicKey: Uint8Array; instructionData: Uint8Array }[]>;
  };
};
```

Proposed error codes: 4001 UserRejected, 4100 Unauthorized, 4200 UnsupportedParameterSet, 4201 ContextTooLong (> 255), 4202 TransactionTooLarge, 4203 ClusterFeatureInactive.

## 10. RPC and explorer considerations

- `sendTransaction` and `simulateTransaction` accept v1. The RPC rejects oversize payloads before decoding: 1,232 B without `enable_tx_v1`, 4,096 B with it, 8,192 B with `enable_tx_v1_8k` (`TECH-DESIGN-GUIDE.md` §9). Use **base64** encoding for large transactions.
- `getTransaction` returns `"version": 1`. For native ML-DSA transactions:
  - `transaction.signatures[0]` is the **marker**, base58, decoding to 64 bytes ending in `0178316d6c647361` (-44) or `0378316d6c647361` (-87).
  - the account keys include `MLDSAAccountAuth111111111111111111111111111`;
  - the auth instruction data (3,736 / 7,223 B, base58) carries the public key and the real signature.
- **Explorers:** Solana Explorer and others may not decode v1 or transactions over 4 KB, and they will show the marker as a "signature" that does not verify as Ed25519. The wallet's history view should label these transactions "ML-DSA-44" or "ML-DSA-87" by the marker tag (`nativeSlotScheme`).
- Native ML-DSA transactions that fail verification never land (sigverify drops them), so an explorer only shows verified ones.

## 11. Optional advanced: vault and hybrid Ed25519 + ML-DSA (In PR #71 program; wallet use 📝 PROPOSED)

- **Vault address:** a PDA of the vault program with seeds `[b"mldsa-vault", sha256(parameter_set || initial_pk)]`. SDK: `vaultPda(44, pk)`. The JS vault helpers accept **ML-DSA-44 only**; for -87 vaults use the Rust builders.
- **Key stored on chain:** vault transactions carry only the signature. The vault account is 23,296 B for -44 (with a 20,544 B verifier cache) and 5,312 B for -87 (syscall build, no cache).
- **Signed message:** `"x1-mldsa-vault-v3" || cluster_id || vault || nonce u64le || valid_until_slot u64le || action_tag || payload`, with an empty ML-DSA context. `cluster_id = sha256("x1-mldsa-vault-cluster" || name)`; known names are `x1-localnet`, `x1-devnet`, `x1-testnet` and `x1-mainnet`.
- **Wallet duties** (`WALLET_API.md` §3):
  - decode the action and show destination, amount or mint, and any new key or policy;
  - derive `cluster_id` locally, and refuse to sign if it differs from the account (`signingClusterId(vaultData, name)`);
  - treat a signature as valid until its nonce is used or `valid_until_slot` passes. Default window: `DEFAULT_VALID_FOR_SLOTS = 150`, maximum `MAX_VALIDITY_SLOTS = 216_000`;
  - after `RotateKey`, confirm the new key with a signed action before the 216,000-slot confirmation window ends.
- **Hybrid:** vault policy can require an Ed25519 co-signer (`SetPolicy`). Native accounts also allow Ed25519 co-signers in the same transaction (`buildNativeTx({ ed25519Signers })`). The Ed25519 co-signer signs the final message.
- SDK: `buildVaultActionTx({ payer, keypair, vault, action, validUntilSlot, cluster, vaultData, ... })`, `vaultCreateInstruction`, `vaultInstruction`, `decodeVaultAccount`.
- **Limits:** a `RotateKey` between -44 and -87 is refused (no in-place level upgrade). Once any -87 vault exists, switching the vault program back to the default build freezes -87 vaults. The vault program ID `BRh9…88cJm` is a **placeholder**.

## 12. Performance in the browser

- Client-side ML-DSA is **pure JavaScript** (`@noble/post-quantum` 0.7.1, `@noble/hashes` 2.4.0, `@noble/curves` 2.4.0). AWS-LC is the validator backend only and is not available in the browser.
- The SDK says it uses no Node-only APIs apart from the file helpers (`readKeyFile`, `writeKeyFile`, `readSolanaKeypair`), so it runs in browsers.
- Measured on this machine with Node 24, one run, indicative only:

| operation | ML-DSA-44 | ML-DSA-87 |
|---|---:|---:|
| keygen from seed | about 0.9 ms | about 2.5 ms |
| sign (hedged) | about 3.6 ms | about 12 ms |

- Bundle the SDK with your extension bundler and check the bundle size. For account discovery (section 7.3), derive keys in a Web Worker so the UI stays responsive.
- Transaction size affects RPC payloads (base64 of 7.5 KB is about 10 KB). That is fine for HTTP.

## 13. Security checklist

- [ ] Store only the 32-byte seed ξ, encrypted with the same protection as Ed25519 keys. Never export expanded secret keys.
- [ ] Keep secrets non-enumerable and out of logs, analytics and crash reports. The SDK already makes `seed` and `secretKey` non-enumerable.
- [ ] Use hedged signing in production (`{ hedged: true }`).
- [ ] On retry, resend identical signed bytes; never re-sign an unexpired transaction.
- [ ] Always verify locally with `verifyNativeTx(wire)` before sending.
- [ ] Check the gates before offering to send. Never try to "fall back" to Ed25519 for an ML-DSA address.
- [ ] Reserve `"x1-mldsa-account-v1"` for transactions. Use a separate context for dApp message signing.
- [ ] Show decoded instructions, amounts, destinations and the fee from `getFeeForMessage`.
- [ ] For vaults, derive `cluster_id` locally and enforce the nonce and validity window.
- [ ] Keep the conformance vectors (section 2.1, section 3.3) in CI.
- [ ] Treat dev gate keys and the placeholder vault ID as temporary (section 16).

## 14. Step-by-step implementation plan (📝 PROPOSED order)

1. **SDK integration:** vendor or bundle `tools/mldsa-js` from PR #71. Run the 20 address vectors and the 2 recovery-phrase vectors in CI.
2. **Key storage:** add an ML-DSA record type (seed only, encrypted), recovery-phrase derivation, and backup/restore.
3. **Accounts UI:** create a post-quantum account (-44 first), show address, fingerprint and level, and add discovery.
4. **Receiving:** works with no chain changes; add the label in the account view.
5. **Gate detection:** implement `gateActive` for the seven gates, cache per cluster, and add fallback UI.
6. **Sending:** `buildNativeTransferTx` / `buildNativeTx`, fee preview via `getFeeForMessage`, local `verifyNativeTx`, send, confirm, and retry with the same bytes.
7. **History:** detect markers in `getTransaction` and label the level.
8. **dApp API:** account `scheme` metadata, `signTransaction` with the auth instruction added by the wallet, `signMessage` with a separate context, and the `x1:mldsa` feature.
9. **ML-DSA-87:** enable once `enable_tx_v1_8k` and `enable_mldsa_87` are active.
10. **Vault (optional):** later milestone.

## 15. Test plan

- **Unit and conformance:** the address vectors (20), the recovery-phrase vectors (2), marker-slot parsing (`nativeSlotScheme`), and auth-data layout sizes (3,736 / 7,223).
- **JS SDK tests:** `cd tools/mldsa-js && npm test` (37/37 at `37a597a`).
- **Localnet:** `mldsa-tests/run.sh e2e` runs seven validator runs: all on, -87 off, 8 KB off, accounts off, all ML-DSA gates off, register on, register -87 off. Result at `37a597a`: **709 pass, 0 fail**. `mldsa-tests/run.sh e2e on tx8k-off` selects runs. The localnet tool is in `mldsa-tests/localnet-tool/`.
- **CLI for manual checks:**
  - `mldsa-cli keygen --param 44|87`
  - `mldsa-cli account airdrop --url … --key k.json --lamports N`
  - `mldsa-cli account show`
  - `mldsa-cli account transfer --to … --lamports …`
  - JS CLI: `node bin/x1-mldsa.js account-transfer …`
- **Wallet-specific cases to add:**
  - receive from Ed25519 to an ML-DSA address;
  - send -44 and -87;
  - gate off: UI disables sending and the RPC error is mapped;
  - retry resends the same bytes;
  - dApp `signTransaction` with extra instructions;
  - co-signer transaction;
  - restore from the recovery phrase gives the same address.

## 16. Open items

- All feature-gate keys are **dev-team keys**. The vault program ID `BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm` is a **placeholder**. Both must be replaced before any public cluster, so **do not hard-code them as final**; keep them configurable per cluster.
- **Release rule:** all gates stay inactive until every validator runs this release. Expect "gates off" for a while.
- The vault refuses `RotateKey` between -44 and -87.
- The vault build switch is one-way once an -87 vault exists.
- One ML-DSA signer per transaction; no hardware-wallet support yet.
- Bytes up to 4,096 are not surcharged, so the 16 MiB block byte budget is cheap to fill (follow-up from #63; no wallet impact).
- ML-DSA-65 is not available for native accounts.

## 17. References in PR #71

- [WALLET_API.md](https://github.com/x1-labs/tachyon/blob/feat/mldsa-v41-combined/docs/mldsa/WALLET_API.md): wallet integration, recovery-phrase proposal, `x1:mldsa` proposal, errors
- [TECH-DESIGN-GUIDE.md](https://github.com/x1-labs/tachyon/blob/feat/mldsa-v41-combined/docs/mldsa/TECH-DESIGN-GUIDE.md): gates §3, layouts §4, addresses §5, signing §6, fees §7, RPC §9, vault §11, on-chain identification §15, activation §16
- [native-accounts.md](https://github.com/x1-labs/tachyon/blob/feat/mldsa-v41-combined/docs/mldsa/native-accounts.md): native-account design and replay notes
- [tools/mldsa-js README](https://github.com/x1-labs/tachyon/blob/feat/mldsa-v41-combined/tools/mldsa-js/README.md), `tools/mldsa-js/src/index.d.ts`
- `mldsa-account/tests/native-address-v2-vectors.json`
- [mldsa-tests README](https://github.com/x1-labs/tachyon/blob/feat/mldsa-v41-combined/mldsa-tests/README.md)
