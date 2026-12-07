# x1-mldsa-sdk

The JavaScript SDK for X1's ML-DSA support (FIPS 204, post-quantum signatures). It is the JS counterpart of
[`mldsa-cli`](../mldsa-cli). It uses the same key file format, and its address derivations, vault messages and
transactions match the Rust code byte for byte. `test/sdk.test.js` checks this against vectors produced by the Rust CLI.

The package is named `x1-mldsa-sdk`. It is not published to npm (`"private": true`). The `@x1` scope was not used
because we could not confirm who owns it.

Runtime dependencies are `@noble/post-quantum` (ML-DSA), `@noble/hashes` and `@noble/curves`. The package is ESM and
needs Node 20.19 or later. Apart from the file helpers (`readKeyFile`, `writeKeyFile`, `readSolanaKeypair`) it uses no Node-only APIs (no `Buffer`), so it also runs in browsers.

```sh
npm install
npm test
```

## API

```js
import {
  MlDsaKeypair, readKeyFile, vaultPda, nativeAddress, vaultSignedMessage,
  buildVerifyTx, buildHybridTx, Rpc, readSolanaKeypair,
} from 'x1-mldsa-sdk';

const kp = MlDsaKeypair.generate(44);           // or new MlDsaKeypair(44, seed32)
kp.vaultAddress();   // { address, bump }: seeds [b"mldsa-vault", sha256(44 || pk)]
kp.nativeAddress();  // v2: first bump 255..0 with sha256("x1-mldsa-account-v2" || p || pk || bump) off the Ed25519 curve
                     // (p = 44 or 87: native accounts take ML-DSA-44 and ML-DSA-87 keys; 65 throws)
kp.sign(msg, ctx);   // pure ML-DSA, deterministic (pass { hedged: true } for the randomized variant)

// What a vault action signature covers (vault v3: bound to a cluster id and an expiry slot). The id is
// derived locally from the cluster you choose; signingClusterId throws if the account is from another cluster.
const data = await rpc.getAccountData(vault);
const cid = signingClusterId(data, 'x1-mainnet');                 // never decodeVaultAccount(data).clusterId
const validUntilSlot = (await rpc.getSlot()) + 150n;              // later: Custom(15) Expired
vaultSignedMessage(cid, vault, decodeVaultAccount(data).nonce, validUntilSlot, { type: 'Transfer', destination, lamports: 1000n });
// offline: vaultSignedMessage(clusterId('x1-localnet'), vault, nonce, validUntilSlot, action)

// v1 transactions (SIMD-0385; 4096 bytes, or up to 8192 with enable_tx_v1_8k)
const rpc = new Rpc('http://127.0.0.1:18899');
const payer = await readSolanaKeypair('payer.json');   // Ed25519 fee payer (throwaway)
const tx = buildVerifyTx({ payer, keypair: kp, message, recentBlockhash: await rpc.latestBlockhash() });
await rpc.sendWire(tx.wire);
console.log(await rpc.confirm(tx.signature));   // { signature, slot, ok, err, cu, fee }
```

`buildHybridTx` adds an Ed25519 precompile instruction. That instruction reads the message bytes from the ML-DSA
instruction, so they appear only once in the transaction. With the default v1 config, a hybrid transaction with an
8-byte message is 4094 bytes, so the message can be at most 10 bytes within 4096 bytes.

Size limits: `MAX_V1_TX_SIZE` (4096) is the v1 limit without `enable_tx_v1_8k`, and `MAX_V1_TX_SIZE_8K` (8192) is the
limit with it. The builders (`checkSize`) refuse anything over 8192 bytes and accept 4097..=8192.
`needsTxV1_8k(size)` tells you whether the cluster must have `enable_tx_v1_8k`
(`ENABLE_TX_V1_8K_FEATURE`), and the JS CLI prints a note on stderr when it does.

Low-level builders: `mldsaInstruction`, `ed25519InstructionReferencing`, `compileV1Message` and `signV1Transaction`.
`compileV1Message` orders accounts the same way as `solana_message::v1::Message::try_compile`.

Vault: `vaultCreateInstruction`, `vaultInstruction` (inline or precompile mode), and `buildVaultActionTx`. The last
one signs an inline-mode action. You pass `cluster` (the name of the cluster you mean to act on) and `vaultData`
(`await rpc.getAccountData(vault)`); it refuses if the account belongs to another cluster, if the key is not the
vault's, or if a hybrid-policy vault lacks its co-signer. `nonce` defaults to the account's; `validUntilSlot` is
required (`(await rpc.getSlot()) + BigInt(DEFAULT_VALID_FOR_SLOTS)`; at most `MAX_VALIDITY_SLOTS` = 216000 ahead, the
program's cap, Custom 19). `currentSlot` (the slot it is based on) is required and the window is checked (opt out
only with `uncheckedValidity: true`); and `maxValidUntilSlot` / `expectNonce` if you
know them independently: **the RPC reports both the slot and the nonce**, so a hostile node can shift the window (not
lengthen it past the cap) or have you sign for a future nonce; `{ type: 'Cancel' }` voids such a signature. `{ type: 'Cancel' }` consumes the nonce (voids
an outstanding signature). Rotation is two-step: after `RotateKey` and the two `Prepare` txs, the first action signed
by the new key (usually `Cancel`) confirms it; until then anyone may send `vaultRevertRotateInstruction(vault)` once
`rotatedSlot + ROTATION_CONFIRM_SLOTS` has passed. `decodeVaultAccount` reads account v3 (6912..=23296 bytes:
`previousPubkey`, `rotatedSlot`, `cacheFlags`, `rotationPending`). A `TransferToken` action carries `source` (the vault-owned token account, which is signed
and must differ from `destAta`); `associatedTokenAddress` finds the vault's ATA. These builders accept ML-DSA-44 keys only
(the vault program's `syscall` build also has ML-DSA-87 vaults; build those with the Rust `x1_mldsa_vault::instruction`
builders). 

Native ML-DSA accounts (`native-wire.md`): `buildNativeTransferTx` and `buildNativeTx` build transactions whose fee
payer is the ML-DSA address. There is no Ed25519 payer. Ed25519 co-signers (`ed25519Signers`) are optional and sign
the final message. Slot 0 holds the ML-DSA marker
(`sha256(sig) || sha256(0x01 || sig)[..24] || scheme || "x1mldsa"`). An auth instruction (no accounts) carries
`1 | 1 | signer_index | scheme | public key | signature`. The ML-DSA signature covers the message with those signature
bytes zeroed, using context `x1-mldsa-account-v1` at both levels.

| level | scheme | auth data | transfer | hybrid (+ Ed25519 co-signer) | gates |
|---|---|---|---|---|---|
| ML-DSA-44 | 1 | 3736 bytes | 4000 bytes | 4114 bytes | `enable_mldsa_accounts` |
| ML-DSA-87 | 3 | 7223 bytes | 7487 bytes | 7601 bytes | `enable_mldsa_accounts`, `enable_mldsa_87`, `enable_tx_v1_8k` |

Scheme 2 is reserved for ML-DSA-65 and rejected. ML-DSA-65 keys get no native address. Helpers: `nativeSchemeTag`,
`nativeSchemeParameterSet`, `nativeAuthEntrySize`, `nativeAuthData`, `nativeSignatureSlot(sig, scheme)`, and
`verifyNativeTx(wire)`. The last one is a local mirror of the validator's checks: scheme and entry size, slot,
address, ML-DSA signature over the zeroed payload, and Ed25519 co-signers. `parseV1Transaction` parses v1 wire bytes.
Feature ids: `ENABLE_MLDSA_ACCOUNTS_FEATURE`, `ENABLE_MLDSA_87_FEATURE` and `ENABLE_TX_V1_8K_FEATURE`. Fees are not
hard-coded. `rpc.confirm` reports the fee the cluster charged; ask the RPC (`getFeeForMessage`) for a quote. The
ML-DSA-87 transfer and hybrid are byte-identical to the Rust CLI's, and the `vectors_87` address vectors are shared
with it.

## CLI

```sh
node bin/x1-mldsa.js keygen --out mldsa-key.json [--param 44|65|87]   # native accounts: 44 or 87
node bin/x1-mldsa.js addresses --key mldsa-key.json
node bin/x1-mldsa.js verify-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json
node bin/x1-mldsa.js account-transfer --url http://127.0.0.1:48899 --key mldsa-key.json --to <PUBKEY> --lamports 1000
node bin/x1-mldsa.js hybrid-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json --ed25519 ed.json --msg-hex 78312d6d6c647361
# add --dry-run [--blockhash HASH] to print size + base64 without sending
```
