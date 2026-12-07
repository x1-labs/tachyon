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
kp.nativeAddress();  // v2: first bump 255..0 with sha256("x1-mldsa-account-v2" || 44 || pk || bump) off the Ed25519 curve
kp.sign(msg, ctx);   // pure ML-DSA, deterministic (pass { hedged: true } for the randomized variant)

// What a vault action signature covers (vault v3: bound to a cluster id and an expiry slot). The id is
// derived locally from the cluster you choose; signingClusterId throws if the account is from another cluster.
const data = await rpc.getAccountData(vault);
const cid = signingClusterId(data, 'x1-mainnet');                 // never decodeVaultAccount(data).clusterId
const validUntilSlot = (await rpc.getSlot()) + 150n;              // later: Custom(15) Expired
vaultSignedMessage(cid, vault, decodeVaultAccount(data).nonce, validUntilSlot, { type: 'Transfer', destination, lamports: 1000n });
// offline: vaultSignedMessage(clusterId('x1-localnet'), vault, nonce, validUntilSlot, action)

// v1 transactions (4096-byte SIMD-0385 format)
const rpc = new Rpc('http://127.0.0.1:18899');
const payer = await readSolanaKeypair('payer.json');   // Ed25519 fee payer (throwaway)
const tx = buildVerifyTx({ payer, keypair: kp, message, recentBlockhash: await rpc.latestBlockhash() });
await rpc.sendWire(tx.wire);
console.log(await rpc.confirm(tx.signature));   // { signature, slot, ok, err, cu, fee }
```

`buildHybridTx` adds an Ed25519 precompile instruction. That instruction reads the message bytes from the ML-DSA
instruction, so they appear only once in the transaction. With the default v1 config, a hybrid transaction with an
8-byte message is 4094 bytes, so the message can be at most 10 bytes.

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
and must differ from `destAta`); `associatedTokenAddress` finds the vault's ATA. The vault program and these builders
accept ML-DSA-44 keys only. 

Native ML-DSA accounts (`native-wire.md`): `buildNativeTransferTx` and `buildNativeTx` build transactions whose fee
payer and only required signer is the ML-DSA address. There is no Ed25519 payer. Slot 0 holds the ML-DSA marker and
an auth instruction carries the public key and signature. A transfer is 4000 bytes. The validator needs
`enable_mldsa_accounts` to be active.

## CLI

```sh
node bin/x1-mldsa.js keygen --out mldsa-key.json
node bin/x1-mldsa.js addresses --key mldsa-key.json
node bin/x1-mldsa.js verify-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json
node bin/x1-mldsa.js account-transfer --url http://127.0.0.1:48899 --key mldsa-key.json --to <PUBKEY> --lamports 1000
node bin/x1-mldsa.js hybrid-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json --ed25519 ed.json --msg-hex 78312d6d6c647361
# add --dry-run [--blockhash HASH] to print size + base64 without sending
```
