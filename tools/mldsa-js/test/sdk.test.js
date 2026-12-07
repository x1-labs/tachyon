// Cross-implementation tests: every expected value below was produced by the
// Rust `mldsa-cli` (tools/mldsa-cli) with the same fixed test inputs, so the
// JS SDK is checked byte-for-byte against the Rust builders.
//
// Test-only inputs (not secrets): ML-DSA-44 seed = 0x00..0x1f; Ed25519 fee
// payer seed = [1; 32]; hybrid Ed25519 signer seed = [2; 32].

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  MlDsaKeypair,
  verify,
  vaultPda,
  nativeAddress,
  vaultSignedMessage,
  decodeVaultAccount,
  encodeRegisteredKeyAccount,
  mldsaInstruction,
  buildVerifyTx,
  buildHybridTx,
  bs58encode,
  bs58decode,
  fromHex,
  toHex,
  writeKeyFile,
  readKeyFile,
  concatBytes,
  u64le,
} from '../src/index.js';

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const BLOCKHASH = '4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM';
const payer = new Uint8Array(32).fill(1);
const edSigner = new Uint8Array(32).fill(2);
const sha = (b) => createHash('sha256').update(b).digest('hex');

test('ML-DSA-44 key from seed matches Rust', () => {
  const kp = new MlDsaKeypair(44, SEED);
  assert.equal(kp.publicKey.length, 1312);
  assert.equal(toHex(kp.publicKey.slice(0, 16)), 'd7b2b47254aae0db45e7930d4a98d2c9');
  assert.equal(sha(kp.publicKey), '9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46');
});

test('address derivations match Rust', () => {
  const kp = new MlDsaKeypair(44, SEED);
  const pda = vaultPda(44, kp.publicKey);
  assert.equal(pda.address, 'BA62SPD7MHoDXByAyuQspM2GYZSHwVKbwrjNXEACc5Af');
  assert.equal(pda.bump, 255);
  assert.equal(nativeAddress(44, kp.publicKey), '5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L');
  assert.equal(kp.vaultAddress().address, pda.address);
  assert.notEqual(kp.nativeAddress(), pda.address);
});

test('sign / verify with context', () => {
  for (const p of [44, 65, 87]) {
    const kp = new MlDsaKeypair(p, SEED);
    const m = new Uint8Array([1, 2, 3]);
    const ctx = new Uint8Array([9]);
    const sig = kp.sign(m, ctx);
    assert.ok(verify(p, kp.publicKey, m, ctx, sig));
    assert.ok(!verify(p, kp.publicKey, m, new Uint8Array(0), sig));
    const hedged = kp.sign(m, ctx, { hedged: true });
    assert.ok(verify(p, kp.publicKey, m, ctx, hedged));
  }
});

test('key file roundtrip (mode 0600, no overwrite)', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mldsa-'));
  const path = join(dir, 'k.json');
  const kp = MlDsaKeypair.generate(44);
  await writeKeyFile(path, kp);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  await assert.rejects(writeKeyFile(path, kp));
  const back = await readKeyFile(path);
  assert.deepEqual(back.publicKey, kp.publicKey);
  const bad = { ...kp.toKeyFile(), public_key: '00'.repeat(1312) };
  assert.throws(() => MlDsaKeypair.fromJSON(bad));
});

test('base58 roundtrip', () => {
  for (const s of ['11111111111111111111111111111111', BLOCKHASH, 'MLDSASigVerify11111111111111111111111111111']) {
    assert.equal(bs58encode(bs58decode(s)), s);
  }
});

const CID = new Uint8Array(32).fill(0xc1);
// sha256 of the signed messages and of each instruction line ("program
// accounts(pubkey:signer:writable,...) data-hex") printed by agent C's
// x1_mldsa_vault::instruction builders (vault v3, round 4).
const C_MSG_SHA256 = [
  '2cca1e9b7b41dfcc2e3d796cc4f5f2604ba94c76a82fb91806a8b3e97072c6ef',
  'c3710323568e9d3ec33df8b2b10fe0e7ecc9b3d26a048c14dfcb051ab2849d09',
  '9539121f2fe45900f694a3e6e12154006f922ae6da166cf5df566c3d1587b211',
  'fb23b466f9d6d9505b4ee5009f9c5d16a51697fd850a794c5e9a5274c5461cb8',
  'd14e00dfc892f3b0a12584cbcafdda3e23028847e859f3affd23214020c4b759',
];
// Same vector as Rust `test_vectors::VAULT_TRANSFER_WIRE_SHA256` (vault v3, nonce 7, valid_until_slot 1000).
const VAULT_TRANSFER_WIRE_SHA256 = 'e3ad892f8299d983ebbc7f4c93d144c4f0b1d698b33e0f5cd38357c858205005';
const C_IX_SHA256 = [
  '00ee7b1b139af59a365549ebd72431e0e48ae13e5af74caa8f11021cdfa2bf76',
  '080af0ddd22dc52c89138f98b13961c283d395eb939a781bce1b31f5fd67ab14',
  '43793d75be57b5e8bc5ee83ac6d299ee5880e63f5bc8d52870d56bcee1bb1006',
  '6e392c9aeeebb5863979d246916595828176416f06b26699f60570bff74db2fa',
  'a07318bf7800d4385dbe5ef7c94c1adec3edaeb65d1f2402c2a3eaf79a9d9707',
  '45476830be800449dff059bc2010d9744f4cbe7c28e1e31606717ab9e29c29c5',
  'b30d86d1efa4e7a05860491105fd531617ed672cc4856dec80cc56b41474c44b',
];

test('vault v3 signed message layout', () => {
  const vault = bs58encode(new Uint8Array(32).fill(1));
  const m = vaultSignedMessage(CID, vault, 5n, 777n, {
    type: 'Transfer',
    destination: bs58encode(new Uint8Array(32).fill(2)),
    lamports: 0x0102030405060708n,
  });
  assert.equal(m.length, 138);
  assert.equal(new TextDecoder().decode(m.slice(0, 17)), 'x1-mldsa-vault-v3');
  assert.deepEqual(m.slice(17, 49), CID);
  assert.deepEqual(m.slice(49, 81), new Uint8Array(32).fill(1));
  assert.deepEqual(m.slice(81, 89), u64le(5));
  assert.deepEqual(m.slice(89, 97), u64le(777));
  assert.equal(m[97], 1);
  assert.deepEqual([...m.slice(130, 138)], [8, 7, 6, 5, 4, 3, 2, 1]);
  const r = vaultSignedMessage(CID, vault, 1, 1, { type: 'RotateKey', newParameterSet: 44, newMldsaPubkey: new Uint8Array(1312) });
  assert.equal(r.length, 99 + 1312);
  assert.equal(r[97], 3);
  const s = vaultSignedMessage(CID, vault, 0, 1, { type: 'SetPolicy', policy: 1, hybridEd25519: vault });
  assert.equal(s.length, 99 + 32);
  const c = vaultSignedMessage(CID, vault, 0, 1, { type: 'Cancel' });
  assert.equal(c.length, 98);
  assert.equal(c[97], 6);
  const k = (b) => bs58encode(new Uint8Array(32).fill(b));
  const t = vaultSignedMessage(CID, vault, 0, 1, { type: 'TransferToken', tokenProgram: k(3), mint: k(4), source: k(10), destAta: k(5), amount: 9n });
  assert.equal(t.length, 98 + 4 * 32 + 8);
  assert.deepEqual(t.slice(162, 194), new Uint8Array(32).fill(10));
  assert.throws(() => vaultSignedMessage(CID, vault, 0, 1, { type: 'TransferToken', tokenProgram: k(3), mint: k(4), destAta: k(5), amount: 9n }), /needs source/);
  assert.throws(() => vaultSignedMessage(CID, vault, 0, 1, { type: 'TransferToken', tokenProgram: k(3), mint: k(4), source: k(5), destAta: k(5), amount: 9n }), /must differ/);
  // Older call shapes are refused instead of silently signing something else.
  assert.throws(() => vaultSignedMessage(CID, vault, 5n, { type: 'Transfer', destination: vault, lamports: 1n }), /validUntilSlot is required/);
  assert.throws(() => vaultSignedMessage(vault, 5n, { type: 'Transfer', destination: vault, lamports: 1n }), /cluster id/);
  assert.throws(() => vaultSignedMessage(CID, vault, 0, -1, { type: 'Cancel' }), RangeError);
});

test('vault v3 messages and instructions match agent C (x1_mldsa_vault round 4)', async () => {
  const { clusterId, clusterName, vaultInstruction, vaultPrepareInstruction, vaultRevertRotateInstruction } = await import('../src/index.js');
  const sha = (b) => createHash('sha256').update(b).digest('hex');
  const k = (b) => bs58encode(new Uint8Array(32).fill(b));
  const pk = new Uint8Array(1312).fill(9);
  const v = vaultPda(44, pk);
  assert.deepEqual([v.address, v.bump], ['HeAcr8bYqUmkGzR2iUiy1d19rXR2aZM21Gmj1od7Ypkc', 255]);
  const cid = clusterId('x1-localnet');
  assert.equal(toHex(cid), 'cf6ee4386bb010b960cd2d05a9707fd8ab731dd249154ed84cb4b8b6fb1306e9');
  assert.equal(clusterName(cid), 'x1-localnet');
  assert.equal(clusterName(CID), null);
  const a1 = { type: 'Transfer', destination: k(3), lamports: 1000n };
  const a2 = { type: 'TransferToken', tokenProgram: k(4), mint: k(5), source: k(6), destAta: k(7), amount: 11n };
  const a3 = { type: 'RotateKey', newParameterSet: 44, newMldsaPubkey: new Uint8Array(1312).fill(8) };
  const a4 = { type: 'SetPolicy', policy: 1, hybridEd25519: k(10) };
  const a5 = { type: 'Cancel' };
  const msgs = [
    vaultSignedMessage(cid, v.address, 7, 1007, a1),
    vaultSignedMessage(cid, v.address, 1, 1001, a2),
    vaultSignedMessage(cid, v.address, 2, 1002, a3),
    vaultSignedMessage(cid, v.address, 3, 1003, a4),
    vaultSignedMessage(cid, v.address, 4, 1004, a5),
  ];
  assert.deepEqual(msgs.map(sha), C_MSG_SHA256);
  // Instruction encodings, compared with C's builders' output.
  const line = (ix) => `${ix.programId} ${ix.accounts.map((m) => `${bs58encode(addressBytesOf(m.pubkey))}:${+m.isSigner}:${+m.isWritable}`).join(',')} ${toHex(ix.data)}`;
  const addressBytesOf = (a) => (typeof a === 'string' ? bs58decode(a) : a);
  const sig = new Uint8Array(2420).fill(0xab);
  const lines = [
    line(vaultInstruction({ feePayer: k(1), vault: v.address, action: a1, validUntilSlot: 1007, signature: sig })),
    line(vaultInstruction({ feePayer: k(1), vault: v.address, action: a2, validUntilSlot: 1001, signature: sig, hybridSigners: [k(12)] })),
    line(vaultInstruction({ feePayer: k(1), vault: v.address, action: a3, validUntilSlot: 1002 })),
    line(vaultInstruction({ feePayer: k(1), vault: v.address, action: a4, validUntilSlot: 1003, signature: sig, hybridSigners: [k(10)] })),
    line(vaultPrepareInstruction(v.address, 0x0c)),
    line(vaultInstruction({ feePayer: k(1), vault: v.address, action: a5, validUntilSlot: 1004, signature: sig })),
    line(vaultRevertRotateInstruction(v.address)),
  ];
  assert.deepEqual(lines.map(sha), C_IX_SHA256);
  assert.throws(() => vaultInstruction({ feePayer: k(1), vault: v.address, action: a1, signature: sig }), /validUntilSlot/);
});

test('vault v3 account layout', async () => {
  const { vaultMinLen, vaultFullLen, vaultCacheFlags, vaultCacheOffset } = await import('../src/index.js');
  const pk = new Uint8Array(1312).fill(5);
  const head = concatBytes(Uint8Array.of(3, 44, 1, 254), u64le(3), u64le(2), new Uint8Array(32).fill(8), pk,
    new Uint8Array(32).fill(6), CID, new Uint8Array(1312).fill(4), u64le(0x01020304), Uint8Array.of(0x1f, 1, 0, 0));
  assert.equal(head.length, 2752);
  assert.equal(vaultCacheOffset(1312), 2752);
  assert.equal(vaultMinLen(1312), 6912);
  assert.equal(vaultFullLen(1312), 23296);
  assert.throws(() => decodeVaultAccount(head), /outside 6912/);
  const p65 = new Uint8Array(23296); p65.set(head); p65[1] = 65;
  assert.throws(() => decodeVaultAccount(p65), /ML-DSA-44 only/);
  for (const len of [6912, 10240, 23296]) {
    const d = new Uint8Array(len);
    d.set(head);
    const v = decodeVaultAccount(d);
    assert.deepEqual([v.version, v.parameterSet, v.policy, v.bump, v.nonce, v.rotation], [3, 44, 1, 254, 3n, 2n]);
    assert.deepEqual(v.mldsaPubkey, pk);
    assert.deepEqual(v.seedHash, new Uint8Array(32).fill(6));
    assert.deepEqual(v.clusterId, CID);
    assert.deepEqual(v.previousPubkey, new Uint8Array(1312).fill(4));
    assert.equal(v.rotatedSlot, 0x01020304n);
    assert.equal(v.cacheFlags, 0x1f);
    assert.equal(v.rotationPending, true);
    assert.equal(vaultCacheFlags(d), 0x1f);
  }
  assert.throws(() => decodeVaultAccount(new Uint8Array(23297).fill(0).map((_, i) => head[i] ?? 0)), /outside/);
  assert.throws(() => decodeVaultAccount(head.slice(0, 1428)), /outside/);
  const v2 = new Uint8Array(6912); v2.set(head); v2[0] = 2;
  assert.throws(() => decodeVaultAccount(v2), /version 2/);
  assert.equal(vaultCacheFlags(v2), null);
});

test('registered key account layout', () => {
  const pk = new Uint8Array(1312).fill(5);
  const reg = encodeRegisteredKeyAccount(44, pk);
  assert.equal(reg.length, 1320);
  assert.deepEqual([...reg.slice(0, 8)], [1, 44, 0, 0, 0, 0, 0, 0]);
});

test('precompile instruction layout', () => {
  const ix = mldsaInstruction(44, new Uint8Array(1312).fill(1), new Uint8Array(2420).fill(2), fromHex('68656c6c6f'), fromHex('637478'));
  assert.equal(ix.data.length, 24 + 1312 + 2420 + 3 + 5);
  assert.equal(ix.messageOffset, 24 + 1312 + 2420 + 3);
});

test('verify-send tx is byte-identical to Rust mldsa-cli', () => {
  const kp = new MlDsaKeypair(44, SEED);
  const tx = buildVerifyTx({
    payer,
    keypair: kp,
    message: fromHex('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'),
    recentBlockhash: BLOCKHASH,
  });
  assert.equal(tx.size, 3970);
  assert.equal(tx.wire[0], 0x81);
  assert.equal(tx.signature, '5PRQAbuVDd8CyGA3m3kfuweKGtNYMwAMzPwP4LuRYWZ6z9Tb5doQZiYKTY7g6dzXgXPYWsby5V8KHfv7xUqywReW');
  assert.equal(sha(tx.wire), '930dd424f7f368a3f88e4fae8bb40156fe2385d9b5efce8485eb6d259680a289');
});

test('hybrid-send tx is byte-identical to Rust mldsa-cli', () => {
  const kp = new MlDsaKeypair(44, SEED);
  const tx = buildHybridTx({
    payer,
    keypair: kp,
    ed25519Signer: edSigner,
    message: fromHex('0011223344556677'),
    recentBlockhash: BLOCKHASH,
  });
  assert.equal(tx.size, 4094);
  assert.equal(tx.signature, '2FdNScsLZ2AWgpDCFt26EoZ31ng3i8SEtps4zW4sDtZPp85Y7g5vTXRBCoRb7hrM9vQh6cpCVCqpSZuiiLdYrta3');
  assert.equal(sha(tx.wire), '43ba8f4dc12fd2384d69d283500a6433e2bad8951a217a59adcb573fb9f521f6');
});

test('oversize hybrid is rejected (8192-byte cap; > 4096 needs enable_tx_v1_8k)', async () => {
  const { needsTxV1_8k } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const tx = buildHybridTx({ payer, keypair: kp, ed25519Signer: edSigner, message: new Uint8Array(64), recentBlockhash: BLOCKHASH });
  assert.equal(tx.size, 4150);
  assert.ok(needsTxV1_8k(tx.size));
  assert.throws(
    () => buildHybridTx({ payer, keypair: kp, ed25519Signer: edSigner, message: new Uint8Array(4200), recentBlockhash: BLOCKHASH }),
    /over the 8192-byte v1 limit \(enable_tx_v1_8k\) by 94$/,
  );
});

test('inline vault transfer tx is byte-identical to Rust mldsa-cli', async () => {
  const { buildVaultActionTx, vaultInstruction, INSTRUCTIONS_SYSVAR_ID, clusterId: clusterIdFn } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const action = { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1000n };
  const tx = buildVaultActionTx({
    payer,
    keypair: kp,
    cluster: 'x1-localnet',
    vaultData: vaultAccountData({ pk: kp.publicKey, cid: clusterIdFn('x1-localnet') }),
    vault: kp.vaultAddress().address,
    nonce: 7n,
    currentSlot: 900n,
    validUntilSlot: 1000n,
    action,
    recentBlockhash: BLOCKHASH,
  });
  assert.equal(tx.size, 2687);
  assert.equal(sha(tx.wire), VAULT_TRANSFER_WIRE_SHA256);
  // precompile mode: no signature bytes, instructions sysvar appended
  const ix = vaultInstruction({ feePayer: BLOCKHASH, vault: BLOCKHASH, action, validUntilSlot: 1000 });
  assert.equal(ix.data.length, 18);
  assert.equal(ix.data[1], 1);
  assert.equal(ix.accounts[3].pubkey, INSTRUCTIONS_SYSVAR_ID);
});

test('native ML-DSA account transfer (v2 address) is byte-identical to Rust and to agent D\'s round-2 builder', async () => {
  const { buildNativeTransferTx, nativeSlotScheme } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const tx = buildNativeTransferTx({
    keypair: kp,
    to: bs58encode(new Uint8Array(32).fill(3)),
    lamports: 1000n,
    recentBlockhash: bs58encode(new Uint8Array(32).fill(42)),
  });
  assert.equal(tx.size, 4000);
  assert.equal(sha(tx.wire), 'f6adafddb6ad2ebe50cf0ef8dc4649ca097a67fc408b7f63c919906eb258340b');
  const slot = tx.wire.subarray(tx.wire.length - 64);
  assert.equal(nativeSlotScheme(slot), 1);
  assert.equal(new TextDecoder().decode(slot.subarray(57)), 'x1mldsa');
  assert.equal(nativeSlotScheme(new Uint8Array(64)), null);
});

test('vault prepare helpers', async () => {
  const { vaultPrepareInstruction, nextPrepareMask } = await import('../src/index.js');
  assert.deepEqual([...vaultPrepareInstruction(BLOCKHASH, 0x03).data], [5, 3]);
  assert.equal(nextPrepareMask(0x01), 0x03);
  assert.equal(nextPrepareMask(0x07), 0x0c);
  assert.equal(nextPrepareMask(0x1f), null);
});

// ---------------------------------------------------------- round-2 fixes

test('native address v2 is off-curve for 1000 random keys and matches the spec', async () => {
  const { nativeAddressWithBump, isOnCurve } = await import('../src/index.js');
  const enc = new TextEncoder();
  let below255 = 0;
  for (let i = 0; i < 1000; i++) {
    const kp = MlDsaKeypair.generate(44);
    const { address, bump } = nativeAddressWithBump(44, kp.publicKey);
    const raw = bs58decode(address);
    assert.equal(isOnCurve(raw), false);
    const h = createHash('sha256').update(enc.encode('x1-mldsa-account-v2')).update(Uint8Array.of(44)).update(kp.publicKey).update(Uint8Array.of(bump)).digest();
    assert.deepEqual(new Uint8Array(h), raw);
    for (let b = bump + 1; b <= 255; b++) {
      const hb = createHash('sha256').update(enc.encode('x1-mldsa-account-v2')).update(Uint8Array.of(44)).update(kp.publicKey).update(Uint8Array.of(b)).digest();
      assert.equal(isOnCurve(hb), true);
    }
    if (bump < 255) below255++;
  }
  assert.ok(below255 > 300 && below255 < 700, `bump<255 count ${below255}`);
});

test('native address on-curve rejection path and input checks', async () => {
  const { nativeAddressWithBump, isOnCurve } = await import('../src/index.js');
  const pk = new Uint8Array(1312).fill(5);
  assert.throws(() => nativeAddressWithBump(44, pk, () => true), /on the Ed25519 curve/);
  let calls = 0;
  const r = nativeAddressWithBump(44, pk, () => calls++ === 0); // bump 255 "on curve"
  assert.equal(r.bump, 254);
  // isOnCurve agrees with known points: the base point is on the curve; y = 2 is not.
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  assert.equal(isOnCurve(ed25519.Point.BASE.toBytes()), true);
  const y2 = new Uint8Array(32); y2[0] = 2;
  assert.equal(isOnCurve(y2), false);
  assert.throws(() => nativeAddress(44, new Uint8Array(1311)), /1312 bytes/);
  assert.throws(() => nativeAddress(45, pk), /unknown ML-DSA parameter set/);
  assert.throws(() => new MlDsaKeypair(65, new Uint8Array(32)).nativeAddress(), /ML-DSA-44 and ML-DSA-87 keys only/);
  assert.throws(() => nativeAddress(87, pk), /2592 bytes/);
  assert.throws(() => nativeAddress(44, new Uint8Array(2592)), /1312 bytes/);
});

test('u32le / u64le reject negative, fractional and out-of-range values', async () => {
  const { u32le, u64le } = await import('../src/index.js');
  assert.deepEqual(u32le(0xffff_ffff), new Uint8Array([255, 255, 255, 255]));
  for (const v of [-1, 1.9, 2 ** 32, NaN, Infinity, '1', 1n]) assert.throws(() => u32le(v), RangeError, String(v));
  assert.deepEqual(u64le(0xffff_ffff_ffff_ffffn), new Uint8Array(8).fill(255));
  assert.deepEqual(u64le(Number.MAX_SAFE_INTEGER), u64le(2n ** 53n - 1n));
  for (const v of [-1, -1n, 1n << 64n, 1.5, 2 ** 53, NaN, '5']) assert.throws(() => u64le(v), RangeError, String(v));
  // Builders surface the error instead of signing a wrapped amount.
  const { buildNativeTransferTx } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, Uint8Array.from({ length: 32 }, (_, i) => i));
  const to = bs58encode(new Uint8Array(32).fill(3));
  const recentBlockhash = bs58encode(new Uint8Array(32).fill(42));
  assert.throws(() => buildNativeTransferTx({ keypair: kp, to, lamports: -1n, recentBlockhash }), RangeError);
  assert.throws(() => buildNativeTransferTx({ keypair: kp, to, lamports: 1n << 64n, recentBlockhash }), RangeError);
});

test('vaultCreateInstruction takes the parameter set from the keypair and refuses non-44', async () => {
  const { vaultCreateInstruction } = await import('../src/index.js');
  const payer = bs58encode(new Uint8Array(32).fill(1));
  const k44 = new MlDsaKeypair(44, new Uint8Array(32).fill(7));
  const ix = vaultCreateInstruction(payer, k44);
  assert.equal(ix.data[1], 44);
  assert.equal(ix.accounts[1].pubkey, vaultPda(44, k44.publicKey).address);
  const k65 = new MlDsaKeypair(65, new Uint8Array(32).fill(7));
  assert.throws(() => vaultCreateInstruction(payer, k65), /ML-DSA-44 keys only/);
  assert.throws(() => vaultCreateInstruction(payer, k65, 44), /does not match/);
  assert.throws(() => vaultCreateInstruction(payer, k65.publicKey), /ML-DSA-44 keys only/);
  assert.throws(() => vaultCreateInstruction(payer, k44.publicKey, 65), /ML-DSA-44 keys only/);
});

test('native address v2 matches the shared vectors (agent D)', async () => {
  const { readFile } = await import('node:fs/promises');
  const { nativeAddressWithBump } = await import('../src/index.js');
  const url = new URL('../../mldsa-cli/testdata/native-address-v2-vectors.json', import.meta.url);
  const doc = JSON.parse(await readFile(url, 'utf8'));
  assert.equal(doc.domain, 'x1-mldsa-account-v2');
  assert.ok(doc.vectors.length >= 8);
  assert.ok(doc.vectors.some((v) => v.bump < 255));
  for (const v of doc.vectors) {
    const kp = new MlDsaKeypair(44, fromHex(v.seed_hex));
    assert.equal(createHash('sha256').update(kp.publicKey).digest('hex'), v.pk_sha256);
    assert.deepEqual(nativeAddressWithBump(44, kp.publicKey), { address: v.address, bump: v.bump });
  }
});

// ---------------------------------------------------------- round-3 fixes

test('N-2: vault derivations are ML-DSA-44 only; native ones 44 or 87', async () => {
  const { buildVaultActionTx, vaultSeedHash, nativeAddressGrindUnchecked } = await import('../src/index.js');
  const k65 = new MlDsaKeypair(65, new Uint8Array(32).fill(7));
  const k44 = new MlDsaKeypair(44, new Uint8Array(32).fill(7));
  assert.throws(() => k65.vaultAddress(), /ML-DSA-44 keys only/);
  assert.throws(() => vaultPda(65, k65.publicKey), /ML-DSA-44 keys only/);
  assert.throws(() => vaultPda(44, k65.publicKey), /1312 bytes/);
  assert.throws(() => nativeAddress(65, k65.publicKey), /ML-DSA-44 and ML-DSA-87 keys only/);
  assert.equal(typeof nativeAddress(87, new MlDsaKeypair(87, new Uint8Array(32)).publicKey), 'string');
  // vaultSeedHash itself is generic but validated.
  assert.equal(vaultSeedHash(65, k65.publicKey).length, 32);
  assert.throws(() => vaultSeedHash(300, k44.publicKey), /unknown ML-DSA parameter set/);
  assert.throws(() => vaultSeedHash(44, k65.publicKey), /1312 bytes/);
  // Raw helper for vectors keeps working for any input.
  assert.equal(typeof nativeAddressGrindUnchecked(65, k65.publicKey).address, 'string');
  const payer = new Uint8Array(32).fill(1);
  const args = { payer, currentSlot: 900n, validUntilSlot: 1000n, cluster: 'x1-localnet', vaultData: vaultAccountData({ pk: k44.publicKey, cid: (await import('../src/index.js')).clusterId('x1-localnet') }),
    vault: k44.vaultAddress().address, nonce: 0n, recentBlockhash: BLOCKHASH,
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  assert.throws(() => buildVaultActionTx({ ...args, keypair: k65 }), /ML-DSA-44 keys only/);
  assert.ok(buildVaultActionTx({ ...args, keypair: k44 }).size > 0);
  assert.throws(() => vaultSignedMessage(CID, args.vault, 0n, 1n, { type: 'RotateKey', newParameterSet: 65, newMldsaPubkey: k65.publicKey }), /ML-DSA-44 keys only/);
  assert.throws(() => vaultSignedMessage(CID, args.vault, 0n, 1n, { type: 'RotateKey', newParameterSet: 44, newMldsaPubkey: k65.publicKey }), /1312 bytes/);
});

test('N-3: single-byte fields are range-checked', async () => {
  const { u8, vaultPrepareInstruction, compileV1Message } = await import('../src/index.js');
  assert.deepEqual(u8(255), Uint8Array.of(255));
  for (const v of [-1, 256, 1.5, NaN, undefined, '1']) assert.throws(() => u8(v), RangeError);
  const vault = bs58encode(new Uint8Array(32).fill(9));
  for (const policy of [2, 256, -1, undefined, 1.0001]) {
    assert.throws(() => vaultSignedMessage(CID, vault, 0n, 1n, { type: 'SetPolicy', policy, hybridEd25519: vault }), RangeError);
  }
  assert.throws(() => vaultSignedMessage(CID, vault, 0n, 1n, { type: 'SetPolicy', policy: 1 }), /needs hybridEd25519/);
  assert.throws(() => vaultSignedMessage(CID, vault, 0n, 1n, { type: 'SetPolicy', policy: 1, hybridEd25519: '11111111111111111111111111111111' }), /zero key/);
  assert.ok(vaultSignedMessage(CID, vault, 0n, 1n, { type: 'SetPolicy', policy: 0 }).length > 0);
  for (const m of [0, 0x10, 0x13, 256, -1, 1.5]) assert.throws(() => vaultPrepareInstruction(vault, m), RangeError);
  assert.deepEqual(vaultPrepareInstruction(vault, 0x0c).data, Uint8Array.of(5, 0x0c));
  // > 255 account metas in one instruction cannot be encoded.
  const payer = bs58encode(new Uint8Array(32).fill(1));
  const ix = { programId: vault, accounts: Array(256).fill({ pubkey: payer, isSigner: false, isWritable: false }), data: new Uint8Array(0) };
  assert.throws(() => compileV1Message(payer, [ix], BLOCKHASH, {}), RangeError);
});

test('N-4: seed is non-enumerable and --force tightens the file mode to 0600', async () => {
  const { chmod, writeFile, readFile } = await import('node:fs/promises');
  const kp = MlDsaKeypair.generate(44);
  const hex = toHex(kp.seed);
  assert.equal(Object.keys(kp).includes('seed'), false);
  assert.equal(Object.keys(kp).includes('secretKey'), false);
  assert.equal(JSON.stringify(kp).includes(hex), false);
  assert.equal(JSON.stringify({ ...kp }).includes(hex), false);
  assert.equal(kp.toKeyFile().seed, hex);
  const dir = await mkdtemp(join(tmpdir(), 'x1-mldsa-'));
  const path = join(dir, 'k.json');
  await writeFile(path, 'x'.repeat(5000));
  await chmod(path, 0o644);
  await assert.rejects(writeKeyFile(path, kp));
  await writeKeyFile(path, kp, { force: true });
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.deepEqual((await readKeyFile(path)).publicKey, kp.publicKey);
  assert.equal(JSON.parse(await readFile(path, 'utf8')).seed, hex);
});

test('N-5: src/index.js does not use Node Buffer; hex/base64 helpers', async () => {
  const { readFile } = await import('node:fs/promises');
  const { toBase64, fromBase64, compareBytes } = await import('../src/index.js');
  const src = await readFile(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.equal(/\bBuffer\.(from|compare|alloc)/.test(src), false);
  const bytes = Uint8Array.from({ length: 70000 }, (_, i) => (i * 31) & 0xff);
  assert.equal(toBase64(bytes), Buffer.from(bytes).toString('base64'));
  assert.deepEqual(fromBase64(toBase64(bytes)), bytes);
  assert.equal(toHex(bytes.subarray(0, 300)), Buffer.from(bytes.subarray(0, 300)).toString('hex'));
  assert.deepEqual(fromHex('00ff10ab'), Uint8Array.of(0, 255, 16, 171));
  assert.ok(compareBytes(Uint8Array.of(1, 2), Uint8Array.of(1, 3)) < 0);
  assert.ok(compareBytes(Uint8Array.of(2), Uint8Array.of(1, 9)) > 0);
  assert.equal(compareBytes(Uint8Array.of(4, 4), Uint8Array.of(4, 4)), 0);
});

test('N-6: JS CLI rejects a flag without a value (no silent 1-lamport transfer)', async () => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const run = (args) => promisify(execFile)(process.execPath, [new URL('../bin/x1-mldsa.js', import.meta.url).pathname, ...args]).then(
    (r) => ({ code: 0, ...r }), (e) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }));
  const dir = await mkdtemp(join(tmpdir(), 'x1-mldsa-'));
  const key = join(dir, 'k.json');
  await writeKeyFile(key, new MlDsaKeypair(44, SEED));
  const to = bs58encode(new Uint8Array(32).fill(3));
  const bad = await run(['account-transfer', '--key', key, '--to', to, '--lamports', '--dry-run', '--blockhash', BLOCKHASH]);
  assert.notEqual(bad.code, 0);
  assert.match(bad.stderr, /--lamports needs a value/);
  const ok = await run(['account-transfer', '--key', key, '--to', to, '--lamports', '1000', '--dry-run', '--blockhash', BLOCKHASH]);
  assert.equal(ok.code, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).size, 4000);
  // keygen / addresses print null vault and native addresses for 65 keys.
  const k65 = join(dir, 'k65.json');
  const kg = await run(['keygen', '--out', k65, '--param', '65']);
  assert.equal(kg.code, 0, kg.stderr);
  assert.deepEqual([JSON.parse(kg.stdout).vault, JSON.parse(kg.stdout).native], [null, null]);
  const ad = JSON.parse((await run(['addresses', '--key', k65])).stdout);
  assert.deepEqual([ad.vault, ad.native], [null, null]);
  // ML-DSA-87: native address, no vault; the transfer is 7487 bytes and flags enable_tx_v1_8k.
  const k87 = join(dir, 'k87.json');
  const kg87 = JSON.parse((await run(['keygen', '--out', k87, '--param', '87'])).stdout);
  assert.equal(kg87.vault, null);
  assert.equal(kg87.native, (await readKeyFile(k87)).nativeAddress());
  const ad87 = JSON.parse((await run(['addresses', '--key', k87])).stdout);
  assert.deepEqual([ad87.vault, ad87.native], [null, kg87.native]);
  const t87 = await run(['account-transfer', '--key', k87, '--to', to, '--lamports', '1000', '--dry-run', '--blockhash', BLOCKHASH]);
  assert.equal(t87.code, 0, t87.stderr);
  assert.equal(JSON.parse(t87.stdout).size, 7487);
  assert.match(t87.stderr, /enable_tx_v1_8k/);
  assert.doesNotMatch(ok.stderr, /enable_tx_v1_8k/);
});

function vaultAccountData({ pk, cid, policy = 0, hybrid = new Uint8Array(32), nonce = 0n, len = 23296 }) {
  const d = new Uint8Array(len);
  d.set(concatBytes(Uint8Array.of(3, 44, policy, 255), u64le(nonce), u64le(0), hybrid, pk,
    new Uint8Array(32).fill(6), cid, new Uint8Array(1312), u64le(0), Uint8Array.of(0x1f, 0, 0, 0)));
  return d;
}

test('F-1: vault signing derives the cluster id locally and refuses a mismatch', async () => {
  const { buildVaultActionTx, signingClusterId, clusterId: cidOf } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const vault = kp.vaultAddress().address;
  const local = vaultAccountData({ pk: kp.publicKey, cid: cidOf('x1-localnet') });
  const main = vaultAccountData({ pk: kp.publicKey, cid: cidOf('x1-mainnet') });
  assert.deepEqual(signingClusterId(local, 'x1-localnet'), cidOf('x1-localnet'));
  assert.throws(() => signingClusterId(main, 'x1-testnet'), /refusing to sign.*"x1-mainnet"/);
  assert.throws(() => signingClusterId(vaultAccountData({ pk: kp.publicKey, cid: new Uint8Array(32).fill(7) }), 'x1-localnet'), /<unknown name>/);
  assert.throws(() => signingClusterId(local), TypeError);
  const base = { payer, keypair: kp, vault, currentSlot: 900n, validUntilSlot: 1000n, recentBlockhash: BLOCKHASH,
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  // A hostile RPC serving the mainnet vault to a wallet that means testnet: no signature is produced.
  assert.throws(() => buildVaultActionTx({ ...base, cluster: 'x1-testnet', vaultData: main }), /refusing to sign/);
  assert.throws(() => buildVaultActionTx({ ...base, clusterId: cidOf('x1-mainnet'), vaultData: main }), /not `clusterId`/);
  assert.throws(() => buildVaultActionTx({ ...base, vaultData: local }), /cluster name/);
  const tx = buildVaultActionTx({ ...base, cluster: 'x1-mainnet', vaultData: main });
  assert.ok(tx.size > 0);
  // Wrong ML-DSA key for the vault.
  const other = vaultAccountData({ pk: new MlDsaKeypair(44, new Uint8Array(32).fill(9)).publicKey, cid: cidOf('x1-localnet') });
  assert.throws(() => buildVaultActionTx({ ...base, cluster: 'x1-localnet', vaultData: other }), /current ML-DSA key/);
});

test('F-4: hybrid-policy vault needs its co-signer', async () => {
  const { buildVaultActionTx, clusterId: cidOf } = await import('../src/index.js');
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const kp = new MlDsaKeypair(44, SEED);
  const h = new Uint8Array(32).fill(4);
  const hPub = ed25519.getPublicKey(h);
  const data = vaultAccountData({ pk: kp.publicKey, cid: cidOf('x1-localnet'), policy: 1, hybrid: hPub });
  const base = { payer, keypair: kp, cluster: 'x1-localnet', vaultData: data, vault: kp.vaultAddress().address, currentSlot: 900n, validUntilSlot: 1000n, recentBlockhash: BLOCKHASH,
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  assert.throws(() => buildVaultActionTx(base), /policy is hybrid/);
  assert.throws(() => buildVaultActionTx({ ...base, hybrid: [new Uint8Array(32).fill(5)] }), /not the vault's hybrid co-signer/);
  assert.ok(buildVaultActionTx({ ...base, hybrid: [h] }).size > 0);
  assert.ok(buildVaultActionTx({ ...base, payer: h }).size > 0, 'payer is the co-signer');
});

test('round 5: validity window, expectNonce, policy 0 key, transfer to self (Fable r3 F-1/F-3/F-4)', async () => {
  const { buildVaultActionTx, clusterId: cidOf, validityWindowOk, MAX_VALIDITY_SLOTS, DEFAULT_VALID_FOR_SLOTS } = await import('../src/index.js');
  assert.equal(MAX_VALIDITY_SLOTS, 216000);
  assert.ok(validityWindowOk(100n, 100n) && validityWindowOk(100, 100 + MAX_VALIDITY_SLOTS));
  assert.ok(!validityWindowOk(100, 101 + MAX_VALIDITY_SLOTS) && !validityWindowOk(100n, 99n));
  assert.ok(!validityWindowOk(0n, 2n ** 64n - 1n));
  // The documented expression works with a BigInt slot (F-4).
  const slot = 1000n;
  assert.equal(slot + BigInt(DEFAULT_VALID_FOR_SLOTS), 1150n);
  const kp = new MlDsaKeypair(44, SEED);
  const vault = kp.vaultAddress().address;
  const base = { payer, keypair: kp, cluster: 'x1-localnet', vault, recentBlockhash: BLOCKHASH,
    vaultData: vaultAccountData({ pk: kp.publicKey, cid: cidOf('x1-localnet'), nonce: 3n }),
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  assert.ok(buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: slot + 150n }).size > 0);
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: slot + 216001n }), /not within/);
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: slot - 1n }), /not within/);
  // Hostile RPC reporting 2^63 as the slot: an independent bound refuses.
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: 2n ** 63n, validUntilSlot: 2n ** 63n + 150n, maxValidUntilSlot: 5_000_000n }), /exceeds maxValidUntilSlot/);
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: 1150n, expectNonce: 9n }), /nonce 3/);
  assert.ok(buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: 1150n, expectNonce: 3 }).size > 0);
  // F-3
  assert.throws(() => vaultSignedMessage(CID, vault, 0n, 1n, { type: 'SetPolicy', policy: 0, hybridEd25519: bs58encode(new Uint8Array(32).fill(2)) }), /zero hybridEd25519/);
  assert.throws(() => vaultSignedMessage(CID, vault, 0n, 1n, { type: 'Transfer', destination: vault, lamports: 1n }), /vault itself/);
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: slot, validUntilSlot: 1150n, action: { type: 'Transfer', destination: vault, lamports: 1n } }), /vault itself/);
});

test('round 6: the JS validity-window check is on by default (Fable r4 F-3)', async () => {
  const { buildVaultActionTx, clusterId: cidOf } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const base = { payer, keypair: kp, cluster: 'x1-localnet', vault: kp.vaultAddress().address, recentBlockhash: BLOCKHASH,
    vaultData: vaultAccountData({ pk: kp.publicKey, cid: cidOf('x1-localnet') }),
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  assert.throws(() => buildVaultActionTx({ ...base, validUntilSlot: 1n }), /needs currentSlot/);
  assert.throws(() => buildVaultActionTx({ ...base, currentSlot: 1000n, validUntilSlot: 1n }), /not within/);
  // Explicit opt-out (e.g. to exercise the program's Expired path in a test).
  assert.ok(buildVaultActionTx({ ...base, uncheckedValidity: true, validUntilSlot: 1n }).size > 0);
  assert.ok(buildVaultActionTx({ ...base, currentSlot: 1000n, validUntilSlot: 1150n }).size > 0);
});

test('round 8: feature ids follow #66 (ff44cde) key rotation', async () => {
  const sdk = await import('../src/index.js');
  assert.equal(sdk.ENABLE_MLDSA_FEE_MODEL_FEATURE, 'AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q');
  assert.equal(sdk.ENABLE_MLDSA_ACCOUNTS_FEATURE, 'A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo');
  for (const old of ['6tdHgfQSqJRzetPr9VscMEWq5Ca7JV7Phfjr8QJJeNg1', '87ggcN6zBF9U9kBedtn31dkn5sdpn77fQHGbUTE8k4K4']) {
    assert.ok(!Object.values(sdk).includes(old), `stale feature id ${old}`);
  }
});

// ------------------------------------------------------- native ML-DSA-87

const nativeTransferIx = (from, to, lamports) => ({
  programId: '11111111111111111111111111111111',
  accounts: [{ pubkey: from, isSigner: true, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }],
  data: concatBytes(Uint8Array.of(2, 0, 0, 0), u64le(lamports)),
});

test('native ML-DSA-87 address vectors (vectors_87) match the Rust CLI; per-level addresses differ', async () => {
  const { readFile } = await import('node:fs/promises');
  const { nativeAddressWithBump } = await import('../src/index.js');
  const url = new URL('../../mldsa-cli/testdata/native-address-v2-vectors.json', import.meta.url);
  const doc = JSON.parse(await readFile(url, 'utf8'));
  assert.equal(doc.parameter_set_87, 87);
  assert.equal(doc.vectors_87.length, doc.vectors.length);
  assert.ok(doc.vectors_87.some((v) => v.bump < 255));
  doc.vectors_87.forEach((v, i) => {
    assert.equal(v.seed_hex, doc.vectors[i].seed_hex);
    const kp = new MlDsaKeypair(87, fromHex(v.seed_hex));
    assert.equal(kp.publicKey.length, 2592);
    assert.equal(sha(kp.publicKey), v.pk_sha256);
    assert.deepEqual(nativeAddressWithBump(87, kp.publicKey), { address: v.address, bump: v.bump });
    assert.equal(kp.nativeAddress(), v.address);
    assert.notEqual(v.address, doc.vectors[i].address);
    assert.notEqual(new MlDsaKeypair(44, fromHex(v.seed_hex)).nativeAddress(), v.address);
  });
});

test('native scheme tags, auth data and slot (ML-DSA-87 = tag 3, 65 reserved)', async () => {
  const sdk = await import('../src/index.js');
  assert.equal(sdk.nativeSchemeTag(44), 1);
  assert.equal(sdk.nativeSchemeTag(87), 3);
  assert.throws(() => sdk.nativeSchemeTag(65), /ML-DSA-44 and ML-DSA-87 keys only.*scheme tag 2 is reserved/);
  assert.throws(() => sdk.nativeSchemeTag(45), /unknown ML-DSA parameter set/);
  assert.equal(sdk.nativeSchemeParameterSet(3), 87);
  assert.equal(sdk.nativeSchemeParameterSet(2), null);
  assert.deepEqual([1, 2, 3, 4].map(sdk.nativeAuthEntrySize), [3734, null, 7221, null]);
  const k87 = new MlDsaKeypair(87, SEED);
  const d = sdk.nativeAuthData(87, k87.publicKey);
  assert.equal(d.length, 7223);
  assert.deepEqual([...d.subarray(0, 4)], [1, 1, 0, 3]);
  assert.equal(sdk.nativeAuthData(44, new MlDsaKeypair(44, SEED).publicKey).length, 3736);
  assert.throws(() => sdk.nativeAuthData(87, new Uint8Array(1312)), /2592 bytes/);
  const sig = new Uint8Array(4627).fill(7);
  const slot = sdk.nativeSignatureSlot(sig, 3);
  assert.equal(slot[56], 3);
  assert.equal(sdk.nativeSlotScheme(slot), 3);
  assert.deepEqual(slot.subarray(0, 56), sdk.nativeSignatureSlot(sig).subarray(0, 56));
  assert.equal(sdk.nativeSignatureSlot(sig)[56], 1);
  assert.equal(sdk.ENABLE_MLDSA_87_FEATURE, 'CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q');
  assert.equal(sdk.ENABLE_TX_V1_8K_FEATURE, 'CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg');
  assert.deepEqual([sdk.MAX_V1_TX_SIZE, sdk.MAX_V1_TX_SIZE_8K], [4096, 8192]);
});

test('native ML-DSA-44 and -87 transfer + hybrid: sizes, zeroed payload, local verification', async () => {
  const sdk = await import('../src/index.js');
  const to = bs58encode(new Uint8Array(32).fill(3));
  const recentBlockhash = bs58encode(new Uint8Array(32).fill(42));
  const sizes = {};
  for (const [p, transferSize, hybridSize] of [[44, 4000, 4114], [87, 7487, 7601]]) {
    const kp = new MlDsaKeypair(p, SEED);
    const tx = sdk.buildNativeTransferTx({ keypair: kp, to, lamports: 1000n, recentBlockhash });
    assert.equal(tx.size, transferSize);
    assert.equal(sdk.needsTxV1_8k(tx.size), p === 87);
    assert.deepEqual(sdk.verifyNativeTx(tx.wire), { parameterSet: p, signerIndex: 0 });
    const parsed = sdk.parseV1Transaction(tx.wire);
    assert.equal(sdk.nativeSlotScheme(parsed.signatures[0]), p === 44 ? 1 : 3);
    const auth = parsed.instructions.find((ix) => parsed.accountKeys[ix.programIdIndex] === sdk.NATIVE_AUTH_PROGRAM_ID);
    assert.equal(auth.data.length, p === 44 ? 3736 : 7223);
    assert.equal(auth.data[3], p === 44 ? 1 : 3);
    // Signed bytes = message with the auth signature bytes zeroed (not the final message).
    const pkLen = kp.publicKey.length;
    const sig = auth.data.subarray(4 + pkLen);
    const payload = Uint8Array.from(parsed.messageBytes);
    payload.fill(0, auth.dataOffset + 4 + pkLen, auth.dataOffset + auth.data.length);
    assert.ok(verify(p, kp.publicKey, payload, sdk.NATIVE_SIGNING_CONTEXT, sig));
    assert.ok(!verify(p, kp.publicKey, parsed.messageBytes, sdk.NATIVE_SIGNING_CONTEXT, sig));
    assert.ok(!verify(p, kp.publicKey, payload, new Uint8Array(0), sig));
    // Hybrid: ML-DSA payer + Ed25519 co-signer (both transfer).
    const edPub = bs58encode((await import('@noble/curves/ed25519.js')).ed25519.getPublicKey(edSigner));
    const instructions = [nativeTransferIx(kp.nativeAddress(), to, 5n), nativeTransferIx(edPub, to, 5n)];
    const h = sdk.buildNativeTx({ keypair: kp, instructions, recentBlockhash, ed25519Signers: [edSigner] });
    assert.equal(h.size, hybridSize);
    assert.deepEqual(sdk.verifyNativeTx(h.wire), { parameterSet: p, signerIndex: 0 });
    assert.throws(() => sdk.buildNativeTx({ keypair: kp, instructions, recentBlockhash }), /missing Ed25519 signer/);
    const badEd = Uint8Array.from(h.wire);
    badEd[badEd.length - 1] ^= 1;
    assert.throws(() => sdk.verifyNativeTx(badEd), /Ed25519 signature 1 invalid/);
    if (p === 87) {
      // Byte-identical to the Rust CLI (NATIVE_TRANSFER_87_WIRE_SHA256 / NATIVE_HYBRID_87_WIRE_SHA256).
      assert.equal(sha(tx.wire), '78419cc7dc813ddd0b6e291d21daff248f147b70d7754c1904a858130d5112de');
      assert.equal(sha(h.wire), '393dba94795b53f7ea6e69cab1b82688d6fb65ed5d640b23fcc566715a9a6555');
    }
    sizes[p] = { transfer: tx.size, hybrid: h.size };
  }
  // ML-DSA-44 bytes are unchanged (same vector as Rust NATIVE_TRANSFER_WIRE_SHA256).
  const tx44 = sdk.buildNativeTransferTx({ keypair: new MlDsaKeypair(44, SEED), to, lamports: 1000n, recentBlockhash });
  assert.equal(sha(tx44.wire), 'f6adafddb6ad2ebe50cf0ef8dc4649ca097a67fc408b7f63c919906eb258340b');
  assert.deepEqual(sizes, { 44: { transfer: 4000, hybrid: 4114 }, 87: { transfer: 7487, hybrid: 7601 } });
  // ML-DSA-65 is refused.
  assert.throws(() => sdk.buildNativeTransferTx({ keypair: new MlDsaKeypair(65, SEED), to, lamports: 1n, recentBlockhash }), /ML-DSA-44 and ML-DSA-87/);
});

test('native ML-DSA-87: tampered and wrong-level entries fail local verification', async () => {
  const sdk = await import('../src/index.js');
  const to = bs58encode(new Uint8Array(32).fill(3));
  const recentBlockhash = bs58encode(new Uint8Array(32).fill(42));
  const k87 = new MlDsaKeypair(87, new Uint8Array(32).fill(6));
  const k44 = new MlDsaKeypair(44, new Uint8Array(32).fill(6));
  const tx = sdk.buildNativeTransferTx({ keypair: k87, to, lamports: 1000n, recentBlockhash });
  const parsed = sdk.parseV1Transaction(tx.wire);
  const auth = parsed.instructions.find((ix) => parsed.accountKeys[ix.programIdIndex] === sdk.NATIVE_AUTH_PROGRAM_ID);
  const at = auth.dataOffset;
  const sigAt = at + 4 + 2592;
  const slotAt = parsed.messageBytes.length;
  // Edit the auth data, recompute the slot with `slotScheme` (so only the targeted check fails).
  const edit = (f, slotScheme = 3) => {
    const w = Uint8Array.from(tx.wire);
    f(w);
    w.set(sdk.nativeSignatureSlot(w.subarray(sigAt, slotAt), slotScheme), slotAt);
    return () => sdk.verifyNativeTx(w);
  };
  assert.doesNotThrow(edit(() => {}));
  // Flipped signature bit (slot kept consistent).
  assert.throws(edit((w) => { w[sigAt + 10] ^= 1; }), /does not verify/);
  // Flipped message byte (lamports).
  assert.throws(edit((w) => { w[parsed.instructions[0].dataOffset + 4] ^= 1; }), /does not verify/);
  // Scheme 1 on an -87-sized entry, reserved 2, unknown 4.
  assert.throws(edit((w) => { w[at + 3] = 1; }, 1), /bad auth data length 7223 for scheme 1/);
  assert.throws(edit((w) => { w[at + 3] = 2; }, 2), /reserved/);
  assert.throws(edit((w) => { w[at + 3] = 4; }, 4), /bad scheme 4/);
  // Slot tag disagreeing with the entry.
  assert.throws(edit(() => {}, 1), /slot mismatch/);
  // An ML-DSA-44 signature over the same zeroed payload in the -87 entry.
  const payload = Uint8Array.from(parsed.messageBytes);
  payload.fill(0, sigAt, slotAt);
  const sig44 = k44.sign(payload, sdk.NATIVE_SIGNING_CONTEXT);
  assert.equal(sig44.length, 2420);
  assert.throws(edit((w) => { w.fill(0, sigAt, slotAt); w.set(sig44, sigAt); }), /does not verify/);
  // An -44 key in the -87 entry: address mismatch.
  assert.throws(edit((w) => { w.set(k44.publicKey, at + 4); }), /address mismatch/);
});

test('v1 size boundary: 8192 bytes accepted, 8193 rejected (native -87 and plain v1)', async () => {
  const sdk = await import('../src/index.js');
  const to = bs58encode(new Uint8Array(32).fill(3));
  const recentBlockhash = bs58encode(new Uint8Array(32).fill(42));
  const k87 = new MlDsaKeypair(87, SEED);
  const memo = (n) => ({ programId: bs58encode(new Uint8Array(32).fill(9)), accounts: [], data: new Uint8Array(n).fill(7) });
  const native = (n) => sdk.buildNativeTx({ keypair: k87, instructions: [nativeTransferIx(k87.nativeAddress(), to, 1n), memo(n)], recentBlockhash });
  const base = native(0).size;
  assert.equal(native(8192 - base).size, 8192);
  sdk.verifyNativeTx(native(8192 - base).wire);
  assert.throws(() => native(8193 - base), /8193 bytes, over the 8192-byte v1 limit \(enable_tx_v1_8k\) by 1$/);
  // Plain Ed25519-signed v1 tx.
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const plain = (n) => {
    const msg = sdk.compileV1Message(ed25519.getPublicKey(payer), [memo(n)], BLOCKHASH, sdk.DEFAULT_V1_CONFIG);
    return sdk.signV1Transaction(msg, [payer]);
  };
  const pbase = plain(0).size;
  assert.equal(sdk.checkSize(plain(8192 - pbase)).size, 8192);
  assert.throws(() => sdk.checkSize(plain(8193 - pbase)), /by 1$/);
  assert.equal(sdk.checkSize(plain(4097 - pbase)).size, 4097);
  assert.ok(sdk.needsTxV1_8k(4097) && !sdk.needsTxV1_8k(4096));
});

test('Rpc.feeForMessage sends the v1 message bytes (no signatures) to getFeeForMessage', async () => {
  const sdk = await import('../src/index.js');
  const tx = sdk.buildNativeTransferTx({ keypair: new MlDsaKeypair(87, SEED), to: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n, recentBlockhash: BLOCKHASH });
  const rpc = new sdk.Rpc('http://127.0.0.1:9');
  const calls = [];
  rpc.call = async (method, params) => { calls.push([method, params]); return { context: { slot: 1 }, value: 12345 }; };
  assert.equal(await rpc.feeForMessage(tx), 12345n);
  assert.equal(calls[0][0], 'getFeeForMessage');
  assert.deepEqual(sdk.fromBase64(calls[0][1][0]), tx.wire.subarray(0, tx.wire.length - 64));
  rpc.call = async () => ({ context: { slot: 1 }, value: null });
  assert.equal(await rpc.feeForMessage(tx.wire), null);
});
