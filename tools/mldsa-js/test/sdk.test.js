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

test('vault signed message layout', () => {
  const vault = bs58encode(new Uint8Array(32).fill(1));
  const m = vaultSignedMessage(vault, 5n, {
    type: 'Transfer',
    destination: bs58encode(new Uint8Array(32).fill(2)),
    lamports: 0x0102030405060708n,
  });
  assert.equal(m.length, 98);
  assert.equal(new TextDecoder().decode(m.slice(0, 17)), 'x1-mldsa-vault-v1');
  assert.deepEqual(m.slice(49, 57), u64le(5));
  assert.equal(m[57], 1);
  assert.deepEqual([...m.slice(90, 98)], [8, 7, 6, 5, 4, 3, 2, 1]);
  const r = vaultSignedMessage(vault, 1, { type: 'RotateKey', newParameterSet: 44, newMldsaPubkey: new Uint8Array(1312) });
  assert.equal(r.length, 59 + 1312);
  assert.equal(r[57], 3);
  const s = vaultSignedMessage(vault, 0, { type: 'SetPolicy', policy: 1, hybridEd25519: vault });
  assert.equal(s.length, 59 + 32);
});

test('vault / registered key account layouts', () => {
  const pk = new Uint8Array(1312).fill(5);
  const data = concatBytes(new Uint8Array([1, 44, 1, 0]), u64le(3), u64le(2), new Uint8Array(32).fill(8), pk);
  const v = decodeVaultAccount(data);
  assert.equal(v.nonce, 3n);
  assert.equal(v.rotation, 2n);
  assert.equal(v.policy, 1);
  assert.deepEqual(v.mldsaPubkey, pk);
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

test('oversize hybrid is rejected', () => {
  const kp = new MlDsaKeypair(44, SEED);
  assert.throws(
    () => buildHybridTx({ payer, keypair: kp, ed25519Signer: edSigner, message: new Uint8Array(64), recentBlockhash: BLOCKHASH }),
    /over the 4096-byte v1 limit/,
  );
});

test('inline vault transfer tx is byte-identical to Rust mldsa-cli', async () => {
  const { buildVaultActionTx, vaultInstruction, INSTRUCTIONS_SYSVAR_ID } = await import('../src/index.js');
  const kp = new MlDsaKeypair(44, SEED);
  const action = { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1000n };
  const tx = buildVaultActionTx({
    payer,
    keypair: kp,
    vault: kp.vaultAddress().address,
    nonce: 7n,
    action,
    recentBlockhash: BLOCKHASH,
  });
  assert.equal(tx.size, 2679);
  assert.equal(sha(tx.wire), 'a09154019ee192b3d0dd68883fa1995c6495860bcf317eaa7e18480320200d91');
  // precompile mode: no signature bytes, instructions sysvar appended
  const ix = vaultInstruction({ feePayer: BLOCKHASH, vault: BLOCKHASH, action });
  assert.equal(ix.data.length, 10);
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
  assert.throws(() => new MlDsaKeypair(65, new Uint8Array(32)).nativeAddress(), /ML-DSA-44 only/);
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

test('N-2: vault and native derivations are ML-DSA-44 only', async () => {
  const { buildVaultActionTx, vaultSeedHash, nativeAddressGrindUnchecked } = await import('../src/index.js');
  const k65 = new MlDsaKeypair(65, new Uint8Array(32).fill(7));
  const k44 = new MlDsaKeypair(44, new Uint8Array(32).fill(7));
  assert.throws(() => k65.vaultAddress(), /ML-DSA-44 keys only/);
  assert.throws(() => vaultPda(65, k65.publicKey), /ML-DSA-44 keys only/);
  assert.throws(() => vaultPda(44, k65.publicKey), /1312 bytes/);
  assert.throws(() => nativeAddress(65, k65.publicKey), /ML-DSA-44 keys only/);
  assert.throws(() => nativeAddress(87, new MlDsaKeypair(87, new Uint8Array(32)).publicKey), /ML-DSA-44 keys only/);
  // vaultSeedHash itself is generic but validated.
  assert.equal(vaultSeedHash(65, k65.publicKey).length, 32);
  assert.throws(() => vaultSeedHash(300, k44.publicKey), /unknown ML-DSA parameter set/);
  assert.throws(() => vaultSeedHash(44, k65.publicKey), /1312 bytes/);
  // Raw helper for vectors keeps working for any input.
  assert.equal(typeof nativeAddressGrindUnchecked(65, k65.publicKey).address, 'string');
  const payer = new Uint8Array(32).fill(1);
  const args = { payer, vault: k44.vaultAddress().address, nonce: 0n, recentBlockhash: BLOCKHASH,
    action: { type: 'Transfer', destination: bs58encode(new Uint8Array(32).fill(3)), lamports: 1n } };
  assert.throws(() => buildVaultActionTx({ ...args, keypair: k65 }), /ML-DSA-44 keys only/);
  assert.ok(buildVaultActionTx({ ...args, keypair: k44 }).size > 0);
  assert.throws(() => vaultSignedMessage(args.vault, 0n, { type: 'RotateKey', newParameterSet: 65, newMldsaPubkey: k65.publicKey }), /ML-DSA-44 keys only/);
  assert.throws(() => vaultSignedMessage(args.vault, 0n, { type: 'RotateKey', newParameterSet: 44, newMldsaPubkey: k65.publicKey }), /1312 bytes/);
});

test('N-3: single-byte fields are range-checked', async () => {
  const { u8, vaultPrepareInstruction, compileV1Message } = await import('../src/index.js');
  assert.deepEqual(u8(255), Uint8Array.of(255));
  for (const v of [-1, 256, 1.5, NaN, undefined, '1']) assert.throws(() => u8(v), RangeError);
  const vault = bs58encode(new Uint8Array(32).fill(9));
  for (const policy of [2, 256, -1, undefined, 1.0001]) {
    assert.throws(() => vaultSignedMessage(vault, 0n, { type: 'SetPolicy', policy, hybridEd25519: vault }), RangeError);
  }
  assert.throws(() => vaultSignedMessage(vault, 0n, { type: 'SetPolicy', policy: 1 }), /needs hybridEd25519/);
  assert.throws(() => vaultSignedMessage(vault, 0n, { type: 'SetPolicy', policy: 1, hybridEd25519: '11111111111111111111111111111111' }), /zero key/);
  assert.ok(vaultSignedMessage(vault, 0n, { type: 'SetPolicy', policy: 0 }).length > 0);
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
  // keygen / addresses print null vault and native addresses for non-44 keys.
  const k65 = join(dir, 'k65.json');
  const kg = await run(['keygen', '--out', k65, '--param', '65']);
  assert.equal(kg.code, 0, kg.stderr);
  assert.deepEqual([JSON.parse(kg.stdout).vault, JSON.parse(kg.stdout).native], [null, null]);
  const ad = JSON.parse((await run(['addresses', '--key', k65])).stdout);
  assert.deepEqual([ad.vault, ad.native], [null, null]);
});
