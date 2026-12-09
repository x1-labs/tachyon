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
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  MlDsaKeypair,
  verify,
  nativeAddress,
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
  assert.equal(nativeAddress(44, kp.publicKey), '5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L');
  assert.equal(kp.nativeAddress(), '5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L');
});

test('sign / verify with context', () => {
  for (const p of [44, 65, 87]) {
    const kp = new MlDsaKeypair(p, SEED);
    const m = new Uint8Array([1, 2, 3]);
    const ctx = new Uint8Array([9]);
    const sig = kp.sign(m, ctx);
    assert.ok(verify(p, kp.publicKey, m, ctx, sig));
    assert.ok(!verify(p, kp.publicKey, m, new Uint8Array(0), sig));
  }
});

test('ML-DSA-87 is the default parameter set; 44 stays available explicitly', async () => {
  const { DEFAULT_PARAMETER_SET } = await import('../src/index.js');
  assert.equal(DEFAULT_PARAMETER_SET, 87);
  const kp = MlDsaKeypair.generate();
  assert.equal(kp.parameterSet, 87);
  assert.equal(kp.publicKey.length, 2592);
  assert.equal(kp.sign(new Uint8Array([1])).length, 4627);
  const k44 = MlDsaKeypair.generate(44);
  assert.equal(k44.parameterSet, 44);
  assert.equal(k44.publicKey.length, 1312);
});

test('signing is always deterministic; an options argument (e.g. { hedged }) is rejected', () => {
  for (const p of [44, 87]) {
    const kp = new MlDsaKeypair(p, SEED);
    const m = new Uint8Array([1, 2, 3]);
    const ctx = new Uint8Array([9]);
    const a = kp.sign(m, ctx);
    const b = kp.sign(m, ctx);
    assert.deepEqual(a, b);
    // A fresh key object from the same seed signs the same bytes too.
    assert.deepEqual(new MlDsaKeypair(p, SEED).sign(m, ctx), a);
    assert.throws(() => kp.sign(m, ctx, { hedged: true }), /always deterministic/);
    assert.throws(() => kp.sign(m, ctx, { hedged: false }), /always deterministic/);
    assert.throws(() => kp.sign(m, ctx, {}), /always deterministic/);
    assert.deepEqual(kp.sign(m, ctx), a);
  }
});

test('reserved signing context x1-mldsa-account-v1 is refused by the public signing APIs', async () => {
  const sdk = await import('../src/index.js');
  assert.deepEqual([...sdk.RESERVED_SIGNING_CONTEXTS], ['x1-mldsa-account-v1']);
  assert.ok(Object.isFrozen(sdk.RESERVED_SIGNING_CONTEXTS));
  assert.ok(sdk.isReservedSigningContext(sdk.NATIVE_SIGNING_CONTEXT));
  assert.ok(sdk.isReservedSigningContext('x1-mldsa-account-v1'));
  assert.ok(sdk.isReservedSigningContext(new TextEncoder().encode('x1-mldsa-account-v1')));
  assert.ok(!sdk.isReservedSigningContext('x1-mldsa-account-v2'));
  assert.ok(!sdk.isReservedSigningContext('x1-mldsa-account-v1\0'));
  assert.ok(!sdk.isReservedSigningContext(new Uint8Array(0)));
  assert.ok(!sdk.isReservedSigningContext(undefined));
  const ctx = new TextEncoder().encode('x1-mldsa-account-v1');
  const m = new Uint8Array([1, 2, 3]);
  for (const p of [44, 87]) {
    const kp = new MlDsaKeypair(p, SEED);
    assert.throws(() => kp.sign(m, sdk.NATIVE_SIGNING_CONTEXT), /reserved/);
    assert.throws(() => kp.sign(m, ctx), /reserved/);
    assert.throws(() => sdk.signedMldsaInstruction(kp, m, ctx), /reserved/);
    assert.throws(() => buildVerifyTx({ payer, keypair: kp, message: m, context: ctx, recentBlockhash: BLOCKHASH }), /reserved/);
    assert.throws(() => buildHybridTx({ payer, keypair: kp, ed25519Signer: edSigner, message: m, context: ctx, recentBlockhash: BLOCKHASH }), /reserved/);
    // Other contexts still work.
    assert.equal(sdk.signedMldsaInstruction(kp, m, new Uint8Array([9])).programId, sdk.MLDSA_PROGRAM_ID);
    // The native-transaction builder still signs with the reserved context, deterministically.
    const args = { keypair: kp, to: bs58encode(new Uint8Array(32).fill(3)), lamports: 1000n, recentBlockhash: bs58encode(new Uint8Array(32).fill(42)) };
    const tx = sdk.buildNativeTransferTx(args);
    assert.deepEqual(sdk.verifyNativeTx(tx.wire), { parameterSet: p, signerIndex: 0 });
    assert.deepEqual(sdk.buildNativeTransferTx(args).wire, tx.wire);
  }
});

test('key file roundtrip (mode 0600, no overwrite)', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mldsa-'));
  const path = join(dir, 'k.json');
  const kp = MlDsaKeypair.generate();
  await writeKeyFile(path, kp);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  await assert.rejects(writeKeyFile(path, kp));
  const back = await readKeyFile(path);
  assert.deepEqual(back.publicKey, kp.publicKey);
  assert.equal(back.parameterSet, 87);
  const bad = { ...kp.toKeyFile(), public_key: '00'.repeat(2592) };
  assert.throws(() => MlDsaKeypair.fromJSON(bad));
});

test('base58 roundtrip', () => {
  for (const s of ['11111111111111111111111111111111', BLOCKHASH, 'MLDSASigVerify11111111111111111111111111111']) {
    assert.equal(bs58encode(bs58decode(s)), s);
  }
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

test('native ML-DSA account transfer (v2 address) is byte-identical to Rust', async () => {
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

// ---------------------------------------------------------- native addresses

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

test('native address v2 matches the shared vectors', async () => {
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

// ---------------------------------------------------------- input checks, key files, CLI

test('single-byte fields are range-checked', async () => {
  const { u8, compileV1Message } = await import('../src/index.js');
  assert.deepEqual(u8(255), Uint8Array.of(255));
  for (const v of [-1, 256, 1.5, NaN, undefined, '1']) assert.throws(() => u8(v), RangeError);
  const program = bs58encode(new Uint8Array(32).fill(9));
  // > 255 account metas in one instruction cannot be encoded.
  const payer = bs58encode(new Uint8Array(32).fill(1));
  const ix = { programId: program, accounts: Array(256).fill({ pubkey: payer, isSigner: false, isWritable: false }), data: new Uint8Array(0) };
  assert.throws(() => compileV1Message(payer, [ix], BLOCKHASH, {}), RangeError);
});

test('seed is non-enumerable and --force tightens the file mode to 0600', async () => {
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

test('src/index.js does not use Node Buffer; hex/base64 helpers', async () => {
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

test('JS CLI rejects a flag without a value (no silent 1-lamport transfer)', async () => {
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
  // keygen / addresses print a null native address for 65 keys.
  const k65 = join(dir, 'k65.json');
  const kg = await run(['keygen', '--out', k65, '--param', '65']);
  assert.equal(kg.code, 0, kg.stderr);
  assert.deepEqual(JSON.parse(kg.stdout), { out: k65, parameterSet: 65, native: null });
  const ad = JSON.parse((await run(['addresses', '--key', k65])).stdout);
  assert.deepEqual(ad, { parameterSet: 65, native: null });
  // keygen defaults to ML-DSA-87; the transfer is 7487 bytes and flags enable_tx_v1_8k.
  const k87 = join(dir, 'k87.json');
  const kg87 = JSON.parse((await run(['keygen', '--out', k87])).stdout);
  assert.equal(kg87.parameterSet, 87);
  assert.equal((await readKeyFile(k87)).parameterSet, 87);
  assert.equal(kg87.native, (await readKeyFile(k87)).nativeAddress());
  const ad87 = JSON.parse((await run(['addresses', '--key', k87])).stdout);
  assert.deepEqual(ad87, { parameterSet: 87, native: kg87.native });
  const k44 = join(dir, 'k44.json');
  const kg44 = JSON.parse((await run(['keygen', '--out', k44, '--param', '44'])).stdout);
  assert.equal(kg44.parameterSet, 44);
  assert.equal(kg44.native, (await readKeyFile(k44)).nativeAddress());
  const t87 = await run(['account-transfer', '--key', k87, '--to', to, '--lamports', '1000', '--dry-run', '--blockhash', BLOCKHASH]);
  assert.equal(t87.code, 0, t87.stderr);
  assert.equal(JSON.parse(t87.stdout).size, 7487);
  assert.match(t87.stderr, /enable_tx_v1_8k/);
  assert.doesNotMatch(ok.stderr, /enable_tx_v1_8k/);
});

test('feature ids are the current (rotated) keys', async () => {
  const sdk = await import('../src/index.js');
  assert.equal(sdk.ENABLE_MLDSA_FEE_MODEL_FEATURE, 'DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8');
  assert.equal(sdk.ENABLE_MLDSA_ACCOUNTS_FEATURE, 'J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh');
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
  assert.deepEqual(slot.subarray(0, 56), sdk.nativeSignatureSlot(sig, 1).subarray(0, 56));
  assert.equal(sdk.nativeSignatureSlot(sig, 1)[56], 1);
  // Without an explicit scheme the tag follows the signature length.
  assert.equal(sdk.nativeSignatureSlot(sig)[56], 3);
  assert.equal(sdk.nativeSignatureSlot(new Uint8Array(2420))[56], 1);
  assert.throws(() => sdk.nativeSignatureSlot(new Uint8Array(3309)), /pass it explicitly/);
  assert.equal(sdk.ENABLE_MLDSA_87_FEATURE, 'GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB');
  assert.equal(sdk.ENABLE_TX_V1_8K_FEATURE, 'AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf');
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
  // (kp.sign refuses the reserved native context, so sign with noble directly.)
  const sig44 = ml_dsa44.sign(payload, k44.secretKey, { context: sdk.NATIVE_SIGNING_CONTEXT, extraEntropy: false });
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
