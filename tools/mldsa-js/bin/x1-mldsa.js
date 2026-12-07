#!/usr/bin/env node
// Minimal JS counterpart of `mldsa-cli` (same key file format, same txs).
//   x1-mldsa keygen --out FILE [--param 44|65|87]   (native accounts: 44 or 87; vault: 44)
//   x1-mldsa addresses --key FILE
//   x1-mldsa verify-send --url URL --key FILE --payer FILE [--msg-hex HEX] [--dry-run]
//   x1-mldsa account-transfer --url URL --key FILE --to PUBKEY --lamports N [--dry-run]
//     (an ML-DSA-87 key gives a 7487-byte tx: needs enable_mldsa_87 + enable_tx_v1_8k)
//   x1-mldsa hybrid-send --url URL --key FILE --payer FILE --ed25519 FILE --msg-hex HEX [--dry-run]
import { createHash } from 'node:crypto';
import {
  MlDsaKeypair, readKeyFile, writeKeyFile, readSolanaKeypair, fromHex, bs58decode,
  buildVerifyTx, buildHybridTx, buildNativeTransferTx, Rpc, toBase64, needsTxV1_8k, MAX_V1_TX_SIZE,
} from '../src/index.js';

const NATIVE_PARAMETER_SETS = [44, 87];

const [cmd, ...rest] = process.argv.slice(2);
const args = {};
for (let i = 0; i < rest.length; i++) {
  const k = rest[i].replace(/^--/, '');
  if (rest[i + 1] === undefined || rest[i + 1].startsWith('--')) args[k] = true;
  else args[k] = rest[++i];
}
const need = (k) => {
  if (args[k] === undefined) throw new Error(`missing --${k}`);
  // `--lamports --dry-run` parses as a boolean flag; never coerce it (BigInt(true) is 1n).
  if (typeof args[k] !== 'string') throw new Error(`--${k} needs a value`);
  return args[k];
};

async function send(build) {
  const rpc = new Rpc(args.url ?? 'http://127.0.0.1:18899');
  const recentBlockhash = args.blockhash ?? (await rpc.latestBlockhash());
  const tx = build(recentBlockhash);
  if (needsTxV1_8k(tx.size)) {
    console.error(`note: ${tx.size} bytes is over the ${MAX_V1_TX_SIZE}-byte v1 limit; the cluster needs enable_tx_v1_8k (v1 up to 8192 bytes)`);
  }
  if (args['dry-run']) {
    console.log(JSON.stringify({ signature: tx.signature, size: tx.size, base64: toBase64(tx.wire) }));
    return;
  }
  await rpc.sendWire(tx.wire, { skipPreflight: !!args['skip-preflight'] });
  console.log(JSON.stringify({ ...(await rpc.confirm(tx.signature)), size: tx.size }));
}

try {
  switch (cmd) {
    case 'keygen': {
      const kp = MlDsaKeypair.generate(Number(args.param ?? 44));
      await writeKeyFile(need('out'), kp, { force: !!args.force });
      const is44 = kp.parameterSet === 44;
      const native = NATIVE_PARAMETER_SETS.includes(kp.parameterSet) ? kp.nativeAddress() : null;
      console.log(JSON.stringify({ out: args.out, vault: is44 ? kp.vaultAddress().address : null, native }));
      break;
    }
    case 'addresses': {
      const kp = await readKeyFile(need('key'));
      const v = kp.parameterSet === 44 ? kp.vaultAddress() : null;
      const native = NATIVE_PARAMETER_SETS.includes(kp.parameterSet) ? kp.nativeAddress() : null;
      console.log(JSON.stringify({ parameterSet: kp.parameterSet, vault: v?.address ?? null, bump: v?.bump ?? null, native }));
      break;
    }
    case 'verify-send': {
      const keypair = await readKeyFile(need('key'));
      const payer = await readSolanaKeypair(need('payer'));
      await send((recentBlockhash) => buildVerifyTx({
        payer, keypair, recentBlockhash,
        message: args['msg-hex'] ? fromHex(args['msg-hex'])
          : createHash('sha256').update('x1-mldsa-smoke').update(bs58decode(recentBlockhash)).digest(),
      }));
      break;
    }
    case 'hybrid-send': {
      const keypair = await readKeyFile(need('key'));
      const payer = await readSolanaKeypair(need('payer'));
      const ed25519Signer = await readSolanaKeypair(need('ed25519'));
      const message = fromHex(need('msg-hex'));
      await send((recentBlockhash) => buildHybridTx({ payer, keypair, ed25519Signer, message, recentBlockhash }));
      break;
    }
    case 'account-transfer': {
      const keypair = await readKeyFile(need('key'));
      args.url ??= 'http://127.0.0.1:48899';
      await send((recentBlockhash) => buildNativeTransferTx({
        keypair, to: need('to'), lamports: BigInt(need('lamports')), recentBlockhash,
      }));
      break;
    }
    default:
      console.error('usage: x1-mldsa keygen|addresses|verify-send|hybrid-send|account-transfer ... (see README.md)');
      process.exit(2);
  }
} catch (e) {
  console.error(`error: ${e.message}`);
  process.exit(1);
}
