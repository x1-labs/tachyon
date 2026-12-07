// x1-mldsa-sdk: ML-DSA (FIPS 204) keys, X1 address derivation, vault
// message packing and SIMD-0385 v1 transaction builders.
//
// Layouts follow notes/INTERFACES.md of the X1 ML-DSA effort and are
// byte-for-byte cross-checked against the Rust `mldsa-cli` (see test/).

import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';

// ---------------------------------------------------------------- constants

export const MLDSA_PROGRAM_ID = 'MLDSASigVerify11111111111111111111111111111';
export const ED25519_PROGRAM_ID = 'Ed25519SigVerify111111111111111111111111111';
export const VAULT_PROGRAM_ID = 'BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm';
export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
export const ENABLE_MLDSA_ACCOUNTS_FEATURE = 'A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo';
// Feature ids as declared in feature-set (#66 ff44cde rotated the ML-DSA fee-model and syscall keys;
// the X1 dev team holds the keypairs).
export const ENABLE_MLDSA_FEE_MODEL_FEATURE = 'AEWwXhYanpnSWyaiEREUVg8SwAKU8NKmUrKKg2KfUW8Q';
/** Required for any ML-DSA-87 object (native -87 tx, precompile parameter set 87, syscall level 87). */
export const ENABLE_MLDSA_87_FEATURE = 'CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q';
/** Raises the v1 transaction cap from 4096 to 8192 bytes (every native ML-DSA-87 tx needs it). */
export const ENABLE_TX_V1_8K_FEATURE = 'CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg';

export const VAULT_SEED_PREFIX = utf8('mldsa-vault');
export const NATIVE_ADDRESS_DOMAIN = utf8('x1-mldsa-account-v2');
export const VAULT_MESSAGE_DOMAIN = utf8('x1-mldsa-vault-v3');
export const VAULT_CLUSTER_DOMAIN = utf8('x1-mldsa-vault-cluster');
export const VAULT_ACCOUNT_VERSION = 3;
/** Default signature lifetime in slots (valid_until_slot = current slot + 150, about a minute). */
export const DEFAULT_VALID_FOR_SLOTS = 150;
/**
 * Longest validity window the program accepts (C round 5): validUntilSlot may
 * be at most this many slots after the current slot (else Custom 19
 * ValidityTooLong). Clients apply the same bound before signing.
 */
export const MAX_VALIDITY_SLOTS = 216_000;

/**
 * The program's (and C's client's) rule: currentSlot <= validUntilSlot <=
 * currentSlot + MAX_VALIDITY_SLOTS. Accepts numbers or BigInts. The current
 * slot normally comes from the RPC, so this bounds the window's length, not
 * its start; pass an independent upper bound (maxValidUntilSlot) if you have one.
 */
export function validityWindowOk(currentSlot, validUntilSlot) {
  const s = BigInt(currentSlot);
  const v = BigInt(validUntilSlot);
  return v >= s && v - s <= BigInt(MAX_VALIDITY_SLOTS);
}
/** Slots the new key has to confirm a rotation before anyone may send RevertRotate. */
export const ROTATION_CONFIRM_SLOTS = 216_000;
export const KNOWN_CLUSTERS = Object.freeze(['x1-localnet', 'x1-devnet', 'x1-testnet', 'x1-mainnet']);
export const KEY_FILE_KIND = 'x1-mldsa-key';

export const V1_PREFIX = 0x81;
/** v1 transaction size limit without `enable_tx_v1_8k`. */
export const MAX_V1_TX_SIZE = 4096;
/** v1 transaction size limit with `enable_tx_v1_8k` (the builders' cap). */
export const MAX_V1_TX_SIZE_8K = 8192;
export const CURRENT_INSTRUCTION_INDEX = 0xffff;

/** Parameter sets: name byte -> sizes and noble implementation. */
export const PARAMETER_SETS = Object.freeze({
  44: { publicKeySize: 1312, signatureSize: 2420, impl: ml_dsa44 },
  65: { publicKeySize: 1952, signatureSize: 3309, impl: ml_dsa65 },
  87: { publicKeySize: 2592, signatureSize: 4627, impl: ml_dsa87 },
});

export const VaultActionTag = Object.freeze({
  Transfer: 0x01,
  TransferToken: 0x02,
  RotateKey: 0x03,
  SetPolicy: 0x04,
  Cancel: 0x06,
});

// ------------------------------------------------------------------ helpers

function utf8(s) {
  return new TextEncoder().encode(s);
}

export function concatBytes(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// Pure Uint8Array helpers (no Node `Buffer`, so the SDK runs in browsers).
export function toHex(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error('invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function toBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Lexicographic byte comparison (like Rust's `Ord for [u8]`). */
export function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** One byte; throws RangeError unless `v` is an integer in 0..=255. */
export function u8(v, what = 'u8') {
  if (!Number.isInteger(v) || v < 0 || v > 0xff) throw new RangeError(`${what} out of range (0..=255): ${v}`);
  return Uint8Array.of(v);
}

function u16le(v) {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new Error(`u16 out of range: ${v}`);
  return new Uint8Array([v & 0xff, v >> 8]);
}

/** u32 little-endian; throws unless `v` is an integer in 0..2^32-1. */
export function u32le(v) {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) throw new RangeError(`u32 out of range: ${v}`);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, true);
  return b;
}

/**
 * u64 little-endian. Accepts a bigint, or a safe-integer number (larger
 * numbers have already lost precision); throws unless 0 <= v <= 2^64-1.
 */
export function u64le(v) {
  let bi;
  if (typeof v === 'bigint') bi = v;
  else if (typeof v === 'number' && Number.isSafeInteger(v)) bi = BigInt(v);
  else throw new RangeError(`u64 must be a bigint or a safe integer: ${v}`);
  if (bi < 0n || bi > 0xffff_ffff_ffff_ffffn) throw new RangeError(`u64 out of range: ${bi}`);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, bi, true);
  return b;
}

function paramInfo(parameterSet) {
  const p = PARAMETER_SETS[parameterSet];
  if (!p) throw new Error(`unknown ML-DSA parameter set ${parameterSet} (use 44, 65 or 87)`);
  return p;
}

// ------------------------------------------------------------------- base58

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function bs58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = '';
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = '1' + s;
  }
  return s;
}

export function bs58decode(str) {
  let n = 0n;
  for (const c of str) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error(`invalid base58 character '${c}'`);
    n = n * 58n + BigInt(i);
  }
  const out = [];
  while (n > 0n) {
    out.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const c of str) {
    if (c !== '1') break;
    out.unshift(0);
  }
  return new Uint8Array(out);
}

/** Decode a 32-byte address (base58 string or bytes). */
export function addressBytes(addr) {
  const b = typeof addr === 'string' ? bs58decode(addr) : Uint8Array.from(addr);
  if (b.length !== 32) throw new Error(`address must be 32 bytes, got ${b.length}`);
  return b;
}

// --------------------------------------------------------------------- keys

/**
 * ML-DSA key pair derived from a 32-byte FIPS 204 seed (same as the Rust CLI
 * key file, `{"kind":"x1-mldsa-key","version":1,"parameter_set":44,"seed":hex}`).
 */
export class MlDsaKeypair {
  constructor(parameterSet, seed) {
    const p = paramInfo(parameterSet);
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
    this.parameterSet = parameterSet;
    // Secrets are non-enumerable: console.log / spread / JSON.stringify of a
    // keypair never show them.
    Object.defineProperty(this, 'seed', { value: Uint8Array.from(seed), enumerable: false });
    const { publicKey, secretKey } = p.impl.keygen(this.seed);
    this.publicKey = publicKey;
    Object.defineProperty(this, 'secretKey', { value: secretKey, enumerable: false });
  }

  static generate(parameterSet = 44) {
    return new MlDsaKeypair(parameterSet, crypto.getRandomValues(new Uint8Array(32)));
  }

  static fromJSON(obj) {
    const o = typeof obj === 'string' ? JSON.parse(obj) : obj;
    if (o.kind !== KEY_FILE_KIND) throw new Error(`not an ML-DSA key file (kind != ${KEY_FILE_KIND})`);
    if (o.version !== 1) throw new Error(`unsupported key file version ${o.version}`);
    const kp = new MlDsaKeypair(o.parameter_set, fromHex(o.seed));
    if (o.public_key && o.public_key.toLowerCase() !== toHex(kp.publicKey)) {
      throw new Error('key file public_key does not match its seed');
    }
    return kp;
  }

  /**
   * Key file JSON object. Contains the secret seed: store with mode 0600.
   * (Deliberately not `toJSON`, so `JSON.stringify(keypair)` never includes it.)
   */
  toKeyFile() {
    return {
      kind: KEY_FILE_KIND,
      version: 1,
      parameter_set: this.parameterSet,
      seed: toHex(this.seed),
      public_key: toHex(this.publicKey),
    };
  }

  /**
   * Pure ML-DSA signature with optional context. Deterministic by default
   * (byte-identical to the Rust CLI); pass `{ hedged: true }` for the
   * randomized (hedged) variant, which the precompile also accepts.
   */
  sign(message, context = new Uint8Array(0), { hedged = false } = {}) {
    if (context.length > 255) throw new Error('context longer than 255 bytes');
    const opts = { context };
    if (!hedged) opts.extraEntropy = false;
    return paramInfo(this.parameterSet).impl.sign(message, this.secretKey, opts);
  }

  /** Vault PDA (ML-DSA-44 keys; these helpers do not cover ML-DSA-87 vaults). */
  vaultAddress(programId = VAULT_PROGRAM_ID) {
    return vaultPda(this.parameterSet, this.publicKey, programId);
  }

  /** Native account address. Native accounts support ML-DSA-44 and ML-DSA-87. */
  nativeAddress() {
    return nativeAddress(this.parameterSet, this.publicKey);
  }
}

/** Verify a pure ML-DSA signature. */
export function verify(parameterSet, publicKey, message, context, signature) {
  try {
    return paramInfo(parameterSet).impl.verify(signature, message, publicKey, { context });
  } catch {
    return false;
  }
}

/** Read / write key files (Node only). */
export async function readKeyFile(path) {
  const { readFile } = await import('node:fs/promises');
  return MlDsaKeypair.fromJSON(await readFile(path, 'utf8'));
}

export async function writeKeyFile(path, keypair, { force = false } = {}) {
  const { open } = await import('node:fs/promises');
  // `mode` only applies when the file is created; with `force` an existing
  // file keeps its mode, so tighten it before the secret is written.
  const fh = await open(path, force ? 'w' : 'wx', 0o600);
  try {
    await fh.chmod(0o600);
    await fh.writeFile(JSON.stringify(keypair.toKeyFile(), null, 2) + '\n');
  } finally {
    await fh.close();
  }
}

// --------------------------------------------------------------- derivation

function checkPublicKey(parameterSet, mldsaPubkey) {
  const info = paramInfo(parameterSet);
  if (!(mldsaPubkey instanceof Uint8Array) || mldsaPubkey.length !== info.publicKeySize) {
    throw new Error(`ML-DSA-${parameterSet} public key must be ${info.publicKeySize} bytes`);
  }
}

/** Native accounts accept ML-DSA-44 (scheme 1) and ML-DSA-87 (scheme 3) keys; 65 (scheme 2) is reserved. */
function checkNativeKey(parameterSet, mldsaPubkey) {
  paramInfo(parameterSet);
  if (parameterSet !== 44 && parameterSet !== 87) {
    throw new Error(`native ML-DSA accounts support ML-DSA-44 and ML-DSA-87 keys only (got ML-DSA-${parameterSet})`);
  }
  checkPublicKey(parameterSet, mldsaPubkey);
}

/** These vault helpers accept ML-DSA-44 keys only (the program also has ML-DSA-87 vaults in its syscall build). */
function check44(what, parameterSet, mldsaPubkey) {
  checkPublicKey(parameterSet, mldsaPubkey);
  if (parameterSet !== 44) throw new Error(`${what} support ML-DSA-44 keys only (got ML-DSA-${parameterSet})`);
}

export function vaultSeedHash(parameterSet, mldsaPubkey) {
  checkPublicKey(parameterSet, mldsaPubkey);
  return sha256(concatBytes(u8(parameterSet, 'parameterSet'), mldsaPubkey));
}

export function createProgramAddress(seeds, programId) {
  const h = sha256(concatBytes(...seeds, addressBytes(programId), utf8('ProgramDerivedAddress')));
  if (isOnCurve(h)) throw new Error('invalid seeds: address is on the ed25519 curve');
  return h;
}

export function findProgramAddress(seeds, programId) {
  for (let bump = 255; bump >= 0; bump--) {
    try {
      const addr = createProgramAddress([...seeds, new Uint8Array([bump])], programId);
      return { address: bs58encode(addr), bytes: addr, bump };
    } catch {
      // try next bump
    }
  }
  throw new Error('no viable bump seed');
}

/** Vault PDA: seeds [b"mldsa-vault", sha256(44 || pubkey)]. ML-DSA-44 keys only. */
export function vaultPda(parameterSet, mldsaPubkey, programId = VAULT_PROGRAM_ID) {
  check44('the vault program', parameterSet, mldsaPubkey);
  return findProgramAddress([VAULT_SEED_PREFIX, vaultSeedHash(parameterSet, mldsaPubkey)], programId);
}

/**
 * True if 32 bytes decompress to an Ed25519 point. zip215 decoding accepts
 * exactly what curve25519-dalek's `decompress` (Rust `Pubkey::is_on_curve`)
 * accepts: y is reduced mod p and x = 0 with the sign bit set is allowed.
 */
export function isOnCurve(bytes32) {
  try {
    ed25519.Point.fromBytes(Uint8Array.from(bytes32), true);
    return true;
  } catch {
    return false;
  }
}

/**
 * Native ML-DSA account address v2 (off-curve grind): the first bump in
 * 255..0 for which sha256("x1-mldsa-account-v2" || p || pk || bump) is not an
 * Ed25519 point, p = 44 (1312-byte key) or 87 (2592-byte key). Returns
 * { address, bump }. `onCurve` is injectable for tests.
 */
export function nativeAddressWithBump(parameterSet, mldsaPubkey, onCurve = isOnCurve) {
  checkNativeKey(parameterSet, mldsaPubkey);
  return nativeAddressGrindUnchecked(parameterSet, mldsaPubkey, onCurve);
}

/**
 * The raw v2 grind with NO input validation (any parameter-set byte, any key
 * length). For cross-implementation vectors and tests only: funds sent to an
 * address derived from anything but an ML-DSA-44/87 key can never be spent.
 */
export function nativeAddressGrindUnchecked(parameterSet, mldsaPubkey, onCurve = isOnCurve) {
  const prefix = concatBytes(NATIVE_ADDRESS_DOMAIN, u8(parameterSet, 'parameterSet'), mldsaPubkey);
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(concatBytes(prefix, Uint8Array.of(bump)));
    if (!onCurve(h)) return { address: bs58encode(h), bump };
  }
  throw new Error('every native address candidate is on the Ed25519 curve; key unusable');
}

/** Native account address (v2, off-curve). ML-DSA-44 or ML-DSA-87 keys. */
export function nativeAddress(parameterSet, mldsaPubkey) {
  return nativeAddressWithBump(parameterSet, mldsaPubkey).address;
}

// ------------------------------------------------------------ vault message

/**
 * Payload of a vault action (the part after the tag in the v3 signed message,
 * see `vaultSignedMessage`). `action` is one of:
 *   { type: 'Transfer', destination, lamports }
 *   { type: 'TransferToken', tokenProgram, mint, source, destAta, amount }  (source = vault-owned token account, signed)
 *   { type: 'RotateKey', newParameterSet, newMldsaPubkey }
 *   { type: 'SetPolicy', policy, hybridEd25519 }
 *   { type: 'Cancel' }   (empty payload: consumes the nonce; signed by a new key it confirms a pending rotation)
 */
export function vaultActionPayload(action) {
  switch (action.type) {
    case 'Cancel':
      return new Uint8Array(0);
    case 'Transfer':
      return concatBytes(addressBytes(action.destination), u64le(action.lamports));
    case 'TransferToken':
      return concatBytes(
        addressBytes(action.tokenProgram),
        addressBytes(action.mint),
        addressBytes(requireSource(action)),
        addressBytes(action.destAta),
        u64le(action.amount),
      );
    case 'RotateKey':
      // The vault program keeps ML-DSA-44 across rotations.
      check44('the vault program', action.newParameterSet, action.newMldsaPubkey);
      return concatBytes(u8(action.newParameterSet, 'newParameterSet'), action.newMldsaPubkey);
    case 'SetPolicy': {
      if (action.policy !== 0 && action.policy !== 1) {
        throw new RangeError(`policy must be 0 (ML-DSA only) or 1 (hybrid), got ${action.policy}`);
      }
      if (action.policy === 1 && action.hybridEd25519 == null) {
        throw new Error('policy 1 (hybrid) needs hybridEd25519 (the co-signing Ed25519 key)');
      }
      const hybrid = addressBytes(action.hybridEd25519 ?? SYSTEM_PROGRAM_ID);
      if (action.policy === 1 && hybrid.every((b) => b === 0)) {
        throw new Error('policy 1 (hybrid) needs a real hybridEd25519 key, not the zero key');
      }
      if (action.policy === 0 && !hybrid.every((b) => b === 0)) {
        throw new Error('policy 0 (ML-DSA only) needs the zero hybridEd25519 key (the program rejects any other with Custom 9)');
      }
      return concatBytes(u8(action.policy, 'policy'), hybrid);
    }
    default:
      throw new Error(`unknown vault action ${action.type}`);
  }
}

/**
 * `sha256("x1-mldsa-vault-cluster" || name)`: the cluster id the vault program
 * is built with (C's localnet builds use "x1-localnet"). `Create` stores it in
 * the vault account; every vault signature covers it.
 */
export function clusterId(name) {
  return sha256(concatBytes(VAULT_CLUSTER_DOMAIN, utf8(name)));
}

/** The known cluster name for a 32-byte id, or null. */
export function clusterName(id) {
  return KNOWN_CLUSTERS.find((n) => compareBytes(clusterId(n), id) === 0) ?? null;
}

function requireSource(action) {
  if (action.source == null) throw new Error('TransferToken needs source (the vault-owned token account; it is signed)');
  if (bs58encode(addressBytes(action.source)) === bs58encode(addressBytes(action.destAta))) {
    throw new Error('TransferToken source and destAta must differ');
  }
  return action.source;
}

/**
 * Vault v3 signed message:
 * `"x1-mldsa-vault-v3" || clusterId (32) || vault (32) || nonce (u64 le) || validUntilSlot (u64 le) || tag (u8) || payload`.
 * `clusterIdBytes` must be derived locally from the cluster you mean to sign
 * for: `signingClusterId(vaultData, name)` when you have the account (it
 * refuses on mismatch), or `clusterId(name)` offline. Never pass the id read
 * from the account: a hostile or misconfigured RPC could serve the vault of
 * another cluster and obtain a signature valid there. `validUntilSlot` is the
 * last slot at which the action may execute (later: Custom 15 Expired; more
 * than MAX_VALIDITY_SLOTS ahead: Custom 19); keep it short:
 * `(await rpc.getSlot()) + BigInt(DEFAULT_VALID_FOR_SLOTS)`.
 */
export function vaultSignedMessage(clusterIdBytes, vault, nonce, validUntilSlot, action) {
  if (!(clusterIdBytes instanceof Uint8Array) || clusterIdBytes.length !== 32) {
    throw new Error('vaultSignedMessage needs the 32-byte cluster id first (vault v3)');
  }
  if (action === undefined || typeof validUntilSlot === 'object') {
    throw new TypeError('vaultSignedMessage(clusterId, vault, nonce, validUntilSlot, action): validUntilSlot is required (vault v3)');
  }
  const tag = VaultActionTag[action.type];
  if (tag === undefined) throw new Error(`unknown vault action ${action.type}`);
  if (action.type === 'Transfer' && compareBytes(addressBytes(action.destination), addressBytes(vault)) === 0) {
    throw new Error('the transfer destination is the vault itself (the program rejects it with Custom 10)');
  }
  return concatBytes(
    VAULT_MESSAGE_DOMAIN,
    clusterIdBytes,
    addressBytes(vault),
    u64le(nonce),
    u64le(validUntilSlot),
    Uint8Array.of(tag),
    vaultActionPayload(action),
  );
}

/** Offset of the key cache in a v3 vault account (2752 for ML-DSA-44). */
export const vaultCacheOffset = (pkLen) => 52 + 2 * pkLen + 76;
/** Smallest / full v3 vault data length for a public key length (6912 / 23296 for ML-DSA-44). */
export const vaultMinLen = (pkLen) => vaultCacheOffset(pkLen) + 64 + 4096;
export const vaultFullLen = (pkLen) => vaultCacheOffset(pkLen) + 64 + 4096 + 16384;

/**
 * Decode a version-3 vault account (pq-vault/notes/vault-ix.md, round 4):
 * 0 version=3 | 1 parameter_set | 2 policy | 3 bump | 4 nonce | 12 rotation | 20 hybrid(32)
 * | 52 pubkey(N) | 52+N seed_hash(32) | 84+N cluster_id(32) | 116+N previous_pubkey(N)
 * | 116+2N rotated_slot u64 | 124+2N cache_flags | 125+2N rotation_pending | 126+2N reserved(2) | 128+2N key cache.
 */
export function decodeVaultAccount(data) {
  if (!(data instanceof Uint8Array)) throw new TypeError('vault account data must be a Uint8Array');
  if (data.length < 52) throw new Error('vault account too short');
  if (data[0] !== VAULT_ACCOUNT_VERSION) {
    throw new Error(`unsupported vault account version ${data[0]} (this SDK speaks vault v${VAULT_ACCOUNT_VERSION})`);
  }
  // Same acceptance as the program's VaultView::new: ML-DSA-44, 6912..=23296 bytes.
  if (data[1] !== 44) throw new Error(`unsupported vault parameter set ${data[1]} (these vault helpers support ML-DSA-44 only)`);
  const n = paramInfo(44).publicKeySize;
  if (data.length < vaultMinLen(n) || data.length > vaultFullLen(n)) {
    throw new Error(`vault account data length ${data.length} outside ${vaultMinLen(n)}..=${vaultFullLen(n)} (not an initialized v3 vault)`);
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const prev = 116 + n;
  return {
    version: data[0],
    parameterSet: data[1],
    policy: data[2],
    bump: data[3],
    nonce: dv.getBigUint64(4, true),
    rotation: dv.getBigUint64(12, true),
    hybridEd25519: bs58encode(data.slice(20, 52)),
    mldsaPubkey: data.slice(52, 52 + n),
    seedHash: data.slice(52 + n, 84 + n),
    clusterId: data.slice(84 + n, 116 + n),
    previousPubkey: data.slice(prev, prev + n),
    rotatedSlot: dv.getBigUint64(prev + n, true),
    cacheFlags: data[prev + n + 8],
    rotationPending: data[prev + n + 9] !== 0,
  };
}
/**
 * The cluster id to sign with: derived locally from `clusterName` (the
 * cluster you mean to act on) and returned only if it equals the id stored in
 * the vault account `vaultData`. Throws otherwise. Mirrors agent C's Rust
 * `instruction::signing_cluster_id`.
 */
export function signingClusterId(vaultData, name) {
  if (typeof name !== 'string' || name === '') throw new TypeError('cluster name must be a non-empty string');
  const expected = clusterId(name);
  const stored = decodeVaultAccount(vaultData).clusterId;
  if (compareBytes(stored, expected) !== 0) {
    const known = clusterName(stored);
    throw new Error(`refusing to sign: the vault belongs to cluster ${known ? JSON.stringify(known) : '<unknown name>'} (${toHex(stored)}), `
      + `not the selected cluster ${JSON.stringify(name)} (${toHex(expected)})`);
  }
  return expected;
}

/** Encode a registered ML-DSA pubkey account (8-byte header + key). */
export function encodeRegisteredKeyAccount(parameterSet, publicKey, flags = 0) {
  if (publicKey.length !== paramInfo(parameterSet).publicKeySize) throw new Error('public key length mismatch');
  return concatBytes(new Uint8Array([1, parameterSet]), u16le(flags), new Uint8Array(4), publicKey);
}

// ------------------------------------------------------ precompile builders

/**
 * Self-contained ML-DSA precompile instruction:
 * `[1,0] || offsets(22) || pubkey || signature || context || message`.
 * Returns `{ programId, accounts: [], data, messageOffset }`.
 */
export function mldsaInstruction(parameterSet, publicKey, signature, message, context = new Uint8Array(0)) {
  const p = paramInfo(parameterSet);
  if (publicKey.length !== p.publicKeySize) throw new Error('public key length mismatch');
  if (signature.length !== p.signatureSize) throw new Error('signature length mismatch');
  if (context.length > 255) throw new Error('context longer than 255 bytes');
  const pkOff = 24;
  const sigOff = pkOff + publicKey.length;
  const ctxOff = sigOff + signature.length;
  const msgOff = ctxOff + context.length;
  const total = msgOff + message.length;
  if (total > 0xffff) throw new Error('instruction data exceeds 16-bit offset range');
  const C = CURRENT_INSTRUCTION_INDEX;
  const offsets = concatBytes(
    new Uint8Array([parameterSet, 0]),
    u16le(sigOff), u16le(C),
    u16le(pkOff), u16le(C),
    u16le(msgOff), u16le(message.length), u16le(C),
    u16le(ctxOff), u16le(context.length), u16le(C),
  );
  return {
    programId: MLDSA_PROGRAM_ID,
    accounts: [],
    data: concatBytes(new Uint8Array([1, 0]), offsets, publicKey, signature, context, message),
    messageOffset: msgOff,
  };
}

/** Sign `message` with `keypair` and build the precompile instruction. */
export function signedMldsaInstruction(keypair, message, context = new Uint8Array(0)) {
  const sig = keypair.sign(message, context);
  return mldsaInstruction(keypair.parameterSet, keypair.publicKey, sig, message, context);
}

/**
 * Ed25519 precompile instruction with inline pubkey + signature, message
 * referenced from instruction `messageIxIndex` at `messageOffset`.
 * `ed25519SecretKey` is the 32-byte Ed25519 seed (first half of a Solana
 * 64-byte keypair file).
 */
export function ed25519InstructionReferencing(ed25519SecretKey, message, messageIxIndex, messageOffset) {
  const seed = ed25519SecretKey.slice(0, 32);
  const pub = ed25519.getPublicKey(seed);
  const sig = ed25519.sign(message, seed);
  const C = CURRENT_INSTRUCTION_INDEX;
  return {
    programId: ED25519_PROGRAM_ID,
    accounts: [],
    data: concatBytes(
      new Uint8Array([1, 0]),
      u16le(48), u16le(C),
      u16le(16), u16le(C),
      u16le(messageOffset), u16le(message.length), u16le(messageIxIndex),
      pub, sig,
    ),
  };
}

// ---------------------------------------------------- v1 (SIMD-0385) tx

/**
 * Compile a v1 message the same way `solana_message::v1::Message::try_compile`
 * does: payer first, then writable signers, readonly signers, writable
 * non-signers, readonly non-signers, each group sorted by key bytes.
 *
 * instructions: [{ programId, accounts: [{ pubkey, isSigner, isWritable }], data }]
 * config: { priorityFee?, computeUnitLimit?, loadedAccountsDataSizeLimit?, heapSize? }
 */
export function compileV1Message(payer, instructions, recentBlockhash, config = {}) {
  const payerB58 = bs58encode(addressBytes(payer));
  const meta = new Map();
  const touch = (key, signer, writable) => {
    const k = bs58encode(addressBytes(key));
    const m = meta.get(k) ?? { signer: false, writable: false };
    m.signer ||= signer;
    m.writable ||= writable;
    meta.set(k, m);
  };
  for (const ix of instructions) {
    touch(ix.programId, false, false);
    for (const a of ix.accounts) touch(a.pubkey, !!a.isSigner, !!a.isWritable);
  }
  meta.delete(payerB58);
  const cmp = (a, b) => compareBytes(addressBytes(a), addressBytes(b));
  const group = (s, w) => [...meta].filter(([, m]) => m.signer === s && m.writable === w).map(([k]) => k).sort(cmp);
  const ws = group(true, true);
  const rs = group(true, false);
  const wn = group(false, true);
  const rn = group(false, false);
  const keys = [payerB58, ...ws, ...rs, ...wn, ...rn];
  if (keys.length > 64) throw new Error('too many accounts for v1 (max 64)');
  if (instructions.length > 64) throw new Error('too many instructions for v1 (max 64)');
  const index = new Map(keys.map((k, i) => [k, i]));
  const header = new Uint8Array([1 + ws.length + rs.length, rs.length, rn.length]);

  let mask = 0;
  const cfg = [];
  if (config.priorityFee != null) { mask |= 0b11; cfg.push(u64le(config.priorityFee)); }
  if (config.computeUnitLimit != null) { mask |= 0b100; cfg.push(u32le(config.computeUnitLimit)); }
  if (config.loadedAccountsDataSizeLimit != null) { mask |= 0b1000; cfg.push(u32le(config.loadedAccountsDataSizeLimit)); }
  if (config.heapSize != null) { mask |= 0b10000; cfg.push(u32le(config.heapSize)); }

  const ixHeaders = [];
  const ixBodies = [];
  for (const ix of instructions) {
    const accts = ix.accounts.map((a) => index.get(bs58encode(addressBytes(a.pubkey))));
    ixHeaders.push(u8(index.get(bs58encode(addressBytes(ix.programId))), 'program index'), u8(accts.length, 'instruction account count'), u16le(ix.data.length));
    ixBodies.push(new Uint8Array(accts), ix.data);
  }
  const body = concatBytes(
    header,
    u32le(mask),
    addressBytes(recentBlockhash),
    new Uint8Array([instructions.length, keys.length]),
    ...keys.map(addressBytes),
    ...cfg,
    ...ixHeaders,
    ...ixBodies,
  );
  // Signed bytes = V1_PREFIX || body (VersionedMessage::serialize).
  return { bytes: concatBytes(new Uint8Array([V1_PREFIX]), body), numSigners: header[0], accountKeys: keys };
}

/**
 * Sign a compiled v1 message. `signers` are 32-byte Ed25519 seeds (or 64-byte
 * Solana keypairs) in account-key order (payer first).
 * Wire format = message bytes (with V1_PREFIX) || signatures.
 */
export function signV1Transaction(message, signers) {
  if (signers.length !== message.numSigners) throw new Error(`need ${message.numSigners} signers`);
  const sigs = signers.map((sk, i) => {
    const seed = sk.slice(0, 32);
    const pub = bs58encode(ed25519.getPublicKey(seed));
    if (pub !== message.accountKeys[i]) throw new Error(`signer ${i} does not match account key ${message.accountKeys[i]}`);
    return ed25519.sign(message.bytes, seed);
  });
  const wire = concatBytes(message.bytes, ...sigs);
  return { wire, signature: bs58encode(sigs[0]), size: wire.length };
}

export const DEFAULT_V1_CONFIG = Object.freeze({ computeUnitLimit: 10_000, loadedAccountsDataSizeLimit: 65_536 });

/** `verify-send` transaction (payer = 64-byte Solana keypair bytes or 32-byte seed). */
export function buildVerifyTx({ payer, keypair, message, context, recentBlockhash, config = DEFAULT_V1_CONFIG }) {
  const payerPub = ed25519.getPublicKey(payer.slice(0, 32));
  const ix = signedMldsaInstruction(keypair, message, context);
  const msg = compileV1Message(payerPub, [ix], recentBlockhash, config);
  return checkSize(signV1Transaction(msg, [payer]));
}

/** `hybrid-send` transaction: ML-DSA ix (0) + Ed25519 ix (1) over the same message. */
export function buildHybridTx({ payer, keypair, ed25519Signer, message, context, recentBlockhash, config = DEFAULT_V1_CONFIG }) {
  const payerPub = ed25519.getPublicKey(payer.slice(0, 32));
  const mldsaIx = signedMldsaInstruction(keypair, message, context);
  const edIx = ed25519InstructionReferencing(ed25519Signer, message, 0, mldsaIx.messageOffset);
  const msg = compileV1Message(payerPub, [mldsaIx, edIx], recentBlockhash, config);
  return checkSize(signV1Transaction(msg, [payer]));
}

/**
 * Refuse a transaction over 8192 bytes (the v1 cap with `enable_tx_v1_8k`).
 * Sizes 4097..=8192 are accepted but only land where `enable_tx_v1_8k` is
 * active (see `needsTxV1_8k`).
 */
export function checkSize(tx) {
  if (tx.size > MAX_V1_TX_SIZE_8K) {
    throw new Error(`transaction is ${tx.size} bytes, over the ${MAX_V1_TX_SIZE_8K}-byte v1 limit (enable_tx_v1_8k) by ${tx.size - MAX_V1_TX_SIZE_8K}`);
  }
  return tx;
}

/** True if a v1 transaction of `size` bytes is over 4096 bytes and so needs `enable_tx_v1_8k`. */
export function needsTxV1_8k(size) {
  return size > MAX_V1_TX_SIZE;
}

// ---------------------------------------------------------------------- RPC

/** Minimal JSON-RPC client (fetch-based; works in Node >= 20.19 and browsers). */
export class Rpc {
  constructor(url = 'http://127.0.0.1:18899') {
    this.url = url;
    this.id = 0;
  }

  async call(method, params = []) {
    const res = await fetch(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params }),
    });
    const j = await res.json();
    if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
    return j.result;
  }

  /** Current slot (confirmed). */
  async getSlot() {
    return BigInt(await this.call('getSlot', [{ commitment: 'confirmed' }]));
  }

  async latestBlockhash() {
    return (await this.call('getLatestBlockhash', [{ commitment: 'confirmed' }])).value.blockhash;
  }

  async sendWire(wire, { skipPreflight = false } = {}) {
    return this.call('sendTransaction', [
      toBase64(wire),
      { encoding: 'base64', skipPreflight, preflightCommitment: 'confirmed' },
    ]);
  }

  /** Poll getTransaction until confirmed; returns { signature, slot, ok, err, cu, fee }. */
  async confirm(signature, timeoutMs = 60_000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const tx = await this.call('getTransaction', [
        signature,
        { encoding: 'json', commitment: 'confirmed', maxSupportedTransactionVersion: 1 },
      ]).catch(() => null);
      if (tx) {
        const err = tx.meta?.err ?? null;
        return { signature, slot: tx.slot, ok: err === null, err, cu: tx.meta?.computeUnitsConsumed ?? null, fee: tx.meta?.fee ?? null };
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error(`transaction ${signature} not confirmed within ${timeoutMs} ms`);
  }

  /**
   * Fee the cluster would charge for a transaction (`getFeeForMessage`), from
   * its wire bytes (message || signatures) or a `{ wire }` object; null if the
   * blockhash is unknown. Use this instead of hard-coding fees (ML-DSA-87
   * fees are set by the cluster's fee model).
   */
  async feeForMessage(txOrWire) {
    const wire = txOrWire instanceof Uint8Array ? txOrWire : txOrWire.wire;
    const { messageBytes } = parseV1Transaction(wire);
    const r = await this.call('getFeeForMessage', [toBase64(messageBytes), { commitment: 'confirmed' }]);
    return r?.value == null ? null : BigInt(r.value);
  }

  async getAccountData(address) {
    const r = await this.call('getAccountInfo', [address, { encoding: 'base64', commitment: 'confirmed' }]);
    return r.value ? fromBase64(r.value.data[0]) : null;
  }
}

/** Read a Solana CLI keypair file (JSON array of 64 bytes). Node only. */
export async function readSolanaKeypair(path) {
  const { readFile } = await import('node:fs/promises');
  const arr = JSON.parse(await readFile(path, 'utf8'));
  if (!Array.isArray(arr) || arr.length !== 64) throw new Error('expected a 64-byte JSON keypair');
  return Uint8Array.from(arr);
}

// --------------------------------------------------------------- vault program (pq-vault/notes/vault-ix.md)

export const INSTRUCTIONS_SYSVAR_ID = 'Sysvar1nstructions1111111111111111111111111';
export const TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const ATA_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export const VerifyMode = Object.freeze({ Inline: 0, Precompile: 1 });
/** Vault txs run the ML-DSA verify in the program: give them a large budget. */
export const VAULT_V1_CONFIG = Object.freeze({ computeUnitLimit: 1_400_000, loadedAccountsDataSizeLimit: 8 * 1024 * 1024 });

export function associatedTokenAddress(owner, mint, tokenProgram = TOKEN_PROGRAM_ID) {
  return findProgramAddress([addressBytes(owner), addressBytes(tokenProgram), addressBytes(mint)], ATA_PROGRAM_ID).address;
}

/** Vault `Create` (pq-vault/notes/vault-ix.md): payer(s,w) vault(w) system. */
export function vaultCreateInstruction(payer, keypairOrPubkey, parameterSet) {
  const pk = keypairOrPubkey.publicKey ?? keypairOrPubkey;
  const p = parameterSet ?? keypairOrPubkey.parameterSet ?? 44;
  if (keypairOrPubkey.parameterSet !== undefined && keypairOrPubkey.parameterSet !== p) {
    throw new Error(`parameterSet ${p} does not match the keypair's ML-DSA-${keypairOrPubkey.parameterSet}`);
  }
  // These helpers build ML-DSA-44 vault instructions only.
  if (p !== 44 || pk.length !== 1312) {
    throw new Error(`these vault helpers support ML-DSA-44 keys only (ML-DSA-87 vaults need the syscall build of the program and the x1_mldsa_vault builders) (got parameter set ${p}, ${pk.length}-byte key)`);
  }
  const vault = vaultPda(p, pk).address;
  return {
    programId: VAULT_PROGRAM_ID,
    accounts: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(new Uint8Array([0, p]), pk),
  };
}

/**
 * Vault `Prepare` (permissionless): data [5, rowMask], accounts [vault (w)].
 * Send 0x03 then 0x0c after Create and after every RotateKey.
 */
export function vaultPrepareInstruction(vault, rowMask) {
  if (!Number.isInteger(rowMask) || rowMask < 1 || rowMask > 0x0f) throw new RangeError(`rowMask must be in 1..=0x0f, got ${rowMask}`);
  return { programId: VAULT_PROGRAM_ID, accounts: [{ pubkey: vault, isSigner: false, isWritable: true }], data: new Uint8Array([5, rowMask]) };
}

/** Next Prepare row mask (first two uncached rows) or null when complete. */
export function nextPrepareMask(cacheFlags) {
  const missing = [0, 1, 2, 3].filter((r) => (cacheFlags & (1 << (r + 1))) === 0).slice(0, 2);
  return missing.length ? missing.reduce((m, r) => m | (1 << r), 0) : null;
}

/** cache_flags byte of a v3 vault account (offset 2748 for ML-DSA-44), or null. */
export function vaultCacheFlags(data) {
  if (data.length < 2 || data[0] !== VAULT_ACCOUNT_VERSION || !PARAMETER_SETS[data[1]]) return null;
  const at = vaultCacheOffset(PARAMETER_SETS[data[1]].publicKeySize) - 4;
  return data.length > at ? data[at] : null;
}

/** RevertRotate (permissionless): data `07`, accounts vault (w). Allowed after rotatedSlot + ROTATION_CONFIRM_SLOTS. */
export function vaultRevertRotateInstruction(vault) {
  return { programId: VAULT_PROGRAM_ID, accounts: [{ pubkey: vault, isSigner: false, isWritable: true }], data: new Uint8Array([7]) };
}

/**
 * Authorized vault instruction: data = tag | mode | validUntilSlot u64le | body | [sig if inline].
 * `signature` null/undefined selects precompile mode (instructions sysvar
 * appended; caller adds the MLDSASigVerify instruction). `validUntilSlot`
 * must equal the one in the signed message.
 */
export function vaultInstruction({ feePayer, vault, action, validUntilSlot, signature, hybridSigners = [] }) {
  if (validUntilSlot == null) throw new TypeError('vaultInstruction needs validUntilSlot (vault v3)');
  const accounts = [
    { pubkey: feePayer, isSigner: true, isWritable: true },
    { pubkey: vault, isSigner: false, isWritable: true },
  ];
  let body;
  switch (action.type) {
    case 'Transfer':
      accounts.push({ pubkey: action.destination, isSigner: false, isWritable: true });
      body = u64le(action.lamports);
      break;
    case 'TransferToken':
      accounts.push(
        { pubkey: action.tokenProgram, isSigner: false, isWritable: false },
        { pubkey: action.mint, isSigner: false, isWritable: false },
        { pubkey: requireSource(action), isSigner: false, isWritable: true },
        { pubkey: action.destAta, isSigner: false, isWritable: true },
      );
      body = u64le(action.amount);
      break;
    default:
      body = vaultActionPayload(action);
  }
  const inline = signature != null;
  if (!inline) accounts.push({ pubkey: INSTRUCTIONS_SYSVAR_ID, isSigner: false, isWritable: false });
  const fp = bs58encode(addressBytes(feePayer));
  for (const h of hybridSigners) {
    if (bs58encode(addressBytes(h)) !== fp) accounts.push({ pubkey: h, isSigner: true, isWritable: false });
  }
  return {
    programId: VAULT_PROGRAM_ID,
    accounts,
    data: concatBytes(
      new Uint8Array([VaultActionTag[action.type], inline ? VerifyMode.Inline : VerifyMode.Precompile]),
      u64le(validUntilSlot),
      body,
      inline ? signature : new Uint8Array(0),
    ),
  };
}

/**
 * Sign and build an inline-mode vault action tx. `cluster` is the name of the
 * cluster you mean to act on (e.g. 'x1-mainnet'); `vaultData` is the vault
 * account data (`await rpc.getAccountData(vault)`). The signed cluster id is
 * derived from `cluster`, and this throws if the account belongs to another
 * cluster, if `keypair` is not the vault's key, or if a hybrid-policy vault
 * lacks its co-signer. `nonce` defaults to the account's. `validUntilSlot`
 * (required) is the last slot the action may execute at: use
 * `(await rpc.getSlot()) + BigInt(DEFAULT_VALID_FOR_SLOTS)` (getSlot returns a
 * BigInt). `currentSlot` (the slot you based it on) is required and the window
 * is checked like the program does (currentSlot <= validUntilSlot <=
 * currentSlot + MAX_VALIDITY_SLOTS); opting out needs `uncheckedValidity:
 * true`. The slot and nonce normally come from the RPC, so a lying node can
 * still shift the window (not lengthen it past the cap) or pick a future
 * nonce: pass `maxValidUntilSlot` / `expectNonce` if you know bounds
 * independently. `hybrid` are Ed25519
 * seeds/keypairs that co-sign (hybrid policy / SetPolicy). After a RotateKey,
 * the first action signed by the new key (usually `{ type: 'Cancel' }`)
 * confirms the rotation.
 */
export function buildVaultActionTx({ payer, keypair, cluster, vaultData, vault, nonce, validUntilSlot, currentSlot, uncheckedValidity = false, maxValidUntilSlot, expectNonce, action, hybrid = [], recentBlockhash, config = VAULT_V1_CONFIG, ...rest }) {
  if (validUntilSlot == null) throw new TypeError('buildVaultActionTx needs validUntilSlot (e.g. (await rpc.getSlot()) + BigInt(DEFAULT_VALID_FOR_SLOTS))');
  if (currentSlot == null && !uncheckedValidity) {
    throw new TypeError('buildVaultActionTx needs currentSlot (the slot validUntilSlot is based on) to check the validity window; pass uncheckedValidity: true to skip the check');
  }
  if (currentSlot != null && !validityWindowOk(currentSlot, validUntilSlot)) {
    throw new Error(`refusing to sign: validUntilSlot ${validUntilSlot} is not within [${currentSlot}, ${currentSlot} + ${MAX_VALIDITY_SLOTS}]`);
  }
  if (maxValidUntilSlot != null && BigInt(validUntilSlot) > BigInt(maxValidUntilSlot)) {
    throw new Error(`refusing to sign: validUntilSlot ${validUntilSlot} exceeds maxValidUntilSlot ${maxValidUntilSlot}`);
  }
  if ('clusterId' in rest) throw new TypeError('buildVaultActionTx takes `cluster` (a name) and `vaultData`, not `clusterId`');
  if (keypair.parameterSet !== 44) throw new Error(`these vault helpers support ML-DSA-44 keys only (ML-DSA-87 vaults need the syscall build of the program and the x1_mldsa_vault builders) (got ML-DSA-${keypair.parameterSet})`);
  const cid = signingClusterId(vaultData, cluster);
  const acct = decodeVaultAccount(vaultData);
  if (compareBytes(acct.mldsaPubkey, keypair.publicKey) !== 0) throw new Error('keypair is not the vault\'s current ML-DSA key');
  if (expectNonce != null && BigInt(expectNonce) !== acct.nonce) {
    throw new Error(`refusing to sign: the account reports nonce ${acct.nonce}, expectNonce is ${expectNonce}`);
  }
  const payerPub = ed25519.getPublicKey(payer.slice(0, 32));
  const hybridPubs = hybrid.map((h) => ed25519.getPublicKey(h.slice(0, 32)));
  if (acct.policy === 1) {
    const want = acct.hybridEd25519;
    if (hybridPubs.length > 0 && bs58encode(hybridPubs[0]) !== want) throw new Error(`hybrid[0] is not the vault's hybrid co-signer ${want}`);
    if (hybridPubs.length === 0 && bs58encode(payerPub) !== want) throw new Error(`the vault policy is hybrid: pass the co-signer ${want} in hybrid (or as payer)`);
  }
  const signature = keypair.sign(vaultSignedMessage(cid, vault, nonce ?? acct.nonce, validUntilSlot, action));
  const ix = vaultInstruction({ feePayer: payerPub, vault, action, validUntilSlot, signature, hybridSigners: hybridPubs });
  const msg = compileV1Message(payerPub, [ix], recentBlockhash, config);
  const byKey = new Map([[bs58encode(payerPub), payer], ...hybrid.map((h, i) => [bs58encode(hybridPubs[i]), h])]);
  return checkSize(signV1Transaction(msg, msg.accountKeys.slice(0, msg.numSigners).map((k) => byKey.get(k))));
}

// ---------------------------------------------- native ML-DSA accounts
// native-accounts/notes/native-wire.md (feature enable_mldsa_accounts).

export const NATIVE_AUTH_PROGRAM_ID = 'MLDSAAccountAuth111111111111111111111111111';
export const NATIVE_SIGNING_CONTEXT = utf8('x1-mldsa-account-v1');
export const NATIVE_DEFAULT_CONFIG = Object.freeze({ computeUnitLimit: 1_000, loadedAccountsDataSizeLimit: 64 * 1024 });
/** Native scheme tags: 1 = ML-DSA-44, 3 = ML-DSA-87 (2 is reserved for ML-DSA-65 and rejected). */
export const NATIVE_SCHEME_MLDSA_44 = 1;
export const NATIVE_SCHEME_MLDSA_65_RESERVED = 2;
export const NATIVE_SCHEME_MLDSA_87 = 3;
const NATIVE_SCHEMES = Object.freeze({ 44: NATIVE_SCHEME_MLDSA_44, 87: NATIVE_SCHEME_MLDSA_87 });
const NATIVE_SCHEME_PARAMS = Object.freeze({ [NATIVE_SCHEME_MLDSA_44]: 44, [NATIVE_SCHEME_MLDSA_87]: 87 });

/** Native scheme tag of a parameter set (1 for 44, 3 for 87); throws for 65. */
export function nativeSchemeTag(parameterSet) {
  const t = NATIVE_SCHEMES[parameterSet];
  if (t === undefined) {
    paramInfo(parameterSet);
    throw new Error(`native ML-DSA accounts support ML-DSA-44 and ML-DSA-87 keys only (got ML-DSA-${parameterSet}; scheme tag 2 is reserved)`);
  }
  return t;
}

/** Parameter set of a native scheme tag (44 / 87), or null (2 = reserved ML-DSA-65, unknown tags). */
export function nativeSchemeParameterSet(scheme) {
  return NATIVE_SCHEME_PARAMS[scheme] ?? null;
}

/** Auth entry size `signer_index | scheme | pubkey | sig` for a scheme tag (3734 / 7221), or null. */
export function nativeAuthEntrySize(scheme) {
  const p = nativeSchemeParameterSet(scheme);
  if (p === null) return null;
  const { publicKeySize, signatureSize } = paramInfo(p);
  return 2 + publicKeySize + signatureSize;
}

/** Last 7 bytes of an ML-DSA signer's signature slot. */
export const NATIVE_SLOT_MAGIC = utf8('x1mldsa');

/**
 * 64-byte slot: sha256(sig) || sha256(0x01 || sig)[0..24] || scheme || b"x1mldsa"
 * (scheme 1 = ML-DSA-44, the default; 3 = ML-DSA-87).
 * The magic is at the end so no 20-byte window of the tx id is constant
 * (the status cache indexes signatures by a random 20-byte slice).
 */
export function nativeSignatureSlot(mldsaSignature, scheme = NATIVE_SCHEME_MLDSA_44) {
  const slot = new Uint8Array(64);
  slot.set(sha256(mldsaSignature), 0);
  slot.set(sha256(concatBytes(new Uint8Array([1]), mldsaSignature)).subarray(0, 24), 32);
  slot[56] = u8(scheme, 'scheme');
  slot.set(NATIVE_SLOT_MAGIC, 57);
  return slot;
}

/** Scheme tag of a 64-byte slot if it is a native ML-DSA marker, else null. */
export function nativeSlotScheme(slot) {
  for (let i = 0; i < 7; i++) if (slot[57 + i] !== NATIVE_SLOT_MAGIC[i]) return null;
  return slot[56];
}

/** Auth instruction data with one entry and a zeroed signature (3736 bytes for -44, 7223 for -87). */
export function nativeAuthData(parameterSet, publicKey, signerIndex = 0) {
  const scheme = nativeSchemeTag(parameterSet);
  checkPublicKey(parameterSet, publicKey);
  return concatBytes(new Uint8Array([1, 1, u8(signerIndex, 'signerIndex'), scheme]), publicKey, new Uint8Array(paramInfo(parameterSet).signatureSize));
}

/**
 * Build a v1 tx whose fee payer is the native ML-DSA account of `keypair`
 * (ML-DSA-44 or ML-DSA-87). `ed25519Signers`: extra co-signer seeds/keypairs.
 * ML-DSA-87 txs are over 4096 bytes and need `enable_mldsa_87` and
 * `enable_tx_v1_8k`.
 */
export function buildNativeTx({ keypair, instructions, recentBlockhash, config = NATIVE_DEFAULT_CONFIG, ed25519Signers = [] }) {
  const scheme = nativeSchemeTag(keypair.parameterSet);
  const payer = keypair.nativeAddress();
  const auth = { programId: NATIVE_AUTH_PROGRAM_ID, accounts: [], data: nativeAuthData(keypair.parameterSet, keypair.publicKey) };
  const msg = compileV1Message(payer, [...instructions, auth], recentBlockhash, config);
  if (msg.accountKeys[0] !== payer) throw new Error('ML-DSA address is not the fee payer');
  // Locate the auth instruction data in the serialized message: it is the
  // last instruction, so its data is the last bytes.
  const sigStart = msg.bytes.length - auth.data.length + 4 + keypair.publicKey.length;
  const sig = keypair.sign(msg.bytes, NATIVE_SIGNING_CONTEXT); // signature bytes are still zero
  const bytes = Uint8Array.from(msg.bytes);
  bytes.set(sig, sigStart);
  const slots = [nativeSignatureSlot(sig, scheme)];
  for (const k of msg.accountKeys.slice(1, msg.numSigners)) {
    const s = ed25519Signers.find((e) => bs58encode(ed25519.getPublicKey(e.slice(0, 32))) === k);
    if (!s) throw new Error(`missing Ed25519 signer ${k}`);
    slots.push(ed25519.sign(bytes, s.slice(0, 32)));
  }
  const wire = concatBytes(bytes, ...slots);
  return checkSize({ wire, signature: bs58encode(slots[0]), size: wire.length });
}

/**
 * Parse v1 wire bytes (message || signatures), as built by `compileV1Message`
 * + signing. Returns { messageBytes, numSigners, accountKeys (base58),
 * instructions: [{ programIdIndex, accounts, data, dataOffset }], signatures }.
 * `dataOffset` is the offset of the instruction data inside `messageBytes`.
 */
export function parseV1Transaction(wire) {
  let o = 0;
  const need = (n) => {
    if (o + n > wire.length) throw new Error('truncated v1 transaction');
    const at = o;
    o += n;
    return at;
  };
  if (wire[need(1)] !== V1_PREFIX) throw new Error('not a v1 transaction');
  const h = need(3);
  const numSigners = wire[h];
  const mask = new DataView(wire.buffer, wire.byteOffset + need(4), 4).getUint32(0, true);
  if (mask & ~0b11111 || (mask & 0b11) === 0b01 || (mask & 0b11) === 0b10) throw new Error(`unsupported v1 config mask ${mask}`);
  need(32); // blockhash
  const n = need(2);
  const [numIx, numKeys] = [wire[n], wire[n + 1]];
  const accountKeys = [];
  for (let i = 0; i < numKeys; i++) accountKeys.push(bs58encode(wire.subarray(need(32), o)));
  if (mask & 0b11) need(8);
  for (const bit of [0b100, 0b1000, 0b10000]) if (mask & bit) need(4);
  const headers = [];
  for (let i = 0; i < numIx; i++) {
    const at = need(4);
    headers.push({ programIdIndex: wire[at], numAccounts: wire[at + 1], dataLen: wire[at + 2] | (wire[at + 3] << 8) });
  }
  const instructions = headers.map(({ programIdIndex, numAccounts, dataLen }) => {
    const accounts = Array.from(wire.subarray(need(numAccounts), o));
    const dataOffset = need(dataLen);
    return { programIdIndex, accounts, data: wire.subarray(dataOffset, o), dataOffset };
  });
  const messageBytes = wire.subarray(0, o);
  if (wire.length - o !== 64 * numSigners) throw new Error(`${(wire.length - o) / 64} signatures for ${numSigners} required signers`);
  const signatures = [];
  for (let i = 0; i < numSigners; i++) signatures.push(wire.subarray(need(64), o));
  return { messageBytes, numSigners, accountKeys, instructions, signatures };
}

/**
 * Client-side check mirroring the validator's native ML-DSA signer
 * verification (one auth entry): auth layout and scheme (1 = ML-DSA-44,
 * 3 = ML-DSA-87; 2 is reserved), slot, address, ML-DSA signature over the
 * message with the signature bytes zeroed, and every Ed25519 co-signer over
 * the final message. Throws on the first failure; returns
 * { parameterSet, signerIndex } on success.
 */
export function verifyNativeTx(wire) {
  const tx = parseV1Transaction(wire);
  const auth = tx.instructions.filter((ix) => tx.accountKeys[ix.programIdIndex] === NATIVE_AUTH_PROGRAM_ID);
  if (auth.length !== 1) throw new Error('need exactly one auth instruction');
  if (auth[0].accounts.length !== 0) throw new Error('auth instruction must have no accounts');
  const d = auth[0].data;
  if (d.length <= 4 || d[0] !== 1 || d[1] !== 1) throw new Error('bad auth data');
  const [idx, scheme] = [d[2], d[3]];
  if (scheme === NATIVE_SCHEME_MLDSA_65_RESERVED) throw new Error('bad scheme 2 (reserved for ML-DSA-65; native accounts support ML-DSA-44 and ML-DSA-87)');
  const parameterSet = nativeSchemeParameterSet(scheme);
  if (parameterSet === null) throw new Error(`bad scheme ${scheme}`);
  if (d.length !== 2 + nativeAuthEntrySize(scheme)) throw new Error(`bad auth data length ${d.length} for scheme ${scheme}`);
  const pkLen = paramInfo(parameterSet).publicKeySize;
  const pk = d.subarray(4, 4 + pkLen);
  const sig = d.subarray(4 + pkLen);
  if (idx >= tx.numSigners || compareBytes(tx.signatures[idx], nativeSignatureSlot(sig, scheme)) !== 0) throw new Error('slot mismatch');
  if (tx.accountKeys[idx] !== nativeAddress(parameterSet, pk)) throw new Error('address mismatch');
  const payload = Uint8Array.from(tx.messageBytes);
  payload.fill(0, auth[0].dataOffset + 4 + pkLen, auth[0].dataOffset + d.length);
  if (!verify(parameterSet, pk, payload, NATIVE_SIGNING_CONTEXT, sig)) throw new Error('ML-DSA signature does not verify');
  for (let i = 0; i < tx.numSigners; i++) {
    if (i === idx) continue;
    if (!ed25519.verify(tx.signatures[i], tx.messageBytes, bs58decode(tx.accountKeys[i]))) throw new Error(`Ed25519 signature ${i} invalid`);
  }
  return { parameterSet, signerIndex: idx };
}

/** System transfer from the native ML-DSA account of `keypair` (4000 bytes for ML-DSA-44, 7487 for ML-DSA-87). */
export function buildNativeTransferTx({ keypair, to, lamports, recentBlockhash, config }) {
  const ix = {
    programId: SYSTEM_PROGRAM_ID,
    accounts: [
      { pubkey: keypair.nativeAddress(), isSigner: true, isWritable: true },
      { pubkey: to, isSigner: false, isWritable: true },
    ],
    data: concatBytes(u32le(2), u64le(lamports)),
  };
  return buildNativeTx({ keypair, instructions: [ix], recentBlockhash, config });
}
