export type ParameterSet = 44 | 65 | 87;
export type Address = string | Uint8Array;

export declare const MLDSA_PROGRAM_ID: string;
export declare const ED25519_PROGRAM_ID: string;
export declare const VAULT_PROGRAM_ID: string;
export declare const SYSTEM_PROGRAM_ID: string;
export declare const ENABLE_MLDSA_ACCOUNTS_FEATURE: string;
export declare const ENABLE_MLDSA_FEE_MODEL_FEATURE: string;
export declare const VAULT_SEED_PREFIX: Uint8Array;
export declare const NATIVE_ADDRESS_DOMAIN: Uint8Array;
export declare const VAULT_MESSAGE_DOMAIN: Uint8Array;
export declare const VAULT_CLUSTER_DOMAIN: Uint8Array;
export declare const VAULT_ACCOUNT_VERSION: 3;
export declare const DEFAULT_VALID_FOR_SLOTS: 150;
export declare const MAX_VALIDITY_SLOTS: 216000;
export declare function validityWindowOk(currentSlot: bigint | number, validUntilSlot: bigint | number): boolean;
export declare const ROTATION_CONFIRM_SLOTS: 216000;
export declare const KNOWN_CLUSTERS: readonly string[];
export declare function clusterId(name: string): Uint8Array;
export declare function clusterName(id: Uint8Array): string | null;
export declare const KEY_FILE_KIND: 'x1-mldsa-key';
export declare const V1_PREFIX: 0x81;
export declare const MAX_V1_TX_SIZE: 4096;
export declare const CURRENT_INSTRUCTION_INDEX: 0xffff;
export declare const PARAMETER_SETS: Readonly<Record<ParameterSet, { publicKeySize: number; signatureSize: number }>>;
export declare const VaultActionTag: Readonly<{ Transfer: 1; TransferToken: 2; RotateKey: 3; SetPolicy: 4; Cancel: 6 }>;
export declare const DEFAULT_V1_CONFIG: Readonly<V1Config>;

export interface KeyFile {
  kind: 'x1-mldsa-key';
  version: 1;
  parameter_set: ParameterSet;
  seed: string;
  public_key?: string;
}

export declare class MlDsaKeypair {
  constructor(parameterSet: ParameterSet, seed: Uint8Array);
  static generate(parameterSet?: ParameterSet): MlDsaKeypair;
  static fromJSON(obj: KeyFile | string): MlDsaKeypair;
  readonly parameterSet: ParameterSet;
  /** Non-enumerable. */
  readonly seed: Uint8Array;
  readonly publicKey: Uint8Array;
  /** Key-file object (contains the secret seed). */
  toKeyFile(): KeyFile;
  sign(message: Uint8Array, context?: Uint8Array, opts?: { hedged?: boolean }): Uint8Array;
  vaultAddress(programId?: Address): ProgramAddress;
  nativeAddress(): string;
}

export interface ProgramAddress {
  address: string;
  bytes: Uint8Array;
  bump: number;
}

export declare function verify(p: ParameterSet, publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): boolean;
export declare function readKeyFile(path: string): Promise<MlDsaKeypair>;
export declare function writeKeyFile(path: string, keypair: MlDsaKeypair, opts?: { force?: boolean }): Promise<void>;
export declare function readSolanaKeypair(path: string): Promise<Uint8Array>;

export declare function vaultSeedHash(p: number, mldsaPubkey: Uint8Array): Uint8Array;
export declare function isOnCurve(bytes: Uint8Array): boolean;
export declare function createProgramAddress(seeds: Uint8Array[], programId: Address): Uint8Array;
export declare function findProgramAddress(seeds: Uint8Array[], programId: Address): ProgramAddress;
export declare function vaultPda(p: number, mldsaPubkey: Uint8Array, programId?: Address): ProgramAddress;
export declare function nativeAddressWithBump(p: number, mldsaPubkey: Uint8Array, onCurve?: (h: Uint8Array) => boolean): { address: string; bump: number };
export declare function nativeAddressGrindUnchecked(p: number, mldsaPubkey: Uint8Array, onCurve?: (h: Uint8Array) => boolean): { address: string; bump: number };
export declare function nativeAddress(p: number, mldsaPubkey: Uint8Array): string;
export declare function toBase64(bytes: Uint8Array): string;
export declare function fromBase64(b64: string): Uint8Array;
export declare function compareBytes(a: Uint8Array, b: Uint8Array): number;
export declare function u8(v: number, what?: string): Uint8Array;

export type VaultAction =
  | { type: 'Transfer'; destination: Address; lamports: bigint | number }
  | { type: 'TransferToken'; tokenProgram: Address; mint: Address; source: Address; destAta: Address; amount: bigint | number }
  | { type: 'RotateKey'; newParameterSet: number; newMldsaPubkey: Uint8Array }
  | { type: 'SetPolicy'; policy: 0 | 1; hybridEd25519?: Address }
  /** Consumes the nonce; signed by the new key it confirms a pending rotation. */
  | { type: 'Cancel' };

export declare function vaultActionPayload(action: VaultAction): Uint8Array;
/** Cluster id derived from `clusterName`; throws unless the vault account stores the same id. */
export declare function signingClusterId(vaultData: Uint8Array, clusterName: string): Uint8Array;
export declare function vaultSignedMessage(clusterId: Uint8Array, vault: Address, nonce: bigint | number, validUntilSlot: bigint | number, action: VaultAction): Uint8Array;

/** Vault account, version 3. */
export interface VaultAccount {
  version: 3;
  parameterSet: number;
  policy: number;
  bump: number;
  nonce: bigint;
  rotation: bigint;
  hybridEd25519: string;
  mldsaPubkey: Uint8Array;
  seedHash: Uint8Array;
  clusterId: Uint8Array;
  /** Key before an unconfirmed rotation (zeros unless rotationPending). */
  previousPubkey: Uint8Array;
  rotatedSlot: bigint;
  cacheFlags: number;
  rotationPending: boolean;
}
export declare function vaultCacheOffset(pkLen: number): number;
export declare function vaultMinLen(pkLen: number): number;
export declare function vaultFullLen(pkLen: number): number;
export declare function decodeVaultAccount(data: Uint8Array): VaultAccount;
export declare function encodeRegisteredKeyAccount(p: ParameterSet, publicKey: Uint8Array, flags?: number): Uint8Array;

export interface AccountMeta {
  pubkey: Address;
  isSigner: boolean;
  isWritable: boolean;
}
export interface Instruction {
  programId: Address;
  accounts: AccountMeta[];
  data: Uint8Array;
}
export declare function mldsaInstruction(
  p: ParameterSet, publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array, context?: Uint8Array,
): Instruction & { messageOffset: number };
export declare function signedMldsaInstruction(keypair: MlDsaKeypair, message: Uint8Array, context?: Uint8Array): Instruction & { messageOffset: number };
export declare function ed25519InstructionReferencing(
  ed25519SecretKey: Uint8Array, message: Uint8Array, messageIxIndex: number, messageOffset: number,
): Instruction;

export interface V1Config {
  priorityFee?: bigint | number;
  computeUnitLimit?: number;
  loadedAccountsDataSizeLimit?: number;
  heapSize?: number;
}
export interface CompiledV1Message {
  bytes: Uint8Array;
  numSigners: number;
  accountKeys: string[];
}
export interface SignedTx {
  wire: Uint8Array;
  signature: string;
  size: number;
}
export declare function compileV1Message(payer: Address, instructions: Instruction[], recentBlockhash: Address, config?: V1Config): CompiledV1Message;
export declare function signV1Transaction(message: CompiledV1Message, signers: Uint8Array[]): SignedTx;
export declare function buildVerifyTx(o: {
  payer: Uint8Array; keypair: MlDsaKeypair; message: Uint8Array; context?: Uint8Array; recentBlockhash: Address; config?: V1Config;
}): SignedTx;
export declare function buildHybridTx(o: {
  payer: Uint8Array; keypair: MlDsaKeypair; ed25519Signer: Uint8Array; message: Uint8Array; context?: Uint8Array; recentBlockhash: Address; config?: V1Config;
}): SignedTx;

export interface TxResult {
  signature: string;
  slot: number;
  ok: boolean;
  err: unknown;
  cu: number | null;
  fee: number | null;
}
export declare class Rpc {
  constructor(url?: string);
  call<T = unknown>(method: string, params?: unknown[]): Promise<T>;
  getSlot(): Promise<bigint>;
  latestBlockhash(): Promise<string>;
  sendWire(wire: Uint8Array, opts?: { skipPreflight?: boolean }): Promise<string>;
  confirm(signature: string, timeoutMs?: number): Promise<TxResult>;
  getAccountData(address: string): Promise<Uint8Array | null>;
}

export declare function bs58encode(bytes: Uint8Array): string;
export declare function bs58decode(s: string): Uint8Array;
export declare function addressBytes(a: Address): Uint8Array;
export declare function concatBytes(...parts: Uint8Array[]): Uint8Array;
export declare function toHex(b: Uint8Array): string;
export declare function fromHex(h: string): Uint8Array;
export declare function u64le(v: bigint | number): Uint8Array;
export declare function u32le(v: number): Uint8Array;

export declare const INSTRUCTIONS_SYSVAR_ID: string;
export declare const TOKEN_PROGRAM_ID: string;
export declare const ATA_PROGRAM_ID: string;
export declare const VerifyMode: Readonly<{ Inline: 0; Precompile: 1 }>;
export declare const VAULT_V1_CONFIG: Readonly<V1Config>;
export declare function associatedTokenAddress(owner: Address, mint: Address, tokenProgram?: Address): string;
export declare function vaultPrepareInstruction(vault: Address, rowMask: number): Instruction;
export declare function nextPrepareMask(cacheFlags: number): number | null;
export declare function vaultCacheFlags(data: Uint8Array): number | null;
export declare function vaultCreateInstruction(payer: Address, keypairOrPubkey: MlDsaKeypair | Uint8Array, parameterSet?: number): Instruction;
export declare function vaultInstruction(o: {
  feePayer: Address; vault: Address; action: VaultAction; validUntilSlot: bigint | number; signature?: Uint8Array | null; hybridSigners?: Address[];
}): Instruction;
export declare function vaultRevertRotateInstruction(vault: Address): Instruction;
export declare function buildVaultActionTx(o: {
  payer: Uint8Array; keypair: MlDsaKeypair; vault: Address; nonce?: bigint | number; action: VaultAction;
  /** Last slot the action may execute at, e.g. (await rpc.getSlot()) + BigInt(DEFAULT_VALID_FOR_SLOTS); at most currentSlot + MAX_VALIDITY_SLOTS. */
  validUntilSlot: bigint | number;
  /** Slot validUntilSlot was based on; the program's window rule is checked. Required unless uncheckedValidity. */
  currentSlot?: bigint | number;
  /** Explicit opt-out of the client-side window check (the program's cap still applies). */
  uncheckedValidity?: boolean;
  /** Independent upper bound for validUntilSlot (the RPC reports the slot). */
  maxValidUntilSlot?: bigint | number;
  /** Refuse unless the account's nonce is this (the RPC reports the nonce). */
  expectNonce?: bigint | number;
  /** Name of the cluster you mean to sign for, e.g. 'x1-mainnet'. */
  cluster: string;
  /** Vault account data; must belong to `cluster`. */
  vaultData: Uint8Array;
  hybrid?: Uint8Array[]; recentBlockhash: Address; config?: V1Config;
}): SignedTx;
export declare const NATIVE_AUTH_PROGRAM_ID: string;
export declare const NATIVE_SIGNING_CONTEXT: Uint8Array;
export declare const NATIVE_DEFAULT_CONFIG: Readonly<V1Config>;
export declare const NATIVE_SLOT_MAGIC: Uint8Array;
export declare function nativeSignatureSlot(mldsaSignature: Uint8Array): Uint8Array;
export declare function nativeSlotScheme(slot: Uint8Array): number | null;
export declare function buildNativeTx(o: {
  keypair: MlDsaKeypair; instructions: Instruction[]; recentBlockhash: Address; config?: V1Config; ed25519Signers?: Uint8Array[];
}): SignedTx;
export declare function buildNativeTransferTx(o: {
  keypair: MlDsaKeypair; to: Address; lamports: bigint | number; recentBlockhash: Address; config?: V1Config;
}): SignedTx;
