//! defines block cost related limits
//!

// Cluster data, method of collecting at https://github.com/solana-labs/solana/issues/19627
// Dashboard: https://metrics.solana.com/d/monitor-edge/cluster-telemetry?orgId=1

/// Cluster averaged compute unit to micro-sec conversion rate
pub const COMPUTE_UNIT_TO_US_RATIO: u64 = 30;
/// Number of compute units for one signature verification.
pub const SIGNATURE_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 24;
/// Number of compute units for one secp256k1 signature verification.
pub const SECP256K1_VERIFY_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 223;
/// Number of compute units for one ed25519 strict signature verification.
pub const ED25519_VERIFY_STRICT_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 80;
/// Number of compute units for one secp256r1 signature verification.
pub const SECP256R1_VERIFY_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 160;
/// Number of compute units for one ML-DSA-44 or ML-DSA-65 (FIPS 204)
/// signature verification, and for every ML-DSA signature while
/// `enable_mldsa_87` is inactive.
///
/// Originally one flat price sized for ML-DSA-87 with the RustCrypto backend
/// (ed25519 ~40us, ML-DSA-44 ~96us, ML-DSA-87 ~237us per signature; ML-DSA-87
/// ~6x ed25519 at 80 units, so 480 units). It is kept as the ML-DSA-44 anchor:
/// with the AWS-LC backend ML-DSA-44 measures ~26us, so the price stays well
/// above the cost. With `enable_mldsa_87` active, ML-DSA-87 records cost
/// [`MLDSA_87_VERIFY_COST`] instead (see `docs/mldsa/mldsa-87.md`).
pub const MLDSA_VERIFY_COST: u64 = COMPUTE_UNIT_TO_US_RATIO * 480;
/// Number of compute units for one ML-DSA-87 signature verification once
/// `enable_mldsa_87` is active (38,400; `MLDSA_VERIFY_COST` stays the price of
/// ML-DSA-44 / ML-DSA-65). Defined in one place,
/// `x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS`, shared with the fee model.
pub const MLDSA_87_VERIFY_COST: u64 = x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS;
/// Extra compute units of an ML-DSA-87 signature over [`MLDSA_VERIFY_COST`].
pub const MLDSA_87_EXTRA_COST: u64 = MLDSA_87_VERIFY_COST - MLDSA_VERIFY_COST;
/// Number of compute units for one write lock
pub const WRITE_LOCK_UNITS: u64 = COMPUTE_UNIT_TO_US_RATIO * 10;
/// Number of data bytes per compute units
pub const INSTRUCTION_DATA_BYTES_COST: u64 = 140 /*bytes per us*/ / COMPUTE_UNIT_TO_US_RATIO;

/// Number of compute units that a block is allowed. A block's compute units are
/// accumulated by Transactions added to it; A transaction's compute units are
/// calculated by cost_model, based on transaction's signatures, write locks,
/// data size and built-in and SBF instructions.
pub const MAX_BLOCK_UNITS: u64 = MAX_BLOCK_UNITS_SIMD_0256;
pub const MAX_BLOCK_UNITS_SIMD_0256: u64 = 60_000_000;
pub const MAX_BLOCK_UNITS_SIMD_0286: u64 = 100_000_000;

/// Number of compute units that a writable account in a block is allowed. The
/// limit is to prevent too many transactions write to same account, therefore
/// reduce block's parallelism.
pub const MAX_WRITABLE_ACCOUNT_UNITS: u64 = 24_000_000;

/// Number of compute units that a block can have for vote transactions,
/// set to less than MAX_BLOCK_UNITS to leave room for non-vote transactions
pub const MAX_VOTE_UNITS: u64 = 36_000_000;

/// The maximum allowed size, in bytes, that accounts data can grow, per block.
/// This can also be thought of as the maximum size of new allocations per block.
pub const MAX_BLOCK_ACCOUNTS_DATA_SIZE_DELTA: u64 = 100_000_000;

/// enable_tx_v1: maximum total wire size, in bytes, of the v1 transactions in
/// one block (the sum of every v1 transaction's serialized size; see
/// [`crate::transaction_cost::transaction_wire_size`]). Legacy and v0
/// transactions do not count, so the budget never affects a block without v1
/// transactions.
///
/// **What it bounds: the v1 bytes of a block, nothing else.** It does not
/// bound the block's total size and does not guarantee that a block fits in a
/// slot: legacy and v0 bytes are uncounted, so a block may carry 16 MiB of v1
/// transactions plus whatever legacy / v0 bytes its compute-unit limit admits
/// (as upstream, where legacy / v0 blocks are bounded only in compute units).
/// Counting only v1 keeps every block that was valid before `enable_tx_v1`
/// valid (a full byte bound would have changed the validity of old blocks).
///
/// Why v1 needs its own budget: a slot holds at most `MAX_DATA_SHREDS_PER_SLOT`
/// (32,768) data shreds; a chained Merkle data shred in a 32:32 erasure batch
/// carries 963 bytes of payload (899 in the retransmitter-signed last batch),
/// so a slot carries at most ~31.5 MB of serialized entries. v1 transactions
/// (4 KiB, or 8 KiB with `enable_tx_v1_8k`) are large and cheap per compute
/// unit, so without a budget the v1 transactions alone could exceed that.
/// 16 MiB is ~53% of that ceiling, which leaves room for entry framing (48
/// bytes per entry plus an 8-byte transaction count), the slot's ticks, the
/// padding of partially filled erasure batches and the legacy / v0
/// transactions of the same block. It still admits 2,048 maximal 8,192-byte
/// or 4,096 maximal 4,096-byte v1 transactions per block. Enforced once
/// `enable_tx_v1` is active (also when only `enable_tx_v1_8k` is).
pub const MAX_BLOCK_TX_BYTES: u64 = 16 * 1024 * 1024;

/// Return the block limits that will be used upon activation of SIMD-0286.
pub const fn simd_0286_block_limit() -> u64 {
    MAX_BLOCK_UNITS_SIMD_0286
}
