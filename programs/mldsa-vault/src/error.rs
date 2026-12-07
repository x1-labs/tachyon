use solana_program::program_error::ProgramError;

/// Custom program errors (`ProgramError::Custom(code)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    InvalidInstruction = 0,
    UnsupportedParameterSet = 1,
    InvalidVaultAddress = 2,
    AlreadyInitialized = 3,
    NotInitialized = 4,
    /// ML-DSA signature did not verify (wrong key, wrong message, wrong
    /// nonce / replay, or tampered signature).
    SignatureInvalid = 5,
    /// Precompile mode: no matching ML-DSA precompile entry for this vault's
    /// key and the expected message.
    PrecompileEntryMissing = 6,
    /// Hybrid policy: the hybrid Ed25519 key did not sign the transaction.
    HybridSignerMissing = 7,
    InsufficientFunds = 8,
    InvalidPolicy = 9,
    InvalidAccount = 10,
    NonceOverflow = 11,
    /// `syscall` build: `sol_mldsa_verify` returned a non-zero code.
    SyscallFailed = 12,
    /// The on-chain key cache is incomplete: send `Prepare` first.
    CacheNotReady = 13,
    /// The vault was invoked through a CPI while an Ed25519 co-signer is
    /// required (hybrid policy, or enabling it). Signer flags are forwarded
    /// into CPIs, so hybrid actions must be top-level instructions.
    NotTopLevel = 14,
    /// The current slot is past the signed `valid_until_slot`.
    Expired = 15,
    /// `RevertRotate` before the confirmation window of the pending rotation
    /// has passed.
    RevertTooEarly = 16,
    /// `RevertRotate` with no rotation pending.
    NoPendingRotation = 17,
    /// `Prepare` asked for a row the account is not yet large enough to hold
    /// (send the row masks in order: 0x03, then 0x0c).
    RowNotReachable = 18,
    /// `valid_until_slot` is more than
    /// [`crate::instruction::MAX_VALIDITY_SLOTS`] ahead of the current slot.
    ValidityTooLong = 19,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
