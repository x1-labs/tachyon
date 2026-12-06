//! Vault account layout (version 1).
//!
//! ```text
//! offset   size  field
//! 0        1     version = 1
//! 1        1     parameter_set   (44)
//! 2        1     policy          0 = ML-DSA only; 1 = hybrid (Ed25519 + ML-DSA)
//! 3        1     bump            PDA bump seed (was "reserved" in the first draft)
//! 4        8     nonce           u64 le, starts at 0, +1 per authorized action
//! 12       8     rotation        u64 le, +1 per RotateKey
//! 20       32    hybrid_ed25519  all zeros when policy = 0
//! 52       N     mldsa_pubkey    1312 bytes for ML-DSA-44
//! 52+N     32    seed_hash       sha256(parameter_set || initial pubkey): the
//!                                PDA seed, kept so the address survives rotation
//! ```
//!
//! Total size for ML-DSA-44: 52 + 1312 + 32 = 1396 bytes.

use {crate::error::VaultError, solana_program::program_error::ProgramError};

pub const VERSION: u8 = 1;
pub const PARAMETER_SET_ML_DSA_44: u8 = 44;
pub const POLICY_MLDSA_ONLY: u8 = 0;
pub const POLICY_HYBRID: u8 = 1;
pub const HEADER_LEN: usize = 52;
pub const SEED_PREFIX: &[u8] = b"mldsa-vault";

pub const OFF_VERSION: usize = 0;
pub const OFF_PARAMETER_SET: usize = 1;
pub const OFF_POLICY: usize = 2;
pub const OFF_BUMP: usize = 3;
pub const OFF_NONCE: usize = 4;
pub const OFF_ROTATION: usize = 12;
pub const OFF_HYBRID: usize = 20;
pub const OFF_PUBKEY: usize = 52;

/// Public key size for a supported parameter set. Only ML-DSA-44 is
/// supported: ML-DSA-65/87 signatures plus a transaction do not fit in a
/// 4096-byte v1 transaction.
pub fn public_key_size(parameter_set: u8) -> Result<usize, ProgramError> {
    match parameter_set {
        PARAMETER_SET_ML_DSA_44 => Ok(1312),
        _ => Err(VaultError::UnsupportedParameterSet.into()),
    }
}

pub fn signature_size(parameter_set: u8) -> Result<usize, ProgramError> {
    match parameter_set {
        PARAMETER_SET_ML_DSA_44 => Ok(2420),
        _ => Err(VaultError::UnsupportedParameterSet.into()),
    }
}

pub fn account_size(parameter_set: u8) -> Result<usize, ProgramError> {
    Ok(HEADER_LEN + public_key_size(parameter_set)? + 32)
}

/// Borrowed, validated view of a vault account's data.
pub struct VaultView<'a> {
    pub data: &'a [u8],
    pub pk_len: usize,
}

impl<'a> VaultView<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, ProgramError> {
        if data.len() < HEADER_LEN || data[OFF_VERSION] != VERSION {
            return Err(VaultError::NotInitialized.into());
        }
        let pk_len = public_key_size(data[OFF_PARAMETER_SET])?;
        if data.len() != HEADER_LEN + pk_len + 32 {
            return Err(VaultError::NotInitialized.into());
        }
        Ok(Self { data, pk_len })
    }
    pub fn parameter_set(&self) -> u8 {
        self.data[OFF_PARAMETER_SET]
    }
    pub fn policy(&self) -> u8 {
        self.data[OFF_POLICY]
    }
    pub fn bump(&self) -> u8 {
        self.data[OFF_BUMP]
    }
    pub fn nonce(&self) -> u64 {
        read_u64(self.data, OFF_NONCE)
    }
    pub fn rotation(&self) -> u64 {
        read_u64(self.data, OFF_ROTATION)
    }
    pub fn hybrid_ed25519(&self) -> &'a [u8] {
        &self.data[OFF_HYBRID..OFF_HYBRID + 32]
    }
    pub fn mldsa_pubkey(&self) -> &'a [u8] {
        &self.data[OFF_PUBKEY..OFF_PUBKEY + self.pk_len]
    }
    pub fn seed_hash(&self) -> &'a [u8] {
        let o = OFF_PUBKEY + self.pk_len;
        &self.data[o..o + 32]
    }
}

pub fn read_u64(data: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[off..off + 8]);
    u64::from_le_bytes(b)
}

pub fn write_u64(data: &mut [u8], off: usize, v: u64) {
    data[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
