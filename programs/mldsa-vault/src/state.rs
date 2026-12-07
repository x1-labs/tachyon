//! Vault account layout (version 3).
//!
//! ```text
//! offset   size  field
//! 0        1     version = 3
//! 1        1     parameter_set   44 (ML-DSA-44) or 87 (ML-DSA-87, `syscall` build only)
//! 2        1     policy          0 = ML-DSA only; 1 = hybrid (Ed25519 + ML-DSA)
//! 3        1     bump            PDA bump seed
//! 4        8     nonce           u64 le, starts at 0, +1 per authorized action
//! 12       8     rotation        u64 le, +1 per RotateKey
//! 20       32    hybrid_ed25519  all zeros when policy = 0
//! 52       N     mldsa_pubkey    1312 bytes for ML-DSA-44, 2592 for ML-DSA-87 (current key)
//! 52+N     32    seed_hash       sha256(parameter_set || initial pubkey): the
//!                                PDA seed, kept so the address survives rotation
//! 84+N     32    cluster_id      written by Create from the program's build-time
//!                                cluster ([`crate::CLUSTER_NAME`]); part of every
//!                                signed message (cross-cluster replay protection)
//! 116+N    N     previous_pubkey key before a pending RotateKey (zeros otherwise)
//! 116+2N   8     rotated_slot    u64 le, slot of the pending RotateKey
//! 124+2N   1     cache_flags     bit 0: tr + NTT(t1) ready; bit 1+r: row r of Â ready
//! 125+2N   1     rotation_pending 1 while the new key has not confirmed a rotation
//! 126+2N   2     reserved
//! 128+2N   C     key cache       ML-DSA-44: C = 20544, see `mldsa44` (tr,
//!                                NTT(t1*2^d), Â); derived on chain from
//!                                mldsa_pubkey, never client-supplied.
//!                                ML-DSA-87: C = 0 (verified only by the
//!                                `sol_mldsa_verify` syscall, no cache)
//! ```
//!
//! Version 2 (round 2) added `cluster_id`; version 3 (round 4) added the
//! two-step rotation state (`previous_pubkey`, `rotated_slot`,
//! `rotation_pending`). Older versions are rejected (`NotInitialized`); there is
//! no migration. Total size for ML-DSA-44: 2752 + 20544 = 23296 bytes. `Create`
//! allocates the first 10240 bytes (CPI allocation limit) and funds rent for
//! the full size; `Prepare` grows the account (<= 10 KiB per instruction)
//! while it fills Â. Total size for ML-DSA-87: 5312 bytes, allocated in full
//! by `Create` (no cache, `Prepare` is a no-op).
//!
//! ML-DSA-87 vaults exist only in the `syscall` build: the built-in verifier
//! is ML-DSA-44 only, and an ML-DSA-87 signature (4627 bytes) only fits in a
//! v1 transaction with the 8 KB limit (`enable_tx_v1_8k`). The syscall
//! verifies parameter set 87 only while `enable_mldsa_87` is active; before
//! that every signed action of an ML-DSA-87 vault fails with `SyscallFailed`
//! (the syscall returns `InvalidParameterSet`). `Create` itself verifies
//! nothing, so clients must not create or fund an ML-DSA-87 vault before the
//! gate is active (funds would be stuck until it is).

use {crate::error::VaultError, solana_program::program_error::ProgramError};

pub const VERSION: u8 = 3;
pub const PARAMETER_SET_ML_DSA_44: u8 = 44;
/// ML-DSA-87 (`syscall` build only; needs `enable_mldsa_87` on the cluster).
pub const PARAMETER_SET_ML_DSA_87: u8 = 87;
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

/// Whether this build supports `parameter_set`. ML-DSA-44 always; ML-DSA-87
/// only in the `syscall` build (the built-in verifier is ML-DSA-44 only).
/// ML-DSA-65 is not supported (verify-only on X1, no vault or account use).
pub const fn is_supported(parameter_set: u8) -> bool {
    parameter_set == PARAMETER_SET_ML_DSA_44
        || (parameter_set == PARAMETER_SET_ML_DSA_87 && cfg!(feature = "syscall"))
}

/// Public key size for a parameter set supported by this build.
pub fn public_key_size(parameter_set: u8) -> Result<usize, ProgramError> {
    match parameter_set {
        PARAMETER_SET_ML_DSA_44 => Ok(1312),
        PARAMETER_SET_ML_DSA_87 if is_supported(parameter_set) => Ok(2592),
        _ => Err(VaultError::UnsupportedParameterSet.into()),
    }
}

pub fn signature_size(parameter_set: u8) -> Result<usize, ProgramError> {
    match parameter_set {
        PARAMETER_SET_ML_DSA_44 => Ok(2420),
        PARAMETER_SET_ML_DSA_87 if is_supported(parameter_set) => Ok(4627),
        _ => Err(VaultError::UnsupportedParameterSet.into()),
    }
}

/// Size of the key cache: the built-in ML-DSA-44 verifier's cache for
/// ML-DSA-44 (kept in the `syscall` build too, so the program can switch
/// builds), none for ML-DSA-87.
pub fn cache_len(parameter_set: u8) -> Result<usize, ProgramError> {
    match parameter_set {
        PARAMETER_SET_ML_DSA_44 => Ok(crate::mldsa44::CACHE_LEN),
        PARAMETER_SET_ML_DSA_87 if is_supported(parameter_set) => Ok(0),
        _ => Err(VaultError::UnsupportedParameterSet.into()),
    }
}

/// All cache flags set (tr + t1 and the four rows of Â).
pub const CACHE_READY: u8 = 0x1f;

pub fn account_size(parameter_set: u8) -> Result<usize, ProgramError> {
    Ok(off_cache(public_key_size(parameter_set)?) + cache_len(parameter_set)?)
}

/// Offset of `cluster_id` for a public key length.
pub const fn off_cluster_id(pk_len: usize) -> usize {
    HEADER_LEN + pk_len + 32
}

/// Offset of `previous_pubkey` for a public key length.
pub const fn off_previous_pubkey(pk_len: usize) -> usize {
    HEADER_LEN + pk_len + 64
}

/// Offset of `rotated_slot` for a public key length.
pub const fn off_rotated_slot(pk_len: usize) -> usize {
    HEADER_LEN + 2 * pk_len + 64
}

/// Offset of `cache_flags` for a public key length.
pub const fn off_cache_flags(pk_len: usize) -> usize {
    HEADER_LEN + 2 * pk_len + 72
}

/// Offset of `rotation_pending` for a public key length.
pub const fn off_rotation_pending(pk_len: usize) -> usize {
    HEADER_LEN + 2 * pk_len + 73
}

/// Offset of the key cache for a public key length.
pub const fn off_cache(pk_len: usize) -> usize {
    HEADER_LEN + 2 * pk_len + 76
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
        let parameter_set = data[OFF_PARAMETER_SET];
        let pk_len = public_key_size(parameter_set)?;
        let cache_len = cache_len(parameter_set)?;
        // An ML-DSA-44 account is created at 10 KiB and grown to the full
        // size by `Prepare`; the key, seed and tr/NTT(t1) cache always fit.
        // An ML-DSA-87 account (no cache) is created at its full size.
        let min = off_cache(pk_len) + cache_len.min(crate::mldsa44::CACHE_A);
        if data.len() < min || data.len() > off_cache(pk_len) + cache_len {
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
    pub fn cluster_id(&self) -> &'a [u8] {
        let o = off_cluster_id(self.pk_len);
        &self.data[o..o + 32]
    }
    pub fn previous_pubkey(&self) -> &'a [u8] {
        let o = off_previous_pubkey(self.pk_len);
        &self.data[o..o + self.pk_len]
    }
    pub fn rotated_slot(&self) -> u64 {
        read_u64(self.data, off_rotated_slot(self.pk_len))
    }
    pub fn rotation_pending(&self) -> bool {
        self.data[off_rotation_pending(self.pk_len)] != 0
    }
    pub fn cache_flags(&self) -> u8 {
        self.data[off_cache_flags(self.pk_len)]
    }
    pub fn cache(&self) -> &'a [u8] {
        &self.data[off_cache(self.pk_len)..]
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
