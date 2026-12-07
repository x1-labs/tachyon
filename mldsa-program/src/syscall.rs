//! `sol_mldsa_verify`: verify an ML-DSA signature from inside an on-chain
//! program, against a public key the program reads from **account data**.
//!
//! The ML-DSA precompile ([`crate::id()`]) can only see instruction data, so
//! the 1312-byte ML-DSA-44 public key has to travel in every transaction next
//! to the 2420-byte signature (3732 bytes of a 4096-byte v1 transaction). With
//! this syscall a program keeps the public key in an account (for example the
//! [registered key layout](#registered-public-key-account-layout) below, or its
//! own account) and the transaction carries only the signature and the
//! message, leaving ~1.6 KB of headroom in a v1 transaction.
//!
//! The syscall is registered only once the `enable_mldsa_verify_syscall`
//! feature is active. Before that, deploying a program that imports it fails
//! (the loader rejects unknown syscalls at deployment), and calling it from an
//! already-loaded program aborts the program (`ProgramFailedToComplete`).
//!
//! On-chain, declare it through [`mldsa_verify`] (or with
//! `solana_define_syscall::define_syscall!`), never as a plain `extern "C"`
//! symbol: SBPF v3 programs resolve syscalls statically by name hash.
//!
//! # ABI
//!
//! SBF syscalls take at most five arguments, so the nine logical arguments
//! are passed in one `#[repr(C)]` struct, [`SolMlDsaVerifyParams`] (72 bytes,
//! 8-byte aligned, every field a little-endian `u64`):
//!
//! ```text
//! u64 sol_mldsa_verify(const SolMlDsaVerifyParams *params);
//!
//! offset  field
//! 0       signature_addr
//! 8       signature_len    must equal the parameter set's signature size
//! 16      pubkey_addr
//! 24      pubkey_len       must equal the parameter set's public key size
//! 32      message_addr
//! 40      message_len
//! 48      context_addr     ignored when context_len == 0
//! 56      context_len      0..=255
//! 64      parameter_set    44, 65 or 87 (87 needs enable_mldsa_87)
//! ```
//!
//! The algorithm is the one the precompile uses: pure ML-DSA (FIPS 204
//! Algorithm 3) with an optional context string; the signed message is
//! `M' = 0x00 || len(ctx) || ctx || M`.
//!
//! # Return value
//!
//! `0` ([`SUCCESS`]) when the signature verifies, otherwise one of the stable
//! codes of [`MlDsaVerifyError`] (`1..=5`). A pointer that does not map to
//! readable program memory aborts the program (as for every other syscall);
//! it is not reported as a return code.
//!
//! # Compute cost
//!
//! [`MLDSA_VERIFY_SYSCALL_BASE_COST`] (= the precompile's per-signature
//! `MLDSA_VERIFY_COMPUTE_UNITS`, 14,400 CU) plus one CU per
//! [`MLDSA_VERIFY_SYSCALL_BYTES_PER_UNIT`] bytes of message + context, charged
//! before any verification work, whatever the outcome. An ML-DSA-87 call
//! (with `enable_mldsa_87` active) additionally costs
//! [`MLDSA_VERIFY_SYSCALL_87_EXTRA_COST`] (24,000 CU, so 38,400 CU in total
//! like the precompile, `crate::verify_compute_units`), charged once the
//! lengths are checked and before the verification.
//!
//! # ML-DSA-87 gate
//!
//! `parameter_set = 87` is accepted only while the `enable_mldsa_87` feature
//! is active. Before that the syscall returns
//! [`MlDsaVerifyError::InvalidParameterSet`] (after the base and variable
//! cost), as for an unknown parameter set. ML-DSA-44 and ML-DSA-65 are not
//! affected by the gate.
//!
//! # Registered public-key account layout
//!
//! A suggested account layout for a key that several programs (or a registry)
//! can point at. The syscall does not read accounts itself — the calling
//! program decides which account it trusts and passes the key bytes — so this
//! layout is a convention, checked by [`parse_registered_public_key`].
//!
//! ```text
//! offset  size  field
//! 0       1     version = 1
//! 1       1     parameter_set  (44 | 65 | 87)
//! 2       2     flags          (all bits reserved, must be 0)
//! 4       4     reserved       (0)
//! 8       N     public_key     (1312 for ML-DSA-44)
//! ```

use crate::{MAX_CONTEXT_LEN, MLDSA_VERIFY_COMPUTE_UNITS, MlDsaParameterSet};

/// Syscall name.
pub const SOL_MLDSA_VERIFY: &str = "sol_mldsa_verify";

/// Return value of a successful verification.
pub const SUCCESS: u64 = 0;

/// Fixed compute-unit cost of one `sol_mldsa_verify` call.
pub const MLDSA_VERIFY_SYSCALL_BASE_COST: u64 = MLDSA_VERIFY_COMPUTE_UNITS;

/// Extra compute units of an ML-DSA-87 verification over the base cost
/// (`enable_mldsa_87`), so that the total matches the precompile's
/// ML-DSA-87 price.
pub const MLDSA_VERIFY_SYSCALL_87_EXTRA_COST: u64 = crate::MLDSA_87_EXTRA_COMPUTE_UNITS;

/// The variable part of the cost: one CU per this many bytes of message plus
/// context (the same rate as `sol_sha256`).
pub const MLDSA_VERIFY_SYSCALL_BYTES_PER_UNIT: u64 = 2;

/// Size of the registered public-key account header.
pub const REGISTERED_PUBLIC_KEY_HEADER_LEN: usize = 8;

/// Version byte of the registered public-key account layout.
pub const REGISTERED_PUBLIC_KEY_VERSION: u8 = 1;

/// Total compute units charged by one `sol_mldsa_verify` call.
pub const fn mldsa_verify_syscall_cost(message_len: u64, context_len: u64) -> u64 {
    MLDSA_VERIFY_SYSCALL_BASE_COST.saturating_add(
        message_len.saturating_add(context_len) / MLDSA_VERIFY_SYSCALL_BYTES_PER_UNIT,
    )
}

/// Arguments of `sol_mldsa_verify`, passed by pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SolMlDsaVerifyParams {
    pub signature_addr: u64,
    pub signature_len: u64,
    pub pubkey_addr: u64,
    pub pubkey_len: u64,
    pub message_addr: u64,
    pub message_len: u64,
    pub context_addr: u64,
    pub context_len: u64,
    pub parameter_set: u64,
}

/// Size of [`SolMlDsaVerifyParams`] in bytes.
pub const SOL_MLDSA_VERIFY_PARAMS_SIZE: usize = 72;
const _: () = assert!(core::mem::size_of::<SolMlDsaVerifyParams>() == SOL_MLDSA_VERIFY_PARAMS_SIZE);

impl SolMlDsaVerifyParams {
    /// Decodes the ABI encoding (nine little-endian `u64`s, in field order)
    /// without requiring the bytes to be aligned.
    pub fn from_le_bytes(bytes: &[u8; SOL_MLDSA_VERIFY_PARAMS_SIZE]) -> Self {
        let mut fields = [0u64; 9];
        for (field, chunk) in fields.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            *field = u64::from_le_bytes(word);
        }
        let [
            signature_addr,
            signature_len,
            pubkey_addr,
            pubkey_len,
            message_addr,
            message_len,
            context_addr,
            context_len,
            parameter_set,
        ] = fields;
        Self {
            signature_addr,
            signature_len,
            pubkey_addr,
            pubkey_len,
            message_addr,
            message_len,
            context_addr,
            context_len,
            parameter_set,
        }
    }
}

/// Stable, non-zero return codes of `sol_mldsa_verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum MlDsaVerifyError {
    /// `parameter_set` is not 44, 65 or 87.
    InvalidParameterSet = 1,
    /// `signature_len` is not the parameter set's signature size.
    InvalidSignatureLength = 2,
    /// `pubkey_len` is not the parameter set's public-key size.
    InvalidPublicKeyLength = 3,
    /// `context_len` is greater than 255.
    ContextTooLong = 4,
    /// The signature is malformed or does not verify.
    InvalidSignature = 5,
    /// The context is reserved for X1 protocol signatures
    /// ([`crate::RESERVED_CONTEXTS`]).
    ReservedContext = 6,
}

impl MlDsaVerifyError {
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::InvalidParameterSet),
            2 => Some(Self::InvalidSignatureLength),
            3 => Some(Self::InvalidPublicKeyLength),
            4 => Some(Self::ContextTooLong),
            5 => Some(Self::InvalidSignature),
            6 => Some(Self::ReservedContext),
            _ => None,
        }
    }
}

impl From<MlDsaVerifyError> for u64 {
    fn from(error: MlDsaVerifyError) -> Self {
        error as u64
    }
}

impl core::fmt::Display for MlDsaVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidParameterSet => "invalid ML-DSA parameter set",
            Self::InvalidSignatureLength => "invalid ML-DSA signature length",
            Self::InvalidPublicKeyLength => "invalid ML-DSA public key length",
            Self::ContextTooLong => "ML-DSA context longer than 255 bytes",
            Self::InvalidSignature => "invalid ML-DSA signature",
            Self::ReservedContext => "ML-DSA context reserved for X1 protocol signatures",
        })
    }
}

impl std::error::Error for MlDsaVerifyError {}

/// Checks the arguments the syscall validates before touching the signature:
/// parameter set, signature / public-key length and context length.
pub fn check_lengths(
    parameter_set: u64,
    signature_len: u64,
    pubkey_len: u64,
    context_len: u64,
) -> Result<MlDsaParameterSet, MlDsaVerifyError> {
    let parameter_set = u8::try_from(parameter_set)
        .ok()
        .and_then(MlDsaParameterSet::from_u8)
        .ok_or(MlDsaVerifyError::InvalidParameterSet)?;
    if signature_len != parameter_set.signature_size() as u64 {
        return Err(MlDsaVerifyError::InvalidSignatureLength);
    }
    if pubkey_len != parameter_set.public_key_size() as u64 {
        return Err(MlDsaVerifyError::InvalidPublicKeyLength);
    }
    if context_len > MAX_CONTEXT_LEN as u64 {
        return Err(MlDsaVerifyError::ContextTooLong);
    }
    Ok(parameter_set)
}

/// Parses a [registered public-key account](self#registered-public-key-account-layout).
/// Returns the parameter set and the public key bytes. Trailing bytes after
/// the key are rejected.
pub fn parse_registered_public_key(data: &[u8]) -> Option<(MlDsaParameterSet, &[u8])> {
    let (header, public_key) = data.split_at_checked(REGISTERED_PUBLIC_KEY_HEADER_LEN)?;
    if header[0] != REGISTERED_PUBLIC_KEY_VERSION || header[2..8] != [0; 6] {
        return None;
    }
    let parameter_set = MlDsaParameterSet::from_u8(header[1])?;
    (public_key.len() == parameter_set.public_key_size()).then_some((parameter_set, public_key))
}

/// Serializes a [registered public-key account](self#registered-public-key-account-layout).
///
/// Returns `None` unless `public_key` has the parameter set's public key size,
/// so it never produces data that [`parse_registered_public_key`] rejects.
pub fn registered_public_key_data(
    parameter_set: MlDsaParameterSet,
    public_key: &[u8],
) -> Option<Vec<u8>> {
    if public_key.len() != parameter_set.public_key_size() {
        return None;
    }
    let mut data =
        Vec::with_capacity(REGISTERED_PUBLIC_KEY_HEADER_LEN.saturating_add(public_key.len()));
    data.extend_from_slice(&[
        REGISTERED_PUBLIC_KEY_VERSION,
        parameter_set as u8,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    data.extend_from_slice(public_key);
    Some(data)
}

// `define_syscall!` emits a static (murmur3-hashed) syscall when the target
// has static syscalls (SBPF v3+) and a dynamically relocated `extern "C"`
// symbol on older SBPF versions. A plain `extern "C"` declaration does not
// resolve under SBPF v3: the call fails with "exceeded max BPF to BPF call
// depth" instead of reaching the runtime.
#[cfg(target_os = "solana")]
mod sys {
    use super::SolMlDsaVerifyParams;
    solana_define_syscall::define_syscall!(fn sol_mldsa_verify(params: *const SolMlDsaVerifyParams) -> u64);
}

/// Verifies `signature` over `message` (with `context`, usually empty) against
/// `public_key` using the `sol_mldsa_verify` syscall.
///
/// Only available to on-chain programs (`target_os = "solana"`), and only once
/// `enable_mldsa_verify_syscall` is active. Off-chain this returns the result
/// of the length checks and then [`MlDsaVerifyError::InvalidSignature`]: link
/// the `ml-dsa` crate to verify off-chain.
pub fn mldsa_verify(
    parameter_set: MlDsaParameterSet,
    signature: &[u8],
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<(), MlDsaVerifyError> {
    let params = SolMlDsaVerifyParams {
        signature_addr: signature.as_ptr() as u64,
        signature_len: signature.len() as u64,
        pubkey_addr: public_key.as_ptr() as u64,
        pubkey_len: public_key.len() as u64,
        message_addr: message.as_ptr() as u64,
        message_len: message.len() as u64,
        context_addr: context.as_ptr() as u64,
        context_len: context.len() as u64,
        parameter_set: parameter_set as u64,
    };
    #[cfg(target_os = "solana")]
    let result = unsafe { sys::sol_mldsa_verify(&params) };
    #[cfg(not(target_os = "solana"))]
    let result = match check_lengths(
        params.parameter_set,
        params.signature_len,
        params.pubkey_len,
        params.context_len,
    ) {
        Ok(_) => MlDsaVerifyError::InvalidSignature as u64,
        Err(error) => error as u64,
    };
    match result {
        SUCCESS => Ok(()),
        code => Err(MlDsaVerifyError::from_u64(code).unwrap_or(MlDsaVerifyError::InvalidSignature)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_params_from_le_bytes() {
        let mut bytes = [0u8; SOL_MLDSA_VERIFY_PARAMS_SIZE];
        for (i, word) in bytes.chunks_exact_mut(8).enumerate() {
            word.copy_from_slice(&(0x0102_0304_0506_0700u64 + i as u64).to_le_bytes());
        }
        let params = SolMlDsaVerifyParams::from_le_bytes(&bytes);
        assert_eq!(params.signature_addr, 0x0102_0304_0506_0700);
        assert_eq!(params.signature_len, 0x0102_0304_0506_0701);
        assert_eq!(params.context_len, 0x0102_0304_0506_0707);
        assert_eq!(params.parameter_set, 0x0102_0304_0506_0708);
        // Same as the in-memory `#[repr(C)]` layout on a little-endian host.
        #[cfg(target_endian = "little")]
        assert_eq!(params, unsafe {
            core::ptr::read_unaligned(bytes.as_ptr() as *const SolMlDsaVerifyParams)
        });
    }

    #[test]
    fn test_params_layout() {
        assert_eq!(core::mem::align_of::<SolMlDsaVerifyParams>(), 8);
        assert_eq!(
            core::mem::offset_of!(SolMlDsaVerifyParams, signature_addr),
            0
        );
        assert_eq!(core::mem::offset_of!(SolMlDsaVerifyParams, pubkey_len), 24);
        assert_eq!(core::mem::offset_of!(SolMlDsaVerifyParams, context_len), 56);
        assert_eq!(
            core::mem::offset_of!(SolMlDsaVerifyParams, parameter_set),
            64
        );
    }

    #[test]
    fn test_error_codes_are_stable() {
        for (code, error) in [
            (1, MlDsaVerifyError::InvalidParameterSet),
            (2, MlDsaVerifyError::InvalidSignatureLength),
            (3, MlDsaVerifyError::InvalidPublicKeyLength),
            (4, MlDsaVerifyError::ContextTooLong),
            (5, MlDsaVerifyError::InvalidSignature),
            (6, MlDsaVerifyError::ReservedContext),
        ] {
            assert_eq!(u64::from(error), code);
            assert_eq!(MlDsaVerifyError::from_u64(code), Some(error));
        }
        assert_eq!(MlDsaVerifyError::from_u64(0), None);
        assert_eq!(MlDsaVerifyError::from_u64(7), None);
    }

    #[test]
    fn test_check_lengths() {
        assert_eq!(
            check_lengths(44, 2420, 1312, 0),
            Ok(MlDsaParameterSet::MlDsa44)
        );
        assert_eq!(
            check_lengths(65, 3309, 1952, 255),
            Ok(MlDsaParameterSet::MlDsa65)
        );
        assert_eq!(
            check_lengths(87, 4627, 2592, 0),
            Ok(MlDsaParameterSet::MlDsa87)
        );
        assert_eq!(
            check_lengths(43, 2420, 1312, 0),
            Err(MlDsaVerifyError::InvalidParameterSet)
        );
        assert_eq!(
            check_lengths(44 + 256, 2420, 1312, 0),
            Err(MlDsaVerifyError::InvalidParameterSet)
        );
        assert_eq!(
            check_lengths(44, 2419, 1312, 0),
            Err(MlDsaVerifyError::InvalidSignatureLength)
        );
        assert_eq!(
            check_lengths(44, 2420, 1952, 0),
            Err(MlDsaVerifyError::InvalidPublicKeyLength)
        );
        assert_eq!(
            check_lengths(44, 2420, 1312, 256),
            Err(MlDsaVerifyError::ContextTooLong)
        );
    }

    #[test]
    fn test_cost() {
        assert_eq!(mldsa_verify_syscall_cost(0, 0), 14_400);
        assert_eq!(mldsa_verify_syscall_cost(32, 0), 14_416);
        assert_eq!(mldsa_verify_syscall_cost(33, 0), 14_416);
        // Saturating: never overflows.
        assert_eq!(
            mldsa_verify_syscall_cost(u64::MAX, u64::MAX),
            14_400 + u64::MAX / 2
        );
    }

    #[test]
    fn test_registered_public_key_layout() {
        let key = [7u8; 1312];
        let data = registered_public_key_data(MlDsaParameterSet::MlDsa44, &key).unwrap();
        assert_eq!(data.len(), 1320);
        // The key length must match the parameter set.
        assert_eq!(
            registered_public_key_data(MlDsaParameterSet::MlDsa44, &key[..1311]),
            None
        );
        assert_eq!(
            registered_public_key_data(MlDsaParameterSet::MlDsa65, &key),
            None
        );
        assert_eq!(
            registered_public_key_data(MlDsaParameterSet::MlDsa44, &[]),
            None
        );
        for parameter_set in MlDsaParameterSet::ALL {
            let key = vec![1u8; parameter_set.public_key_size()];
            let data = registered_public_key_data(parameter_set, &key).unwrap();
            assert_eq!(
                parse_registered_public_key(&data),
                Some((parameter_set, &key[..]))
            );
        }
        assert_eq!(&data[..8], &[1, 44, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_registered_public_key(&data),
            Some((MlDsaParameterSet::MlDsa44, &key[..]))
        );
        let mut bad = data.clone();
        bad[0] = 2;
        assert_eq!(parse_registered_public_key(&bad), None);
        let mut bad = data.clone();
        bad[1] = 65;
        assert_eq!(parse_registered_public_key(&bad), None);
        let mut bad = data.clone();
        bad[2] = 1;
        assert_eq!(parse_registered_public_key(&bad), None);
        assert_eq!(parse_registered_public_key(&data[..1319]), None);
        assert_eq!(parse_registered_public_key(&[]), None);
    }
}
