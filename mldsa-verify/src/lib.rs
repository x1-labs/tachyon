//! X1 ML-DSA (FIPS 204) signature verification: the single entry point that
//! every validator-side ML-DSA verify goes through:
//!
//! * the ML-DSA precompile (`agave-precompiles::mldsa`),
//! * the `sol_mldsa_verify` syscall (`solana-syscalls`),
//! * native ML-DSA account signers (`x1-mldsa-account::verify_mldsa_44`,
//!   used by sigverify, replay/entry verification, `Bank::verify_transaction`
//!   and RPC preflight).
//!
//! On-chain (SBF) code cannot link AWS-LC and keeps using RustCrypto directly.
//!
//! # What is verified
//!
//! Pure ML-DSA (FIPS 204 Algorithm 3, `ML-DSA.Verify`) with a context string
//! of 0..=255 bytes, i.e. the signature is checked over
//! `M' = 0x00 || len(ctx) || ctx || msg`. HashML-DSA and the "internal" /
//! external-mu interfaces are not exposed.
//!
//! [`verify`] checks the exact public key and signature lengths of the
//! parameter set and the context length before calling the backend, so both
//! backends only ever see well-sized input. Everything else (malformed hint
//! encoding, `‖z‖∞ ≥ γ1 − β`, a wrong challenge) is a plain
//! [`Error::InvalidSignature`].
//!
//! # Backend selection
//!
//! Chosen at compile time by cargo feature, deterministically:
//!
//! | features enabled            | backend    |
//! |-----------------------------|------------|
//! | `aws-lc` (the default)      | AWS-LC     |
//! | `rustcrypto` (± `aws-lc`)   | RustCrypto |
//! | neither                     | `compile_error!` |
//!
//! `rustcrypto` is never on by default, so enabling it is always an explicit
//! choice and it takes precedence over the default `aws-lc`. [`BACKEND`]
//! names the backend compiled in.
//!
//! Both backends must accept and reject exactly the same inputs: validators
//! running different backends would otherwise fork. The differential tests in
//! `tests/` check this against RustCrypto (always compiled into the tests as
//! the oracle) on random, tampered, ACVP and Wycheproof inputs.

#[cfg(not(any(feature = "aws-lc", feature = "rustcrypto")))]
compile_error!(
    "x1-mldsa-verify: no ML-DSA backend enabled; enable the `aws-lc` (default) or the \
     `rustcrypto` feature"
);

#[cfg(all(feature = "aws-lc", not(feature = "rustcrypto")))]
mod aws_lc;
#[cfg(feature = "rustcrypto")]
mod rustcrypto;

#[cfg(all(feature = "aws-lc", not(feature = "rustcrypto")))]
use aws_lc as backend;
#[cfg(feature = "rustcrypto")]
use rustcrypto as backend;

/// The backend compiled in: `"aws-lc"` or `"rustcrypto"`.
pub const BACKEND: &str = backend::NAME;

/// Maximum context string length (FIPS 204: `|ctx| ≤ 255`).
pub const MAX_CONTEXT_LEN: usize = 255;

pub const ML_DSA_44_PUBLIC_KEY_SIZE: usize = 1312;
pub const ML_DSA_44_SIGNATURE_SIZE: usize = 2420;
pub const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;
pub const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_SIZE: usize = 2592;
pub const ML_DSA_87_SIGNATURE_SIZE: usize = 4627;

/// ML-DSA parameter set (security level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Level {
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// `44`, `65` or `87`; anything else is `None`.
    pub const fn from_u8(level: u8) -> Option<Self> {
        match level {
            44 => Some(Self::MlDsa44),
            65 => Some(Self::MlDsa65),
            87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::MlDsa44 => 44,
            Self::MlDsa65 => 65,
            Self::MlDsa87 => 87,
        }
    }

    pub const fn public_key_size(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_PUBLIC_KEY_SIZE,
            Self::MlDsa65 => ML_DSA_65_PUBLIC_KEY_SIZE,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_SIZE,
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_SIZE,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_SIZE,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_SIZE,
        }
    }
}

/// Why a verification failed. Callers that only need accept/reject map every
/// variant to their single "invalid signature" error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The public key is not exactly [`Level::public_key_size`] bytes.
    InvalidPublicKeyLength,
    /// The signature is not exactly [`Level::signature_size`] bytes.
    InvalidSignatureLength,
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// The signature does not verify (including malformed encodings).
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKeyLength => "invalid ML-DSA public key length",
            Self::InvalidSignatureLength => "invalid ML-DSA signature length",
            Self::ContextTooLong => "ML-DSA context longer than 255 bytes",
            Self::InvalidSignature => "invalid ML-DSA signature",
        })
    }
}

impl std::error::Error for Error {}

/// Verify a pure ML-DSA signature `signature` by `public_key` over `message`
/// with context string `context` (FIPS 204 `ML-DSA.Verify(pk, M, sig, ctx)`).
///
/// Length checks happen in this order: public key, signature, context.
pub fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if public_key.len() != level.public_key_size() {
        return Err(Error::InvalidPublicKeyLength);
    }
    if signature.len() != level.signature_size() {
        return Err(Error::InvalidSignatureLength);
    }
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    if backend::verify(level, public_key, message, context, signature) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection() {
        #[cfg(feature = "rustcrypto")]
        assert_eq!(BACKEND, "rustcrypto");
        #[cfg(all(feature = "aws-lc", not(feature = "rustcrypto")))]
        assert_eq!(BACKEND, "aws-lc");
    }

    #[test]
    fn levels() {
        for level in Level::ALL {
            assert_eq!(Level::from_u8(level.as_u8()), Some(level));
        }
        assert_eq!(Level::from_u8(0), None);
        assert_eq!(Level::from_u8(45), None);
    }

    #[test]
    fn length_checks_come_first() {
        for level in Level::ALL {
            let pk = vec![0u8; level.public_key_size()];
            let sig = vec![0u8; level.signature_size()];
            assert_eq!(
                verify(level, &pk[1..], b"m", b"", &sig),
                Err(Error::InvalidPublicKeyLength)
            );
            assert_eq!(
                verify(level, &pk, b"m", b"", &sig[1..]),
                Err(Error::InvalidSignatureLength)
            );
            assert_eq!(
                verify(level, &pk, b"m", &[0u8; 256], &sig),
                Err(Error::ContextTooLong)
            );
            // Well-sized garbage is simply an invalid signature.
            assert_eq!(
                verify(level, &pk, b"m", &[0u8; 255], &sig),
                Err(Error::InvalidSignature)
            );
        }
    }
}
