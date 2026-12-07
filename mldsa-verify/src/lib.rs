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
//! Chosen at compile time by ONE additive cargo feature and the target
//! architecture:
//!
//! | `aws-lc` feature            | `x86_64`   | any other arch (e.g. `aarch64`) |
//! |-----------------------------|------------|---------------------------------|
//! | on (the default)            | AWS-LC     | RustCrypto `ml-dsa =0.1.2`      |
//! | off (`default-features = false` everywhere in the build graph) | RustCrypto | RustCrypto |
//!
//! AWS-LC is used on `x86_64` only, where both of the code paths it can
//! dispatch to are differentially tested against RustCrypto (AVX2 and the
//! portable C path, the latter by masking AVX2 with `OPENSSL_ia32cap`). On
//! every other architecture AWS-LC would run code no test here has compared
//! (e.g. its aarch64 NEON path), so those targets keep RustCrypto **until an
//! aarch64 differential CI job exists**; `aws-lc-sys` is then not even built
//! there. Each AWS-LC process also runs a known-answer self-check at start-up
//! (see the `aws_lc` module).
//!
//! There is deliberately no "rustcrypto" feature: with cargo's feature
//! unification, an opt-in feature that *replaced* the default backend could be
//! switched on silently by any crate anywhere in the graph (or by
//! `--all-features`). Here, enabling a feature can only ever select AWS-LC
//! (the shipped backend), and RustCrypto is reachable only by turning
//! `aws-lc` off for the whole graph, i.e. by editing the workspace dependency
//! to `default-features = false`. Every feature combination compiles
//! (`cargo hack check --each-feature`, `--no-default-features`,
//! `--all-features`). [`BACKEND`] names the backend compiled in.
//!
//! Both backends must accept and reject exactly the same inputs: validators
//! running different backends would otherwise fork. The differential tests in
//! `tests/` check this against RustCrypto (always compiled into the tests as
//! the oracle) on random, tampered, ACVP and Wycheproof inputs.

// ROLLOUT PRECONDITION: x86_64 validators run AWS-LC, every other arch runs
// RustCrypto (and so do old binaries). A cluster mixing them relies on the two
// being verdict-identical (differential tests only, not a proof): no
// mixed-backend validators while any ML-DSA feature is active, unless a
// runtime gate selects the backend cluster-wide.
#[cfg(all(feature = "aws-lc", target_arch = "x86_64"))]
mod aws_lc;
#[cfg(not(all(feature = "aws-lc", target_arch = "x86_64")))]
mod rustcrypto;

#[cfg(all(feature = "aws-lc", target_arch = "x86_64"))]
use aws_lc as backend;
#[cfg(not(all(feature = "aws-lc", target_arch = "x86_64")))]
use rustcrypto as backend;

/// The backend compiled in: `"aws-lc"` or `"rustcrypto"`.
pub const BACKEND: &str = backend::NAME;

/// Run the backend's start-up checks now and return [`BACKEND`].
///
/// For AWS-LC: library init, the linked-version check and the known-answer
/// self-check (see the `aws_lc` module), each aborting the process on
/// failure. The validator calls this at boot, so a mismatched or miscompiled
/// AWS-LC stops the node before it replays or votes on anything, not at the
/// first ML-DSA transaction mid-replay. Idempotent and cheap after the first
/// call; [`verify`] also calls it (a safety net for every other binary).
/// RustCrypto has nothing to check.
pub fn init() -> &'static str {
    backend::init();
    BACKEND
}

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
    // (The AWS-LC backend runs `init` itself on every call.)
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
        #[cfg(not(all(feature = "aws-lc", target_arch = "x86_64")))]
        assert_eq!(BACKEND, "rustcrypto");
        #[cfg(all(feature = "aws-lc", target_arch = "x86_64"))]
        assert_eq!(BACKEND, "aws-lc");
    }

    #[test]
    fn init_returns_backend_and_is_idempotent() {
        assert_eq!(init(), BACKEND);
        assert_eq!(init(), BACKEND);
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
