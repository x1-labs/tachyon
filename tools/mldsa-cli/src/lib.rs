//! Client library behind `mldsa-cli`: ML-DSA (FIPS 204) key files, the X1
//! native account address derivation and v1 transaction builders.
//!
//! Layouts follow `docs/mldsa/native-accounts.md` and `docs/mldsa/DESIGN.md`.

#![allow(clippy::arithmetic_side_effects)]

pub mod derive;
pub mod key;
pub mod native;
pub mod tx;

pub use {
    derive::native_address,
    key::MlDsaKeypair,
    x1_mldsa_program::MlDsaParameterSet,
};

/// Parse a parameter-set number (44, 65 or 87).
pub fn parse_parameter_set(value: u8) -> anyhow::Result<MlDsaParameterSet> {
    MlDsaParameterSet::from_u8(value)
        .ok_or_else(|| anyhow::anyhow!("unknown ML-DSA parameter set {value} (use 44, 65 or 87)"))
}

/// Cross-implementation vectors (ML-DSA-44, seed = 0x00..0x1f). The JS SDK
/// tests assert the same values.
#[cfg(test)]
pub(crate) mod test_vectors {
    pub const NATIVE_TRANSFER_WIRE_SHA256: &str =
        "f6adafddb6ad2ebe50cf0ef8dc4649ca097a67fc408b7f63c919906eb258340b";
    pub const SEED_0_31_NATIVE_ADDRESS: &str = "5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L";
    /// Native ML-DSA-87 transfer (seed 0..31, to [3;32], 1000 lamports,
    /// blockhash [42;32]); 7487 bytes. The JS SDK builds the same bytes.
    pub const NATIVE_TRANSFER_87_WIRE_SHA256: &str =
        "78419cc7dc813ddd0b6e291d21daff248f147b70d7754c1904a858130d5112de";
    /// Native ML-DSA-87 hybrid (same inputs; Ed25519 co-signer seed [2;32],
    /// both transfer 5 lamports to [3;32]); 7601 bytes. Same bytes in JS.
    pub const NATIVE_HYBRID_87_WIRE_SHA256: &str =
        "393dba94795b53f7ea6e69cab1b82688d6fb65ed5d640b23fcc566715a9a6555";
}
