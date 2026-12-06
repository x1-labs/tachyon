//! Client library behind `mldsa-cli`: ML-DSA (FIPS 204) key files, the X1
//! address derivations, vault message packing and v1 transaction builders.
//!
//! All layouts follow `notes/INTERFACES.md` of the ML-DSA effort (vault PDA,
//! native ML-DSA account address, registered public-key account, vault
//! account and vault signed message).

#![allow(clippy::arithmetic_side_effects)]

pub mod derive;
pub mod key;
pub mod tx;
pub mod vault;

pub use {
    derive::{native_address, vault_pda, vault_seed_hash},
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
    pub const SEED_0_31_VAULT_PDA: &str = "BA62SPD7MHoDXByAyuQspM2GYZSHwVKbwrjNXEACc5Af";
    pub const SEED_0_31_NATIVE_ADDRESS: &str = "34V9zBKdKLT65kXa6iRgzWTkzqegoWi4VpUbrp9Rrj2p";
}
