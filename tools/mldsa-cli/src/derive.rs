//! Address derivations from `notes/INTERFACES.md` ("Hash / address
//! derivation"). Domain-separated so a vault PDA and a native ML-DSA account
//! address never coincide in meaning.

use {
    sha2::{Digest, Sha256},
    solana_pubkey::Pubkey,
};

/// ML-DSA vault program id (agent C).
pub const VAULT_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm");
/// First PDA seed of a vault.
pub const VAULT_SEED_PREFIX: &[u8] = b"mldsa-vault";
/// Domain separator of the native ML-DSA account address.
pub const NATIVE_ADDRESS_DOMAIN: &[u8] = b"x1-mldsa-account-v1";

/// `sha256(parameter_set_byte || mldsa_pubkey)`, the second vault PDA seed.
pub fn vault_seed_hash(parameter_set: u8, mldsa_pubkey: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([parameter_set]);
    h.update(mldsa_pubkey);
    h.finalize().into()
}

/// Vault PDA: seeds `[b"mldsa-vault", sha256(parameter_set || pubkey)]`
/// under [`VAULT_PROGRAM_ID`] (or `program_id`, if given).
pub fn vault_pda_with_program(
    program_id: &Pubkey,
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> (Pubkey, u8) {
    let hash = vault_seed_hash(parameter_set, mldsa_pubkey);
    Pubkey::find_program_address(&[VAULT_SEED_PREFIX, &hash], program_id)
}

/// Vault PDA under the fixed vault program id.
pub fn vault_pda(parameter_set: u8, mldsa_pubkey: &[u8]) -> (Pubkey, u8) {
    vault_pda_with_program(&VAULT_PROGRAM_ID, parameter_set, mldsa_pubkey)
}

/// Native ML-DSA account address:
/// `sha256(b"x1-mldsa-account-v1" || parameter_set || pubkey)[0..32]`.
pub fn native_address(parameter_set: u8, mldsa_pubkey: &[u8]) -> Pubkey {
    let mut h = Sha256::new();
    h.update(NATIVE_ADDRESS_DOMAIN);
    h.update([parameter_set]);
    h.update(mldsa_pubkey);
    Pubkey::new_from_array(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use {super::*, crate::MlDsaKeypair, x1_mldsa_program::MlDsaParameterSet};

    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    #[test]
    fn vault_pda_matches_spec() {
        let pk = vec![9u8; 1312];
        let (pda, bump) = vault_pda(44, &pk);
        let hash = sha256(&[&[44u8], &pk]);
        assert_eq!(vault_seed_hash(44, &pk), hash);
        let expect =
            Pubkey::create_program_address(&[b"mldsa-vault", &hash, &[bump]], &VAULT_PROGRAM_ID)
                .unwrap();
        assert_eq!(pda, expect);
        assert!(!pda.is_on_curve());
        // Parameter set byte is part of the hash.
        assert_ne!(vault_pda(65, &pk).0, pda);
    }

    #[test]
    fn native_address_matches_spec() {
        let pk = vec![9u8; 1312];
        let addr = native_address(44, &pk);
        let expect = sha256(&[b"x1-mldsa-account-v1", &[44u8], &pk]);
        assert_eq!(addr.to_bytes(), expect);
        assert_ne!(native_address(65, &pk), addr);
    }

    #[test]
    fn vault_and_native_differ() {
        let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [3u8; 32]);
        let pk = kp.public_key();
        assert_ne!(vault_pda(44, &pk).0, native_address(44, &pk));
    }

    /// Fixed vectors so the JS SDK (and other agents) can cross-check.
    /// seed = 0x00..0x1f, ML-DSA-44.
    #[test]
    fn derivation_vectors() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
        let pk = kp.public_key();
        let (pda, bump) = vault_pda(44, &pk);
        println!("pk_sha256    = {}", hex::encode(sha256(&[&pk])));
        println!("vault_pda    = {pda} bump {bump}");
        println!("native_addr  = {}", native_address(44, &pk));
        assert_eq!(
            pda,
            crate::test_vectors::SEED_0_31_VAULT_PDA.parse().unwrap()
        );
        assert_eq!(
            native_address(44, &pk),
            crate::test_vectors::SEED_0_31_NATIVE_ADDRESS
                .parse()
                .unwrap()
        );
    }
}
