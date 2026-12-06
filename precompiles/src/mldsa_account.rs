//! X1 native ML-DSA account auth instruction (`enable_mldsa_accounts`).
//!
//! The auth instruction (program id `MLDSAAccountAuth111111111111111111111111111`)
//! carries the ML-DSA public keys and signatures of a v1 transaction's native
//! ML-DSA signers. The signatures cover the whole transaction message and are
//! verified during signature verification (sigverify / replay / bank), before
//! fees are charged, by `x1_mldsa_account::check_transaction_signatures`. At
//! execution time the instruction is a precompile that only re-checks the
//! structure of its data; it consumes no compute units.

use {
    agave_feature_set::FeatureSet, solana_precompile_error::PrecompileError,
    x1_mldsa_account::parse_auth_data,
};

pub fn verify(
    data: &[u8],
    _instruction_datas: &[&[u8]],
    _feature_set: &FeatureSet,
) -> Result<(), PrecompileError> {
    parse_auth_data(data)
        .map(|_| ())
        .map_err(|_| PrecompileError::InvalidInstructionDataSize)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_feature_set::enable_mldsa_accounts,
        solana_message::compiled_instruction::CompiledInstruction,
        x1_mldsa_account::{AUTH_ENTRY_SIZE, AUTH_HEADER_SIZE, id},
    };

    fn auth_data() -> Vec<u8> {
        let mut data = vec![0u8; AUTH_HEADER_SIZE + AUTH_ENTRY_SIZE];
        data[..4].copy_from_slice(&[1, 1, 0, 1]);
        data
    }

    #[test]
    fn test_structure() {
        let all = FeatureSet::all_enabled();
        assert!(verify(&auth_data(), &[], &all).is_ok());
        let mut bad = auth_data();
        bad.pop();
        assert!(verify(&bad, &[], &all).is_err());
        assert!(verify(&[], &[], &all).is_err());
    }

    #[test]
    fn test_registered_behind_feature() {
        assert!(!crate::is_precompile(&id(), |_| false));
        assert!(!crate::is_precompile(&id(), |f| f != &enable_mldsa_accounts::id()));
        assert!(crate::is_precompile(&id(), |f| f == &enable_mldsa_accounts::id()));
        let mut active = FeatureSet::default();
        active.activate(&enable_mldsa_accounts::id(), 0);
        let ix = CompiledInstruction::new_from_raw_parts(0, auth_data(), vec![]);
        assert!(crate::verify_if_precompile(&id(), &ix, &[ix.clone()], &active).is_ok());
    }
}
