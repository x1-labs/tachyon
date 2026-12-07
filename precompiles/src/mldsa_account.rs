//! X1 native ML-DSA account auth instruction (`enable_mldsa_accounts`).
//!
//! The auth instruction (program id `MLDSAAccountAuth111111111111111111111111111`)
//! carries the ML-DSA public keys and signatures of a v1 transaction's native
//! ML-DSA signers. The signatures cover the whole transaction message, which
//! a precompile cannot see, so they are verified during signature
//! verification (TPU sigverify, replay, `Bank::verify_transaction`, RPC),
//! before fees are charged, by `x1_mldsa_account::check_transaction_signatures`.
//!
//! **Security contract.** This `verify` only re-checks the structure of the
//! instruction data and consumes no compute units. A successful auth
//! instruction is nevertheless always backed by a real ML-DSA verification,
//! because a transaction can only reach execution if:
//!
//! * it has ML-DSA signer slots: then signature verification required exactly
//!   one auth instruction, every entry matched to a marker slot, each entry's
//!   public key deriving its signer address, and every ML-DSA signature
//!   verifying over the message (with the instruction's account list empty);
//!   or
//! * it has no ML-DSA signer slot: then `Bank::check_transactions` rejects it
//!   with `SignatureFailure` if it invokes this program at all (no fee, not
//!   committed), on every path (banking stage, replay, simulation), with one
//!   exception: a transaction with an all-zero signature slot is not rejected
//!   there. An all-zero slot is neither a marker nor a valid Ed25519
//!   signature (its `R` is a small-order point, which the strict Ed25519
//!   verification used everywhere rejects), so such a transaction can never
//!   pass signature verification and never reaches execution on the banking
//!   stage or on replay with signature verification. It only executes in
//!   simulation with `sigVerify: false` (nothing is committed) and on paths
//!   that skip signature verification altogether (replay with verification
//!   disabled, test helpers such as `Bank::process_transaction`), exactly as
//!   an unsigned Ed25519 transaction would. A successful auth instruction in
//!   a simulation result is therefore not evidence of an ML-DSA signature.
//!
//! Precompile verification only runs for top-level instructions. Programs
//! should rely on the signer flag of the ML-DSA address
//! (`AccountInfo::is_signer`), not on the presence of this instruction in
//! the Instructions sysvar.

use {
    agave_feature_set::FeatureSet,
    solana_precompile_error::PrecompileError,
    x1_mldsa_account::{SCHEME_MLDSA_87, parse_auth_data},
};

pub fn verify(
    data: &[u8],
    _instruction_datas: &[&[u8]],
    feature_set: &FeatureSet,
) -> Result<(), PrecompileError> {
    let entries =
        parse_auth_data(data).map_err(|_| PrecompileError::InvalidInstructionDataSize)?;
    // X1 `enable_mldsa_87`: an ML-DSA-87 entry is structurally invalid until
    // the gate is active (as it was before the gate existed).
    if !feature_set.is_active(&agave_feature_set::enable_mldsa_87::id())
        && entries.iter().any(|entry| entry.scheme == SCHEME_MLDSA_87)
    {
        return Err(PrecompileError::InvalidInstructionDataSize);
    }
    Ok(())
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
    fn test_structure_87_behind_feature() {
        let mut data = vec![0u8; AUTH_HEADER_SIZE + x1_mldsa_account::AUTH_ENTRY_SIZE_87];
        data[..4].copy_from_slice(&[1, 1, 0, SCHEME_MLDSA_87]);
        let all = FeatureSet::all_enabled();
        assert!(verify(&data, &[], &all).is_ok());
        let mut gate_off = FeatureSet::all_enabled();
        gate_off.deactivate(&agave_feature_set::enable_mldsa_87::id());
        assert_eq!(
            verify(&data, &[], &gate_off),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        // -44 is not affected by the gate
        assert!(verify(&auth_data(), &[], &gate_off).is_ok());
        // tag 2 (ML-DSA-65) is never accepted
        let mut data65 = auth_data();
        data65[3] = 2;
        assert!(verify(&data65, &[], &all).is_err());
    }

    #[test]
    fn test_registered_behind_feature() {
        assert!(!crate::is_precompile(&id(), |_| false));
        assert!(!crate::is_precompile(&id(), |f| f != &enable_mldsa_accounts::id()));
        assert!(crate::is_precompile(&id(), |f| f == &enable_mldsa_accounts::id()));
        let mut active = FeatureSet::default();
        active.activate(&enable_mldsa_accounts::id(), 0);
        let ix = CompiledInstruction::new_from_raw_parts(0, auth_data(), vec![]);
        assert!(
            crate::verify_if_precompile(&id(), &ix, std::slice::from_ref(&ix), &active).is_ok()
        );
    }
}
