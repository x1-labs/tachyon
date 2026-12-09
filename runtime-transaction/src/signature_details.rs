use {solana_pubkey::Pubkey, solana_svm_transaction::instruction::SVMInstruction};

const FILTER_SIZE: usize = u8::MAX as usize + 1;

pub struct PrecompileSignatureDetails {
    pub num_secp256k1_instruction_signatures: u64,
    pub num_ed25519_instruction_signatures: u64,
    pub num_secp256r1_instruction_signatures: u64,
    /// Number of ML-DSA (FIPS 204) precompile signatures. Tracked separately
    /// because `solana_message::TransactionSignatureDetails` has no slot for it.
    pub num_mldsa_instruction_signatures: u64,
    /// Number of native ML-DSA account signer entries declared by
    /// `MLDSAAccountAuth` instructions (first data byte). Kept separate from
    /// the precompile count because it is only priced while
    /// `enable_mldsa_accounts` is active (the cost model gates it).
    pub num_mldsa_account_signatures: u64,
    /// The ML-DSA-87 records (parameter set 87) among
    /// `num_mldsa_instruction_signatures` (X1 `enable_mldsa_87` pricing).
    pub num_mldsa_87_instruction_signatures: u64,
    /// The ML-DSA-87 entries among `num_mldsa_account_signatures`.
    pub num_mldsa_87_account_signatures: u64,
}

pub(crate) struct PrecompileSignatureDetailsBuilder {
    filter: SignatureDetailsFilter,
    value: PrecompileSignatureDetails,
}

impl Default for PrecompileSignatureDetailsBuilder {
    fn default() -> Self {
        Self {
            filter: SignatureDetailsFilter::new(),
            value: PrecompileSignatureDetails {
                num_secp256k1_instruction_signatures: 0,
                num_ed25519_instruction_signatures: 0,
                num_secp256r1_instruction_signatures: 0,
                num_mldsa_instruction_signatures: 0,
                num_mldsa_account_signatures: 0,
                num_mldsa_87_instruction_signatures: 0,
                num_mldsa_87_account_signatures: 0,
            },
        }
    }
}

impl PrecompileSignatureDetailsBuilder {
    pub fn process_instruction(&mut self, program_id: &Pubkey, instruction: &SVMInstruction) {
        let program_id_index = instruction.program_id_index;
        match self.filter.is_signature(program_id_index, program_id) {
            ProgramIdStatus::NotSignature => {}
            ProgramIdStatus::Secp256k1 => {
                self.value.num_secp256k1_instruction_signatures = self
                    .value
                    .num_secp256k1_instruction_signatures
                    .wrapping_add(get_num_signatures_in_instruction(instruction));
            }
            ProgramIdStatus::Ed25519 => {
                self.value.num_ed25519_instruction_signatures = self
                    .value
                    .num_ed25519_instruction_signatures
                    .wrapping_add(get_num_signatures_in_instruction(instruction));
            }
            ProgramIdStatus::Secp256r1 => {
                self.value.num_secp256r1_instruction_signatures = self
                    .value
                    .num_secp256r1_instruction_signatures
                    .wrapping_add(get_num_signatures_in_instruction(instruction));
            }
            ProgramIdStatus::MlDsa => {
                // Capped at the precompile's per-instruction maximum (8).
                self.value.num_mldsa_instruction_signatures = self
                    .value
                    .num_mldsa_instruction_signatures
                    .wrapping_add(x1_mldsa_program::num_counted_signatures(instruction.data));
                self.value.num_mldsa_87_instruction_signatures = self
                    .value
                    .num_mldsa_87_instruction_signatures
                    .wrapping_add(x1_mldsa_program::num_mldsa_87_signatures(instruction.data));
            }
            ProgramIdStatus::MlDsaAccount => {
                // Per-transaction total capped at MAX_AUTH_ENTRIES, same as
                // the fee model.
                let count = x1_mldsa_account::AuthSignatureCount {
                    total: self.value.num_mldsa_account_signatures,
                    mldsa_87: self.value.num_mldsa_87_account_signatures,
                }
                .add_auth_data(instruction.data);
                self.value.num_mldsa_account_signatures = count.total;
                self.value.num_mldsa_87_account_signatures = count.mldsa_87;
            }
        }
    }

    pub fn build(self) -> PrecompileSignatureDetails {
        self.value
    }
}

/// Get transaction signature details.
pub fn get_precompile_signature_details<'a>(
    instructions: impl Iterator<Item = (&'a Pubkey, SVMInstruction<'a>)>,
) -> PrecompileSignatureDetails {
    let mut builder = PrecompileSignatureDetailsBuilder::default();
    for (program_id, instruction) in instructions {
        builder.process_instruction(program_id, &instruction);
    }
    builder.build()
}

#[inline]
fn get_num_signatures_in_instruction(instruction: &SVMInstruction) -> u64 {
    u64::from(instruction.data.first().copied().unwrap_or(0))
}

#[derive(Copy, Clone)]
enum ProgramIdStatus {
    NotSignature,
    Secp256k1,
    Ed25519,
    Secp256r1,
    MlDsa,
    MlDsaAccount,
}

struct SignatureDetailsFilter {
    // array of slots for all possible u8 program_id_index values,
    // each slot indicates if a program_id_index has not been checked, or is
    // already checked with result that can be reused.
    flags: [Option<ProgramIdStatus>; FILTER_SIZE],
}

impl SignatureDetailsFilter {
    #[inline]
    fn new() -> Self {
        Self {
            flags: [None; FILTER_SIZE],
        }
    }

    #[inline]
    fn is_signature(&mut self, index: u8, program_id: &Pubkey) -> ProgramIdStatus {
        let flag = &mut self.flags[usize::from(index)];
        match flag {
            Some(status) => *status,
            None => {
                *flag = Some(Self::check_program_id(program_id));
                *flag.as_ref().unwrap()
            }
        }
    }

    #[inline]
    fn check_program_id(program_id: &Pubkey) -> ProgramIdStatus {
        if program_id == &solana_sdk_ids::secp256k1_program::ID {
            ProgramIdStatus::Secp256k1
        } else if program_id == &solana_sdk_ids::ed25519_program::ID {
            ProgramIdStatus::Ed25519
        } else if program_id == &solana_sdk_ids::secp256r1_program::ID {
            ProgramIdStatus::Secp256r1
        } else if program_id == &x1_mldsa_program::ID {
            ProgramIdStatus::MlDsa
        } else if program_id == &x1_mldsa_account::ID {
            // Native ML-DSA account signers (auth instruction, first data
            // byte = number of entries). Counted separately: the cost model
            // prices these only while `enable_mldsa_accounts` is active.
            ProgramIdStatus::MlDsaAccount
        } else {
            ProgramIdStatus::NotSignature
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // simple convenience function so avoid having inconsistent program_id and program_id_index
    fn make_instruction<'a>(
        program_ids: &'a [Pubkey],
        program_id_index: u8,
        data: &'a [u8],
    ) -> (&'a Pubkey, SVMInstruction<'a>) {
        (
            &program_ids[program_id_index as usize],
            SVMInstruction {
                program_id_index,
                accounts: &[],
                data,
            },
        )
    }

    #[test]
    fn test_get_signature_details_no_instructions() {
        let instructions = std::iter::empty();
        let signature_details = get_precompile_signature_details(instructions);

        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 0);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 0);
    }

    #[test]
    fn test_get_signature_details_no_sigs_unique() {
        let program_ids = [Pubkey::new_unique(), Pubkey::new_unique()];
        let instructions = [
            make_instruction(&program_ids, 0, &[]),
            make_instruction(&program_ids, 1, &[]),
        ];

        let signature_details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 0);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 0);
    }

    #[test]
    fn test_get_signature_details_signatures_mixed() {
        let program_ids = [
            Pubkey::new_unique(),
            solana_sdk_ids::secp256k1_program::ID,
            solana_sdk_ids::ed25519_program::ID,
            solana_sdk_ids::secp256r1_program::ID,
        ];
        let instructions = [
            make_instruction(&program_ids, 1, &[5]),
            make_instruction(&program_ids, 2, &[3]),
            make_instruction(&program_ids, 3, &[4]),
            make_instruction(&program_ids, 0, &[]),
            make_instruction(&program_ids, 2, &[2]),
            make_instruction(&program_ids, 1, &[1]),
            make_instruction(&program_ids, 0, &[]),
            make_instruction(&program_ids, 3, &[3]),
        ];

        let signature_details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 6);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 5);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures, 7);
        assert_eq!(signature_details.num_mldsa_instruction_signatures, 0);
    }

    #[test]
    fn test_get_signature_details_missing_num_signatures() {
        let program_ids = [
            solana_sdk_ids::secp256k1_program::ID,
            solana_sdk_ids::ed25519_program::ID,
            solana_sdk_ids::secp256r1_program::ID,
        ];
        let instructions = [
            make_instruction(&program_ids, 0, &[]),
            make_instruction(&program_ids, 1, &[]),
        ];

        let signature_details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 0);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 0);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures, 0);
    }

    #[test]
    fn test_get_signature_details_program_id_index_above_packet_static_account_limit() {
        let mut program_ids = vec![Pubkey::new_unique(); FILTER_SIZE];
        program_ids[38] = solana_sdk_ids::secp256k1_program::ID;
        program_ids[63] = solana_sdk_ids::ed25519_program::ID;
        program_ids[u8::MAX as usize] = solana_sdk_ids::secp256r1_program::ID;

        let instructions = [
            make_instruction(&program_ids, 38, &[2]),
            make_instruction(&program_ids, 63, &[3]),
            make_instruction(&program_ids, u8::MAX, &[4]),
        ];

        let signature_details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 2);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 3);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures, 4);
    }

    #[test]
    fn test_get_signature_details_mldsa_account_auth() {
        let program_ids = [x1_mldsa_account::ID, x1_mldsa_program::ID];
        let instructions = [
            make_instruction(&program_ids, 0, &[1, 1]),
            make_instruction(&program_ids, 1, &[2, 0]),
            // a raw count above MAX_AUTH_ENTRIES (1) is capped; 0 stays 0
            make_instruction(&program_ids, 0, &[255]),
            make_instruction(&program_ids, 0, &[0]),
        ];
        let signature_details = get_precompile_signature_details(instructions.into_iter());
        // The auth instruction is not a precompile signature: it has its own
        // counter, priced by the cost model only with the feature active.
        assert_eq!(signature_details.num_mldsa_instruction_signatures, 2);
        // per-transaction cap: at most MAX_AUTH_ENTRIES (1) in total
        assert_eq!(signature_details.num_mldsa_account_signatures, 1);
    }

    #[test]
    fn test_get_signature_details_mldsa() {
        let program_ids = [
            Pubkey::new_unique(),
            x1_mldsa_program::ID,
            solana_sdk_ids::ed25519_program::ID,
        ];
        let instructions = [
            make_instruction(&program_ids, 1, &[1, 0]),
            make_instruction(&program_ids, 2, &[2]),
            make_instruction(&program_ids, 0, &[9]),
            make_instruction(&program_ids, 1, &[3]),
            // missing num_signatures counts as zero
            make_instruction(&program_ids, 1, &[]),
        ];

        let signature_details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(signature_details.num_mldsa_instruction_signatures, 4);
        assert_eq!(signature_details.num_ed25519_instruction_signatures, 2);
        assert_eq!(signature_details.num_secp256k1_instruction_signatures, 0);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures, 0);
    }

    #[test]
    fn test_get_signature_details_mldsa_87() {
        let program_ids = [x1_mldsa_program::ID, x1_mldsa_account::ID];
        let record = |level: u8| {
            x1_mldsa_program::MlDsaSignatureOffsets {
                parameter_set: level,
                ..Default::default()
            }
            .to_bytes()
        };
        let mut precompile = vec![2u8, 0];
        precompile.extend_from_slice(&record(87));
        precompile.extend_from_slice(&record(44));
        let mut precompile87 = vec![1u8, 0];
        precompile87.extend_from_slice(&record(87));
        let auth87 = [1u8, 1, 0, x1_mldsa_account::SCHEME_MLDSA_87];
        let auth44 = [1u8, 1, 0, x1_mldsa_account::SCHEME_MLDSA_44];
        let instructions = [
            make_instruction(&program_ids, 0, &precompile),
            make_instruction(&program_ids, 0, &precompile87),
            make_instruction(&program_ids, 1, &auth87),
            // a second auth instruction is not counted (one signer per tx)
            make_instruction(&program_ids, 1, &auth44),
        ];
        let details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(details.num_mldsa_instruction_signatures, 3);
        assert_eq!(details.num_mldsa_87_instruction_signatures, 2);
        assert_eq!(details.num_mldsa_account_signatures, 1);
        assert_eq!(details.num_mldsa_87_account_signatures, 1);

        let instructions = [
            make_instruction(&program_ids, 1, &auth44),
            make_instruction(&program_ids, 1, &auth87),
        ];
        let details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(details.num_mldsa_account_signatures, 1);
        assert_eq!(details.num_mldsa_87_account_signatures, 0);
    }

    /// The counted ML-DSA precompile signatures are capped per instruction
    /// at the precompile maximum (8); the precompile rejects more.
    #[test]
    fn test_get_signature_details_mldsa_capped_per_instruction() {
        assert_eq!(x1_mldsa_program::MAX_SIGNATURES_PER_INSTRUCTION, 8);
        let program_ids = [x1_mldsa_program::ID];
        let mut all_87 = vec![255u8, 0];
        for _ in 0..255 {
            all_87.extend_from_slice(
                &x1_mldsa_program::MlDsaSignatureOffsets {
                    parameter_set: 87,
                    ..Default::default()
                }
                .to_bytes(),
            );
        }
        let instructions = [
            make_instruction(&program_ids, 0, &[255]),
            make_instruction(&program_ids, 0, &[9]),
            make_instruction(&program_ids, 0, &[8]),
            make_instruction(&program_ids, 0, &all_87),
        ];
        let details = get_precompile_signature_details(instructions.into_iter());
        assert_eq!(details.num_mldsa_instruction_signatures, 4 * 8);
        assert_eq!(details.num_mldsa_87_instruction_signatures, 8);
    }
}
