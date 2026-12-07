//! Example on-chain program for `sol_mldsa_verify`.
//!
//! It keeps an ML-DSA public key in a *registered key account* (layout in
//! `x1_mldsa_program::syscall`) and verifies signatures against it, so a
//! transaction only has to carry the signature and the message — not the
//! 1312-byte ML-DSA-44 public key that the precompile needs inline.
//!
//! Instructions (first data byte is the tag):
//!
//! * `0x00 Register`: `[0, parameter_set, public_key...]`.
//!   Accounts: `[key_account (writable, signer, owned by this program)]`. The
//!   account must have exactly `8 + public_key_len` bytes of data and must not
//!   be registered yet (its version byte is 0). A parameter set the cluster
//!   does not accept yet (ML-DSA-87 while `enable_mldsa_87` is inactive) is
//!   rejected with `Custom(1)` (`InvalidParameterSet`): for ML-DSA-87 only,
//!   Register probes `sol_mldsa_verify` with an all-zero signature, which
//!   returns `InvalidParameterSet` while the level is gated off and
//!   `InvalidSignature` otherwise. ML-DSA-44 / ML-DSA-65 registration does not
//!   call the syscall (unchanged cost). Requiring the key account's
//!   signature means nobody else can register a key into an account created
//!   in an earlier transaction (no front-running between create and register).
//! * `0x01 Verify`: `[1, signature..., message...]` (signature length implied
//!   by the registered parameter set; empty context).
//!   Accounts: `[key_account (owned by this program)]`. Fails with
//!   `Custom(code)` (the `sol_mldsa_verify` return code) unless the signature
//!   verifies.
//! * `0x02 Consume`: `[2, payload...]`, no accounts. Logs the payload length;
//!   stands in for a small consumer instruction in size / fee tests.
//!
//! A real consumer (e.g. a wallet program) would also bind the message to its own
//! state (nonce, action) and, for a hybrid policy, check an Ed25519
//! precompile instruction via the instructions sysvar.

use {
    solana_account_info::AccountInfo,
    solana_msg::msg,
    solana_program_entrypoint::entrypoint,
    solana_program_error::{ProgramError, ProgramResult},
    solana_pubkey::Pubkey,
    x1_mldsa_program::{
        MlDsaParameterSet,
        syscall::{
            MlDsaVerifyError, REGISTERED_PUBLIC_KEY_HEADER_LEN, mldsa_verify,
            parse_registered_public_key, registered_public_key_data,
        },
    },
};

entrypoint!(process_instruction);

fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (tag, rest) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    if *tag == 2 {
        msg!("consumed {} bytes", rest.len());
        return Ok(());
    }
    let key_account = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    if key_account.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    match tag {
        0 => {
            let (parameter_set, public_key) = rest
                .split_first()
                .ok_or(ProgramError::InvalidInstructionData)?;
            let parameter_set = MlDsaParameterSet::from_u8(*parameter_set)
                .ok_or(ProgramError::InvalidInstructionData)?;
            if public_key.len() != parameter_set.public_key_size() {
                return Err(ProgramError::InvalidInstructionData);
            }
            if !key_account.is_writable {
                return Err(ProgramError::InvalidAccountData);
            }
            if !key_account.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let mut data = key_account.try_borrow_mut_data()?;
            if data.len() != REGISTERED_PUBLIC_KEY_HEADER_LEN + public_key.len() {
                return Err(ProgramError::InvalidAccountData);
            }
            if data[0] != 0 {
                return Err(ProgramError::AccountAlreadyInitialized);
            }
            // Level gate probe (see the module docs), ML-DSA-87 only: refuse
            // when the syscall itself refuses the parameter set. ML-DSA-44 and
            // ML-DSA-65 registration stays as it was (no syscall call).
            if parameter_set == MlDsaParameterSet::MlDsa87
                && matches!(
                    mldsa_verify(
                        parameter_set,
                        &vec![0u8; parameter_set.signature_size()],
                        public_key,
                        &[],
                        &[],
                    ),
                    Err(MlDsaVerifyError::InvalidParameterSet)
                )
            {
                msg!("ML-DSA parameter set not enabled on this cluster");
                return Err(ProgramError::Custom(
                    MlDsaVerifyError::InvalidParameterSet as u32,
                ));
            }
            let registered = registered_public_key_data(parameter_set, public_key)
                .ok_or(ProgramError::InvalidInstructionData)?;
            data.copy_from_slice(&registered);
            msg!("ML-DSA key registered");
            Ok(())
        }
        1 => {
            let data = key_account.try_borrow_data()?;
            let (parameter_set, public_key) =
                parse_registered_public_key(&data).ok_or(ProgramError::InvalidAccountData)?;
            let (signature, message) = rest
                .split_at_checked(parameter_set.signature_size())
                .ok_or(ProgramError::InvalidInstructionData)?;
            match mldsa_verify(parameter_set, signature, public_key, message, &[]) {
                Ok(()) => {
                    msg!("ML-DSA signature verified");
                    Ok(())
                }
                Err(error) => {
                    msg!("ML-DSA verify failed: {}", error);
                    Err(ProgramError::Custom(error as u32))
                }
            }
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
