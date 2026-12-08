//! X1: the ML-DSA identity anchor instruction of the vote program
//! (`enable_mldsa_identity_anchor`).
//!
//! The bytes (record, instruction data, signed message, commitment) are
//! specified in `x1_mldsa_program::identity_anchor`. This module only
//! enforces the rules:
//!
//! * the vote account holds a V4 vote state (3,762 bytes, tag 3);
//! * instruction account 1 is the vote account's node identity and signs
//!   the transaction (the Ed25519 signature);
//! * the transaction has an ML-DSA precompile instruction, self-contained
//!   and single-signature, with context `x1-mldsa-identity-anchor-v1` over
//!   the expected message, at the expected level, by:
//!   - `OP_SET`: the new key (its public key gives the new commitment), and
//!     only if the account has no record for its current node identity;
//!   - `OP_ROTATE`: the anchored key (its public key gives the stored
//!     commitment);
//! * the message carries the record's sequence, so a signed message is good
//!   for one change only.
//!
//! The precompile verifies the ML-DSA signature (AWS-LC) as part of the same
//! transaction: if it fails, nothing of the transaction is committed. The
//! record is written to the last 128 bytes of the account, which the vote
//! state serialization never reaches.
//!
//! Cost: the vote program's flat 2,100 CU covers this instruction (a
//! SHA-256 over at most 2.7 KB and a scan of the transaction's
//! instructions); the ML-DSA verification is priced by the precompile
//! (14,400 CU for ML-DSA-44, 38,400 CU for ML-DSA-87).

use {
    solana_instruction::error::InstructionError,
    solana_program_runtime::invoke_context::InvokeContext,
    solana_transaction_context::{
        instruction::InstructionContext, instruction_accounts::BorrowedInstructionAccount,
    },
    x1_mldsa_program::identity_anchor::{
        AnchorInstruction, AnchorRecord, OP_ROTATE, OP_SET, RECORD_OFFSET, find_anchor_signature,
        vote_account_node_identity,
    },
};

/// Index of the node identity in the instruction's accounts.
const NODE_IDENTITY_INDEX: u16 = 1;

pub(crate) fn process(
    invoke_context: &InvokeContext,
    instruction_context: &InstructionContext,
    vote_account: &mut BorrowedInstructionAccount,
) -> Result<(), InstructionError> {
    let ix = AnchorInstruction::decode(instruction_context.get_instruction_data())
        .ok_or(InstructionError::InvalidInstructionData)?;
    let vote_pubkey = *vote_account.get_key();
    let node_identity = vote_account_node_identity(vote_account.get_data())
        .ok_or(InstructionError::InvalidAccountData)?;

    // The node identity signs the transaction.
    if *instruction_context.get_key_of_instruction_account(NODE_IDENTITY_INDEX)? != node_identity {
        return Err(InstructionError::InvalidArgument);
    }
    if !instruction_context.is_instruction_account_signer(NODE_IDENTITY_INDEX)? {
        return Err(InstructionError::MissingRequiredSignature);
    }

    // The record for the current node identity, if any; a record made for a
    // previous identity only contributes its sequence (no replay).
    let stored = AnchorRecord::from_vote_account_data(vote_account.get_data());
    let current = stored.filter(|r| r.node_identity == node_identity);
    let sequence = stored.map(|r| r.sequence).unwrap_or(0);

    // Which key must have signed: the new one (set) or the anchored one (rotate).
    let (signer_level, signer_commitment) = match (ix.op, current) {
        (OP_SET, None) => (ix.level, ix.commitment),
        (OP_SET, Some(_)) => return Err(InstructionError::AccountAlreadyInitialized),
        (OP_ROTATE, Some(record)) => (record.level, record.commitment),
        (OP_ROTATE, None) => return Err(InstructionError::UninitializedAccount),
        _ => return Err(InstructionError::InvalidInstructionData),
    };
    let message = ix.message(&vote_pubkey, &node_identity, sequence);

    let transaction_context = &invoke_context.transaction_context;
    let precompile_id = x1_mldsa_program::id();
    let mut found = false;
    for index in 0..transaction_context.get_instruction_trace_length() {
        let other = transaction_context.get_instruction_context_at_index_in_trace(index)?;
        if other.get_program_key().ok() == Some(&precompile_id)
            && find_anchor_signature(
                [other.get_instruction_data()],
                signer_level,
                &message,
                &node_identity,
                &vote_pubkey,
                &signer_commitment,
            )
        {
            found = true;
            break;
        }
    }
    if !found {
        return Err(InstructionError::MissingRequiredSignature);
    }

    let slot = invoke_context
        .environment_config
        .sysvar_cache()
        .get_clock()?
        .slot;
    let record = AnchorRecord {
        level: ix.level,
        sequence: sequence.saturating_add(1),
        slot,
        node_identity,
        commitment: ix.commitment,
    };
    vote_account
        .get_data_mut()?
        .get_mut(RECORD_OFFSET..)
        .ok_or(InstructionError::InvalidAccountData)?
        .copy_from_slice(&record.encode());
    Ok(())
}
