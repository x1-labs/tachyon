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
//! * the vote account's authorized withdrawer signs the instruction too
//!   (instruction account 2 in the client builders; checked like every
//!   withdrawer authorization of the vote program): the hot node identity
//!   key alone can never anchor a key, and so can never take identity
//!   changes and the close away from the withdrawer;
//! * the transaction has an ML-DSA precompile instruction, self-contained
//!   and single-signature, with context `x1-mldsa-identity-anchor-v1` over
//!   the expected message, at the expected level, by:
//!   - `OP_SET`: the new key (its public key gives the new commitment), and
//!     only if the account has no record for its current node identity;
//!   - `OP_ROTATE`: the anchored key (its public key gives the stored
//!     commitment);
//! * the message carries the cluster's genesis hash and the stored record's
//!   sequence and anchored slot, so a signed rotation, identity change or
//!   close is good for one change of one life of the account on one cluster
//!   only (a first set, with no stored record, is the same message in every
//!   life; landing it again needs the node identity and the withdrawer);
//! * the current vote state ends before [`RECORD_OFFSET`], so writing the
//!   record cannot overwrite it.
//!
//! The record of a set carries the slot of the set (the *anchored slot*); a
//! rotation keeps it. With the vote account address it decides which of the
//! vote accounts anchored for one node identity is the leader's primary one
//! (the earliest; see `leader_identity_anchors` in the ledger crate).
//!
//! While the vote account holds an active record (one for its current node
//! identity), the instructions that would end it need the anchored key too
//! ([`authorize_end_of_anchor`]): `UpdateValidatorIdentity` to another node
//! identity (the record is then retired, [`retire`]), and `Withdraw` of the
//! whole balance, which closes the account (zero-fill, record included).
//! With an active record these are the only ways the record can stop being
//! active: every other vote-program write stays below [`RECORD_OFFSET`]
//! (`InitializeAccount` needs an uninitialized account, which an anchored
//! one is not, and a withdraw that leaves a balance keeps the data).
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
    solana_pubkey::Pubkey,
    solana_transaction_context::{
        instruction::InstructionContext, instruction_accounts::BorrowedInstructionAccount,
    },
    solana_vote_interface::state::VoteStateVersions,
    std::collections::HashSet,
    x1_mldsa_program::identity_anchor::{
        AnchorInstruction, AnchorRecord, OP_CHANGE_IDENTITY, OP_CLOSE, OP_ROTATE, OP_SET,
        RECORD_OFFSET, RecordPosition, anchor_message, find_anchor_signature,
        vote_account_authorized_withdrawer, vote_account_node_identity,
    },
};

/// Index of the node identity in the instruction's accounts.
const NODE_IDENTITY_INDEX: u16 = 1;

pub(crate) fn process<S: std::hash::BuildHasher>(
    invoke_context: &InvokeContext,
    instruction_context: &InstructionContext,
    vote_account: &mut BorrowedInstructionAccount,
    signers: &HashSet<Pubkey, S>,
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
    let withdrawer = vote_account_authorized_withdrawer(vote_account.get_data())
        .ok_or(InstructionError::InvalidAccountData)?;
    if !signers.contains(&withdrawer) {
        return Err(InstructionError::MissingRequiredSignature);
    }
    // The record goes after the vote state; never write it over the state.
    let state_size = bincode::serialized_size(&vote_account.get_state::<VoteStateVersions>()?)
        .map_err(|_| InstructionError::InvalidAccountData)?;
    if state_size > RECORD_OFFSET as u64 {
        return Err(InstructionError::AccountDataTooSmall);
    }

    // The active record for the current node identity, if any; a retired
    // record (or one made for a previous identity) only contributes its
    // sequence (no replay).
    let stored = AnchorRecord::from_vote_account_data(vote_account.get_data());
    let current = AnchorRecord::for_identity(vote_account.get_data(), &node_identity);
    let position = RecordPosition::of(stored.as_ref());

    // Which key must have signed: the new one (set) or the anchored one
    // (rotate); a rotation keeps the anchored slot.
    let slot = invoke_context
        .environment_config
        .sysvar_cache()
        .get_clock()?
        .slot;
    let (signer_level, signer_commitment, anchored_slot) = match (ix.op, current) {
        (OP_SET, None) => (ix.level, ix.commitment, slot),
        (OP_SET, Some(_)) => return Err(InstructionError::AccountAlreadyInitialized),
        (OP_ROTATE, Some(record)) => (record.level, record.commitment, record.anchored_slot),
        (OP_ROTATE, None) => return Err(InstructionError::UninitializedAccount),
        _ => return Err(InstructionError::InvalidInstructionData),
    };
    let message = ix.message(
        &invoke_context.get_genesis_hash(),
        &vote_pubkey,
        &node_identity,
        position,
    );
    require_anchor_signature(
        invoke_context,
        signer_level,
        &message,
        &node_identity,
        &vote_pubkey,
        &signer_commitment,
    )?;

    let record = AnchorRecord {
        level: ix.level,
        retired: false,
        sequence: position.sequence.saturating_add(1),
        anchored_slot,
        node_identity,
        commitment: ix.commitment,
    };
    write_record(vote_account, &record)
}

/// `MissingRequiredSignature` unless the transaction has a self-contained
/// ML-DSA precompile instruction with context `x1-mldsa-identity-anchor-v1`
/// over `message`, at `level`, by a key whose commitment (for
/// `node_identity`, `vote_pubkey`) is `commitment`. (The precompile verifies
/// the signature itself; a transaction in which it fails does not execute.)
fn require_anchor_signature(
    invoke_context: &InvokeContext,
    level: u8,
    message: &[u8],
    node_identity: &Pubkey,
    vote_pubkey: &Pubkey,
    commitment: &[u8; 32],
) -> Result<(), InstructionError> {
    let transaction_context = &invoke_context.transaction_context;
    let precompile_id = x1_mldsa_program::id();
    for index in 0..transaction_context.get_instruction_trace_length() {
        let other = transaction_context.get_instruction_context_at_index_in_trace(index)?;
        if other.get_program_key().ok() == Some(&precompile_id)
            && find_anchor_signature(
                [other.get_instruction_data()],
                level,
                message,
                node_identity,
                vote_pubkey,
                commitment,
            )
        {
            return Ok(());
        }
    }
    Err(InstructionError::MissingRequiredSignature)
}

fn write_record(
    vote_account: &mut BorrowedInstructionAccount,
    record: &AnchorRecord,
) -> Result<(), InstructionError> {
    vote_account
        .get_data_mut()?
        .get_mut(RECORD_OFFSET..)
        .ok_or(InstructionError::InvalidAccountData)?
        .copy_from_slice(&record.encode());
    Ok(())
}

/// What ends an active anchor record.
pub(crate) enum EndOfAnchor {
    /// `UpdateValidatorIdentity` to this node identity.
    ChangeIdentity(Pubkey),
    /// `Withdraw` of the whole balance to this recipient.
    Close(Pubkey),
}

/// With `enable_mldsa_identity_anchor` active: if `vote_account` holds an
/// active record (one for its current node identity), `end` must carry the
/// anchored key's ML-DSA signature (op [`OP_CHANGE_IDENTITY`] or
/// [`OP_CLOSE`]); returns the record so that the caller can retire it.
/// `Ok(None)`: the gate is off, there is no active record, or the identity
/// "change" keeps the same node identity (nothing ends).
pub(crate) fn authorize_end_of_anchor(
    invoke_context: &InvokeContext,
    vote_account: &BorrowedInstructionAccount,
    end: EndOfAnchor,
) -> Result<Option<AnchorRecord>, InstructionError> {
    if !invoke_context
        .get_feature_set()
        .enable_mldsa_identity_anchor
    {
        return Ok(None);
    }
    let data = vote_account.get_data();
    let Some(node_identity) = vote_account_node_identity(data) else {
        return Ok(None);
    };
    let Some(record) = AnchorRecord::for_identity(data, &node_identity) else {
        return Ok(None);
    };
    let (op, subject) = match end {
        EndOfAnchor::ChangeIdentity(new) if new == node_identity => return Ok(None),
        EndOfAnchor::ChangeIdentity(new) => (OP_CHANGE_IDENTITY, new),
        EndOfAnchor::Close(recipient) => (OP_CLOSE, recipient),
    };
    let vote_pubkey = *vote_account.get_key();
    let message = anchor_message(
        op,
        &invoke_context.get_genesis_hash(),
        &vote_pubkey,
        &node_identity,
        record.level,
        &subject.to_bytes(),
        RecordPosition::of(Some(&record)),
    );
    require_anchor_signature(
        invoke_context,
        record.level,
        &message,
        &node_identity,
        &vote_pubkey,
        &record.commitment,
    )?;
    Ok(Some(record))
}

/// After an authorized node identity change: retire `record` (it keeps only
/// its sequence + 1 and is never active again).
pub(crate) fn retire(
    vote_account: &mut BorrowedInstructionAccount,
    record: AnchorRecord,
) -> Result<(), InstructionError> {
    write_record(vote_account, &record.retire())
}
