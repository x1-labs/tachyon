//! Build the transactions that set or rotate a validator's on-chain ML-DSA
//! identity anchor (`x1_mldsa_program::identity_anchor`; vote-program
//! instruction behind `enable_mldsa_identity_anchor`), and the anchored
//! key's authorization of a node identity change or a close of an anchored
//! vote account.
//!
//! Every signed message carries the cluster's genesis hash
//! (`genesis_hash`, e.g. from the `getGenesisHash` RPC method) and the
//! position (sequence and anchored slot) of the record stored in the vote
//! account ([`RecordPosition::of`] of the record read over RPC). A set or
//! rotation must also be signed by the vote account's authorized
//! withdrawer.

pub use x1_mldsa_program::identity_anchor::{ANCHOR_CONTEXT, AnchorRecord, RecordPosition};
use {
    crate::{IdentityError, MlDsaIdentityKeypair},
    solana_instruction::Instruction,
    solana_pubkey::Pubkey,
    x1_mldsa_program::{
        MlDsaParameterSet,
        identity_anchor::{
            AnchorInstruction, MESSAGE_SIZE, OP_ROTATE, OP_SET, anchor_instructions,
            authorization_instruction, close_message, commitment, identity_change_message,
        },
    },
};

fn parameter_set(key: &MlDsaIdentityKeypair) -> Result<MlDsaParameterSet, IdentityError> {
    MlDsaParameterSet::from_u8(key.level().as_u8())
        .ok_or(IdentityError::UnsupportedLevel(key.level().as_u8()))
}

/// The anchor commitment of `key` for `node_identity` and `vote_account`.
pub fn anchor_commitment(
    key: &MlDsaIdentityKeypair,
    node_identity: &Pubkey,
    vote_account: &Pubkey,
) -> [u8; 32] {
    commitment(
        key.level().as_u8(),
        key.public_key(),
        node_identity,
        vote_account,
    )
}

/// The vote account an anchor change is for: its address, node identity and
/// authorized withdrawer (both must sign the transaction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorTarget<'a> {
    pub vote_account: &'a Pubkey,
    pub node_identity: &'a Pubkey,
    pub withdrawer: &'a Pubkey,
}

fn build(
    signer: &MlDsaIdentityKeypair,
    ix: AnchorInstruction,
    genesis_hash: &[u8; 32],
    target: AnchorTarget,
    position: RecordPosition,
) -> Result<[Instruction; 2], IdentityError> {
    let message = ix.message(
        genesis_hash,
        target.vote_account,
        target.node_identity,
        position,
    );
    let signature = signer.sign_anchor_message(&message);
    anchor_instructions(
        genesis_hash,
        target.vote_account,
        target.node_identity,
        target.withdrawer,
        &ix,
        parameter_set(signer)?,
        signer.public_key(),
        &signature,
        position,
    )
    .map_err(|_| IdentityError::Malformed("anchor instruction"))
}

/// First set: `key` signs its own commitment (proof of possession).
/// `position` is that of the vote account's stored record
/// ([`RecordPosition::of`]; zeros if it has none; a retired record keeps
/// its sequence and anchored slot).
pub fn set_anchor_instructions(
    key: &MlDsaIdentityKeypair,
    genesis_hash: &[u8; 32],
    target: AnchorTarget,
    position: RecordPosition,
) -> Result<[Instruction; 2], IdentityError> {
    let ix = AnchorInstruction {
        op: OP_SET,
        level: key.level().as_u8(),
        commitment: anchor_commitment(key, target.node_identity, target.vote_account),
    };
    build(key, ix, genesis_hash, target, position)
}

/// Rotation: the anchored key `old_key` signs the commitment of `new_key`.
pub fn rotate_anchor_instructions(
    old_key: &MlDsaIdentityKeypair,
    new_key: &MlDsaIdentityKeypair,
    genesis_hash: &[u8; 32],
    target: AnchorTarget,
    position: RecordPosition,
) -> Result<[Instruction; 2], IdentityError> {
    let ix = AnchorInstruction {
        op: OP_ROTATE,
        level: new_key.level().as_u8(),
        commitment: anchor_commitment(new_key, target.node_identity, target.vote_account),
    };
    build(old_key, ix, genesis_hash, target, position)
}

fn authorization(
    key: &MlDsaIdentityKeypair,
    message: &[u8; MESSAGE_SIZE],
) -> Result<Instruction, IdentityError> {
    let signature = key.sign_anchor_message(message);
    authorization_instruction(parameter_set(key)?, key.public_key(), &signature, message)
        .map_err(|_| IdentityError::Malformed("anchor authorization instruction"))
}

/// The ML-DSA precompile instruction by which the anchored `key` of the
/// vote account holding `record` authorizes its `UpdateValidatorIdentity`
/// to `new_node_identity`. Put it in the same transaction as the vote
/// instruction (any position).
pub fn identity_change_authorization(
    key: &MlDsaIdentityKeypair,
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    record: &AnchorRecord,
    new_node_identity: &Pubkey,
) -> Result<Instruction, IdentityError> {
    authorization(
        key,
        &identity_change_message(genesis_hash, vote_account, record, new_node_identity),
    )
}

/// The ML-DSA precompile instruction by which the anchored `key` of the
/// vote account holding `record` authorizes a `Withdraw` of its whole
/// balance (closing it) to `recipient`.
pub fn close_authorization(
    key: &MlDsaIdentityKeypair,
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    record: &AnchorRecord,
    recipient: &Pubkey,
) -> Result<Instruction, IdentityError> {
    authorization(
        key,
        &close_message(genesis_hash, vote_account, record, recipient),
    )
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::Level,
        x1_mldsa_program::identity_anchor::{AnchorInstruction, parse_self_contained},
    };

    #[test]
    fn set_and_rotate_instructions_verify() {
        let vote = Pubkey::new_from_array([1; 32]);
        let node = Pubkey::new_from_array([2; 32]);
        let old = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[3; 32]).unwrap();
        let new = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[4; 32]).unwrap();
        let genesis = [7; 32];
        let withdrawer = Pubkey::new_from_array([8; 32]);
        let target = AnchorTarget {
            vote_account: &vote,
            node_identity: &node,
            withdrawer: &withdrawer,
        };
        let anchored = RecordPosition {
            sequence: 1,
            anchored_slot: 5,
        };
        for (ixs, signer, position) in [
            (
                set_anchor_instructions(&old, &genesis, target, RecordPosition::default()).unwrap(),
                &old,
                RecordPosition::default(),
            ),
            (
                rotate_anchor_instructions(&old, &new, &genesis, target, anchored).unwrap(),
                &old,
                anchored,
            ),
        ] {
            let parsed = parse_self_contained(&ixs[0].data).unwrap();
            let ix = AnchorInstruction::decode(&ixs[1].data).unwrap();
            assert_eq!(parsed.message, ix.message(&genesis, &vote, &node, position));
            assert_eq!(parsed.public_key, signer.public_key());
            assert_eq!(parsed.context, ANCHOR_CONTEXT);
            // The precompile check: AWS-LC verifies the signature.
            let data = &ixs[0].data;
            let o = x1_mldsa_program::MlDsaSignatureOffsets::from_bytes(
                data[2..2 + x1_mldsa_program::SIGNATURE_OFFSETS_SERIALIZED_SIZE]
                    .try_into()
                    .unwrap(),
            );
            let sig = &data[usize::from(o.signature_offset)
                ..usize::from(o.signature_offset) + signer.level().signature_size()];
            assert!(
                x1_mldsa_verify::verify(
                    signer.level(),
                    signer.public_key(),
                    parsed.message,
                    ANCHOR_CONTEXT,
                    sig
                )
                .is_ok()
            );
            assert_eq!(ixs[1].accounts.len(), 3);
            assert!(ixs[1].accounts[0].is_writable && !ixs[1].accounts[0].is_signer);
            assert!(ixs[1].accounts[1].is_signer && !ixs[1].accounts[1].is_writable);
            assert_eq!(ixs[1].accounts[2].pubkey, withdrawer);
            assert!(ixs[1].accounts[2].is_signer && !ixs[1].accounts[2].is_writable);
        }
        assert_eq!(
            AnchorInstruction::decode(
                &set_anchor_instructions(&old, &genesis, target, RecordPosition::default())
                    .unwrap()[1]
                    .data
            )
            .unwrap()
            .commitment,
            anchor_commitment(&old, &node, &vote)
        );
    }

    #[test]
    fn identity_change_and_close_authorizations() {
        let vote = Pubkey::new_from_array([1; 32]);
        let node = Pubkey::new_from_array([2; 32]);
        let new_node = Pubkey::new_from_array([5; 32]);
        let genesis = [7; 32];
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[3; 32]).unwrap();
        let record = AnchorRecord {
            level: 44,
            retired: false,
            sequence: 2,
            anchored_slot: 9,
            node_identity: node,
            commitment: anchor_commitment(&key, &node, &vote),
        };
        let change =
            identity_change_authorization(&key, &genesis, &vote, &record, &new_node).unwrap();
        let close = close_authorization(&key, &genesis, &vote, &record, &new_node).unwrap();
        for (ix, message) in [
            (
                &change,
                identity_change_message(&genesis, &vote, &record, &new_node),
            ),
            (&close, close_message(&genesis, &vote, &record, &new_node)),
        ] {
            assert_eq!(ix.program_id, x1_mldsa_program::id());
            let parsed = parse_self_contained(&ix.data).unwrap();
            assert_eq!(parsed.message, message.as_slice());
            assert_eq!(parsed.context, ANCHOR_CONTEXT);
            assert!(x1_mldsa_program::identity_anchor::find_anchor_signature(
                [ix.data.as_slice()],
                44,
                &message,
                &node,
                &vote,
                &record.commitment,
            ));
        }
    }
}
