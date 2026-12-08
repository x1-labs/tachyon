//! Build the transactions that set or rotate a validator's on-chain ML-DSA
//! identity anchor (`x1_mldsa_program::identity_anchor`; vote-program
//! instruction behind `enable_mldsa_identity_anchor`).

use {
    crate::{IdentityError, MlDsaIdentityKeypair},
    solana_instruction::Instruction,
    solana_pubkey::Pubkey,
    x1_mldsa_program::{
        MlDsaParameterSet,
        identity_anchor::{AnchorInstruction, OP_ROTATE, OP_SET, anchor_instructions, commitment},
    },
};

pub use x1_mldsa_program::identity_anchor::{ANCHOR_CONTEXT, AnchorRecord};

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

fn build(
    signer: &MlDsaIdentityKeypair,
    ix: AnchorInstruction,
    vote_account: &Pubkey,
    node_identity: &Pubkey,
    sequence: u64,
) -> Result<[Instruction; 2], IdentityError> {
    let message = ix.message(vote_account, node_identity, sequence);
    let signature = signer.sign_anchor_message(&message);
    anchor_instructions(
        vote_account,
        node_identity,
        &ix,
        parameter_set(signer)?,
        signer.public_key(),
        &signature,
        sequence,
    )
    .map_err(|_| IdentityError::Malformed("anchor instruction"))
}

/// First set: `key` signs its own commitment (proof of possession).
/// `sequence` is the vote account's current record sequence (0 if it has
/// none; a record made for a previous node identity keeps its sequence).
pub fn set_anchor_instructions(
    key: &MlDsaIdentityKeypair,
    vote_account: &Pubkey,
    node_identity: &Pubkey,
    sequence: u64,
) -> Result<[Instruction; 2], IdentityError> {
    let ix = AnchorInstruction {
        op: OP_SET,
        level: key.level().as_u8(),
        commitment: anchor_commitment(key, node_identity, vote_account),
    };
    build(key, ix, vote_account, node_identity, sequence)
}

/// Rotation: the anchored key `old_key` signs the commitment of `new_key`.
pub fn rotate_anchor_instructions(
    old_key: &MlDsaIdentityKeypair,
    new_key: &MlDsaIdentityKeypair,
    vote_account: &Pubkey,
    node_identity: &Pubkey,
    sequence: u64,
) -> Result<[Instruction; 2], IdentityError> {
    let ix = AnchorInstruction {
        op: OP_ROTATE,
        level: new_key.level().as_u8(),
        commitment: anchor_commitment(new_key, node_identity, vote_account),
    };
    build(old_key, ix, vote_account, node_identity, sequence)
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
        for (ixs, signer, sequence) in [
            (
                set_anchor_instructions(&old, &vote, &node, 0).unwrap(),
                &old,
                0,
            ),
            (
                rotate_anchor_instructions(&old, &new, &vote, &node, 1).unwrap(),
                &old,
                1,
            ),
        ] {
            let parsed = parse_self_contained(&ixs[0].data).unwrap();
            let ix = AnchorInstruction::decode(&ixs[1].data).unwrap();
            assert_eq!(parsed.message, ix.message(&vote, &node, sequence));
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
            assert_eq!(ixs[1].accounts.len(), 2);
            assert!(ixs[1].accounts[0].is_writable && !ixs[1].accounts[0].is_signer);
            assert!(ixs[1].accounts[1].is_signer && !ixs[1].accounts[1].is_writable);
        }
        assert_eq!(
            AnchorInstruction::decode(
                &set_anchor_instructions(&old, &vote, &node, 0).unwrap()[1].data
            )
            .unwrap()
            .commitment,
            anchor_commitment(&old, &node, &vote)
        );
    }
}
