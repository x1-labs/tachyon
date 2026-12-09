//! X1 ML-DSA identity anchor: the durable, on-chain commitment to a
//! validator's ML-DSA identity key, stored in its vote account.
//!
//! This module is the single specification of the bytes; the vote program
//! writes the record, the validator (replay, identity service) reads it. It
//! has no cryptographic dependency beyond SHA-256: the ML-DSA signature that
//! authorizes a change is verified by the ML-DSA precompile
//! ([`crate::id`]) in the same transaction, and the vote program only checks
//! that such a precompile instruction is present with the expected public
//! key, context and message (see [`find_anchor_signature`]).
//!
//! # Commitment
//!
//! ```text
//! commitment = SHA-256( COMMITMENT_DOMAIN || level (u8: 44 or 87)
//!                       || ML-DSA public key || node identity (32) || vote account (32) )
//! ```
//!
//! # Record (128 bytes at offset [`RECORD_OFFSET`] = 3,634 of the 3,762-byte vote account)
//!
//! | bytes    | field |
//! |----------|-------|
//! | 0..8     | magic `X1MLDSAI` |
//! | 8        | record version (2) |
//! | 9        | level (44 or 87) |
//! | 10       | state: 0 active, 1 retired (the node identity was changed) |
//! | 11..16   | zero |
//! | 16..24   | sequence (u64 LE): 1 for the first set, +1 for every change |
//! | 24..32   | anchored slot (u64 LE): slot of the set for this node identity; a rotation keeps it |
//! | 32..64   | node identity the commitment was made for |
//! | 64..96   | commitment |
//! | 96..128  | check = SHA-256(`RECORD_DOMAIN` \|\| bytes 0..96) |
//!
//! VoteStateV4 is serialized from offset 0 and is at most ~2.4 KB (31
//! lockouts, 64 epoch credits, at most 6 authorized voters), so the vote
//! program never writes these bytes when it updates the vote state. A record
//! is only read from an account whose state is V4 (tag 3), and only if the
//! magic, version, level, state, zero bytes and check hash are all right:
//! leftover bytes of an older (V3) serialization in the same place are
//! ignored.
//!
//! A record is *active* for a node identity if it is not retired, was made
//! for that identity, and the vote account's node identity is that identity
//! ([`AnchorRecord::for_identity`]). When the vote account's node identity
//! is changed (which then needs the anchored key, see below) the record is
//! retired: it keeps only its sequence, so an old message cannot be replayed,
//! and it can never become active again, even if the account is pointed back
//! to the old identity.
//!
//! # Instruction (vote program, instruction data, 38 bytes)
//!
//! `tag (u32 LE, `[`INSTRUCTION_TAG`]`) || op (u8) || level (u8) || commitment (32)`;
//! accounts: `[0] vote account (writable)`, `[1] node identity (signer)`,
//! `[2] the vote account's authorized withdrawer (signer)`. Both a set and a
//! rotation need the node identity's and the withdrawer's signatures as well
//! as the ML-DSA signature, so the hot node identity key alone can never
//! anchor a key (and so take identity changes away from the withdrawer).
//!
//! * `op = 0` ([`OP_SET`]): first set, or a set over a retired record. The
//!   ML-DSA signature must be by the new key: the precompile's public key
//!   must give `commitment`.
//! * `op = 1` ([`OP_ROTATE`]): replace the commitment. The ML-DSA signature
//!   must be by the anchored key (the precompile's public key must give the
//!   stored commitment); `level` and `commitment` describe the new key.
//!
//! The tag is not a `VoteInstruction` variant (those are 0..=19), so before
//! `enable_mldsa_identity_anchor` the vote program rejects it exactly like
//! any unknown instruction (`InvalidInstructionData`).
//!
//! # Node identity change and close of an anchored vote account
//!
//! While the vote account has an active record, the two vote-program
//! instructions that end it also need the anchored key's ML-DSA signature
//! (a precompile instruction in the same transaction, as above):
//!
//! * `UpdateValidatorIdentity` to another node identity: op
//!   [`OP_CHANGE_IDENTITY`], subject = the new node identity. The record is
//!   then retired.
//! * `Withdraw` of the whole balance (which zero-fills and closes the
//!   account, record included): op [`OP_CLOSE`], subject = the recipient.
//!
//! These ops exist only in the signed message, never in anchor instruction
//! data.
//!
//! # Signed message (ML-DSA precompile, context [`ANCHOR_CONTEXT`], 147 bytes)
//!
//! `version (3) || op || genesis hash (32) || vote account (32) ||
//! node identity (32) || level || subject (32) || sequence (u64 LE) ||
//! anchored slot (u64 LE)`:
//!
//! * the genesis hash binds the message to one cluster;
//! * `level` and `subject` are the new key's level and commitment for
//!   [`OP_SET`] and [`OP_ROTATE`], the anchored key's level and the new node
//!   identity or the recipient for [`OP_CHANGE_IDENTITY`] and [`OP_CLOSE`];
//! * `sequence` and `anchored slot` are those of the record stored in the
//!   account (active or retired; both 0 if there is none):
//!   [`RecordPosition`]. The sequence orders the changes within one life of
//!   the account; the anchored slot tells two lives of the same address
//!   apart, since a close zero-fills the account and the sequence then
//!   starts again from 0.
//!
//! A signed rotation, identity change or close is therefore valid for exactly
//! one change of one life of one vote account on one cluster and cannot be
//! replayed, also not on a vote account re-created at the same address. A
//! signed **first set** (no record: sequence 0, anchored slot 0) is the same
//! message in every life of the account, so it can be landed again on a
//! re-created account; it still needs the node identity's and the
//! withdrawer's Ed25519 signatures again, so its impact is that of the
//! documented anchor-first lockout (an Ed25519 forger can anchor a key of
//! its own on any unanchored account anyway).

use {
    crate::{
        CURRENT_INSTRUCTION_INDEX, DATA_START, MlDsaParameterSet, MlDsaSignatureOffsets,
        SIGNATURE_OFFSETS_SERIALIZED_SIZE, SIGNATURE_OFFSETS_START,
    },
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    solana_sha256_hasher::hashv,
};

/// The vote program (`Vote111111111111111111111111111111111111111`).
pub const VOTE_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("Vote111111111111111111111111111111111111111");

/// FIPS 204 context of the ML-DSA signature that authorizes an anchor change.
pub const ANCHOR_CONTEXT: &[u8] = b"x1-mldsa-identity-anchor-v1";
/// Domain tag of the key commitment.
pub const COMMITMENT_DOMAIN: &[u8] = b"x1-mldsa-identity-anchor-commitment-v1";
/// Domain tag of the record check hash.
pub const RECORD_DOMAIN: &[u8] = b"x1-mldsa-identity-anchor-record-v1";

/// Size of a vote account (`VoteStateV4::size_of()`).
pub const VOTE_ACCOUNT_SIZE: usize = 3762;
/// Size of the anchor record.
pub const RECORD_SIZE: usize = 128;
/// Offset of the anchor record in the vote account (its last 128 bytes).
pub const RECORD_OFFSET: usize = VOTE_ACCOUNT_SIZE - RECORD_SIZE;
/// Record magic.
pub const RECORD_MAGIC: [u8; 8] = *b"X1MLDSAI";
/// Record version.
pub const RECORD_VERSION: u8 = 2;
/// Record state byte: active.
pub const RECORD_ACTIVE: u8 = 0;
/// Record state byte: retired (the vote account's node identity changed).
pub const RECORD_RETIRED: u8 = 1;
/// `VoteStateVersions` tag of VoteStateV4 (u32 LE at offset 0).
pub const VOTE_STATE_V4_TAG: u32 = 3;

/// Vote-program instruction tag ("AI1X" as little-endian bytes); not a
/// `VoteInstruction` variant.
pub const INSTRUCTION_TAG: u32 = 0x5831_4941;
/// Instruction data size.
pub const INSTRUCTION_DATA_SIZE: usize = 4 + 1 + 1 + 32;
/// First set (signed by the new key).
pub const OP_SET: u8 = 0;
/// Rotation (signed by the anchored key).
pub const OP_ROTATE: u8 = 1;
/// Signed-message op (not an instruction op): `UpdateValidatorIdentity` of
/// an anchored vote account, signed by the anchored key.
pub const OP_CHANGE_IDENTITY: u8 = 2;
/// Signed-message op (not an instruction op): `Withdraw` of the whole
/// balance of an anchored vote account, signed by the anchored key.
pub const OP_CLOSE: u8 = 3;

/// Signed message version (2: with the genesis hash; 3: with the anchored
/// slot).
pub const MESSAGE_VERSION: u8 = 3;
/// Signed message size.
pub const MESSAGE_SIZE: usize = 1 + 1 + 32 + 32 + 32 + 1 + 32 + 8 + 8;

/// What a signed message binds of the record stored in the vote account:
/// its sequence and anchored slot (both 0 if there is none). See the module
/// docs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordPosition {
    pub sequence: u64,
    pub anchored_slot: u64,
}

impl RecordPosition {
    /// The position of the stored record (active or retired), if any.
    pub fn of(stored: Option<&AnchorRecord>) -> Self {
        stored.map_or_else(Self::default, |record| Self {
            sequence: record.sequence,
            anchored_slot: record.anchored_slot,
        })
    }
}

/// The message the ML-DSA key signs (see the module docs).
pub fn anchor_message(
    op: u8,
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    node_identity: &Pubkey,
    level: u8,
    subject: &[u8; 32],
    position: RecordPosition,
) -> [u8; MESSAGE_SIZE] {
    let mut out = [0u8; MESSAGE_SIZE];
    out[0] = MESSAGE_VERSION;
    out[1] = op;
    out[2..34].copy_from_slice(genesis_hash);
    out[34..66].copy_from_slice(vote_account.as_ref());
    out[66..98].copy_from_slice(node_identity.as_ref());
    out[98] = level;
    out[99..131].copy_from_slice(subject);
    out[131..139].copy_from_slice(&position.sequence.to_le_bytes());
    out[139..147].copy_from_slice(&position.anchored_slot.to_le_bytes());
    out
}

/// Levels an identity key can have (FIPS 204 ML-DSA-44 and ML-DSA-87).
pub const fn is_identity_level(level: u8) -> bool {
    matches!(level, 44 | 87)
}

/// The key commitment (see the module docs).
pub fn commitment(
    level: u8,
    public_key: &[u8],
    node_identity: &Pubkey,
    vote_account: &Pubkey,
) -> [u8; 32] {
    hashv(&[
        COMMITMENT_DOMAIN,
        &[level],
        public_key,
        node_identity.as_ref(),
        vote_account.as_ref(),
    ])
    .to_bytes()
}

/// The anchor record stored in a vote account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorRecord {
    pub level: u8,
    /// Retired: the vote account's node identity was changed; only the
    /// sequence still counts.
    pub retired: bool,
    pub sequence: u64,
    /// Slot of the set for this node identity (kept by rotations): with the
    /// vote account address, it orders the vote accounts anchored for one
    /// node identity (the earliest is the leader's primary vote account).
    pub anchored_slot: u64,
    pub node_identity: Pubkey,
    pub commitment: [u8; 32],
}

impl AnchorRecord {
    /// Encode the 128-byte record (with its check hash).
    pub fn encode(&self) -> [u8; RECORD_SIZE] {
        let mut out = [0u8; RECORD_SIZE];
        out[0..8].copy_from_slice(&RECORD_MAGIC);
        out[8] = RECORD_VERSION;
        out[9] = self.level;
        out[10] = if self.retired {
            RECORD_RETIRED
        } else {
            RECORD_ACTIVE
        };
        out[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        out[24..32].copy_from_slice(&self.anchored_slot.to_le_bytes());
        out[32..64].copy_from_slice(self.node_identity.as_ref());
        out[64..96].copy_from_slice(&self.commitment);
        let check = hashv(&[RECORD_DOMAIN, &out[0..96]]);
        out[96..128].copy_from_slice(check.as_ref());
        out
    }

    /// Decode a 128-byte record; `None` unless every field and the check
    /// hash are right.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; RECORD_SIZE] = bytes.try_into().ok()?;
        if bytes[0..8] != RECORD_MAGIC
            || bytes[8] != RECORD_VERSION
            || !is_identity_level(bytes[9])
            || !matches!(bytes[10], RECORD_ACTIVE | RECORD_RETIRED)
            || bytes[11..16].iter().any(|b| *b != 0)
            || hashv(&[RECORD_DOMAIN, &bytes[0..96]]).as_ref() != &bytes[96..128]
        {
            return None;
        }
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[at..at.saturating_add(8)]);
            u64::from_le_bytes(b)
        };
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&bytes[64..96]);
        Some(Self {
            level: bytes[9],
            retired: bytes[10] == RECORD_RETIRED,
            sequence: u64_at(16),
            anchored_slot: u64_at(24),
            node_identity: Pubkey::try_from(&bytes[32..64]).ok()?,
            commitment,
        })
    }

    /// Read the record of a vote account's data: only from a 3,762-byte
    /// account holding a V4 vote state.
    pub fn from_vote_account_data(data: &[u8]) -> Option<Self> {
        if data.len() != VOTE_ACCOUNT_SIZE || data.get(0..4)? != VOTE_STATE_V4_TAG.to_le_bytes() {
            return None;
        }
        Self::decode(data.get(RECORD_OFFSET..)?)
    }

    /// The record if it is active for `node_identity`: not retired, made for
    /// `node_identity`, and the vote account's node identity is
    /// `node_identity`.
    pub fn for_identity(data: &[u8], node_identity: &Pubkey) -> Option<Self> {
        if vote_account_node_identity(data).as_ref() != Some(node_identity) {
            return None;
        }
        Self::from_vote_account_data(data)
            .filter(|r| !r.retired && r.node_identity == *node_identity)
    }

    /// The record after the vote account's node identity was changed:
    /// retired, sequence + 1.
    pub fn retire(self) -> Self {
        Self {
            retired: true,
            sequence: self.sequence.saturating_add(1),
            ..self
        }
    }
}

/// The node identity of a V4 vote account (its first field), if `data` is one.
pub fn vote_account_node_identity(data: &[u8]) -> Option<Pubkey> {
    if data.len() != VOTE_ACCOUNT_SIZE || data.get(0..4)? != VOTE_STATE_V4_TAG.to_le_bytes() {
        return None;
    }
    Pubkey::try_from(data.get(4..36)?).ok()
}

/// The authorized withdrawer of a V4 vote account (its second field), if
/// `data` is one.
pub fn vote_account_authorized_withdrawer(data: &[u8]) -> Option<Pubkey> {
    if data.len() != VOTE_ACCOUNT_SIZE || data.get(0..4)? != VOTE_STATE_V4_TAG.to_le_bytes() {
        return None;
    }
    Pubkey::try_from(data.get(36..68)?).ok()
}

/// A decoded anchor instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorInstruction {
    pub op: u8,
    pub level: u8,
    pub commitment: [u8; 32],
}

impl AnchorInstruction {
    /// Whether vote-program instruction data carries the anchor tag.
    pub fn is_anchor_instruction(data: &[u8]) -> bool {
        data.get(0..4) == Some(INSTRUCTION_TAG.to_le_bytes().as_slice())
    }

    pub fn encode(&self) -> [u8; INSTRUCTION_DATA_SIZE] {
        let mut out = [0u8; INSTRUCTION_DATA_SIZE];
        out[0..4].copy_from_slice(&INSTRUCTION_TAG.to_le_bytes());
        out[4] = self.op;
        out[5] = self.level;
        out[6..38].copy_from_slice(&self.commitment);
        out
    }

    /// Strict decode: exact size, known op, identity level.
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != INSTRUCTION_DATA_SIZE
            || !Self::is_anchor_instruction(data)
            || !matches!(data[4], OP_SET | OP_ROTATE)
            || !is_identity_level(data[5])
        {
            return None;
        }
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&data[6..38]);
        Some(Self {
            op: data[4],
            level: data[5],
            commitment,
        })
    }

    /// The message the ML-DSA key signs for this change.
    pub fn message(
        &self,
        genesis_hash: &[u8; 32],
        vote_account: &Pubkey,
        node_identity: &Pubkey,
        position: RecordPosition,
    ) -> [u8; MESSAGE_SIZE] {
        anchor_message(
            self.op,
            genesis_hash,
            vote_account,
            node_identity,
            self.level,
            &self.commitment,
            position,
        )
    }
}

/// The message the anchored key signs to change the node identity of the
/// vote account holding `record` to `new_node_identity`.
pub fn identity_change_message(
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    record: &AnchorRecord,
    new_node_identity: &Pubkey,
) -> [u8; MESSAGE_SIZE] {
    anchor_message(
        OP_CHANGE_IDENTITY,
        genesis_hash,
        vote_account,
        &record.node_identity,
        record.level,
        &new_node_identity.to_bytes(),
        RecordPosition::of(Some(record)),
    )
}

/// The message the anchored key signs to withdraw the whole balance of the
/// vote account holding `record` (closing it) to `recipient`.
pub fn close_message(
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    record: &AnchorRecord,
    recipient: &Pubkey,
) -> [u8; MESSAGE_SIZE] {
    anchor_message(
        OP_CLOSE,
        genesis_hash,
        vote_account,
        &record.node_identity,
        record.level,
        &recipient.to_bytes(),
        RecordPosition::of(Some(record)),
    )
}

/// The ML-DSA precompile instruction carrying an anchor authorization:
/// `signature` by `signer_public_key` over `message`, context
/// [`ANCHOR_CONTEXT`].
pub fn authorization_instruction(
    signer_level: MlDsaParameterSet,
    signer_public_key: &[u8],
    signature: &[u8],
    message: &[u8],
) -> Result<Instruction, crate::MlDsaInstructionError> {
    crate::new_mldsa_instruction_with_signature(
        signer_level,
        message,
        signature,
        signer_public_key,
        ANCHOR_CONTEXT,
    )
}

/// The two instructions of an anchor change, in order: the ML-DSA
/// precompile instruction (signature by `signer_public_key` at
/// `signer_level` over
/// `ix.message(genesis_hash, vote_account, node_identity, position)`,
/// context [`ANCHOR_CONTEXT`]) and the vote-program instruction (vote
/// account writable, node identity and authorized withdrawer signers).
/// `position` is that of the record stored in the account
/// ([`RecordPosition::of`]). The transaction must be signed by
/// `node_identity` and `withdrawer`; with ML-DSA-87 it needs a v1 (8 KB)
/// transaction.
#[allow(clippy::too_many_arguments)]
pub fn anchor_instructions(
    genesis_hash: &[u8; 32],
    vote_account: &Pubkey,
    node_identity: &Pubkey,
    withdrawer: &Pubkey,
    ix: &AnchorInstruction,
    signer_level: MlDsaParameterSet,
    signer_public_key: &[u8],
    signature: &[u8],
    position: RecordPosition,
) -> Result<[Instruction; 2], crate::MlDsaInstructionError> {
    let message = ix.message(genesis_hash, vote_account, node_identity, position);
    let precompile =
        authorization_instruction(signer_level, signer_public_key, signature, &message)?;
    let vote = Instruction::new_with_bytes(
        VOTE_PROGRAM_ID,
        &ix.encode(),
        vec![
            AccountMeta::new(*vote_account, false),
            AccountMeta::new_readonly(*node_identity, true),
            AccountMeta::new_readonly(*withdrawer, true),
        ],
    );
    Ok([precompile, vote])
}

/// A self-contained, single-signature ML-DSA precompile instruction (all
/// offsets in the instruction itself), parsed into its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecompileSignature<'a> {
    pub level: u8,
    pub public_key: &'a [u8],
    pub context: &'a [u8],
    pub message: &'a [u8],
}

/// Parse precompile instruction data that carries exactly one signature
/// whose public key, signature, context and message all live in the same
/// instruction ([`CURRENT_INSTRUCTION_INDEX`]). Anything else is `None`.
/// (The precompile itself verifies the signature; a transaction in which it
/// fails does not execute.)
pub fn parse_self_contained(data: &[u8]) -> Option<PrecompileSignature<'_>> {
    if data.len() < DATA_START || data[0] != 1 || data[1] != 0 {
        return None;
    }
    let offsets: &[u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE] = data
        .get(SIGNATURE_OFFSETS_START..DATA_START)?
        .try_into()
        .ok()?;
    let o = MlDsaSignatureOffsets::from_bytes(offsets);
    let set = MlDsaParameterSet::from_u8(o.parameter_set)?;
    if o.reserved != 0
        || [
            o.signature_instruction_index,
            o.public_key_instruction_index,
            o.message_instruction_index,
            o.context_instruction_index,
        ]
        .iter()
        .any(|i| *i != CURRENT_INSTRUCTION_INDEX)
    {
        return None;
    }
    let slice = |offset: u16, len: usize| {
        let start = usize::from(offset);
        data.get(start..start.checked_add(len)?)
    };
    // The signature bytes must be in range (the precompile verifies them).
    slice(o.signature_offset, set.signature_size())?;
    Some(PrecompileSignature {
        level: o.parameter_set,
        public_key: slice(o.public_key_offset, set.public_key_size())?,
        context: slice(o.context_offset, usize::from(o.context_size))?,
        message: slice(o.message_data_offset, usize::from(o.message_data_size))?,
    })
}

/// Among the instruction data of the transaction's ML-DSA precompile
/// instructions, find one signature with context [`ANCHOR_CONTEXT`] over
/// `message`, at `level`, whose public key gives `expected_commitment`
/// (via [`commitment`] with `node_identity` and `vote_account`).
pub fn find_anchor_signature<'a>(
    precompile_instruction_datas: impl IntoIterator<Item = &'a [u8]>,
    level: u8,
    message: &[u8],
    node_identity: &Pubkey,
    vote_account: &Pubkey,
    expected_commitment: &[u8; 32],
) -> bool {
    precompile_instruction_datas
        .into_iter()
        .filter_map(parse_self_contained)
        .any(|sig| {
            sig.level == level
                && sig.context == ANCHOR_CONTEXT
                && sig.message == message
                && commitment(level, sig.public_key, node_identity, vote_account)
                    == *expected_commitment
        })
}

#[cfg(test)]
mod tests {
    use {super::*, crate::new_mldsa_instruction_with_signature};

    fn record() -> AnchorRecord {
        AnchorRecord {
            level: 87,
            retired: false,
            sequence: 3,
            anchored_slot: 42,
            node_identity: Pubkey::new_from_array([7; 32]),
            commitment: [9; 32],
        }
    }

    #[test]
    fn layout_constants() {
        assert_eq!(RECORD_OFFSET, 3634);
        assert_eq!(INSTRUCTION_DATA_SIZE, 38);
        assert_eq!(MESSAGE_SIZE, 147);
        assert_eq!(INSTRUCTION_TAG.to_le_bytes(), *b"AI1X");
        // Not a VoteInstruction tag (0..=19).
        const { assert!(INSTRUCTION_TAG > 19) };
    }

    #[test]
    fn record_roundtrip_and_rejections() {
        let r = record();
        let bytes = r.encode();
        assert_eq!(AnchorRecord::decode(&bytes), Some(r));
        // Any changed byte is refused (check hash, magic, version, state,
        // zeros).
        for i in 0..RECORD_SIZE {
            let mut b = bytes;
            b[i] ^= 2;
            assert_eq!(AnchorRecord::decode(&b), None, "byte {i}");
        }
        // A retired record keeps its sequence (+1) and decodes as retired.
        let retired = r.retire();
        assert!(retired.retired);
        assert_eq!(retired.sequence, 4);
        assert_eq!(AnchorRecord::decode(&retired.encode()), Some(retired));
        assert_eq!(retired.encode()[10], RECORD_RETIRED);
        // Version 1 records (the R6 layout) are not read.
        let mut v1 = bytes;
        v1[8] = 1;
        let check = hashv(&[RECORD_DOMAIN, &v1[0..96]]);
        v1[96..128].copy_from_slice(check.as_ref());
        assert_eq!(AnchorRecord::decode(&v1), None);
        assert_eq!(AnchorRecord::decode(&bytes[1..]), None);
        assert_eq!(AnchorRecord::decode(&[0u8; RECORD_SIZE]), None);
    }

    #[test]
    fn record_in_vote_account() {
        let r = record();
        let mut data = vec![0u8; VOTE_ACCOUNT_SIZE];
        data[0..4].copy_from_slice(&VOTE_STATE_V4_TAG.to_le_bytes());
        data[4..36].copy_from_slice(r.node_identity.as_ref());
        data[RECORD_OFFSET..].copy_from_slice(&r.encode());
        assert_eq!(AnchorRecord::from_vote_account_data(&data), Some(r));
        assert_eq!(vote_account_node_identity(&data), Some(r.node_identity));
        data[36..68].copy_from_slice(&[7; 32]);
        assert_eq!(
            vote_account_authorized_withdrawer(&data),
            Some(Pubkey::new_from_array([7; 32]))
        );
        assert_eq!(AnchorRecord::for_identity(&data, &r.node_identity), Some(r));
        assert_eq!(
            AnchorRecord::for_identity(&data, &Pubkey::new_from_array([8; 32])),
            None
        );
        // Retired: never active again, even for the same node identity.
        data[RECORD_OFFSET..].copy_from_slice(&r.retire().encode());
        assert_eq!(AnchorRecord::for_identity(&data, &r.node_identity), None);
        assert_eq!(
            AnchorRecord::from_vote_account_data(&data),
            Some(r.retire())
        );
        // Made for this identity, but the account now names another one.
        data[RECORD_OFFSET..].copy_from_slice(&r.encode());
        data[4..36].copy_from_slice(&[8; 32]);
        assert_eq!(AnchorRecord::for_identity(&data, &r.node_identity), None);
        assert_eq!(
            AnchorRecord::for_identity(&data, &Pubkey::new_from_array([8; 32])),
            None
        );
        data[4..36].copy_from_slice(r.node_identity.as_ref());
        // Not a V4 state (e.g. V3, tag 2): the bytes are not a record.
        data[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(AnchorRecord::from_vote_account_data(&data), None);
        assert_eq!(vote_account_node_identity(&data), None);
        assert_eq!(vote_account_authorized_withdrawer(&data), None);
        // Wrong size.
        data[0..4].copy_from_slice(&VOTE_STATE_V4_TAG.to_le_bytes());
        assert_eq!(AnchorRecord::from_vote_account_data(&data[1..]), None);
    }

    #[test]
    fn instruction_roundtrip_and_message() {
        let ix = AnchorInstruction {
            op: OP_ROTATE,
            level: 44,
            commitment: [5; 32],
        };
        let data = ix.encode();
        assert!(AnchorInstruction::is_anchor_instruction(&data));
        assert_eq!(AnchorInstruction::decode(&data), Some(ix));
        assert_eq!(AnchorInstruction::decode(&data[..37]), None);
        let mut bad = data;
        bad[4] = 2;
        assert_eq!(AnchorInstruction::decode(&bad), None);
        let mut bad = data;
        bad[5] = 65;
        assert_eq!(AnchorInstruction::decode(&bad), None);
        let vote = Pubkey::new_from_array([1; 32]);
        let node = Pubkey::new_from_array([2; 32]);
        let genesis = [3; 32];
        let at = |sequence, anchored_slot| RecordPosition {
            sequence,
            anchored_slot,
        };
        let m = ix.message(&genesis, &vote, &node, at(7, 1));
        assert_eq!(m.len(), MESSAGE_SIZE);
        assert_eq!(m[0], MESSAGE_VERSION);
        assert_eq!(&m[2..34], &genesis);
        assert_eq!(&m[139..147], &1u64.to_le_bytes());
        assert_ne!(m, ix.message(&genesis, &vote, &node, at(8, 1)));
        assert_ne!(m, ix.message(&genesis, &node, &vote, at(7, 1)));
        // Another life of the same vote account address: another message.
        assert_ne!(m, ix.message(&genesis, &vote, &node, at(7, 2)));
        // Another cluster: another message.
        assert_ne!(m, ix.message(&[4; 32], &vote, &node, at(7, 1)));
        // Identity change and close: anchored level, subject, own ops.
        let record = AnchorRecord {
            level: 44,
            retired: false,
            sequence: 7,
            anchored_slot: 1,
            node_identity: node,
            commitment: [5; 32],
        };
        let new_node = Pubkey::new_from_array([6; 32]);
        let change = identity_change_message(&genesis, &vote, &record, &new_node);
        assert_eq!(change[1], OP_CHANGE_IDENTITY);
        assert_eq!(&change[99..131], new_node.as_ref());
        let close = close_message(&genesis, &vote, &record, &new_node);
        assert_eq!(close[1], OP_CLOSE);
        assert_eq!(
            &close[131..147],
            [&7u64.to_le_bytes()[..], &1u64.to_le_bytes()[..]].concat()
        );
        assert_ne!(change, close);
        assert_ne!(change, m);
        // The same record in a later life of the account (anchored later).
        let later = AnchorRecord {
            anchored_slot: 9,
            ..record
        };
        assert_ne!(close, close_message(&genesis, &vote, &later, &new_node));
        assert_eq!(RecordPosition::of(None), at(0, 0));
        assert_eq!(RecordPosition::of(Some(&later)), at(7, 9));
        // Not instruction ops.
        let mut bad = data;
        bad[4] = OP_CHANGE_IDENTITY;
        assert_eq!(AnchorInstruction::decode(&bad), None);
    }

    #[test]
    fn find_signature_in_precompile_instructions() {
        let vote = Pubkey::new_from_array([1; 32]);
        let node = Pubkey::new_from_array([2; 32]);
        let pk = vec![3u8; MlDsaParameterSet::MlDsa87.public_key_size()];
        let sig = vec![4u8; MlDsaParameterSet::MlDsa87.signature_size()];
        let c = commitment(87, &pk, &node, &vote);
        let ix = AnchorInstruction {
            op: OP_SET,
            level: 87,
            commitment: c,
        };
        let message = ix.message(&[0; 32], &vote, &node, RecordPosition::default());
        let pre = new_mldsa_instruction_with_signature(
            MlDsaParameterSet::MlDsa87,
            &message,
            &sig,
            &pk,
            ANCHOR_CONTEXT,
        )
        .unwrap();
        let parsed = parse_self_contained(&pre.data).unwrap();
        assert_eq!(parsed.public_key, pk.as_slice());
        assert_eq!(parsed.context, ANCHOR_CONTEXT);
        assert_eq!(parsed.message, message.as_slice());
        assert!(find_anchor_signature(
            [pre.data.as_slice()],
            87,
            &message,
            &node,
            &vote,
            &c
        ));
        // Wrong commitment, level, message, identity or context: not found.
        assert!(!find_anchor_signature(
            [pre.data.as_slice()],
            87,
            &message,
            &node,
            &vote,
            &[0; 32]
        ));
        assert!(!find_anchor_signature(
            [pre.data.as_slice()],
            44,
            &message,
            &node,
            &vote,
            &c
        ));
        assert!(!find_anchor_signature(
            [pre.data.as_slice()],
            87,
            &ix.message(
                &[0; 32],
                &vote,
                &node,
                RecordPosition {
                    sequence: 1,
                    anchored_slot: 0
                }
            ),
            &node,
            &vote,
            &c
        ));
        assert!(!find_anchor_signature(
            [pre.data.as_slice()],
            87,
            &message,
            &vote,
            &vote,
            &c
        ));
        let other_ctx = new_mldsa_instruction_with_signature(
            MlDsaParameterSet::MlDsa87,
            &message,
            &sig,
            &pk,
            b"other",
        )
        .unwrap();
        assert!(!find_anchor_signature(
            [other_ctx.data.as_slice()],
            87,
            &message,
            &node,
            &vote,
            &c
        ));
        // Offsets pointing to another instruction are not self-contained.
        let mut data = pre.data.clone();
        // signature_instruction_index (bytes 6..8 of the instruction data).
        data[6] = 0;
        data[7] = 0;
        assert_eq!(parse_self_contained(&data), None);
        assert_eq!(parse_self_contained(&data[..10]), None);
    }
}
