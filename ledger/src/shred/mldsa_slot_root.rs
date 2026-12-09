//! X1: one ML-DSA leader signature per slot over the shred merkle root.
//!
//! Every merkle shred carries the merkle root of its FEC set (signed with
//! Ed25519 by the leader) and the merkle root of the previous FEC set of the
//! slot (the chained merkle root). The root of the slot's last FEC set (the
//! one holding the last-in-slot data shred) therefore commits to every FEC
//! set of the slot. The leader signs that single root with its ML-DSA
//! identity key ([`x1_mldsa_identity::SlotRootSignature`], 4,701 bytes at
//! ML-DSA-87); a receiver that holds the slot's shreds checks the chain and
//! the signature against the key bound to the slot leader in gossip
//! ([`x1_mldsa_identity::MlDsaIdentityCache`]).
//!
//! # Transport (`enable_mldsa_slot_signatures`)
//!
//! The signature travels in a dedicated trailing FEC set: the leader
//! shreds the slot's last entries (ending with the final tick) without the
//! last-in-slot flag, signs the merkle root of that last entry FEC set, and
//! then shreds one more data payload, the [`SlotSignatureRecord`], as the
//! slot's final FEC set (last-in-slot). Its chained merkle root is the
//! signed root. The payload is shaped like an (empty) block-marker batch so
//! that no entry decoder can mistake it for entries:
//!
//! ```text
//! 0u64 (entry count 0) || 0x5831 (u16 LE, X1 marker version; not a
//! VersionedBlockMarker version) || record version (1) || level (44 | 87)
//! || vote account (32) || ML-DSA public key || ML-DSA signature
//! ```
//!
//! 7,263 bytes at ML-DSA-87, 3,776 at ML-DSA-44. The signature is over the
//! [`SlotRootSignature`] payload (version, slot, leader, root) with context
//! `x1-mldsa-slot-root-v1`. Replay checks it against the vote account's
//! identity anchor (`x1_mldsa_program::identity_anchor`), which is on-chain
//! and therefore the same on every node.
//!
//! # What binds the signature to the block
//!
//! Replay does not take the signed root from the trailing set's chained
//! merkle root field (that field is covered by the Ed25519 shred signature
//! only). It recomputes the root from the slot's own data shreds
//! ([`signed_slot_root`]): every FEC set from 0 to the trailing set must
//! chain to the merkle root of the FEC set before it, the trailing set must
//! hold the record and nothing else, and the root of the FEC set before it
//! (the last entry FEC set) is the root the signature must cover. Each
//! shred's merkle proof ties it to its FEC set's root and each root commits
//! to the root before it (SHA-256), so a verified signature covers every
//! entry of the slot. The shreds' Ed25519 signatures play no part.

use {
    crate::shred::Shred,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    std::collections::BTreeMap,
    thiserror::Error,
    x1_mldsa_identity::{
        IdentityError, Level, MlDsaIdentityCache, MlDsaIdentityKeypair, SlotRootSignature,
    },
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlotRootError {
    #[error("no shreds")]
    Empty,
    #[error("shreds of more than one slot")]
    MixedSlots,
    #[error("no last-in-slot data shred")]
    NoLastShred,
    #[error("not a merkle shred: {0}")]
    NotMerkle(String),
    #[error("shreds of FEC set {0} disagree on its merkle root")]
    InconsistentFecSet(u32),
    #[error("first FEC set index is {0}, not 0")]
    MissingFirstFecSet(u32),
    #[error("FEC set {0} does not chain to the FEC set before it")]
    BrokenChain(u32),
    #[error("the last-in-slot shred is not in the last FEC set")]
    LastShredNotLast,
    #[error("no entry FEC set before the trailing FEC set")]
    NoEntryFecSet,
    #[error("the trailing FEC set does not hold exactly the slot signature record")]
    TrailingSetNotRecordOnly,
    #[error(
        "signature is for slot {sig_slot} root {sig_root}, shreds give slot {slot} root {root}"
    )]
    RootMismatch {
        sig_slot: Slot,
        sig_root: Hash,
        slot: Slot,
        root: Hash,
    },
    #[error("{0}")]
    Identity(#[from] IdentityError),
}

/// Per FEC set: (merkle root, chained merkle root).
type FecSets = BTreeMap<u32, (Hash, Hash)>;

/// How [`fec_sets`] learns each FEC set's merkle root.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetRoots {
    /// From every shred's merkle proof; the shreds of a set must agree.
    EveryShred,
    /// From the merkle proof of the first shred of each set, for shreds that
    /// all reached the blockstore through its untrusted insert path, which
    /// holds only one merkle root per FEC set (see
    /// [`signed_slot_root_of_stored`]).
    FirstShredPerSet,
}

fn fec_sets(
    shreds: &[Shred],
    set_roots: SetRoots,
) -> Result<(Slot, FecSets, Option<u32>), SlotRootError> {
    let slot = shreds.first().ok_or(SlotRootError::Empty)?.slot();
    let mut sets = FecSets::new();
    let mut last_fec_set = None;
    for shred in shreds {
        if shred.slot() != slot {
            return Err(SlotRootError::MixedSlots);
        }
        let not_merkle = |e: crate::shred::Error| SlotRootError::NotMerkle(e.to_string());
        let fec_set_index = shred.fec_set_index();
        let root = match sets.get(&fec_set_index) {
            Some(&(root, _)) if set_roots == SetRoots::FirstShredPerSet => root,
            _ => shred.merkle_root().map_err(not_merkle)?,
        };
        let chained = shred.chained_merkle_root().map_err(not_merkle)?;
        let entry = sets.entry(fec_set_index).or_insert((root, chained));
        if *entry != (root, chained) {
            return Err(SlotRootError::InconsistentFecSet(fec_set_index));
        }
        if shred.is_data() && shred.last_in_slot() {
            last_fec_set = Some(fec_set_index);
        }
    }
    Ok((slot, sets, last_fec_set))
}

/// The slot and the merkle root of its last FEC set (the one with the
/// last-in-slot data shred). Only that FEC set's shreds are needed.
pub fn slot_signing_root(shreds: &[Shred]) -> Result<(Slot, Hash), SlotRootError> {
    let (slot, sets, last) = fec_sets(shreds, SetRoots::EveryShred)?;
    let last = last.ok_or(SlotRootError::NoLastShred)?;
    Ok((slot, sets[&last].0))
}

/// Check that the FEC sets in `shreds` form one chain from FEC set 0 to the
/// FEC set with the last-in-slot data shred, each FEC set's chained merkle
/// root being the merkle root of the FEC set before it, and return the slot
/// and the last root. (FEC set 0 chains to the parent slot's last root,
/// which is not checked here.)
pub fn verify_slot_chain(shreds: &[Shred]) -> Result<(Slot, Hash), SlotRootError> {
    let (slot, sets, last) = checked_chain(shreds, SetRoots::EveryShred)?;
    Ok((slot, sets[&last].0))
}

fn checked_chain(
    shreds: &[Shred],
    set_roots: SetRoots,
) -> Result<(Slot, FecSets, u32), SlotRootError> {
    let (slot, sets, last) = fec_sets(shreds, set_roots)?;
    let last = last.ok_or(SlotRootError::NoLastShred)?;
    let (&first, _) = sets.first_key_value().ok_or(SlotRootError::Empty)?;
    if first != 0 {
        return Err(SlotRootError::MissingFirstFecSet(first));
    }
    let (&max, _) = sets.last_key_value().ok_or(SlotRootError::Empty)?;
    if max != last {
        return Err(SlotRootError::LastShredNotLast);
    }
    let mut prev_root: Option<Hash> = None;
    for (&fec_set_index, &(root, chained)) in &sets {
        if let Some(prev_root) = prev_root {
            if chained != prev_root {
                return Err(SlotRootError::BrokenChain(fec_set_index));
            }
        }
        prev_root = Some(root);
    }
    Ok((slot, sets, last))
}

/// Replay side: the root an ML-DSA slot signature must cover, computed from
/// the full slot's own data shreds: the FEC sets form one chain from FEC set
/// 0 to the trailing (last-in-slot) set ([`verify_slot_chain`]), the
/// trailing set holds exactly one data range (the record: the FEC set before
/// it ends a data range, and the trailing set's only data-complete shred is
/// its last-in-slot one), and the result is the merkle root of the FEC set
/// before the trailing set, the slot's last entry FEC set.
pub fn signed_slot_root(shreds: &[Shred]) -> Result<(Slot, Hash), SlotRootError> {
    signed_root(shreds, SetRoots::EveryShred)
}

/// [`signed_slot_root`] for a slot's data shreds as read back from the
/// blockstore by live replay: one merkle proof per FEC set instead of one
/// per shred. Same result **only if every data shred of the slot was
/// inserted through the untrusted path** (turbine, repair, erasure
/// recovery), which stores a data shred only if its merkle root
/// (recomputed from its own proof at insertion) is the root already
/// recorded for its FEC set (`check_merkle_root_consistency`; conflicting
/// shreds are refused and reported as a duplicate block). Every stored data
/// shred of a set then carries the same, proven root, and one proof per set
/// gives it. Trusted inserts (the leader's own broadcast) skip that check,
/// and this walk does not see a set with mixed roots: callers use it only
/// for slots the node did not lead (`ConfirmationProgress::
/// mldsa_slot_root_per_fec_set`) and [`signed_slot_root`] otherwise. The
/// chained roots and flags are still read from every shred. Measured on a
/// full-size block (32,096 data shreds): the per-shred walk took 43-48 ms in
/// a release build, this one 4-7 ms.
pub fn signed_slot_root_of_stored(shreds: &[Shred]) -> Result<(Slot, Hash), SlotRootError> {
    signed_root(shreds, SetRoots::FirstShredPerSet)
}

fn signed_root(shreds: &[Shred], set_roots: SetRoots) -> Result<(Slot, Hash), SlotRootError> {
    let (slot, sets, last) = checked_chain(shreds, set_roots)?;
    let (&entry_set, &(entry_root, _)) = sets
        .range(..last)
        .next_back()
        .ok_or(SlotRootError::NoEntryFecSet)?;
    // The data shreds of the trailing set and of the last entry set.
    let data_complete_in = |fec_set_index: u32| {
        shreds
            .iter()
            .filter(move |s| s.is_data() && s.fec_set_index() == fec_set_index)
    };
    let entry_set_ends_range = data_complete_in(entry_set)
        .max_by_key(|s| s.index())
        .is_some_and(|s| s.data_complete());
    let trailing_ranges = data_complete_in(last)
        .filter(|s| s.data_complete() || s.last_in_slot())
        .map(|s| (s.data_complete(), s.last_in_slot()))
        .collect::<Vec<_>>();
    if !entry_set_ends_range || trailing_ranges != [(true, true)] {
        return Err(SlotRootError::TrailingSetNotRecordOnly);
    }
    Ok((slot, entry_root))
}

/// Leader side: sign the slot's last merkle root with the ML-DSA identity
/// key.
pub fn sign_slot(
    key: &MlDsaIdentityKeypair,
    leader: Pubkey,
    shreds: &[Shred],
) -> Result<SlotRootSignature, SlotRootError> {
    let (slot, root) = slot_signing_root(shreds)?;
    Ok(SlotRootSignature::sign(key, leader, slot, root.to_bytes()))
}

/// Receiver side: check the chain of `shreds`, that `signature` is over its
/// slot and last root, and that `slot_leader` signed it with the ML-DSA key
/// bound to it in `cache`.
pub fn verify_slot(
    signature: &SlotRootSignature,
    shreds: &[Shred],
    slot_leader: &Pubkey,
    cache: &MlDsaIdentityCache,
) -> Result<(), SlotRootError> {
    let (slot, root) = verify_slot_chain(shreds)?;
    if signature.slot != slot || signature.merkle_root != root.to_bytes() {
        return Err(SlotRootError::RootMismatch {
            sig_slot: signature.slot,
            sig_root: Hash::new_from_array(signature.merkle_root),
            slot,
            root,
        });
    }
    signature.verify(slot_leader, cache)?;
    Ok(())
}

/// Marker version of the slot signature payload (u16 LE after the zero
/// entry count): `0x5831`, "1X". Not a `VersionedBlockMarker` version.
pub const SLOT_SIGNATURE_MARKER: u16 = 0x5831;
/// Record version.
pub const SLOT_SIGNATURE_RECORD_VERSION: u8 = 1;
const HEADER_LEN: usize = 8 + 2 + 1 + 1 + 32;

/// The ML-DSA slot signature carried in a slot's trailing FEC set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSignatureRecord {
    pub level: Level,
    /// Vote account whose identity anchor commits to `public_key`
    /// (`Pubkey::default()` if the leader has none).
    pub vote_account: Pubkey,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Errors of the slot signature transport.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlotSignatureError {
    #[error("malformed slot signature record")]
    Malformed,
    #[error("slot signature does not verify")]
    InvalidSignature,
    #[error("slot signature key is not the leader's anchored ML-DSA key")]
    NotAnchoredKey,
    #[error("slot leader has an ML-DSA identity anchor but the slot has no signature")]
    Missing,
}

/// Whether a deshredded data payload is a slot signature record (by its
/// header; [`SlotSignatureRecord::decode`] checks the rest).
pub fn is_slot_signature_payload(payload: &[u8]) -> bool {
    payload.get(0..8) == Some(&[0u8; 8][..])
        && payload.get(8..10) == Some(&SLOT_SIGNATURE_MARKER.to_le_bytes()[..])
}

impl SlotSignatureRecord {
    /// Sign the root of `slot`'s last entry FEC set as `leader`.
    pub fn sign(
        key: &MlDsaIdentityKeypair,
        leader: Pubkey,
        slot: Slot,
        root: Hash,
        vote_account: Pubkey,
    ) -> Self {
        let signed = SlotRootSignature::sign(key, leader, slot, root.to_bytes());
        Self {
            level: key.level(),
            vote_account,
            public_key: key.public_key().to_vec(),
            signature: signed.signature,
        }
    }

    pub const fn encoded_len(level: Level) -> usize {
        HEADER_LEN
            .saturating_add(level.public_key_size())
            .saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.level));
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&SLOT_SIGNATURE_MARKER.to_le_bytes());
        out.push(SLOT_SIGNATURE_RECORD_VERSION);
        out.push(self.level.as_u8());
        out.extend_from_slice(self.vote_account.as_ref());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict decode (exact length for the level).
    pub fn decode(payload: &[u8]) -> Result<Self, SlotSignatureError> {
        if !is_slot_signature_payload(payload)
            || payload.get(10) != Some(&SLOT_SIGNATURE_RECORD_VERSION)
        {
            return Err(SlotSignatureError::Malformed);
        }
        let level = payload
            .get(11)
            .and_then(|l| x1_mldsa_identity::identity_level(*l))
            .ok_or(SlotSignatureError::Malformed)?;
        if payload.len() != Self::encoded_len(level) {
            return Err(SlotSignatureError::Malformed);
        }
        let pk_end = HEADER_LEN.saturating_add(level.public_key_size());
        Ok(Self {
            level,
            vote_account: Pubkey::try_from(&payload[12..HEADER_LEN])
                .map_err(|_| SlotSignatureError::Malformed)?,
            public_key: payload[HEADER_LEN..pk_end].to_vec(),
            signature: payload[pk_end..].to_vec(),
        })
    }

    /// Verify the signature over (`slot`, `leader`, `root`) with the
    /// record's own key (AWS-LC).
    pub fn verify_signature(
        &self,
        slot: Slot,
        leader: &Pubkey,
        root: &Hash,
    ) -> Result<(), SlotSignatureError> {
        SlotRootSignature {
            slot,
            leader: *leader,
            merkle_root: root.to_bytes(),
            level: self.level,
            signature: self.signature.clone(),
        }
        .verify_with_key(self.level, &self.public_key)
        .map_err(|_| SlotSignatureError::InvalidSignature)
    }

    /// The identity-anchor commitment of the record's key for `leader`.
    pub fn commitment(&self, leader: &Pubkey) -> [u8; 32] {
        x1_mldsa_program::identity_anchor::commitment(
            self.level.as_u8(),
            &self.public_key,
            leader,
            &self.vote_account,
        )
    }
}

/// Anchored keys of a slot leader: `(vote account, level, commitment)`.
pub type LeaderAnchors = Vec<(Pubkey, u8, [u8; 32])>;

/// The key (and vote account) a leader signs a slot with, chosen from the
/// keys it is configured with (`--mldsa-identity`, `--mldsa-identity-next`):
///
/// * the leader has an anchor for the slot (`anchors`, computed from the
///   slot's parent bank exactly as replay computes them): the configured key
///   whose commitment for that vote account is the anchored one. During a
///   rotation a leader with both keys configured thus signs every slot with
///   the key the other nodes will check, on every fork. `None` if no
///   configured key is anchored (the slot would be rejected);
/// * no anchor: the first key, with `default_vote_account` (any valid
///   signature is accepted then).
pub fn select_slot_signing_key<'a>(
    keys: &'a [std::sync::Arc<MlDsaIdentityKeypair>],
    leader: &Pubkey,
    anchors: &LeaderAnchors,
    default_vote_account: &Pubkey,
) -> Option<(&'a std::sync::Arc<MlDsaIdentityKeypair>, Pubkey)> {
    if anchors.is_empty() {
        return keys.first().map(|key| (key, *default_vote_account));
    }
    keys.iter().find_map(|key| {
        anchors
            .iter()
            .find_map(|(vote_account, level, commitment)| {
                (*level == key.level().as_u8()
                    && *commitment
                        == x1_mldsa_program::identity_anchor::commitment(
                            *level,
                            key.public_key(),
                            leader,
                            vote_account,
                        ))
                .then_some((key, *vote_account))
            })
    })
}

/// Replay's rule for a full slot once `enable_mldsa_slot_signatures` is
/// active. `root` is the merkle root of the slot's last entry FEC set as
/// replay recomputes it from the slot's own data shreds ([`signed_slot_root`]:
/// the FEC sets form one chain ending with the trailing set that holds only
/// the record); it is never the trailing set's own claim. `anchors` are the
/// leader's identity anchors (on-chain, identical on every node; the pinned
/// primary vote account, `leader_identity_anchors` in `blockstore_processor`).
///
/// * no record and no anchor: accepted (leaders without an anchor are not
///   required to sign in this phase);
/// * no record but an anchor: [`SlotSignatureError::Missing`];
/// * a record: its signature must verify, and if the leader has an anchor,
///   its key must be the anchored one (same vote account, level and
///   commitment).
pub fn check_slot_signature(
    record: Option<&[u8]>,
    slot: Slot,
    leader: &Pubkey,
    root: Option<&Hash>,
    anchors: &LeaderAnchors,
) -> Result<(), SlotSignatureError> {
    let Some(payload) = record else {
        return if anchors.is_empty() {
            Ok(())
        } else {
            Err(SlotSignatureError::Missing)
        };
    };
    let record = SlotSignatureRecord::decode(payload)?;
    let root = root.ok_or(SlotSignatureError::Malformed)?;
    record.verify_signature(slot, leader, root)?;
    if !anchors.is_empty() {
        let commitment = record.commitment(leader);
        if !anchors.iter().any(|(vote, level, c)| {
            *vote == record.vote_account && *level == record.level.as_u8() && *c == commitment
        }) {
            return Err(SlotSignatureError::NotAnchoredKey);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::shred::{ProcessShredsStats, ReedSolomonCache, Shredder},
        assert_matches::assert_matches,
        solana_entry::entry::Entry,
        solana_keypair::Keypair,
        solana_signer::Signer,
        solana_system_transaction as system_transaction,
        x1_mldsa_identity::{Level, MlDsaIdentityBinding},
    };

    /// Shreds of `slot` in `num_fec_sets` chained batches, as broadcast
    /// produces them (the last batch is last-in-slot).
    fn make_slot(leader: &Keypair, slot: Slot, num_fec_sets: usize) -> Vec<Shred> {
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
        let cache = ReedSolomonCache::default();
        let mut chained = Hash::new_from_array([0xcc; 32]); // parent's last root
        let (mut next_data, mut next_code) = (0u32, 0u32);
        let mut out = vec![];
        for batch in 0..num_fec_sets {
            let entries: Vec<_> = (0..5)
                .map(|_| {
                    let tx = system_transaction::transfer(
                        &Keypair::new(),
                        &Pubkey::new_unique(),
                        1,
                        Hash::default(),
                    );
                    Entry::new(&Hash::default(), 1, vec![tx])
                })
                .collect();
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                leader,
                &entries,
                batch + 1 == num_fec_sets,
                chained,
                next_data,
                next_code,
                &cache,
                &mut ProcessShredsStats::default(),
            );
            chained = data[0].merkle_root().unwrap();
            next_data = data.last().unwrap().index() + 1;
            next_code = code.last().unwrap().index() + 1;
            out.extend(data);
            out.extend(code);
        }
        out
    }

    fn setup(level: Level) -> (Keypair, MlDsaIdentityKeypair, MlDsaIdentityCache) {
        let leader = Keypair::new();
        let key = MlDsaIdentityKeypair::from_seed(level, &[7; 32]).unwrap();
        let mut cache = MlDsaIdentityCache::new();
        cache
            .insert(
                &leader.pubkey(),
                &MlDsaIdentityBinding::new(leader.pubkey(), &key, 1),
            )
            .unwrap();
        (leader, key, cache)
    }

    #[test]
    fn sign_and_verify_real_merkle_shreds() {
        for level in [Level::MlDsa87, Level::MlDsa44] {
            let (leader, key, cache) = setup(level);
            let shreds = make_slot(&leader, 9, 3);
            let (slot, root) = verify_slot_chain(&shreds).unwrap();
            assert_eq!(slot, 9);
            // The root is the last FEC set's merkle root.
            let last = shreds
                .iter()
                .find(|s| s.is_data() && s.last_in_slot())
                .unwrap();
            assert_eq!(root, last.merkle_root().unwrap());
            assert!(
                shreds
                    .iter()
                    .any(|s| s.fec_set_index() != last.fec_set_index())
            );
            // The leader needs only the last FEC set's shreds to sign.
            let last_set: Vec<_> = shreds
                .iter()
                .filter(|s| s.fec_set_index() == last.fec_set_index())
                .cloned()
                .collect();
            let sig = sign_slot(&key, leader.pubkey(), &last_set).unwrap();
            assert_eq!(sig.encode().len(), SlotRootSignature::encoded_len(level));
            verify_slot(&sig, &shreds, &leader.pubkey(), &cache).unwrap();
            let decoded = SlotRootSignature::decode(&sig.encode()).unwrap();
            verify_slot(&decoded, &shreds, &leader.pubkey(), &cache).unwrap();
        }
    }

    #[test]
    fn tampered_root_is_rejected() {
        let (leader, key, cache) = setup(Level::MlDsa87);
        let shreds = make_slot(&leader, 9, 2);
        let mut sig = sign_slot(&key, leader.pubkey(), &shreds).unwrap();
        sig.merkle_root[0] ^= 1;
        assert!(matches!(
            verify_slot(&sig, &shreds, &leader.pubkey(), &cache),
            Err(SlotRootError::RootMismatch { .. })
        ));
        // A signature over a different block of the same slot (equivocation)
        // does not verify against these shreds.
        let other = make_slot(&leader, 9, 2);
        let other_sig = sign_slot(&key, leader.pubkey(), &other).unwrap();
        assert!(matches!(
            verify_slot(&other_sig, &shreds, &leader.pubkey(), &cache),
            Err(SlotRootError::RootMismatch { .. })
        ));
        // The signature itself tampered (root unchanged).
        let mut sig = sign_slot(&key, leader.pubkey(), &shreds).unwrap();
        sig.signature[10] ^= 1;
        assert_eq!(
            verify_slot(&sig, &shreds, &leader.pubkey(), &cache),
            Err(SlotRootError::Identity(IdentityError::InvalidSignature))
        );
    }

    #[test]
    fn broken_or_incomplete_chain_is_rejected() {
        let (leader, key, cache) = setup(Level::MlDsa87);
        let shreds = make_slot(&leader, 9, 3);
        let sig = sign_slot(&key, leader.pubkey(), &shreds).unwrap();
        let mut fec_indices: Vec<u32> = shreds.iter().map(Shred::fec_set_index).collect();
        fec_indices.sort_unstable();
        fec_indices.dedup();
        assert_eq!(fec_indices.len(), 3);
        // Middle FEC set missing: the last set no longer chains.
        let without_middle: Vec<_> = shreds
            .iter()
            .filter(|s| s.fec_set_index() != fec_indices[1])
            .cloned()
            .collect();
        assert_eq!(
            verify_slot(&sig, &without_middle, &leader.pubkey(), &cache),
            Err(SlotRootError::BrokenChain(fec_indices[2]))
        );
        // First FEC set missing.
        let without_first: Vec<_> = shreds
            .iter()
            .filter(|s| s.fec_set_index() != 0)
            .cloned()
            .collect();
        assert_eq!(
            verify_slot(&sig, &without_first, &leader.pubkey(), &cache),
            Err(SlotRootError::MissingFirstFecSet(fec_indices[1]))
        );
        // A FEC set from another block spliced in.
        let other = make_slot(&leader, 9, 3);
        let mut spliced: Vec<_> = shreds
            .iter()
            .filter(|s| s.fec_set_index() != fec_indices[1])
            .cloned()
            .collect();
        spliced.extend(
            other
                .iter()
                .filter(|s| s.fec_set_index() == fec_indices[1])
                .cloned(),
        );
        assert!(matches!(
            verify_slot(&sig, &spliced, &leader.pubkey(), &cache),
            Err(SlotRootError::BrokenChain(_))
        ));
        // No last-in-slot shred.
        let no_last: Vec<_> = shreds
            .iter()
            .filter(|s| s.fec_set_index() != fec_indices[2])
            .cloned()
            .collect();
        assert_eq!(
            verify_slot(&sig, &no_last, &leader.pubkey(), &cache),
            Err(SlotRootError::NoLastShred)
        );
        assert_eq!(slot_signing_root(&[]), Err(SlotRootError::Empty));
    }

    #[test]
    fn wrong_leader_key_or_missing_binding() {
        let (leader, _key, cache) = setup(Level::MlDsa87);
        let shreds = make_slot(&leader, 9, 2);
        // Signed with an ML-DSA key that is not the one bound to the leader.
        let rogue = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[8; 32]).unwrap();
        let sig = sign_slot(&rogue, leader.pubkey(), &shreds).unwrap();
        assert_eq!(
            verify_slot(&sig, &shreds, &leader.pubkey(), &cache),
            Err(SlotRootError::Identity(IdentityError::InvalidSignature))
        );
        // Signed by the right key but checked against another slot leader.
        let (_, key, _) = setup(Level::MlDsa87);
        let sig = sign_slot(&key, leader.pubkey(), &shreds).unwrap();
        assert_eq!(
            verify_slot(&sig, &shreds, &Pubkey::new_unique(), &cache),
            Err(SlotRootError::Identity(IdentityError::IdentityMismatch))
        );
        // Leader without a binding.
        assert_eq!(
            verify_slot(&sig, &shreds, &leader.pubkey(), &MlDsaIdentityCache::new()),
            Err(SlotRootError::Identity(IdentityError::MissingBinding))
        );
        // Level mismatch: a -44 signature against a -87 binding.
        let key44 = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[7; 32]).unwrap();
        let sig = sign_slot(&key44, leader.pubkey(), &shreds).unwrap();
        assert_eq!(
            verify_slot(&sig, &shreds, &leader.pubkey(), &cache),
            Err(SlotRootError::Identity(IdentityError::LevelMismatch))
        );
    }

    /// Shreds of a slot whose entry FEC sets are not last-in-slot, followed
    /// by the trailing slot signature FEC set (as broadcast emits it with
    /// `enable_mldsa_slot_signatures`). Returns (shreds, signed root).
    fn make_signed_slot(
        leader: &Keypair,
        key: &MlDsaIdentityKeypair,
        slot: Slot,
        vote_account: Pubkey,
    ) -> (Vec<Shred>, Hash) {
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
        let cache = ReedSolomonCache::default();
        let entries = vec![Entry::new(&Hash::default(), 1, vec![])];
        let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
            leader,
            &entries,
            false,
            Hash::new_from_array([0xcc; 32]),
            0,
            0,
            &cache,
            &mut ProcessShredsStats::default(),
        );
        let root = data[0].merkle_root().unwrap();
        let record = SlotSignatureRecord::sign(key, leader.pubkey(), slot, root, vote_account);
        let next_data = data.last().unwrap().index() + 1;
        let next_code = code.last().unwrap().index() + 1;
        let mut shreds: Vec<Shred> = data.into_iter().chain(code).collect();
        shreds.extend(
            shredder
                .make_shreds_from_data_slice(
                    leader,
                    &record.encode(),
                    true,
                    root,
                    next_data,
                    next_code,
                    &cache,
                    &mut ProcessShredsStats::default(),
                )
                .unwrap(),
        );
        (shreds, root)
    }

    fn anchors_for(
        key: &MlDsaIdentityKeypair,
        leader: &Pubkey,
        vote_account: &Pubkey,
    ) -> LeaderAnchors {
        vec![(
            *vote_account,
            key.level().as_u8(),
            x1_mldsa_program::identity_anchor::commitment(
                key.level().as_u8(),
                key.public_key(),
                leader,
                vote_account,
            ),
        )]
    }

    #[test]
    fn slot_signature_record_roundtrip_sizes_and_header() {
        for (level, size) in [(Level::MlDsa87, 7263), (Level::MlDsa44, 3776)] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[1; 32]).unwrap();
            let vote = Pubkey::new_unique();
            let record =
                SlotSignatureRecord::sign(&key, Pubkey::new_unique(), 5, Hash::new_unique(), vote);
            let bytes = record.encode();
            assert_eq!(bytes.len(), size);
            assert_eq!(SlotSignatureRecord::encoded_len(level), size);
            assert!(is_slot_signature_payload(&bytes));
            assert_eq!(SlotSignatureRecord::decode(&bytes).unwrap(), record);
            assert_eq!(
                SlotSignatureRecord::decode(&bytes[..size - 1]),
                Err(SlotSignatureError::Malformed)
            );
            let mut extra = bytes.clone();
            extra.push(0);
            assert_eq!(
                SlotSignatureRecord::decode(&extra),
                Err(SlotSignatureError::Malformed)
            );
            let mut bad_version = bytes.clone();
            bad_version[10] = 2;
            assert_eq!(
                SlotSignatureRecord::decode(&bad_version),
                Err(SlotSignatureError::Malformed)
            );
        }
        // Entry batches and block markers are not slot signature payloads.
        let entries = vec![Entry::new(&Hash::default(), 1, vec![])];
        assert!(!is_slot_signature_payload(
            &wincode::serialize(&entries).unwrap()
        ));
        let mut marker = vec![0u8; 8];
        marker.extend_from_slice(&1u16.to_le_bytes());
        assert!(!is_slot_signature_payload(&marker));
    }

    /// Entry FEC sets from `batches` (each a list of entries, shredded in
    /// one call, chained; `break_at` gives batch `i` a made-up chained
    /// root), then the trailing signature set over the last entry root.
    /// Returns (shreds, last entry root).
    fn make_chain(
        leader: &Keypair,
        key: &MlDsaIdentityKeypair,
        slot: Slot,
        batches: &[Vec<Entry>],
        break_at: Option<usize>,
    ) -> (Vec<Shred>, Hash) {
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
        let cache = ReedSolomonCache::default();
        let mut root = Hash::new_from_array([0xcc; 32]);
        let (mut next_data, mut next_code) = (0, 0);
        let mut shreds = vec![];
        for (i, entries) in batches.iter().enumerate() {
            let chained = if break_at == Some(i) {
                Hash::new_from_array([0xab; 32])
            } else {
                root
            };
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                leader,
                entries,
                false,
                chained,
                next_data,
                next_code,
                &cache,
                &mut ProcessShredsStats::default(),
            );
            root = data.last().unwrap().merkle_root().unwrap();
            next_data = data.last().unwrap().index() + 1;
            next_code = code.last().unwrap().index() + 1;
            shreds.extend(data.into_iter().chain(code));
        }
        let record = SlotSignatureRecord::sign(key, leader.pubkey(), slot, root, Pubkey::default());
        shreds.extend(
            shredder
                .make_shreds_from_data_slice(
                    leader,
                    &record.encode(),
                    true,
                    root,
                    next_data,
                    next_code,
                    &cache,
                    &mut ProcessShredsStats::default(),
                )
                .unwrap(),
        );
        (shreds, root)
    }

    fn ticks(n: usize, seed: u8) -> Vec<Entry> {
        (0..n)
            .map(|_| Entry::new(&Hash::new_from_array([seed; 32]), 1, vec![]))
            .collect()
    }

    /// Entries large enough for one shredder call to need several FEC sets.
    fn big_batch() -> Vec<Entry> {
        (0..400)
            .map(|_| {
                let tx = system_transaction::transfer(
                    &Keypair::new(),
                    &Pubkey::new_unique(),
                    1,
                    Hash::default(),
                );
                Entry::new(&Hash::default(), 1, vec![tx])
            })
            .collect()
    }

    /// F-1: the root replay checks the signature over is computed from the
    /// slot's own shreds: a chain from FEC set 0 to the trailing set, which
    /// must hold only the record; never the trailing set's claim.
    #[test]
    fn signed_slot_root_walks_the_chain() {
        let (leader, key, _) = setup(Level::MlDsa44);
        let slot = 11;
        // Replay's variant (one proof per FEC set) gives the same verdict on
        // every case below.
        let signed_slot_root = |shreds: &[Shred]| {
            let result = super::signed_slot_root(shreds);
            assert_eq!(signed_slot_root_of_stored(shreds), result);
            result
        };
        // One, three, and a multi-FEC-set batch: the last entry root.
        for batches in [
            vec![ticks(4, 1)],
            vec![ticks(4, 1), ticks(4, 2), ticks(4, 3)],
            vec![ticks(2, 1), big_batch()],
        ] {
            let (shreds, root) = make_chain(&leader, &key, slot, &batches, None);
            assert_eq!(signed_slot_root(&shreds), Ok((slot, root)));
            let data: Vec<Shred> = shreds.iter().filter(|s| s.is_data()).cloned().collect();
            assert_eq!(signed_slot_root_of_stored(&data), Ok((slot, root)));
            // Shred order does not matter.
            let mut reversed = shreds.clone();
            reversed.reverse();
            assert_eq!(signed_slot_root(&reversed), Ok((slot, root)));
        }
        // A broken link in the middle (batch 1 chains to a made-up root).
        let batches = vec![ticks(4, 1), ticks(4, 2), ticks(4, 3)];
        let (shreds, _) = make_chain(&leader, &key, slot, &batches, Some(1));
        assert_matches!(
            signed_slot_root(&shreds),
            Err(SlotRootError::BrokenChain(_))
        );
        // Block Y with the trailing set (record and claimed chained root) of
        // block X for the same slot: the trailing set does not chain to Y.
        let (x, _) = make_chain(&leader, &key, slot, &[ticks(4, 7)], None);
        let (y, _) = make_chain(&leader, &key, slot, &[ticks(4, 8)], None);
        let trailer_index = x.iter().find(|s| s.last_in_slot()).unwrap().fec_set_index();
        let spliced: Vec<Shred> = y
            .iter()
            .filter(|s| s.fec_set_index() != trailer_index)
            .chain(x.iter().filter(|s| s.fec_set_index() == trailer_index))
            .cloned()
            .collect();
        assert_matches!(
            signed_slot_root(&spliced),
            Err(SlotRootError::BrokenChain(_))
        );
        // No entry set at all, or missing FEC set 0.
        let trailer_only: Vec<Shred> = x
            .iter()
            .filter(|s| s.fec_set_index() == trailer_index)
            .cloned()
            .collect();
        assert_matches!(
            signed_slot_root(&trailer_only),
            Err(SlotRootError::MissingFirstFecSet(_))
        );
        // The trailing set chained to an entry FEC set that does not end a
        // data range (the first FEC set of a multi-set batch; the rest
        // dropped): the record would not be the trailing set's only range.
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
        let cache = ReedSolomonCache::default();
        let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
            &leader,
            &big_batch(),
            false,
            Hash::new_from_array([0xcc; 32]),
            0,
            0,
            &cache,
            &mut ProcessShredsStats::default(),
        );
        let first: Vec<Shred> = data
            .into_iter()
            .chain(code)
            .filter(|s| s.fec_set_index() == 0)
            .collect();
        assert!(
            first
                .iter()
                .filter(|s| s.is_data())
                .all(|s| !s.data_complete())
        );
        let root = first[0].merkle_root().unwrap();
        let next_data = first
            .iter()
            .filter(|s| s.is_data())
            .map(|s| s.index())
            .max()
            .unwrap()
            + 1;
        let next_code = first
            .iter()
            .filter(|s| s.is_code())
            .map(|s| s.index())
            .max()
            .unwrap()
            + 1;
        let record =
            SlotSignatureRecord::sign(&key, leader.pubkey(), slot, root, Pubkey::default());
        let mut truncated = first;
        truncated.extend(
            shredder
                .make_shreds_from_data_slice(
                    &leader,
                    &record.encode(),
                    true,
                    root,
                    next_data,
                    next_code,
                    &cache,
                    &mut ProcessShredsStats::default(),
                )
                .unwrap(),
        );
        assert_eq!(
            signed_slot_root(&truncated),
            Err(SlotRootError::TrailingSetNotRecordOnly)
        );
    }

    #[test]
    fn signature_fec_set_roundtrip_and_checks() {
        for level in [Level::MlDsa87, Level::MlDsa44] {
            let (leader, key, _) = setup(level);
            let vote = Pubkey::new_unique();
            let slot = 11;
            let (shreds, root) = make_signed_slot(&leader, &key, slot, vote);
            // The signature set is one FEC set, last in slot, chained to the
            // signed root, Ed25519-signed by the leader like every shred.
            let last = shreds
                .iter()
                .find(|s| s.is_data() && s.last_in_slot())
                .unwrap();
            let sig_set: Vec<_> = shreds
                .iter()
                .filter(|s| s.fec_set_index() == last.fec_set_index())
                .collect();
            assert!(
                sig_set
                    .iter()
                    .all(|s| s.chained_merkle_root().unwrap() == root)
            );
            assert!(sig_set.iter().all(|s| s.verify(&leader.pubkey())));
            let num_data = sig_set.iter().filter(|s| s.is_data()).count();
            let num_code = sig_set.len() - num_data;
            // One full FEC set at either level (merkle FEC sets are padded
            // to 32 data shreds): 32 x 1,203 + 32 x 1,228 = 77,792 bytes.
            assert_eq!((num_data, num_code), (32, 32));
            let mut data: Vec<_> = sig_set.iter().filter(|s| s.is_data()).collect();
            data.sort_by_key(|s| s.index());
            let payload = Shredder::deshred(data.iter().map(|s| s.payload())).unwrap();
            assert!(is_slot_signature_payload(&payload));

            let anchors = anchors_for(&key, &leader.pubkey(), &vote);
            let check = |payload: Option<&[u8]>, root: &Hash, anchors: &LeaderAnchors| {
                check_slot_signature(payload, slot, &leader.pubkey(), Some(root), anchors)
            };
            // Valid, with and without an anchor.
            assert_eq!(check(Some(&payload), &root, &anchors), Ok(()));
            assert_eq!(check(Some(&payload), &root, &vec![]), Ok(()));
            // Missing: rejected only if the leader has an anchor.
            assert_eq!(
                check(None, &root, &anchors),
                Err(SlotSignatureError::Missing)
            );
            assert_eq!(check(None, &root, &vec![]), Ok(()));
            // Another root (e.g. other entries), slot or leader.
            assert_eq!(
                check(Some(&payload), &Hash::new_unique(), &anchors),
                Err(SlotSignatureError::InvalidSignature)
            );
            assert_eq!(
                check_slot_signature(
                    Some(&payload),
                    slot + 1,
                    &leader.pubkey(),
                    Some(&root),
                    &anchors
                ),
                Err(SlotSignatureError::InvalidSignature)
            );
            assert_eq!(
                check_slot_signature(
                    Some(&payload),
                    slot,
                    &Pubkey::new_unique(),
                    Some(&root),
                    &vec![]
                ),
                Err(SlotSignatureError::InvalidSignature)
            );
            // Tampered signature or key bytes.
            for at in [payload.len() - 1, 44, 12] {
                let mut tampered = payload.clone();
                tampered[at] ^= 1;
                assert!(
                    check(Some(&tampered), &root, &anchors).is_err(),
                    "byte {at}"
                );
            }
            // A valid signature by a key that is not the anchored one.
            let other = MlDsaIdentityKeypair::from_seed(level, &[9; 32]).unwrap();
            let other_payload =
                SlotSignatureRecord::sign(&other, leader.pubkey(), slot, root, vote).encode();
            assert_eq!(
                check(Some(&other_payload), &root, &anchors),
                Err(SlotSignatureError::NotAnchoredKey)
            );
            assert_eq!(check(Some(&other_payload), &root, &vec![]), Ok(()));
            // The anchored key, but naming another vote account.
            let other_vote =
                SlotSignatureRecord::sign(&key, leader.pubkey(), slot, root, Pubkey::new_unique())
                    .encode();
            assert_eq!(
                check(Some(&other_vote), &root, &anchors),
                Err(SlotSignatureError::NotAnchoredKey)
            );
        }
    }

    /// X1 R6: the leader's key choice (`select_slot_signing_key`) matches
    /// what replay checks (`check_slot_signature` with the same anchors).
    #[test]
    fn test_select_slot_signing_key() {
        use std::sync::Arc;
        let leader = Pubkey::new_unique();
        let (vote, default_vote) = (Pubkey::new_unique(), Pubkey::new_unique());
        let old = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[1; 32]).unwrap());
        let new = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[2; 32]).unwrap());
        let anchor = |key: &MlDsaIdentityKeypair, vote: &Pubkey| {
            (
                *vote,
                key.level().as_u8(),
                x1_mldsa_program::identity_anchor::commitment(
                    key.level().as_u8(),
                    key.public_key(),
                    &leader,
                    vote,
                ),
            )
        };
        let both = vec![old.clone(), new.clone()];
        let pick = |keys: &[Arc<MlDsaIdentityKeypair>], anchors: &LeaderAnchors| {
            select_slot_signing_key(keys, &leader, anchors, &default_vote)
                .map(|(key, vote)| (key.public_key().to_vec(), vote))
        };
        // No anchor: the first key, with the configured vote account.
        assert_eq!(
            pick(&both, &vec![]),
            Some((old.public_key().to_vec(), default_vote))
        );
        assert_eq!(pick(&[], &vec![]), None);
        // Anchored to the second key: that key, with the anchored account.
        let anchors = vec![anchor(&new, &vote)];
        assert_eq!(
            pick(&both, &anchors),
            Some((new.public_key().to_vec(), vote))
        );
        // Not configured / same key for another vote account / wrong level.
        assert_eq!(pick(&both[..1], &anchors), None);
        assert_eq!(
            pick(&both, &vec![anchor(&new, &default_vote)]).unwrap().1,
            default_vote
        );
        let mut wrong_level = anchor(&old, &vote);
        wrong_level.1 = 44;
        assert_eq!(pick(&both, &vec![wrong_level]), None);
        // What the leader signs with is what replay accepts.
        let (key, vote_account) =
            select_slot_signing_key(&both, &leader, &anchors, &default_vote).unwrap();
        let root = Hash::new_unique();
        let record = SlotSignatureRecord::sign(key, leader, 7, root, vote_account);
        assert_eq!(
            check_slot_signature(Some(&record.encode()), 7, &leader, Some(&root), &anchors),
            Ok(())
        );
        let record = SlotSignatureRecord::sign(&old, leader, 7, root, vote_account);
        assert_eq!(
            check_slot_signature(Some(&record.encode()), 7, &leader, Some(&root), &anchors),
            Err(SlotSignatureError::NotAnchoredKey)
        );
    }

    /// What [`signed_slot_root_of_stored`] relies on: the blockstore keeps one
    /// merkle root per FEC set. A data shred of another version of the block
    /// (same slot, same FEC set, another root) is refused at insertion, so
    /// the stored data shreds of a set all carry the root of the first one.
    #[test]
    fn blockstore_keeps_one_merkle_root_per_fec_set() {
        use crate::blockstore::Blockstore;
        let (leader, key, _) = setup(Level::MlDsa44);
        let slot = 11;
        let (x, root) = make_chain(&leader, &key, slot, &[ticks(4, 7)], None);
        let (y, _) = make_chain(&leader, &key, slot, &[ticks(4, 8)], None);
        let data = |shreds: &[Shred]| -> Vec<Shred> {
            shreds.iter().filter(|s| s.is_data()).cloned().collect()
        };
        let (x, y) = (data(&x), data(&y));
        // Shred 1 of X is missing; Y's shred 1 (same index and FEC set,
        // another root) arrives in its place.
        let y1 = y.iter().find(|s| s.index() == 1).unwrap().clone();
        assert_eq!(y1.fec_set_index(), 0);
        assert_ne!(y1.merkle_root().unwrap(), x[0].merkle_root().unwrap());
        let ledger_path = crate::get_tmp_ledger_path_auto_delete!();
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        blockstore
            .insert_shreds(
                x.iter()
                    .filter(|s| s.index() != 1)
                    .cloned()
                    .collect::<Vec<_>>(),
                None,
                false,
            )
            .unwrap();
        blockstore.insert_shreds(vec![y1], None, false).unwrap();
        assert!(blockstore.get_data_shred(slot, 1).unwrap().is_none());
        assert!(!blockstore.is_full(slot));
        // X's own shred completes the slot; every stored shred has X's root.
        let x1 = x.iter().find(|s| s.index() == 1).unwrap().clone();
        blockstore.insert_shreds(vec![x1], None, false).unwrap();
        assert!(blockstore.is_full(slot));
        let stored = blockstore.get_data_shreds_for_slot(slot, 0).unwrap();
        assert_eq!(stored, x);
        assert_eq!(signed_slot_root_of_stored(&stored), Ok((slot, root)));
    }

    /// The other ways a data shred of another version of the block could
    /// reach a FEC set the blockstore already holds, on the untrusted path
    /// (turbine, repair, erasure recovery): the set's first shred is a
    /// coding shred, both versions in one batch, the other version first,
    /// and coding shreds of the other version arriving to recover from. In
    /// every case the stored data shreds of a set carry one root. The
    /// trusted path (the leader's own broadcast) does not check, so a mixed
    /// set is possible there; the per-shred walk refuses it and the per-set
    /// walk does not see it, which is why replay uses the per-set walk only
    /// for slots the node did not lead (`ConfirmationProgress::
    /// mldsa_slot_root_per_fec_set`).
    #[test]
    fn blockstore_one_merkle_root_per_fec_set_every_untrusted_path() {
        use {
            crate::{blockstore::Blockstore, shred::filter::ShredRecoveryContext},
            solana_runtime::bank::Bank,
            solana_streamer::evicting_sender::EvictingSender,
            std::{borrow::Cow, sync::Arc},
        };
        let (leader, key, _) = setup(Level::MlDsa44);
        let slot = 11;
        let (x, root) = make_chain(&leader, &key, slot, &[ticks(4, 7)], None);
        let (y, _) = make_chain(&leader, &key, slot, &[ticks(4, 8)], None);
        let data = |shreds: &[Shred]| -> Vec<Shred> {
            shreds.iter().filter(|s| s.is_data()).cloned().collect()
        };
        let code_of_set_0 = |shreds: &[Shred]| -> Vec<Shred> {
            shreds
                .iter()
                .filter(|s| s.is_code() && s.fec_set_index() == 0)
                .cloned()
                .collect()
        };
        let x_data = data(&x);
        let x_shred = |index: u32| x_data.iter().find(|s| s.index() == index).unwrap().clone();
        let y1 = data(&y).into_iter().find(|s| s.index() == 1).unwrap();
        assert_eq!(y1.fec_set_index(), 0);
        assert_ne!(y1.merkle_root().unwrap(), root_of_set_0(&x));
        let open = || {
            let ledger_path = crate::get_tmp_ledger_path_auto_delete!();
            let blockstore = Blockstore::open(ledger_path.path()).unwrap();
            (ledger_path, blockstore)
        };
        // The stored data shreds of each set carry one root.
        let one_root_per_set = |blockstore: &Blockstore| {
            let stored = blockstore.get_data_shreds_for_slot(slot, 0).unwrap();
            let mut roots = BTreeMap::new();
            for shred in &stored {
                let root = shred.merkle_root().unwrap();
                assert_eq!(*roots.entry(shred.fec_set_index()).or_insert(root), root);
            }
            stored
        };
        let recovery_context = || {
            let genesis_config = crate::genesis_utils::create_genesis_config(2).genesis_config;
            let (sender, _) = EvictingSender::new_bounded(1_000);
            ShredRecoveryContext::new(
                ReedSolomonCache::default(),
                sender,
                Arc::new(Bank::new_for_tests(&genesis_config)),
                42, // the shred version of `make_chain`
            )
        };
        let insert_with_recovery = |blockstore: &Blockstore, shreds: Vec<Shred>| {
            blockstore
                .insert_shreds_handle_duplicate(
                    shreds
                        .into_iter()
                        .map(|shred| (Cow::Owned(shred), false))
                        .collect::<Vec<_>>(),
                    None,
                    false, // is_trusted
                    &mut recovery_context(),
                    &|_| {},
                    &mut crate::blockstore_metrics::BlockstoreInsertionMetrics::default(),
                )
                .unwrap();
        };

        // (a) The first shred received of set 0 is a coding shred of X.
        {
            let (_path, blockstore) = open();
            let c0 = code_of_set_0(&x).swap_remove(0);
            blockstore.insert_shreds(vec![c0], None, false).unwrap();
            blockstore
                .insert_shreds(vec![y1.clone()], None, false)
                .unwrap();
            assert!(blockstore.get_data_shred(slot, 1).unwrap().is_none());
        }
        // (b) One batch: X's shred 0, then Y's shred 1.
        {
            let (_path, blockstore) = open();
            blockstore
                .insert_shreds(vec![x_shred(0), y1.clone()], None, false)
                .unwrap();
            assert!(blockstore.get_data_shred(slot, 0).unwrap().is_some());
            assert!(blockstore.get_data_shred(slot, 1).unwrap().is_none());
        }
        // (c) Y's shred first: X's shreds of that set are the ones refused;
        // the slot is not full and the per-set walk does not give X's root.
        {
            let (_path, blockstore) = open();
            blockstore
                .insert_shreds(vec![y1.clone()], None, false)
                .unwrap();
            blockstore
                .insert_shreds(x_data.clone(), None, false)
                .unwrap();
            let stored = one_root_per_set(&blockstore);
            assert!(!blockstore.is_full(slot));
            assert_ne!(signed_slot_root_of_stored(&stored), Ok((slot, root)));
        }
        // (d) Erasure recovery: X's data shreds 1..=4 are missing. Y's
        // coding shreds of set 0 are refused, so nothing of Y is recovered;
        // X's coding shreds then recover X's missing shreds, which pass the
        // same check, and the full slot has X's root by both walks.
        {
            let (_path, blockstore) = open();
            let partial: Vec<_> = x_data
                .iter()
                .filter(|s| !(1..=4).contains(&s.index()))
                .cloned()
                .collect();
            blockstore.insert_shreds(partial, None, false).unwrap();
            insert_with_recovery(&blockstore, code_of_set_0(&y));
            for index in 1..=4 {
                assert!(blockstore.get_data_shred(slot, index).unwrap().is_none());
            }
            assert!(
                blockstore
                    .get_coding_shreds_for_slot(slot, 0)
                    .unwrap()
                    .is_empty()
            );
            insert_with_recovery(&blockstore, code_of_set_0(&x));
            assert!(blockstore.is_full(slot));
            let stored = one_root_per_set(&blockstore);
            assert_eq!(stored, x_data);
            assert_eq!(signed_slot_root(&stored), Ok((slot, root)));
            assert_eq!(signed_slot_root_of_stored(&stored), Ok((slot, root)));
        }
        // (d') Y's data shred first, then X's coding shreds: refused, X's
        // missing shreds are not recovered into Y's set.
        {
            let (_path, blockstore) = open();
            blockstore
                .insert_shreds(vec![y1.clone()], None, false)
                .unwrap();
            insert_with_recovery(&blockstore, code_of_set_0(&x));
            one_root_per_set(&blockstore);
            assert!(blockstore.get_data_shred(slot, 0).unwrap().is_none());
        }
        // (e) Trusted insert (the leader's own broadcast) does not check: a
        // mixed set is stored. The per-shred walk refuses it; the per-set
        // walk returns X's root (the first stored shred is X's).
        {
            let (_path, blockstore) = open();
            blockstore
                .insert_shreds(
                    x_data
                        .iter()
                        .filter(|s| s.index() != 1)
                        .cloned()
                        .collect::<Vec<_>>(),
                    None,
                    false,
                )
                .unwrap();
            blockstore
                .insert_shreds(vec![y1.clone()], None, true)
                .unwrap();
            assert!(blockstore.is_full(slot));
            let stored = blockstore.get_data_shreds_for_slot(slot, 0).unwrap();
            assert_eq!(
                signed_slot_root(&stored),
                Err(SlotRootError::InconsistentFecSet(0))
            );
            assert_eq!(signed_slot_root_of_stored(&stored), Ok((slot, root)));
        }
    }

    fn root_of_set_0(shreds: &[Shred]) -> Hash {
        shreds
            .iter()
            .find(|s| s.fec_set_index() == 0)
            .unwrap()
            .merkle_root()
            .unwrap()
    }

    /// Entries of about `data_shreds` merkle data shreds (64 copies of a
    /// transfer per entry; shredding does not check the transactions).
    fn filler(data_shreds: usize) -> Vec<Entry> {
        let tx = system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::default(),
        );
        // Hash, count, length prefix, 64 transactions.
        let entry_size = 48 + 64 * bincode::serialized_size(&tx).unwrap() as usize;
        // ~1 KB of entry data per chained, resigned merkle data shred.
        let entries = data_shreds * 960 / entry_size;
        (0..entries)
            .map(|i| {
                Entry::new(
                    &Hash::new_from_array([i as u8; 32]),
                    1,
                    vec![tx.clone(); 64],
                )
            })
            .collect()
    }

    /// Review F-4 (b): what replay pays per signed slot on top of upstream:
    /// a second read of the slot's data shreds from the blockstore and the
    /// chain walk (one merkle proof per shred). Timing only, ignored by
    /// default; run in a release build:
    /// `cargo test --release -p solana-ledger --lib -- --ignored x1_measure --nocapture`.
    #[test]
    #[ignore]
    fn x1_measure_signed_slot_root_cost() {
        use {
            crate::blockstore::Blockstore,
            std::time::{Duration, Instant},
        };
        agave_logger::setup_with_default("info");
        let (leader, key, _) = setup(Level::MlDsa87);
        let slot = 11;
        let median = |mut v: Vec<Duration>| {
            v.sort();
            v[v.len() / 2]
        };
        for (label, batches) in [
            ("small block", vec![ticks(64, 1)]),
            ("1k data shreds", vec![filler(1_000)]),
            (
                "full-size block",
                vec![filler(crate::shred::MAX_DATA_SHREDS_PER_SLOT - 600)],
            ),
        ] {
            let (shreds, root) = make_chain(&leader, &key, slot, &batches, None);
            let data: Vec<Shred> = shreds.iter().filter(|s| s.is_data()).cloned().collect();
            let (count, bytes) = (
                data.len(),
                data.iter().map(|s| s.payload().len()).sum::<usize>(),
            );
            assert!(count <= crate::shred::MAX_DATA_SHREDS_PER_SLOT);
            let fec_sets = data
                .iter()
                .map(|s| s.fec_set_index())
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            let ledger_path = get_tmp_ledger_path_auto_delete!();
            let blockstore = Blockstore::open(ledger_path.path()).unwrap();
            blockstore.insert_shreds(data, None, false).unwrap();
            assert!(blockstore.is_full(slot));
            let (mut read, mut walk, mut walk_stored) = (vec![], vec![], vec![]);
            for _ in 0..9 {
                let start = Instant::now();
                let got = blockstore.get_data_shreds_for_slot(slot, 0).unwrap();
                read.push(start.elapsed());
                assert_eq!(got.len(), count);
                let start = Instant::now();
                assert_eq!(signed_slot_root(&got), Ok((slot, root)));
                walk.push(start.elapsed());
                let start = Instant::now();
                assert_eq!(signed_slot_root_of_stored(&got), Ok((slot, root)));
                walk_stored.push(start.elapsed());
            }
            let (read, walk, walk_stored) = (median(read), median(walk), median(walk_stored));
            log::info!(
                "x1-measure signed-slot-root {label}: {count} data shreds ({bytes} bytes, \
                 {fec_sets} FEC sets): blockstore read {read:?}; chain walk, proof per shred \
                 {walk:?} (total {:?}), proof per FEC set (replay) {walk_stored:?} (total {:?}) \
                 (median of 9)",
                read + walk,
                read + walk_stored
            );
        }
    }
}
