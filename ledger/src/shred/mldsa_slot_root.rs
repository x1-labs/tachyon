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
//! This module is the signing and verification library. Carrying the
//! signature from the leader to the cluster (and acting on it in replay) is
//! not part of this release; see `docs/mldsa/IDENTITY-KEYS.md`.

use {
    crate::shred::Shred,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    std::collections::BTreeMap,
    thiserror::Error,
    x1_mldsa_identity::{
        IdentityError, MlDsaIdentityCache, MlDsaIdentityKeypair, SlotRootSignature,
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

fn fec_sets(shreds: &[Shred]) -> Result<(Slot, FecSets, Option<u32>), SlotRootError> {
    let slot = shreds.first().ok_or(SlotRootError::Empty)?.slot();
    let mut sets = FecSets::new();
    let mut last_fec_set = None;
    for shred in shreds {
        if shred.slot() != slot {
            return Err(SlotRootError::MixedSlots);
        }
        let not_merkle = |e: crate::shred::Error| SlotRootError::NotMerkle(e.to_string());
        let root = shred.merkle_root().map_err(not_merkle)?;
        let chained = shred.chained_merkle_root().map_err(not_merkle)?;
        let fec_set_index = shred.fec_set_index();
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
    let (slot, sets, last) = fec_sets(shreds)?;
    let last = last.ok_or(SlotRootError::NoLastShred)?;
    Ok((slot, sets[&last].0))
}

/// Check that the FEC sets in `shreds` form one chain from FEC set 0 to the
/// FEC set with the last-in-slot data shred, each FEC set's chained merkle
/// root being the merkle root of the FEC set before it, and return the slot
/// and the last root. (FEC set 0 chains to the parent slot's last root,
/// which is not checked here.)
pub fn verify_slot_chain(shreds: &[Shred]) -> Result<(Slot, Hash), SlotRootError> {
    let (slot, sets, last) = fec_sets(shreds)?;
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
    Ok((slot, sets[&last].0))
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

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::shred::{ProcessShredsStats, ReedSolomonCache, Shredder},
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
}
