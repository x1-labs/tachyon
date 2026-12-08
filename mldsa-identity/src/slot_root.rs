//! One ML-DSA signature per slot by the leader's identity key.
//!
//! Merkle shreds already carry an Ed25519 signature of the leader over each
//! FEC set's merkle root, and every FEC set carries the merkle root of the
//! previous one (the chained merkle root). The merkle root of a slot's last
//! entry FEC set therefore commits to every shred of the slot, provided the
//! verifier checks the chain itself (replay does:
//! `solana_ledger::shred::mldsa_slot_root::signed_slot_root`). The leader
//! signs that one root with its ML-DSA identity key:
//!
//! ```text
//! payload   = version:u8 (=1) || slot:u64 LE || leader:[u8;32] || merkle_root:[u8;32]
//! signature = ML-DSA.Sign(identity key, payload, ctx = "x1-mldsa-slot-root-v1")
//! encoded   = payload || level:u8 || signature            (4,701 bytes at level 87)
//! ```
//!
//! Receivers verify it against the key bound to the slot leader
//! ([`crate::MlDsaIdentityCache`]). Computing the root from shreds and
//! checking the chain is in `solana-ledger` (`shred::mldsa_slot_root`).

use {
    crate::{
        IdentityError, Level, MlDsaIdentityCache, MlDsaIdentityKeypair, SLOT_ROOT_CONTEXT,
        identity_level, verify,
    },
    solana_pubkey::Pubkey,
};

/// Slot signature record version.
pub const SLOT_ROOT_SIGNATURE_VERSION: u8 = 1;
/// Payload size: version, slot, leader, merkle root.
pub const SLOT_ROOT_PAYLOAD_SIZE: usize = 1 + 8 + 32 + 32;

/// The leader's ML-DSA signature over a slot's last merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotRootSignature {
    pub slot: u64,
    pub leader: Pubkey,
    pub merkle_root: [u8; 32],
    pub level: Level,
    pub signature: Vec<u8>,
}

fn payload(slot: u64, leader: &Pubkey, merkle_root: &[u8; 32]) -> [u8; SLOT_ROOT_PAYLOAD_SIZE] {
    let mut out = [0u8; SLOT_ROOT_PAYLOAD_SIZE];
    out[0] = SLOT_ROOT_SIGNATURE_VERSION;
    out[1..9].copy_from_slice(&slot.to_le_bytes());
    out[9..41].copy_from_slice(leader.as_ref());
    out[41..73].copy_from_slice(merkle_root);
    out
}

impl SlotRootSignature {
    /// Sign `merkle_root` (of the last FEC set of `slot`) as `leader`.
    pub fn sign(
        key: &MlDsaIdentityKeypair,
        leader: Pubkey,
        slot: u64,
        merkle_root: [u8; 32],
    ) -> Self {
        Self {
            slot,
            leader,
            merkle_root,
            level: key.level(),
            signature: key.sign_slot_root(&payload(slot, &leader, &merkle_root)),
        }
    }

    pub fn signing_payload(&self) -> [u8; SLOT_ROOT_PAYLOAD_SIZE] {
        payload(self.slot, &self.leader, &self.merkle_root)
    }

    /// Encoded size at `level` (4,701 bytes for ML-DSA-87, 2,494 for -44).
    pub const fn encoded_len(level: Level) -> usize {
        (SLOT_ROOT_PAYLOAD_SIZE + 1).saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_payload().to_vec();
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() <= SLOT_ROOT_PAYLOAD_SIZE {
            return Err(IdentityError::Malformed("truncated"));
        }
        if bytes[0] != SLOT_ROOT_SIGNATURE_VERSION {
            return Err(IdentityError::UnsupportedVersion(bytes[0]));
        }
        let level_byte = bytes[SLOT_ROOT_PAYLOAD_SIZE];
        let level =
            identity_level(level_byte).ok_or(IdentityError::UnsupportedLevel(level_byte))?;
        if bytes.len() != Self::encoded_len(level) {
            return Err(IdentityError::Malformed("length"));
        }
        Ok(Self {
            slot: u64::from_le_bytes(bytes[1..9].try_into().unwrap()),
            leader: Pubkey::new_from_array(bytes[9..41].try_into().unwrap()),
            merkle_root: bytes[41..73].try_into().unwrap(),
            level,
            signature: bytes[SLOT_ROOT_PAYLOAD_SIZE.saturating_add(1)..].to_vec(),
        })
    }

    /// Verify against an explicit key (AWS-LC).
    pub fn verify_with_key(&self, level: Level, public_key: &[u8]) -> Result<(), IdentityError> {
        if level != self.level {
            return Err(IdentityError::LevelMismatch);
        }
        if verify(
            level,
            public_key,
            &self.signing_payload(),
            SLOT_ROOT_CONTEXT,
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(IdentityError::InvalidSignature)
        }
    }

    /// Verify that `expected_leader` (the slot leader from the leader
    /// schedule) signed this root with the key bound to it in `cache`.
    pub fn verify(
        &self,
        expected_leader: &Pubkey,
        cache: &MlDsaIdentityCache,
    ) -> Result<(), IdentityError> {
        if self.leader != *expected_leader {
            return Err(IdentityError::IdentityMismatch);
        }
        let bound = cache
            .get(expected_leader)
            .ok_or(IdentityError::MissingBinding)?;
        self.verify_with_key(bound.level, &bound.public_key)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::MlDsaIdentityBinding};

    #[test]
    fn sign_verify_encode() {
        let leader = Pubkey::new_unique();
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[1; 32]).unwrap();
        let mut cache = MlDsaIdentityCache::new();
        cache
            .insert(&leader, &MlDsaIdentityBinding::new(leader, &key, 1))
            .unwrap();
        let sig = SlotRootSignature::sign(&key, leader, 42, [7; 32]);
        assert_eq!(sig.encode().len(), 4701);
        assert_eq!(SlotRootSignature::encoded_len(Level::MlDsa44), 2494);
        let back = SlotRootSignature::decode(&sig.encode()).unwrap();
        assert_eq!(back, sig);
        back.verify(&leader, &cache).unwrap();

        // Tampered root / slot.
        let mut t = sig.clone();
        t.merkle_root[0] ^= 1;
        assert_eq!(
            t.verify(&leader, &cache),
            Err(IdentityError::InvalidSignature)
        );
        let mut t = sig.clone();
        t.slot = 43;
        assert_eq!(
            t.verify(&leader, &cache),
            Err(IdentityError::InvalidSignature)
        );
        // Not the slot leader.
        assert_eq!(
            sig.verify(&Pubkey::new_unique(), &cache),
            Err(IdentityError::IdentityMismatch)
        );
        // Leader without a binding.
        assert_eq!(
            sig.verify(&leader, &MlDsaIdentityCache::new()),
            Err(IdentityError::MissingBinding)
        );
        // Signed by another ML-DSA key than the bound one.
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[2; 32]).unwrap();
        let forged = SlotRootSignature::sign(&other, leader, 42, [7; 32]);
        assert_eq!(
            forged.verify(&leader, &cache),
            Err(IdentityError::InvalidSignature)
        );
        // Bad encodings.
        let enc = sig.encode();
        assert!(SlotRootSignature::decode(&enc[..enc.len() - 1]).is_err());
        let mut v = enc.clone();
        v.push(0);
        assert!(SlotRootSignature::decode(&v).is_err());
        let mut v = enc;
        v[SLOT_ROOT_PAYLOAD_SIZE] = 44;
        assert_eq!(
            SlotRootSignature::decode(&v),
            Err(IdentityError::Malformed("length"))
        );
    }
}
