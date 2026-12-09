//! Node identity -> verified ML-DSA identity key.
//!
//! Rules ([`MlDsaIdentityCache::insert`]):
//!
//! * The gossip signer of the chunks must be the identity in the binding
//!   (the Ed25519 half of the binding), and the binding signature must verify
//!   under the key it carries (the ML-DSA half).
//! * First binding seen for an identity: pinned (trust on first use).
//! * Same key again: accepted only with a larger `issued_at` (refresh);
//!   the same or an older one is [`IdentityError::Stale`] (replay).
//! * Another key: accepted only as a rotation that names the pinned key's
//!   commitment, is signed by the pinned key and is newer. Anything else is
//!   [`IdentityError::RebindWithoutRotation`]. Someone who can forge Ed25519
//!   signatures can therefore publish chunks for any identity, but cannot
//!   move an identity this node has pinned to a key of their choosing.
//!
//! The pin lives in memory. The durable source is the on-chain identity
//! anchor (`x1_mldsa_program::identity_anchor`, a commitment in the vote
//! account, `enable_mldsa_identity_anchor`), loaded with
//! [`MlDsaIdentityCache::set_onchain_anchors`] from the root bank. It takes
//! precedence over gossip:
//!
//! * an identity with an anchor accepts only a binding whose key is an
//!   anchored one; such a binding replaces whatever was pinned (no rotation
//!   needed: the chain already authorized the key), and a pinned key that
//!   no anchor names is dropped when the anchors are loaded;
//! * an identity without an anchor follows the trust-on-first-use rules
//!   above.

use {
    crate::{IdentityError, Level, MlDsaIdentityBinding, chunks},
    solana_pubkey::Pubkey,
    std::{collections::HashMap, sync::Arc},
};

/// Upper bound on cached identities (same as gossip's unique-pubkey
/// capacity, `CRDS_UNIQUE_PUBKEY_CAPACITY`).
pub const MAX_CACHED_IDENTITIES: usize = 8192;

/// A verified ML-DSA key bound to a node identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundKey {
    pub level: Level,
    pub public_key: Arc<Vec<u8>>,
    pub commitment: [u8; 32],
    pub issued_at: u64,
}

/// What an accepted binding did to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheUpdate {
    /// First binding for this identity.
    New,
    /// Same key, newer `issued_at`.
    Refreshed,
    /// Key replaced through a valid rotation.
    Rotated,
}

/// An on-chain identity anchor: vote account, level and commitment
/// (`x1_mldsa_program::identity_anchor::commitment`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchoredKey {
    pub vote_account: Pubkey,
    pub level: u8,
    pub commitment: [u8; 32],
}

impl AnchoredKey {
    /// Whether `public_key` at `level` is this anchor's key for `identity`.
    pub fn matches(&self, identity: &Pubkey, level: Level, public_key: &[u8]) -> bool {
        self.level == level.as_u8()
            && x1_mldsa_program::identity_anchor::commitment(
                self.level,
                public_key,
                identity,
                &self.vote_account,
            ) == self.commitment
    }
}

#[derive(Debug, Default)]
pub struct MlDsaIdentityCache {
    entries: HashMap<Pubkey, BoundKey>,
    anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
}

impl MlDsaIdentityCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, identity: &Pubkey) -> Option<&BoundKey> {
        self.entries.get(identity)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Pubkey, &BoundKey)> {
        self.entries.iter()
    }

    /// The on-chain anchors of `identity`.
    pub fn anchors(&self, identity: &Pubkey) -> &[AnchoredKey] {
        self.anchors.get(identity).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Replace the on-chain anchors (from the root bank's vote accounts) and
    /// drop every pinned key that an anchored identity's anchors do not
    /// name. Returns the identities whose pin was dropped.
    pub fn set_onchain_anchors(
        &mut self,
        anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
    ) -> Vec<Pubkey> {
        self.anchors = anchors;
        let anchors = &self.anchors;
        let mut dropped = vec![];
        self.entries.retain(|identity, bound| {
            let keep = anchors.get(identity).is_none_or(|a| {
                a.iter()
                    .any(|a| a.matches(identity, bound.level, &bound.public_key))
            });
            if !keep {
                dropped.push(*identity);
            }
            keep
        });
        dropped
    }

    /// Verify `binding` (signed in gossip by `signer`) and apply it.
    pub fn insert(
        &mut self,
        signer: &Pubkey,
        binding: &MlDsaIdentityBinding,
    ) -> Result<CacheUpdate, IdentityError> {
        if *signer != binding.identity {
            return Err(IdentityError::IdentityMismatch);
        }
        let commitment = binding.commitment();
        let anchors = self.anchors(&binding.identity);
        let anchored = !anchors.is_empty();
        // On-chain anchor: only an anchored key, and it wins over the pin.
        if anchored
            && !anchors
                .iter()
                .any(|a| a.matches(&binding.identity, binding.level, &binding.public_key))
        {
            return Err(IdentityError::NotAnchoredKey);
        }
        // Cheap checks against the pinned entry before any ML-DSA verify.
        let update = match self.entries.get(&binding.identity) {
            None if self.entries.len() >= MAX_CACHED_IDENTITIES => {
                return Err(IdentityError::CacheFull);
            }
            None => CacheUpdate::New,
            Some(pinned)
                if binding.issued_at <= pinned.issued_at
                    && (!anchored || pinned.commitment == commitment) =>
            {
                return Err(IdentityError::Stale);
            }
            Some(pinned) if pinned.commitment == commitment => CacheUpdate::Refreshed,
            Some(_) if anchored => CacheUpdate::Rotated,
            Some(pinned) => {
                binding.verify_rotation(pinned.level, &pinned.public_key)?;
                CacheUpdate::Rotated
            }
        };
        binding.verify()?;
        self.entries.insert(
            binding.identity,
            BoundKey {
                level: binding.level,
                public_key: Arc::new(binding.public_key.clone()),
                commitment,
                issued_at: binding.issued_at,
            },
        );
        Ok(update)
    }

    /// Assemble the chunks held for `signer`, decode, verify and apply.
    pub fn insert_chunks<'a>(
        &mut self,
        signer: &Pubkey,
        chunks: impl IntoIterator<Item = &'a chunks::BindingChunk>,
    ) -> Result<CacheUpdate, IdentityError> {
        let encoded =
            chunks::assemble(chunks).ok_or(IdentityError::Malformed("incomplete chunk set"))?;
        let binding = MlDsaIdentityBinding::decode(&encoded)?;
        self.insert(signer, &binding)
    }

    /// Drop an identity (e.g. no longer in gossip and unstaked).
    pub fn remove(&mut self, identity: &Pubkey) -> Option<BoundKey> {
        self.entries.remove(identity)
    }

    /// Keep only the identities for which `keep` holds (the identity service
    /// keeps the staked ones, so the cache never fills up with identities
    /// that left); returns the dropped ones.
    pub fn retain_identities(&mut self, mut keep: impl FnMut(&Pubkey) -> bool) -> Vec<Pubkey> {
        let mut dropped = vec![];
        self.entries.retain(|identity, _| {
            let kept = keep(identity);
            if !kept {
                dropped.push(*identity);
            }
            kept
        });
        dropped
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::MlDsaIdentityKeypair};

    fn key(level: Level, b: u8) -> MlDsaIdentityKeypair {
        MlDsaIdentityKeypair::from_seed(level, &[b; 32]).unwrap()
    }

    #[test]
    fn valid_binding_is_pinned() {
        let id = Pubkey::new_unique();
        let k = key(Level::MlDsa87, 1);
        let mut cache = MlDsaIdentityCache::new();
        let b = MlDsaIdentityBinding::new(id, &k, 100);
        assert_eq!(cache.insert(&id, &b), Ok(CacheUpdate::New));
        let bound = cache.get(&id).unwrap();
        assert_eq!(bound.level, Level::MlDsa87);
        assert_eq!(bound.public_key.as_slice(), k.public_key());
        assert_eq!(bound.commitment, k.commitment());
    }

    #[test]
    fn wrong_signature_is_refused() {
        let id = Pubkey::new_unique();
        let mut b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa87, 1), 100);
        b.signature[0] ^= 1;
        let mut cache = MlDsaIdentityCache::new();
        assert_eq!(cache.insert(&id, &b), Err(IdentityError::InvalidSignature));
        assert!(cache.is_empty());
    }

    #[test]
    fn wrong_identity_is_refused() {
        let id = Pubkey::new_unique();
        let b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa87, 1), 100);
        let mut cache = MlDsaIdentityCache::new();
        // Chunks signed in gossip by another node.
        assert_eq!(
            cache.insert(&Pubkey::new_unique(), &b),
            Err(IdentityError::IdentityMismatch)
        );
        // A binding signed for another identity, relabelled.
        let mut t = b.clone();
        t.identity = Pubkey::new_unique();
        assert_eq!(
            cache.insert(&t.identity.clone(), &t),
            Err(IdentityError::InvalidSignature)
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn replay_of_older_or_same_binding_is_stale() {
        let id = Pubkey::new_unique();
        let k = key(Level::MlDsa44, 1);
        let mut cache = MlDsaIdentityCache::new();
        let b1 = MlDsaIdentityBinding::new(id, &k, 100);
        let b2 = MlDsaIdentityBinding::new(id, &k, 200);
        assert_eq!(cache.insert(&id, &b2), Ok(CacheUpdate::New));
        assert_eq!(cache.insert(&id, &b1), Err(IdentityError::Stale));
        assert_eq!(cache.insert(&id, &b2), Err(IdentityError::Stale));
        let b3 = MlDsaIdentityBinding::new(id, &k, 300);
        assert_eq!(cache.insert(&id, &b3), Ok(CacheUpdate::Refreshed));
        assert_eq!(cache.get(&id).unwrap().issued_at, 300);
    }

    #[test]
    fn rebind_needs_rotation_by_the_pinned_key() {
        let id = Pubkey::new_unique();
        let honest = key(Level::MlDsa87, 1);
        let attacker = key(Level::MlDsa87, 2);
        let mut cache = MlDsaIdentityCache::new();
        cache
            .insert(&id, &MlDsaIdentityBinding::new(id, &honest, 100))
            .unwrap();
        // An attacker who can sign as the Ed25519 identity publishes a newer
        // binding of their own ML-DSA key: refused.
        let forged = MlDsaIdentityBinding::new(id, &attacker, 200);
        assert_eq!(
            cache.insert(&id, &forged),
            Err(IdentityError::RebindWithoutRotation)
        );
        // ...also with a rotation they signed themselves.
        let self_rotated = MlDsaIdentityBinding::new_rotation(id, &attacker, &attacker, 200);
        assert_eq!(
            cache.insert(&id, &self_rotated),
            Err(IdentityError::RebindWithoutRotation)
        );
        assert_eq!(
            cache.get(&id).unwrap().public_key.as_slice(),
            honest.public_key()
        );
        // The honest key rotates to a new ML-DSA-44 key.
        let next = key(Level::MlDsa44, 3);
        let rotated = MlDsaIdentityBinding::new_rotation(id, &next, &honest, 300);
        assert_eq!(cache.insert(&id, &rotated), Ok(CacheUpdate::Rotated));
        assert_eq!(cache.get(&id).unwrap().level, Level::MlDsa44);
        // An old rotation cannot be replayed afterwards.
        assert_eq!(cache.insert(&id, &rotated), Err(IdentityError::Stale));
    }

    #[test]
    fn insert_from_chunks() {
        let id = Pubkey::new_unique();
        let b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa87, 4), 100);
        let parts = chunks::split(&b.encode(), 1).unwrap();
        assert_eq!(parts.len(), 8);
        let mut cache = MlDsaIdentityCache::new();
        assert_eq!(
            cache.insert_chunks(&id, &parts[..7]),
            Err(IdentityError::Malformed("incomplete chunk set"))
        );
        assert_eq!(cache.insert_chunks(&id, &parts), Ok(CacheUpdate::New));
    }

    #[test]
    fn capacity_is_bounded() {
        let k = key(Level::MlDsa44, 1);
        let mut cache = MlDsaIdentityCache::new();
        let template = MlDsaIdentityBinding::new(Pubkey::new_unique(), &k, 1);
        for i in 0..MAX_CACHED_IDENTITIES {
            // Fill directly; signing 8192 bindings would only slow the test.
            let id = Pubkey::new_from_array({
                let mut a = [0u8; 32];
                a[..8].copy_from_slice(&(i as u64).to_le_bytes());
                a
            });
            cache.entries.insert(
                id,
                BoundKey {
                    level: template.level,
                    public_key: Arc::new(template.public_key.clone()),
                    commitment: template.commitment(),
                    issued_at: 1,
                },
            );
        }
        let id = Pubkey::new_unique();
        let b = MlDsaIdentityBinding::new(id, &k, 1);
        assert_eq!(cache.insert(&id, &b), Err(IdentityError::CacheFull));
        // Identities that left (e.g. lost their stake) are evicted: room
        // again.
        let first = *cache.iter().next().unwrap().0;
        let dropped = cache.retain_identities(|identity| *identity != first);
        assert_eq!(dropped, vec![first]);
        assert_eq!(cache.len(), MAX_CACHED_IDENTITIES - 1);
        assert_eq!(cache.insert(&id, &b), Ok(CacheUpdate::New));
    }

    fn anchor(k: &MlDsaIdentityKeypair, id: &Pubkey, vote: &Pubkey) -> AnchoredKey {
        AnchoredKey {
            vote_account: *vote,
            level: k.level().as_u8(),
            commitment: crate::anchor::anchor_commitment(k, id, vote),
        }
    }

    #[test]
    fn onchain_anchor_takes_precedence_over_gossip() {
        let id = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let (anchored, squatter, next) = (
            key(Level::MlDsa87, 1),
            key(Level::MlDsa87, 2),
            key(Level::MlDsa44, 3),
        );
        let mut cache = MlDsaIdentityCache::new();
        // Trust on first use pins a squatter's binding (e.g. published with a
        // forged Ed25519 signature before this node saw the honest one).
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &squatter, 5)),
            Ok(CacheUpdate::New)
        );
        // The on-chain anchor names another key: the pin is dropped ...
        let anchors = HashMap::from([(id, vec![anchor(&anchored, &id, &vote)])]);
        assert_eq!(cache.set_onchain_anchors(anchors.clone()), vec![id]);
        assert!(cache.get(&id).is_none());
        // ... the squatter cannot bind again, even with a newer binding ...
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &squatter, 9)),
            Err(IdentityError::NotAnchoredKey)
        );
        // ... and the anchored key binds, whatever its issued_at.
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &anchored, 1)),
            Ok(CacheUpdate::New)
        );
        assert_eq!(
            cache.get(&id).unwrap().public_key.as_slice(),
            anchored.public_key()
        );
        // Replays of the anchored binding are stale; refreshes are fine.
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &anchored, 1)),
            Err(IdentityError::Stale)
        );
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &anchored, 2)),
            Ok(CacheUpdate::Refreshed)
        );
        // Loading the same anchors again keeps the pin.
        assert!(cache.set_onchain_anchors(anchors).is_empty());
        assert!(cache.get(&id).is_some());
        // An on-chain rotation to `next`: the old pin is dropped and the new
        // key binds without a gossip rotation record.
        let rotated = HashMap::from([(id, vec![anchor(&next, &id, &vote)])]);
        assert_eq!(cache.set_onchain_anchors(rotated), vec![id]);
        assert_eq!(
            cache.insert(&id, &MlDsaIdentityBinding::new(id, &next, 1)),
            Ok(CacheUpdate::New)
        );
        // Without anchors, trust on first use again (other identities are
        // never affected by an anchor).
        let other = Pubkey::new_unique();
        assert_eq!(
            cache.insert(&other, &MlDsaIdentityBinding::new(other, &squatter, 1)),
            Ok(CacheUpdate::New)
        );
        assert!(cache.set_onchain_anchors(HashMap::new()).is_empty());
        assert_eq!(cache.len(), 2);
        // An anchor for another node identity or vote account does not match.
        let a = anchor(&anchored, &id, &vote);
        assert!(a.matches(&id, Level::MlDsa87, anchored.public_key()));
        assert!(!a.matches(&other, Level::MlDsa87, anchored.public_key()));
        assert!(!a.matches(&id, Level::MlDsa44, anchored.public_key()));
        assert!(!anchor(&anchored, &id, &Pubkey::new_unique()).matches(
            &id,
            Level::MlDsa87,
            squatter.public_key()
        ));
    }
}
