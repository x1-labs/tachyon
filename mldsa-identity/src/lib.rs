//! X1 validator identity keys on ML-DSA (FIPS 204).
//!
//! A validator keeps its Ed25519 identity (the node pubkey everything is keyed
//! on: gossip, the leader schedule, stake, turbine) and gains an ML-DSA
//! identity key next to it. This crate holds everything that does not depend
//! on the gossip or ledger crates, so it can be tested on its own:
//!
//! * [`MlDsaIdentityKeypair`]: the ML-DSA identity key (ML-DSA-87 by default,
//!   ML-DSA-44 as an explicit option) and its key file, the same JSON format
//!   as `mldsa-cli keygen` (`"kind": "x1-mldsa-key"`, the 32-byte FIPS 204
//!   seed, mode 0600).
//! * [`MlDsaIdentityBinding`]: the record that binds an ML-DSA public key to
//!   an Ed25519 node identity. The ML-DSA key signs the identity (proof of
//!   possession and binding); the identity signs the record through the
//!   normal Ed25519 gossip signature of every chunk that carries it. A key
//!   change is accepted only with a rotation signature by the previously
//!   bound ML-DSA key ([`MlDsaIdentityCache`]), so breaking Ed25519 alone does
//!   not re-bind a validator that a node has already pinned.
//! * [`chunks`]: an ML-DSA-87 binding is 7,262 bytes, a gossip packet carries
//!   at most 1,188 bytes of values, so the binding travels in up to
//!   [`chunks::MAX_CHUNKS`] chunks of [`chunks::MAX_CHUNK_BYTES`] bytes, each a
//!   separately Ed25519-signed gossip value that commits to the SHA-256 of
//!   the whole encoded binding.
//! * [`SlotRootSignature`]: one ML-DSA signature per slot by the leader over
//!   the merkle root of the slot's last FEC set, which chains (through every
//!   FEC set's chained merkle root) to all shreds of the slot.
//!
//! Every verification goes through `x1-mldsa-verify` (AWS-LC), the same entry
//! point as every other ML-DSA verify in the validator. Signing (only ever by
//! the validator on its own key) uses RustCrypto `ml-dsa`, deterministic
//! FIPS 204 signing, with the domain-separated contexts below; nothing in
//! this crate signs caller-chosen bytes.
//!
//! See `docs/mldsa/IDENTITY-KEYS.md`.

pub mod anchor;
pub mod binding;
pub mod cache;
pub mod chunks;
pub mod keypair;
pub mod slot_root;

pub use {
    binding::{MlDsaIdentityBinding, Rotation},
    cache::{BoundKey, CacheUpdate, MlDsaIdentityCache},
    keypair::{KeyFileError, MlDsaIdentityKeypair},
    slot_root::SlotRootSignature,
    x1_mldsa_verify::Level,
};
use {solana_pubkey::Pubkey, std::fmt};

/// FIPS 204 context of the binding signature (the ML-DSA key signs the node
/// identity it is bound to).
pub const BINDING_CONTEXT: &[u8] = b"x1-mldsa-identity-binding-v1";
/// FIPS 204 context of the rotation signature (the previously bound ML-DSA
/// key signs the binding of its successor).
pub const ROTATION_CONTEXT: &[u8] = b"x1-mldsa-identity-rotation-v1";
/// FIPS 204 context of the per-slot leader signature over the shred merkle
/// root.
pub const SLOT_ROOT_CONTEXT: &[u8] = b"x1-mldsa-slot-root-v1";
/// FIPS 204 context of the on-chain identity anchor signature
/// (`x1_mldsa_program::identity_anchor`).
pub const ANCHOR_CONTEXT: &[u8] = x1_mldsa_program::identity_anchor::ANCHOR_CONTEXT;
/// All contexts an identity key signs with. Tools that sign arbitrary
/// messages (`mldsa-cli sign`) refuse them.
pub const IDENTITY_SIGNING_CONTEXTS: &[&[u8]] = &[
    BINDING_CONTEXT,
    ROTATION_CONTEXT,
    SLOT_ROOT_CONTEXT,
    ANCHOR_CONTEXT,
];

/// Domain of [`key_commitment`].
const KEY_COMMITMENT_DOMAIN: &[u8] = b"x1-mldsa-identity-key-v1";

/// Default identity key level: ML-DSA-87.
pub const DEFAULT_LEVEL: Level = Level::MlDsa87;

/// The levels an identity key may have: 87 (default) or 44. ML-DSA-65 is not
/// used anywhere in X1 and is refused.
pub const fn identity_level(level: u8) -> Option<Level> {
    match level {
        44 => Some(Level::MlDsa44),
        87 => Some(Level::MlDsa87),
        _ => None,
    }
}

/// SHA-256 commitment to an identity public key:
/// `sha256("x1-mldsa-identity-key-v1" || level || public_key)`.
pub fn key_commitment(level: Level, public_key: &[u8]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[KEY_COMMITMENT_DOMAIN, &[level.as_u8()], public_key]).to_bytes()
}

/// Short printable form of an identity key for logs: the level and the first
/// and last four hex digits of its [`key_commitment`] (`87:1a2b..9f0e`).
pub fn short_key(level: Level, public_key: &[u8]) -> String {
    let hex = hex::encode(key_commitment(level, public_key));
    format!("{}:{}..{}", level.as_u8(), &hex[..4], &hex[60..])
}

/// Short printable form of a node identity (`AbCd..WxYz`).
pub fn short_pubkey(pubkey: &Pubkey) -> String {
    let s = pubkey.to_string();
    let n = s.len();
    if n <= 8 {
        return s;
    }
    format!("{}..{}", &s[..4], &s[n.saturating_sub(4)..])
}

/// Why an identity record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Level other than 44 or 87.
    UnsupportedLevel(u8),
    /// Record version this software does not know.
    UnsupportedVersion(u8),
    /// Wrong length, trailing bytes, bad flag, bad chunk layout.
    Malformed(&'static str),
    /// Encoded binding larger than `chunks::MAX_CHUNKS` chunks.
    Oversized(usize),
    /// The ML-DSA signature of the record does not verify.
    InvalidSignature,
    /// The rotation signature by the previously bound key does not verify.
    InvalidRotationSignature,
    /// The gossip signer of the chunks is not the identity in the record,
    /// or a slot signature names another leader than the slot's.
    IdentityMismatch,
    /// A different key for an identity that already has a bound key, without
    /// a rotation signed by that key.
    RebindWithoutRotation,
    /// The record is not newer than the bound one (replay of an older or the
    /// same binding).
    Stale,
    /// No verified binding for this identity.
    MissingBinding,
    /// The signature's level differs from the bound key's level.
    LevelMismatch,
    /// The cache holds its maximum number of identities.
    CacheFull,
    /// The identity has an on-chain identity anchor (vote account) and the
    /// key is not the anchored one.
    NotAnchoredKey,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLevel(l) => write!(f, "unsupported ML-DSA identity level {l}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported record version {v}"),
            Self::Malformed(what) => write!(f, "malformed record: {what}"),
            Self::Oversized(n) => write!(f, "encoded binding too large ({n} bytes)"),
            Self::InvalidSignature => f.write_str("invalid ML-DSA signature"),
            Self::InvalidRotationSignature => f.write_str("invalid ML-DSA rotation signature"),
            Self::IdentityMismatch => f.write_str("record identity does not match its signer"),
            Self::NotAnchoredKey => {
                f.write_str("key is not the identity's on-chain anchored ML-DSA key")
            }
            Self::RebindWithoutRotation => {
                f.write_str("identity already bound to another ML-DSA key; no valid rotation")
            }
            Self::Stale => f.write_str("record is not newer than the bound one"),
            Self::MissingBinding => f.write_str("no verified ML-DSA binding for this identity"),
            Self::LevelMismatch => f.write_str("signature level differs from the bound key"),
            Self::CacheFull => f.write_str("ML-DSA identity cache is full"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// AWS-LC verification through `x1-mldsa-verify`.
pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    x1_mldsa_verify::verify(level, public_key, message, context, signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(identity_level(87), Some(Level::MlDsa87));
        assert_eq!(identity_level(44), Some(Level::MlDsa44));
        assert_eq!(identity_level(65), None);
        assert_eq!(identity_level(0), None);
        assert_eq!(DEFAULT_LEVEL, Level::MlDsa87);
    }

    #[test]
    fn contexts_are_distinct_and_not_the_account_context() {
        for (i, a) in IDENTITY_SIGNING_CONTEXTS.iter().enumerate() {
            assert!(a.len() <= x1_mldsa_verify::MAX_CONTEXT_LEN);
            assert_ne!(*a, b"x1-mldsa-account-v1");
            for b in &IDENTITY_SIGNING_CONTEXTS[i.saturating_add(1)..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn short_forms() {
        let pk = vec![7u8; Level::MlDsa87.public_key_size()];
        let s = short_key(Level::MlDsa87, &pk);
        assert!(s.starts_with("87:"), "{s}");
        assert_eq!(s.len(), 3 + 4 + 2 + 4);
        let p = Pubkey::new_from_array([9u8; 32]);
        let s = short_pubkey(&p);
        assert_eq!(s.len(), 10, "{s}");
        // Commitments separate levels.
        assert_ne!(
            key_commitment(Level::MlDsa87, &pk),
            key_commitment(Level::MlDsa44, &pk)
        );
    }
}
