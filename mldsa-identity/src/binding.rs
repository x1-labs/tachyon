//! The binding of an ML-DSA identity key to an Ed25519 node identity.
//!
//! Wire layout (version 1, all integers little-endian, no padding):
//!
//! ```text
//! payload  = version:u8 (=1)
//!            || identity:[u8;32]          Ed25519 node identity
//!            || level:u8                  44 | 87
//!            || public_key:[u8; pk(level)]
//!            || issued_at:u64             ms since the epoch, set by the signer
//!            || has_rotation:u8           0 | 1
//!            [|| prev_level:u8 || prev_commitment:[u8;32]]   if has_rotation
//! encoded  = payload
//!            [|| rotation_signature:[u8; sig(prev_level)]]  if has_rotation
//!            || signature:[u8; sig(level)]
//! ```
//!
//! `signature` is `ML-DSA.Sign(key, payload, ctx = "x1-mldsa-identity-binding-v1")`
//! by the bound key; `rotation_signature` is
//! `ML-DSA.Sign(prev_key, payload, ctx = "x1-mldsa-identity-rotation-v1")` by
//! the key it replaces, whose [`crate::key_commitment`] is `prev_commitment`.
//! Sizes: ML-DSA-87 7,262 bytes (11,922 with an ML-DSA-87 rotation),
//! ML-DSA-44 3,775 bytes.

use {
    crate::{
        BINDING_CONTEXT, IdentityError, Level, MlDsaIdentityKeypair, ROTATION_CONTEXT,
        identity_level, key_commitment, verify,
    },
    solana_pubkey::Pubkey,
};

/// Binding record version.
pub const BINDING_VERSION: u8 = 1;

/// The key a binding replaces, and its signature on the new binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub prev_level: Level,
    pub prev_commitment: [u8; 32],
    pub signature: Vec<u8>,
}

/// An ML-DSA identity key bound to a node identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaIdentityBinding {
    pub identity: Pubkey,
    pub level: Level,
    pub public_key: Vec<u8>,
    /// Milliseconds since the UNIX epoch, chosen by the signer; a cached
    /// binding is only replaced by one with a larger value.
    pub issued_at: u64,
    pub rotation: Option<Rotation>,
    pub signature: Vec<u8>,
}

fn payload(
    identity: &Pubkey,
    level: Level,
    public_key: &[u8],
    issued_at: u64,
    rotation: Option<(Level, &[u8; 32])>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(public_key.len().saturating_add(1 + 32 + 1 + 8 + 1 + 1 + 32));
    out.push(BINDING_VERSION);
    out.extend_from_slice(identity.as_ref());
    out.push(level.as_u8());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&issued_at.to_le_bytes());
    match rotation {
        None => out.push(0),
        Some((prev_level, prev_commitment)) => {
            out.push(1);
            out.push(prev_level.as_u8());
            out.extend_from_slice(prev_commitment);
        }
    }
    out
}

impl MlDsaIdentityBinding {
    /// First binding of `key` to `identity`.
    pub fn new(identity: Pubkey, key: &MlDsaIdentityKeypair, issued_at: u64) -> Self {
        let payload = payload(&identity, key.level(), key.public_key(), issued_at, None);
        Self {
            identity,
            level: key.level(),
            public_key: key.public_key().to_vec(),
            issued_at,
            rotation: None,
            signature: key.sign_binding(&payload),
        }
    }

    /// Binding of `new_key` to `identity` that replaces `prev_key`, endorsed
    /// by `prev_key`.
    pub fn new_rotation(
        identity: Pubkey,
        new_key: &MlDsaIdentityKeypair,
        prev_key: &MlDsaIdentityKeypair,
        issued_at: u64,
    ) -> Self {
        let prev_commitment = prev_key.commitment();
        let payload = payload(
            &identity,
            new_key.level(),
            new_key.public_key(),
            issued_at,
            Some((prev_key.level(), &prev_commitment)),
        );
        Self {
            identity,
            level: new_key.level(),
            public_key: new_key.public_key().to_vec(),
            issued_at,
            rotation: Some(Rotation {
                prev_level: prev_key.level(),
                prev_commitment,
                signature: prev_key.sign_rotation(&payload),
            }),
            signature: new_key.sign_binding(&payload),
        }
    }

    /// The bytes both signatures are over.
    pub fn signing_payload(&self) -> Vec<u8> {
        payload(
            &self.identity,
            self.level,
            &self.public_key,
            self.issued_at,
            self.rotation
                .as_ref()
                .map(|r| (r.prev_level, &r.prev_commitment)),
        )
    }

    /// [`crate::key_commitment`] of the bound key.
    pub fn commitment(&self) -> [u8; 32] {
        key_commitment(self.level, &self.public_key)
    }

    /// Encoded size of a binding of a `level` key, with a rotation from a
    /// `prev_level` key if given.
    pub const fn encoded_len(level: Level, prev_level: Option<Level>) -> usize {
        // version + identity + level + issued_at + rotation flag
        let base = (1 + 32 + 1 + 8 + 1usize)
            .saturating_add(level.public_key_size())
            .saturating_add(level.signature_size());
        match prev_level {
            None => base,
            // prev_level + prev_commitment + rotation signature
            Some(prev) => base
                .saturating_add(1 + 32)
                .saturating_add(prev.signature_size()),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_payload();
        if let Some(rotation) = &self.rotation {
            out.extend_from_slice(&rotation.signature);
        }
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict decode: exact lengths for the levels named, no trailing bytes.
    /// Does not verify signatures ([`Self::verify`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if version != BINDING_VERSION {
            return Err(IdentityError::UnsupportedVersion(version));
        }
        let identity = Pubkey::new_from_array(r.array::<32>()?);
        let level = r.level()?;
        let public_key = r.take(level.public_key_size())?.to_vec();
        let issued_at = u64::from_le_bytes(r.array::<8>()?);
        let rotation_header = match r.u8()? {
            0 => None,
            1 => Some((r.level()?, r.array::<32>()?)),
            _ => return Err(IdentityError::Malformed("rotation flag")),
        };
        let rotation = match rotation_header {
            None => None,
            Some((prev_level, prev_commitment)) => Some(Rotation {
                prev_level,
                prev_commitment,
                signature: r.take(prev_level.signature_size())?.to_vec(),
            }),
        };
        let signature = r.take(level.signature_size())?.to_vec();
        if !r.0.is_empty() {
            return Err(IdentityError::Malformed("trailing bytes"));
        }
        Ok(Self {
            identity,
            level,
            public_key,
            issued_at,
            rotation,
            signature,
        })
    }

    /// Verify the binding signature of the bound key (AWS-LC). A rotation
    /// signature needs the previous key: see [`Self::verify_rotation`].
    pub fn verify(&self) -> Result<(), IdentityError> {
        if identity_level(self.level.as_u8()).is_none() {
            return Err(IdentityError::UnsupportedLevel(self.level.as_u8()));
        }
        if verify(
            self.level,
            &self.public_key,
            &self.signing_payload(),
            BINDING_CONTEXT,
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(IdentityError::InvalidSignature)
        }
    }

    /// Verify the rotation signature against the previously bound key.
    pub fn verify_rotation(
        &self,
        prev_level: Level,
        prev_public_key: &[u8],
    ) -> Result<(), IdentityError> {
        let rotation = self
            .rotation
            .as_ref()
            .ok_or(IdentityError::RebindWithoutRotation)?;
        if rotation.prev_level != prev_level
            || rotation.prev_commitment != key_commitment(prev_level, prev_public_key)
        {
            return Err(IdentityError::RebindWithoutRotation);
        }
        if verify(
            prev_level,
            prev_public_key,
            &self.signing_payload(),
            ROTATION_CONTEXT,
            &rotation.signature,
        ) {
            Ok(())
        } else {
            Err(IdentityError::InvalidRotationSignature)
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], IdentityError> {
        if self.0.len() < n {
            return Err(IdentityError::Malformed("truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, IdentityError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], IdentityError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn level(&mut self) -> Result<Level, IdentityError> {
        let l = self.u8()?;
        identity_level(l).ok_or(IdentityError::UnsupportedLevel(l))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(level: Level, b: u8) -> MlDsaIdentityKeypair {
        MlDsaIdentityKeypair::from_seed(level, &[b; 32]).unwrap()
    }

    #[test]
    fn sizes() {
        let id = Pubkey::new_unique();
        let b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa87, 1), 1);
        assert_eq!(b.encode().len(), 7262);
        assert_eq!(
            MlDsaIdentityBinding::encoded_len(Level::MlDsa87, None),
            7262
        );
        let b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa44, 1), 1);
        assert_eq!(b.encode().len(), 3775);
        let r = MlDsaIdentityBinding::new_rotation(
            id,
            &key(Level::MlDsa87, 2),
            &key(Level::MlDsa87, 1),
            2,
        );
        assert_eq!(r.encode().len(), 11922);
        assert_eq!(
            MlDsaIdentityBinding::encoded_len(Level::MlDsa87, Some(Level::MlDsa87)),
            11922
        );
    }

    #[test]
    fn roundtrip_and_verify() {
        let id = Pubkey::new_unique();
        for level in [Level::MlDsa87, Level::MlDsa44] {
            let b = MlDsaIdentityBinding::new(id, &key(level, 7), 1_700_000_000_000);
            let d = MlDsaIdentityBinding::decode(&b.encode()).unwrap();
            assert_eq!(d, b);
            d.verify().unwrap();
        }
        let prev = key(Level::MlDsa44, 1);
        let r = MlDsaIdentityBinding::new_rotation(id, &key(Level::MlDsa87, 2), &prev, 5);
        let d = MlDsaIdentityBinding::decode(&r.encode()).unwrap();
        assert_eq!(d, r);
        d.verify().unwrap();
        d.verify_rotation(Level::MlDsa44, prev.public_key())
            .unwrap();
        let other = key(Level::MlDsa44, 9);
        assert_eq!(
            d.verify_rotation(Level::MlDsa44, other.public_key()),
            Err(IdentityError::RebindWithoutRotation)
        );
    }

    #[test]
    fn tampering_is_detected() {
        let id = Pubkey::new_unique();
        let b = MlDsaIdentityBinding::new(id, &key(Level::MlDsa87, 7), 10);
        // Another identity: the ML-DSA signature covers the identity.
        let mut t = b.clone();
        t.identity = Pubkey::new_unique();
        assert_eq!(t.verify(), Err(IdentityError::InvalidSignature));
        // Another timestamp.
        let mut t = b.clone();
        t.issued_at = 11;
        assert_eq!(t.verify(), Err(IdentityError::InvalidSignature));
        // Another key with the original signature.
        let mut t = b.clone();
        t.public_key = key(Level::MlDsa87, 8).public_key().to_vec();
        assert_eq!(t.verify(), Err(IdentityError::InvalidSignature));
        // A flipped signature byte.
        let mut t = b.clone();
        t.signature[100] ^= 1;
        assert_eq!(t.verify(), Err(IdentityError::InvalidSignature));
        // Forged rotation signature.
        let prev = key(Level::MlDsa87, 1);
        let mut r = MlDsaIdentityBinding::new_rotation(id, &key(Level::MlDsa87, 2), &prev, 5);
        r.rotation.as_mut().unwrap().signature[7] ^= 1;
        r.verify().unwrap();
        assert_eq!(
            r.verify_rotation(Level::MlDsa87, prev.public_key()),
            Err(IdentityError::InvalidRotationSignature)
        );
    }

    #[test]
    fn strict_decode() {
        let b = MlDsaIdentityBinding::new(Pubkey::new_unique(), &key(Level::MlDsa44, 7), 10);
        let enc = b.encode();
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(
            MlDsaIdentityBinding::decode(&long),
            Err(IdentityError::Malformed("trailing bytes"))
        );
        assert_eq!(
            MlDsaIdentityBinding::decode(&enc[..enc.len() - 1]),
            Err(IdentityError::Malformed("truncated"))
        );
        let mut v = enc.clone();
        v[0] = 2;
        assert_eq!(
            MlDsaIdentityBinding::decode(&v),
            Err(IdentityError::UnsupportedVersion(2))
        );
        let mut v = enc.clone();
        v[33] = 65;
        assert_eq!(
            MlDsaIdentityBinding::decode(&v),
            Err(IdentityError::UnsupportedLevel(65))
        );
        let mut v = enc;
        let flag = 1 + 32 + 1 + 1312 + 8;
        v[flag] = 2;
        assert_eq!(
            MlDsaIdentityBinding::decode(&v),
            Err(IdentityError::Malformed("rotation flag"))
        );
    }
}
