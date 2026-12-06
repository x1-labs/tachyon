//! Vault signed-message packing and account layouts from
//! `notes/INTERFACES.md` ("Vault program interface", "Registered ML-DSA
//! pubkey account").

use {
    anyhow::{Result, bail, ensure},
    solana_pubkey::Pubkey,
    x1_mldsa_program::MlDsaParameterSet,
};

/// Domain prefix of every vault signed message.
pub const VAULT_MESSAGE_DOMAIN: &[u8] = b"x1-mldsa-vault-v1";

/// Action tag bytes.
pub mod tag {
    pub const TRANSFER: u8 = 0x01;
    pub const TRANSFER_TOKEN: u8 = 0x02;
    pub const ROTATE_KEY: u8 = 0x03;
    pub const SET_POLICY: u8 = 0x04;
}

/// Vault policy byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    /// ML-DSA signature only.
    MlDsaOnly = 0,
    /// Ed25519 + ML-DSA (hybrid).
    Hybrid = 1,
}

impl Policy {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::MlDsaOnly),
            1 => Some(Self::Hybrid),
            _ => None,
        }
    }
}

/// An authorized vault action (what the ML-DSA signature covers, together
/// with the vault address and nonce).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultAction {
    Transfer {
        destination: Pubkey,
        lamports: u64,
    },
    TransferToken {
        token_program: Pubkey,
        mint: Pubkey,
        dest_ata: Pubkey,
        amount: u64,
    },
    RotateKey {
        new_parameter_set: u8,
        new_mldsa_pubkey: Vec<u8>,
    },
    SetPolicy {
        policy: u8,
        hybrid_ed25519: Pubkey,
    },
}

impl VaultAction {
    /// Action tag byte.
    pub fn tag(&self) -> u8 {
        match self {
            Self::Transfer { .. } => tag::TRANSFER,
            Self::TransferToken { .. } => tag::TRANSFER_TOKEN,
            Self::RotateKey { .. } => tag::ROTATE_KEY,
            Self::SetPolicy { .. } => tag::SET_POLICY,
        }
    }

    /// Action payload bytes.
    pub fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Transfer {
                destination,
                lamports,
            } => {
                out.extend_from_slice(destination.as_ref());
                out.extend_from_slice(&lamports.to_le_bytes());
            }
            Self::TransferToken {
                token_program,
                mint,
                dest_ata,
                amount,
            } => {
                out.extend_from_slice(token_program.as_ref());
                out.extend_from_slice(mint.as_ref());
                out.extend_from_slice(dest_ata.as_ref());
                out.extend_from_slice(&amount.to_le_bytes());
            }
            Self::RotateKey {
                new_parameter_set,
                new_mldsa_pubkey,
            } => {
                out.push(*new_parameter_set);
                out.extend_from_slice(new_mldsa_pubkey);
            }
            Self::SetPolicy {
                policy,
                hybrid_ed25519,
            } => {
                out.push(*policy);
                out.extend_from_slice(hybrid_ed25519.as_ref());
            }
        }
        out
    }
}

/// The message an ML-DSA vault signature covers:
/// `b"x1-mldsa-vault-v1" || vault (32) || nonce (u64 le) || tag (u8) || payload`.
pub fn vault_signed_message(vault: &Pubkey, nonce: u64, action: &VaultAction) -> Vec<u8> {
    let payload = action.payload();
    let mut out = Vec::with_capacity(VAULT_MESSAGE_DOMAIN.len() + 32 + 8 + 1 + payload.len());
    out.extend_from_slice(VAULT_MESSAGE_DOMAIN);
    out.extend_from_slice(vault.as_ref());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.push(action.tag());
    out.extend_from_slice(&payload);
    out
}

/// Vault account (version 1). See INTERFACES.md for offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAccount {
    pub version: u8,
    pub parameter_set: u8,
    pub policy: u8,
    pub nonce: u64,
    pub rotation: u64,
    pub hybrid_ed25519: Pubkey,
    pub mldsa_pubkey: Vec<u8>,
}

/// Header size of [`VaultAccount`] before the public key.
pub const VAULT_ACCOUNT_HEADER: usize = 52;

impl VaultAccount {
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VAULT_ACCOUNT_HEADER + self.mldsa_pubkey.len());
        out.extend_from_slice(&[self.version, self.parameter_set, self.policy, 0]);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.rotation.to_le_bytes());
        out.extend_from_slice(self.hybrid_ed25519.as_ref());
        out.extend_from_slice(&self.mldsa_pubkey);
        out
    }

    pub fn unpack(data: &[u8]) -> Result<Self> {
        ensure!(
            data.len() >= VAULT_ACCOUNT_HEADER,
            "vault account too short"
        );
        ensure!(
            data[0] == 1,
            "unsupported vault account version {}",
            data[0]
        );
        let Some(p) = MlDsaParameterSet::from_u8(data[1]) else {
            bail!("unknown parameter set {}", data[1]);
        };
        let end = VAULT_ACCOUNT_HEADER + p.public_key_size();
        ensure!(
            data.len() >= end,
            "vault account too short for its public key"
        );
        let u64_at = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
        Ok(Self {
            version: data[0],
            parameter_set: data[1],
            policy: data[2],
            nonce: u64_at(4),
            rotation: u64_at(12),
            hybrid_ed25519: Pubkey::new_from_array(data[20..52].try_into().unwrap()),
            mldsa_pubkey: data[VAULT_ACCOUNT_HEADER..end].to_vec(),
        })
    }
}

/// Registered ML-DSA public-key account (version 1, 8-byte header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKeyAccount {
    pub parameter_set: u8,
    pub flags: u16,
    pub public_key: Vec<u8>,
}

/// Header size of [`RegisteredKeyAccount`].
pub const REGISTERED_KEY_HEADER: usize = 8;

impl RegisteredKeyAccount {
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REGISTERED_KEY_HEADER + self.public_key.len());
        out.push(1);
        out.push(self.parameter_set);
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&self.public_key);
        out
    }

    pub fn unpack(data: &[u8]) -> Result<Self> {
        ensure!(data.len() >= REGISTERED_KEY_HEADER, "key account too short");
        ensure!(data[0] == 1, "unsupported key account version {}", data[0]);
        let Some(p) = MlDsaParameterSet::from_u8(data[1]) else {
            bail!("unknown parameter set {}", data[1]);
        };
        let end = REGISTERED_KEY_HEADER + p.public_key_size();
        ensure!(
            data.len() >= end,
            "key account too short for its public key"
        );
        Ok(Self {
            parameter_set: data[1],
            flags: u16::from_le_bytes([data[2], data[3]]),
            public_key: data[REGISTERED_KEY_HEADER..end].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(b: u8) -> Pubkey {
        Pubkey::new_from_array([b; 32])
    }

    #[test]
    fn transfer_message_layout() {
        let vault = pk(1);
        let action = VaultAction::Transfer {
            destination: pk(2),
            lamports: 0x0102_0304_0506_0708,
        };
        let m = vault_signed_message(&vault, 5, &action);
        assert_eq!(&m[..17], b"x1-mldsa-vault-v1");
        assert_eq!(&m[17..49], &[1u8; 32]);
        assert_eq!(&m[49..57], &5u64.to_le_bytes());
        assert_eq!(m[57], 0x01);
        assert_eq!(&m[58..90], &[2u8; 32]);
        assert_eq!(&m[90..98], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(m.len(), 98);
    }

    #[test]
    fn other_message_layouts() {
        let vault = pk(1);
        let t = VaultAction::TransferToken {
            token_program: pk(3),
            mint: pk(4),
            dest_ata: pk(5),
            amount: 9,
        };
        let m = vault_signed_message(&vault, 0, &t);
        assert_eq!(m[57], 0x02);
        assert_eq!(m.len(), 58 + 32 * 3 + 8);
        assert_eq!(&m[58..90], &[3u8; 32]);
        assert_eq!(&m[154..162], &9u64.to_le_bytes());

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![6u8; 1312],
        };
        let m = vault_signed_message(&vault, 1, &r);
        assert_eq!(m[57], 0x03);
        assert_eq!(m[58], 44);
        assert_eq!(m.len(), 59 + 1312);

        let s = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(7),
        };
        let m = vault_signed_message(&vault, u64::MAX, &s);
        assert_eq!(&m[49..57], &[0xff; 8]);
        assert_eq!(m[57], 0x04);
        assert_eq!(m[58], 1);
        assert_eq!(m.len(), 59 + 32);
    }

    #[test]
    fn nonce_changes_message() {
        let a = VaultAction::Transfer {
            destination: pk(2),
            lamports: 1,
        };
        assert_ne!(
            vault_signed_message(&pk(1), 0, &a),
            vault_signed_message(&pk(1), 1, &a)
        );
    }

    #[test]
    fn vault_account_roundtrip() {
        let acc = VaultAccount {
            version: 1,
            parameter_set: 44,
            policy: 1,
            nonce: 3,
            rotation: 2,
            hybrid_ed25519: pk(8),
            mldsa_pubkey: vec![5u8; 1312],
        };
        let data = acc.pack();
        assert_eq!(data.len(), 52 + 1312);
        assert_eq!(data[2], 1);
        assert_eq!(&data[4..12], &3u64.to_le_bytes());
        assert_eq!(&data[12..20], &2u64.to_le_bytes());
        assert_eq!(&data[20..52], &[8u8; 32]);
        assert_eq!(VaultAccount::unpack(&data).unwrap(), acc);
        assert!(VaultAccount::unpack(&data[..100]).is_err());
    }

    #[test]
    fn registered_key_roundtrip() {
        let acc = RegisteredKeyAccount {
            parameter_set: 44,
            flags: 0,
            public_key: vec![4u8; 1312],
        };
        let data = acc.pack();
        assert_eq!(data.len(), 1320);
        assert_eq!(&data[..8], &[1, 44, 0, 0, 0, 0, 0, 0]);
        assert_eq!(RegisteredKeyAccount::unpack(&data).unwrap(), acc);
        assert!(RegisteredKeyAccount::unpack(&data[..1319]).is_err());
    }
}
