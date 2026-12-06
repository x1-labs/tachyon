//! Vault signed-message packing and account layouts from
//! `notes/INTERFACES.md` ("Vault program interface", "Registered ML-DSA
//! pubkey account").

use {
    anyhow::{Result, bail, ensure},
    solana_instruction::{AccountMeta, Instruction},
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

/// Vault account (version 1). See INTERFACES.md / `pq-vault/notes/vault-ix.md`:
/// byte 3 is the PDA bump and the 32-byte PDA seed hash follows the public key
/// (1396 bytes for ML-DSA-44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAccount {
    pub version: u8,
    pub parameter_set: u8,
    pub policy: u8,
    pub bump: u8,
    pub nonce: u64,
    pub rotation: u64,
    pub hybrid_ed25519: Pubkey,
    pub mldsa_pubkey: Vec<u8>,
    /// `sha256(parameter_set || initial pubkey)`, the PDA seed (absent in
    /// accounts written by the first INTERFACES.md draft).
    pub seed_hash: Option<[u8; 32]>,
}

/// Header size of [`VaultAccount`] before the public key.
pub const VAULT_ACCOUNT_HEADER: usize = 52;

impl VaultAccount {
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VAULT_ACCOUNT_HEADER + self.mldsa_pubkey.len());
        out.extend_from_slice(&[self.version, self.parameter_set, self.policy, self.bump]);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.rotation.to_le_bytes());
        out.extend_from_slice(self.hybrid_ed25519.as_ref());
        out.extend_from_slice(&self.mldsa_pubkey);
        if let Some(h) = &self.seed_hash {
            out.extend_from_slice(h);
        }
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
            bump: data[3],
            nonce: u64_at(4),
            rotation: u64_at(12),
            hybrid_ed25519: Pubkey::new_from_array(data[20..52].try_into().unwrap()),
            mldsa_pubkey: data[VAULT_ACCOUNT_HEADER..end].to_vec(),
            seed_hash: data.get(end..end + 32).map(|h| h.try_into().unwrap()),
        })
    }
}

/// Vault instruction tags (first data byte).
pub mod ix_tag {
    pub const CREATE: u8 = 0x00;
    /// Permissionless: fill the on-chain key cache (rows of Â) for the stored
    /// key; needed after Create and after every RotateKey.
    pub const PREPARE: u8 = 0x05;
}

/// Row mask selecting every row of Â in [`prepare_instruction`].
pub const PREPARE_ALL_ROWS: u8 = 0x0f;
/// `cache_flags` value once tr/NTT(t1) and all four rows are cached.
pub const CACHE_COMPLETE: u8 = 0x1f;

/// `Prepare`: data `05 | row_mask`, accounts `vault (w)`.
pub fn prepare_instruction(program_id: &Pubkey, vault: &Pubkey, row_mask: u8) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*vault, false)],
        data: vec![ix_tag::PREPARE, row_mask],
    }
}

/// Next `Prepare` row mask: the first two rows of Â not yet cached (bit
/// `1 + r` of `cache_flags` = row `r` ready). Two rows (~0.59M CU) fit one
/// transaction; all four do not. `None` once every row is cached.
pub fn next_prepare_mask(cache_flags: u8) -> Option<u8> {
    let missing: Vec<u8> = (0..4u8)
        .filter(|r| cache_flags & (1 << (r + 1)) == 0)
        .collect();
    let mask = missing.iter().take(2).fold(0u8, |m, r| m | (1 << r));
    (mask != 0).then_some(mask)
}

/// Key-cache flags byte of a vault account (offset `84 + N`), if present.
pub fn cache_flags(data: &[u8]) -> Option<u8> {
    let p = MlDsaParameterSet::from_u8(*data.get(1)?)?;
    data.get(VAULT_ACCOUNT_HEADER + p.public_key_size() + 32)
        .copied()
}

/// Signature verification mode (second data byte of authorized instructions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerifyMode {
    /// Signature appended to the vault instruction; verified in the program.
    Inline = 0,
    /// No signature in the vault instruction; an ML-DSA precompile
    /// instruction in the same transaction must cover the message.
    Precompile = 1,
}

/// Instructions sysvar id.
pub const INSTRUCTIONS_SYSVAR_ID: Pubkey =
    solana_pubkey::pubkey!("Sysvar1nstructions1111111111111111111111111");
/// System program id.
pub const SYSTEM_PROGRAM_ID: Pubkey = solana_pubkey::pubkey!("11111111111111111111111111111111");
/// Associated token account program id.
pub const ATA_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// Associated token account of `owner` for `mint` under `token_program`.
pub fn associated_token_address(owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0
}

/// `Create`: payer(s,w) vault(w) system_program; data `00 | param | pubkey`.
pub fn create_instruction(
    program_id: &Pubkey,
    payer: &Pubkey,
    vault: &Pubkey,
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> Instruction {
    let mut data = vec![ix_tag::CREATE, parameter_set];
    data.extend_from_slice(mldsa_pubkey);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*vault, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// Authorized vault instruction for `action`:
/// data = `tag | mode | body | [signature if Inline]`; accounts =
/// fixed accounts, then `[instructions sysvar if Precompile]`, then the
/// hybrid Ed25519 signers.
///
/// `token_source` is the vault-owned token account (TransferToken only).
pub fn authorized_instruction(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    action: &VaultAction,
    token_source: Option<&Pubkey>,
    signature: Option<&[u8]>,
    hybrid_signers: &[Pubkey],
) -> Result<Instruction> {
    let mut accounts = vec![
        AccountMeta::new(*fee_payer, true),
        AccountMeta::new(*vault, false),
    ];
    let body = match action {
        VaultAction::Transfer {
            destination,
            lamports,
        } => {
            accounts.push(AccountMeta::new(*destination, false));
            lamports.to_le_bytes().to_vec()
        }
        VaultAction::TransferToken {
            token_program,
            mint,
            dest_ata,
            amount,
        } => {
            let Some(source) = token_source else {
                bail!("TransferToken needs the vault's source token account");
            };
            accounts.extend([
                AccountMeta::new_readonly(*token_program, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(*source, false),
                AccountMeta::new(*dest_ata, false),
            ]);
            amount.to_le_bytes().to_vec()
        }
        // RotateKey / SetPolicy: body == signed payload.
        VaultAction::RotateKey { .. } | VaultAction::SetPolicy { .. } => action.payload(),
    };
    let mode = if signature.is_some() {
        VerifyMode::Inline
    } else {
        VerifyMode::Precompile
    };
    let mut data = vec![action.tag(), mode as u8];
    data.extend_from_slice(&body);
    match signature {
        Some(sig) => data.extend_from_slice(sig),
        None => accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR_ID, false)),
    }
    for h in hybrid_signers {
        if h != fee_payer {
            accounts.push(AccountMeta::new_readonly(*h, true));
        }
    }
    Ok(Instruction {
        program_id: *program_id,
        accounts,
        data,
    })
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
            bump: 254,
            nonce: 3,
            rotation: 2,
            hybrid_ed25519: pk(8),
            mldsa_pubkey: vec![5u8; 1312],
            seed_hash: Some([6u8; 32]),
        };
        let data = acc.pack();
        assert_eq!(data.len(), 1396);
        assert_eq!(data[3], 254);
        assert_eq!(&data[1364..], &[6u8; 32]);
        assert_eq!(data[2], 1);
        assert_eq!(&data[4..12], &3u64.to_le_bytes());
        assert_eq!(&data[12..20], &2u64.to_le_bytes());
        assert_eq!(&data[20..52], &[8u8; 32]);
        assert_eq!(VaultAccount::unpack(&data).unwrap(), acc);
        assert!(VaultAccount::unpack(&data[..100]).is_err());
        // first-draft layout without the trailing seed hash still parses
        let old = VaultAccount::unpack(&data[..1364]).unwrap();
        assert_eq!(old.seed_hash, None);
    }

    #[test]
    fn instruction_layouts_match_vault_ix_md() {
        let prog = crate::derive::VAULT_PROGRAM_ID;
        let (fp, v, d) = (pk(1), pk(2), pk(3));
        let ix = create_instruction(&prog, &fp, &v, 44, &[7u8; 1312]);
        assert_eq!(&ix.data[..2], &[0, 44]);
        assert_eq!(ix.data.len(), 2 + 1312);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable);
        assert!(ix.accounts[1].is_writable && !ix.accounts[1].is_signer);
        assert_eq!(ix.accounts[2].pubkey, SYSTEM_PROGRAM_ID);

        let t = VaultAction::Transfer {
            destination: d,
            lamports: 7,
        };
        let sig = vec![0xab; 2420];
        let ix = authorized_instruction(&prog, &fp, &v, &t, None, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..2], &[1, 0]);
        assert_eq!(&ix.data[2..10], &7u64.to_le_bytes());
        assert_eq!(ix.data.len(), 1 + 1 + 8 + 2420);
        assert_eq!(ix.accounts.len(), 3);
        assert!(ix.accounts[2].is_writable);

        let ix = authorized_instruction(&prog, &fp, &v, &t, None, None, &[pk(9)]).unwrap();
        assert_eq!(ix.data.len(), 10);
        assert_eq!(ix.data[1], 1);
        assert_eq!(ix.accounts[3].pubkey, INSTRUCTIONS_SYSVAR_ID);
        assert!(ix.accounts[4].is_signer && ix.accounts[4].pubkey == pk(9));

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![5u8; 1312],
        };
        let ix = authorized_instruction(&prog, &fp, &v, &r, None, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..3], &[3, 0, 44]);
        assert_eq!(ix.data.len(), 3 + 1312 + 2420);
        assert_eq!(ix.accounts.len(), 2);

        let sp = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(8),
        };
        let ix = authorized_instruction(&prog, &fp, &v, &sp, None, Some(&sig), &[pk(8)]).unwrap();
        assert_eq!(&ix.data[..3], &[4, 0, 1]);
        assert_eq!(&ix.data[3..35], &[8u8; 32]);
        assert_eq!(ix.accounts.len(), 3);

        let tt = VaultAction::TransferToken {
            token_program: pk(4),
            mint: pk(5),
            dest_ata: pk(6),
            amount: 11,
        };
        assert!(authorized_instruction(&prog, &fp, &v, &tt, None, Some(&sig), &[]).is_err());
        let ix =
            authorized_instruction(&prog, &fp, &v, &tt, Some(&pk(7)), Some(&sig), &[]).unwrap();
        let keys: Vec<_> = ix.accounts.iter().map(|a| a.pubkey).collect();
        assert_eq!(keys, vec![fp, v, pk(4), pk(5), pk(7), pk(6)]);
        assert_eq!(&ix.data[2..10], &11u64.to_le_bytes());
    }

    #[test]
    fn prepare_layout_and_cache_flags() {
        let ix = prepare_instruction(&crate::derive::VAULT_PROGRAM_ID, &pk(2), PREPARE_ALL_ROWS);
        assert_eq!(ix.data, vec![5, 0x0f]);
        assert_eq!(ix.accounts.len(), 1);
        assert!(ix.accounts[0].is_writable && !ix.accounts[0].is_signer);
        let mut d = vec![0u8; 1400];
        d[0] = 1;
        d[1] = 44;
        d[1396] = 0x1f;
        assert_eq!(cache_flags(&d), Some(CACHE_COMPLETE));
        assert_eq!(cache_flags(&d[..1396]), None);
        assert_eq!(next_prepare_mask(0x01), Some(0x03));
        assert_eq!(next_prepare_mask(0x07), Some(0x0c));
        assert_eq!(next_prepare_mask(0x0b), Some(0x0a));
        assert_eq!(next_prepare_mask(0x1f), None);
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
