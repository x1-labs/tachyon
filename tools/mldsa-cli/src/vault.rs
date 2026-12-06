//! Vault signed-message packing and account layouts: vault v2 from
//! `pq-vault/notes/vault-ix.md` / `notes/fix-round2/C-PAYLOAD.md` (cluster id
//! in the signed message, token source in the TransferToken payload, account
//! version 2), and the registered ML-DSA pubkey account from INTERFACES.md.

use {
    anyhow::{Result, bail, ensure},
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    x1_mldsa_program::MlDsaParameterSet,
};

/// Domain prefix of every vault signed message (v2: followed by the cluster id).
pub const VAULT_MESSAGE_DOMAIN: &[u8] = b"x1-mldsa-vault-v2";
/// Domain of [`cluster_id`].
pub const CLUSTER_DOMAIN: &[u8] = b"x1-mldsa-vault-cluster";
/// Vault account layout version written by the v2 program.
pub const VAULT_ACCOUNT_VERSION: u8 = 2;
/// Cluster names whose ids `vault show` recognizes.
pub const KNOWN_CLUSTERS: &[&str] = &["x1-localnet", "x1-devnet", "x1-testnet", "x1-mainnet"];

/// `sha256(b"x1-mldsa-vault-cluster" || name)`: the cluster id the vault
/// program is built with (`X1_MLDSA_VAULT_CLUSTER`; C's localnet builds use
/// `x1-localnet`). `Create` stores it in the vault account; every signature
/// covers it, so a signature for one cluster never verifies on another.
pub fn cluster_id(cluster_name: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(CLUSTER_DOMAIN)
        .chain_update(cluster_name.as_bytes())
        .finalize()
        .into()
}

/// The cluster id to sign with: derived **locally** from `cluster_name` (the
/// cluster the user selected) and returned only if it equals the id stored in
/// the vault account `vault_data`. Mirrors agent C's
/// `x1_mldsa_vault::instruction::signing_cluster_id`. Never sign with the id
/// read from the account: an RPC node that is hostile or points at another
/// cluster would otherwise obtain a signature valid on that other cluster.
pub fn signing_cluster_id(vault_data: &[u8], cluster_name: &str) -> Result<[u8; 32]> {
    let expected = cluster_id(cluster_name);
    let stored = VaultAccount::unpack(vault_data)
        .map_err(|e| anyhow::anyhow!("not an initialized v2 vault: {e:#}"))?
        .cluster_id;
    ensure!(
        stored == expected,
        "refusing to sign: the vault belongs to cluster {} ({}), not the selected cluster \
         {cluster_name:?} ({}); check --url / --cluster",
        cluster_name_of(&stored),
        hex_id(&stored),
        hex_id(&expected),
    );
    Ok(expected)
}

fn hex_id(id: &[u8; 32]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn cluster_name_of(id: &[u8; 32]) -> String {
    cluster_name(id).map_or_else(|| "<unknown name>".to_string(), |n| format!("{n:?}"))
}

/// The known cluster name for an id, if any.
pub fn cluster_name(id: &[u8; 32]) -> Option<&'static str> {
    KNOWN_CLUSTERS
        .iter()
        .copied()
        .find(|n| cluster_id(n) == *id)
}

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
    /// `source` is the vault-owned token account debited; it is signed (v2)
    /// and must differ from `dest_ata`.
    TransferToken {
        token_program: Pubkey,
        mint: Pubkey,
        source: Pubkey,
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
    /// The checks the vault program applies to the action's fields (shared by
    /// the sending path and offline `vault message`): ML-DSA-44 rotation key,
    /// policy 0/1 with a non-zero hybrid key for policy 1, token source !=
    /// destination.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Transfer { .. } => {}
            Self::TransferToken {
                source, dest_ata, ..
            } => ensure!(
                source != dest_ata,
                "TransferToken source and destination token accounts must differ"
            ),
            Self::RotateKey {
                new_parameter_set,
                new_mldsa_pubkey,
            } => crate::derive::check_44_key(
                "the vault program",
                *new_parameter_set,
                new_mldsa_pubkey,
            )?,
            Self::SetPolicy {
                policy,
                hybrid_ed25519,
            } => {
                ensure!(
                    Policy::from_u8(*policy).is_some(),
                    "policy must be 0 (ML-DSA only) or 1 (hybrid), got {policy}"
                );
                ensure!(
                    *policy == 0 || *hybrid_ed25519 != Pubkey::default(),
                    "policy 1 (hybrid) needs a non-zero hybrid Ed25519 key"
                );
            }
        }
        Ok(())
    }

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
                source,
                dest_ata,
                amount,
            } => {
                out.extend_from_slice(token_program.as_ref());
                out.extend_from_slice(mint.as_ref());
                out.extend_from_slice(source.as_ref());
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

/// The message an ML-DSA vault signature covers (v2). `cluster_id` must be
/// derived locally from the selected cluster ([`signing_cluster_id`]):
/// `b"x1-mldsa-vault-v2" || cluster_id (32) || vault (32) || nonce (u64 le) || tag (u8) || payload`.
pub fn vault_signed_message(
    cluster_id: &[u8; 32],
    vault: &Pubkey,
    nonce: u64,
    action: &VaultAction,
) -> Vec<u8> {
    let payload = action.payload();
    let mut out = Vec::with_capacity(VAULT_MESSAGE_DOMAIN.len() + 32 + 32 + 8 + 1 + payload.len());
    out.extend_from_slice(VAULT_MESSAGE_DOMAIN);
    out.extend_from_slice(cluster_id);
    out.extend_from_slice(vault.as_ref());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.push(action.tag());
    out.extend_from_slice(&payload);
    out
}

/// Vault account, version 2 (`pq-vault/notes/vault-ix.md`):
///
/// ```text
/// 0 version=2 | 1 parameter_set | 2 policy | 3 bump | 4 nonce u64 | 12 rotation u64 | 20 hybrid(32)
/// 52 pubkey(N) | 52+N seed_hash(32) | 84+N cluster_id(32) | 116+N cache_flags | 117+N reserved(3)
/// 120+N key cache
/// ```
///
/// For ML-DSA-44: cluster_id at 1396..1428, cache_flags at 1428, full size
/// 21976; while `Prepare` is pending the data length is 5592..=21976.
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
    /// `sha256(parameter_set || initial pubkey)`, the PDA seed.
    pub seed_hash: [u8; 32],
    /// Cluster id the vault was created on (covered by every signature).
    pub cluster_id: [u8; 32],
    pub cache_flags: u8,
}

/// Header size of [`VaultAccount`] before the public key.
pub const VAULT_ACCOUNT_HEADER: usize = 52;
/// Bytes after the public key up to the key cache (seed hash, cluster id,
/// cache flags, 3 reserved).
pub const VAULT_ACCOUNT_TRAILER: usize = 68;
/// Size of the ML-DSA-44 key cache (tr, NTT(t1), Â).
pub const VAULT_KEY_CACHE_LEN: usize = 64 + 4096 + 16384;
/// Smallest valid data length (tr + NTT(t1) cached, Â pending): 5592 for 44.
pub const fn vault_min_len(pk_len: usize) -> usize {
    VAULT_ACCOUNT_HEADER + pk_len + VAULT_ACCOUNT_TRAILER + 64 + 4096
}
/// Full data length: 21976 for ML-DSA-44.
pub const fn vault_full_len(pk_len: usize) -> usize {
    VAULT_ACCOUNT_HEADER + pk_len + VAULT_ACCOUNT_TRAILER + VAULT_KEY_CACHE_LEN
}

impl VaultAccount {
    /// Header, key, seed hash, cluster id, cache flags and reserved bytes
    /// (no key cache).
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            VAULT_ACCOUNT_HEADER + self.mldsa_pubkey.len() + VAULT_ACCOUNT_TRAILER,
        );
        out.extend_from_slice(&[self.version, self.parameter_set, self.policy, self.bump]);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.rotation.to_le_bytes());
        out.extend_from_slice(self.hybrid_ed25519.as_ref());
        out.extend_from_slice(&self.mldsa_pubkey);
        out.extend_from_slice(&self.seed_hash);
        out.extend_from_slice(&self.cluster_id);
        out.push(self.cache_flags);
        out.extend_from_slice(&[0; 3]);
        out
    }

    /// Parse a version-2 vault account. Requires at least the fields up to
    /// the cache flags (the key cache itself is not decoded) and rejects data
    /// longer than a full account.
    pub fn unpack(data: &[u8]) -> Result<Self> {
        ensure!(
            data.len() >= VAULT_ACCOUNT_HEADER,
            "vault account too short"
        );
        ensure!(
            data[0] == VAULT_ACCOUNT_VERSION,
            "unsupported vault account version {} (this client speaks vault v{VAULT_ACCOUNT_VERSION})",
            data[0]
        );
        // Same acceptance as the program's `VaultView::new`: ML-DSA-44 only,
        // data length 5592..=21976 (tr + NTT(t1) cached, Â possibly pending).
        ensure!(
            data[1] == 44,
            "unsupported vault parameter set {} (the vault program supports ML-DSA-44 only)",
            data[1]
        );
        let n = MlDsaParameterSet::MlDsa44.public_key_size();
        let end = VAULT_ACCOUNT_HEADER + n;
        ensure!(
            (vault_min_len(n)..=vault_full_len(n)).contains(&data.len()),
            "vault account data length {} outside {}..={} (not an initialized v2 vault)",
            data.len(),
            vault_min_len(n),
            vault_full_len(n)
        );
        let u64_at = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
        let a32 = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().unwrap() };
        Ok(Self {
            version: data[0],
            parameter_set: data[1],
            policy: data[2],
            bump: data[3],
            nonce: u64_at(4),
            rotation: u64_at(12),
            hybrid_ed25519: Pubkey::new_from_array(a32(20)),
            mldsa_pubkey: data[VAULT_ACCOUNT_HEADER..end].to_vec(),
            seed_hash: a32(end),
            cluster_id: a32(end + 32),
            cache_flags: data[end + 64],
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

/// Key-cache flags byte of a v2 vault account (offset `116 + N`, 1428 for
/// ML-DSA-44), if present.
pub fn cache_flags(data: &[u8]) -> Option<u8> {
    if *data.first()? != VAULT_ACCOUNT_VERSION {
        return None;
    }
    let p = MlDsaParameterSet::from_u8(*data.get(1)?)?;
    data.get(VAULT_ACCOUNT_HEADER + p.public_key_size() + 64)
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
/// For TransferToken the vault-owned source token account comes from the
/// (signed) action.
pub fn authorized_instruction(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    action: &VaultAction,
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
            source,
            dest_ata,
            amount,
        } => {
            // The program rejects this with InvalidAccount (Custom 10).
            ensure!(
                source != dest_ata,
                "TransferToken source and destination token accounts must differ"
            );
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

    const CID: [u8; 32] = [0xc1; 32];

    #[test]
    fn cluster_id_matches_spec() {
        use sha2::{Digest, Sha256};
        let want: [u8; 32] = Sha256::digest(b"x1-mldsa-vault-clusterx1-localnet").into();
        assert_eq!(cluster_id("x1-localnet"), want);
        assert_ne!(cluster_id("x1-localnet"), cluster_id("x1-mainnet"));
        assert_eq!(cluster_name(&cluster_id("x1-testnet")), Some("x1-testnet"));
        assert_eq!(cluster_name(&[0; 32]), None);
    }

    #[test]
    fn transfer_message_layout() {
        let vault = pk(1);
        let action = VaultAction::Transfer {
            destination: pk(2),
            lamports: 0x0102_0304_0506_0708,
        };
        let m = vault_signed_message(&CID, &vault, 5, &action);
        assert_eq!(&m[..17], b"x1-mldsa-vault-v2");
        assert_eq!(&m[17..49], &CID);
        assert_eq!(&m[49..81], &[1u8; 32]);
        assert_eq!(&m[81..89], &5u64.to_le_bytes());
        assert_eq!(m[89], 0x01);
        assert_eq!(&m[90..122], &[2u8; 32]);
        assert_eq!(&m[122..130], &[8, 7, 6, 5, 4, 3, 2, 1]);
        // C-PAYLOAD.md: the Transfer message is 130 bytes.
        assert_eq!(m.len(), 130);
        // A different cluster id gives a different message.
        assert_ne!(m, vault_signed_message(&[0xc2; 32], &vault, 5, &action));
    }

    #[test]
    fn other_message_layouts() {
        let vault = pk(1);
        let t = VaultAction::TransferToken {
            token_program: pk(3),
            mint: pk(4),
            source: pk(10),
            dest_ata: pk(5),
            amount: 9,
        };
        let m = vault_signed_message(&CID, &vault, 0, &t);
        assert_eq!(m[89], 0x02);
        // token_program || mint || source || dest || amount
        assert_eq!(m.len(), 90 + 32 * 4 + 8);
        assert_eq!(&m[90..122], &[3u8; 32]);
        assert_eq!(&m[122..154], &[4u8; 32]);
        assert_eq!(&m[154..186], &[10u8; 32]);
        assert_eq!(&m[186..218], &[5u8; 32]);
        assert_eq!(&m[218..226], &9u64.to_le_bytes());

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![6u8; 1312],
        };
        let m = vault_signed_message(&CID, &vault, 1, &r);
        assert_eq!(m[89], 0x03);
        assert_eq!(m[90], 44);
        assert_eq!(m.len(), 91 + 1312);

        let s = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(7),
        };
        let m = vault_signed_message(&CID, &vault, u64::MAX, &s);
        assert_eq!(&m[81..89], &[0xff; 8]);
        assert_eq!(m[89], 0x04);
        assert_eq!(m[90], 1);
        assert_eq!(m.len(), 91 + 32);
    }

    #[test]
    fn nonce_changes_message() {
        let a = VaultAction::Transfer {
            destination: pk(2),
            lamports: 1,
        };
        assert_ne!(
            vault_signed_message(&CID, &pk(1), 0, &a),
            vault_signed_message(&CID, &pk(1), 1, &a)
        );
    }

    #[test]
    fn vault_account_v2_layout() {
        let acc = VaultAccount {
            version: 2,
            parameter_set: 44,
            policy: 1,
            bump: 254,
            nonce: 3,
            rotation: 2,
            hybrid_ed25519: pk(8),
            mldsa_pubkey: vec![5u8; 1312],
            seed_hash: [6u8; 32],
            cluster_id: CID,
            cache_flags: 0x1f,
        };
        let head = acc.pack();
        assert_eq!(head.len(), 1432);
        assert_eq!(data_at(&head, 3), 254);
        assert_eq!(&head[1364..1396], &[6u8; 32]);
        assert_eq!(&head[1396..1428], &CID);
        assert_eq!(head[1428], 0x1f);
        assert_eq!(&head[4..12], &3u64.to_le_bytes());
        assert_eq!(&head[12..20], &2u64.to_le_bytes());
        assert_eq!(&head[20..52], &[8u8; 32]);
        assert_eq!(vault_min_len(1312), 5592);
        assert_eq!(vault_full_len(1312), 21976);
        // Like the program's VaultView::new: 5592 (Prepare pending) ..= 21976.
        assert!(
            VaultAccount::unpack(&head).is_err(),
            "1432 bytes is not a vault"
        );
        for len in [5592, 10240, 21976] {
            let mut d = head.clone();
            d.resize(len, 0);
            assert_eq!(VaultAccount::unpack(&d).unwrap(), acc);
            assert_eq!(cache_flags(&d), Some(0x1f));
        }
        let mut long = head.clone();
        long.resize(21977, 0);
        assert!(VaultAccount::unpack(&long).is_err());
        assert!(VaultAccount::unpack(&head[..1428]).is_err());
        let mut short = head.clone();
        short.resize(5591, 0);
        assert!(VaultAccount::unpack(&short).is_err());
        // Only ML-DSA-44 vaults exist.
        let mut p65 = head.clone();
        p65.resize(21976, 0);
        p65[1] = 65;
        assert!(VaultAccount::unpack(&p65).is_err());
        // v1 accounts are rejected (the v2 program does not accept them).
        let mut v1 = head.clone();
        v1.resize(5592, 0);
        v1[0] = 1;
        let e = VaultAccount::unpack(&v1).unwrap_err().to_string();
        assert!(e.contains("version 1"), "{e}");
        assert_eq!(cache_flags(&v1), None);
    }

    /// Cross-implementation vectors: sha256 of the signed messages printed by
    /// agent C's `x1_mldsa_vault::instruction` builders at 361f1e9 (vault v2)
    /// for pk = [9; 1312], cluster "x1-localnet" (checked byte-for-byte,
    /// together with the instruction encodings, against a copy of C's crate).
    #[test]
    fn signed_messages_match_agent_c_v2() {
        use sha2::{Digest, Sha256};
        let key = vec![9u8; 1312];
        let (v, bump) = crate::derive::vault_pda(44, &key);
        assert_eq!(
            v.to_string(),
            "HeAcr8bYqUmkGzR2iUiy1d19rXR2aZM21Gmj1od7Ypkc"
        );
        assert_eq!(bump, 255);
        let cid = cluster_id("x1-localnet");
        assert_eq!(
            hex::encode(cid),
            "cf6ee4386bb010b960cd2d05a9707fd8ab731dd249154ed84cb4b8b6fb1306e9"
        );
        let cases = [
            (
                7,
                VaultAction::Transfer {
                    destination: pk(3),
                    lamports: 1000,
                },
                "46c4e077d47aa5ab80c5c406b0a7d01128f01c00c270e4ab97de2388ad56a70e",
            ),
            (
                1,
                VaultAction::TransferToken {
                    token_program: pk(4),
                    mint: pk(5),
                    source: pk(6),
                    dest_ata: pk(7),
                    amount: 11,
                },
                "e1510d993747c63e2c974d465ed496c48dcd863bb4807884cb3e742694166aca",
            ),
            (
                2,
                VaultAction::RotateKey {
                    new_parameter_set: 44,
                    new_mldsa_pubkey: vec![8u8; 1312],
                },
                "dd0bf24a5500e0ce6fcd769e4680556fd6695b768843229ff84874229340b2ac",
            ),
            (
                3,
                VaultAction::SetPolicy {
                    policy: 1,
                    hybrid_ed25519: pk(10),
                },
                "02c0230e2ba3b33b50b0aad7ea3488a2ac6ce3ca0b799f7be3eb468e5c3aee2d",
            ),
        ];
        for (nonce, action, want) in cases {
            let m = vault_signed_message(&cid, &v, nonce, &action);
            assert_eq!(hex::encode(Sha256::digest(&m)), want, "{action:?}");
        }
    }

    fn vault_data(cluster: &[u8; 32]) -> Vec<u8> {
        let mut d = VaultAccount {
            version: 2,
            parameter_set: 44,
            policy: 0,
            bump: 255,
            nonce: 0,
            rotation: 0,
            hybrid_ed25519: Pubkey::default(),
            mldsa_pubkey: vec![5u8; 1312],
            seed_hash: [6u8; 32],
            cluster_id: *cluster,
            cache_flags: 0x1f,
        }
        .pack();
        d.resize(vault_full_len(1312), 0);
        d
    }

    #[test]
    fn signing_cluster_id_is_local_and_checked() {
        let local = vault_data(&cluster_id("x1-localnet"));
        assert_eq!(
            signing_cluster_id(&local, "x1-localnet").unwrap(),
            cluster_id("x1-localnet")
        );
        // An account from another cluster (e.g. served by a hostile RPC):
        // refuse instead of signing with the stored id.
        let main = vault_data(&cluster_id("x1-mainnet"));
        let e = signing_cluster_id(&main, "x1-testnet")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("refusing to sign") && e.contains("x1-mainnet"),
            "{e}"
        );
        let e = signing_cluster_id(&vault_data(&[7; 32]), "x1-localnet")
            .unwrap_err()
            .to_string();
        assert!(e.contains("<unknown name>"), "{e}");
        assert!(signing_cluster_id(&local[..100], "x1-localnet").is_err());
    }

    #[test]
    fn action_validation() {
        let ok = [
            VaultAction::Transfer {
                destination: pk(1),
                lamports: 1,
            },
            VaultAction::SetPolicy {
                policy: 0,
                hybrid_ed25519: Pubkey::default(),
            },
            VaultAction::SetPolicy {
                policy: 1,
                hybrid_ed25519: pk(2),
            },
            VaultAction::RotateKey {
                new_parameter_set: 44,
                new_mldsa_pubkey: vec![1; 1312],
            },
            VaultAction::TransferToken {
                token_program: pk(1),
                mint: pk(2),
                source: pk(3),
                dest_ata: pk(4),
                amount: 1,
            },
        ];
        for a in ok {
            a.validate().unwrap();
        }
        let bad = [
            VaultAction::SetPolicy {
                policy: 7,
                hybrid_ed25519: pk(2),
            },
            VaultAction::SetPolicy {
                policy: 1,
                hybrid_ed25519: Pubkey::default(),
            },
            VaultAction::RotateKey {
                new_parameter_set: 65,
                new_mldsa_pubkey: vec![1; 1952],
            },
            VaultAction::RotateKey {
                new_parameter_set: 44,
                new_mldsa_pubkey: vec![1; 1311],
            },
            VaultAction::TransferToken {
                token_program: pk(1),
                mint: pk(2),
                source: pk(3),
                dest_ata: pk(3),
                amount: 1,
            },
        ];
        for a in bad {
            assert!(a.validate().is_err(), "{a:?}");
        }
    }

    fn data_at(d: &[u8], i: usize) -> u8 {
        d[i]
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
        let ix = authorized_instruction(&prog, &fp, &v, &t, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..2], &[1, 0]);
        assert_eq!(&ix.data[2..10], &7u64.to_le_bytes());
        assert_eq!(ix.data.len(), 1 + 1 + 8 + 2420);
        assert_eq!(ix.accounts.len(), 3);
        assert!(ix.accounts[2].is_writable);

        let ix = authorized_instruction(&prog, &fp, &v, &t, None, &[pk(9)]).unwrap();
        assert_eq!(ix.data.len(), 10);
        assert_eq!(ix.data[1], 1);
        assert_eq!(ix.accounts[3].pubkey, INSTRUCTIONS_SYSVAR_ID);
        assert!(ix.accounts[4].is_signer && ix.accounts[4].pubkey == pk(9));

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![5u8; 1312],
        };
        let ix = authorized_instruction(&prog, &fp, &v, &r, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..3], &[3, 0, 44]);
        assert_eq!(ix.data.len(), 3 + 1312 + 2420);
        assert_eq!(ix.accounts.len(), 2);

        let sp = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(8),
        };
        let ix = authorized_instruction(&prog, &fp, &v, &sp, Some(&sig), &[pk(8)]).unwrap();
        assert_eq!(&ix.data[..3], &[4, 0, 1]);
        assert_eq!(&ix.data[3..35], &[8u8; 32]);
        assert_eq!(ix.accounts.len(), 3);

        let tt = VaultAction::TransferToken {
            token_program: pk(4),
            mint: pk(5),
            source: pk(7),
            dest_ata: pk(6),
            amount: 11,
        };
        // source == dest is rejected (the program fails it with Custom 10).
        let same = VaultAction::TransferToken {
            token_program: pk(4),
            mint: pk(5),
            source: pk(6),
            dest_ata: pk(6),
            amount: 11,
        };
        assert!(authorized_instruction(&prog, &fp, &v, &same, Some(&sig), &[]).is_err());
        let ix = authorized_instruction(&prog, &fp, &v, &tt, Some(&sig), &[]).unwrap();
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
        let mut d = vec![0u8; 1432];
        d[0] = 2;
        d[1] = 44;
        d[1428] = 0x1f;
        assert_eq!(cache_flags(&d), Some(CACHE_COMPLETE));
        assert_eq!(cache_flags(&d[..1428]), None);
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
