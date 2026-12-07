//! Vault signed-message packing and account layouts: vault v3 from
//! `pq-vault/notes/vault-ix.md` / `notes/fix-round2/C-PAYLOAD.md` (cluster id
//! and `valid_until_slot` in the signed message, token source in the
//! TransferToken payload, Cancel / RevertRotate, two-step rotation, account
//! version 3), and the registered ML-DSA pubkey account from INTERFACES.md.

use {
    anyhow::{Result, bail, ensure},
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    x1_mldsa_program::MlDsaParameterSet,
};

/// Domain prefix of every vault signed message (v3: followed by the cluster
/// id, vault, nonce and `valid_until_slot`).
pub const VAULT_MESSAGE_DOMAIN: &[u8] = b"x1-mldsa-vault-v3";
/// Domain of [`cluster_id`].
pub const CLUSTER_DOMAIN: &[u8] = b"x1-mldsa-vault-cluster";
/// Vault account layout version written by the v3 (round-4) program.
pub const VAULT_ACCOUNT_VERSION: u8 = 3;
/// Default signature lifetime: `valid_until_slot = current slot + 150`
/// (about one minute at 400 ms slots).
pub const DEFAULT_VALID_FOR_SLOTS: u64 = 150;
/// Longest validity window the program accepts (C round 5, `c98eb3d`):
/// `valid_until_slot` may be at most this many slots after the current slot,
/// else Custom(19) `ValidityTooLong`. Clients apply the same bound before
/// signing ([`validity_window_ok`]).
pub const MAX_VALIDITY_SLOTS: u64 = 216_000;
const _: () = assert!(DEFAULT_VALID_FOR_SLOTS <= MAX_VALIDITY_SLOTS);

/// Same rule as the program and C's client: `current_slot <= valid_until_slot
/// <= current_slot + MAX_VALIDITY_SLOTS`. `current_slot` comes from the RPC,
/// so this bounds the window's length, not its start: an RPC that lies about
/// the slot can still move the window (see README "hostile RPC").
pub fn validity_window_ok(current_slot: u64, valid_until_slot: u64) -> bool {
    valid_until_slot >= current_slot && valid_until_slot - current_slot <= MAX_VALIDITY_SLOTS
}

/// Slots the new key has to confirm a rotation before anyone may send
/// `RevertRotate` (216,000 slots, about 24 h).
pub const ROTATION_CONFIRM_SLOTS: u64 = 216_000;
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
        .map_err(|e| anyhow::anyhow!("not an initialized v3 vault: {e:#}"))?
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
    pub const CANCEL: u8 = 0x06;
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
    /// `source` is the vault-owned token account debited; it is part of the
    /// signed payload and must differ from `dest_ata`.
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
    /// Consumes the nonce and nothing else: voids an outstanding signature
    /// for that nonce, or (signed by the new key) confirms a pending rotation.
    Cancel,
}

impl VaultAction {
    /// The checks the vault program applies to the action's fields (shared by
    /// the sending path and offline `vault message`): ML-DSA-44 rotation key,
    /// policy 0 with the zero hybrid key / policy 1 with a non-zero one, token
    /// source != destination, no transfer to the vault itself.
    pub fn validate(&self, vault: &Pubkey) -> Result<()> {
        match self {
            Self::Cancel => {}
            Self::Transfer { destination, .. } => ensure!(
                destination != vault,
                "the transfer destination is the vault itself (the program rejects it with Custom 10)"
            ),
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
                ensure!(
                    *policy == 1 || *hybrid_ed25519 == Pubkey::default(),
                    "policy 0 (ML-DSA only) needs the zero hybrid key (the program rejects any other with Custom 9)"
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
            Self::Cancel => tag::CANCEL,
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
            Self::Cancel => {}
        }
        out
    }
}

/// The message an ML-DSA vault signature covers (v3). `cluster_id` must be
/// derived locally from the selected cluster ([`signing_cluster_id`]);
/// `valid_until_slot` is the last slot at which the action may execute
/// (later: Custom(15) Expired):
/// `b"x1-mldsa-vault-v3" || cluster_id (32) || vault (32) || nonce (u64 le)
///  || valid_until_slot (u64 le) || tag (u8) || payload`.
pub fn vault_signed_message(
    cluster_id: &[u8; 32],
    vault: &Pubkey,
    nonce: u64,
    valid_until_slot: u64,
    action: &VaultAction,
) -> Vec<u8> {
    let payload = action.payload();
    let mut out =
        Vec::with_capacity(VAULT_MESSAGE_DOMAIN.len() + 32 + 32 + 8 + 8 + 1 + payload.len());
    out.extend_from_slice(VAULT_MESSAGE_DOMAIN);
    out.extend_from_slice(cluster_id);
    out.extend_from_slice(vault.as_ref());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&valid_until_slot.to_le_bytes());
    out.push(action.tag());
    out.extend_from_slice(&payload);
    out
}

/// Vault account, version 3 (`pq-vault/notes/vault-ix.md`, round 4):
///
/// ```text
/// 0 version=3 | 1 parameter_set | 2 policy | 3 bump | 4 nonce u64 | 12 rotation u64 | 20 hybrid(32)
/// 52 pubkey(N) | 52+N seed_hash(32) | 84+N cluster_id(32) | 116+N previous_pubkey(N)
/// 116+2N rotated_slot u64 | 124+2N cache_flags | 125+2N rotation_pending | 126+2N reserved(2)
/// 128+2N key cache
/// ```
///
/// For ML-DSA-44: cluster_id at 1396, previous_pubkey at 1428, rotated_slot
/// at 2740, cache_flags at 2748, rotation_pending at 2749, key cache at 2752,
/// full size 23296; while `Prepare` is pending the length is 6912..=23296.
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
    /// Key before an unconfirmed rotation (zeros unless `rotation_pending`).
    pub previous_pubkey: Vec<u8>,
    /// Slot of the pending `RotateKey`.
    pub rotated_slot: u64,
    pub cache_flags: u8,
    /// 1 while a rotation waits for the new key to confirm it.
    pub rotation_pending: u8,
}

/// Header size of [`VaultAccount`] before the public key.
pub const VAULT_ACCOUNT_HEADER: usize = 52;
/// Size of the ML-DSA-44 key cache (tr, NTT(t1), Â).
pub const VAULT_KEY_CACHE_LEN: usize = 64 + 4096 + 16384;
/// Offset of the key cache: 2752 for ML-DSA-44.
pub const fn vault_cache_offset(pk_len: usize) -> usize {
    VAULT_ACCOUNT_HEADER + 2 * pk_len + 76
}
/// Offset of `cache_flags`: 2748 for ML-DSA-44.
pub const fn vault_cache_flags_offset(pk_len: usize) -> usize {
    VAULT_ACCOUNT_HEADER + 2 * pk_len + 72
}
/// Smallest valid data length (tr + NTT(t1) cached, Â pending): 6912 for 44.
pub const fn vault_min_len(pk_len: usize) -> usize {
    vault_cache_offset(pk_len) + 64 + 4096
}
/// Full data length: 23296 for ML-DSA-44.
pub const fn vault_full_len(pk_len: usize) -> usize {
    vault_cache_offset(pk_len) + VAULT_KEY_CACHE_LEN
}

impl VaultAccount {
    /// Everything before the key cache.
    pub fn pack(&self) -> Vec<u8> {
        let n = self.mldsa_pubkey.len();
        let mut out = Vec::with_capacity(vault_cache_offset(n));
        out.extend_from_slice(&[self.version, self.parameter_set, self.policy, self.bump]);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.rotation.to_le_bytes());
        out.extend_from_slice(self.hybrid_ed25519.as_ref());
        out.extend_from_slice(&self.mldsa_pubkey);
        out.extend_from_slice(&self.seed_hash);
        out.extend_from_slice(&self.cluster_id);
        let mut prev = self.previous_pubkey.clone();
        prev.resize(n, 0);
        out.extend_from_slice(&prev);
        out.extend_from_slice(&self.rotated_slot.to_le_bytes());
        out.push(self.cache_flags);
        out.push(self.rotation_pending);
        out.extend_from_slice(&[0; 2]);
        out
    }

    /// Parse a version-3 vault account with the same acceptance as the
    /// program's `VaultView::new`: ML-DSA-44 only, data length 6912..=23296.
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
        ensure!(
            data[1] == 44,
            "unsupported vault parameter set {} (the vault program supports ML-DSA-44 only)",
            data[1]
        );
        let n = MlDsaParameterSet::MlDsa44.public_key_size();
        let end = VAULT_ACCOUNT_HEADER + n;
        ensure!(
            (vault_min_len(n)..=vault_full_len(n)).contains(&data.len()),
            "vault account data length {} outside {}..={} (not an initialized v3 vault)",
            data.len(),
            vault_min_len(n),
            vault_full_len(n)
        );
        let u64_at = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
        let a32 = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().unwrap() };
        let prev = end + 64;
        let after_prev = prev + n;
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
            previous_pubkey: data[prev..after_prev].to_vec(),
            rotated_slot: u64_at(after_prev),
            cache_flags: data[after_prev + 8],
            rotation_pending: data[after_prev + 9],
        })
    }
}

/// Vault instruction tags (first data byte).
pub mod ix_tag {
    pub const CREATE: u8 = 0x00;
    /// Permissionless: fill the on-chain key cache (rows of Â) for the stored
    /// key; needed after Create and after every RotateKey.
    pub const PREPARE: u8 = 0x05;
    /// Permissionless: restore the previous key of a rotation the new key
    /// did not confirm within [`super::ROTATION_CONFIRM_SLOTS`].
    pub const REVERT_ROTATE: u8 = 0x07;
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

/// `RevertRotate`: data `07`, accounts `vault (w)`.
pub fn revert_rotate_instruction(program_id: &Pubkey, vault: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*vault, false)],
        data: vec![ix_tag::REVERT_ROTATE],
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

/// Key-cache flags byte of a v3 vault account (offset `124 + 2N`, 2748 for
/// ML-DSA-44), if present.
pub fn cache_flags(data: &[u8]) -> Option<u8> {
    if *data.first()? != VAULT_ACCOUNT_VERSION {
        return None;
    }
    let p = MlDsaParameterSet::from_u8(*data.get(1)?)?;
    data.get(vault_cache_flags_offset(p.public_key_size()))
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
/// data = `tag | mode | valid_until_slot u64le | body | [signature if Inline]`; accounts =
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
    valid_until_slot: u64,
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
        // RotateKey / SetPolicy: body == signed payload; Cancel: empty.
        VaultAction::RotateKey { .. } | VaultAction::SetPolicy { .. } | VaultAction::Cancel => {
            action.payload()
        }
    };
    let mode = if signature.is_some() {
        VerifyMode::Inline
    } else {
        VerifyMode::Precompile
    };
    let mut data = vec![action.tag(), mode as u8];
    data.extend_from_slice(&valid_until_slot.to_le_bytes());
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
        let m = vault_signed_message(&CID, &vault, 5, 777, &action);
        assert_eq!(&m[..17], b"x1-mldsa-vault-v3");
        assert_eq!(&m[17..49], &CID);
        assert_eq!(&m[49..81], &[1u8; 32]);
        assert_eq!(&m[81..89], &5u64.to_le_bytes());
        assert_eq!(&m[89..97], &777u64.to_le_bytes());
        assert_eq!(m[97], 0x01);
        assert_eq!(&m[98..130], &[2u8; 32]);
        assert_eq!(&m[130..138], &[8, 7, 6, 5, 4, 3, 2, 1]);
        // C-PAYLOAD.md (v3): the Transfer message is 138 bytes.
        assert_eq!(m.len(), 138);
        // A different cluster id or expiry gives a different message.
        assert_ne!(
            m,
            vault_signed_message(&[0xc2; 32], &vault, 5, 777, &action)
        );
        assert_ne!(m, vault_signed_message(&CID, &vault, 5, 778, &action));
        // Cancel: empty payload, 98 bytes.
        let c = vault_signed_message(&CID, &vault, 5, 777, &VaultAction::Cancel);
        assert_eq!((c.len(), c[97]), (98, 0x06));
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
        let m = vault_signed_message(&CID, &vault, 0, 1, &t);
        assert_eq!(m[97], 0x02);
        // token_program || mint || source || dest || amount
        assert_eq!(m.len(), 98 + 32 * 4 + 8);
        assert_eq!(&m[98..130], &[3u8; 32]);
        assert_eq!(&m[130..162], &[4u8; 32]);
        assert_eq!(&m[162..194], &[10u8; 32]);
        assert_eq!(&m[194..226], &[5u8; 32]);
        assert_eq!(&m[226..234], &9u64.to_le_bytes());

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![6u8; 1312],
        };
        let m = vault_signed_message(&CID, &vault, 1, 1, &r);
        assert_eq!(m[97], 0x03);
        assert_eq!(m[98], 44);
        assert_eq!(m.len(), 99 + 1312);

        let s = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(7),
        };
        let m = vault_signed_message(&CID, &vault, u64::MAX, 1, &s);
        assert_eq!(&m[81..89], &[0xff; 8]);
        assert_eq!(m[97], 0x04);
        assert_eq!(m[98], 1);
        assert_eq!(m.len(), 99 + 32);
    }

    #[test]
    fn nonce_changes_message() {
        let a = VaultAction::Transfer {
            destination: pk(2),
            lamports: 1,
        };
        assert_ne!(
            vault_signed_message(&CID, &pk(1), 0, 9, &a),
            vault_signed_message(&CID, &pk(1), 1, 9, &a)
        );
    }

    #[test]
    fn vault_account_v3_layout() {
        let acc = VaultAccount {
            version: 3,
            parameter_set: 44,
            policy: 1,
            bump: 254,
            nonce: 3,
            rotation: 2,
            hybrid_ed25519: pk(8),
            mldsa_pubkey: vec![5u8; 1312],
            seed_hash: [6u8; 32],
            cluster_id: CID,
            previous_pubkey: vec![4u8; 1312],
            rotated_slot: 0x0102_0304,
            cache_flags: 0x1f,
            rotation_pending: 1,
        };
        let head = acc.pack();
        // C-PAYLOAD.md (round 4): key cache at 2752.
        assert_eq!(head.len(), 2752);
        assert_eq!(data_at(&head, 0), 3);
        assert_eq!(data_at(&head, 3), 254);
        assert_eq!(&head[4..12], &3u64.to_le_bytes());
        assert_eq!(&head[12..20], &2u64.to_le_bytes());
        assert_eq!(&head[20..52], &[8u8; 32]);
        assert_eq!(&head[1364..1396], &[6u8; 32]);
        assert_eq!(&head[1396..1428], &CID);
        assert_eq!(&head[1428..2740], &[4u8; 1312][..]);
        assert_eq!(&head[2740..2748], &0x0102_0304u64.to_le_bytes());
        assert_eq!(head[2748], 0x1f);
        assert_eq!(head[2749], 1);
        assert_eq!(vault_cache_flags_offset(1312), 2748);
        assert_eq!(vault_min_len(1312), 6912);
        assert_eq!(vault_full_len(1312), 23296);
        // Like the program's VaultView::new: 6912 (Prepare pending) ..= 23296.
        assert!(
            VaultAccount::unpack(&head).is_err(),
            "2752 bytes is not a vault"
        );
        for len in [6912, 10240, 23296] {
            let mut d = head.clone();
            d.resize(len, 0);
            assert_eq!(VaultAccount::unpack(&d).unwrap(), acc);
            assert_eq!(cache_flags(&d), Some(0x1f));
        }
        let mut long = head.clone();
        long.resize(23297, 0);
        assert!(VaultAccount::unpack(&long).is_err());
        let mut short = head.clone();
        short.resize(6911, 0);
        assert!(VaultAccount::unpack(&short).is_err());
        // Only ML-DSA-44 vaults exist.
        let mut p65 = head.clone();
        p65.resize(23296, 0);
        p65[1] = 65;
        assert!(VaultAccount::unpack(&p65).is_err());
        // v2 accounts are rejected (the round-4 program does not accept them).
        let mut v2 = head.clone();
        v2.resize(6912, 0);
        v2[0] = 2;
        let e = VaultAccount::unpack(&v2).unwrap_err().to_string();
        assert!(e.contains("version 2"), "{e}");
        assert_eq!(cache_flags(&v2), None);
    }

    /// Cross-implementation vectors: sha256 of the signed messages printed by
    /// agent C's `x1_mldsa_vault::instruction` builders (vault v3, round 4)
    /// for pk = [9; 1312], cluster "x1-localnet", valid_until_slot = 1000 +
    /// nonce (checked byte-for-byte, together with the instruction encodings,
    /// against a copy of C's crate).
    #[test]
    fn signed_messages_match_agent_c_v3() {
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
                "2cca1e9b7b41dfcc2e3d796cc4f5f2604ba94c76a82fb91806a8b3e97072c6ef",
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
                "c3710323568e9d3ec33df8b2b10fe0e7ecc9b3d26a048c14dfcb051ab2849d09",
            ),
            (
                2,
                VaultAction::RotateKey {
                    new_parameter_set: 44,
                    new_mldsa_pubkey: vec![8u8; 1312],
                },
                "9539121f2fe45900f694a3e6e12154006f922ae6da166cf5df566c3d1587b211",
            ),
            (
                3,
                VaultAction::SetPolicy {
                    policy: 1,
                    hybrid_ed25519: pk(10),
                },
                "fb23b466f9d6d9505b4ee5009f9c5d16a51697fd850a794c5e9a5274c5461cb8",
            ),
            (
                4,
                VaultAction::Cancel,
                "d14e00dfc892f3b0a12584cbcafdda3e23028847e859f3affd23214020c4b759",
            ),
        ];
        for (nonce, action, want) in cases {
            let m = vault_signed_message(&cid, &v, nonce, 1000 + nonce, &action);
            assert_eq!(hex::encode(Sha256::digest(&m)), want, "{action:?}");
        }
    }

    fn vault_data(cluster: &[u8; 32]) -> Vec<u8> {
        let mut d = VaultAccount {
            version: 3,
            parameter_set: 44,
            policy: 0,
            bump: 255,
            nonce: 0,
            rotation: 0,
            hybrid_ed25519: Pubkey::default(),
            mldsa_pubkey: vec![5u8; 1312],
            seed_hash: [6u8; 32],
            cluster_id: *cluster,
            previous_pubkey: vec![0; 1312],
            rotated_slot: 0,
            cache_flags: 0x1f,
            rotation_pending: 0,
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
    fn validity_window_matches_the_program() {
        assert!(validity_window_ok(100, 100));
        assert!(validity_window_ok(100, 100 + MAX_VALIDITY_SLOTS));
        assert!(!validity_window_ok(100, 101 + MAX_VALIDITY_SLOTS));
        assert!(!validity_window_ok(100, 99));
        assert!(!validity_window_ok(0, u64::MAX));
        assert!(validity_window_ok(u64::MAX, u64::MAX));
        assert_eq!(MAX_VALIDITY_SLOTS, 216_000);
    }

    #[test]
    fn action_validation() {
        let ok = [
            VaultAction::Transfer {
                destination: pk(1),
                lamports: 1,
            },
            VaultAction::Cancel,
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
            a.validate(&pk(99)).unwrap();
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
            // Round 5 (Fable r3 F-3): policy 0 with a non-zero hybrid key,
            // transfer to the vault itself.
            VaultAction::SetPolicy {
                policy: 0,
                hybrid_ed25519: pk(2),
            },
            VaultAction::Transfer {
                destination: pk(99),
                lamports: 1,
            },
        ];
        for a in bad {
            assert!(a.validate(&pk(99)).is_err(), "{a:?}");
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
        let ix = authorized_instruction(&prog, &fp, &v, &t, 500, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..2], &[1, 0]);
        assert_eq!(&ix.data[2..10], &500u64.to_le_bytes());
        assert_eq!(&ix.data[10..18], &7u64.to_le_bytes());
        assert_eq!(ix.data.len(), 1 + 1 + 8 + 8 + 2420);
        assert_eq!(ix.accounts.len(), 3);
        assert!(ix.accounts[2].is_writable);

        let ix = authorized_instruction(&prog, &fp, &v, &t, 500, None, &[pk(9)]).unwrap();
        assert_eq!(ix.data.len(), 18);
        assert_eq!(ix.data[1], 1);
        assert_eq!(ix.accounts[3].pubkey, INSTRUCTIONS_SYSVAR_ID);
        assert!(ix.accounts[4].is_signer && ix.accounts[4].pubkey == pk(9));

        let r = VaultAction::RotateKey {
            new_parameter_set: 44,
            new_mldsa_pubkey: vec![5u8; 1312],
        };
        let ix = authorized_instruction(&prog, &fp, &v, &r, 500, Some(&sig), &[]).unwrap();
        assert_eq!(&ix.data[..2], &[3, 0]);
        assert_eq!(ix.data[10], 44);
        assert_eq!(ix.data.len(), 11 + 1312 + 2420);
        assert_eq!(ix.accounts.len(), 2);

        let sp = VaultAction::SetPolicy {
            policy: 1,
            hybrid_ed25519: pk(8),
        };
        let ix = authorized_instruction(&prog, &fp, &v, &sp, 500, Some(&sig), &[pk(8)]).unwrap();
        assert_eq!(&ix.data[..2], &[4, 0]);
        assert_eq!(ix.data[10], 1);
        assert_eq!(&ix.data[11..43], &[8u8; 32]);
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
        assert!(authorized_instruction(&prog, &fp, &v, &same, 500, Some(&sig), &[]).is_err());
        let ix = authorized_instruction(&prog, &fp, &v, &tt, 500, Some(&sig), &[]).unwrap();
        let keys: Vec<_> = ix.accounts.iter().map(|a| a.pubkey).collect();
        assert_eq!(keys, vec![fp, v, pk(4), pk(5), pk(7), pk(6)]);
        assert_eq!(&ix.data[10..18], &11u64.to_le_bytes());

        // Cancel: tag 06 | mode | valid_until; accounts fee_payer, vault.
        let ix = authorized_instruction(&prog, &fp, &v, &VaultAction::Cancel, 500, Some(&sig), &[])
            .unwrap();
        assert_eq!(&ix.data[..2], &[6, 0]);
        assert_eq!(ix.data.len(), 10 + 2420);
        assert_eq!(ix.accounts.len(), 2);
        // RevertRotate: data 07, accounts vault (w).
        let ix = revert_rotate_instruction(&prog, &v);
        assert_eq!(ix.data, vec![7]);
        assert_eq!(ix.accounts.len(), 1);
        assert!(ix.accounts[0].is_writable && !ix.accounts[0].is_signer);
    }

    #[test]
    fn prepare_layout_and_cache_flags() {
        let ix = prepare_instruction(&crate::derive::VAULT_PROGRAM_ID, &pk(2), PREPARE_ALL_ROWS);
        assert_eq!(ix.data, vec![5, 0x0f]);
        assert_eq!(ix.accounts.len(), 1);
        assert!(ix.accounts[0].is_writable && !ix.accounts[0].is_signer);
        let mut d = vec![0u8; 2752];
        d[0] = 3;
        d[1] = 44;
        d[2748] = 0x1f;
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
