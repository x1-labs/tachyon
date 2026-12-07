//! Instruction encoding, signed-message construction and client builders.
//!
//! Every instruction starts with a one-byte tag. Authorized instructions
//! (tags 1..=4 and 6) follow it with a `mode` byte
//! ([`crate::verify::MODE_INLINE`] or [`crate::verify::MODE_PRECOMPILE`]),
//! `valid_until_slot` (u64 le), the action fields, and — in inline mode only —
//! the ML-DSA signature (2420 bytes for ML-DSA-44) at the end.
//!
//! ```text
//! Create        0x00 | parameter_set u8 | mldsa_pubkey [N]
//! Transfer      0x01 | mode | valid_until u64 | lamports u64            | [sig]
//! TransferToken 0x02 | mode | valid_until u64 | amount u64              | [sig]
//! RotateKey     0x03 | mode | valid_until u64 | new_parameter_set u8 | new_pubkey [N] | [sig]
//! SetPolicy     0x04 | mode | valid_until u64 | policy u8 | hybrid_ed25519 [32]         | [sig]
//! Prepare       0x05 | row_mask u8   (permissionless key-cache fill, row_mask <= 0x0f)
//! Cancel        0x06 | mode | valid_until u64                          | [sig]
//! RevertRotate  0x07                 (permissionless, after the confirmation window)
//! ```
//!
//! A signature is a **bearer authorization** until its nonce is consumed or
//! `valid_until_slot` passes: anyone holding it may submit it. A failed or
//! un-landed action is voided by landing a `Cancel` at the same nonce.
//!
//! `RotateKey` is two-step: it switches to the new key but keeps the old one
//! and marks the rotation pending; the first successful action signed by the
//! new key (e.g. `Cancel`) confirms it. If the new key never confirms,
//! `RevertRotate` (anyone, after [`ROTATION_CONFIRM_SLOTS`]) restores the old
//! key, so a corrupted new key cannot lock the vault.
//!
//! Accounts (`s` = signer, `w` = writable, `[..]` = optional):
//!
//! ```text
//! Create        payer(s,w) vault(w) system_program
//! Transfer      fee_payer(s) vault(w) destination(w) [instructions_sysvar] [hybrid(s)]
//! TransferToken fee_payer(s) vault(w) token_program mint source(w) dest_ata(w)
//!               [instructions_sysvar] [hybrid(s)]
//! RotateKey     fee_payer(s) vault(w) [instructions_sysvar] [hybrid(s)]
//! SetPolicy     fee_payer(s) vault(w) [instructions_sysvar] [current hybrid(s)] [new hybrid(s)]
//! Prepare       vault(w)
//! Cancel        fee_payer(s) vault(w) [instructions_sysvar] [hybrid(s)]
//! RevertRotate  vault(w)
//! ```
//!
//! With the built-in verifier the vault keeps an on-chain cache derived from
//! its key (see [`crate::mldsa44`]). `Create` and `RotateKey` fill part of it;
//! the four matrix rows are filled by `Prepare` (e.g. two transactions with
//! masks `0b0011` and `0b1100`) before the next authorized action.
//!
//! `instructions_sysvar` is required only in precompile mode; hybrid signers
//! are found by key among the trailing accounts (any position after the
//! fixed ones; the fee payer also counts).
//!
//! Signed message (what the ML-DSA signature covers, empty FIPS 204 context):
//!
//! ```text
//! b"x1-mldsa-vault-v3" || cluster_id (32) || vault (32) || nonce (u64 le)
//!   || valid_until_slot (u64 le) || action_tag (u8) || payload
//! Transfer      payload = destination (32) || lamports (u64 le)
//! TransferToken payload = token_program (32) || mint (32) || source (32) || dest (32) || amount (u64 le)
//! RotateKey     payload = new_parameter_set (u8) || new_mldsa_pubkey (N)
//! SetPolicy     payload = policy (u8) || hybrid_ed25519 (32)
//! Cancel        payload = (empty)
//! ```
//!
//! On chain, the program verifies against the `cluster_id` stored in the vault
//! account (offset [`crate::state::off_cluster_id`]), which `Create` copied
//! from the program's build-time cluster:
//! [`cluster_id`]`(`[`crate::CLUSTER_NAME`]`)`. A signature made for one
//! cluster therefore never verifies on another cluster even when the program
//! id and the vault address are the same.
//!
//! **Signing clients must derive `cluster_id` locally** from the cluster the
//! user selected (`cluster_id("x1-mainnet")`, ...) and must **refuse to sign**
//! if the vault account's stored `cluster_id` differs — never sign with the
//! value read from the account. Account data comes from an RPC node that may
//! be hostile or pointed at the wrong cluster; signing whatever it returns
//! would let it obtain, e.g., a mainnet-valid signature from a wallet that
//! believes it is on testnet. [`signing_cluster_id`] implements this check.

use solana_program::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
};

/// Signed-message domain. `v2` (round 2) added `cluster_id` and the token
/// `source` account; `v3` (round 4) added `valid_until_slot`. Older
/// signatures are not accepted.
pub const DOMAIN: &[u8] = b"x1-mldsa-vault-v3";

/// Domain of [`cluster_id`].
pub const CLUSTER_DOMAIN: &[u8] = b"x1-mldsa-vault-cluster";

/// `sha256(b"x1-mldsa-vault-cluster" || cluster_name)`, e.g. for
/// `"x1-mainnet"`, `"x1-testnet"` or `"x1-localnet"`.
pub fn cluster_id(cluster_name: &str) -> [u8; 32] {
    solana_program::hash::hashv(&[CLUSTER_DOMAIN, cluster_name.as_bytes()]).to_bytes()
}

pub const TAG_CREATE: u8 = 0x00;
pub const TAG_TRANSFER: u8 = 0x01;
pub const TAG_TRANSFER_TOKEN: u8 = 0x02;
pub const TAG_ROTATE_KEY: u8 = 0x03;
pub const TAG_SET_POLICY: u8 = 0x04;
/// Permissionless: compute rows of the cached ML-DSA matrix for the stored
/// key (needed once after Create and after every RotateKey).
pub const TAG_PREPARE: u8 = 0x05;
/// Row mask selecting every row in [`prepare`].
pub const PREPARE_ALL_ROWS: u8 = 0x0f;
/// Signed, empty payload: consumes the nonce (voids an outstanding signature;
/// confirms a pending rotation when signed by the new key).
pub const TAG_CANCEL: u8 = 0x06;
/// Permissionless: restore the previous key of an unconfirmed rotation once
/// [`ROTATION_CONFIRM_SLOTS`] have passed.
pub const TAG_REVERT_ROTATE: u8 = 0x07;
/// Longest accepted validity window: `valid_until_slot` may be at most this
/// many slots after the current slot (216,000 slots, about 24 h), so a
/// signature never stays usable longer than that even if a client signs a
/// far-future slot (bug, or an RPC lying about the current slot).
pub const MAX_VALIDITY_SLOTS: u64 = 216_000;
/// Slots the new key has to confirm a rotation before anyone may revert it
/// (216,000 slots, about 24 h at 400 ms).
pub const ROTATION_CONFIRM_SLOTS: u64 = 216_000;

/// `Cancel`: consumes the nonce, nothing else.
pub fn cancel(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    extra: &Extra,
) -> Instruction {
    finish(
        program_id,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new(*vault, false),
        ],
        TAG_CANCEL,
        &[],
        extra,
    )
}

/// `RevertRotate`: data `07`, accounts `vault (w)`.
pub fn revert_rotate(program_id: &Pubkey, vault: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*vault, false)],
        data: vec![TAG_REVERT_ROTATE],
    }
}

/// `Prepare`: data `05 | row_mask`, accounts `vault (w)`.
pub fn prepare(program_id: &Pubkey, vault: &Pubkey, row_mask: u8) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*vault, false)],
        data: vec![TAG_PREPARE, row_mask],
    }
}

/// Error from [`signing_cluster_id`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterCheckError {
    /// The account data is not an initialized vault (current layout version,
    /// [`crate::state::VERSION`]).
    NotAVault,
    /// The vault belongs to another cluster than the one the user selected.
    Mismatch {
        expected: [u8; 32],
        stored: [u8; 32],
    },
}

/// The `cluster_id` to sign with: derived locally from `cluster_name` (the
/// cluster the user selected) and returned only if it equals the id stored
/// in `vault_data`. Clients must not sign when this returns an error.
pub fn signing_cluster_id(
    vault_data: &[u8],
    cluster_name: &str,
) -> Result<[u8; 32], ClusterCheckError> {
    let expected = cluster_id(cluster_name);
    let view =
        crate::state::VaultView::new(vault_data).map_err(|_| ClusterCheckError::NotAVault)?;
    let mut stored = [0u8; 32];
    stored.copy_from_slice(view.cluster_id());
    if stored != expected {
        return Err(ClusterCheckError::Mismatch { expected, stored });
    }
    Ok(expected)
}

/// Build the signed message for an action. `cluster_id` must be derived
/// locally from the selected cluster (see [`signing_cluster_id`]).
pub fn signed_message(
    cluster_id: &[u8; 32],
    vault: &Pubkey,
    nonce: u64,
    valid_until_slot: u64,
    tag: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + 32 + 8 + 8 + 1 + payload.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(cluster_id);
    m.extend_from_slice(vault.as_ref());
    m.extend_from_slice(&nonce.to_le_bytes());
    m.extend_from_slice(&valid_until_slot.to_le_bytes());
    m.push(tag);
    m.extend_from_slice(payload);
    m
}

pub fn transfer_payload(destination: &Pubkey, lamports: u64) -> Vec<u8> {
    let mut p = destination.as_ref().to_vec();
    p.extend_from_slice(&lamports.to_le_bytes());
    p
}

/// The debited `source` token account is signed, so a relayer cannot point
/// the transfer at another token account the vault owns or is delegate of.
pub fn transfer_token_payload(
    token_program: &Pubkey,
    mint: &Pubkey,
    source: &Pubkey,
    dest: &Pubkey,
    amount: u64,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(136);
    p.extend_from_slice(token_program.as_ref());
    p.extend_from_slice(mint.as_ref());
    p.extend_from_slice(source.as_ref());
    p.extend_from_slice(dest.as_ref());
    p.extend_from_slice(&amount.to_le_bytes());
    p
}

pub fn rotate_payload(new_parameter_set: u8, new_pubkey: &[u8]) -> Vec<u8> {
    let mut p = vec![new_parameter_set];
    p.extend_from_slice(new_pubkey);
    p
}

pub fn set_policy_payload(policy: u8, hybrid: &Pubkey) -> Vec<u8> {
    let mut p = vec![policy];
    p.extend_from_slice(hybrid.as_ref());
    p
}

/// `sha256(parameter_set || mldsa_pubkey)`, the PDA seed.
pub fn seed_hash(parameter_set: u8, mldsa_pubkey: &[u8]) -> [u8; 32] {
    solana_program::hash::hashv(&[&[parameter_set], mldsa_pubkey]).to_bytes()
}

/// Vault PDA and bump for an (initial) ML-DSA public key.
pub fn vault_address(program_id: &Pubkey, parameter_set: u8, mldsa_pubkey: &[u8]) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[
            crate::state::SEED_PREFIX,
            &seed_hash(parameter_set, mldsa_pubkey),
        ],
        program_id,
    )
}

pub fn create(
    program_id: &Pubkey,
    payer: &Pubkey,
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> Instruction {
    let (vault, _) = vault_address(program_id, parameter_set, mldsa_pubkey);
    let mut data = vec![TAG_CREATE, parameter_set];
    data.extend_from_slice(mldsa_pubkey);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(crate::SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// Extra accounts shared by the authorized instructions.
#[derive(Default, Clone)]
pub struct Extra {
    /// Inline-mode signature; `None` selects precompile mode (the caller adds
    /// the precompile instruction to the transaction).
    pub signature: Option<Vec<u8>>,
    /// Hybrid Ed25519 signer(s) to append.
    pub hybrid_signers: Vec<Pubkey>,
    /// Last slot at which the action may execute (also part of the signed
    /// message). The default 0 is already expired: always set it.
    pub valid_until_slot: u64,
}

fn finish(
    program_id: &Pubkey,
    mut accounts: Vec<AccountMeta>,
    tag: u8,
    body: &[u8],
    extra: &Extra,
) -> Instruction {
    let mode = if extra.signature.is_some() {
        crate::verify::MODE_INLINE
    } else {
        crate::verify::MODE_PRECOMPILE
    };
    let mut data = vec![tag, mode];
    data.extend_from_slice(&extra.valid_until_slot.to_le_bytes());
    data.extend_from_slice(body);
    match &extra.signature {
        Some(sig) => data.extend_from_slice(sig),
        None => accounts.push(AccountMeta::new_readonly(
            solana_program::sysvar::instructions::ID,
            false,
        )),
    }
    for h in &extra.hybrid_signers {
        accounts.push(AccountMeta::new_readonly(*h, true));
    }
    Instruction {
        program_id: *program_id,
        accounts,
        data,
    }
}

pub fn transfer(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    destination: &Pubkey,
    lamports: u64,
    extra: &Extra,
) -> Instruction {
    finish(
        program_id,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new(*vault, false),
            AccountMeta::new(*destination, false),
        ],
        TAG_TRANSFER,
        &lamports.to_le_bytes(),
        extra,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn transfer_token(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    token_program: &Pubkey,
    mint: &Pubkey,
    source: &Pubkey,
    dest_ata: &Pubkey,
    amount: u64,
    extra: &Extra,
) -> Instruction {
    finish(
        program_id,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new(*vault, false),
            AccountMeta::new_readonly(*token_program, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*source, false),
            AccountMeta::new(*dest_ata, false),
        ],
        TAG_TRANSFER_TOKEN,
        &amount.to_le_bytes(),
        extra,
    )
}

pub fn rotate_key(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    new_parameter_set: u8,
    new_pubkey: &[u8],
    extra: &Extra,
) -> Instruction {
    finish(
        program_id,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new(*vault, false),
        ],
        TAG_ROTATE_KEY,
        &rotate_payload(new_parameter_set, new_pubkey),
        extra,
    )
}

pub fn set_policy(
    program_id: &Pubkey,
    fee_payer: &Pubkey,
    vault: &Pubkey,
    policy: u8,
    hybrid: &Pubkey,
    extra: &Extra,
) -> Instruction {
    finish(
        program_id,
        vec![
            AccountMeta::new(*fee_payer, true),
            AccountMeta::new(*vault, false),
        ],
        TAG_SET_POLICY,
        &set_policy_payload(policy, hybrid),
        extra,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_message_layout() {
        let vault = Pubkey::new_from_array([9; 32]);
        let dest = Pubkey::new_from_array([3; 32]);
        let cid = cluster_id("x1-testnet");
        let m = signed_message(
            &cid,
            &vault,
            5,
            777,
            TAG_TRANSFER,
            &transfer_payload(&dest, 42),
        );
        assert_eq!(&m[..17], b"x1-mldsa-vault-v3");
        assert_eq!(&m[17..49], &cid);
        assert_eq!(&m[49..81], &[9u8; 32]);
        assert_eq!(&m[81..89], &5u64.to_le_bytes());
        assert_eq!(&m[89..97], &777u64.to_le_bytes());
        assert_eq!(m[97], 0x01);
        assert_eq!(&m[98..130], &[3u8; 32]);
        assert_eq!(&m[130..138], &42u64.to_le_bytes());
        assert_eq!(m.len(), 138);
        // Cancel: empty payload.
        assert_eq!(
            signed_message(&cid, &vault, 5, 777, TAG_CANCEL, &[]).len(),
            98
        );
    }

    #[test]
    fn cluster_ids_differ_and_are_domain_separated() {
        let main = cluster_id("x1-mainnet");
        let test = cluster_id("x1-testnet");
        assert_ne!(main, test);
        assert_eq!(
            main,
            solana_program::hash::hashv(&[b"x1-mldsa-vault-cluster", b"x1-mainnet"]).to_bytes()
        );
        let v = Pubkey::new_from_array([1; 32]);
        let p = transfer_payload(&v, 1);
        assert_ne!(
            signed_message(&main, &v, 0, 9, TAG_TRANSFER, &p),
            signed_message(&test, &v, 0, 9, TAG_TRANSFER, &p)
        );
    }

    #[test]
    fn transfer_token_payload_binds_source() {
        let [tp, mint, s1, s2, d] = [1u8, 2, 3, 4, 5].map(|b| Pubkey::new_from_array([b; 32]));
        let p = transfer_token_payload(&tp, &mint, &s1, &d, 9);
        assert_eq!(p.len(), 136);
        assert_eq!(&p[64..96], s1.as_ref());
        assert_eq!(&p[96..128], d.as_ref());
        assert_eq!(&p[128..], &9u64.to_le_bytes());
        assert_ne!(p, transfer_token_payload(&tp, &mint, &s2, &d, 9));
    }

    #[test]
    fn vault_address_is_seeded_by_key_hash() {
        let pk = vec![1u8; 1312];
        let (a, _) = vault_address(&crate::ID, 44, &pk);
        let expected = Pubkey::find_program_address(
            &[
                b"mldsa-vault",
                &solana_program::hash::hashv(&[&[44u8], &pk]).to_bytes(),
            ],
            &crate::ID,
        )
        .0;
        assert_eq!(a, expected);
        let mut pk2 = pk.clone();
        pk2[0] = 2;
        assert_ne!(a, vault_address(&crate::ID, 44, &pk2).0);
    }

    #[test]
    fn instruction_layouts() {
        let p = crate::ID;
        let fp = Pubkey::new_unique();
        let v = Pubkey::new_unique();
        let d = Pubkey::new_unique();
        let ix = transfer(
            &p,
            &fp,
            &v,
            &d,
            7,
            &Extra {
                signature: Some(vec![0xAB; 2420]),
                valid_until_slot: 0x0102,
                ..Default::default()
            },
        );
        assert_eq!(ix.data.len(), 1 + 1 + 8 + 8 + 2420);
        assert_eq!(&ix.data[..2], &[TAG_TRANSFER, crate::verify::MODE_INLINE]);
        assert_eq!(&ix.data[2..10], &0x0102u64.to_le_bytes());
        assert_eq!(&ix.data[10..18], &7u64.to_le_bytes());
        assert_eq!(ix.accounts.len(), 3);
        let ix = cancel(
            &p,
            &fp,
            &v,
            &Extra {
                signature: Some(vec![1; 2420]),
                valid_until_slot: 3,
                ..Default::default()
            },
        );
        assert_eq!(ix.data.len(), 1 + 1 + 8 + 2420);
        assert_eq!(ix.data[0], TAG_CANCEL);
        assert_eq!(revert_rotate(&p, &v).data, vec![TAG_REVERT_ROTATE]);
        let ix = transfer(&p, &fp, &v, &d, 7, &Extra::default());
        assert_eq!(ix.data.len(), 18);
        assert_eq!(ix.data[1], crate::verify::MODE_PRECOMPILE);
        assert_eq!(
            ix.accounts[3].pubkey,
            solana_program::sysvar::instructions::ID
        );
    }
}
