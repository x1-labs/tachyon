//! X1 ML-DSA vault: a program-derived wallet controlled by an ML-DSA-44
//! (FIPS 204) key, without any change to the base account model.
//!
//! * The vault is a PDA of this program, seeds
//!   `[b"mldsa-vault", sha256(parameter_set || initial_mldsa_pubkey)]`. It holds
//!   XNT directly (lamports) and can own SPL token accounts.
//! * Every spending / admin action carries an ML-DSA signature over
//!   `b"x1-mldsa-vault-v1" || vault || nonce || tag || payload` (see
//!   [`instruction`]). The stored nonce increments on every authorized action,
//!   so a signature can never be replayed.
//! * The transaction fee payer is any throwaway Ed25519 key or relayer; it
//!   holds no vault funds and has no authority over the vault.
//! * `RotateKey` replaces the ML-DSA key; the address does not change.
//! * Optional hybrid policy: when set, the configured Ed25519 key must also
//!   sign the transaction.
//!
//! See [`state`] for the account layout and [`verify`] for how signatures
//! are checked (built-in verifier, `sol_mldsa_verify` syscall, or precompile
//! introspection).

pub mod error;
pub mod instruction;
pub mod mldsa44;
pub mod state;
pub mod verify;

use {
    error::VaultError,
    instruction::*,
    solana_program::{
        account_info::AccountInfo,
        entrypoint::ProgramResult,
        instruction::{AccountMeta, Instruction},
        msg,
        program::{invoke, invoke_signed},
        program_error::ProgramError,
        pubkey::Pubkey,
        rent::Rent,
        sysvar::Sysvar,
    },
    state::*,
    verify::{MODE_INLINE, MODE_PRECOMPILE},
};

solana_program::declare_id!("BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm");

/// Largest account a program may allocate through a CPI (and the largest
/// growth of an account within one instruction).
pub const MAX_PERMITTED_DATA_INCREASE: usize = 10 * 1024;
const MAX_INITIAL_ALLOCATION: usize = MAX_PERMITTED_DATA_INCREASE;

/// The system program id.
pub const SYSTEM_PROGRAM_ID: Pubkey = solana_program::pubkey!("11111111111111111111111111111111");

/// SPL Token and Token-2022 program ids (the only CPI targets allowed for
/// `TransferToken`).
pub const SPL_TOKEN_ID: Pubkey =
    solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const SPL_TOKEN_2022_ID: Pubkey =
    solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS5EPFLC1PHnBqCXEpPxuEb");

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(VaultError::InvalidInstruction)?;
    match tag {
        TAG_CREATE => process_create(program_id, accounts, rest),
        TAG_TRANSFER => process_transfer(program_id, accounts, rest),
        TAG_TRANSFER_TOKEN => process_transfer_token(program_id, accounts, rest),
        TAG_ROTATE_KEY => process_rotate(program_id, accounts, rest),
        TAG_SET_POLICY => process_set_policy(program_id, accounts, rest),
        TAG_PREPARE => process_prepare(program_id, accounts, rest),
        _ => Err(VaultError::InvalidInstruction.into()),
    }
}

fn account<'a, 'b>(
    accounts: &'a [AccountInfo<'b>],
    i: usize,
) -> Result<&'a AccountInfo<'b>, ProgramError> {
    accounts.get(i).ok_or(ProgramError::NotEnoughAccountKeys)
}

// ---- system program instructions (bincode, hand-encoded) ----

fn system_ix(accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: crate::SYSTEM_PROGRAM_ID,
        accounts,
        data,
    }
}

fn sys_create_account(
    from: &Pubkey,
    to: &Pubkey,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
) -> Instruction {
    let mut d = 0u32.to_le_bytes().to_vec();
    d.extend_from_slice(&lamports.to_le_bytes());
    d.extend_from_slice(&space.to_le_bytes());
    d.extend_from_slice(owner.as_ref());
    system_ix(
        vec![AccountMeta::new(*from, true), AccountMeta::new(*to, true)],
        d,
    )
}

fn sys_assign(account: &Pubkey, owner: &Pubkey) -> Instruction {
    let mut d = 1u32.to_le_bytes().to_vec();
    d.extend_from_slice(owner.as_ref());
    system_ix(vec![AccountMeta::new(*account, true)], d)
}

fn sys_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut d = 2u32.to_le_bytes().to_vec();
    d.extend_from_slice(&lamports.to_le_bytes());
    system_ix(
        vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        d,
    )
}

fn sys_allocate(account: &Pubkey, space: u64) -> Instruction {
    let mut d = 8u32.to_le_bytes().to_vec();
    d.extend_from_slice(&space.to_le_bytes());
    system_ix(vec![AccountMeta::new(*account, true)], d)
}

// ---- Create ----

fn process_create(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let payer = account(accounts, 0)?;
    let vault = account(accounts, 1)?;
    let system_program = account(accounts, 2)?;
    let (&parameter_set, pubkey) = data.split_first().ok_or(VaultError::InvalidInstruction)?;
    if pubkey.len() != public_key_size(parameter_set)? {
        return Err(VaultError::InvalidInstruction.into());
    }
    if !payer.is_signer || !payer.is_writable || !vault.is_writable {
        return Err(VaultError::InvalidAccount.into());
    }
    if *system_program.key != crate::SYSTEM_PROGRAM_ID {
        return Err(VaultError::InvalidAccount.into());
    }
    let seed = seed_hash(parameter_set, pubkey);
    let (expected, bump) = Pubkey::find_program_address(&[SEED_PREFIX, &seed], program_id);
    if expected != *vault.key {
        return Err(VaultError::InvalidVaultAddress.into());
    }
    if vault.owner == program_id {
        return Err(VaultError::AlreadyInitialized.into());
    }
    // Rent is funded for the full size now; the data starts at most 10 KiB
    // (the CPI allocation limit) and `Prepare` grows it in later
    // instructions.
    let full = account_size(parameter_set)?;
    let size = full.min(MAX_INITIAL_ALLOCATION);
    let rent = Rent::get()?.minimum_balance(full);
    let signer_seeds: &[&[u8]] = &[SEED_PREFIX, &seed, &[bump]];
    let infos = [payer.clone(), vault.clone(), system_program.clone()];
    if vault.lamports() == 0 {
        invoke_signed(
            &sys_create_account(payer.key, vault.key, rent, size as u64, program_id),
            &infos,
            &[signer_seeds],
        )?;
    } else {
        // Pre-funded address (someone sent XNT to the vault before Create).
        if vault.lamports() < rent {
            invoke(
                &sys_transfer(payer.key, vault.key, rent - vault.lamports()),
                &infos,
            )?;
        }
        invoke_signed(
            &sys_allocate(vault.key, size as u64),
            &infos,
            &[signer_seeds],
        )?;
        invoke_signed(&sys_assign(vault.key, program_id), &infos, &[signer_seeds])?;
    }
    let mut d = vault.try_borrow_mut_data()?;
    d[OFF_VERSION] = VERSION;
    d[OFF_PARAMETER_SET] = parameter_set;
    d[OFF_POLICY] = POLICY_MLDSA_ONLY;
    d[OFF_BUMP] = bump;
    write_u64(&mut d, OFF_NONCE, 0);
    write_u64(&mut d, OFF_ROTATION, 0);
    d[OFF_HYBRID..OFF_PUBKEY].fill(0);
    d[OFF_PUBKEY..OFF_PUBKEY + pubkey.len()].copy_from_slice(pubkey);
    let seed_off = OFF_PUBKEY + pubkey.len();
    d[seed_off..seed_off + 32].copy_from_slice(&seed);
    refresh_key_cache(&mut d, pubkey.len());
    msg!("mldsa-vault: created {}", vault.key);
    Ok(())
}

/// Recompute the key-derived part of the cache (tr, NTT(t1)) for the key
/// currently stored and invalidate the Â rows. The syscall build does not use
/// the cache.
fn refresh_key_cache(d: &mut [u8], pk_len: usize) {
    let flags = off_cache_flags(pk_len);
    d[flags..off_cache(pk_len)].fill(0);
    #[cfg(not(feature = "syscall"))]
    {
        let (head, cache) = d.split_at_mut(off_cache(pk_len));
        mldsa44::precompute_tr_t1(&head[OFF_PUBKEY..OFF_PUBKEY + pk_len], cache);
        head[flags] = 1;
    }
}

// ---- Prepare (permissionless) ----

/// Compute rows of the cached matrix Â for the stored key. `data = row_mask`
/// (bit r = row r). Anyone may call it; the result depends only on the key
/// already stored in the vault.
fn process_prepare(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 0)?;
    check_vault(program_id, vault)?;
    let &row_mask = data.first().ok_or(VaultError::InvalidInstruction)?;
    let (pk_len, full) = {
        let d = vault.try_borrow_data()?;
        let v = VaultView::new(&d)?;
        (v.pk_len, account_size(v.parameter_set())?)
    };
    // Grow toward the full size (at most 10 KiB per instruction); rent for the
    // full size was funded at Create.
    if vault.data_len() < full {
        vault.resize(full.min(vault.data_len() + MAX_PERMITTED_DATA_INCREASE))?;
    }
    #[allow(unused_mut)]
    let mut d = vault.try_borrow_mut_data()?;
    #[cfg(not(feature = "syscall"))]
    {
        let flags = off_cache_flags(pk_len);
        let (head, cache) = d.split_at_mut(off_cache(pk_len));
        for r in 0..mldsa44::ROWS {
            let bit = 1u8 << (r + 1);
            let row_end = mldsa44::CACHE_A + (r + 1) * mldsa44::ROW_BYTES;
            if row_mask & (1 << r) != 0 && head[flags] & bit == 0 && cache.len() >= row_end {
                mldsa44::precompute_a_row(&head[OFF_PUBKEY..OFF_PUBKEY + pk_len], r, cache);
                head[flags] |= bit;
            }
        }
        msg!("mldsa-vault: cache flags {:#04x}", head[flags]);
    }
    #[cfg(feature = "syscall")]
    let _ = (&mut d, pk_len, row_mask);
    Ok(())
}

// ---- authorization ----

fn has_signer(accounts: &[AccountInfo], key: &[u8]) -> bool {
    accounts
        .iter()
        .any(|a| a.is_signer && a.key.as_ref() == key)
}

/// Check the vault account and return a copy-free view guard.
fn check_vault<'a>(program_id: &Pubkey, vault: &AccountInfo<'a>) -> ProgramResult {
    if vault.owner != program_id || !vault.is_writable {
        return Err(VaultError::InvalidAccount.into());
    }
    Ok(())
}

/// Verify the ML-DSA authorization (and the hybrid signer if required) for
/// `tag || payload` at the vault's current nonce. Returns the nonce used.
fn authorize(
    vault: &AccountInfo,
    accounts: &[AccountInfo],
    mode: u8,
    tag: u8,
    payload: &[u8],
    signature: &[u8],
) -> Result<u64, ProgramError> {
    let data = vault.try_borrow_data()?;
    let view = VaultView::new(&data)?;
    let nonce = view.nonce();
    let message = signed_message(vault.key, nonce, tag, payload);
    match mode {
        MODE_INLINE => {
            if signature.len() != signature_size(view.parameter_set())? {
                return Err(VaultError::InvalidInstruction.into());
            }
            verify::verify_inline(&view, &message, signature)?;
        }
        MODE_PRECOMPILE => {
            if !signature.is_empty() {
                return Err(VaultError::InvalidInstruction.into());
            }
            let sysvar = accounts
                .iter()
                .find(|a| *a.key == solana_program::sysvar::instructions::ID)
                .ok_or(VaultError::PrecompileEntryMissing)?;
            verify::verify_precompile(sysvar, view.parameter_set(), view.mldsa_pubkey(), &message)?;
        }
        _ => return Err(VaultError::InvalidInstruction.into()),
    }
    if view.policy() == POLICY_HYBRID && !has_signer(accounts, view.hybrid_ed25519()) {
        return Err(VaultError::HybridSignerMissing.into());
    }
    Ok(nonce)
}

fn bump_nonce(vault: &AccountInfo, used: u64) -> ProgramResult {
    let mut d = vault.try_borrow_mut_data()?;
    let next = used.checked_add(1).ok_or(VaultError::NonceOverflow)?;
    write_u64(&mut d, OFF_NONCE, next);
    Ok(())
}

fn split_mode(data: &[u8]) -> Result<(u8, &[u8]), ProgramError> {
    let (&mode, rest) = data.split_first().ok_or(VaultError::InvalidInstruction)?;
    Ok((mode, rest))
}

fn take(data: &[u8], n: usize) -> Result<(&[u8], &[u8]), ProgramError> {
    if data.len() < n {
        return Err(VaultError::InvalidInstruction.into());
    }
    Ok(data.split_at(n))
}

fn read_amount(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    u64::from_le_bytes(a)
}

// ---- Transfer ----

fn process_transfer(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 1)?;
    let destination = account(accounts, 2)?;
    check_vault(program_id, vault)?;
    if !destination.is_writable || destination.key == vault.key {
        return Err(VaultError::InvalidAccount.into());
    }
    let (mode, rest) = split_mode(data)?;
    let (amount, signature) = take(rest, 8)?;
    let lamports = read_amount(amount);
    let payload = transfer_payload(destination.key, lamports);
    let nonce = authorize(vault, accounts, mode, TAG_TRANSFER, &payload, signature)?;

    let full = {
        let d = vault.try_borrow_data()?;
        account_size(VaultView::new(&d)?.parameter_set())?
    };
    let min = Rent::get()?.minimum_balance(full.max(vault.data_len()));
    let available = vault.lamports().saturating_sub(min);
    if lamports > available {
        return Err(VaultError::InsufficientFunds.into());
    }
    **vault.try_borrow_mut_lamports()? -= lamports;
    **destination.try_borrow_mut_lamports()? = destination
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    bump_nonce(vault, nonce)?;
    msg!(
        "mldsa-vault: transfer {} lamports, nonce {}",
        lamports,
        nonce
    );
    Ok(())
}

// ---- TransferToken ----

fn process_transfer_token(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let fee_payer = account(accounts, 0)?;
    let vault = account(accounts, 1)?;
    let token_program = account(accounts, 2)?;
    let mint = account(accounts, 3)?;
    let source = account(accounts, 4)?;
    let dest = account(accounts, 5)?;
    let _ = fee_payer;
    check_vault(program_id, vault)?;
    if *token_program.key != SPL_TOKEN_ID && *token_program.key != SPL_TOKEN_2022_ID {
        return Err(VaultError::InvalidAccount.into());
    }
    if mint.owner != token_program.key {
        return Err(VaultError::InvalidAccount.into());
    }
    let (mode, rest) = split_mode(data)?;
    let (amount, signature) = take(rest, 8)?;
    let amount = read_amount(amount);
    let payload = transfer_token_payload(token_program.key, mint.key, dest.key, amount);
    let nonce = authorize(
        vault,
        accounts,
        mode,
        TAG_TRANSFER_TOKEN,
        &payload,
        signature,
    )?;
    bump_nonce(vault, nonce)?;

    let decimals = *mint
        .try_borrow_data()?
        .get(44)
        .ok_or(VaultError::InvalidAccount)?;
    let (seed, bump) = {
        let d = vault.try_borrow_data()?;
        let v = VaultView::new(&d)?;
        let mut s = [0u8; 32];
        s.copy_from_slice(v.seed_hash());
        (s, v.bump())
    };
    // TransferChecked = 12.
    let mut ix_data = vec![12u8];
    ix_data.extend_from_slice(&amount.to_le_bytes());
    ix_data.push(decimals);
    let ix = Instruction {
        program_id: *token_program.key,
        accounts: vec![
            AccountMeta::new(*source.key, false),
            AccountMeta::new_readonly(*mint.key, false),
            AccountMeta::new(*dest.key, false),
            AccountMeta::new_readonly(*vault.key, true),
        ],
        data: ix_data,
    };
    invoke_signed(
        &ix,
        &[
            source.clone(),
            mint.clone(),
            dest.clone(),
            vault.clone(),
            token_program.clone(),
        ],
        &[&[SEED_PREFIX, &seed, &[bump]]],
    )?;
    msg!("mldsa-vault: token transfer {}, nonce {}", amount, nonce);
    Ok(())
}

// ---- RotateKey ----

fn process_rotate(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 1)?;
    check_vault(program_id, vault)?;
    let (mode, rest) = split_mode(data)?;
    let (&new_set, after) = rest.split_first().ok_or(VaultError::InvalidInstruction)?;
    let current_set = {
        let d = vault.try_borrow_data()?;
        VaultView::new(&d)?.parameter_set()
    };
    // The account size is fixed by the parameter set; only same-size
    // rotation is supported (ML-DSA-44 -> ML-DSA-44).
    if new_set != current_set {
        return Err(VaultError::UnsupportedParameterSet.into());
    }
    let (new_pk, signature) = take(after, public_key_size(new_set)?)?;
    let payload = rotate_payload(new_set, new_pk);
    let nonce = authorize(vault, accounts, mode, TAG_ROTATE_KEY, &payload, signature)?;
    {
        let mut d = vault.try_borrow_mut_data()?;
        let rotation = read_u64(&d, OFF_ROTATION)
            .checked_add(1)
            .ok_or(VaultError::NonceOverflow)?;
        write_u64(&mut d, OFF_ROTATION, rotation);
        d[OFF_PUBKEY..OFF_PUBKEY + new_pk.len()].copy_from_slice(new_pk);
        refresh_key_cache(&mut d, new_pk.len());
    }
    bump_nonce(vault, nonce)?;
    msg!("mldsa-vault: key rotated, nonce {}", nonce);
    Ok(())
}

// ---- SetPolicy ----

fn process_set_policy(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 1)?;
    check_vault(program_id, vault)?;
    let (mode, rest) = split_mode(data)?;
    let (body, signature) = take(rest, 33)?;
    let policy = body[0];
    let hybrid = &body[1..33];
    match policy {
        POLICY_MLDSA_ONLY if hybrid.iter().all(|b| *b == 0) => {}
        POLICY_HYBRID if hybrid.iter().any(|b| *b != 0) => {
            // The new Ed25519 key must co-sign, so a typo cannot lock the vault.
            if !has_signer(accounts, hybrid) {
                return Err(VaultError::HybridSignerMissing.into());
            }
        }
        _ => return Err(VaultError::InvalidPolicy.into()),
    }
    let nonce = authorize(vault, accounts, mode, TAG_SET_POLICY, body, signature)?;
    {
        let mut d = vault.try_borrow_mut_data()?;
        d[OFF_POLICY] = policy;
        d[OFF_HYBRID..OFF_HYBRID + 32].copy_from_slice(hybrid);
    }
    bump_nonce(vault, nonce)?;
    msg!("mldsa-vault: policy {}, nonce {}", policy, nonce);
    Ok(())
}
