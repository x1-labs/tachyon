//! X1 ML-DSA vault: a program-derived wallet controlled by an ML-DSA-44 (or,
//! in the `syscall` build, ML-DSA-87) FIPS 204 key, without any change to the
//! base account model.
//!
//! * The vault is a PDA of this program, seeds
//!   `[b"mldsa-vault", sha256(parameter_set || initial_mldsa_pubkey)]`. It holds
//!   XNT directly (lamports) and can own SPL token accounts.
//! * Every spending / admin action carries an ML-DSA signature over
//!   `b"x1-mldsa-vault-v3" || cluster_id || vault || nonce || valid_until_slot || tag || payload`
//!   (see [`instruction`]). The stored nonce increments on every authorized
//!   action, so a signature can never be replayed; `cluster_id` (fixed at
//!   build time, see [`CLUSTER_NAME`]) stops replay on another cluster;
//!   `valid_until_slot` (at most [`instruction::MAX_VALIDITY_SLOTS`] ahead)
//!   bounds how long an unused signature stays usable. `Cancel` voids one
//!   earlier.
//! * The transaction fee payer is any throwaway Ed25519 key or relayer; it
//!   holds no vault funds and has no authority over the vault.
//! * `RotateKey` is two-step: it switches to the new key, which must then
//!   confirm by signing any action; until then (after a confirmation window)
//!   anyone may `RevertRotate` to the previous key. The address does not
//!   change.
//! * Optional hybrid policy: when set, the configured Ed25519 key must also
//!   sign the transaction, and the vault instruction must be a top-level
//!   instruction (not a CPI, which would inherit the caller's signers).
//!
//! See [`state`] for the account layout and [`verify`] for how signatures
//! are checked (built-in verifier, `sol_mldsa_verify` syscall, or precompile
//! introspection).

pub mod error;
pub mod instruction;
pub mod mldsa44;
pub mod state;
pub mod verify;

#[cfg(test)]
mod processor_tests;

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
    },
    state::*,
    verify::{MODE_INLINE, MODE_PRECOMPILE},
};

solana_program::declare_id!("BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm");

/// Cluster this build is for (e.g. `x1-mainnet`, `x1-testnet`,
/// `x1-localnet`). `Create` stores [`instruction::cluster_id`]`(CLUSTER_NAME)`
/// in the vault and every signed message includes it, so a signature made on
/// one cluster cannot be replayed on another one where the same program id
/// and vault address exist. The genesis hash is not readable on chain, so the
/// cluster is fixed when the program is built: SBF builds must set
/// `X1_MLDSA_VAULT_CLUSTER` (the build fails otherwise); each cluster must
/// use a distinct name. Host builds (tests, clients) default to `x1-localnet`.
#[cfg(target_os = "solana")]
pub const CLUSTER_NAME: &str = env!(
    "X1_MLDSA_VAULT_CLUSTER",
    "set X1_MLDSA_VAULT_CLUSTER (e.g. x1-mainnet, x1-testnet, x1-localnet) when building the vault"
);
#[cfg(not(target_os = "solana"))]
pub const CLUSTER_NAME: &str = match option_env!("X1_MLDSA_VAULT_CLUSTER") {
    Some(name) => name,
    None => "x1-localnet",
};

/// A usable cluster name: non-empty, no leading/trailing whitespace (an
/// unset shell variable expanded into `X1_MLDSA_VAULT_CLUSTER=""` must not
/// silently give every such build the same cluster id).
pub const fn is_valid_cluster_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty() && !b[0].is_ascii_whitespace() && !b[b.len() - 1].is_ascii_whitespace()
}

const _: () = assert!(
    is_valid_cluster_name(CLUSTER_NAME),
    "X1_MLDSA_VAULT_CLUSTER must be non-empty without leading/trailing whitespace"
);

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
        TAG_CANCEL => process_cancel(program_id, accounts, rest),
        TAG_REVERT_ROTATE => process_revert_rotate(program_id, accounts, rest),
        _ => Err(VaultError::InvalidInstruction.into()),
    }
}

fn account<'a, 'b>(
    accounts: &'a [AccountInfo<'b>],
    i: usize,
) -> Result<&'a AccountInfo<'b>, ProgramError> {
    accounts.get(i).ok_or(ProgramError::NotEnoughAccountKeys)
}

fn current_slot() -> Result<u64, ProgramError> {
    #[cfg(not(test))]
    {
        use solana_program::sysvar::Sysvar;
        Ok(solana_program::clock::Clock::get()?.slot)
    }
    // Host unit tests: the slot is set by the test.
    #[cfg(test)]
    Ok(processor_tests::current_slot())
}

fn rent() -> Result<Rent, ProgramError> {
    #[cfg(not(test))]
    {
        use solana_program::sysvar::Sysvar;
        Rent::get()
    }
    // Host unit tests: no runtime to read the sysvar from.
    #[cfg(test)]
    Ok(Rent::default())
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
    let rent = rent()?.minimum_balance(full);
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
    let cluster_off = off_cluster_id(pubkey.len());
    d[cluster_off..cluster_off + 32].copy_from_slice(&cluster_id(CLUSTER_NAME));
    // No rotation pending.
    d[off_previous_pubkey(pubkey.len())..off_cache(pubkey.len())].fill(0);
    refresh_key_cache(&mut d, pubkey.len())?;
    msg!("mldsa-vault: created {}", vault.key);
    Ok(())
}

/// Recompute the key-derived part of the cache (tr, NTT(t1)) for the key
/// currently stored and invalidate the Â rows. The syscall build does not use
/// the cache.
fn refresh_key_cache(d: &mut [u8], pk_len: usize) -> ProgramResult {
    let flags = off_cache_flags(pk_len);
    d[flags] = 0;
    #[cfg(not(feature = "syscall"))]
    {
        let (head, cache) = d.split_at_mut(off_cache(pk_len));
        mldsa44::precompute_tr_t1(&head[OFF_PUBKEY..OFF_PUBKEY + pk_len], cache)
            .map_err(|_| VaultError::InvalidAccount)?;
        head[flags] = 1;
    }
    Ok(())
}

// ---- Prepare (permissionless) ----

/// Compute rows of the cached matrix Â for the stored key. `data = row_mask`
/// (bit r = row r). Anyone may call it; the result depends only on the key
/// already stored in the vault. If `tr`/`NTT(t1)` are missing (a vault
/// created or rotated while the program ran the `syscall` build, which keeps
/// no cache), they are computed first, so switching back to the built-in
/// verifier only needs the usual `Prepare` calls.
fn process_prepare(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 0)?;
    check_vault(program_id, vault)?;
    let &[row_mask] = data else {
        return Err(VaultError::InvalidInstruction.into());
    };
    if row_mask & !PREPARE_ALL_ROWS != 0 {
        return Err(VaultError::InvalidInstruction.into());
    }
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
        if head[flags] & 1 == 0 {
            // Any row bits are stale without bit 0 (refresh_key_cache always
            // clears them together); start over for the stored key.
            mldsa44::precompute_tr_t1(&head[OFF_PUBKEY..OFF_PUBKEY + pk_len], cache)
                .map_err(|_| VaultError::InvalidAccount)?;
            head[flags] = 1;
        }
        for r in 0..mldsa44::ROWS {
            let bit = 1u8 << (r + 1);
            if row_mask & (1 << r) == 0 || head[flags] & bit != 0 {
                continue;
            }
            // A requested row that does not fit yet is an error, not a silent
            // skip (send 0x03 before 0x0c).
            mldsa44::precompute_a_row(&head[OFF_PUBKEY..OFF_PUBKEY + pk_len], r, cache)
                .map_err(|_| VaultError::RowNotReachable)?;
            head[flags] |= bit;
        }
        msg!("mldsa-vault: cache flags {:#04x}", head[flags]);
    }
    #[cfg(feature = "syscall")]
    let _ = (&mut d, pk_len, row_mask);
    Ok(())
}

// ---- authorization ----

/// Is `key` an Ed25519 signer of this top-level instruction? Signer flags are
/// forwarded into CPIs, so a program the hybrid key signed for could
/// otherwise invoke the vault with that key's signature (confused deputy);
/// a hybrid co-signature is therefore only accepted at the transaction level.
fn require_top_level_signer(accounts: &[AccountInfo], key: &[u8]) -> ProgramResult {
    if solana_program::instruction::get_stack_height()
        != solana_program::instruction::TRANSACTION_LEVEL_STACK_HEIGHT
    {
        return Err(VaultError::NotTopLevel.into());
    }
    if !accounts
        .iter()
        .any(|a| a.is_signer && a.key.as_ref() == key)
    {
        return Err(VaultError::HybridSignerMissing.into());
    }
    Ok(())
}

/// Check the vault account and return a copy-free view guard.
fn check_vault<'a>(program_id: &Pubkey, vault: &AccountInfo<'a>) -> ProgramResult {
    if vault.owner != program_id || !vault.is_writable {
        return Err(VaultError::InvalidAccount.into());
    }
    Ok(())
}

/// Verify the ML-DSA authorization (and the hybrid signer if required) for
/// `tag || payload` at the vault's current nonce, signed to be valid until
/// `valid_until_slot`. Returns the nonce used. A successful verification
/// also confirms a pending rotation (the new key has proved possession).
fn authorize(
    vault: &AccountInfo,
    accounts: &[AccountInfo],
    header: &Header,
    tag: u8,
    payload: &[u8],
    signature: &[u8],
) -> Result<u64, ProgramError> {
    let Header {
        mode,
        valid_until_slot,
    } = *header;
    // Cheap checks first (before ~0.7M CU of verification).
    let slot = current_slot()?;
    if slot > valid_until_slot {
        return Err(VaultError::Expired.into());
    }
    if valid_until_slot - slot > MAX_VALIDITY_SLOTS {
        return Err(VaultError::ValidityTooLong.into());
    }
    let (nonce, pending) = {
        let data = vault.try_borrow_data()?;
        let view = VaultView::new(&data)?;
        if view.policy() == POLICY_HYBRID {
            require_top_level_signer(accounts, view.hybrid_ed25519())?;
        }
        let nonce = view.nonce();
        let mut cluster = [0u8; 32];
        cluster.copy_from_slice(view.cluster_id());
        let message = signed_message(&cluster, vault.key, nonce, valid_until_slot, tag, payload);
        verify_with(&view, accounts, mode, &message, signature)?;
        (nonce, view.rotation_pending())
    };
    if pending {
        let mut d = vault.try_borrow_mut_data()?;
        let pk_len = public_key_size(d[OFF_PARAMETER_SET])?;
        d[off_previous_pubkey(pk_len)..off_rotated_slot(pk_len) + 8].fill(0);
        d[off_rotation_pending(pk_len)] = 0;
        msg!("mldsa-vault: rotation confirmed by the new key");
    }
    Ok(nonce)
}

fn verify_with(
    view: &VaultView,
    accounts: &[AccountInfo],
    mode: u8,
    message: &[u8],
    signature: &[u8],
) -> ProgramResult {
    match mode {
        MODE_INLINE => {
            if signature.len() != signature_size(view.parameter_set())? {
                return Err(VaultError::InvalidInstruction.into());
            }
            verify::verify_inline(view, message, signature)?;
        }
        MODE_PRECOMPILE => {
            if !signature.is_empty() {
                return Err(VaultError::InvalidInstruction.into());
            }
            let sysvar = accounts
                .iter()
                .find(|a| *a.key == solana_program::sysvar::instructions::ID)
                .ok_or(VaultError::PrecompileEntryMissing)?;
            verify::verify_precompile(sysvar, view.parameter_set(), view.mldsa_pubkey(), message)?;
        }
        _ => return Err(VaultError::InvalidInstruction.into()),
    }
    Ok(())
}

fn bump_nonce(vault: &AccountInfo, used: u64) -> ProgramResult {
    let mut d = vault.try_borrow_mut_data()?;
    let next = used.checked_add(1).ok_or(VaultError::NonceOverflow)?;
    write_u64(&mut d, OFF_NONCE, next);
    Ok(())
}

/// `mode | valid_until_slot` at the start of every signed instruction.
#[derive(Clone, Copy)]
struct Header {
    mode: u8,
    valid_until_slot: u64,
}

fn split_header(data: &[u8]) -> Result<(Header, &[u8]), ProgramError> {
    let (&mode, rest) = data.split_first().ok_or(VaultError::InvalidInstruction)?;
    let (slot, rest) = take(rest, 8)?;
    Ok((
        Header {
            mode,
            valid_until_slot: read_amount(slot),
        },
        rest,
    ))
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
    let (header, rest) = split_header(data)?;
    let (amount, signature) = take(rest, 8)?;
    let lamports = read_amount(amount);
    let payload = transfer_payload(destination.key, lamports);
    let nonce = authorize(vault, accounts, &header, TAG_TRANSFER, &payload, signature)?;

    let full = {
        let d = vault.try_borrow_data()?;
        account_size(VaultView::new(&d)?.parameter_set())?
    };
    let min = rent()?.minimum_balance(full.max(vault.data_len()));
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
    // A self-transfer is a no-op for SPL Token that would only burn the nonce.
    // Writability is checked here, before the ~0.7M CU verification, instead
    // of failing later inside the token program.
    if source.key == dest.key || !source.is_writable || !dest.is_writable {
        return Err(VaultError::InvalidAccount.into());
    }
    let (header, rest) = split_header(data)?;
    let (amount, signature) = take(rest, 8)?;
    let amount = read_amount(amount);
    let payload = transfer_token_payload(token_program.key, mint.key, source.key, dest.key, amount);
    let nonce = authorize(
        vault,
        accounts,
        &header,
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
    let (header, rest) = split_header(data)?;
    let (&new_set, after) = rest.split_first().ok_or(VaultError::InvalidInstruction)?;
    let current_set = {
        let d = vault.try_borrow_data()?;
        VaultView::new(&d)?.parameter_set()
    };
    // The account size is fixed by the parameter set; rotation keeps it
    // (ML-DSA-44 -> ML-DSA-44, ML-DSA-87 -> ML-DSA-87).
    if new_set != current_set {
        return Err(VaultError::UnsupportedParameterSet.into());
    }
    let (new_pk, signature) = take(after, public_key_size(new_set)?)?;
    let payload = rotate_payload(new_set, new_pk);
    let nonce = authorize(
        vault,
        accounts,
        &header,
        TAG_ROTATE_KEY,
        &payload,
        signature,
    )?;
    {
        let mut d = vault.try_borrow_mut_data()?;
        let rotation = read_u64(&d, OFF_ROTATION)
            .checked_add(1)
            .ok_or(VaultError::NonceOverflow)?;
        write_u64(&mut d, OFF_ROTATION, rotation);
        // Two-step rotation: keep the current key until the new one proves
        // possession by signing an action (see `authorize`).
        let pk_len = new_pk.len();
        let prev = off_previous_pubkey(pk_len);
        d.copy_within(OFF_PUBKEY..OFF_PUBKEY + pk_len, prev);
        write_u64(&mut d, off_rotated_slot(pk_len), current_slot()?);
        d[off_rotation_pending(pk_len)] = 1;
        d[OFF_PUBKEY..OFF_PUBKEY + pk_len].copy_from_slice(new_pk);
        refresh_key_cache(&mut d, pk_len)?;
    }
    bump_nonce(vault, nonce)?;
    msg!(
        "mldsa-vault: key rotated (pending confirmation by the new key), nonce {}",
        nonce
    );
    Ok(())
}

// ---- Cancel ----

/// Signed no-op that consumes the nonce: voids any other signature made for
/// this nonce (e.g. a failed or never-landed action). Signed by the new key
/// of a pending rotation, it confirms the rotation.
fn process_cancel(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 1)?;
    check_vault(program_id, vault)?;
    let (header, signature) = split_header(data)?;
    let nonce = authorize(vault, accounts, &header, TAG_CANCEL, &[], signature)?;
    bump_nonce(vault, nonce)?;
    msg!("mldsa-vault: nonce {} cancelled", nonce);
    Ok(())
}

// ---- RevertRotate (permissionless) ----

/// Restore the previous key when a rotation was not confirmed by the new key
/// within [`ROTATION_CONFIRM_SLOTS`] (a corrupted or lost new key would
/// otherwise lock the vault). The nonce is not changed.
fn process_revert_rotate(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let vault = account(accounts, 0)?;
    check_vault(program_id, vault)?;
    if !data.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (pk_len, pending, rotated_slot) = {
        let d = vault.try_borrow_data()?;
        let v = VaultView::new(&d)?;
        (v.pk_len, v.rotation_pending(), v.rotated_slot())
    };
    if !pending {
        return Err(VaultError::NoPendingRotation.into());
    }
    if current_slot()? <= rotated_slot.saturating_add(ROTATION_CONFIRM_SLOTS) {
        return Err(VaultError::RevertTooEarly.into());
    }
    let mut d = vault.try_borrow_mut_data()?;
    let prev = off_previous_pubkey(pk_len);
    d.copy_within(prev..prev + pk_len, OFF_PUBKEY);
    d[prev..off_rotated_slot(pk_len) + 8].fill(0);
    d[off_rotation_pending(pk_len)] = 0;
    refresh_key_cache(&mut d, pk_len)?;
    msg!("mldsa-vault: unconfirmed rotation reverted to the previous key");
    Ok(())
}

// ---- SetPolicy ----

fn process_set_policy(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let vault = account(accounts, 1)?;
    check_vault(program_id, vault)?;
    let (header, rest) = split_header(data)?;
    let (body, signature) = take(rest, 33)?;
    let policy = body[0];
    let hybrid = &body[1..33];
    match policy {
        POLICY_MLDSA_ONLY if hybrid.iter().all(|b| *b == 0) => {}
        POLICY_HYBRID if hybrid.iter().any(|b| *b != 0) => {
            // The new Ed25519 key must co-sign, so a typo cannot lock the vault.
            require_top_level_signer(accounts, hybrid)?;
        }
        _ => return Err(VaultError::InvalidPolicy.into()),
    }
    let nonce = authorize(vault, accounts, &header, TAG_SET_POLICY, body, signature)?;
    {
        let mut d = vault.try_borrow_mut_data()?;
        d[OFF_POLICY] = policy;
        d[OFF_HYBRID..OFF_HYBRID + 32].copy_from_slice(hybrid);
    }
    bump_nonce(vault, nonce)?;
    msg!("mldsa-vault: policy {}, nonce {}", policy, nonce);
    Ok(())
}
