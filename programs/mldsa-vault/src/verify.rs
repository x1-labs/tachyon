//! ML-DSA signature checks.
//!
//! Two ways to authorize an action, selected per instruction by the `mode`
//! byte (see [`crate::instruction`]):
//!
//! * [`MODE_INLINE`] — the signature travels in the vault instruction and is
//!   verified against the public key **stored in the vault account**, so the
//!   1312-byte key is never part of the transaction. The default build uses a
//!   built-in pure-Rust ML-DSA-44 verifier ([`crate::mldsa44`]); the `syscall`
//!   cargo feature swaps it for the `sol_mldsa_verify` syscall
//!   (`enable_mldsa_verify_syscall`). That swap is the only difference for
//!   ML-DSA-44: same instruction format, same accounts, same signed message.
//!   The `syscall` build also accepts ML-DSA-87 vaults (parameter set 87),
//!   which the syscall verifies only while `enable_mldsa_87` is active.
//! * [`MODE_PRECOMPILE`] — the transaction carries an instruction to the ML-DSA
//!   precompile (`MLDSASigVerify1111…`); the vault reads it from the
//!   instructions sysvar and checks that one of its entries uses the vault's
//!   stored key, the expected message and an empty context. The runtime has
//!   already verified the signature. This needs the public key inline, which
//!   does not fit in a 4096-byte v1 transaction next to a vault instruction;
//!   with 8 KB v1 transactions (`enable_tx_v1_8k`) it fits for ML-DSA-44 and
//!   ML-DSA-87 (see the README).

use {
    crate::error::VaultError,
    solana_program::{account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey},
};

/// Signature inline in the vault instruction, key from the vault account.
pub const MODE_INLINE: u8 = 0;
/// Signature verified by the ML-DSA precompile; checked by introspection.
pub const MODE_PRECOMPILE: u8 = 1;

/// The ML-DSA precompile program id.
pub const MLDSA_PRECOMPILE_ID: Pubkey =
    solana_program::pubkey!("MLDSASigVerify11111111111111111111111111111");

/// Verify `signature` over `message` (empty context) with the vault's key,
/// using the vault's on-chain key cache.
#[cfg(not(feature = "syscall"))]
pub fn verify_inline(
    vault: &crate::state::VaultView,
    message: &[u8],
    signature: &[u8],
) -> Result<(), ProgramError> {
    if vault.parameter_set() != crate::state::PARAMETER_SET_ML_DSA_44 {
        return Err(VaultError::UnsupportedParameterSet.into());
    }
    if vault.cache_flags() != crate::state::CACHE_READY {
        return Err(VaultError::CacheNotReady.into());
    }
    crate::mldsa44::verify_cached(vault.cache(), message, signature, &[])
        .map_err(|_| VaultError::SignatureInvalid.into())
}

/// Arguments of `sol_mldsa_verify` (mirrors `x1_mldsa_program::syscall::
/// SolMlDsaVerifyParams`; SBF syscalls take at most five arguments).
#[cfg(feature = "syscall")]
#[repr(C)]
pub struct SolMlDsaVerifyParams {
    pub signature_addr: u64,
    pub signature_len: u64,
    pub pubkey_addr: u64,
    pub pubkey_len: u64,
    pub message_addr: u64,
    pub message_len: u64,
    pub context_addr: u64,
    pub context_len: u64,
    pub parameter_set: u64,
}

// `define_syscall!` emits a static (murmur3-hashed) syscall on SBPF v3 and a
// dynamically relocated `extern "C"` symbol on older SBPF versions.
#[cfg(all(feature = "syscall", target_os = "solana"))]
mod sys {
    use super::SolMlDsaVerifyParams;
    solana_define_syscall::define_syscall!(fn sol_mldsa_verify(params: *const SolMlDsaVerifyParams) -> u64);
}

#[cfg(feature = "syscall")]
pub fn verify_inline(
    vault: &crate::state::VaultView,
    message: &[u8],
    signature: &[u8],
) -> Result<(), ProgramError> {
    let parameter_set = vault.parameter_set();
    let public_key = vault.mldsa_pubkey();
    let params = SolMlDsaVerifyParams {
        signature_addr: signature.as_ptr() as u64,
        signature_len: signature.len() as u64,
        pubkey_addr: public_key.as_ptr() as u64,
        pubkey_len: public_key.len() as u64,
        message_addr: message.as_ptr() as u64,
        message_len: message.len() as u64,
        context_addr: 0,
        context_len: 0,
        parameter_set: parameter_set as u64,
    };
    #[cfg(target_os = "solana")]
    let rc = unsafe { sys::sol_mldsa_verify(&params) };
    // Host stand-in for the syscall (tests and host builds): ML-DSA-44 with
    // the built-in verifier; ML-DSA-87 with the `ml-dsa` crate in tests
    // (dev-dependency), and "invalid parameter set" (1) otherwise.
    #[cfg(not(target_os = "solana"))]
    let rc = {
        let _ = &params;
        match parameter_set {
            crate::state::PARAMETER_SET_ML_DSA_44 => {
                if crate::mldsa44::verify(public_key, message, signature, &[]).is_ok() {
                    0
                } else {
                    5
                }
            }
            #[cfg(test)]
            crate::state::PARAMETER_SET_ML_DSA_87 => {
                if host_verify_87(public_key, message, signature) {
                    0
                } else {
                    5
                }
            }
            _ => 1,
        }
    };
    match rc {
        0 => Ok(()),
        5 => Err(VaultError::SignatureInvalid.into()),
        _ => Err(VaultError::SyscallFailed.into()),
    }
}

/// ML-DSA-87 verification for host tests of the `syscall` build (the
/// `sol_mldsa_verify` stand-in).
#[cfg(all(feature = "syscall", test, not(target_os = "solana")))]
fn host_verify_87(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let Ok(public_key) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public_key).verify_with_context(message, &[], &signature)
}

/// Precompile mode: find an ML-DSA precompile instruction in this transaction
/// with an entry over (`parameter_set`, `public_key`, `message`, empty
/// context).
pub fn verify_precompile(
    instructions_sysvar: &AccountInfo,
    parameter_set: u8,
    public_key: &[u8],
    message: &[u8],
) -> Result<(), ProgramError> {
    use solana_program::sysvar::instructions as ix_sysvar;
    if *instructions_sysvar.key != ix_sysvar::ID {
        return Err(VaultError::InvalidAccount.into());
    }
    let mut index: usize = 0;
    while let Ok(ix) =
        solana_instructions_sysvar::load_instruction_at_checked(index, instructions_sysvar)
    {
        if ix.program_id == MLDSA_PRECOMPILE_ID {
            // Only called for data in *other* instructions; references to the
            // precompile instruction itself are compared in place (the SBF
            // heap is a 32 KiB bump allocator that never frees).
            let load = |ix_index: u16| -> Option<Vec<u8>> {
                solana_instructions_sysvar::load_instruction_at_checked(
                    ix_index as usize,
                    instructions_sysvar,
                )
                .ok()
                .map(|i| i.data)
            };
            if precompile_entry_matches(&ix.data, &load, parameter_set, public_key, message) {
                return Ok(());
            }
        }
        index += 1;
    }
    Err(VaultError::PrecompileEntryMissing.into())
}

/// True if any entry of the ML-DSA precompile instruction `data` references
/// `public_key`, `message` and an empty context under `parameter_set`.
/// `u16::MAX` references `data` itself and is compared without copying;
/// `load(i)` returns the data of another instruction `i`.
pub fn precompile_entry_matches(
    data: &[u8],
    load: &dyn Fn(u16) -> Option<Vec<u8>>,
    parameter_set: u8,
    public_key: &[u8],
    message: &[u8],
) -> bool {
    const START: usize = 2;
    const ENTRY: usize = 22;
    if data.len() < START {
        return false;
    }
    let n = data[0] as usize;
    for e in 0..n {
        let off = START + e * ENTRY;
        let Some(entry) = data.get(off..off + ENTRY) else {
            return false;
        };
        let f = |i: usize| u16::from_le_bytes([entry[2 + 2 * i], entry[3 + 2 * i]]);
        let (pk_off, pk_ix) = (f(2), f(3));
        let (msg_off, msg_len, msg_ix) = (f(4), f(5), f(6));
        let ctx_len = f(8);
        if entry[0] != parameter_set || ctx_len != 0 || msg_len as usize != message.len() {
            continue;
        }
        let slice_eq = |ix_index: u16, offset: u16, expected: &[u8]| -> bool {
            let range = offset as usize..offset as usize + expected.len();
            if ix_index == u16::MAX {
                return data.get(range).is_some_and(|s| s == expected);
            }
            load(ix_index)
                .and_then(|d| d.get(range).map(|s| s == expected))
                .unwrap_or(false)
        };
        if slice_eq(pk_ix, pk_off, public_key) && slice_eq(msg_ix, msg_off, message) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Single-entry precompile instruction with everything inline
    /// (`new_mldsa_instruction_with_signature` layout).
    fn inline_ix(set: u8, sig: &[u8], pk: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        let sig_off = 24usize;
        let pk_off = sig_off + sig.len();
        let msg_off = pk_off + pk.len();
        let ctx_off = msg_off + msg.len();
        let mut d = vec![1u8, 0, set, 0];
        for v in [
            sig_off as u16,
            u16::MAX,
            pk_off as u16,
            u16::MAX,
            msg_off as u16,
            msg.len() as u16,
            u16::MAX,
            ctx_off as u16,
            ctx.len() as u16,
            u16::MAX,
        ] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(sig);
        d.extend_from_slice(pk);
        d.extend_from_slice(msg);
        d.extend_from_slice(ctx);
        d
    }

    #[test]
    fn precompile_entry_matching() {
        let pk = vec![7u8; 1312];
        let sig = vec![1u8; 2420];
        let msg = b"x1-mldsa-vault-v1 message".to_vec();
        let data = inline_ix(44, &sig, &pk, &msg, &[]);
        // Inline references never go through `load` (no copies on the heap).
        let load = |i: u16| -> Option<Vec<u8>> { panic!("unexpected load of instruction {i}") };
        assert!(precompile_entry_matches(&data, &load, 44, &pk, &msg));
        // Wrong key, message, parameter set.
        let mut other_pk = pk.clone();
        other_pk[0] ^= 1;
        assert!(!precompile_entry_matches(&data, &load, 44, &other_pk, &msg));
        assert!(!precompile_entry_matches(
            &data,
            &load,
            44,
            &pk,
            b"x1-mldsa-vault-v1 messagf"
        ));
        assert!(!precompile_entry_matches(&data, &load, 65, &pk, &msg));
        // Non-empty context is not accepted.
        let with_ctx = inline_ix(44, &sig, &pk, &msg, b"c");
        assert!(!precompile_entry_matches(&with_ctx, &load, 44, &pk, &msg));
        // Truncated data never panics.
        for n in 0..30 {
            assert!(!precompile_entry_matches(&data[..n], &load, 44, &pk, &msg));
        }
        // Message referenced from another instruction.
        let mut d = data.clone();
        d[2 + 10..2 + 12].copy_from_slice(&0u16.to_le_bytes()); // message offset 0
        d[2 + 14..2 + 16].copy_from_slice(&3u16.to_le_bytes()); // in instruction 3
        let m2 = msg.clone();
        let load3 = move |i: u16| match i {
            3 => Some(m2.clone()),
            _ => None,
        };
        assert!(precompile_entry_matches(&d, &load3, 44, &pk, &msg));
    }
}
