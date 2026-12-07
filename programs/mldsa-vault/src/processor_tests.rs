//! Host tests of `process_instruction` (round-2 review).
//!
//! Accounts are serialized exactly as the SBF loader does (including the
//! 10 KiB realloc area and the original-length slot used by `resize`) and
//! handed to the program through `entrypoint::deserialize`, so `Create`'s
//! allocation and `Prepare`'s growth run as on chain. Syscall stubs provide
//! the stack height (to simulate a CPI) and a minimal system program; other
//! CPIs (SPL Token) are recorded.

use {
    crate::{
        CLUSTER_NAME,
        error::VaultError,
        instruction::{self as vix, Extra},
        state::*,
    },
    ml_dsa::{KeyExport, MlDsa44, SigningKey},
    solana_program::{
        account_info::AccountInfo,
        entrypoint::{MAX_PERMITTED_DATA_INCREASE, ProgramResult, deserialize},
        instruction::Instruction,
        program_error::ProgramError,
        program_stubs::{SyscallStubs, set_syscall_stubs},
        pubkey::Pubkey,
        rent::Rent,
    },
    std::{cell::RefCell, sync::Once},
};

#[cfg(feature = "syscall")]
use ml_dsa::MlDsa87;

const SYSTEM: Pubkey = crate::SYSTEM_PROGRAM_ID;
/// Slot at the start of every test and the default `valid_until_slot`.
const START_SLOT: u64 = 100;
const VALID_UNTIL: u64 = START_SLOT + 150;

/// The `Clock` slot the program sees in host tests.
pub(crate) fn current_slot() -> u64 {
    SLOT.with(|s| *s.borrow())
}

fn set_slot(slot: u64) {
    SLOT.with(|s| *s.borrow_mut() = slot);
}

thread_local! {
    static STACK_HEIGHT: RefCell<u64> = const { RefCell::new(1) };
    static SLOT: RefCell<u64> = const { RefCell::new(START_SLOT) };
    static INVOKED: RefCell<Vec<Instruction>> = const { RefCell::new(Vec::new()) };
}

struct Stubs;

impl SyscallStubs for Stubs {
    fn sol_log(&self, _message: &str) {}
    fn sol_get_stack_height(&self) -> u64 {
        STACK_HEIGHT.with(|h| *h.borrow())
    }
    fn sol_invoke_signed(
        &self,
        ix: &Instruction,
        infos: &[AccountInfo],
        _seeds: &[&[&[u8]]],
    ) -> ProgramResult {
        INVOKED.with(|v| v.borrow_mut().push(ix.clone()));
        if ix.program_id != SYSTEM {
            return Ok(());
        }
        let find = |k: &Pubkey| infos.iter().find(|a| a.key == k).unwrap();
        let tag = u32::from_le_bytes(ix.data[..4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(ix.data[o..o + 8].try_into().unwrap());
        match tag {
            // CreateAccount { lamports, space, owner }
            0 => {
                let (from, to) = (find(&ix.accounts[0].pubkey), find(&ix.accounts[1].pubkey));
                assert_eq!(to.lamports(), 0);
                **from.try_borrow_mut_lamports()? -= u64_at(4);
                **to.try_borrow_mut_lamports()? += u64_at(4);
                to.resize(u64_at(12) as usize)?;
                to.assign(&Pubkey::new_from_array(ix.data[20..52].try_into().unwrap()));
            }
            // Assign { owner }
            1 => find(&ix.accounts[0].pubkey)
                .assign(&Pubkey::new_from_array(ix.data[4..36].try_into().unwrap())),
            // Transfer { lamports }
            2 => {
                let (from, to) = (find(&ix.accounts[0].pubkey), find(&ix.accounts[1].pubkey));
                **from.try_borrow_mut_lamports()? -= u64_at(4);
                **to.try_borrow_mut_lamports()? += u64_at(4);
            }
            // Allocate { space }
            8 => find(&ix.accounts[0].pubkey).resize(u64_at(4) as usize)?,
            t => panic!("unexpected system instruction {t}"),
        }
        Ok(())
    }
}

fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        set_syscall_stubs(Box::new(Stubs));
    });
    STACK_HEIGHT.with(|h| *h.borrow_mut() = 1);
    INVOKED.with(|v| v.borrow_mut().clear());
    set_slot(START_SLOT);
}

#[derive(Clone, Debug)]
struct Acct {
    key: Pubkey,
    signer: bool,
    writable: bool,
    owner: Pubkey,
    lamports: u64,
    data: Vec<u8>,
}

impl Acct {
    fn new(key: Pubkey, signer: bool, writable: bool, owner: Pubkey, lamports: u64) -> Self {
        Self {
            key,
            signer,
            writable,
            owner,
            lamports,
            data: vec![],
        }
    }
}

/// Run one instruction against `accts` (in instruction order) and write the
/// resulting lamports / owner / data back.
fn run(accts: &mut [Acct], data: &[u8]) -> ProgramResult {
    // Serialize (aligned loader format).
    let mut buf: Vec<u8> = Vec::new();
    let mut offs = Vec::new();
    buf.extend_from_slice(&(accts.len() as u64).to_le_bytes());
    for a in accts.iter() {
        buf.push(0xff);
        buf.extend_from_slice(&[a.signer as u8, a.writable as u8, 0, 0, 0, 0, 0]);
        offs.push(buf.len());
        buf.extend_from_slice(a.key.as_ref());
        buf.extend_from_slice(a.owner.as_ref());
        buf.extend_from_slice(&a.lamports.to_le_bytes());
        buf.extend_from_slice(&(a.data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&a.data);
        buf.resize(buf.len() + MAX_PERMITTED_DATA_INCREASE + 8, 0);
        buf.resize(buf.len().next_multiple_of(8), 0);
    }
    buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
    buf.extend_from_slice(data);
    buf.extend_from_slice(crate::ID.as_ref());
    // 16-byte aligned backing store.
    let mut backing = vec![0u128; buf.len().div_ceil(16)];
    let base = backing.as_mut_ptr() as *mut u8;
    unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), base, buf.len()) };

    let result = {
        let (program_id, infos, ix_data) = unsafe { deserialize(base) };
        crate::process_instruction(program_id, &infos, ix_data)
    };

    // A failed instruction leaves the accounts unchanged, as on chain.
    result?;
    for (a, &o) in accts.iter_mut().zip(&offs) {
        let rd = |at: usize, n: usize| unsafe { std::slice::from_raw_parts(base.add(at), n) };
        a.owner = Pubkey::new_from_array(rd(o + 32, 32).try_into().unwrap());
        a.lamports = u64::from_le_bytes(rd(o + 64, 8).try_into().unwrap());
        let len = u64::from_le_bytes(rd(o + 72, 8).try_into().unwrap()) as usize;
        a.data = rd(o + 80, len).to_vec();
    }
    Ok(())
}

fn custom(e: VaultError) -> Result<(), ProgramError> {
    Err(e.into())
}

enum Sk {
    L44(Box<SigningKey<MlDsa44>>),
    #[cfg(feature = "syscall")]
    L87(Box<SigningKey<MlDsa87>>),
}

struct Key {
    sk: Sk,
    pk: Vec<u8>,
}

fn key(seed: u8) -> Key {
    let sk = SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
    let pk = sk.as_ref().to_bytes().to_vec();
    Key {
        sk: Sk::L44(Box::new(sk)),
        pk,
    }
}

/// An ML-DSA-87 key (vaults with parameter set 87 exist only in the
/// `syscall` build).
#[cfg(feature = "syscall")]
fn key87(seed: u8) -> Key {
    let sk = SigningKey::<MlDsa87>::from_seed(&[seed; 32].into());
    let pk = sk.as_ref().to_bytes().to_vec();
    Key {
        sk: Sk::L87(Box::new(sk)),
        pk,
    }
}

impl Key {
    fn parameter_set(&self) -> u8 {
        match self.sk {
            Sk::L44(_) => PARAMETER_SET_ML_DSA_44,
            #[cfg(feature = "syscall")]
            Sk::L87(_) => PARAMETER_SET_ML_DSA_87,
        }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match &self.sk {
            Sk::L44(sk) => sk
                .expanded_key()
                .sign_deterministic(msg, &[])
                .unwrap()
                .encode()
                .to_vec(),
            #[cfg(feature = "syscall")]
            Sk::L87(sk) => sk
                .expanded_key()
                .sign_deterministic(msg, &[])
                .unwrap()
                .encode()
                .to_vec(),
        }
    }
}

/// A created and prepared vault plus a funded fee payer.
struct Env {
    payer: Acct,
    vault: Acct,
    cluster: [u8; 32],
}

impl Env {
    fn nonce(&self) -> u64 {
        read_u64(&self.vault.data, OFF_NONCE)
    }
    #[cfg_attr(feature = "syscall", allow(dead_code))]
    fn flags(&self) -> u8 {
        self.vault.data[off_cache_flags(1312)]
    }
    fn sign(&self, k: &Key, tag: u8, payload: &[u8]) -> Vec<u8> {
        k.sign(&vix::signed_message(
            &self.cluster,
            &self.vault.key,
            self.nonce(),
            VALID_UNTIL,
            tag,
            payload,
        ))
    }
    /// Run an instruction built by the `vix` builders; `extra` accounts are
    /// passed in the builder's order.
    fn exec(&mut self, ix: &Instruction, others: &mut [Acct]) -> ProgramResult {
        let mut accts: Vec<Acct> = ix
            .accounts
            .iter()
            .map(|m| {
                let mut a = if m.pubkey == self.payer.key {
                    self.payer.clone()
                } else if m.pubkey == self.vault.key {
                    self.vault.clone()
                } else {
                    others
                        .iter()
                        .find(|o| o.key == m.pubkey)
                        .cloned()
                        .unwrap_or_else(|| Acct::new(m.pubkey, false, false, SYSTEM, 0))
                };
                a.signer = m.is_signer;
                a.writable = m.is_writable;
                a
            })
            .collect();
        let r = run(&mut accts, &ix.data);
        for a in accts {
            if a.key == self.payer.key {
                self.payer = a;
            } else if a.key == self.vault.key {
                self.vault = a;
            } else if let Some(o) = others.iter_mut().find(|o| o.key == a.key) {
                *o = a;
            }
        }
        r
    }
    fn prepare(&mut self) {
        for mask in [0x03, 0x0c] {
            let ix = vix::prepare(&crate::ID, &self.vault.key, mask);
            self.exec(&ix, &mut []).unwrap();
        }
    }
    fn transfer(
        &mut self,
        k: &Key,
        dest: &mut Acct,
        lamports: u64,
        hybrid: &[Pubkey],
    ) -> ProgramResult {
        let sig = self.sign(
            k,
            vix::TAG_TRANSFER,
            &vix::transfer_payload(&dest.key, lamports),
        );
        let ix = vix::transfer(
            &crate::ID,
            &self.payer.key,
            &self.vault.key,
            &dest.key,
            lamports,
            &Extra {
                valid_until_slot: VALID_UNTIL,
                signature: Some(sig),
                hybrid_signers: hybrid.to_vec(),
            },
        );
        let mut others = vec![dest.clone()];
        let r = self.exec(&ix, &mut others);
        *dest = others.pop().unwrap();
        r
    }
}

fn create(k: &Key) -> Env {
    init();
    let payer = Acct::new(Pubkey::new_unique(), true, true, SYSTEM, 10_000_000_000);
    let (vault_key, _) = vix::vault_address(&crate::ID, k.parameter_set(), &k.pk);
    let vault = Acct::new(vault_key, false, true, SYSTEM, 0);
    let mut env = Env {
        payer,
        vault,
        cluster: vix::cluster_id(CLUSTER_NAME),
    };
    let ix = vix::create(&crate::ID, &env.payer.key, k.parameter_set(), &k.pk);
    env.exec(&ix, &mut []).unwrap();
    env.prepare();
    // Fund the vault.
    env.vault.lamports += 5_000_000_000;
    env
}

#[test]
fn create_stores_cluster_id_and_prepare_grows_to_full_size() {
    let k = key(1);
    init();
    let payer = Acct::new(Pubkey::new_unique(), true, true, SYSTEM, 10_000_000_000);
    let (vault_key, bump) = vix::vault_address(&crate::ID, 44, &k.pk);
    let mut env = Env {
        payer,
        vault: Acct::new(vault_key, false, true, SYSTEM, 0),
        cluster: vix::cluster_id(CLUSTER_NAME),
    };
    let ix = vix::create(&crate::ID, &env.payer.key, 44, &k.pk);
    env.exec(&ix, &mut []).unwrap();
    let full = account_size(44).unwrap();
    assert_eq!(full, 23296);
    assert_eq!(off_cache(1312), 2752);
    assert_eq!(env.vault.owner, crate::ID);
    assert_eq!(env.vault.data.len(), 10240);
    assert_eq!(env.vault.lamports, Rent::default().minimum_balance(full));
    let d = &env.vault.data;
    assert!(!VaultView::new(d).unwrap().rotation_pending());
    assert_eq!(d[OFF_VERSION], VERSION);
    assert_eq!(d[OFF_BUMP], bump);
    assert_eq!(&d[OFF_PUBKEY..OFF_PUBKEY + 1312], &k.pk[..]);
    let v = VaultView::new(d).unwrap();
    assert_eq!(v.seed_hash(), vix::seed_hash(44, &k.pk));
    assert_eq!(v.cluster_id(), vix::cluster_id(CLUSTER_NAME));
    // Create again: already initialized.
    assert_eq!(
        env.exec(&ix, &mut []),
        custom(VaultError::AlreadyInitialized)
    );
    env.prepare();
    assert_eq!(env.vault.data.len(), full);
    #[cfg(not(feature = "syscall"))]
    assert_eq!(env.flags(), CACHE_READY);
}

#[test]
fn transfer_moves_lamports_and_rejects_replay() {
    let k = key(2);
    let mut env = create(&k);
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    let before = env.vault.lamports;
    // Keep the signature for the replay.
    let sig = env.sign(
        &k,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest.key, 1234),
    );
    let ix = vix::transfer(
        &crate::ID,
        &env.payer.key,
        &env.vault.key,
        &dest.key,
        1234,
        &Extra {
            valid_until_slot: VALID_UNTIL,
            signature: Some(sig),
            ..Default::default()
        },
    );
    let mut others = vec![dest.clone()];
    env.exec(&ix, &mut others).unwrap();
    dest = others[0].clone();
    assert_eq!(dest.lamports, 1234);
    assert_eq!(env.vault.lamports, before - 1234);
    assert_eq!(env.nonce(), 1);
    assert_eq!(
        env.exec(&ix, &mut others),
        custom(VaultError::SignatureInvalid)
    );
    assert_eq!(others[0].lamports, 1234);
    assert_eq!(env.nonce(), 1);
}

#[test]
fn signature_for_another_cluster_is_rejected() {
    let k = key(3);
    let mut env = create(&k);
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    // Same vault address, same nonce, same action, but signed for testnet.
    let local = env.cluster;
    let testnet = vix::cluster_id("x1-testnet");
    assert_ne!(local, testnet);
    env.cluster = testnet;
    assert_eq!(
        env.transfer(&k, &mut dest, 10, &[]),
        custom(VaultError::SignatureInvalid)
    );
    assert_eq!((dest.lamports, env.nonce()), (0, 0));
    // The program checks against the cluster id stored at Create: a vault
    // created by a testnet build accepts exactly the testnet signature.
    let o = off_cluster_id(1312);
    env.vault.data[o..o + 32].copy_from_slice(&testnet);
    env.transfer(&k, &mut dest, 10, &[]).unwrap();
    assert_eq!((dest.lamports, env.nonce()), (10, 1));
    env.cluster = local;
    assert_eq!(
        env.transfer(&k, &mut dest, 10, &[]),
        custom(VaultError::SignatureInvalid)
    );
}

fn token_env(k: &Key) -> (Env, Vec<Acct>, [Pubkey; 5]) {
    let env = create(k);
    let token_program = crate::SPL_TOKEN_ID;
    let mint = Acct {
        data: {
            let mut d = vec![0u8; 82];
            d[44] = 6; // decimals
            d
        },
        ..Acct::new(Pubkey::new_unique(), false, false, token_program, 1_000_000)
    };
    let s1 = Acct::new(Pubkey::new_unique(), false, true, token_program, 1);
    let s2 = Acct::new(Pubkey::new_unique(), false, true, token_program, 1);
    let dst = Acct::new(Pubkey::new_unique(), false, true, token_program, 1);
    let keys = [token_program, mint.key, s1.key, s2.key, dst.key];
    (env, vec![mint, s1, s2, dst], keys)
}

#[test]
fn transfer_token_signs_the_source_account() {
    let k = key(4);
    let (mut env, mut others, [tp, mint, s1, s2, dst]) = token_env(&k);
    let sig = env.sign(
        &k,
        vix::TAG_TRANSFER_TOKEN,
        &vix::transfer_token_payload(&tp, &mint, &s1, &dst, 77),
    );
    let ix = |source: &Pubkey, dest: &Pubkey| {
        vix::transfer_token(
            &crate::ID,
            &env.payer.key,
            &env.vault.key,
            &tp,
            &mint,
            source,
            dest,
            77,
            &Extra {
                valid_until_slot: VALID_UNTIL,
                signature: Some(sig.clone()),
                ..Default::default()
            },
        )
    };
    let (swapped, self_transfer, good) = (ix(&s2, &dst), ix(&dst, &dst), ix(&s1, &dst));
    // A relayer swaps in another vault-owned token account: rejected.
    assert_eq!(
        env.exec(&swapped, &mut others),
        custom(VaultError::SignatureInvalid)
    );
    // source == destination (nonce burn): rejected before verification.
    assert_eq!(
        env.exec(&self_transfer, &mut others),
        custom(VaultError::InvalidAccount)
    );
    assert_eq!(env.nonce(), 0);
    INVOKED.with(|v| v.borrow_mut().clear());
    env.exec(&good, &mut others).unwrap();
    assert_eq!(env.nonce(), 1);
    let cpi = INVOKED.with(|v| v.borrow().clone());
    assert_eq!(cpi.len(), 1);
    assert_eq!(cpi[0].program_id, tp);
    let metas: Vec<_> = cpi[0]
        .accounts
        .iter()
        .map(|m| (m.pubkey, m.is_signer))
        .collect();
    assert_eq!(
        metas,
        vec![
            (s1, false),
            (mint, false),
            (dst, false),
            (env.vault.key, true)
        ]
    );
    let mut data = vec![12u8];
    data.extend_from_slice(&77u64.to_le_bytes());
    data.push(6);
    assert_eq!(cpi[0].data, data);
    // Replay of the good one fails.
    assert_eq!(
        env.exec(&good, &mut others),
        custom(VaultError::SignatureInvalid)
    );
}

fn set_hybrid(env: &mut Env, k: &Key, h: &Pubkey) -> ProgramResult {
    let sig = env.sign(
        k,
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(POLICY_HYBRID, h),
    );
    let ix = vix::set_policy(
        &crate::ID,
        &env.payer.key,
        &env.vault.key,
        POLICY_HYBRID,
        h,
        &Extra {
            valid_until_slot: VALID_UNTIL,
            signature: Some(sig),
            hybrid_signers: vec![*h],
        },
    );
    env.exec(&ix, &mut [])
}

#[test]
fn hybrid_cosigner_is_not_accepted_through_cpi() {
    let k = key(5);
    let mut env = create(&k);
    let h = Pubkey::new_unique();
    // Enabling hybrid from a CPI is refused (the new key's signer flag could
    // be inherited from the caller).
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 2);
    assert_eq!(
        set_hybrid(&mut env, &k, &h),
        custom(VaultError::NotTopLevel)
    );
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 1);
    set_hybrid(&mut env, &k, &h).unwrap();
    assert_eq!(env.vault.data[OFF_POLICY], POLICY_HYBRID);
    assert_eq!(env.nonce(), 1);

    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    // Confused deputy: another program the hybrid key signed for invokes the
    // vault with a valid ML-DSA signature and the forwarded hybrid signer.
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 2);
    assert_eq!(
        env.transfer(&k, &mut dest, 5, &[h]),
        custom(VaultError::NotTopLevel)
    );
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 1);
    // Top level without the hybrid signer: rejected (before verification).
    assert_eq!(
        env.transfer(&k, &mut dest, 5, &[]),
        custom(VaultError::HybridSignerMissing)
    );
    assert_eq!((dest.lamports, env.nonce()), (0, 1));
    env.transfer(&k, &mut dest, 5, &[h]).unwrap();
    assert_eq!((dest.lamports, env.nonce()), (5, 2));
}

#[test]
fn non_hybrid_vault_still_works_through_cpi() {
    // ML-DSA-only vaults stay composable: the ML-DSA signature is the whole
    // authorization and does not depend on forwarded signer flags.
    let k = key(6);
    let mut env = create(&k);
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 2);
    env.transfer(&k, &mut dest, 9, &[]).unwrap();
    assert_eq!(dest.lamports, 9);
}

/// Vault state left by the `syscall` build: Create / RotateKey there clear
/// all cache flags and compute nothing.
#[cfg(not(feature = "syscall"))]
fn as_left_by_syscall_build(env: &mut Env) {
    let f = off_cache_flags(1312);
    env.vault.data[f] = 0;
    let c = off_cache(1312);
    env.vault.data[c..].fill(0);
}

#[cfg(not(feature = "syscall"))]
#[test]
fn rollback_from_syscall_build_recovers_with_prepare() {
    let k = key(7);
    let mut env = create(&k);
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    as_left_by_syscall_build(&mut env);
    assert_eq!(
        env.transfer(&k, &mut dest, 1, &[]),
        custom(VaultError::CacheNotReady)
    );
    env.prepare();
    assert_eq!(env.flags(), CACHE_READY);
    env.transfer(&k, &mut dest, 1, &[]).unwrap();
    assert_eq!(dest.lamports, 1);

    // Rotation under the syscall build, then rollback: the cache is rebuilt
    // for the *new* key and the old key is refused.
    let k2 = key(8);
    let sig = env.sign(&k, vix::TAG_ROTATE_KEY, &vix::rotate_payload(44, &k2.pk));
    let ix = vix::rotate_key(
        &crate::ID,
        &env.payer.key,
        &env.vault.key,
        44,
        &k2.pk,
        &Extra {
            valid_until_slot: VALID_UNTIL,
            signature: Some(sig),
            ..Default::default()
        },
    );
    env.exec(&ix, &mut []).unwrap();
    as_left_by_syscall_build(&mut env);
    env.prepare();
    assert_eq!(env.flags(), CACHE_READY);
    assert_eq!(
        env.transfer(&k, &mut dest, 1, &[]),
        custom(VaultError::SignatureInvalid)
    );
    env.transfer(&k2, &mut dest, 1, &[]).unwrap();
    assert_eq!(dest.lamports, 2);
}

#[cfg(feature = "syscall")]
#[test]
fn syscall_build_ignores_cache_flags() {
    let k = key(7);
    let mut env = create(&k);
    let f = off_cache_flags(1312);
    env.vault.data[f] = 0;
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    env.transfer(&k, &mut dest, 1, &[]).unwrap();
}

// ---- round 3 ----

#[test]
fn cluster_name_validation() {
    assert!(crate::is_valid_cluster_name("x1-mainnet"));
    assert!(crate::is_valid_cluster_name(CLUSTER_NAME));
    for bad in ["", " ", "x1-mainnet ", " x1-mainnet", "\tx1", "x1\n"] {
        assert!(!crate::is_valid_cluster_name(bad), "{bad:?}");
    }
}

#[test]
fn client_refuses_to_sign_for_another_cluster() {
    let k = key(9);
    let env = create(&k);
    // Derived locally from the selected cluster and equal to the stored id.
    assert_eq!(
        vix::signing_cluster_id(&env.vault.data, CLUSTER_NAME),
        Ok(vix::cluster_id(CLUSTER_NAME))
    );
    // A wallet set to mainnet talking to this (localnet) vault refuses.
    assert_eq!(
        vix::signing_cluster_id(&env.vault.data, "x1-mainnet"),
        Err(vix::ClusterCheckError::Mismatch {
            expected: vix::cluster_id("x1-mainnet"),
            stored: vix::cluster_id(CLUSTER_NAME),
        })
    );
    // An RPC returning a vault that claims mainnet does not make a
    // localnet-configured client sign a mainnet message.
    let mut forged = env.vault.data.clone();
    let o = off_cluster_id(1312);
    forged[o..o + 32].copy_from_slice(&vix::cluster_id("x1-mainnet"));
    assert!(matches!(
        vix::signing_cluster_id(&forged, CLUSTER_NAME),
        Err(vix::ClusterCheckError::Mismatch { .. })
    ));
    assert_eq!(
        vix::signing_cluster_id(&[0u8; 100], CLUSTER_NAME),
        Err(vix::ClusterCheckError::NotAVault)
    );
}

#[test]
fn prepare_rejects_trailing_bytes_and_unknown_rows() {
    let k = key(10);
    let mut env = create(&k);
    for data in [
        vec![vix::TAG_PREPARE],
        vec![vix::TAG_PREPARE, 0x03, 0x00],
        vec![vix::TAG_PREPARE, 0x10],
        vec![vix::TAG_PREPARE, 0xff],
    ] {
        let mut ix = vix::prepare(&crate::ID, &env.vault.key, 0);
        ix.data = data.clone();
        assert_eq!(
            env.exec(&ix, &mut []),
            custom(VaultError::InvalidInstruction),
            "{data:?}"
        );
    }
    let ix = vix::prepare(&crate::ID, &env.vault.key, vix::PREPARE_ALL_ROWS);
    env.exec(&ix, &mut []).unwrap();
}

#[test]
fn transfer_token_requires_writable_accounts_before_verifying() {
    let k = key(11);
    let (mut env, mut others, [tp, mint, s1, _s2, dst]) = token_env(&k);
    let sig = env.sign(
        &k,
        vix::TAG_TRANSFER_TOKEN,
        &vix::transfer_token_payload(&tp, &mint, &s1, &dst, 5),
    );
    for idx in [4usize, 5] {
        let mut ix = vix::transfer_token(
            &crate::ID,
            &env.payer.key,
            &env.vault.key,
            &tp,
            &mint,
            &s1,
            &dst,
            5,
            &Extra {
                valid_until_slot: VALID_UNTIL,
                signature: Some(sig.clone()),
                ..Default::default()
            },
        );
        ix.accounts[idx].is_writable = false;
        INVOKED.with(|v| v.borrow_mut().clear());
        assert_eq!(
            env.exec(&ix, &mut others),
            custom(VaultError::InvalidAccount)
        );
        assert_eq!(env.nonce(), 0);
        assert!(INVOKED.with(|v| v.borrow().is_empty()));
    }
}

#[test]
fn transfer_keeps_rent_and_rejects_self() {
    let k = key(12);
    let mut env = create(&k);
    let min = Rent::default().minimum_balance(account_size(44).unwrap());
    let available = env.vault.lamports - min;
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    assert_eq!(
        env.transfer(&k, &mut dest, available + 1, &[]),
        custom(VaultError::InsufficientFunds)
    );
    env.transfer(&k, &mut dest, available, &[]).unwrap();
    assert_eq!(env.vault.lamports, min);
    // Destination == vault.
    let mut me = env.vault.clone();
    assert_eq!(
        env.transfer(&k, &mut me, 1, &[]),
        custom(VaultError::InvalidAccount)
    );
}

#[test]
fn set_policy_hybrid_changes_need_top_level_signers() {
    let k = key(13);
    let mut env = create(&k);
    let (h1, h2) = (Pubkey::new_unique(), Pubkey::new_unique());
    set_hybrid(&mut env, &k, &h1).unwrap();
    let policy_ix = |env: &Env, policy: u8, h: &Pubkey, signers: Vec<Pubkey>| {
        let sig = env.sign(&k, vix::TAG_SET_POLICY, &vix::set_policy_payload(policy, h));
        vix::set_policy(
            &crate::ID,
            &env.payer.key,
            &env.vault.key,
            policy,
            h,
            &Extra {
                valid_until_slot: VALID_UNTIL,
                signature: Some(sig),
                hybrid_signers: signers,
            },
        )
    };
    // H1 -> H2 needs both keys.
    let ix = policy_ix(&env, POLICY_HYBRID, &h2, vec![h2]);
    assert_eq!(
        env.exec(&ix, &mut []),
        custom(VaultError::HybridSignerMissing)
    );
    let ix = policy_ix(&env, POLICY_HYBRID, &h2, vec![h1]);
    assert_eq!(
        env.exec(&ix, &mut []),
        custom(VaultError::HybridSignerMissing)
    );
    // Disabling hybrid through a CPI (with H forwarded) is refused.
    let ix = policy_ix(&env, POLICY_MLDSA_ONLY, &Pubkey::default(), vec![h1]);
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 2);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::NotTopLevel));
    STACK_HEIGHT.with(|s| *s.borrow_mut() = 1);
    // Invalid combinations.
    let ix = policy_ix(&env, POLICY_HYBRID, &Pubkey::default(), vec![h1]);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::InvalidPolicy));
    let ix = policy_ix(&env, POLICY_MLDSA_ONLY, &h2, vec![h1]);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::InvalidPolicy));
    let ix = policy_ix(&env, 7, &h2, vec![h1]);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::InvalidPolicy));
    assert_eq!(env.nonce(), 1);
    let ix = policy_ix(&env, POLICY_HYBRID, &h2, vec![h1, h2]);
    env.exec(&ix, &mut []).unwrap();
    assert_eq!(&env.vault.data[OFF_HYBRID..OFF_HYBRID + 32], h2.as_ref());
    assert_eq!(env.nonce(), 2);
}

// ---- round 4 ----

impl Env {
    fn parameter_set(&self) -> u8 {
        self.vault.data[OFF_PARAMETER_SET]
    }
    fn pk_len(&self) -> usize {
        public_key_size(self.parameter_set()).unwrap()
    }
    fn pending(&self) -> bool {
        self.vault.data[off_rotation_pending(self.pk_len())] != 0
    }
    fn pubkey(&self) -> &[u8] {
        &self.vault.data[OFF_PUBKEY..OFF_PUBKEY + self.pk_len()]
    }
    fn cancel_ix(&self, k: &Key, valid_until_slot: u64) -> Instruction {
        let sig = k.sign(&vix::signed_message(
            &self.cluster,
            &self.vault.key,
            self.nonce(),
            valid_until_slot,
            vix::TAG_CANCEL,
            &[],
        ));
        vix::cancel(
            &crate::ID,
            &self.payer.key,
            &self.vault.key,
            &Extra {
                valid_until_slot,
                signature: Some(sig),
                ..Default::default()
            },
        )
    }
    fn rotate(&mut self, k: &Key, new_pk: &[u8]) -> ProgramResult {
        let set = self.parameter_set();
        self.rotate_to(k, set, new_pk)
    }
    fn rotate_to(&mut self, k: &Key, new_set: u8, new_pk: &[u8]) -> ProgramResult {
        let sig = self.sign(
            k,
            vix::TAG_ROTATE_KEY,
            &vix::rotate_payload(new_set, new_pk),
        );
        let ix = vix::rotate_key(
            &crate::ID,
            &self.payer.key,
            &self.vault.key,
            new_set,
            new_pk,
            &Extra {
                valid_until_slot: VALID_UNTIL,
                signature: Some(sig),
                ..Default::default()
            },
        );
        self.exec(&ix, &mut [])
    }
    fn revert(&mut self) -> ProgramResult {
        let ix = vix::revert_rotate(&crate::ID, &self.vault.key);
        self.exec(&ix, &mut [])
    }
}

/// A signed transfer instruction for `dest` at the current nonce.
fn transfer_ix(env: &Env, k: &Key, dest: &Pubkey, lamports: u64, valid_until: u64) -> Instruction {
    let sig = k.sign(&vix::signed_message(
        &env.cluster,
        &env.vault.key,
        env.nonce(),
        valid_until,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(dest, lamports),
    ));
    vix::transfer(
        &crate::ID,
        &env.payer.key,
        &env.vault.key,
        dest,
        lamports,
        &Extra {
            valid_until_slot: valid_until,
            signature: Some(sig),
            ..Default::default()
        },
    )
}

#[test]
fn expired_action_is_rejected() {
    let k = key(20);
    let mut env = create(&k);
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    // Valid through valid_until_slot inclusive.
    set_slot(VALID_UNTIL);
    let ix = transfer_ix(&env, &k, &dest.key, 5, VALID_UNTIL);
    let mut others = vec![dest.clone()];
    env.exec(&ix, &mut others).unwrap();
    dest = others.pop().unwrap();
    assert_eq!(dest.lamports, 5);
    // One slot later it is expired, before (and regardless of) verification.
    let ix = transfer_ix(&env, &k, &dest.key, 5, VALID_UNTIL);
    set_slot(VALID_UNTIL + 1);
    let mut others = vec![dest.clone()];
    assert_eq!(env.exec(&ix, &mut others), custom(VaultError::Expired));
    let mut bad = ix.clone();
    let n = bad.data.len();
    bad.data[n - 1] ^= 1;
    assert_eq!(env.exec(&bad, &mut others), custom(VaultError::Expired));
    // The signed slot is bound: raising it in the data breaks the signature.
    let mut raised = ix.clone();
    raised.data[2..10].copy_from_slice(&(VALID_UNTIL + 1000).to_le_bytes());
    assert_eq!(
        env.exec(&raised, &mut others),
        custom(VaultError::SignatureInvalid)
    );
    assert_eq!(env.nonce(), 1);
}

#[test]
fn replay_of_failed_action_after_expiry_is_rejected() {
    let k = key(21);
    let mut env = create(&k);
    let dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    // Fails now (vault too poor), so the nonce is not consumed ...
    let ix = transfer_ix(&env, &k, &dest.key, 50_000_000_000, VALID_UNTIL);
    let mut others = vec![dest.clone()];
    assert_eq!(
        env.exec(&ix, &mut others),
        custom(VaultError::InsufficientFunds)
    );
    assert_eq!(env.nonce(), 0);
    // ... but once it expires, funding the vault does not revive it.
    env.vault.lamports += 100_000_000_000;
    set_slot(VALID_UNTIL + 1);
    assert_eq!(env.exec(&ix, &mut others), custom(VaultError::Expired));
    assert_eq!(others[0].lamports, 0);
    assert_eq!(env.nonce(), 0);
}

#[test]
fn cancel_retires_the_nonce() {
    let k = key(22);
    let mut env = create(&k);
    let dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    // An outstanding (failed / never-landed) signature at nonce 0.
    let outstanding = transfer_ix(&env, &k, &dest.key, 7, VALID_UNTIL);
    // Cancel by a different key is refused.
    let other = key(23);
    let bad = env.cancel_ix(&other, VALID_UNTIL);
    assert_eq!(
        env.exec(&bad, &mut []),
        custom(VaultError::SignatureInvalid)
    );
    // Cancel needs a fresh valid_until too.
    let late = env.cancel_ix(&k, START_SLOT - 1);
    assert_eq!(env.exec(&late, &mut []), custom(VaultError::Expired));
    let lamports = env.vault.lamports;
    let ix = env.cancel_ix(&k, VALID_UNTIL);
    env.exec(&ix, &mut []).unwrap();
    assert_eq!(env.nonce(), 1);
    assert_eq!(env.vault.lamports, lamports);
    // The outstanding signature is now void, and the Cancel is not replayable.
    let mut others = vec![dest];
    assert_eq!(
        env.exec(&outstanding, &mut others),
        custom(VaultError::SignatureInvalid)
    );
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::SignatureInvalid));
    assert_eq!(others[0].lamports, 0);
}

#[test]
fn rotation_is_confirmed_by_the_new_key() {
    let (k, k2) = (key(24), key(25));
    let mut env = create(&k);
    env.rotate(&k, &k2.pk).unwrap();
    assert!(env.pending());
    let prev = off_previous_pubkey(1312);
    assert_eq!(&env.vault.data[prev..prev + 1312], &k.pk[..]);
    assert_eq!(
        read_u64(&env.vault.data, off_rotated_slot(1312)),
        START_SLOT
    );
    env.prepare();
    // The old key can no longer act.
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    assert_eq!(
        env.transfer(&k, &mut dest, 1, &[]),
        custom(VaultError::SignatureInvalid)
    );
    // The new key confirms with a Cancel.
    let ix = env.cancel_ix(&k2, VALID_UNTIL);
    env.exec(&ix, &mut []).unwrap();
    assert!(!env.pending());
    assert!(
        env.vault.data[prev..prev + 1312 + 8]
            .iter()
            .all(|&b| b == 0)
    );
    set_slot(START_SLOT + vix::ROTATION_CONFIRM_SLOTS + 1);
    assert_eq!(env.revert(), custom(VaultError::NoPendingRotation));
    assert_eq!(env.pubkey(), &k2.pk[..]);
}

#[test]
fn rotation_to_corrupted_key_is_never_confirmed_and_reverts() {
    let (k, k2) = (key(26), key(27));
    let mut env = create(&k);
    let mut corrupted = k2.pk.clone();
    corrupted[100] ^= 0x40;
    env.rotate(&k, &corrupted).unwrap();
    env.prepare();
    // Nobody holds the secret for `corrupted`: k2's signatures do not verify,
    // so the rotation can never be confirmed.
    let ix = env.cancel_ix(&k2, VALID_UNTIL);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::SignatureInvalid));
    assert!(env.pending());
    // RevertRotate: permissionless, data must be empty, only after the window.
    let mut ix = vix::revert_rotate(&crate::ID, &env.vault.key);
    ix.data.push(0);
    assert_eq!(
        env.exec(&ix, &mut []),
        custom(VaultError::InvalidInstruction)
    );
    set_slot(START_SLOT + vix::ROTATION_CONFIRM_SLOTS);
    assert_eq!(env.revert(), custom(VaultError::RevertTooEarly));
    let slot = START_SLOT + vix::ROTATION_CONFIRM_SLOTS + 1;
    set_slot(slot);
    env.revert().unwrap();
    assert!(!env.pending());
    assert_eq!(env.pubkey(), &k.pk[..]);
    assert_eq!(env.revert(), custom(VaultError::NoPendingRotation));
    // The original key works again after the cache is rebuilt.
    env.prepare();
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    let ix = transfer_ix(&env, &k, &dest.key, 3, slot + 10);
    let mut others = vec![dest.clone()];
    env.exec(&ix, &mut others).unwrap();
    dest = others.pop().unwrap();
    assert_eq!(dest.lamports, 3);
}

#[test]
fn new_key_can_rotate_again_while_pending() {
    // Signing the next rotation with the new key confirms the first one, so
    // `previous_pubkey` then holds the new (confirmed) key, not the original.
    let (k, k2, k3) = (key(28), key(29), key(30));
    let mut env = create(&k);
    env.rotate(&k, &k2.pk).unwrap();
    env.prepare();
    env.rotate(&k2, &k3.pk).unwrap();
    assert!(env.pending());
    let prev = off_previous_pubkey(1312);
    assert_eq!(&env.vault.data[prev..prev + 1312], &k2.pk[..]);
}

#[cfg(not(feature = "syscall"))]
#[test]
fn prepare_reports_unreachable_rows() {
    let k = key(31);
    init();
    let payer = Acct::new(Pubkey::new_unique(), true, true, SYSTEM, 10_000_000_000);
    let (vault_key, _) = vix::vault_address(&crate::ID, 44, &k.pk);
    let mut env = Env {
        payer,
        vault: Acct::new(vault_key, false, true, SYSTEM, 0),
        cluster: vix::cluster_id(CLUSTER_NAME),
    };
    env.exec(&vix::create(&crate::ID, &env.payer.key, 44, &k.pk), &mut [])
        .unwrap();
    // Out of order: row 3 does not fit after the first growth step.
    let ix = vix::prepare(&crate::ID, &env.vault.key, 0x0c);
    assert_eq!(env.exec(&ix, &mut []), custom(VaultError::RowNotReachable));
    assert_eq!(env.flags() & !1, 0);
    env.prepare();
    assert_eq!(env.flags(), CACHE_READY);
}

// ---- round 5 ----

#[test]
fn validity_window_is_capped() {
    let k = key(32);
    let mut env = create(&k);
    let dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    let mut others = vec![dest.clone()];
    // u64::MAX (what a far-future or lying-RPC client might sign) is refused
    // before verification, also with a bad signature.
    let ix = transfer_ix(&env, &k, &dest.key, 1, u64::MAX);
    assert_eq!(
        env.exec(&ix, &mut others),
        custom(VaultError::ValidityTooLong)
    );
    let mut bad = ix.clone();
    let n = bad.data.len();
    bad.data[n - 1] ^= 1;
    assert_eq!(
        env.exec(&bad, &mut others),
        custom(VaultError::ValidityTooLong)
    );
    // One past the cap is refused; exactly the cap is accepted.
    let ix = transfer_ix(
        &env,
        &k,
        &dest.key,
        1,
        START_SLOT + vix::MAX_VALIDITY_SLOTS + 1,
    );
    assert_eq!(
        env.exec(&ix, &mut others),
        custom(VaultError::ValidityTooLong)
    );
    // The same signature becomes acceptable once the slot advances into range.
    set_slot(START_SLOT + 1);
    env.exec(&ix, &mut others).unwrap();
    assert_eq!(env.nonce(), 1);
    let ix = transfer_ix(
        &env,
        &k,
        &dest.key,
        1,
        START_SLOT + 1 + vix::MAX_VALIDITY_SLOTS,
    );
    env.exec(&ix, &mut others).unwrap();
    assert_eq!(others[0].lamports, 2);
    // Cancel is capped too.
    let late = env.cancel_ix(&k, u64::MAX);
    assert_eq!(
        env.exec(&late, &mut []),
        custom(VaultError::ValidityTooLong)
    );
}

// ---- ML-DSA-87 (syscall build, `enable_mldsa_87`) ----

/// ML-DSA-87 vaults: created at their full size (no key cache), transfer,
/// replay rejected, rotation to another ML-DSA-87 key confirmed by the new
/// key, hybrid policy.
#[cfg(feature = "syscall")]
#[test]
fn mldsa87_vault_lifecycle() {
    let (k, k2) = (key87(40), key87(41));
    let mut env = create(&k);
    assert_eq!(account_size(87).unwrap(), 5312);
    assert_eq!(env.vault.data.len(), 5312);
    assert_eq!(env.parameter_set(), PARAMETER_SET_ML_DSA_87);
    assert_eq!(env.pubkey(), &k.pk[..]);
    assert_eq!(
        env.vault.lamports,
        5_000_000_000 + Rent::default().minimum_balance(5312)
    );
    // Transfer and replay.
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    let ix = transfer_ix(&env, &k, &dest.key, 7, VALID_UNTIL);
    assert_eq!(ix.data.len(), 1 + 1 + 8 + 8 + 4627);
    let mut others = vec![dest.clone()];
    env.exec(&ix, &mut others).unwrap();
    dest = others.pop().unwrap();
    assert_eq!(dest.lamports, 7);
    assert_eq!(env.nonce(), 1);
    let mut others = vec![dest.clone()];
    assert_eq!(
        env.exec(&ix, &mut others),
        custom(VaultError::SignatureInvalid)
    );
    // An ML-DSA-44 signature cannot act for an ML-DSA-87 vault.
    let k44 = key(40);
    assert_eq!(
        env.transfer(&k44, &mut dest, 1, &[]),
        custom(VaultError::InvalidInstruction)
    );
    // Rotation across parameter sets is refused (the size is fixed).
    assert_eq!(
        env.rotate_to(&k, PARAMETER_SET_ML_DSA_44, &k44.pk),
        custom(VaultError::UnsupportedParameterSet)
    );
    // Rotation to another ML-DSA-87 key, confirmed by it.
    env.rotate(&k, &k2.pk).unwrap();
    assert!(env.pending());
    env.prepare();
    assert_eq!(env.vault.data.len(), 5312);
    assert_eq!(
        env.transfer(&k, &mut dest, 1, &[]),
        custom(VaultError::SignatureInvalid)
    );
    let ix = env.cancel_ix(&k2, VALID_UNTIL);
    env.exec(&ix, &mut []).unwrap();
    assert!(!env.pending());
    env.transfer(&k2, &mut dest, 1, &[]).unwrap();
    assert_eq!(dest.lamports, 8);
    // Hybrid policy.
    let h = Pubkey::new_unique();
    set_hybrid(&mut env, &k2, &h).unwrap();
    assert_eq!(
        env.transfer(&k2, &mut dest, 1, &[]),
        custom(VaultError::HybridSignerMissing)
    );
    env.transfer(&k2, &mut dest, 1, &[h]).unwrap();
    assert_eq!(dest.lamports, 9);
}

/// ML-DSA-44 and ML-DSA-87 vaults of the same seed have different addresses.
#[cfg(feature = "syscall")]
#[test]
fn mldsa87_vault_address_is_distinct() {
    let k = key87(42);
    let (a87, _) = vix::vault_address(&crate::ID, 87, &k.pk);
    let (a44, _) = vix::vault_address(&crate::ID, 44, &k.pk);
    assert_ne!(a87, a44);
}

/// The default (built-in verifier) build has no ML-DSA-87 support.
#[cfg(not(feature = "syscall"))]
#[test]
fn mldsa87_unsupported_without_syscall() {
    init();
    assert!(!is_supported(87));
    assert!(!is_supported(65));
    assert!(public_key_size(87).is_err());
    let pk = vec![1u8; 2592];
    let payer = Acct::new(Pubkey::new_unique(), true, true, SYSTEM, 10_000_000_000);
    let (vault_key, _) = vix::vault_address(&crate::ID, 87, &pk);
    let mut env = Env {
        payer,
        vault: Acct::new(vault_key, false, true, SYSTEM, 0),
        cluster: vix::cluster_id(CLUSTER_NAME),
    };
    let ix = vix::create(&crate::ID, &env.payer.key, 87, &pk);
    assert_eq!(
        env.exec(&ix, &mut []),
        custom(VaultError::UnsupportedParameterSet)
    );
}

/// An ML-DSA-87 vault created by the `syscall` build cannot be used by the
/// default build: every instruction on it fails with UnsupportedParameterSet,
/// so the funds stay frozen until the `syscall` build is deployed again
/// (README: once an ML-DSA-87 vault exists the program must stay on the
/// `syscall` build).
#[cfg(not(feature = "syscall"))]
#[test]
fn mldsa87_vault_frozen_in_default_build() {
    init();
    let pk = vec![1u8; 2592];
    let (vault_key, bump) = vix::vault_address(&crate::ID, 87, &pk);
    let mut vault = Acct::new(vault_key, false, true, crate::ID, 5_000_000_000);
    // The account as the syscall build's Create leaves it (5,312 bytes).
    let mut data = vec![0u8; 5312];
    data[crate::state::OFF_VERSION] = crate::state::VERSION;
    data[crate::state::OFF_PARAMETER_SET] = 87;
    data[crate::state::OFF_BUMP] = bump;
    data[crate::state::OFF_PUBKEY..crate::state::OFF_PUBKEY + 2592].copy_from_slice(&pk);
    vault.data = data;
    let mut env = Env {
        payer: Acct::new(Pubkey::new_unique(), true, true, SYSTEM, 10_000_000_000),
        vault,
        cluster: vix::cluster_id(CLUSTER_NAME),
    };
    let unsupported = custom(VaultError::UnsupportedParameterSet);
    assert_eq!(
        env.exec(&vix::prepare(&crate::ID, &vault_key, 0b11), &mut []),
        unsupported
    );
    assert_eq!(
        env.exec(&vix::revert_rotate(&crate::ID, &vault_key), &mut []),
        unsupported
    );
    let mut dest = Acct::new(Pubkey::new_unique(), false, true, SYSTEM, 0);
    let ix = vix::transfer(
        &crate::ID,
        &env.payer.key,
        &vault_key,
        &dest.key,
        1_000_000_000,
        &vix::Extra {
            signature: Some(vec![0u8; 4627]),
            hybrid_signers: vec![],
            valid_until_slot: VALID_UNTIL,
        },
    );
    assert_eq!(env.exec(&ix, std::slice::from_mut(&mut dest)), unsupported);
    assert_eq!(env.vault.lamports, 5_000_000_000);
    assert_eq!(dest.lamports, 0);
}
