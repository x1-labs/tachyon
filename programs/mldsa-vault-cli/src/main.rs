//! End-to-end localnet driver for the ML-DSA vault program.
//!
//! ```text
//! mldsa-vault-e2e --url http://127.0.0.1:38899 --out-dir DIR [--program-id ID] [--cu-limit N]
//!                 [--cluster NAME (default x1-localnet)] [--rollback create|finish]
//!                 [--scenario full|mldsa87] [--tx-8k on|off] [--mldsa87-gate on|off]
//! ```
//!
//! `--tx-8k` / `--mldsa87-gate` state whether the validator has
//! `enable_tx_v1_8k` / `enable_mldsa_87` active (default on); they set the
//! expected outcome of the steps that depend on them. `--scenario mldsa87`
//! runs the ML-DSA-87 vault scenario ([`mldsa87_scenario`]) and needs the
//! program's `--features syscall` build.
//!
//! Generates throwaway keys, airdrops a throwaway Ed25519 fee payer, and runs
//! the scenario below with real v1 transactions (sent with skipPreflight so
//! that expected failures land on chain and can be inspected). Writes
//! `results.json` and `RESULTS.md` to `--out-dir`.
//!
//! 1. create a vault for ML-DSA key A, fund it
//! 2. transfer XNT out with a valid ML-DSA signature
//! 3. bad signature / other key / swapped destination / signature for another
//!    cluster id -> rejected
//! 4. replay of the step-2 instruction (new tx, same ML-DSA sig) -> rejected;
//!    expired action, replay of a failed action after expiry, validity
//!    window > 216,000 slots -> rejected;
//!    Cancel consumes the nonce and voids an outstanding signature
//! 5. rotate A -> B (pending); revert too early rejected; old key rejected,
//!    new key accepted (confirms); revert after confirmation rejected
//! 6. hybrid policy (Ed25519 H + ML-DSA): without H rejected, with H accepted
//! 7. SPL token transfer out of a vault-owned token account; swapped source
//!    token account and source == destination rejected; replay rejected
//! 8. precompile-introspection mode: does not fit in 4096 bytes; with
//!    `--tx-8k on` (enable_tx_v1_8k, the default) it lands and succeeds
//! 9. rotation to a corrupted public key: cannot be confirmed, stays
//!    revertible (RevertRotate before the window rejected)
//!
//! Messages are signed with `cluster_id(--cluster)` derived locally; the
//! driver refuses to sign (exit 1) if the vault's stored cluster id differs.
//!
//! Every failing step must fail with the expected program error
//! (`Custom(n)`) or RPC rejection, balances are checked after every transfer,
//! and the process exits non-zero unless every step passed.

use {
    base64::{Engine, engine::general_purpose::STANDARD as B64},
    ml_dsa::{KeyExport, MlDsa44, MlDsa87, SigningKey},
    rand::RngCore,
    serde_json::{Value, json},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        str::FromStr,
        time::{Duration, Instant},
    },
    x1_mldsa_vault::{instruction as vix, state},
};

const LAMPORTS_PER_XNT: u64 = 1_000_000_000;
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SYSTEM: Pubkey = Pubkey::new_from_array([0; 32]);
const MLDSA_PRECOMPILE: &str = "MLDSASigVerify11111111111111111111111111111";

struct Rpc {
    url: String,
}

impl Rpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = ureq::post(&self.url)
            .send_json(body)
            .map_err(|e| format!("{method}: {e}"))?
            .into_json()
            .map_err(|e| format!("{method}: {e}"))?;
        if let Some(err) = resp.get("error") {
            return Err(err.to_string());
        }
        Ok(resp["result"].clone())
    }

    fn blockhash(&self) -> Hash {
        let r = self
            .call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))
            .unwrap();
        Hash::from_str(r["value"]["blockhash"].as_str().unwrap()).unwrap()
    }

    fn rent(&self, size: usize) -> u64 {
        self.call("getMinimumBalanceForRentExemption", json!([size]))
            .unwrap()
            .as_u64()
            .unwrap()
    }

    fn balance(&self, key: &Pubkey) -> u64 {
        self.call(
            "getBalance",
            json!([key.to_string(), {"commitment": "confirmed"}]),
        )
        .unwrap()["value"]
            .as_u64()
            .unwrap()
    }

    fn account_data(&self, key: &Pubkey) -> Option<Vec<u8>> {
        let r = self
            .call(
                "getAccountInfo",
                json!([key.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
            )
            .unwrap();
        if r["value"].is_null() {
            return None;
        }
        Some(B64.decode(r["value"]["data"][0].as_str().unwrap()).unwrap())
    }

    fn wait(&self, sig: &str) -> Value {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            let r = self
                .call(
                    "getSignatureStatuses",
                    json!([[sig], {"searchTransactionHistory": true}]),
                )
                .unwrap();
            let st = &r["value"][0];
            if !st.is_null()
                && matches!(
                    st["confirmationStatus"].as_str(),
                    Some("confirmed") | Some("finalized")
                )
            {
                return st.clone();
            }
            std::thread::sleep(Duration::from_millis(400));
        }
        panic!("timeout waiting for {sig}");
    }
}

#[derive(Clone)]
enum MlDsaSk {
    L44(Box<SigningKey<MlDsa44>>),
    L87(Box<SigningKey<MlDsa87>>),
}

/// A throwaway ML-DSA key (ML-DSA-44, or ML-DSA-87 for `--scenario mldsa87`).
#[derive(Clone)]
struct MlDsaKey {
    sk: MlDsaSk,
    pk: Vec<u8>,
}

impl MlDsaKey {
    fn random() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self::from_seed(seed)
    }
    fn random87() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let sk = SigningKey::<MlDsa87>::from_seed(&seed.into());
        let pk = sk.as_ref().to_bytes().to_vec();
        Self {
            sk: MlDsaSk::L87(Box::new(sk)),
            pk,
        }
    }
    fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let pk = sk.as_ref().to_bytes().to_vec();
        Self {
            sk: MlDsaSk::L44(Box::new(sk)),
            pk,
        }
    }
    /// Parameter set byte (44 or 87).
    fn level(&self) -> u8 {
        match self.sk {
            MlDsaSk::L44(_) => state::PARAMETER_SET_ML_DSA_44,
            MlDsaSk::L87(_) => state::PARAMETER_SET_ML_DSA_87,
        }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match &self.sk {
            MlDsaSk::L44(sk) => sk
                .expanded_key()
                .sign_deterministic(msg, &[])
                .unwrap()
                .encode()
                .to_vec(),
            MlDsaSk::L87(sk) => sk
                .expanded_key()
                .sign_deterministic(msg, &[])
                .unwrap()
                .encode()
                .to_vec(),
        }
    }
}

/// Expected outcome of a transaction.
#[derive(Clone, Copy, Debug)]
enum Expect {
    Ok,
    /// Lands on chain and fails with `InstructionError(_, Custom(n))`.
    Custom(u32),
    /// Refused by RPC before execution (e.g. larger than 4096 bytes).
    RpcRejected,
    /// Lands on chain and fails with any transaction error (e.g. a precompile
    /// instruction the validator rejects).
    TxFailed,
}

impl Expect {
    fn label(self) -> String {
        match self {
            Expect::Ok => "ok".into(),
            Expect::Custom(n) => format!("Custom({n})"),
            Expect::RpcRejected => "rpc rejected".into(),
            Expect::TxFailed => "tx error".into(),
        }
    }
}

// Vault error codes (x1_mldsa_vault::error::VaultError).
const E_ALREADY_INITIALIZED: u32 = 3;
const E_SIGNATURE_INVALID: u32 = 5;
const E_HYBRID_SIGNER_MISSING: u32 = 7;
const E_INVALID_ACCOUNT: u32 = 10;
const E_INSUFFICIENT_FUNDS: u32 = 8;
const E_CACHE_NOT_READY: u32 = 13;
const E_EXPIRED: u32 = 15;
const E_REVERT_TOO_EARLY: u32 = 16;
const E_NO_PENDING_ROTATION: u32 = 17;
const E_VALIDITY_TOO_LONG: u32 = 19;
const E_INVALID_INSTRUCTION: u32 = 0;
const E_SYSCALL_FAILED: u32 = 12;

struct Ctx {
    rpc: Rpc,
    program: Pubkey,
    cu_limit: u32,
    /// Cluster the user selected (`--cluster`); the signing cluster id is
    /// derived from it locally, never read from the account.
    cluster_name: String,
    payer: Keypair,
    results: Vec<Value>,
    /// `valid_until_slot` of the most recent [`Ctx::until`] call.
    vu: u64,
}

/// Validity window of signed actions (slots after the current slot).
const VALID_SLOTS: u64 = 600;
const _: () = assert!(VALID_SLOTS <= vix::MAX_VALIDITY_SLOTS);

/// Client-side rule (same bound as the program): refuse to sign a
/// `valid_until_slot` in the past or more than `MAX_VALIDITY_SLOTS` ahead of
/// the current slot.
fn client_window_ok(current_slot: u64, valid_until_slot: u64) -> bool {
    valid_until_slot >= current_slot && valid_until_slot - current_slot <= vix::MAX_VALIDITY_SLOTS
}

/// The message to sign for an action, or an error if `valid_until_slot` is
/// outside the client window relative to `current_slot`. Every signing path of
/// the driver goes through [`checked_message`] (the only exception is the e2e
/// step that deliberately plays a buggy client to show the program's check).
/// Note: `current_slot` comes from the same RPC as everything else, so this is
/// a guard against client bugs, not against a lying RPC.
fn try_checked_message(
    current_slot: u64,
    cluster: &[u8; 32],
    vault: &Pubkey,
    nonce: u64,
    valid_until_slot: u64,
    tag: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if !client_window_ok(current_slot, valid_until_slot) {
        return Err(format!(
            "valid_until_slot {valid_until_slot} outside [{current_slot}, {current_slot} + {}]",
            vix::MAX_VALIDITY_SLOTS
        ));
    }
    Ok(vix::signed_message(
        cluster,
        vault,
        nonce,
        valid_until_slot,
        tag,
        payload,
    ))
}

/// [`try_checked_message`]; refuses to sign (exit 1) on a bad window.
fn checked_message(
    current_slot: u64,
    cluster: &[u8; 32],
    vault: &Pubkey,
    nonce: u64,
    valid_until_slot: u64,
    tag: u8,
    payload: &[u8],
) -> Vec<u8> {
    try_checked_message(
        current_slot,
        cluster,
        vault,
        nonce,
        valid_until_slot,
        tag,
        payload,
    )
    .unwrap_or_else(|e| {
        println!("refusing to sign: {e}");
        std::process::exit(1)
    })
}

impl Ctx {
    /// Build, sign and send a v1 transaction; record the outcome.
    fn send(
        &mut self,
        step: &str,
        expect: Expect,
        ixs: &[Instruction],
        extra_signers: &[&Keypair],
    ) -> bool {
        // v1 configs default to zero limits: set CU and loaded-data limits explicitly.
        let vault_ix = ixs.iter().any(|ix| ix.program_id == self.program);
        let config = v1::TransactionConfig::empty()
            .with_compute_unit_limit(if vault_ix { self.cu_limit } else { 200_000 })
            .with_loaded_accounts_data_size_limit(4 * 1024 * 1024);
        let msg = v1::Message::try_compile_with_config(
            &self.payer.pubkey(),
            ixs,
            self.rpc.blockhash(),
            config,
        )
        .unwrap();
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra_signers);
        let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &signers).unwrap();
        let wire = wincode::serialize(&tx).unwrap();
        let size = wire.len();
        let sent = self.rpc.call(
            "sendTransaction",
            json!([B64.encode(&wire), {"encoding": "base64", "skipPreflight": true, "maxRetries": 5}]),
        );
        let mut rec = json!({"step": step, "expect": expect.label(), "size": size});
        let mut rpc_rejected = false;
        let ok = match sent {
            Err(e) => {
                rec["ok"] = json!(false);
                rec["err"] = json!(format!("rpc rejected: {e}"));
                rpc_rejected = true;
                false
            }
            Ok(sig) => {
                let sig = sig.as_str().unwrap().to_string();
                let st = self.rpc.wait(&sig);
                rec["signature"] = json!(sig);
                rec["slot"] = st["slot"].clone();
                let ok = st["err"].is_null();
                rec["ok"] = json!(ok);
                if !ok {
                    rec["err"] = st["err"].clone();
                }
                match self.rpc.call(
                    "getTransaction",
                    json!([sig, {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1}]),
                ) {
                    Ok(t) if !t.is_null() => {
                        rec["cu"] = t["meta"]["computeUnitsConsumed"].clone();
                        rec["fee"] = t["meta"]["fee"].clone();
                        let logs = t["meta"]["logMessages"].as_array().cloned().unwrap_or_default();
                        rec["logs"] = json!(logs);
                    }
                    Ok(_) => rec["getTransaction"] = json!("null"),
                    Err(e) => rec["getTransaction"] = json!(format!("error: {e}")),
                }
                ok
            }
        };
        let custom = rec["err"]["InstructionError"][1]["Custom"].as_u64();
        let pass = match expect {
            Expect::Ok => ok,
            Expect::Custom(n) => !ok && custom == Some(n as u64),
            Expect::RpcRejected => rpc_rejected,
            Expect::TxFailed => !ok && !rpc_rejected,
        };
        rec["pass"] = json!(pass);
        println!(
            "{} {:<44} size={:<5} ok={:<5} cu={} fee={} sig={} err={}",
            if pass { "PASS" } else { "FAIL" },
            step,
            size,
            ok,
            rec["cu"],
            rec["fee"],
            rec["signature"].as_str().unwrap_or("-"),
            rec.get("err").map(|e| e.to_string()).unwrap_or_default()
        );
        self.results.push(rec);
        ok
    }

    /// Fill the vault's on-chain key cache (permissionless `Prepare`).
    fn prepare(&mut self, vault: &Pubkey, when: &str) {
        for (mask, label) in [(0b0011u8, "rows 0-1"), (0b1100u8, "rows 2-3")] {
            let ix = vix::prepare(&self.program, vault, mask);
            self.send(
                &format!("prepare key cache {label} ({when})"),
                Expect::Ok,
                &[ix],
                &[],
            );
        }
    }

    /// Record a state check (no transaction) as a result row.
    fn check(&mut self, step: &str, pass: bool, detail: String) {
        println!(
            "{} {:<44} {detail}",
            if pass { "PASS" } else { "FAIL" },
            step
        );
        self.results
            .push(json!({"step": step, "expect": "check", "check": detail, "pass": pass}));
    }

    /// The cluster id to sign with: `cluster_id(--cluster)`, derived locally,
    /// and only if the vault's stored id matches (recorded as a check row).
    /// Refuses to sign (exits non-zero) on a mismatch: the account data comes
    /// from an RPC node that may be hostile or on another cluster.
    fn signing_cluster(&mut self, vault: &Pubkey) -> [u8; 32] {
        let d = self.rpc.account_data(vault).expect("vault missing");
        let r = vix::signing_cluster_id(&d, &self.cluster_name);
        let detail = format!(
            "expected cluster_id({:?}) = {}, check {:?}",
            self.cluster_name,
            Hash::new_from_array(vix::cluster_id(&self.cluster_name)),
            r.as_ref().map(|_| "ok")
        );
        self.check(
            &format!("vault cluster id == --cluster {}", self.cluster_name),
            r.is_ok(),
            detail,
        );
        match r {
            Ok(id) => id,
            Err(e) => {
                println!("refusing to sign: vault cluster mismatch: {e:?}");
                std::process::exit(1);
            }
        }
    }

    /// Show that the guard refuses a cluster other than the selected one
    /// (what a wallet set to another cluster would do with this vault).
    fn check_refuses_other_cluster(&mut self, vault: &Pubkey) {
        let other = if self.cluster_name == "x1-mainnet" {
            "x1-testnet"
        } else {
            "x1-mainnet"
        };
        let d = self.rpc.account_data(vault).expect("vault missing");
        let r = vix::signing_cluster_id(&d, other);
        self.check(
            &format!("client set to {other} refuses to sign"),
            matches!(r, Err(vix::ClusterCheckError::Mismatch { .. })),
            format!(
                "signing_cluster_id(vault, {other:?}) = {:?}",
                r.map(|_| "ok").map_err(|_| "Mismatch")
            ),
        );
    }

    fn slot(&self) -> u64 {
        self.rpc
            .call("getSlot", json!([{"commitment": "processed"}]))
            .expect("getSlot")
            .as_u64()
            .unwrap()
    }

    /// Fresh `valid_until_slot` (current slot + [`VALID_SLOTS`]); also kept
    /// in `self.vu` for the instruction data.
    fn until(&mut self) -> u64 {
        // Within the cap by construction (compile-time check on
        // VALID_SLOTS); `checked_message` enforces it on every signing path.
        self.vu = self.slot() + VALID_SLOTS;
        self.vu
    }

    /// Wait until the cluster is past `slot`.
    fn wait_past(&self, slot: u64) {
        while self.slot() <= slot + 1 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    fn vault_nonce(&self, vault: &Pubkey) -> u64 {
        let d = self.rpc.account_data(vault).expect("vault missing");
        state::read_u64(&d, state::OFF_NONCE)
    }
}

/// A Transfer signed by `key` at the vault's current nonce, valid until
/// `valid_until_slot`.
#[allow(clippy::too_many_arguments)]
fn signed_transfer(
    cx: &Ctx,
    cluster: &[u8; 32],
    vault: &Pubkey,
    key: &MlDsaKey,
    dest: &Pubkey,
    lamports: u64,
    valid_until_slot: u64,
) -> Instruction {
    let msg = checked_message(
        cx.slot(),
        cluster,
        vault,
        cx.vault_nonce(vault),
        valid_until_slot,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(dest, lamports),
    );
    vix::transfer(
        &cx.program,
        &cx.payer.pubkey(),
        vault,
        dest,
        lamports,
        &vix::Extra {
            valid_until_slot,
            signature: Some(key.sign(&msg)),
            ..Default::default()
        },
    )
}

/// A Cancel signed by `key` at the vault's current nonce.
fn signed_cancel(cx: &mut Ctx, cluster: &[u8; 32], vault: &Pubkey, key: &MlDsaKey) -> Instruction {
    let vu = cx.until();
    let msg = checked_message(
        cx.slot(),
        cluster,
        vault,
        cx.vault_nonce(vault),
        vu,
        vix::TAG_CANCEL,
        &[],
    );
    vix::cancel(
        &cx.program,
        &cx.payer.pubkey(),
        vault,
        &vix::Extra {
            valid_until_slot: vu,
            signature: Some(key.sign(&msg)),
            ..Default::default()
        },
    )
}

/// `rotation_pending` flag of the vault.
fn rotation_pending(cx: &Ctx, vault: &Pubkey) -> bool {
    let d = cx.rpc.account_data(vault).unwrap();
    let pk_len = state::public_key_size(d[state::OFF_PARAMETER_SET]).unwrap();
    d[state::off_rotation_pending(pk_len)] != 0
}

fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut d = 2u32.to_le_bytes().to_vec();
    d.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data: d,
    }
}

fn system_create(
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
    Instruction {
        program_id: SYSTEM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, true)],
        data: d,
    }
}

/// ML-DSA precompile instruction with everything inline (as in #62's
/// `new_mldsa_instruction_with_signature`, empty context).
fn mldsa_precompile_ix(pk: &[u8], sig: &[u8], msg: &[u8]) -> Instruction {
    mldsa_precompile_ix_level(44, pk, sig, msg)
}

/// [`mldsa_precompile_ix`] for parameter set `level` (44 or 87).
fn mldsa_precompile_ix_level(level: u8, pk: &[u8], sig: &[u8], msg: &[u8]) -> Instruction {
    let start = 2 + 22;
    let sig_off = start;
    let pk_off = sig_off + sig.len();
    let msg_off = pk_off + pk.len();
    let mut d = vec![1u8, 0];
    let mut off = vec![level, 0];
    for v in [
        sig_off as u16,
        u16::MAX,
        pk_off as u16,
        u16::MAX,
        msg_off as u16,
        msg.len() as u16,
        u16::MAX,
        0,
        0,
        u16::MAX,
    ] {
        off.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(&off);
    d.extend_from_slice(sig);
    d.extend_from_slice(pk);
    d.extend_from_slice(msg);
    Instruction {
        program_id: Pubkey::from_str(MLDSA_PRECOMPILE).unwrap(),
        accounts: vec![],
        data: d,
    }
}

fn main() {
    let mut url = "http://127.0.0.1:38899".to_string();
    let mut out_dir = ".".to_string();
    let mut program = x1_mldsa_vault::ID.to_string();
    // Compute-unit limit for vault transactions (built-in verifier needs up to
    // ~1.07M for RotateKey; the syscall build ~20k).
    let mut cu_limit: u32 = 1_400_000;
    // `--rollback create|finish`: two-phase check of switching the program
    // from the `syscall` build back to the built-in verifier (see `rollback`).
    let mut rollback: Option<String> = None;
    // Cluster the vault program was built for (X1_MLDSA_VAULT_CLUSTER).
    let mut cluster_name = "x1-localnet".to_string();
    // Expected validator gates (they change the expected outcome of steps):
    // `--tx-8k on|off` (enable_tx_v1_8k), `--mldsa87-gate on|off`
    // (enable_mldsa_87).
    let mut tx_8k = true;
    let mut mldsa87_gate = true;
    // `--scenario full` (ML-DSA-44, default) or `mldsa87` (ML-DSA-87 vault;
    // needs the `--features syscall` program build).
    let mut scenario = "full".to_string();
    let on_off = |v: &str| match v {
        "on" => true,
        "off" => false,
        _ => panic!("expected on|off, got {v}"),
    };
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--url" => url = args[i + 1].clone(),
            "--out-dir" => out_dir = args[i + 1].clone(),
            "--program-id" => program = args[i + 1].clone(),
            "--cu-limit" => cu_limit = args[i + 1].parse().expect("--cu-limit"),
            "--rollback" => rollback = Some(args[i + 1].clone()),
            "--cluster" => cluster_name = args[i + 1].clone(),
            "--tx-8k" => tx_8k = on_off(&args[i + 1]),
            "--mldsa87-gate" => mldsa87_gate = on_off(&args[i + 1]),
            "--scenario" => scenario = args[i + 1].clone(),
            a => panic!("unknown arg {a}"),
        }
        i += 2;
    }
    let program = Pubkey::from_str(&program).unwrap();
    let rpc = Rpc { url: url.clone() };
    let payer = Keypair::new();
    let sig = rpc
        .call(
            "requestAirdrop",
            json!([payer.pubkey().to_string(), 100 * LAMPORTS_PER_XNT]),
        )
        .expect("airdrop");
    rpc.wait(sig.as_str().unwrap());
    println!("fee payer (throwaway Ed25519): {}", payer.pubkey());
    let mut cx = Ctx {
        rpc,
        program,
        cu_limit,
        cluster_name,
        payer,
        results: vec![],
        vu: 0,
    };
    let fp = cx.payer.pubkey();
    if let Some(phase) = rollback {
        return rollback_check(&mut cx, &phase, &out_dir);
    }
    match scenario.as_str() {
        "full" => {}
        "mldsa87" => return mldsa87_scenario(&mut cx, &url, &out_dir, tx_8k, mldsa87_gate),
        other => panic!("unknown --scenario {other} (full | mldsa87)"),
    }

    // ---- 1. create + fund ----
    let key_a = MlDsaKey::random();
    let (vault, _bump) = vix::vault_address(&program, 44, &key_a.pk);
    println!("vault PDA: {vault}");
    cx.send(
        "create vault (key A)",
        Expect::Ok,
        &[vix::create(&program, &fp, 44, &key_a.pk)],
        &[],
    );
    cx.prepare(&vault, "after create");
    let cluster = cx.signing_cluster(&vault);
    cx.check_refuses_other_cluster(&vault);
    cx.send(
        "fund vault 10 XNT (system transfer)",
        Expect::Ok,
        &[system_transfer(&fp, &vault, 10 * LAMPORTS_PER_XNT)],
        &[],
    );
    cx.send(
        "create again (already initialized)",
        Expect::Custom(E_ALREADY_INITIALIZED),
        &[vix::create(&program, &fp, 44, &key_a.pk)],
        &[],
    );

    // ---- 2. valid transfer ----
    let dest = Keypair::new().pubkey();
    let amount = LAMPORTS_PER_XNT;
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let good_sig = key_a.sign(&msg);
    let good_ix = vix::transfer(
        &program,
        &fp,
        &vault,
        &dest,
        amount,
        &vix::Extra {
            valid_until_slot: cx.vu,
            signature: Some(good_sig.clone()),
            ..Default::default()
        },
    );
    cx.send(
        "transfer 1 XNT, valid ML-DSA sig (nonce 0)",
        Expect::Ok,
        std::slice::from_ref(&good_ix),
        &[],
    );
    let dest_bal = cx.rpc.balance(&dest);
    cx.check(
        "destination received exactly 1 XNT",
        dest_bal == amount,
        format!("destination balance {dest_bal}"),
    );

    // ---- 3. bad signature ----
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let mut bad = key_a.sign(&msg);
    bad[100] ^= 0x01;
    cx.send(
        "transfer, tampered ML-DSA sig",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(bad),
                ..Default::default()
            },
        )],
        &[],
    );
    // Wrong key signs the right message.
    let key_x = MlDsaKey::random();
    cx.send(
        "transfer, sig by a different ML-DSA key",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_x.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    // Destination swapped after signing.
    let other_dest = Keypair::new().pubkey();
    cx.send(
        "transfer, valid sig but destination swapped",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &other_dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );

    // Signed for another cluster (same vault address, nonce and action):
    // what a signature observed on testnet would look like here.
    let testnet_msg = checked_message(
        cx.slot(),
        &vix::cluster_id("x1-testnet"),
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    cx.send(
        "transfer signed for cluster x1-testnet",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_a.sign(&testnet_msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    let bal = cx.rpc.balance(&dest);
    cx.check(
        "rejected transfers moved nothing",
        bal == amount && cx.vault_nonce(&vault) == 1,
        format!(
            "destination balance {bal}, nonce {}",
            cx.vault_nonce(&vault)
        ),
    );

    // ---- 4. replay ----
    // Same vault instruction (nonce-0 signature) in a new transaction: a
    // fresh fee payer makes the tx signature differ, so it is not deduped.
    let relayer = Keypair::new();
    cx.send(
        "fund relayer (second throwaway fee payer)",
        Expect::Ok,
        &[system_transfer(&fp, &relayer.pubkey(), LAMPORTS_PER_XNT)],
        &[],
    );
    let mut replay_ix = good_ix.clone();
    replay_ix.accounts[0] = AccountMeta::new(relayer.pubkey(), true);
    let main_payer = std::mem::replace(&mut cx.payer, relayer);
    cx.send(
        "replay nonce-0 transfer (relayer fee payer)",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[replay_ix],
        &[],
    );
    let relayer = std::mem::replace(&mut cx.payer, main_payer);

    // A legitimate transfer paid by the relayer (fee payer holds no vault funds).
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let ix = vix::transfer(
        &program,
        &relayer.pubkey(),
        &vault,
        &dest,
        amount,
        &vix::Extra {
            valid_until_slot: cx.vu,
            signature: Some(key_a.sign(&msg)),
            ..Default::default()
        },
    );
    let main_payer = std::mem::replace(&mut cx.payer, relayer);
    cx.send(
        "transfer 1 XNT paid by relayer (nonce 1)",
        Expect::Ok,
        &[ix],
        &[],
    );
    cx.payer = main_payer;

    // ---- 4b. expiry and Cancel (round 4) ----
    // Expired: signed with a short window, submitted after it.
    let short = cx.slot() + 3;
    let ix = signed_transfer(&cx, &cluster, &vault, &key_a, &dest, amount, short);
    cx.wait_past(short);
    cx.send(
        "transfer submitted after valid_until_slot",
        Expect::Custom(E_EXPIRED),
        &[ix],
        &[],
    );
    // A failed action stays valid only until it expires: it cannot be
    // replayed later once it would succeed.
    let too_much = 1_000 * LAMPORTS_PER_XNT;
    let short = cx.slot() + 10;
    let failed_ix = signed_transfer(&cx, &cluster, &vault, &key_a, &dest, too_much, short);
    cx.send(
        "transfer 1000 XNT (more than the vault holds)",
        Expect::Custom(E_INSUFFICIENT_FUNDS),
        std::slice::from_ref(&failed_ix),
        &[],
    );
    let n_before = cx.vault_nonce(&vault);
    cx.wait_past(short);
    cx.send(
        "replay of the failed transfer after expiry",
        Expect::Custom(E_EXPIRED),
        &[failed_ix],
        &[],
    );
    // Validity window cap (round 5): what a buggy client, or one fed a far
    // too high slot by its RPC, would sign. The driver's own guard refuses
    // it (`client_window_ok`); the program refuses it too.
    let far = cx.slot() + vix::MAX_VALIDITY_SLOTS + 1_000;
    let refused = !client_window_ok(cx.slot(), far);
    cx.check(
        "client refuses a window > MAX_VALIDITY_SLOTS",
        refused,
        format!(
            "client_window_ok(slot, slot + {}) = {}",
            vix::MAX_VALIDITY_SLOTS + 1_000,
            !refused
        ),
    );
    let msg = vix::signed_message(
        &cluster,
        &vault,
        cx.vault_nonce(&vault),
        far,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    cx.send(
        "transfer signed with valid_until > slot + 216000",
        Expect::Custom(E_VALIDITY_TOO_LONG),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: far,
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    // Cancel voids an outstanding signature at the current nonce.
    let vu = cx.until();
    let outstanding = signed_transfer(&cx, &cluster, &vault, &key_a, &dest, amount, vu);
    let vault_bal = cx.rpc.balance(&vault);
    let ix = signed_cancel(&mut cx, &cluster, &vault, &key_a);
    cx.send("cancel nonce (signed by A)", Expect::Ok, &[ix], &[]);
    let (n_after, vault_bal_after) = (cx.vault_nonce(&vault), cx.rpc.balance(&vault));
    cx.check(
        "cancel consumed the nonce and moved nothing",
        n_before == n_after - 1 && vault_bal_after == vault_bal,
        format!("nonce {n_before} -> {n_after}, vault balance {vault_bal} -> {vault_bal_after}"),
    );
    cx.send(
        "outstanding transfer after cancel",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[outstanding],
        &[],
    );

    // ---- 5. rotate ----
    let key_b = MlDsaKey::random();
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_ROTATE_KEY,
        &vix::rotate_payload(44, &key_b.pk),
    );
    cx.send(
        "rotate key A -> B (signed by A)",
        Expect::Ok,
        &[vix::rotate_key(
            &program,
            &fp,
            &vault,
            44,
            &key_b.pk,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.prepare(&vault, "after rotation");
    let pending = rotation_pending(&cx, &vault);
    cx.check(
        "rotation pending until B confirms",
        pending,
        format!("rotation_pending {pending}"),
    );
    cx.send(
        "revert rotation before the window",
        Expect::Custom(E_REVERT_TOO_EARLY),
        &[vix::revert_rotate(&program, &vault)],
        &[],
    );
    let d = cx.rpc.account_data(&vault).unwrap();
    assert!(
        d[state::OFF_PUBKEY..state::OFF_PUBKEY + 1312] == key_b.pk[..],
        "vault key was not rotated to B"
    );
    println!(
        "  after rotation: vault address unchanged ({vault}), rotation={}, nonce={}",
        state::read_u64(&d, state::OFF_ROTATION),
        state::read_u64(&d, state::OFF_NONCE)
    );
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    cx.send(
        "transfer signed by OLD key A after rotation",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.send(
        "transfer signed by NEW key B (confirms rotation)",
        Expect::Ok,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_b.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );

    let pending = rotation_pending(&cx, &vault);
    cx.check(
        "rotation confirmed by B's signature",
        !pending,
        format!("rotation_pending {pending}"),
    );
    cx.send(
        "revert rotation after confirmation",
        Expect::Custom(E_NO_PENDING_ROTATION),
        &[vix::revert_rotate(&program, &vault)],
        &[],
    );

    // ---- 6. hybrid ----
    let hybrid = Keypair::new();
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(1, &hybrid.pubkey()),
    );
    cx.send(
        "set policy hybrid (B signs, Ed25519 H co-signs)",
        Expect::Ok,
        &[vix::set_policy(
            &program,
            &fp,
            &vault,
            1,
            &hybrid.pubkey(),
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_b.sign(&msg)),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let sig_b = key_b.sign(&msg);
    cx.send(
        "hybrid: transfer with ML-DSA only (no Ed25519)",
        Expect::Custom(E_HYBRID_SIGNER_MISSING),
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(sig_b.clone()),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.send(
        "hybrid: transfer with ML-DSA + Ed25519 H",
        Expect::Ok,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(sig_b),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(0, &Pubkey::default()),
    );
    cx.send(
        "set policy back to ML-DSA only (B + H)",
        Expect::Ok,
        &[vix::set_policy(
            &program,
            &fp,
            &vault,
            0,
            &Pubkey::default(),
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_b.sign(&msg)),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );

    // ---- 7. SPL token ----
    let token_program = Pubkey::from_str(TOKEN_PROGRAM).unwrap();
    let mint = Keypair::new();
    let vault_token = Keypair::new();
    let vault_token2 = Keypair::new();
    let dest_token = Keypair::new();
    let recipient = Keypair::new().pubkey();
    let mint_rent = cx.rpc.rent(82);
    let acct_rent = cx.rpc.rent(165);
    let mut init_mint = vec![20u8, 6];
    init_mint.extend_from_slice(fp.as_ref());
    init_mint.push(0);
    let init_account = |acct: &Pubkey, owner: &Pubkey| {
        let mut d = vec![18u8];
        d.extend_from_slice(owner.as_ref());
        Instruction {
            program_id: token_program,
            accounts: vec![
                AccountMeta::new(*acct, false),
                AccountMeta::new_readonly(mint.pubkey(), false),
            ],
            data: d,
        }
    };
    let mut mint_to = vec![7u8];
    mint_to.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    let token_ok = cx.send(
        "token setup: mint + 2 vault token accts + dest acct + mint_to",
        Expect::Ok,
        &[
            system_create(&fp, &mint.pubkey(), mint_rent, 82, &token_program),
            Instruction {
                program_id: token_program,
                accounts: vec![AccountMeta::new(mint.pubkey(), false)],
                data: init_mint,
            },
            system_create(&fp, &vault_token.pubkey(), acct_rent, 165, &token_program),
            init_account(&vault_token.pubkey(), &vault),
            system_create(&fp, &vault_token2.pubkey(), acct_rent, 165, &token_program),
            init_account(&vault_token2.pubkey(), &vault),
            system_create(&fp, &dest_token.pubkey(), acct_rent, 165, &token_program),
            init_account(&dest_token.pubkey(), &recipient),
            Instruction {
                program_id: token_program,
                accounts: vec![
                    AccountMeta::new(mint.pubkey(), false),
                    AccountMeta::new(vault_token.pubkey(), false),
                    AccountMeta::new_readonly(fp, true),
                ],
                data: mint_to.clone(),
            },
            Instruction {
                program_id: token_program,
                accounts: vec![
                    AccountMeta::new(mint.pubkey(), false),
                    AccountMeta::new(vault_token2.pubkey(), false),
                    AccountMeta::new_readonly(fp, true),
                ],
                data: mint_to,
            },
        ],
        &[&mint, &vault_token, &vault_token2, &dest_token],
    );
    let token_balance = |cx: &Ctx, acct: &Pubkey| -> u64 {
        let d = cx.rpc.account_data(acct).unwrap();
        u64::from_le_bytes(d[64..72].try_into().unwrap())
    };
    if token_ok {
        let amount = 250_000_000u64;
        let n = cx.vault_nonce(&vault);
        let payload = vix::transfer_token_payload(
            &token_program,
            &mint.pubkey(),
            &vault_token.pubkey(),
            &dest_token.pubkey(),
            amount,
        );
        let msg = checked_message(
            cx.slot(),
            &cluster,
            &vault,
            n,
            cx.until(),
            vix::TAG_TRANSFER_TOKEN,
            &payload,
        );
        let vu = cx.vu;
        let sig = key_b.sign(&msg);
        let token_ix = |source: &Pubkey, dest: &Pubkey| {
            vix::transfer_token(
                &program,
                &fp,
                &vault,
                &token_program,
                &mint.pubkey(),
                source,
                dest,
                amount,
                &vix::Extra {
                    valid_until_slot: vu,
                    signature: Some(sig.clone()),
                    ..Default::default()
                },
            )
        };
        // A relayer points the signed transfer at the vault's other token
        // account: the source is part of the signed message.
        cx.send(
            "token transfer, source swapped to 2nd vault acct",
            Expect::Custom(E_SIGNATURE_INVALID),
            &[token_ix(&vault_token2.pubkey(), &dest_token.pubkey())],
            &[],
        );
        cx.send(
            "token transfer, source == destination",
            Expect::Custom(E_INVALID_ACCOUNT),
            &[token_ix(&vault_token2.pubkey(), &vault_token2.pubkey())],
            &[],
        );
        cx.send(
            "token transfer 250 (6 dp) from vault, key B",
            Expect::Ok,
            &[token_ix(&vault_token.pubkey(), &dest_token.pubkey())],
            &[],
        );
        let (b_dest, b1, b2) = (
            token_balance(&cx, &dest_token.pubkey()),
            token_balance(&cx, &vault_token.pubkey()),
            token_balance(&cx, &vault_token2.pubkey()),
        );
        cx.check(
            "token balances: 250 moved from signed source only",
            (b_dest, b1, b2) == (amount, 1_000_000_000 - amount, 1_000_000_000),
            format!("dest {b_dest}, vault acct 1 {b1}, vault acct 2 {b2}"),
        );
        // Replay of the token transfer.
        cx.send(
            "token transfer replay (same sig)",
            Expect::Custom(E_SIGNATURE_INVALID),
            &[token_ix(&vault_token.pubkey(), &dest_token.pubkey())],
            &[],
        );
    } else {
        cx.check(
            "token steps",
            false,
            "token setup failed; token steps skipped".into(),
        );
    }

    // ---- 8. precompile-introspection mode ----
    // pk + sig + message inline in the precompile instruction: ~4.2 KB, over
    // the 4096-byte limit; fits (and succeeds) with enable_tx_v1_8k.
    let bal = cx.rpc.balance(&dest);
    cx.check(
        "destination received 4 XNT in total",
        bal == 4 * amount,
        format!("destination balance {bal}"),
    );
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let sig_b = key_b.sign(&msg);
    cx.send(
        if tx_8k {
            "precompile mode transfer (pk+sig+msg inline, 8 KB tx)"
        } else {
            "precompile mode transfer (pk+sig+msg inline) > 4096 B"
        },
        if tx_8k {
            Expect::Ok
        } else {
            Expect::RpcRejected
        },
        &[
            mldsa_precompile_ix(&key_b.pk, &sig_b, &msg),
            vix::transfer(
                &program,
                &fp,
                &vault,
                &dest,
                amount,
                &vix::Extra {
                    valid_until_slot: cx.vu,
                    ..Default::default()
                },
            ),
        ],
        &[],
    );

    // ---- 9. rotation to a corrupted key (round 4) ----
    // A key whose public key was corrupted on the way to the vault: its
    // holder cannot confirm the rotation, and the vault does not lose its key
    // (RevertRotate after the confirmation window; the window itself,
    // 216,000 slots, is covered by the host tests).
    let key_c = MlDsaKey::random();
    let (vault_c, _) = vix::vault_address(&program, 44, &key_c.pk);
    cx.send(
        "corrupted rotation: create vault (key C)",
        Expect::Ok,
        &[vix::create(&program, &fp, 44, &key_c.pk)],
        &[],
    );
    cx.prepare(&vault_c, "vault C");
    let cluster_c = cx.signing_cluster(&vault_c);
    let key_d = MlDsaKey::random();
    let mut corrupted = key_d.pk.clone();
    corrupted[100] ^= 0x40;
    let n = cx.vault_nonce(&vault_c);
    let msg = checked_message(
        cx.slot(),
        &cluster_c,
        &vault_c,
        n,
        cx.until(),
        vix::TAG_ROTATE_KEY,
        &vix::rotate_payload(44, &corrupted),
    );
    cx.send(
        "corrupted rotation: rotate C -> corrupted D",
        Expect::Ok,
        &[vix::rotate_key(
            &program,
            &fp,
            &vault_c,
            44,
            &corrupted,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_c.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.prepare(&vault_c, "corrupted key");
    let ix = signed_cancel(&mut cx, &cluster_c, &vault_c, &key_d);
    cx.send(
        "corrupted rotation: D cannot confirm",
        Expect::Custom(E_SIGNATURE_INVALID),
        &[ix],
        &[],
    );
    let pending = rotation_pending(&cx, &vault_c);
    cx.check(
        "corrupted rotation: still pending (revertible)",
        pending,
        format!("rotation_pending {pending}"),
    );
    cx.send(
        "corrupted rotation: revert before the window",
        Expect::Custom(E_REVERT_TOO_EARLY),
        &[vix::revert_rotate(&program, &vault_c)],
        &[],
    );

    // ---- summary ----
    let final_vault = cx.rpc.balance(&vault);
    let final_dest = cx.rpc.balance(&dest);
    let d = cx.rpc.account_data(&vault).unwrap();
    let summary = json!({
        "url": url,
        "scenario": "full",
        "tx_8k": tx_8k,
        "cu_limit": cu_limit,
        "program_id": program.to_string(),
        "vault": vault.to_string(),
        "vault_balance": final_vault,
        "vault_nonce": state::read_u64(&d, state::OFF_NONCE),
        "vault_rotation": state::read_u64(&d, state::OFF_ROTATION),
        "destination": dest.to_string(),
        "destination_balance": final_dest,
    });
    println!("\nvault {vault}: balance {final_vault}, destination {dest}: {final_dest}");
    write_results(&cx, &out_dir, summary);
}

/// Write `results.json` / `results-table.md` and exit non-zero unless every
/// step passed.
fn write_results(cx: &Ctx, out_dir: &str, mut summary: Value) {
    let all_pass = cx.results.iter().all(|r| r["pass"] == json!(true));
    summary["all_pass"] = json!(all_pass);
    summary["transactions"] = json!(cx.results);
    std::fs::write(
        format!("{out_dir}/results.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .unwrap();
    let mut md = String::new();
    md.push_str("| # | step | expect | ok/err | pass | size (B) | CU | fee | slot | signature |\n");
    md.push_str("|---|---|---|---|---|---|---|---|---|---|\n");
    for (i, r) in cx.results.iter().enumerate() {
        let status = if let Some(c) = r.get("check") {
            c.as_str().unwrap_or_default().replace('|', "/")
        } else if r["ok"] == json!(true) {
            "ok".to_string()
        } else {
            format!(
                "err: {}",
                r.get("err")
                    .map(|e| e.to_string())
                    .unwrap_or_default()
                    .replace('|', "/")
            )
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | `{}` |\n",
            i + 1,
            r["step"].as_str().unwrap(),
            r["expect"].as_str().unwrap(),
            status,
            if r["pass"] == json!(true) {
                "yes"
            } else {
                "NO"
            },
            r["size"],
            r.get("cu").cloned().unwrap_or(json!("-")),
            r.get("fee").cloned().unwrap_or(json!("-")),
            r.get("slot").cloned().unwrap_or(json!("-")),
            r["signature"].as_str().unwrap_or("-"),
        ));
    }
    std::fs::write(format!("{out_dir}/results-table.md"), &md).unwrap();
    println!("all_pass = {all_pass}");
    if !all_pass {
        std::process::exit(1);
    }
}

/// ML-DSA-87 vault scenario (`--scenario mldsa87`; the program must be the
/// `--features syscall` build). Expected outcomes follow the validator gates:
/// with `enable_tx_v1_8k` off every signed action (4,627-byte signature) is
/// larger than 4096 bytes and refused by RPC; with `enable_mldsa_87` off the
/// syscall reports an invalid parameter set (`SyscallFailed` = Custom(12))
/// and the precompile rejects level 87 (transaction error).
///
/// 1. create an ML-DSA-87 vault (no signature: lands whatever the gates),
///    fund it; Prepare is a no-op (no key cache)
/// 2. transfer with a valid signature; replay, tampered signature and an
///    ML-DSA-44-sized signature rejected
/// 3. precompile-introspection mode transfer (level-87 precompile entry)
/// 4. rotate to another ML-DSA-87 key: old key rejected, new key confirms
/// 5. hybrid policy: without the Ed25519 co-signer rejected, with it accepted
fn mldsa87_scenario(cx: &mut Ctx, url: &str, out_dir: &str, tx_8k: bool, gate: bool) {
    let program = cx.program;
    let fp = cx.payer.pubkey();
    // Outcome of a signed vault action that succeeds (or fails with `base`)
    // when both gates are on.
    let signed = |base: Expect| {
        if !tx_8k {
            Expect::RpcRejected
        } else if !gate {
            Expect::Custom(E_SYSCALL_FAILED)
        } else {
            base
        }
    };
    let both = tx_8k && gate;
    let amount = LAMPORTS_PER_XNT;

    // ---- 1. create + fund ----
    let key_a = MlDsaKey::random87();
    let level = key_a.level();
    let (vault, _) = vix::vault_address(&program, level, &key_a.pk);
    println!("ML-DSA-87 vault PDA: {vault}");
    cx.send(
        "87: create vault (key A, 2592-byte pk)",
        Expect::Ok,
        &[vix::create(&program, &fp, level, &key_a.pk)],
        &[],
    );
    let size = cx.rpc.account_data(&vault).map(|d| d.len()).unwrap_or(0);
    cx.check(
        "87: vault account size 5312 (no key cache)",
        size == 5312,
        format!("data length {size}"),
    );
    cx.send(
        "87: prepare (no-op for ML-DSA-87)",
        Expect::Ok,
        &[vix::prepare(&program, &vault, 0b0011)],
        &[],
    );
    let cluster = cx.signing_cluster(&vault);
    cx.send(
        "87: fund vault 10 XNT (system transfer)",
        Expect::Ok,
        &[system_transfer(&fp, &vault, 10 * LAMPORTS_PER_XNT)],
        &[],
    );

    // ---- 2. transfer, replay, tampered, wrong size ----
    let dest = Keypair::new().pubkey();
    let vu = cx.until();
    let good = signed_transfer(cx, &cluster, &vault, &key_a, &dest, amount, vu);
    cx.send(
        "87: transfer 1 XNT, valid ML-DSA-87 sig",
        signed(Expect::Ok),
        std::slice::from_ref(&good),
        &[],
    );
    let mut expected_dest = if both { amount } else { 0 };
    let bal = cx.rpc.balance(&dest);
    cx.check(
        "87: destination balance",
        bal == expected_dest,
        format!("destination balance {bal}, expected {expected_dest}"),
    );
    cx.send(
        "87: replay of the transfer (nonce consumed)",
        signed(Expect::Custom(E_SIGNATURE_INVALID)),
        &[good],
        &[],
    );
    let vu = cx.until();
    let mut bad = signed_transfer(cx, &cluster, &vault, &key_a, &dest, amount, vu);
    let last = bad.data.len() - 100;
    bad.data[last] ^= 1;
    cx.send(
        "87: tampered ML-DSA-87 signature",
        signed(Expect::Custom(E_SIGNATURE_INVALID)),
        &[bad],
        &[],
    );
    // A 2420-byte (ML-DSA-44) signature for an ML-DSA-87 vault: wrong
    // length, rejected before any verification (fits in 4096 bytes).
    let key44 = MlDsaKey::random();
    let vu = cx.until();
    let short = signed_transfer(cx, &cluster, &vault, &key44, &dest, amount, vu);
    cx.send(
        "87: ML-DSA-44-sized signature for an 87 vault",
        Expect::Custom(E_INVALID_INSTRUCTION),
        &[short],
        &[],
    );

    // ---- 3. precompile-introspection mode ----
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let sig = key_a.sign(&msg);
    cx.send(
        "87: precompile mode transfer (level-87 entry inline)",
        if !tx_8k {
            Expect::RpcRejected
        } else if !gate {
            Expect::TxFailed
        } else {
            Expect::Ok
        },
        &[
            mldsa_precompile_ix_level(level, &key_a.pk, &sig, &msg),
            vix::transfer(
                &program,
                &fp,
                &vault,
                &dest,
                amount,
                &vix::Extra {
                    valid_until_slot: cx.vu,
                    ..Default::default()
                },
            ),
        ],
        &[],
    );
    if both {
        expected_dest += amount;
    }

    // ---- 4. rotation A -> B (both ML-DSA-87) ----
    let key_b = MlDsaKey::random87();
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_ROTATE_KEY,
        &vix::rotate_payload(level, &key_b.pk),
    );
    cx.send(
        "87: rotate A -> B (sig + new 2592-byte pk)",
        signed(Expect::Ok),
        &[vix::rotate_key(
            &program,
            &fp,
            &vault,
            level,
            &key_b.pk,
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    let vu = cx.until();
    let old = signed_transfer(cx, &cluster, &vault, &key_a, &dest, amount, vu);
    cx.send(
        "87: old key A after rotation",
        signed(Expect::Custom(E_SIGNATURE_INVALID)),
        &[old],
        &[],
    );
    let confirm = signed_cancel(cx, &cluster, &vault, &key_b);
    cx.send(
        "87: new key B confirms (Cancel)",
        signed(Expect::Ok),
        &[confirm],
        &[],
    );
    // Confirmed with both gates on; without them the rotation never
    // happened (and A stays the key).
    let pending = rotation_pending(cx, &vault);
    cx.check(
        "87: no rotation pending",
        !pending,
        format!("rotation_pending {pending}"),
    );

    // ---- 5. hybrid policy ----
    let signer = if both { &key_b } else { &key_a };
    let hybrid = Keypair::new();
    let n = cx.vault_nonce(&vault);
    let msg = checked_message(
        cx.slot(),
        &cluster,
        &vault,
        n,
        cx.until(),
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(1, &hybrid.pubkey()),
    );
    cx.send(
        "87: set policy hybrid (Ed25519 H co-signs)",
        signed(Expect::Ok),
        &[vix::set_policy(
            &program,
            &fp,
            &vault,
            1,
            &hybrid.pubkey(),
            &vix::Extra {
                valid_until_slot: cx.vu,
                signature: Some(signer.sign(&msg)),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );
    let vu = cx.until();
    let no_h = signed_transfer(cx, &cluster, &vault, signer, &dest, amount, vu);
    cx.send(
        "87: hybrid transfer without Ed25519 H",
        signed(Expect::Custom(E_HYBRID_SIGNER_MISSING)),
        std::slice::from_ref(&no_h),
        &[],
    );
    let mut with_h = no_h;
    with_h
        .accounts
        .push(AccountMeta::new_readonly(hybrid.pubkey(), true));
    cx.send(
        "87: hybrid transfer with ML-DSA-87 + Ed25519 H",
        signed(Expect::Ok),
        &[with_h],
        &[&hybrid],
    );
    if both {
        expected_dest += amount;
    }
    let bal = cx.rpc.balance(&dest);
    cx.check(
        "87: destination final balance",
        bal == expected_dest,
        format!("destination balance {bal}, expected {expected_dest}"),
    );
    let d = cx.rpc.account_data(&vault).unwrap();
    let summary = json!({
        "url": url,
        "scenario": "mldsa87",
        "tx_8k": tx_8k,
        "mldsa87_gate": gate,
        "program_id": program.to_string(),
        "vault": vault.to_string(),
        "vault_balance": cx.rpc.balance(&vault),
        "vault_nonce": state::read_u64(&d, state::OFF_NONCE),
        "vault_rotation": state::read_u64(&d, state::OFF_ROTATION),
        "destination": dest.to_string(),
        "destination_balance": bal,
    });
    write_results(cx, out_dir, summary);
}

/// Rollback check, run in two phases around a program upgrade:
///
/// 1. `--rollback create` with the `--features syscall` build deployed: create
///    a vault (its cache flags stay 0 under that build), Prepare, fund; the
///    key seed and vault go to `<out-dir>/rollback-state.json`.
/// 2. Redeploy the default (built-in verifier) build, then `--rollback
///    finish`: an action fails with CacheNotReady, the usual two `Prepare`
///    transactions rebuild the whole cache (including tr / NTT(t1)), and a
///    transfer succeeds.
fn rollback_check(cx: &mut Ctx, phase: &str, out_dir: &str) {
    let program = cx.program;
    let fp = cx.payer.pubkey();
    let state_path = format!("{out_dir}/rollback-state.json");
    let flags_of = |cx: &Ctx, vault: &Pubkey| -> u8 {
        let d = cx.rpc.account_data(vault).unwrap();
        d[state::off_cache_flags(1312)]
    };
    match phase {
        "create" => {
            let mut seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut seed);
            let key = MlDsaKey::from_seed(seed);
            let (vault, _) = vix::vault_address(&program, 44, &key.pk);
            cx.send(
                "rollback: create vault (syscall build)",
                Expect::Ok,
                &[vix::create(&program, &fp, 44, &key.pk)],
                &[],
            );
            cx.signing_cluster(&vault);
            cx.prepare(&vault, "syscall build");
            cx.send(
                "rollback: fund vault 2 XNT",
                Expect::Ok,
                &[system_transfer(&fp, &vault, 2 * LAMPORTS_PER_XNT)],
                &[],
            );
            let flags = flags_of(cx, &vault);
            let len = cx.rpc.account_data(&vault).unwrap().len();
            cx.check(
                "rollback: syscall build left cache flags 0, full size",
                flags == 0 && len == state::account_size(44).unwrap(),
                format!("cache_flags {flags:#04x}, data_len {len}"),
            );
            std::fs::write(
                &state_path,
                json!({"seed": bs58::encode(seed).into_string(), "vault": vault.to_string()})
                    .to_string(),
            )
            .unwrap();
        }
        "finish" => {
            let st: Value =
                serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
            let seed: [u8; 32] = bs58::decode(st["seed"].as_str().unwrap())
                .into_vec()
                .unwrap()
                .try_into()
                .unwrap();
            let key = MlDsaKey::from_seed(seed);
            let vault = Pubkey::from_str(st["vault"].as_str().unwrap()).unwrap();
            let cluster = cx.signing_cluster(&vault);
            let dest = Keypair::new().pubkey();
            let transfer = |cx: &mut Ctx| {
                let n = cx.vault_nonce(&vault);
                let msg = checked_message(
                    cx.slot(),
                    &cluster,
                    &vault,
                    n,
                    cx.until(),
                    vix::TAG_TRANSFER,
                    &vix::transfer_payload(&dest, LAMPORTS_PER_XNT),
                );
                vix::transfer(
                    &program,
                    &fp,
                    &vault,
                    &dest,
                    LAMPORTS_PER_XNT,
                    &vix::Extra {
                        valid_until_slot: cx.vu,
                        signature: Some(key.sign(&msg)),
                        ..Default::default()
                    },
                )
            };
            let ix = transfer(cx);
            cx.send(
                "rollback: transfer before Prepare (built-in)",
                Expect::Custom(E_CACHE_NOT_READY),
                &[ix],
                &[],
            );
            cx.prepare(&vault, "after rollback");
            let flags = flags_of(cx, &vault);
            cx.check(
                "rollback: cache rebuilt (flags 0x1f)",
                flags == state::CACHE_READY,
                format!("cache_flags {flags:#04x}"),
            );
            let ix = transfer(cx);
            cx.send(
                "rollback: transfer 1 XNT (built-in verifier)",
                Expect::Ok,
                &[ix],
                &[],
            );
            let bal = cx.rpc.balance(&dest);
            cx.check(
                "rollback: destination received 1 XNT",
                bal == LAMPORTS_PER_XNT,
                format!("destination balance {bal}"),
            );
        }
        p => panic!("--rollback create|finish, got {p}"),
    }
    let all_pass = cx.results.iter().all(|r| r["pass"] == json!(true));
    std::fs::write(
        format!("{out_dir}/rollback-{phase}.json"),
        serde_json::to_string_pretty(
            &json!({"phase": phase, "all_pass": all_pass, "transactions": cx.results}),
        )
        .unwrap(),
    )
    .unwrap();
    println!("all_pass = {all_pass}");
    if !all_pass {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard the driver signs through: a vault whose stored id is not
    /// the locally derived one for the selected cluster is refused.
    #[test]
    fn client_validity_window() {
        assert!(client_window_ok(100, 100));
        assert!(client_window_ok(100, 100 + vix::MAX_VALIDITY_SLOTS));
        assert!(!client_window_ok(100, 101 + vix::MAX_VALIDITY_SLOTS));
        assert!(!client_window_ok(100, 99));
        assert!(!client_window_ok(100, u64::MAX));
    }

    #[test]
    fn every_signing_path_checks_the_window() {
        let (c, v) = ([1u8; 32], Pubkey::new_from_array([2; 32]));
        for tag in [
            vix::TAG_TRANSFER,
            vix::TAG_TRANSFER_TOKEN,
            vix::TAG_ROTATE_KEY,
            vix::TAG_SET_POLICY,
            vix::TAG_CANCEL,
        ] {
            let ok = try_checked_message(100, &c, &v, 0, 700, tag, &[]).unwrap();
            assert_eq!(ok, vix::signed_message(&c, &v, 0, 700, tag, &[]));
            assert!(try_checked_message(100, &c, &v, 0, u64::MAX, tag, &[]).is_err());
            assert!(try_checked_message(100, &c, &v, 0, 99, tag, &[]).is_err());
            assert!(
                try_checked_message(100, &c, &v, 0, 101 + vix::MAX_VALIDITY_SLOTS, tag, &[])
                    .is_err()
            );
        }
        // Source check: outside the helpers, `vix::signed_message(` appears
        // only in the deliberate buggy-client e2e step.
        let src = include_str!("main.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(body.matches(concat!("vix::signed_", "message(")).count(), 2);
    }

    #[test]
    fn refuses_to_sign_for_mismatched_cluster() {
        let mut d = vec![0u8; state::off_cache(1312) + 4160];
        d[state::OFF_VERSION] = state::VERSION;
        d[state::OFF_PARAMETER_SET] = 44;
        let o = state::off_cluster_id(1312);
        d[o..o + 32].copy_from_slice(&vix::cluster_id("x1-localnet"));
        assert_eq!(
            vix::signing_cluster_id(&d, "x1-localnet"),
            Ok(vix::cluster_id("x1-localnet"))
        );
        assert!(matches!(
            vix::signing_cluster_id(&d, "x1-mainnet"),
            Err(vix::ClusterCheckError::Mismatch { .. })
        ));
    }
}
