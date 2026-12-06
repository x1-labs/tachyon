//! End-to-end localnet driver for the ML-DSA vault program.
//!
//! ```text
//! mldsa-vault-e2e --url http://127.0.0.1:38899 --out-dir DIR [--program-id ID] [--cu-limit N]
//! ```
//!
//! Generates throwaway keys, airdrops a throwaway Ed25519 fee payer, and runs
//! the scenario below with real v1 transactions (sent with skipPreflight so
//! that expected failures land on chain and can be inspected). Writes
//! `results.json` and `RESULTS.md` to `--out-dir`.
//!
//! 1. create a vault for ML-DSA key A, fund it
//! 2. transfer XNT out with a valid ML-DSA signature
//! 3. bad signature -> rejected
//! 4. replay of the step-2 instruction (new tx, same ML-DSA sig) -> rejected
//! 5. rotate A -> B; old key rejected, new key accepted
//! 6. hybrid policy (Ed25519 H + ML-DSA): without H rejected, with H accepted
//! 7. SPL token transfer out of a vault-owned token account
//! 8. precompile-introspection mode: measured; does not fit in 4096 bytes

use {
    base64::{Engine, engine::general_purpose::STANDARD as B64},
    ml_dsa::{KeyExport, MlDsa44, SigningKey},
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
struct MlDsaKey {
    sk: SigningKey<MlDsa44>,
    pk: Vec<u8>,
}

impl MlDsaKey {
    fn random() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let sk = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let pk = sk.as_ref().to_bytes().to_vec();
        Self { sk, pk }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk
            .expanded_key()
            .sign_deterministic(msg, &[])
            .unwrap()
            .encode()
            .to_vec()
    }
}

struct Ctx {
    rpc: Rpc,
    program: Pubkey,
    cu_limit: u32,
    payer: Keypair,
    results: Vec<Value>,
}

impl Ctx {
    /// Build, sign and send a v1 transaction; record the outcome.
    fn send(
        &mut self,
        step: &str,
        expect_ok: bool,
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
        let mut rec =
            json!({"step": step, "expect": if expect_ok {"ok"} else {"err"}, "size": size});
        let ok = match sent {
            Err(e) => {
                rec["ok"] = json!(false);
                rec["err"] = json!(format!("rpc rejected: {e}"));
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
        let pass = ok == expect_ok;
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
                true,
                &[ix],
                &[],
            );
        }
    }

    fn vault_nonce(&self, vault: &Pubkey) -> u64 {
        let d = self.rpc.account_data(vault).expect("vault missing");
        state::read_u64(&d, state::OFF_NONCE)
    }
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
    let start = 2 + 22;
    let sig_off = start;
    let pk_off = sig_off + sig.len();
    let msg_off = pk_off + pk.len();
    let mut d = vec![1u8, 0];
    let mut off = vec![44u8, 0];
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
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--url" => url = args[i + 1].clone(),
            "--out-dir" => out_dir = args[i + 1].clone(),
            "--program-id" => program = args[i + 1].clone(),
            "--cu-limit" => cu_limit = args[i + 1].parse().expect("--cu-limit"),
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
        payer,
        results: vec![],
    };
    let fp = cx.payer.pubkey();

    // ---- 1. create + fund ----
    let key_a = MlDsaKey::random();
    let (vault, _bump) = vix::vault_address(&program, 44, &key_a.pk);
    println!("vault PDA: {vault}");
    cx.send(
        "create vault (key A)",
        true,
        &[vix::create(&program, &fp, 44, &key_a.pk)],
        &[],
    );
    cx.prepare(&vault, "after create");
    cx.send(
        "fund vault 10 XNT (system transfer)",
        true,
        &[system_transfer(&fp, &vault, 10 * LAMPORTS_PER_XNT)],
        &[],
    );
    cx.send(
        "create again (already initialized)",
        false,
        &[vix::create(&program, &fp, 44, &key_a.pk)],
        &[],
    );

    // ---- 2. valid transfer ----
    let dest = Keypair::new().pubkey();
    let amount = LAMPORTS_PER_XNT;
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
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
            signature: Some(good_sig.clone()),
            ..Default::default()
        },
    );
    cx.send(
        "transfer 1 XNT, valid ML-DSA sig (nonce 0)",
        true,
        &[good_ix.clone()],
        &[],
    );
    let dest_bal = cx.rpc.balance(&dest);
    println!("  destination balance: {dest_bal}");

    // ---- 3. bad signature ----
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let mut bad = key_a.sign(&msg);
    bad[100] ^= 0x01;
    cx.send(
        "transfer, tampered ML-DSA sig",
        false,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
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
        false,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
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
        false,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &other_dest,
            amount,
            &vix::Extra {
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );

    // ---- 4. replay ----
    // Same vault instruction (nonce-0 signature) in a new transaction: a
    // fresh fee payer makes the tx signature differ, so it is not deduped.
    let relayer = Keypair::new();
    cx.send(
        "fund relayer (second throwaway fee payer)",
        true,
        &[system_transfer(&fp, &relayer.pubkey(), LAMPORTS_PER_XNT)],
        &[],
    );
    let mut replay_ix = good_ix.clone();
    replay_ix.accounts[0] = AccountMeta::new(relayer.pubkey(), true);
    let main_payer = std::mem::replace(&mut cx.payer, relayer);
    cx.send(
        "replay nonce-0 transfer (relayer fee payer)",
        false,
        &[replay_ix],
        &[],
    );
    let relayer = std::mem::replace(&mut cx.payer, main_payer);

    // A legitimate transfer paid by the relayer (fee payer holds no vault funds).
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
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
            signature: Some(key_a.sign(&msg)),
            ..Default::default()
        },
    );
    let main_payer = std::mem::replace(&mut cx.payer, relayer);
    cx.send("transfer 1 XNT paid by relayer (nonce 1)", true, &[ix], &[]);
    cx.payer = main_payer;

    // ---- 5. rotate ----
    let key_b = MlDsaKey::random();
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_ROTATE_KEY,
        &vix::rotate_payload(44, &key_b.pk),
    );
    cx.send(
        "rotate key A -> B (signed by A)",
        true,
        &[vix::rotate_key(
            &program,
            &fp,
            &vault,
            44,
            &key_b.pk,
            &vix::Extra {
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.prepare(&vault, "after rotation");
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
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    cx.send(
        "transfer signed by OLD key A after rotation",
        false,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                signature: Some(key_a.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.send(
        "transfer signed by NEW key B",
        true,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                signature: Some(key_b.sign(&msg)),
                ..Default::default()
            },
        )],
        &[],
    );

    // ---- 6. hybrid ----
    let hybrid = Keypair::new();
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(1, &hybrid.pubkey()),
    );
    cx.send(
        "set policy hybrid (B signs, Ed25519 H co-signs)",
        true,
        &[vix::set_policy(
            &program,
            &fp,
            &vault,
            1,
            &hybrid.pubkey(),
            &vix::Extra {
                signature: Some(key_b.sign(&msg)),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let sig_b = key_b.sign(&msg);
    cx.send(
        "hybrid: transfer with ML-DSA only (no Ed25519)",
        false,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                signature: Some(sig_b.clone()),
                ..Default::default()
            },
        )],
        &[],
    );
    cx.send(
        "hybrid: transfer with ML-DSA + Ed25519 H",
        true,
        &[vix::transfer(
            &program,
            &fp,
            &vault,
            &dest,
            amount,
            &vix::Extra {
                signature: Some(sig_b),
                hybrid_signers: vec![hybrid.pubkey()],
            },
        )],
        &[&hybrid],
    );
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_SET_POLICY,
        &vix::set_policy_payload(0, &Pubkey::default()),
    );
    cx.send(
        "set policy back to ML-DSA only (B + H)",
        true,
        &[vix::set_policy(
            &program,
            &fp,
            &vault,
            0,
            &Pubkey::default(),
            &vix::Extra {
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
        "token setup: mint + vault token acct + dest acct + mint_to",
        true,
        &[
            system_create(&fp, &mint.pubkey(), mint_rent, 82, &token_program),
            Instruction {
                program_id: token_program,
                accounts: vec![AccountMeta::new(mint.pubkey(), false)],
                data: init_mint,
            },
            system_create(&fp, &vault_token.pubkey(), acct_rent, 165, &token_program),
            init_account(&vault_token.pubkey(), &vault),
            system_create(&fp, &dest_token.pubkey(), acct_rent, 165, &token_program),
            init_account(&dest_token.pubkey(), &recipient),
            Instruction {
                program_id: token_program,
                accounts: vec![
                    AccountMeta::new(mint.pubkey(), false),
                    AccountMeta::new(vault_token.pubkey(), false),
                    AccountMeta::new_readonly(fp, true),
                ],
                data: mint_to,
            },
        ],
        &[&mint, &vault_token, &dest_token],
    );
    if token_ok {
        let amount = 250_000_000u64;
        let n = cx.vault_nonce(&vault);
        let payload = vix::transfer_token_payload(
            &token_program,
            &mint.pubkey(),
            &dest_token.pubkey(),
            amount,
        );
        let msg = vix::signed_message(&vault, n, vix::TAG_TRANSFER_TOKEN, &payload);
        cx.send(
            "token transfer 250 (6 dp) from vault, key B",
            true,
            &[vix::transfer_token(
                &program,
                &fp,
                &vault,
                &token_program,
                &mint.pubkey(),
                &vault_token.pubkey(),
                &dest_token.pubkey(),
                amount,
                &vix::Extra {
                    signature: Some(key_b.sign(&msg)),
                    ..Default::default()
                },
            )],
            &[],
        );
        let d = cx.rpc.account_data(&dest_token.pubkey()).unwrap();
        let bal = u64::from_le_bytes(d[64..72].try_into().unwrap());
        println!("  dest token balance: {bal}");
        // Replay of the token transfer.
        cx.send(
            "token transfer replay (same sig)",
            false,
            &[vix::transfer_token(
                &program,
                &fp,
                &vault,
                &token_program,
                &mint.pubkey(),
                &vault_token.pubkey(),
                &dest_token.pubkey(),
                amount,
                &vix::Extra {
                    signature: Some(key_b.sign(&msg)),
                    ..Default::default()
                },
            )],
            &[],
        );
    }

    // ---- 8. precompile-introspection mode (size check) ----
    let n = cx.vault_nonce(&vault);
    let msg = vix::signed_message(
        &vault,
        n,
        vix::TAG_TRANSFER,
        &vix::transfer_payload(&dest, amount),
    );
    let sig_b = key_b.sign(&msg);
    cx.send(
        "precompile mode transfer (pk+sig+msg inline)",
        false,
        &[
            mldsa_precompile_ix(&key_b.pk, &sig_b, &msg),
            vix::transfer(&program, &fp, &vault, &dest, amount, &vix::Extra::default()),
        ],
        &[],
    );

    // ---- summary ----
    let final_vault = cx.rpc.balance(&vault);
    let final_dest = cx.rpc.balance(&dest);
    let d = cx.rpc.account_data(&vault).unwrap();
    let summary = json!({
        "url": url,
        "cu_limit": cu_limit,
        "program_id": program.to_string(),
        "vault": vault.to_string(),
        "vault_balance": final_vault,
        "vault_nonce": state::read_u64(&d, state::OFF_NONCE),
        "vault_rotation": state::read_u64(&d, state::OFF_ROTATION),
        "destination": dest.to_string(),
        "destination_balance": final_dest,
        "all_pass": cx.results.iter().all(|r| r["pass"] == json!(true)),
        "transactions": cx.results,
    });
    std::fs::write(
        format!("{out_dir}/results.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .unwrap();
    let mut md = String::new();
    md.push_str("| # | step | expect | ok/err | pass | size (B) | CU | fee | slot | signature |\n");
    md.push_str("|---|---|---|---|---|---|---|---|---|---|\n");
    for (i, r) in cx.results.iter().enumerate() {
        let status = if r["ok"] == json!(true) {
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
    println!("\nvault {vault}: balance {final_vault}, destination {dest}: {final_dest}");
    println!("all_pass = {}", summary["all_pass"]);
}
