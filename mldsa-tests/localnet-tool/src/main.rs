//! Localnet driver for the ML-DSA core fixes: sends real v1 transactions over
//! JSON-RPC and records getTransaction metadata as JSON lines.
//!
//! usage: mldsa-localnet-tool --url URL --label LABEL --program PROGRAM_ID
//!        --out FILE.jsonl [--scenarios a,b,c] [--level 44|87] [--expect-reject]
//!
//! `--level 87` uses an ML-DSA-87 key (precompile, registered key, syscall).
//! `--expect-reject` marks every scenario as expected to fail (gate-off runs);
//! `--expect-reject-for a,b` only the listed ones.
//! Each JSON line carries `expect_ok` and `pass`.

use {
    base64::{Engine, prelude::BASE64_STANDARD},
    ml_dsa::{KeyExport, MlDsa44, MlDsa87, SigningKey},
    serde_json::{Value, json},
    solana_commitment_config::CommitmentConfig,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::{
        config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig},
        request::RpcRequest,
    },
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::{io::Write, str::FromStr, thread::sleep, time::Duration},
    x1_mldsa_program::{MlDsaParameterSet, new_mldsa_instruction_with_signature},
};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

struct Ctx {
    rpc: RpcClient,
    label: String,
    program: Pubkey,
    out: std::fs::File,
    payer: Keypair,
    level: u8,
    mldsa44: SigningKey<MlDsa44>,
    mldsa87: SigningKey<MlDsa87>,
    expect_reject: bool,
    expect_reject_for: Vec<String>,
    pass: u32,
    fail: u32,
}

fn config(cu: u32) -> v1::TransactionConfig {
    v1::TransactionConfig {
        compute_unit_limit: Some(cu),
        loaded_accounts_data_size_limit: Some(256 * 1024),
        ..v1::TransactionConfig::empty()
    }
}

impl Ctx {
    fn mldsa_pubkey(&self) -> Vec<u8> {
        if self.level == 87 {
            self.mldsa87.as_ref().to_bytes().to_vec()
        } else {
            self.mldsa44.as_ref().to_bytes().to_vec()
        }
    }

    fn mldsa_sign(&self, message: &[u8]) -> Vec<u8> {
        if self.level == 87 {
            self.mldsa87
                .expanded_key()
                .sign_deterministic(message, b"")
                .unwrap()
                .encode()
                .to_vec()
        } else {
            self.mldsa44
                .expanded_key()
                .sign_deterministic(message, b"")
                .unwrap()
                .encode()
                .to_vec()
        }
    }

    fn parameter_set(&self) -> MlDsaParameterSet {
        if self.level == 87 {
            MlDsaParameterSet::MlDsa87
        } else {
            MlDsaParameterSet::MlDsa44
        }
    }

    /// CU limit for syscall instructions (ML-DSA-87 costs 24,000 CU more).
    fn syscall_cu(&self) -> u32 {
        if self.level == 87 { 100_000 } else { 40_000 }
    }

    fn record(&mut self, rec: &mut Value, expect_ok: bool) {
        let landed_ok = rec["ok"] == json!(true);
        let pass = if expect_ok { landed_ok } else { !landed_ok };
        rec["expect_ok"] = json!(expect_ok);
        rec["pass"] = json!(pass);
        if pass {
            self.pass += 1;
        } else {
            self.fail += 1;
        }
        writeln!(self.out, "{rec}").unwrap();
    }

    fn v1_tx(
        &self,
        ixs: &[Instruction],
        cfg: v1::TransactionConfig,
        extra: &[&Keypair],
    ) -> VersionedTransaction {
        let blockhash = self.rpc.get_latest_blockhash().unwrap();
        let message =
            v1::Message::try_compile_with_config(&self.payer.pubkey(), ixs, blockhash, cfg)
                .unwrap();
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra);
        VersionedTransaction::try_new(VersionedMessage::V1(message), &signers).unwrap()
    }

    fn consume_ix(&self) -> Instruction {
        Instruction::new_with_bytes(self.program, &[2, 1, 2, 3, 4, 5, 6, 7, 8], vec![])
    }

    fn rpc_raw(&self, request: RpcRequest, params: Value) -> Result<Value, String> {
        self.rpc
            .send::<Value>(request, params)
            .map_err(|e| e.to_string())
    }

    /// Simulate, price, send, confirm and fetch one transaction; append one
    /// JSON line.
    fn run(
        &mut self,
        scenario: &str,
        tx: &VersionedTransaction,
        expect_ok: bool,
        note: &str,
    ) -> Value {
        let expect_ok = expect_ok
            && !self.expect_reject
            && !self.expect_reject_for.iter().any(|s| s == scenario);
        let wire = wincode::serialize(tx).unwrap();
        let size = wire.len();
        let note = note.replace("ML-DSA-44", &format!("ML-DSA-{}", self.level));
        let mut rec = json!({
            "validator": self.label,
            "level": self.level,
            "scenario": scenario,
            "note": note,
            "size": size,
            "fits_4096": size <= 4096,
            "fits_8192": size <= 8192,
        });

        // simulateTransaction (sigVerify on) through RpcClient (wincode wire).
        match self.rpc.simulate_transaction_with_config(
            tx,
            RpcSimulateTransactionConfig {
                sig_verify: true,
                commitment: Some(CommitmentConfig::confirmed()),
                ..RpcSimulateTransactionConfig::default()
            },
        ) {
            Ok(res) => {
                rec["simulate"] = json!({
                    "err": res.value.err.as_ref().map(|e| format!("{e:?}")),
                    "units_consumed": res.value.units_consumed,
                    "fee": res.value.fee,
                });
            }
            Err(e) => rec["simulate"] = json!({ "rpc_error": e.to_string() }),
        }

        // getFeeForMessage with the v1 message bytes (V1_PREFIX first).
        let msg_b64 = BASE64_STANDARD.encode(tx.message.serialize());
        rec["fee_for_message"] = match self.rpc_raw(
            RpcRequest::GetFeeForMessage,
            json!([msg_b64, {"commitment": "confirmed"}]),
        ) {
            Ok(v) => v["value"].clone(),
            Err(e) => json!({ "rpc_error": e }),
        };

        // sendTransaction: preflight on for expected-success, off otherwise.
        let sent = self.rpc.send_transaction_with_config(
            tx,
            RpcSendTransactionConfig {
                skip_preflight: !expect_ok,
                preflight_commitment: Some(solana_commitment_config::CommitmentLevel::Confirmed),
                ..RpcSendTransactionConfig::default()
            },
        );
        let signature = match sent {
            Ok(sig) => sig,
            Err(e) => {
                rec["sent"] = json!(false);
                rec["send_error"] = json!(e.to_string());
                println!(
                    "{scenario}: send failed: {}",
                    e.to_string().chars().take(200).collect::<String>()
                );
                self.record(&mut rec, expect_ok);
                return rec;
            }
        };
        rec["sent"] = json!(true);
        rec["signature"] = json!(signature.to_string());
        self.wait(&signature);

        // getTransaction (base64 + json); v1 needs maxSupportedTransactionVersion >= 1.
        let mut got = Value::Null;
        for attempt in 0..30 {
            match self.rpc_raw(
                RpcRequest::GetTransaction,
                json!([signature.to_string(), {
                    "encoding": "base64",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 1
                }]),
            ) {
                Ok(v) if !v.is_null() => {
                    got = v;
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    rec["get_transaction_error"] = json!(e);
                    if attempt > 5 {
                        break;
                    }
                }
            }
            sleep(Duration::from_millis(500));
        }
        if !got.is_null() {
            let meta = &got["meta"];
            let tx_b64 = got["transaction"][0].as_str().unwrap_or_default();
            let stored = BASE64_STANDARD.decode(tx_b64).unwrap_or_default();
            rec["slot"] = got["slot"].clone();
            rec["ok"] = json!(meta["err"].is_null());
            rec["err"] = meta["err"].clone();
            rec["cu"] = meta["computeUnitsConsumed"].clone();
            rec["fee"] = meta["fee"].clone();
            rec["version"] = got["version"].clone();
            rec["stored_size"] = json!(stored.len());
            rec["stored_matches_sent"] = json!(stored == wire);
            rec["logs"] = meta["logMessages"].clone();
            // keep the row small: only the last log lines
            if let Some(logs) = rec["logs"].as_array() {
                let n = logs.len();
                rec["logs"] = json!(logs[n.saturating_sub(4)..].to_vec());
            }
            // json encoding too (exercise the parsed path).
            rec["json_encoding_ok"] = json!(
                self.rpc_raw(
                    RpcRequest::GetTransaction,
                    json!([signature.to_string(), {
                        "encoding": "json",
                        "commitment": "confirmed",
                        "maxSupportedTransactionVersion": 1
                    }]),
                )
                .map(|v| !v.is_null())
                .unwrap_or(false)
            );
        }
        println!(
            "{scenario}: sig={} slot={} ok={} size={} cu={} fee={} fee_for_message={}",
            signature, rec["slot"], rec["ok"], size, rec["cu"], rec["fee"], rec["fee_for_message"]
        );
        self.record(&mut rec, expect_ok);
        rec
    }

    fn wait(&self, signature: &Signature) {
        for _ in 0..120 {
            if let Ok(Some(_)) = self
                .rpc
                .get_signature_status_with_commitment(signature, CommitmentConfig::confirmed())
            {
                return;
            }
            sleep(Duration::from_millis(250));
        }
        println!("timeout waiting for {signature}");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let url = arg(&args, "--url").expect("--url");
    let label = arg(&args, "--label").unwrap_or_else(|| url.clone());
    let program = Pubkey::from_str(&arg(&args, "--program").expect("--program")).unwrap();
    let out = arg(&args, "--out").expect("--out");
    let scenarios = arg(&args, "--scenarios").unwrap_or_else(|| {
        "precompile,precompile+consumer,hybrid-precompile-32,register,hybrid-syscall,\
         hybrid-syscall-bad-sig,syscall-only"
            .into()
    });
    let level: u8 = arg(&args, "--level")
        .map(|l| l.parse().expect("--level 44|87"))
        .unwrap_or(44);
    assert!(level == 44 || level == 87, "--level 44|87");
    let expect_reject = args.iter().any(|a| a == "--expect-reject");
    let expect_reject_for: Vec<String> = arg(&args, "--expect-reject-for")
        .map(|l| l.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let rpc = RpcClient::new_with_commitment(url, CommitmentConfig::confirmed());
    let payer = Keypair::new();
    let airdrop = rpc
        .request_airdrop(&payer.pubkey(), 100_000_000_000)
        .unwrap();
    for _ in 0..120 {
        if rpc.get_balance(&payer.pubkey()).unwrap_or(0) > 0 {
            break;
        }
        sleep(Duration::from_millis(250));
    }
    println!("payer funded ({airdrop})");
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .unwrap();
    let mut ctx = Ctx {
        rpc,
        label,
        program,
        out,
        payer,
        level,
        mldsa44: SigningKey::<MlDsa44>::from_seed(&[42u8; 32].into()),
        mldsa87: SigningKey::<MlDsa87>::from_seed(&[42u8; 32].into()),
        expect_reject,
        expect_reject_for,
        pass: 0,
        fail: 0,
    };
    let key_account_len = 8 + ctx.mldsa_pubkey().len() as u64;

    let message = [0x42u8; 32];
    let mldsa_sig = ctx.mldsa_sign(&message);
    let mldsa_pk = ctx.mldsa_pubkey();
    let mldsa_inline = new_mldsa_instruction_with_signature(
        ctx.parameter_set(),
        &message,
        &mldsa_sig,
        &mldsa_pk,
        b"",
    )
    .unwrap();
    let ed_sig: [u8; 64] = ctx.payer.sign_message(&message).into();
    let ed_ix = solana_ed25519_program::new_ed25519_instruction_with_signature(
        &message,
        &ed_sig,
        &ctx.payer.pubkey().to_bytes(),
    );
    let key_account = Keypair::new();

    for scenario in scenarios.split(',') {
        match scenario {
            "precompile" => {
                let tx = ctx.v1_tx(std::slice::from_ref(&mldsa_inline), config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    true,
                    "ML-DSA-44 precompile, public key inline, 32-byte message, v1 CU limit 10,000",
                );
            }
            "precompile+consumer" => {
                let tx = ctx.v1_tx(
                    &[mldsa_inline.clone(), ctx.consume_ix()],
                    config(10_000),
                    &[],
                );
                ctx.run(
                    scenario,
                    &tx,
                    true,
                    "ML-DSA-44 precompile (inline key) + small BPF consumer ix, v1 CU limit 10,000",
                );
            }
            "hybrid-precompile-32" => {
                let tx = ctx.v1_tx(
                    &[ed_ix.clone(), mldsa_inline.clone(), ctx.consume_ix()],
                    config(10_000),
                    &[],
                );
                ctx.run(
                    scenario,
                    &tx,
                    true,
                    "old path: Ed25519 + ML-DSA-44 precompiles over a 32-byte message + consumer \
                     (key inline)",
                );
            }
            "zero-sig" => {
                // ML-DSA precompile ix declaring 0 signatures: rejected by the
                // precompile; under the fee model charged as one signature.
                let ix = Instruction::new_with_bytes(x1_mldsa_program::id(), &[0, 0], vec![]);
                let tx = ctx.v1_tx(&[ix], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "ML-DSA precompile ix declaring 0 signatures (expected to fail; never free)",
                );
            }
            "zero-cu" => {
                // Non-builtin ix with a zero v1 CU limit: cannot execute; the
                // fee model prices it at 0 CU, the floor charges 1,500.
                let tx = ctx.v1_tx(&[ctx.consume_ix()], config(0), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "BPF consumer ix with v1 compute_unit_limit 0 (expected to fail; minimum fee)",
                );
            }
            "v1-cbix" => {
                // Precompile + SetComputeUnitLimit(0)
                // inside a v1 message (ignored for the fee under the new gates).
                let mut data = vec![2u8];
                data.extend_from_slice(&0u32.to_le_bytes());
                let cb = Instruction::new_with_bytes(
                    Pubkey::from_str("ComputeBudget111111111111111111111111111111").unwrap(),
                    &data,
                    vec![],
                );
                let tx = ctx.v1_tx(&[mldsa_inline.clone(), cb], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    true,
                    "ML-DSA-44 precompile + SetComputeUnitLimit(0) ix in the v1 message, v1 CU \
                     limit 10,000",
                );
            }
            "register" => {
                let rent = ctx
                    .rpc
                    .get_minimum_balance_for_rent_exemption(key_account_len as usize)
                    .unwrap();
                let create = solana_system_interface::instruction::create_account(
                    &ctx.payer.pubkey(),
                    &key_account.pubkey(),
                    rent,
                    key_account_len,
                    &ctx.program,
                );
                let mut data = vec![0u8, ctx.level];
                data.extend_from_slice(&mldsa_pk);
                let register = Instruction::new_with_bytes(
                    ctx.program,
                    &data,
                    vec![AccountMeta::new(key_account.pubkey(), true)],
                );
                // ML-DSA-44 Register does not call the syscall: the original 20,000-CU
                // limit; ML-DSA-87 Register probes the syscall (~39,000 CU).
                let cu = if ctx.level == 87 { 100_000 } else { 20_000 };
                let tx = ctx.v1_tx(&[create, register], config(cu), &[&key_account]);
                let note = format!(
                    "create + register a {key_account_len}-byte ML-DSA-44 key account (one v1 tx \
                     over RPC)"
                );
                ctx.run(scenario, &tx, true, &note);
            }
            "hybrid-syscall"
            | "hybrid-syscall-bad-sig"
            | "syscall-only"
            | "syscall-only-bad-sig" => {
                let mut sig = mldsa_sig.clone();
                let bad = scenario.ends_with("bad-sig");
                if bad {
                    sig[10] ^= 1;
                }
                let mut data = vec![1u8];
                data.extend_from_slice(&sig);
                data.extend_from_slice(&message);
                let verify = Instruction::new_with_bytes(
                    ctx.program,
                    &data,
                    vec![AccountMeta::new_readonly(key_account.pubkey(), false)],
                );
                let ixs = if scenario.starts_with("syscall-only") {
                    vec![verify]
                } else {
                    vec![ed_ix.clone(), verify, ctx.consume_ix()]
                };
                let tx = ctx.v1_tx(&ixs, config(ctx.syscall_cu()), &[]);
                let note = match scenario {
                    "syscall-only" => {
                        "ML-DSA-44 via sol_mldsa_verify, key from account; tx carries sig + \
                         32-byte msg only"
                    }
                    "hybrid-syscall" => {
                        "Ed25519 precompile + ML-DSA-44 via sol_mldsa_verify (key from account) \
                         over a 32-byte message + consumer ix"
                    }
                    "syscall-only-bad-sig" => {
                        "syscall-only with a tampered ML-DSA signature (expected to fail, \
                         Custom(5))"
                    }
                    _ => {
                        "same as hybrid-syscall with a tampered ML-DSA signature (expected to \
                         fail, Custom(5))"
                    }
                };
                ctx.run(scenario, &tx, !bad, note);
            }
            "precompile-bad-sig" => {
                let mut bad = mldsa_sig.clone();
                bad[10] ^= 1;
                let ix = new_mldsa_instruction_with_signature(
                    ctx.parameter_set(),
                    &message,
                    &bad,
                    &mldsa_pk,
                    b"",
                )
                .unwrap();
                let tx = ctx.v1_tx(&[ix], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "ML-DSA-44 precompile with a tampered signature (expected to fail)",
                );
            }
            "precompile-wrong-message" => {
                let other = [0x43u8; 32];
                let ix = new_mldsa_instruction_with_signature(
                    ctx.parameter_set(),
                    &other,
                    &mldsa_sig,
                    &mldsa_pk,
                    b"",
                )
                .unwrap();
                let tx = ctx.v1_tx(&[ix], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "ML-DSA-44 precompile: valid signature over a different message (expected to \
                     fail)",
                );
            }
            "hybrid-precompile-bad-mldsa" | "hybrid-precompile-bad-ed" => {
                let mut ms = mldsa_sig.clone();
                let mut es = ed_sig;
                if scenario.ends_with("bad-mldsa") {
                    ms[10] ^= 1;
                } else {
                    es[3] ^= 1;
                }
                let mix = new_mldsa_instruction_with_signature(
                    ctx.parameter_set(),
                    &message,
                    &ms,
                    &mldsa_pk,
                    b"",
                )
                .unwrap();
                let eix = solana_ed25519_program::new_ed25519_instruction_with_signature(
                    &message,
                    &es,
                    &ctx.payer.pubkey().to_bytes(),
                );
                let tx = ctx.v1_tx(&[eix, mix, ctx.consume_ix()], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "Ed25519 + ML-DSA-44 precompiles with one tampered signature (expected to \
                     fail)",
                );
            }
            "syscall-wrong-message" => {
                let mut data = vec![1u8];
                data.extend_from_slice(&mldsa_sig);
                data.extend_from_slice(&[0x43u8; 32]);
                let verify = Instruction::new_with_bytes(
                    ctx.program,
                    &data,
                    vec![AccountMeta::new_readonly(key_account.pubkey(), false)],
                );
                let tx = ctx.v1_tx(&[verify], config(ctx.syscall_cu()), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "sol_mldsa_verify with a valid signature over a different message (expected \
                     to fail)",
                );
            }
            "legacy-precompile" | "v0-precompile" => {
                // The ML-DSA precompile is v1-only: with the precompile gate
                // active a legacy / v0 transaction with an instruction to it
                // is rejected (UnsupportedVersion, no fee). A real ML-DSA
                // instruction does not fit in 1,232 bytes; this one declares
                // one signature and carries nothing else.
                let ix = Instruction::new_with_bytes(x1_mldsa_program::id(), &[1, 0], vec![]);
                let blockhash = ctx.rpc.get_latest_blockhash().unwrap();
                let message = if scenario == "legacy-precompile" {
                    VersionedMessage::Legacy(solana_message::Message::new_with_blockhash(
                        &[ix],
                        Some(&ctx.payer.pubkey()),
                        &blockhash,
                    ))
                } else {
                    VersionedMessage::V0(
                        solana_message::v0::Message::try_compile(
                            &ctx.payer.pubkey(),
                            &[ix],
                            &[],
                            blockhash,
                        )
                        .unwrap(),
                    )
                };
                let tx = VersionedTransaction::try_new(message, &[&ctx.payer]).unwrap();
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "ML-DSA precompile instruction in a legacy / v0 transaction (expected to be \
                     rejected: v1 only)",
                );
            }
            "reserved-context" => {
                // A valid signature under the context reserved for native
                // ML-DSA account signatures: the precompile refuses it.
                let context = b"x1-mldsa-account-v1";
                let sig = if ctx.level == 87 {
                    ctx.mldsa87
                        .expanded_key()
                        .sign_deterministic(&message, context)
                        .unwrap()
                        .encode()
                        .to_vec()
                } else {
                    ctx.mldsa44
                        .expanded_key()
                        .sign_deterministic(&message, context)
                        .unwrap()
                        .encode()
                        .to_vec()
                };
                let ix = new_mldsa_instruction_with_signature(
                    ctx.parameter_set(),
                    &message,
                    &sig,
                    &mldsa_pk,
                    context,
                )
                .unwrap();
                let tx = ctx.v1_tx(&[ix], config(10_000), &[]);
                ctx.run(
                    scenario,
                    &tx,
                    false,
                    "ML-DSA-44 precompile, valid signature under the reserved context \
                     x1-mldsa-account-v1 (expected to fail)",
                );
            }
            other => println!("unknown scenario {other}"),
        }
    }
    println!(
        "SUMMARY label={} level={} pass={} fail={}",
        ctx.label, ctx.level, ctx.pass, ctx.fail
    );
    writeln!(
        ctx.out,
        "{}",
        json!({"summary": true, "validator": ctx.label, "level": ctx.level, "pass": ctx.pass, "fail": ctx.fail})
    )
    .unwrap();
}
