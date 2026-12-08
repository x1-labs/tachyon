//! Native ML-DSA account end-to-end run against a local validator, for
//! ML-DSA-44 and ML-DSA-87 (local only; results go to a JSONL file).
//!
//! ```text
//! mldsa_e2e_full --url URL --out FILE.jsonl --keys-dir DIR \
//!     --mode on|mldsa87-off|tx8k-off|accts-off
//! ```
//!
//! Modes match the validator's gates:
//!
//! * `on`: all gates active. Accounts, transfers, cross-level transfers,
//!   12 sequential transfers per level reconciled against
//!   `getFeeForMessage`, and the negatives, for both levels.
//! * `mldsa87-off`: `enable_mldsa_87` inactive. ML-DSA-44 works; ML-DSA-87 is
//!   rejected (RPC error names the gate) and never lands.
//! * `tx8k-off`: `enable_tx_v1_8k` inactive. ML-DSA-44 at 4,000 bytes works;
//!   the 4,114-byte ML-DSA-44 hybrid and every ML-DSA-87 transaction are too
//!   large.
//! * `accts-off`: `enable_mldsa_accounts` inactive. Both levels are rejected.
//!
//! Key files hold the secret seed and are written 0600 under `--keys-dir`;
//! seeds are never printed. Addresses are printed in short form.

#![allow(clippy::arithmetic_side_effects)]

use {
    serde_json::{Value, json},
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_instruction::Instruction,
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
    std::{collections::HashMap, io::Write, thread::sleep, time::Duration},
    x1_mldsa_account::{
        AUTH_HEADER_SIZE, SCHEME_MLDSA_44, SCHEME_MLDSA_87,
        builder::{self, MlDsaAccountKeypair},
        derive_address, signature_slot, signing_payload,
    },
};

const XNT: u64 = 1_000_000_000;

/// Signs bytes that are not a canonical signing payload (the wrong-level
/// negative case), which `MlDsaAccountKeypair::sign` refuses.
fn sign_raw(signer: &MlDsaAccountKeypair, payload: &[u8]) -> Vec<u8> {
    use ml_dsa::{MlDsa44, MlDsa87, SigningKey};
    let seed = (*signer.seed()).into();
    let ctx = x1_mldsa_account::SIGNING_CONTEXT;
    if signer.parameter_set() == 44 {
        let k = SigningKey::<MlDsa44>::from_seed(&seed);
        k.expanded_key()
            .sign_deterministic(payload, ctx)
            .unwrap()
            .encode()
            .to_vec()
    } else {
        let k = SigningKey::<MlDsa87>::from_seed(&seed);
        k.expanded_key()
            .sign_deterministic(payload, ctx)
            .unwrap()
            .encode()
            .to_vec()
    }
}
/// The same transaction signed again over the same signing payload with a
/// fresh randomized ML-DSA signature (what a wallet that re-signs instead of
/// resending would produce): a valid transaction with a new transaction id.
fn resign(tx: &VersionedTransaction, signer: &MlDsaAccountKeypair) -> VersionedTransaction {
    use ml_dsa::{MlDsa44, MlDsa87, SigningKey};
    let payload = signing_payload(&tx.message.serialize()).unwrap();
    let ctx = x1_mldsa_account::SIGNING_CONTEXT;
    let mp: [&[u8]; 4] = [&[0], &[ctx.len() as u8], ctx, &payload];
    let seed = (*signer.seed()).into();
    let rnd = urandom32().into();
    let sig = if signer.parameter_set() == 44 {
        let k = SigningKey::<MlDsa44>::from_seed(&seed);
        k.expanded_key().sign_internal(&mp, &rnd).encode().to_vec()
    } else {
        let k = SigningKey::<MlDsa87>::from_seed(&seed);
        k.expanded_key().sign_internal(&mp, &rnd).encode().to_vec()
    };
    let mut tx = tx.clone();
    let VersionedMessage::V1(message) = &mut tx.message else {
        unreachable!("native ML-DSA transactions are v1")
    };
    let auth = message
        .instructions
        .iter_mut()
        .find(|ix| message.account_keys[usize::from(ix.program_id_index)] == x1_mldsa_account::id())
        .unwrap();
    let start = AUTH_HEADER_SIZE + 2 + signer.public_key().len();
    auth.data[start..start + sig.len()].copy_from_slice(&sig);
    tx.signatures[0] = signature_slot(signer.scheme(), &sig);
    tx
}

const LEVELS: [u8; 2] = [44, 87];

fn arg(args: &[String], name: &str) -> String {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| panic!("missing {name}"))
}

fn urandom32() -> [u8; 32] {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        o.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    o
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn short(p: &Pubkey) -> String {
    let s = p.to_string();
    format!("{}..{}", &s[..4], &s[s.len() - 4..])
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

struct E {
    rpc: RpcClient,
    out: std::fs::File,
    mode: String,
    pass: u32,
    fail: u32,
}

enum Who<'a> {
    Ed(&'a Keypair),
    Ml(&'a MlDsaAccountKeypair),
}

impl Who<'_> {
    fn addr(&self) -> Pubkey {
        match self {
            Who::Ed(k) => k.pubkey(),
            Who::Ml(k) => k.address(),
        }
    }
}

fn sys_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    solana_system_interface::instruction::transfer(from, to, lamports)
}

/// Native ML-DSA transaction with an explicit fee-payer address, auth scheme
/// tag and auth public key, signed by `signer` (wrong-signer / wrong-level
/// cases). The signature is truncated or zero-padded to the entry size the
/// declared scheme implies.
fn build_custom(
    payer_addr: &Pubkey,
    scheme: u8,
    auth_pk: &[u8],
    signer: &MlDsaAccountKeypair,
    ixs: &[Instruction],
    bh: Hash,
) -> VersionedTransaction {
    let mut all = ixs.to_vec();
    all.push(builder::new_unsigned_auth_instruction_for_scheme(
        0, scheme, auth_pk,
    ));
    let mut message =
        v1::Message::try_compile_with_config(payer_addr, &all, bh, builder::default_config())
            .unwrap();
    let auth_index = message
        .instructions
        .iter()
        .position(|ix| {
            message.account_keys.get(usize::from(ix.program_id_index))
                == Some(&x1_mldsa_account::id())
        })
        .unwrap();
    let unsigned = VersionedMessage::V1(message.clone()).serialize();
    // A structurally wrong entry (wrong-level case) has no defined payload;
    // its signature bytes are still zero, so sign the unsigned message.
    let payload = signing_payload(&unsigned).unwrap_or_else(|_| unsigned.clone());
    let sig = signer
        .sign(&payload)
        .unwrap_or_else(|_| sign_raw(signer, &payload));
    let start = AUTH_HEADER_SIZE + 2 + auth_pk.len();
    let data = &mut message.instructions[auth_index].data;
    let n = sig.len().min(data.len() - start);
    data[start..start + n].copy_from_slice(&sig[..n]);
    let message = VersionedMessage::V1(message);
    let k = usize::from(message.header().num_required_signatures);
    let mut signatures = vec![Signature::default(); k];
    signatures[0] = signature_slot(scheme, &sig);
    VersionedTransaction {
        signatures,
        message,
    }
}

/// Expected fee of a native transfer: (150 + signer price) CU x 10 + 10
/// lamports per billable v1 byte above 4,096 (wire size minus 8 config bytes).
fn expected_transfer_fee(level: u8, size: u64) -> u64 {
    let signer = x1_mldsa_program::verify_compute_units(level, true);
    (150 + signer) * 10 + size.saturating_sub(8).saturating_sub(4096) * 10
}

impl E {
    fn bal(&self, p: &Pubkey) -> u64 {
        self.rpc.get_balance(p).unwrap_or(0)
    }

    fn row(&mut self, id: &str, scenario: &str, expect: &str, pass: bool, details: Value) {
        if pass {
            self.pass += 1;
        } else {
            self.fail += 1;
        }
        let rec = json!({"mode": self.mode, "id": id, "scenario": scenario, "expect": expect,
                         "pass": pass, "details": details});
        println!(
            "{} {id} {scenario}: {}",
            if pass { "PASS" } else { "FAIL" },
            details
        );
        writeln!(self.out, "{rec}").unwrap();
    }

    fn fee_for_message(&self, tx: &VersionedTransaction) -> Value {
        let b64 = b64(&tx.message.serialize());
        match self.rpc.send::<Value>(
            RpcRequest::GetFeeForMessage,
            json!([b64, {"commitment": "confirmed"}]),
        ) {
            Ok(v) => v["value"].clone(),
            Err(e) => json!({"rpc_error": clip(&e.to_string(), 220)}),
        }
    }

    fn simulate(&self, tx: &VersionedTransaction, sig_verify: bool) -> Value {
        match self.rpc.simulate_transaction_with_config(
            tx,
            RpcSimulateTransactionConfig {
                sig_verify,
                commitment: Some(CommitmentConfig::confirmed()),
                ..Default::default()
            },
        ) {
            Ok(r) => json!({"err": r.value.err.map(|e| format!("{e:?}")), "fee": r.value.fee,
                            "units": r.value.units_consumed}),
            Err(e) => json!({"rejected": clip(&e.to_string(), 260)}),
        }
    }

    /// Send and wait. status: ok | err | rejected | dropped.
    fn submit(&self, tx: &VersionedTransaction, skip_preflight: bool, wait_secs: u64) -> Value {
        let size = wincode::serialized_size(tx).unwrap();
        let mut rec = json!({"size": size});
        let sent = self.rpc.send_transaction_with_config(
            tx,
            RpcSendTransactionConfig {
                skip_preflight,
                preflight_commitment: Some(solana_commitment_config::CommitmentLevel::Confirmed),
                ..Default::default()
            },
        );
        let sig = match sent {
            Ok(s) => s,
            Err(e) => {
                rec["status"] = json!("rejected");
                rec["error"] = json!(clip(&e.to_string(), 300));
                return rec;
            }
        };
        rec["signature"] = json!(sig.to_string());
        for _ in 0..(wait_secs * 2) {
            let r: Result<Value, _> = self.rpc.send(
                RpcRequest::GetTransaction,
                json!([sig.to_string(), {"encoding": "json", "commitment": "confirmed",
                                          "maxSupportedTransactionVersion": 1}]),
            );
            if let Ok(v) = r {
                if !v.is_null() {
                    let meta = &v["meta"];
                    rec["slot"] = v["slot"].clone();
                    rec["err"] = meta["err"].clone();
                    rec["fee"] = meta["fee"].clone();
                    rec["cu"] = meta["computeUnitsConsumed"].clone();
                    rec["version"] = v["version"].clone();
                    rec["num_required_signatures"] =
                        v["transaction"]["message"]["header"]["numRequiredSignatures"].clone();
                    rec["fee_payer"] = v["transaction"]["message"]["accountKeys"][0].clone();
                    rec["status"] = json!(if meta["err"].is_null() { "ok" } else { "err" });
                    return rec;
                }
            }
            sleep(Duration::from_millis(500));
        }
        rec["status"] = json!("dropped");
        rec
    }

    fn build(&self, from: &Who, to: &Pubkey, lamports: u64, legacy: bool) -> VersionedTransaction {
        let bh = self.rpc.get_latest_blockhash().unwrap();
        match from {
            Who::Ml(k) => builder::transfer(k, to, lamports, bh).unwrap(),
            Who::Ed(k) => {
                let ix = sys_transfer(&k.pubkey(), to, lamports);
                if legacy {
                    let m =
                        solana_message::Message::new_with_blockhash(&[ix], Some(&k.pubkey()), &bh);
                    VersionedTransaction::try_new(VersionedMessage::Legacy(m), &[*k]).unwrap()
                } else {
                    let m = v1::Message::try_compile_with_config(
                        &k.pubkey(),
                        &[ix],
                        bh,
                        builder::default_config(),
                    )
                    .unwrap();
                    VersionedTransaction::try_new(VersionedMessage::V1(m), &[*k]).unwrap()
                }
            }
        }
    }

    /// One transfer with exact balance reconciliation. For an ML-DSA sender
    /// the fee must also equal the per-level formula. Returns (ok, fee).
    fn transfer(
        &mut self,
        id: &str,
        scenario: &str,
        from: &Who,
        to: &Pubkey,
        lamports: u64,
        legacy: bool,
    ) -> (bool, u64) {
        let payer = from.addr();
        let (pb, tb) = (self.bal(&payer), self.bal(to));
        let tx = self.build(from, to, lamports, legacy);
        let size = wincode::serialized_size(&tx).unwrap();
        let fee_msg = self.fee_for_message(&tx);
        let sim = self.simulate(&tx, true);
        let r = self.submit(&tx, false, 40);
        let (pa, ta) = (self.bal(&payer), self.bal(to));
        let fee = r["fee"].as_u64().unwrap_or(0);
        let ok = r["status"] == "ok";
        let sender_ok = pb.checked_sub(pa) == Some(lamports + fee);
        let recv_ok = ta == tb + lamports;
        let fee_match = fee_msg.as_u64() == Some(fee) && sim["fee"].as_u64() == Some(fee);
        let formula = match from {
            Who::Ml(k) => Some(expected_transfer_fee(k.parameter_set(), size)),
            Who::Ed(_) => None,
        };
        let formula_ok = formula.is_none_or(|f| f == fee);
        let payer_is_sender = r["fee_payer"].as_str() == Some(&payer.to_string());
        let pass = ok && sender_ok && recv_ok && fee_match && formula_ok && payer_is_sender;
        self.row(
            id,
            scenario,
            "ok; sender -(amount+fee), receiver +amount; fee == getFeeForMessage == simulate fee \
             (== per-level formula for ML-DSA senders); payer is sender",
            pass,
            json!({"from": short(&payer), "to": short(to), "amount": lamports, "fee": fee,
                   "fee_for_message": fee_msg, "sim_fee": sim["fee"], "expected_fee": formula,
                   "size": r["size"], "cu": r["cu"], "slot": r["slot"], "version": r["version"],
                   "signers": r["num_required_signatures"], "sig": r["signature"],
                   "status": r["status"], "err": r["err"], "error": r["error"],
                   "from_before": pb, "from_after": pa, "to_before": tb, "to_after": ta,
                   "sender_reconciles": sender_ok, "receiver_reconciles": recv_ok,
                   "fee_checks": fee_match}),
        );
        (pass, fee)
    }

    /// The transaction is rejected at preflight, does not land with
    /// skipPreflight, and moves nothing. `needle`: text the preflight error
    /// must contain.
    fn rejected(
        &mut self,
        id: &str,
        scenario: &str,
        tx: &VersionedTransaction,
        watch: &[Pubkey],
        needle: Option<&str>,
    ) {
        let before: Vec<u64> = watch.iter().map(|p| self.bal(p)).collect();
        let r1 = self.submit(tx, false, 5);
        let r2 = self.submit(tx, true, 8);
        let after: Vec<u64> = watch.iter().map(|p| self.bal(p)).collect();
        let msg_ok = needle.is_none_or(|n| r1["error"].as_str().unwrap_or("").contains(n));
        let pass = r1["status"] == "rejected"
            && r2["status"] != "ok"
            && r2["status"] != "err"
            && before == after
            && msg_ok;
        let expect = match needle {
            Some(n) => format!(
                "rejected at preflight (error mentions \"{n}\"); not landed with skipPreflight; \
                 no balance change"
            ),
            None => "rejected at preflight; not landed with skipPreflight; no balance change"
                .to_string(),
        };
        self.row(
            id,
            scenario,
            &expect,
            pass,
            json!({"size": r1["size"], "preflight": r1["status"], "preflight_error": r1["error"],
                   "skip_preflight": r2["status"], "skip_preflight_error": r2["error"],
                   "balances_before": before, "balances_after": after}),
        );
    }

    fn fund_ed(&self, k: &Pubkey, lamports: u64) {
        let sig = self.rpc.request_airdrop(k, lamports).unwrap();
        for _ in 0..120 {
            if self.rpc.confirm_transaction(&sig).unwrap_or(false) {
                break;
            }
            sleep(Duration::from_millis(250));
        }
    }

    fn account_row(&mut self, id: &str, label: &str, key: &MlDsaAccountKeypair, expected: u64) {
        let addr = key.address();
        let acct = self
            .rpc
            .get_account_with_commitment(&addr, CommitmentConfig::confirmed())
            .unwrap()
            .value;
        let (derived, bump) = derive_address(key.parameter_set(), key.public_key()).unwrap();
        let other_level = if key.parameter_set() == 44 { 87 } else { 44 };
        let off_curve = !addr.is_on_curve();
        let pass = match &acct {
            Some(a) => {
                a.lamports == expected
                    && a.owner == Pubkey::default()
                    && a.data.is_empty()
                    && !a.executable
                    && derived == addr
                    && off_curve
                    // the level is part of the address domain
                    && derive_address(other_level, key.public_key()).map(|(p, _)| p) != Some(addr)
            }
            None => false,
        };
        self.row(
            id,
            label,
            "account exists, exact balance, system-owned, empty, address == v2 derivation for its \
             level, off-curve",
            pass,
            json!({"level": key.parameter_set(), "address": short(&addr), "bump": bump,
                   "off_curve": off_curve, "lamports": acct.as_ref().map(|a| a.lamports),
                   "expected": expected,
                   "owner_is_system": acct.as_ref().map(|a| a.owner == Pubkey::default()),
                   "data_len": acct.as_ref().map(|a| a.data.len()),
                   "pubkey_bytes": key.public_key().len()}),
        );
    }
}

fn new_key(dir: &str, name: &str, level: u8) -> MlDsaAccountKeypair {
    let seed = urandom32();
    let key = MlDsaAccountKeypair::from_seed_with_parameter_set(level, &seed).unwrap();
    let path = format!("{dir}/{name}.json");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let body = json!({"scheme": format!("ml-dsa-{level}"), "parameter_set": level,
                      "seed": hex(&seed), "public_key": hex(key.public_key()),
                      "address": key.address().to_string()});
    o.open(path)
        .unwrap()
        .write_all(body.to_string().as_bytes())
        .unwrap();
    key
}

const NAMES: [&str; 7] = ["k1", "k2", "k3", "k4", "k5", "low", "poor"];

/// Creates and funds the seven accounts of one level. Returns the keys.
fn setup_level(e: &mut E, keys_dir: &str, level: u8, funder: &Keypair) -> Vec<MlDsaAccountKeypair> {
    let mode = e.mode.clone();
    let keys: Vec<MlDsaAccountKeypair> = NAMES
        .iter()
        .map(|n| new_key(keys_dir, &format!("{mode}-{level}-{n}"), level))
        .collect();
    let mut addrs: Vec<Pubkey> = keys.iter().map(|k| k.address()).collect();
    addrs.sort();
    addrs.dedup();
    let (pk_len, sig_len) = if level == 44 {
        (1312, 2420)
    } else {
        (2592, 4627)
    };
    e.row(
        &format!("{level}-A0"),
        &format!("keygen + address derivation (ML-DSA-{level})"),
        "7 fresh keys -> 7 distinct off-curve addresses",
        addrs.len() == 7
            && keys
                .iter()
                .all(|k| !k.address().is_on_curve() && k.public_key().len() == pk_len),
        json!({"level": level, "public_key_bytes": pk_len, "signature_bytes": sig_len,
               "addresses": keys.iter().map(|k| short(&k.address())).collect::<Vec<_>>()}),
    );
    let pre_missing = keys.iter().all(|k| {
        e.rpc
            .get_account_with_commitment(&k.address(), CommitmentConfig::confirmed())
            .unwrap()
            .value
            .is_none()
    });
    e.row(
        &format!("{level}-A1"),
        "addresses are empty before funding",
        "no account exists yet",
        pre_missing,
        json!({}),
    );
    let mut expected: HashMap<Pubkey, u64> = HashMap::new();
    e.fund_ed(&keys[0].address(), 20 * XNT);
    expected.insert(keys[0].address(), 20 * XNT);
    e.account_row(
        &format!("{level}-A2"),
        "create k1 via faucet airdrop",
        &keys[0],
        20 * XNT,
    );
    let plan: [(usize, u64, bool); 6] = [
        (1, 10 * XNT, false),
        (2, 10 * XNT, true),
        (3, 10 * XNT, false),
        (4, 5 * XNT, false),
        (5, 1_000_000, false),
        (6, 1_000_000, false),
    ];
    for (i, amount, legacy) in plan {
        let (ok, _) = e.transfer(
            &format!("{level}-F{i}"),
            &format!(
                "ed25519 -> ML-DSA-{level} {} ({})",
                NAMES[i],
                if legacy { "legacy tx" } else { "v1 tx" }
            ),
            &Who::Ed(funder),
            &keys[i].address(),
            amount,
            legacy,
        );
        if ok {
            expected.insert(keys[i].address(), amount);
        }
    }
    for (i, k) in keys.iter().enumerate().skip(1) {
        let exp = *expected.get(&k.address()).unwrap_or(&0);
        e.account_row(
            &format!("{level}-A{}", 2 + i),
            &format!("account {} exists with funded balance", NAMES[i]),
            k,
            exp,
        );
    }
    keys
}

/// Full positive and negative suite of one level (`on` mode).
fn suite_on(e: &mut E, level: u8, keys: &[MlDsaAccountKeypair], ed2: &Keypair) {
    let (k1, k2, k3, k4, k5, klow, kpoor) = (
        &keys[0], &keys[1], &keys[2], &keys[3], &keys[4], &keys[5], &keys[6],
    );
    let id = |s: &str| format!("{level}-{s}");
    let scheme = k1.scheme();
    e.transfer(
        &id("T2"),
        &format!("ML-DSA-{level} k1 -> ed25519 ed2"),
        &Who::Ml(k1),
        &ed2.pubkey(),
        XNT / 2,
        false,
    );
    e.transfer(
        &id("T3"),
        &format!("ML-DSA-{level} k1 -> ML-DSA-{level} k2"),
        &Who::Ml(k1),
        &k2.address(),
        XNT / 4,
        false,
    );
    e.transfer(
        &id("T4"),
        &format!("ML-DSA-{level} k2 -> k3 (k2 pays its own fee)"),
        &Who::Ml(k2),
        &k3.address(),
        XNT,
        false,
    );
    // preview: unsigned simulation
    {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let mut tx = builder::transfer(k1, &k2.address(), 1000, bh).unwrap();
        let size = wincode::serialized_size(&tx).unwrap();
        tx.signatures[0] = Signature::default();
        let sim = e.simulate(&tx, false);
        let expected = expected_transfer_fee(level, size);
        e.row(
            &id("T5"),
            "simulate unsigned (sigVerify off) preview",
            "ok with the real per-level fee",
            sim["err"].is_null() && sim["fee"].as_u64() == Some(expected),
            json!({"sim": sim, "expected_fee": expected, "size": size}),
        );
    }
    // hybrid: ML-DSA fee payer + ed25519 co-signer moving its own funds
    {
        let (b1, be, b5) = (
            e.bal(&k1.address()),
            e.bal(&ed2.pubkey()),
            e.bal(&k5.address()),
        );
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let ix = sys_transfer(&ed2.pubkey(), &k5.address(), 100_000_000);
        let tx = builder::build_v1_transaction(k1, &[ix], &[ed2], bh, builder::default_config())
            .unwrap();
        let fee_msg = e.fee_for_message(&tx);
        let r = e.submit(&tx, false, 40);
        let (a1, ae, a5) = (
            e.bal(&k1.address()),
            e.bal(&ed2.pubkey()),
            e.bal(&k5.address()),
        );
        let fee = r["fee"].as_u64().unwrap_or(0);
        let pass = r["status"] == "ok"
            && b1 - a1 == fee
            && be - ae == 100_000_000
            && a5 - b5 == 100_000_000
            && fee_msg.as_u64() == Some(fee)
            && r["num_required_signatures"] == 2;
        e.row(
            &id("T6"),
            &format!("hybrid: ML-DSA-{level} fee payer + ed25519 co-signer (ed2's funds)"),
            "ok; k1 pays only the fee; ed2 -> k5 amount; 2 signers; fee == getFeeForMessage",
            pass,
            json!({"fee": fee, "fee_for_message": fee_msg, "size": r["size"],
                   "signers": r["num_required_signatures"], "sig": r["signature"],
                   "status": r["status"], "err": r["err"], "error": r["error"],
                   "k1_delta": a1 as i64 - b1 as i64, "ed2_delta": ae as i64 - be as i64,
                   "k5_delta": a5 as i64 - b5 as i64}),
        );
    }
    // 12 sequential transfers among k2, k3, k4 with exact reconciliation
    {
        let ring = [k2, k3, k4];
        let start: Vec<u64> = ring.iter().map(|k| e.bal(&k.address())).collect();
        let mut ledger: Vec<i128> = start.iter().map(|b| *b as i128).collect();
        let mut fees = 0u64;
        let mut all_ok = true;
        for i in 0..12usize {
            let (a, b) = (i % 3, (i + 1) % 3);
            let amount = 1_000_000u64 * (i as u64 + 1) + 7;
            let (ok, fee) = e.transfer(
                &id(&format!("S{:02}", i + 1)),
                &format!(
                    "sequential ML-DSA-{level} transfer {} -> {}",
                    NAMES[a + 1],
                    NAMES[b + 1]
                ),
                &Who::Ml(ring[a]),
                &ring[b].address(),
                amount,
                false,
            );
            all_ok &= ok;
            ledger[a] -= (amount + fee) as i128;
            ledger[b] += amount as i128;
            fees += fee;
        }
        let end: Vec<u64> = ring.iter().map(|k| e.bal(&k.address())).collect();
        let reconciled = (0..3).all(|i| end[i] as i128 == ledger[i]);
        e.row(
            &id("S99"),
            &format!("sequential ledger reconciliation (12 ML-DSA-{level} transfers)"),
            "on-chain balances == start + inflows - outflows - fees, exactly; every fee == \
             getFeeForMessage",
            reconciled && all_ok,
            json!({"start": start, "expected": ledger.iter().map(|x| *x as i64).collect::<Vec<_>>(),
                   "end": end, "total_fees": fees, "avg_fee": fees / 12}),
        );
    }
    // ---- negatives ----
    let watch = [k1.address(), k2.address(), ed2.pubkey()];
    for (sid, desc, auth_pk, signer) in [
        (
            "N1a",
            "wrong signer: auth key = k2, fee payer = k1, signed by k2",
            k2.public_key(),
            k2,
        ),
        (
            "N1b",
            "wrong signer: auth key = k1, fee payer = k1, signature made by k2",
            k1.public_key(),
            k2,
        ),
    ] {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let ix = sys_transfer(&k1.address(), &ed2.pubkey(), 1_000_000);
        let tx = build_custom(&k1.address(), scheme, auth_pk, signer, &[ix], bh);
        e.rejected(&id(sid), desc, &tx, &watch, None);
    }
    // wrong level: the key's entry and slot carry the other level's tag
    {
        let other = if level == 44 {
            SCHEME_MLDSA_87
        } else {
            SCHEME_MLDSA_44
        };
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let ix = sys_transfer(&k1.address(), &ed2.pubkey(), 1_000_000);
        let tx = build_custom(&k1.address(), other, k1.public_key(), k1, &[ix], bh);
        e.rejected(
            &id("N1c"),
            &format!("wrong level: ML-DSA-{level} key and signature under scheme tag {other}"),
            &tx,
            &watch,
            None,
        );
    }
    {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let mut tx = builder::transfer(k1, &ed2.pubkey(), 1_000_000, bh).unwrap();
        if let VersionedMessage::V1(m) = &mut tx.message {
            m.instructions[0].data[4] ^= 1;
        }
        e.rejected(
            &id("N2"),
            "tampered message (amount bit flipped after signing)",
            &tx,
            &watch,
            None,
        );
    }
    {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let mut tx = builder::transfer(k1, &ed2.pubkey(), 1_000_000, bh).unwrap();
        if let VersionedMessage::V1(m) = &mut tx.message {
            let auth = m.instructions.last_mut().unwrap();
            let n = auth.data.len();
            auth.data[n - 10] ^= 1;
        }
        e.rejected(
            &id("N2b"),
            "tampered ML-DSA signature (one byte of the auth signature)",
            &tx,
            &watch,
            None,
        );
    }
    {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let mut tx = builder::transfer(k1, &ed2.pubkey(), 1_000_000, bh).unwrap();
        tx.signatures[0] = Signature::default();
        e.rejected(
            &id("N3"),
            "unsigned (all-zero signature slot) sent for real",
            &tx,
            &watch,
            None,
        );
    }
    // insufficient funds for the amount (fee affordable)
    {
        let (bl, bt) = (e.bal(&klow.address()), e.bal(&ed2.pubkey()));
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let tx = builder::transfer(klow, &ed2.pubkey(), 5_000_000, bh).unwrap();
        let r1 = e.submit(&tx, false, 5);
        let tx2 = builder::transfer(
            klow,
            &ed2.pubkey(),
            5_000_000,
            e.rpc.get_latest_blockhash().unwrap(),
        )
        .unwrap();
        let r2 = e.submit(&tx2, true, 20);
        let (al, at) = (e.bal(&klow.address()), e.bal(&ed2.pubkey()));
        let fee_taken = bl - al;
        let pass = r1["status"] != "ok"
            && r2["status"] != "ok"
            && at == bt
            && (fee_taken == 0 || Some(fee_taken) == r2["fee"].as_u64());
        e.row(
            &id("N4"),
            "insufficient funds: send 5,000,000 lamports with 1,000,000 balance",
            "fails; destination unchanged; sender loses at most the fee",
            pass,
            json!({"balance_before": bl, "preflight": r1["status"], "preflight_error": r1["error"],
                   "skip_preflight": r2["status"], "err": r2["err"], "fee_charged": r2["fee"],
                   "sender_delta": al as i64 - bl as i64, "dest_delta": at as i64 - bt as i64}),
        );
    }
    {
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let tx = builder::transfer(kpoor, &ed2.pubkey(), 1_000, bh).unwrap();
        let fee = expected_transfer_fee(level, wincode::serialized_size(&tx).unwrap());
        e.rejected(
            &id("N5"),
            &format!(
                "fee would push the account below the rent-exempt minimum: balance 1,000,000, fee \
                 {fee}, send 1,000"
            ),
            &tx,
            &[kpoor.address(), ed2.pubkey()],
            None,
        );
    }
    // replay: same signed transaction twice
    {
        let (b2, b3) = (e.bal(&k2.address()), e.bal(&k3.address()));
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let tx = builder::transfer(k2, &k3.address(), 3_000_000, bh).unwrap();
        let r1 = e.submit(&tx, false, 40);
        let mid2 = e.bal(&k2.address());
        let r2 = e.submit(&tx, false, 5);
        let r3 = e.submit(&tx, true, 8);
        let (a2, a3) = (e.bal(&k2.address()), e.bal(&k3.address()));
        let fee = r1["fee"].as_u64().unwrap_or(0);
        let pass = r1["status"] == "ok"
            && r2["status"] == "rejected"
            && r3["status"] != "err"
            && a2 == mid2
            && b2 - mid2 == 3_000_000 + fee
            && a3 - b3 == 3_000_000;
        e.row(
            &id("N6"),
            "replay: resend the identical signed transaction",
            "first lands once; resends rejected (AlreadyProcessed); one debit only",
            pass,
            json!({"first": r1["status"], "fee": fee, "replay_preflight": r2["status"],
                   "replay_error": r2["error"], "replay_skip_preflight": r3["status"],
                   "debit": b2 - a2, "expected_debit": 3_000_000 + fee, "credit": a3 - b3}),
        );
    }
    // re-sign: same payload, new randomized ML-DSA signature
    {
        let (b2, b3) = (e.bal(&k2.address()), e.bal(&k3.address()));
        let bh = e.rpc.get_latest_blockhash().unwrap();
        let tx = builder::transfer(k2, &k3.address(), 2_000_000, bh).unwrap();
        let resigned = resign(&tx, k2);
        let resigned2 = resign(&tx, k2);
        let r1 = e.submit(&tx, false, 40);
        let mid2 = e.bal(&k2.address());
        let sim = e.simulate(&resigned, true);
        let r2 = e.submit(&resigned, false, 5);
        let r3 = e.submit(&resigned2, true, 8);
        let (a2, a3) = (e.bal(&k2.address()), e.bal(&k3.address()));
        let fee = r1["fee"].as_u64().unwrap_or(0);
        let distinct = resigned.signatures[0] != tx.signatures[0]
            && resigned2.signatures[0] != resigned.signatures[0];
        let pass = distinct
            && r1["status"] == "ok"
            && sim["err"]
                .as_str()
                .is_some_and(|e| e.contains("AlreadyProcessed"))
            && r2["status"] == "rejected"
            && r2["error"]
                .as_str()
                .is_some_and(|e| e.contains("already been processed"))
            && r3["status"] != "ok"
            && r3["status"] != "err"
            && a2 == mid2
            && b2 - mid2 == 2_000_000 + fee
            && a3 - b3 == 2_000_000;
        e.row(
            &id("N8"),
            "re-sign: the same payload signed again (new randomized signature, new transaction id)",
            "first lands once; re-signed copies rejected (AlreadyProcessed); one debit only",
            pass,
            json!({"first": r1["status"], "fee": fee, "distinct_ids": distinct,
                   "resigned_simulate": sim, "resigned_preflight": r2["status"],
                   "resigned_error": r2["error"], "resigned_skip_preflight": r3["status"],
                   "debit": b2 - a2, "expected_debit": 2_000_000 + fee, "credit": a3 - b3}),
        );
    }
}

/// Modes `none` (every gate off: the state this binary ships in) and
/// `tx-v1-only` (`enable_tx_v1` alone, without `enable_x1_tx_v1_fees` or any
/// ML-DSA gate). In both, v1 transactions are not accepted: native ML-DSA
/// transfers and Ed25519 v1 transfers are refused and never land, while
/// Ed25519 legacy transfers work and cost what they cost without this
/// release. The ML-DSA accounts are funded by faucet airdrops (legacy).
fn suite_v1_off(e: &mut E, keys_dir: &str, funder: &Keypair, ed2: &Keypair) {
    let mode = e.mode.clone();
    let what = if mode == "none" {
        "every gate OFF"
    } else {
        "enable_tx_v1 only (no v1 fee gate)"
    };
    for level in LEVELS {
        let k = new_key(keys_dir, &format!("{mode}-{level}-k1"), level);
        e.fund_ed(&k.address(), XNT);
        e.row(
            &format!("J0-{level}"),
            &format!("{what}: ML-DSA-{level} address funded by airdrop (legacy)"),
            "1 XNT",
            e.bal(&k.address()) == XNT,
            json!({"address": short(&k.address())}),
        );
        let tx = e.build(&Who::Ml(&k), &ed2.pubkey(), 1_000_000, false);
        e.rejected(
            &format!("J1-{level}"),
            &format!("{what}: native ML-DSA-{level} transfer (v1)"),
            &tx,
            &[k.address(), ed2.pubkey()],
            None,
        );
    }
    let tx = e.build(&Who::Ed(ed2), &funder.pubkey(), 1_000_000, false);
    e.rejected(
        "J2",
        &format!("{what}: Ed25519 v1 transfer"),
        &tx,
        &[ed2.pubkey(), funder.pubkey()],
        Some("version is unsupported"),
    );
    let (ok, fee) = e.transfer(
        "J3",
        &format!("{what}: Ed25519 legacy transfer"),
        &Who::Ed(ed2),
        &funder.pubkey(),
        1_000_000,
        true,
    );
    e.row(
        "J3f",
        &format!("{what}: Ed25519 legacy transfer fee"),
        "1,500 lamports (system program 150 CU x 10), as without this release",
        ok && fee == 1_500,
        json!({"fee": fee}),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let url = arg(&args, "--url");
    let mode = arg(&args, "--mode");
    assert!(
        [
            "on",
            "mldsa87-off",
            "tx8k-off",
            "accts-off",
            "all-off",
            "none",
            "tx-v1-only"
        ]
        .contains(&mode.as_str()),
        "--mode on|mldsa87-off|tx8k-off|accts-off|all-off|none|tx-v1-only"
    );
    let keys_dir = arg(&args, "--keys-dir");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(arg(&args, "--out"))
        .unwrap();
    let rpc = RpcClient::new_with_commitment(url, CommitmentConfig::confirmed());
    let mut e = E {
        rpc,
        out,
        mode: mode.clone(),
        pass: 0,
        fail: 0,
    };

    let funder = Keypair::new();
    let ed2 = Keypair::new();
    e.fund_ed(&funder.pubkey(), 100 * XNT);
    e.fund_ed(&ed2.pubkey(), 10 * XNT);
    e.row(
        "A",
        "ed25519 funders funded by faucet",
        "funder 100 XNT, ed2 10 XNT",
        e.bal(&funder.pubkey()) == 100 * XNT && e.bal(&ed2.pubkey()) == 10 * XNT,
        json!({"funder": short(&funder.pubkey()), "ed2": short(&ed2.pubkey())}),
    );
    if mode == "none" || mode == "tx-v1-only" {
        suite_v1_off(&mut e, &keys_dir, &funder, &ed2);
        println!("SUMMARY mode={} pass={} fail={}", e.mode, e.pass, e.fail);
        writeln!(
            e.out,
            "{}",
            json!({"summary": true, "mode": e.mode, "pass": e.pass, "fail": e.fail})
        )
        .unwrap();
        return;
    }
    let mut by_level: HashMap<u8, Vec<MlDsaAccountKeypair>> = HashMap::new();
    for level in LEVELS {
        let keys = setup_level(&mut e, &keys_dir, level, &funder);
        by_level.insert(level, keys);
    }
    let k44 = &by_level[&44];
    let k87 = &by_level[&87];

    match mode.as_str() {
        "on" => {
            for level in LEVELS {
                suite_on(&mut e, level, &by_level[&level], &ed2);
            }
            // cross-level transfers
            e.transfer(
                "X1",
                "cross-level: ML-DSA-44 k1 -> ML-DSA-87 k1",
                &Who::Ml(&k44[0]),
                &k87[0].address(),
                XNT / 10,
                false,
            );
            e.transfer(
                "X2",
                "cross-level: ML-DSA-87 k1 -> ML-DSA-44 k1",
                &Who::Ml(&k87[0]),
                &k44[0].address(),
                XNT / 10 + 1,
                false,
            );
            e.transfer(
                "X3",
                "cross-level: ML-DSA-87 k5 -> ML-DSA-44 k5",
                &Who::Ml(&k87[4]),
                &k44[4].address(),
                12_345_678,
                false,
            );
            // cross-level key substitution: ML-DSA-87 key presented for the
            // ML-DSA-44 account (address mismatch)
            {
                let bh = e.rpc.get_latest_blockhash().unwrap();
                let ix = sys_transfer(&k44[1].address(), &ed2.pubkey(), 1_000_000);
                let tx = build_custom(
                    &k44[1].address(),
                    SCHEME_MLDSA_87,
                    k87[1].public_key(),
                    &k87[1],
                    &[ix],
                    bh,
                );
                e.rejected(
                    "X4",
                    "cross-level: valid ML-DSA-87 signature for an ML-DSA-44 account",
                    &tx,
                    &[k44[1].address(), ed2.pubkey()],
                    None,
                );
            }
            // control: ed25519 replay
            {
                let bh = e.rpc.get_latest_blockhash().unwrap();
                let ix = sys_transfer(&ed2.pubkey(), &k44[4].address(), 1_000);
                let m = v1::Message::try_compile_with_config(
                    &ed2.pubkey(),
                    &[ix],
                    bh,
                    builder::default_config(),
                )
                .unwrap();
                let tx = VersionedTransaction::try_new(VersionedMessage::V1(m), &[&ed2]).unwrap();
                let r1 = e.submit(&tx, false, 40);
                let r2 = e.submit(&tx, false, 5);
                e.row(
                    "N7",
                    "control: replay of an ed25519-signed v1 tx",
                    "second send rejected",
                    r1["status"] == "ok" && r2["status"] == "rejected",
                    json!({"first": r1["status"], "replay": r2["status"],
                           "replay_error": r2["error"]}),
                );
            }
        }
        "mldsa87-off" => {
            e.transfer(
                "G44",
                "enable_mldsa_87 OFF: ML-DSA-44 k1 -> ed2 still works",
                &Who::Ml(&k44[0]),
                &ed2.pubkey(),
                1_000_000,
                false,
            );
            let tx = e.build(&Who::Ml(&k87[0]), &ed2.pubkey(), 1_000_000, false);
            e.rejected(
                "G87",
                "enable_mldsa_87 OFF: ML-DSA-87 k1 -> ed2",
                &tx,
                &[k87[0].address(), ed2.pubkey()],
                Some("enable_mldsa_87"),
            );
            let bh = e.rpc.get_latest_blockhash().unwrap();
            let ix = sys_transfer(&ed2.pubkey(), &k87[1].address(), 1_000_000);
            let hybrid = builder::build_v1_transaction(
                &k87[1],
                &[ix],
                &[&ed2],
                bh,
                builder::default_config(),
            )
            .unwrap();
            e.rejected(
                "G87h",
                "enable_mldsa_87 OFF: ML-DSA-87 hybrid (with ed25519 co-signer)",
                &hybrid,
                &[k87[1].address(), ed2.pubkey()],
                Some("enable_mldsa_87"),
            );
            let mut tx = builder::transfer(&k87[0], &ed2.pubkey(), 1000, bh).unwrap();
            tx.signatures[0] = Signature::default();
            let sim = e.simulate(&tx, false);
            e.row(
                "G87s",
                "enable_mldsa_87 OFF: unsigned ML-DSA-87 simulation",
                "error (auth precompile rejects the scheme-87 entry)",
                !sim["err"].is_null() || sim.get("rejected").is_some(),
                sim,
            );
        }
        "tx8k-off" => {
            e.transfer(
                "S44",
                "enable_tx_v1_8k OFF: ML-DSA-44 transfer (4,000 bytes) still works",
                &Who::Ml(&k44[0]),
                &ed2.pubkey(),
                1_000_000,
                false,
            );
            // ML-DSA-44 hybrid of exactly 4,096 bytes: still accepted.
            {
                let bh = e.rpc.get_latest_blockhash().unwrap();
                let ix = sys_transfer(&ed2.pubkey(), &k44[4].address(), 1_000);
                let tx = builder::build_v1_transaction(
                    &k44[0],
                    &[ix],
                    &[&ed2],
                    bh,
                    builder::default_config(),
                )
                .unwrap();
                let r = e.submit(&tx, false, 40);
                let fee_msg = e.fee_for_message(&tx);
                e.row(
                    "S44b",
                    "enable_tx_v1_8k OFF: ML-DSA-44 hybrid of exactly 4,096 bytes",
                    "lands (4,096 is the limit without enable_tx_v1_8k); fee == getFeeForMessage",
                    r["status"] == "ok" && r["size"] == 4096 && fee_msg == r["fee"],
                    json!({"size": r["size"], "status": r["status"], "fee": r["fee"],
                           "fee_for_message": fee_msg, "err": r["err"], "error": r["error"]}),
                );
            }
            // One more instruction: above 4,096 bytes, too large.
            {
                let bh = e.rpc.get_latest_blockhash().unwrap();
                let ixs = [
                    sys_transfer(&ed2.pubkey(), &k44[4].address(), 1_000),
                    sys_transfer(&ed2.pubkey(), &k44[3].address(), 1_000),
                ];
                let tx = builder::build_v1_transaction(
                    &k44[0],
                    &ixs,
                    &[&ed2],
                    bh,
                    builder::default_config(),
                )
                .unwrap();
                let size = wincode::serialized_size(&tx).unwrap();
                assert!(size > 4096, "{size}");
                e.rejected(
                    "S44h",
                    &format!("enable_tx_v1_8k OFF: ML-DSA-44 hybrid of {size} bytes is too large"),
                    &tx,
                    &[
                        k44[0].address(),
                        ed2.pubkey(),
                        k44[4].address(),
                        k44[3].address(),
                    ],
                    None,
                );
            }
            let tx = e.build(&Who::Ml(&k87[0]), &ed2.pubkey(), 1_000_000, false);
            e.rejected(
                "S87",
                "enable_tx_v1_8k OFF: ML-DSA-87 transfer (7,487 bytes) is too large",
                &tx,
                &[k87[0].address(), ed2.pubkey()],
                None,
            );
        }
        "accts-off" => {
            for (id, k) in [("G1-44", &k44[1]), ("G1-87", &k87[1])] {
                let tx = e.build(&Who::Ml(k), &ed2.pubkey(), 1_000_000, false);
                e.rejected(
                    id,
                    &format!(
                        "enable_mldsa_accounts OFF: ML-DSA-{} transfer",
                        k.parameter_set()
                    ),
                    &tx,
                    &[k.address(), ed2.pubkey()],
                    Some("enable_mldsa_accounts"),
                );
                let bh = e.rpc.get_latest_blockhash().unwrap();
                let mut tx = builder::transfer(k, &ed2.pubkey(), 1000, bh).unwrap();
                tx.signatures[0] = Signature::default();
                let sim = e.simulate(&tx, false);
                e.row(
                    &format!("{id}s"),
                    "enable_mldsa_accounts OFF: unsigned simulation",
                    "error (auth program missing)",
                    !sim["err"].is_null() || sim.get("rejected").is_some(),
                    sim,
                );
            }
            e.transfer(
                "G3",
                "enable_mldsa_accounts OFF control: ed25519 -> ed25519",
                &Who::Ed(&ed2),
                &funder.pubkey(),
                1_000_000,
                false,
            );
        }
        "all-off" => {
            // Every ML-DSA gate inactive (precompile, syscall, fee model,
            // accounts, -87, 8 KB); enable_tx_v1 stays on. Native ML-DSA
            // signers are refused at both levels, Ed25519 transfers work
            // and cost what they cost without this release (150 CU x 10).
            let tx = e.build(&Who::Ml(&k44[1]), &ed2.pubkey(), 1_000_000, false);
            e.rejected(
                "H1-44",
                "all ML-DSA gates OFF: ML-DSA-44 transfer (4,000 bytes)",
                &tx,
                &[k44[1].address(), ed2.pubkey()],
                Some("enable_mldsa_accounts"),
            );
            let tx = e.build(&Who::Ml(&k87[1]), &ed2.pubkey(), 1_000_000, false);
            e.rejected(
                "H1-87",
                "all ML-DSA gates OFF: ML-DSA-87 transfer (7,487 bytes, over 4,096)",
                &tx,
                &[k87[1].address(), ed2.pubkey()],
                None,
            );
            let bh = e.rpc.get_latest_blockhash().unwrap();
            let mut tx = builder::transfer(&k44[1], &ed2.pubkey(), 1000, bh).unwrap();
            tx.signatures[0] = Signature::default();
            let sim = e.simulate(&tx, false);
            e.row(
                "H1-44s",
                "all ML-DSA gates OFF: unsigned ML-DSA-44 simulation",
                "error (auth program missing)",
                !sim["err"].is_null() || sim.get("rejected").is_some(),
                sim,
            );
            for (id, legacy, what) in [("H2", true, "legacy"), ("H3", false, "v1")] {
                let (ok, fee) = e.transfer(
                    id,
                    &format!("all ML-DSA gates OFF control: Ed25519 {what} transfer"),
                    &Who::Ed(&ed2),
                    &funder.pubkey(),
                    1_000_000,
                    legacy,
                );
                e.row(
                    &format!("{id}f"),
                    &format!("all ML-DSA gates OFF: Ed25519 {what} transfer fee"),
                    "1,500 lamports (system program 150 CU x 10), as without this release",
                    ok && fee == 1_500,
                    json!({"fee": fee}),
                );
            }
        }
        _ => unreachable!(),
    }
    let fin: Vec<Value> = LEVELS
        .iter()
        .flat_map(|level| {
            by_level[level]
                .iter()
                .enumerate()
                .map(|(i, k)| json!({format!("{level}-{}", NAMES[i]): e.bal(&k.address())}))
                .collect::<Vec<_>>()
        })
        .collect();
    e.row(
        "Z1",
        "final balances",
        "info",
        true,
        json!({"balances": fin, "ed2": e.bal(&ed2.pubkey()), "funder": e.bal(&funder.pubkey())}),
    );
    println!("SUMMARY mode={} pass={} fail={}", e.mode, e.pass, e.fail);
    writeln!(
        e.out,
        "{}",
        json!({"summary": true, "mode": e.mode, "pass": e.pass, "fail": e.fail})
    )
    .unwrap();
}
