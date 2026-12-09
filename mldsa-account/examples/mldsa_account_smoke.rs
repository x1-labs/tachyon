//! Smoke client for X1 native ML-DSA accounts (`enable_mldsa_accounts`).
//!
//! ```text
//! mldsa_account_smoke keygen   --out KEY.json [--seed-hex HEX32] [--level 44|87]   (refuses to overwrite KEY.json)
//! mldsa_account_smoke address  --key KEY.json
//! mldsa_account_smoke airdrop  --url URL --key KEY.json --lamports N
//! mldsa_account_smoke balance  --url URL --key KEY.json
//! mldsa_account_smoke transfer --url URL --key KEY.json --to PUBKEY --lamports N
//!                              [--tamper] [--skip-preflight] [--no-confirm] [--simulate-unsigned]
//! ```
//!
//! The key file is JSON: `{"scheme":"ml-dsa-44","parameter_set":44,
//! "seed":"<64 hex chars>","public_key":"<hex>","address":"<base58>",
//! "address_version":2,"bump":N}`. The seed is the FIPS 204 key-generation
//! seed (`xi`); keep the file private. The address is always re-derived from
//! the seed (v2, off-curve); a stale `address` field is reported and ignored.
//! `--level 87` (default 44) makes an ML-DSA-87 key (`"scheme":"ml-dsa-87",
//! "parameter_set":87`; needs `enable_mldsa_87` and, for its 7,487-byte
//! transfer, `enable_tx_v1_8k`). A key file without `parameter_set` is
//! ML-DSA-44.
//! `transfer` prints one JSON line with signature, slot, status, size, fee
//! and compute units, for RESULTS.md / results.json.

// Command-line argument handling in a dev tool; indexes are bounded by the inputs.
#![allow(clippy::arithmetic_side_effects)]

use {
    serde_json::{Value, json},
    solana_commitment_config::CommitmentConfig,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::{
        config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig},
        request::RpcRequest,
    },
    std::{collections::HashMap, process::exit, str::FromStr, thread::sleep, time::Duration},
    x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer},
};

fn usage() -> ! {
    eprintln!(
        "usage: mldsa_account_smoke <keygen|address|airdrop|balance|transfer> [--out F] [--key F] \
         [--url U] [--to PK] [--lamports N] [--seed-hex H] [--level 44|87] [--tamper] \
         [--skip-preflight] [--no-confirm]"
    );
    exit(2)
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load_key(path: &str) -> MlDsaAccountKeypair {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read key file"))
        .expect("key file JSON");
    let seed: [u8; 32] = hex_decode(v["seed"].as_str().expect("seed"))
        .try_into()
        .expect("32-byte seed");
    let parameter_set = v["parameter_set"].as_u64().unwrap_or(44);
    let key = u8::try_from(parameter_set)
        .ok()
        .and_then(|ps| MlDsaAccountKeypair::from_seed_with_parameter_set(ps, &seed))
        .unwrap_or_else(|| panic!("{path}: unsupported parameter_set {parameter_set}"));
    let stored = v["address"].as_str().unwrap_or_default();
    if !stored.is_empty() && stored != key.address().to_string() {
        eprintln!(
            "warning: {path}: stored address {stored} is not the v2 (off-curve) address {}; using \
             the derived address",
            key.address()
        );
    }
    key
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else {
        usage()
    };
    let mut opts: HashMap<String, String> = HashMap::new();
    let mut i = 1;
    while i < args.len() {
        let k = args[i].trim_start_matches("--").to_string();
        if matches!(
            k.as_str(),
            "tamper" | "skip-preflight" | "no-confirm" | "simulate-unsigned"
        ) {
            opts.insert(k, "1".into());
            i += 1;
        } else {
            let v = args.get(i + 1).cloned().unwrap_or_else(|| usage());
            opts.insert(k, v);
            i += 2;
        }
    }
    let opt = |k: &str| opts.get(k).cloned().unwrap_or_else(|| usage());
    let client = || RpcClient::new_with_commitment(opt("url"), CommitmentConfig::confirmed());

    match cmd.as_str() {
        "keygen" => {
            let seed: [u8; 32] = match opts.get("seed-hex") {
                Some(h) => hex_decode(h).try_into().expect("32-byte seed"),
                None => {
                    let mut s = [0u8; 32];
                    getrandom(&mut s);
                    s
                }
            };
            let level: u8 = opts
                .get("level")
                .map(|l| l.parse().expect("--level 44|87"))
                .unwrap_or(44);
            let key = MlDsaAccountKeypair::from_seed_with_parameter_set(level, &seed)
                .unwrap_or_else(|| {
                    eprintln!("--level must be 44 or 87");
                    exit(2)
                });
            let out = opt("out");
            let body = json!({
                "scheme": format!("ml-dsa-{level}"),
                "parameter_set": level,
                "seed": hex_encode(&seed),
                "public_key": hex_encode(key.public_key()),
                "address": key.address().to_string(),
                "address_version": 2,
                "bump": key.address_and_bump().unwrap().1,
            });
            // Create the file owner-only (0600) before any secret is written, and
            // never overwrite an existing key file.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&out)
                .unwrap_or_else(|e| panic!("create key file {out}: {e}"));
            std::io::Write::write_all(
                &mut file,
                serde_json::to_string_pretty(&body).unwrap().as_bytes(),
            )
            .unwrap();
            println!("{}", key.address());
        }
        "address" => println!("{}", load_key(&opt("key")).address()),
        "balance" => {
            let key = load_key(&opt("key"));
            println!("{}", client().get_balance(&key.address()).unwrap());
        }
        "airdrop" => {
            let key = load_key(&opt("key"));
            let lamports: u64 = opt("lamports").parse().unwrap();
            let client = client();
            let sig = client.request_airdrop(&key.address(), lamports).unwrap();
            for _ in 0..60 {
                if client.confirm_transaction(&sig).unwrap_or(false) {
                    break;
                }
                sleep(Duration::from_millis(500));
            }
            println!(
                "{}",
                json!({"airdrop": sig.to_string(), "address": key.address().to_string(),
                       "balance": client.get_balance(&key.address()).unwrap()})
            );
        }
        "transfer" => {
            let key = load_key(&opt("key"));
            let to = Pubkey::from_str(&opt("to")).expect("--to pubkey");
            let lamports: u64 = opt("lamports").parse().unwrap();
            let client = client();
            let blockhash = client.get_latest_blockhash().unwrap();
            let mut tx = transfer(&key, &to, lamports, blockhash).unwrap();
            if opts.contains_key("tamper") {
                // flip one bit of the lamports after signing
                if let solana_message::VersionedMessage::V1(m) = &mut tx.message {
                    m.instructions[0].data[4] ^= 1;
                }
            }
            if opts.contains_key("simulate-unsigned") {
                // Preview before signing: all-zero signature slot,
                // simulateTransaction with sigVerify=false.
                tx.signatures[0] = solana_signature::Signature::default();
                let config = RpcSimulateTransactionConfig {
                    sig_verify: false,
                    commitment: Some(CommitmentConfig::confirmed()),
                    ..RpcSimulateTransactionConfig::default()
                };
                let row = match client.simulate_transaction_with_config(&tx, config) {
                    Ok(r) => json!({
                        "kind": "simulate-unsigned",
                        "status": if r.value.err.is_none() { "ok" } else { "err" },
                        "err": r.value.err.map(|e| format!("{e:?}")),
                        "fee": r.value.fee,
                        "compute_units": r.value.units_consumed,
                    }),
                    Err(err) => json!({"kind": "simulate-unsigned", "status": "rejected",
                                       "error": err.to_string()}),
                };
                println!("{row}");
                return;
            }
            let size = wincode::serialized_size(&tx).unwrap();
            let before = client.get_balance(&key.address()).unwrap_or(0);
            let config = RpcSendTransactionConfig {
                skip_preflight: opts.contains_key("skip-preflight"),
                preflight_commitment: Some(CommitmentConfig::confirmed().commitment),
                ..RpcSendTransactionConfig::default()
            };
            let sent = client.send_transaction_with_config(&tx, config);
            let mut row = json!({
                "kind": if opts.contains_key("tamper") { "transfer-tampered" } else { "transfer" },
                "parameter_set": key.parameter_set(),
                "from": key.address().to_string(),
                "to": to.to_string(),
                "lamports": lamports,
                "size": size,
                "signature": tx.signatures[0].to_string(),
            });
            match sent {
                Err(err) => {
                    row["status"] = json!("rejected");
                    row["error"] = json!(err.to_string());
                }
                Ok(sig) if opts.contains_key("no-confirm") => {
                    row["status"] = json!("sent");
                    row["signature"] = json!(sig.to_string());
                }
                Ok(sig) => {
                    let mut meta = Value::Null;
                    for _ in 0..60 {
                        let r: Result<Value, _> = client.send(
                            RpcRequest::GetTransaction,
                            json!([sig.to_string(), {"encoding": "json",
                                "commitment": "confirmed",
                                "maxSupportedTransactionVersion": 1}]),
                        );
                        if let Ok(v) = r {
                            if !v.is_null() {
                                meta = v;
                                break;
                            }
                        }
                        sleep(Duration::from_millis(500));
                    }
                    let after = client.get_balance(&key.address()).unwrap_or(0);
                    row["slot"] = meta["slot"].clone();
                    row["err"] = meta["meta"]["err"].clone();
                    row["fee"] = meta["meta"]["fee"].clone();
                    row["compute_units"] = meta["meta"]["computeUnitsConsumed"].clone();
                    row["status"] = if meta.is_null() {
                        json!("not-found")
                    } else if meta["meta"]["err"].is_null() {
                        json!("ok")
                    } else {
                        json!("err")
                    };
                    row["balance_before"] = json!(before);
                    row["balance_after"] = json!(after);
                    row["to_balance"] = json!(client.get_balance(&to).unwrap_or(0));
                }
            }
            println!("{row}");
        }
        _ => usage(),
    }
}

fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("read /dev/urandom");
}
