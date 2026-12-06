//! `mldsa-cli`: ML-DSA (FIPS 204) keys, X1 address derivation and v1
//! transactions for the ML-DSA precompile / vault / native-account paths.

use {
    anyhow::{Context, Result, anyhow, bail},
    clap::{Args, Parser, Subcommand},
    serde_json::json,
    solana_commitment_config::CommitmentConfig,
    solana_keypair::{Keypair, read_keypair_file},
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_signer::Signer,
    std::{path::PathBuf, process::ExitCode},
    x1_mldsa_cli::{
        MlDsaKeypair,
        derive::{self, VAULT_PROGRAM_ID},
        key, parse_parameter_set,
        tx::{self, TxOptions},
        vault::{self, VaultAccount, VaultAction},
    },
};

#[derive(Parser)]
#[command(name = "mldsa-cli", version, about = "ML-DSA (FIPS 204) client for X1")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an ML-DSA key file (mode 0600). The secret seed is never printed.
    Keygen {
        /// Output key file.
        #[arg(long, default_value = "mldsa-key.json")]
        out: PathBuf,
        /// Parameter set (44, 65 or 87). Only 44 fits in a transaction.
        #[arg(long, default_value_t = 44)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Generate a throwaway Ed25519 keypair file (Solana JSON format, mode 0600)
    /// for use as --payer / --ed25519.
    Ed25519Keygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Print the public key (hex) of a key file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
        /// Print base64 instead of hex.
        #[arg(long)]
        base64: bool,
    },
    /// Vault PDA: seeds [b"mldsa-vault", sha256(param || pubkey)].
    VaultAddress {
        #[arg(long)]
        key: PathBuf,
        /// Override the vault program id.
        #[arg(long, default_value_t = VAULT_PROGRAM_ID)]
        program_id: Pubkey,
    },
    /// Native ML-DSA account address: sha256("x1-mldsa-account-v1" || param || pubkey).
    NativeAddress {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a message (pure ML-DSA, optional context); prints the signature hex.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
    },
    /// Verify a signature against a key file or a hex public key.
    Verify {
        #[arg(long, conflicts_with = "pubkey_hex")]
        key: Option<PathBuf>,
        #[arg(long)]
        pubkey_hex: Option<String>,
        #[arg(long, default_value_t = 44)]
        param: u8,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[arg(long)]
        sig_hex: String,
    },
    /// Send a v1 tx with one self-contained ML-DSA precompile instruction.
    VerifySend {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        /// Message to sign (hex). Default: sha256("x1-mldsa-smoke" || blockhash).
        #[arg(long)]
        msg_hex: Option<String>,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Send a v1 tx with an ML-DSA and an Ed25519 precompile instruction over the same message.
    HybridSend {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        /// Ed25519 keypair whose signature accompanies the ML-DSA one.
        #[arg(long)]
        ed25519: PathBuf,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// ML-DSA vault (program BRh9YB57…). Stubs until pq-vault lands.
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Native ML-DSA accounts (enable_mldsa_accounts). Stubs until native-accounts lands.
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
}

#[derive(Args)]
struct NetArgs {
    /// JSON-RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:18899")]
    url: String,
    /// Ed25519 fee payer keypair (throwaway / relayer; holds no vault funds).
    #[arg(long)]
    payer: PathBuf,
    /// Use this recent blockhash instead of asking the RPC (offline signing / --dry-run).
    #[arg(long)]
    blockhash: Option<solana_hash::Hash>,
}

#[derive(Args)]
struct TxArgs {
    /// v1 compute-unit limit (0 = omit from the tx config).
    #[arg(long, default_value_t = 10_000)]
    cu_limit: u32,
    /// v1 loaded-accounts-data-size limit (0 = omit).
    #[arg(long, default_value_t = 65_536)]
    loaded_data_limit: u32,
    /// v1 priority fee in lamports (0 = omit).
    #[arg(long, default_value_t = 0)]
    priority_fee: u64,
    /// Skip RPC preflight simulation.
    #[arg(long)]
    skip_preflight: bool,
    /// Build and sign, print size and base64, but do not send.
    #[arg(long)]
    dry_run: bool,
    /// Print the result as one JSON object.
    #[arg(long)]
    json: bool,
    /// Negative test: flip one bit of the ML-DSA signature (the precompile must reject the tx).
    #[arg(long)]
    tamper: bool,
}

impl TxArgs {
    fn options(&self) -> TxOptions {
        let nz32 = |v: u32| (v != 0).then_some(v);
        TxOptions {
            compute_unit_limit: nz32(self.cu_limit),
            loaded_accounts_data_size_limit: nz32(self.loaded_data_limit),
            priority_fee: (self.priority_fee != 0).then_some(self.priority_fee),
        }
    }
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Show the decoded vault account (works now; reads the PDA via RPC).
    Show {
        #[arg(long, default_value = "http://127.0.0.1:38899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
    },
    /// Print the bytes an ML-DSA signature must cover for an action (hex).
    Message {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        nonce: u64,
        #[command(subcommand)]
        action: ActionArgs,
    },
    /// Create the vault PDA for --key (payer funds rent).
    Create {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
    },
    /// Transfer lamports out of the vault.
    Transfer {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
    },
    /// Transfer SPL tokens out of the vault.
    TransferToken {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        token_program: Pubkey,
        #[arg(long)]
        mint: Pubkey,
        #[arg(long)]
        dest_ata: Pubkey,
        #[arg(long)]
        amount: u64,
    },
    /// Rotate the vault's ML-DSA key (the PDA does not change).
    Rotate {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        new_key: PathBuf,
    },
    /// Set the vault policy (0 = ML-DSA only, 1 = hybrid).
    SetPolicy {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        policy: u8,
        #[arg(long, default_value_t = Pubkey::default())]
        hybrid_ed25519: Pubkey,
    },
}

#[derive(Subcommand, Clone)]
enum ActionArgs {
    Transfer {
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
    },
    TransferToken {
        #[arg(long)]
        token_program: Pubkey,
        #[arg(long)]
        mint: Pubkey,
        #[arg(long)]
        dest_ata: Pubkey,
        #[arg(long)]
        amount: u64,
    },
    Rotate {
        #[arg(long)]
        new_key: PathBuf,
    },
    SetPolicy {
        #[arg(long)]
        policy: u8,
        #[arg(long, default_value_t = Pubkey::default())]
        hybrid_ed25519: Pubkey,
    },
}

impl ActionArgs {
    fn to_action(&self) -> Result<VaultAction> {
        Ok(match self {
            Self::Transfer { to, lamports } => VaultAction::Transfer {
                destination: *to,
                lamports: *lamports,
            },
            Self::TransferToken {
                token_program,
                mint,
                dest_ata,
                amount,
            } => VaultAction::TransferToken {
                token_program: *token_program,
                mint: *mint,
                dest_ata: *dest_ata,
                amount: *amount,
            },
            Self::Rotate { new_key } => {
                let k = MlDsaKeypair::read(new_key)?;
                VaultAction::RotateKey {
                    new_parameter_set: k.parameter_set().into(),
                    new_mldsa_pubkey: k.public_key(),
                }
            }
            Self::SetPolicy {
                policy,
                hybrid_ed25519,
            } => VaultAction::SetPolicy {
                policy: *policy,
                hybrid_ed25519: *hybrid_ed25519,
            },
        })
    }
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Airdrop to the native ML-DSA address (plain requestAirdrop; works now).
    Airdrop {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        lamports: u64,
    },
    /// Transfer from the native ML-DSA account; the ML-DSA key is fee payer.
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
    },
}

fn decode_hex(name: &str, s: &str) -> Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s).with_context(|| format!("--{name} is not valid hex"))
}

fn read_payer(path: &PathBuf) -> Result<Keypair> {
    read_keypair_file(path).map_err(|e| anyhow!("reading Ed25519 keypair {}: {e}", path.display()))
}

fn rpc(url: &str) -> RpcClient {
    RpcClient::new_with_commitment(url.to_string(), CommitmentConfig::confirmed())
}

fn not_yet(what: &str, status_file: &str) -> Result<()> {
    bail!(
        "not yet implemented: `{what}` waits for the on-chain side ({status_file}); \
         see notes/INTERFACES.md"
    )
}

fn run_send(
    net: &NetArgs,
    txo: &TxArgs,
    label: &str,
    build: impl FnOnce(
        &Keypair,
        solana_hash::Hash,
    ) -> Result<solana_transaction::versioned::VersionedTransaction>,
) -> Result<()> {
    let payer = read_payer(&net.payer)?;
    let client = rpc(&net.url);
    let blockhash = match net.blockhash {
        Some(h) => h,
        None => client
            .get_latest_blockhash()
            .with_context(|| format!("getLatestBlockhash from {}", net.url))?,
    };
    let mut tx = build(&payer, blockhash)?;
    if txo.tamper {
        tx = tx::tamper_mldsa_signature(tx, &payer)?;
    }
    if txo.dry_run {
        let wire = tx::wire_bytes(&tx)?;
        let size = tx::check_size(&tx)?;
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        if txo.json {
            println!(
                "{}",
                json!({"command": label, "signature": tx.signatures[0].to_string(), "size": size, "base64": b64})
            );
        } else {
            println!(
                "signature: {}\nsize: {size}\nbase64: {b64}",
                tx.signatures[0]
            );
        }
        return Ok(());
    }
    let report = tx::send_and_report(&client, &tx, txo.skip_preflight)?;
    if txo.json {
        let mut v = report.to_json();
        v["command"] = json!(label);
        println!("{v}");
    } else {
        println!("command:   {label}");
        println!("signature: {}", report.signature);
        println!(
            "slot:      {}",
            report.slot.map_or("-".into(), |s| s.to_string())
        );
        println!(
            "status:    {}",
            if report.ok {
                "ok".to_string()
            } else {
                format!("err {}", report.err.clone().unwrap_or_default())
            }
        );
        println!("size:      {} bytes", report.size);
        println!(
            "cu:        {}",
            report.compute_units.map_or("-".into(), |s| s.to_string())
        );
        println!(
            "fee:       {}",
            report.fee.map_or("-".into(), |s| s.to_string())
        );
    }
    if !report.ok {
        bail!("transaction failed on chain");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Keygen { out, param, force } => {
            let kp = MlDsaKeypair::generate(parse_parameter_set(param)?)?;
            kp.write(&out, force)?;
            let pk = kp.public_key();
            let p = u8::from(kp.parameter_set());
            println!("wrote {} (ML-DSA-{p}, mode 0600)", out.display());
            println!("vault address:  {}", derive::vault_pda(p, &pk).0);
            println!("native address: {}", derive::native_address(p, &pk));
        }
        Cmd::Ed25519Keygen { out, force } => {
            if out.exists() && !force {
                bail!("{} exists (use --force to overwrite)", out.display());
            }
            let kp = Keypair::new();
            solana_keypair::write_keypair_file(&kp, &out)
                .map_err(|e| anyhow!("writing {}: {e}", out.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))?;
            }
            println!("{}", kp.pubkey());
        }
        Cmd::Pubkey { key, base64 } => {
            let pk = MlDsaKeypair::read(&key)?.public_key();
            if base64 {
                use base64::Engine;
                println!("{}", base64::engine::general_purpose::STANDARD.encode(pk));
            } else {
                println!("{}", hex::encode(pk));
            }
        }
        Cmd::VaultAddress { key, program_id } => {
            let kp = MlDsaKeypair::read(&key)?;
            let (pda, bump) = derive::vault_pda_with_program(
                &program_id,
                kp.parameter_set().into(),
                &kp.public_key(),
            );
            println!("{pda}");
            eprintln!("bump: {bump}");
        }
        Cmd::NativeAddress { key } => {
            let kp = MlDsaKeypair::read(&key)?;
            println!(
                "{}",
                derive::native_address(kp.parameter_set().into(), &kp.public_key())
            );
        }
        Cmd::Sign {
            key,
            msg_hex,
            ctx_hex,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let sig = kp.sign(
                &decode_hex("msg-hex", &msg_hex)?,
                &decode_hex("ctx-hex", &ctx_hex)?,
            )?;
            println!("{}", hex::encode(sig));
        }
        Cmd::Verify {
            key,
            pubkey_hex,
            param,
            msg_hex,
            ctx_hex,
            sig_hex,
        } => {
            let (p, pk) = match (key, pubkey_hex) {
                (Some(k), _) => {
                    let kp = MlDsaKeypair::read(&k)?;
                    (kp.parameter_set(), kp.public_key())
                }
                (None, Some(h)) => (parse_parameter_set(param)?, decode_hex("pubkey-hex", &h)?),
                (None, None) => bail!("pass --key or --pubkey-hex"),
            };
            let ok = key::verify(
                p,
                &pk,
                &decode_hex("msg-hex", &msg_hex)?,
                &decode_hex("ctx-hex", &ctx_hex)?,
                &decode_hex("sig-hex", &sig_hex)?,
            );
            println!("{}", if ok { "valid" } else { "INVALID" });
            if !ok {
                bail!("signature does not verify");
            }
        }
        Cmd::VerifySend {
            net,
            key,
            msg_hex,
            ctx_hex,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let ctx = decode_hex("ctx-hex", &ctx_hex)?;
            let explicit = msg_hex.map(|m| decode_hex("msg-hex", &m)).transpose()?;
            let opts = txo.options();
            run_send(&net, &txo, "verify-send", |payer, bh| {
                let msg = explicit.unwrap_or_else(|| {
                    use sha2::{Digest, Sha256};
                    Sha256::new()
                        .chain_update(b"x1-mldsa-smoke")
                        .chain_update(bh.as_ref())
                        .finalize()
                        .to_vec()
                });
                tx::build_verify_tx(payer, &kp, &msg, &ctx, bh, &opts)
            })?;
        }
        Cmd::HybridSend {
            net,
            key,
            ed25519,
            msg_hex,
            ctx_hex,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let ed = read_payer(&ed25519)?;
            let msg = decode_hex("msg-hex", &msg_hex)?;
            let ctx = decode_hex("ctx-hex", &ctx_hex)?;
            let opts = txo.options();
            run_send(&net, &txo, "hybrid-send", |payer, bh| {
                tx::build_hybrid_tx(payer, &kp, &ed, &msg, &ctx, bh, &opts)
            })?;
        }
        Cmd::Vault { cmd } => vault_cmd(cmd)?,
        Cmd::Account { cmd } => match cmd {
            AccountCmd::Airdrop { url, key, lamports } => {
                let kp = MlDsaKeypair::read(&key)?;
                let addr = derive::native_address(kp.parameter_set().into(), &kp.public_key());
                let client = rpc(&url);
                let sig = client
                    .request_airdrop(&addr, lamports)
                    .context("requestAirdrop")?;
                client
                    .poll_for_signature_with_commitment(&sig, CommitmentConfig::confirmed())
                    .context("confirming airdrop")?;
                println!("airdropped {lamports} lamports to {addr}: {sig}");
            }
            AccountCmd::Transfer { key, .. } => {
                let kp = MlDsaKeypair::read(&key)?;
                eprintln!(
                    "native address: {}",
                    derive::native_address(kp.parameter_set().into(), &kp.public_key())
                );
                not_yet(
                    "account transfer",
                    "native-accounts/notes/STATUS, notes/native-wire.md",
                )?
            }
        },
    }
    Ok(())
}

fn vault_cmd(cmd: VaultCmd) -> Result<()> {
    let pda_of = |key: &PathBuf| -> Result<(MlDsaKeypair, Pubkey)> {
        let kp = MlDsaKeypair::read(key)?;
        let pda = derive::vault_pda(kp.parameter_set().into(), &kp.public_key()).0;
        Ok((kp, pda))
    };
    match cmd {
        VaultCmd::Show { url, key } => {
            let (_, pda) = pda_of(&key)?;
            let acc = rpc(&url)
                .get_account(&pda)
                .with_context(|| format!("fetching vault {pda}"))?;
            let v = VaultAccount::unpack(&acc.data)?;
            let pk_hash = {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(&v.mldsa_pubkey))
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "address": pda.to_string(),
                    "owner": acc.owner.to_string(),
                    "lamports": acc.lamports,
                    "version": v.version,
                    "parameter_set": v.parameter_set,
                    "policy": v.policy,
                    "nonce": v.nonce,
                    "rotation": v.rotation,
                    "hybrid_ed25519": v.hybrid_ed25519.to_string(),
                    "mldsa_pubkey_sha256": pk_hash,
                }))?
            );
        }
        VaultCmd::Message { key, nonce, action } => {
            let (_, pda) = pda_of(&key)?;
            let m = vault::vault_signed_message(&pda, nonce, &action.to_action()?);
            println!("{}", hex::encode(m));
        }
        VaultCmd::Create { key, .. }
        | VaultCmd::Transfer { key, .. }
        | VaultCmd::TransferToken { key, .. }
        | VaultCmd::Rotate { key, .. }
        | VaultCmd::SetPolicy { key, .. } => {
            let (_, pda) = pda_of(&key)?;
            eprintln!("vault address: {pda}");
            not_yet("vault", "pq-vault/notes/STATUS, notes/vault-ix.md")?
        }
    }
    Ok(())
}
