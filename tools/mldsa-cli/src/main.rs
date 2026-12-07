//! `mldsa-cli`: ML-DSA (FIPS 204) keys, X1 address derivation and v1
//! transactions for the ML-DSA precompile / vault / native-account paths.

use {
    anyhow::{Context, Result, anyhow, bail, ensure},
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
        key, native, parse_parameter_set,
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

// Parsed once at startup; boxing the larger variants buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Generate an ML-DSA key file (mode 0600). The secret seed is never printed.
    Keygen {
        /// Output key file.
        #[arg(long, default_value = "mldsa-key.json")]
        out: PathBuf,
        /// Parameter set (44, 65 or 87). Native accounts take 44 or 87 (87
        /// needs enable_mldsa_87 and, at ~7.5 KB per tx, enable_tx_v1_8k); the
        /// vault commands take 44 only (ML-DSA-87 vaults exist only in the
        /// program's syscall build and are not handled by this CLI).
        #[arg(long, default_value_t = 44)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Generate a throwaway Ed25519 keypair file (Solana JSON format, mode 0600)
    /// for use as --payer / --ed25519.
    Ed25519Keygen {
        #[arg(long, required_unless_present = "show")]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        /// Print the public key of an existing Ed25519 keypair file instead.
        #[arg(long, conflicts_with = "out")]
        show: Option<PathBuf>,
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
    /// Native ML-DSA account address (v2, off-curve): first bump in 255..0 with
    /// sha256("x1-mldsa-account-v2" || p || pubkey || bump) not an Ed25519 point,
    /// p = 44 or 87 (ML-DSA-44 / ML-DSA-87 keys; ML-DSA-65 is refused).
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
    /// ML-DSA vault (program BRh9YB57…), format from pq-vault/notes/vault-ix.md.
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Native ML-DSA accounts (enable_mldsa_accounts), format from native-accounts/notes/native-wire.md.
    /// ML-DSA-44 or ML-DSA-87 keys; -87 needs enable_mldsa_87 and enable_tx_v1_8k.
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
    /// Default: 10000 for precompile-only txs, 1400000 for vault txs.
    #[arg(long)]
    cu_limit: Option<u32>,
    /// v1 loaded-accounts-data-size limit (0 = omit).
    /// Default: 65536 for precompile-only txs, 8 MiB for vault txs.
    #[arg(long)]
    loaded_data_limit: Option<u32>,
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
    /// Negative test: flip one bit of the ML-DSA signature (precompile or
    /// inline vault signature), so the tx must fail.
    #[arg(long)]
    tamper: bool,
}

const PRECOMPILE_CU: u32 = 10_000;
const PRECOMPILE_LOADED: u32 = 64 * 1024;
const VAULT_CU: u32 = 1_400_000;
const VAULT_LOADED: u32 = 8 * 1024 * 1024;

impl TxArgs {
    fn options(&self, default_cu: u32, default_loaded: u32) -> TxOptions {
        let nz32 = |v: u32| (v != 0).then_some(v);
        TxOptions {
            compute_unit_limit: nz32(self.cu_limit.unwrap_or(default_cu)),
            loaded_accounts_data_size_limit: nz32(self.loaded_data_limit.unwrap_or(default_loaded)),
            priority_fee: (self.priority_fee != 0).then_some(self.priority_fee),
        }
    }
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Show the decoded vault account.
    Show {
        #[arg(long, default_value = "http://127.0.0.1:38899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        /// Vault address (default: PDA of --key; pass it after a key rotation).
        #[arg(long)]
        vault: Option<Pubkey>,
    },
    /// Print the bytes an ML-DSA signature must cover for an action (hex).
    /// The v3 message includes the cluster id (derived from --cluster NAME, or
    /// --cluster-id HEX) and valid_until_slot. Offline, give --nonce and
    /// --valid-until-slot; with --url they default to the vault's nonce and
    /// the current slot + --valid-for-slots, and the account's cluster id is
    /// checked against the selected one.
    Message {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        vault: Option<Pubkey>,
        /// Nonce to sign (default with --url: the vault's current nonce).
        #[arg(long)]
        nonce: Option<u64>,
        /// Last slot at which the action may execute (required offline).
        #[arg(long)]
        valid_until_slot: Option<u64>,
        /// With --url and no --valid-until-slot: current slot + this (at most 216000).
        #[arg(long, default_value_t = vault::DEFAULT_VALID_FOR_SLOTS)]
        valid_for_slots: u64,
        /// Refuse if valid_until_slot would exceed this.
        #[arg(long)]
        max_valid_until_slot: Option<u64>,
        /// With --url: refuse unless the vault's nonce is this.
        #[arg(long)]
        expect_nonce: Option<u64>,
        /// Cluster to sign for (the name the vault program was built with,
        /// e.g. x1-localnet); cluster id = sha256("x1-mldsa-vault-cluster" || name).
        #[arg(long, conflicts_with = "cluster_id")]
        cluster: Option<String>,
        /// Cluster id as 64 hex characters (offline use).
        #[arg(long)]
        cluster_id: Option<String>,
        /// RPC URL: read the nonce (if --nonce is omitted) from the vault
        /// account and refuse if the account's cluster id differs from the
        /// selected one. The id is never taken from the account.
        #[arg(long)]
        url: Option<String>,
        #[command(subcommand)]
        action: ActionArgs,
    },
    /// Create the vault PDA for --key (the payer funds rent; policy 0).
    Create {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        /// Also transfer this many lamports from the payer into the vault.
        #[arg(long, default_value_t = 0)]
        fund: u64,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Fill the vault's on-chain key cache (permissionless; needed after
    /// create and after rotate). Repeats until the cache is complete.
    Prepare {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        vault: Option<Pubkey>,
        /// Maximum number of Prepare transactions to send.
        #[arg(long, default_value_t = 8)]
        max_rounds: u32,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Transfer lamports out of the vault.
    Transfer {
        #[command(flatten)]
        va: VaultTxArgs,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
    },
    /// Transfer SPL tokens out of the vault (TransferChecked CPI).
    TransferToken {
        #[command(flatten)]
        va: VaultTxArgs,
        #[arg(long, default_value = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")]
        token_program: Pubkey,
        #[arg(long)]
        mint: Pubkey,
        /// Destination token account.
        #[arg(long)]
        dest_ata: Pubkey,
        /// Vault-owned source token account (default: the vault's ATA).
        #[arg(long)]
        source: Option<Pubkey>,
        #[arg(long)]
        amount: u64,
    },
    /// Rotate the vault's ML-DSA key; signed by the current --key (the PDA does not change).
    Rotate {
        #[command(flatten)]
        va: VaultTxArgs,
        #[arg(long)]
        new_key: PathBuf,
    },
    /// Set the vault policy (0 = ML-DSA only, 1 = hybrid Ed25519 + ML-DSA).
    SetPolicy {
        #[command(flatten)]
        va: VaultTxArgs,
        #[arg(long)]
        policy: u8,
        /// New hybrid Ed25519 keypair (required for policy 1; it must co-sign).
        #[arg(long)]
        new_hybrid: Option<PathBuf>,
    },
    /// Consume the vault nonce without doing anything else: voids an
    /// outstanding signature for that nonce, and, signed by the new key
    /// (--key NEW --vault ADDR), confirms a pending rotation.
    Cancel {
        #[command(flatten)]
        va: VaultTxArgs,
    },
    /// Restore the previous key of a rotation the new key never confirmed
    /// (permissionless; only after rotated_slot + 216000).
    RevertRotate {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        vault: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
}

#[derive(Args)]
struct VaultTxArgs {
    #[command(flatten)]
    net: NetArgs,
    /// Current ML-DSA key of the vault.
    #[arg(long)]
    key: PathBuf,
    /// Vault address (default: PDA of --key; required after a key rotation).
    #[arg(long)]
    vault: Option<Pubkey>,
    /// Current hybrid Ed25519 co-signer (required when the vault policy is 1).
    #[arg(long)]
    hybrid: Option<PathBuf>,
    /// Signature placement: inline (in the vault ix) or precompile (separate
    /// MLDSASigVerify ix; does not fit 4096 bytes today).
    #[arg(long, value_enum, default_value_t = ModeArg::Inline)]
    mode: ModeArg,
    /// Sign with this nonce instead of the on-chain one (replay test).
    #[arg(long)]
    nonce: Option<u64>,
    /// The signature expires after current slot + this many slots (v3
    /// valid_until_slot; the program rejects later execution with Custom 15).
    /// At most 216000 (the program's cap, Custom 19).
    #[arg(long, default_value_t = vault::DEFAULT_VALID_FOR_SLOTS)]
    valid_for_slots: u64,
    /// Sign with this valid_until_slot instead of current slot + --valid-for-slots
    /// (must be within [slot, slot + 216000] of the RPC's slot).
    #[arg(long, conflicts_with = "valid_for_slots")]
    valid_until_slot: Option<u64>,
    /// Refuse to sign if valid_until_slot would exceed this (an upper bound you
    /// know independently of the RPC, which reports the current slot).
    #[arg(long)]
    max_valid_until_slot: Option<u64>,
    /// Refuse to sign unless the vault's nonce (as reported by the RPC) is this.
    #[arg(long)]
    expect_nonce: Option<u64>,
    /// TEST ONLY: sign an explicit --valid-until-slot that is already below the
    /// RPC's slot (exercises the program's Expired check, Custom 15; slots do
    /// not go back, so it can never execute). It does NOT waive the upper
    /// bound: beyond slot + 216000 or --max-valid-until-slot is still refused
    /// (such a signature would become valid later). Needs --valid-until-slot
    /// and conflicts with --valid-for-slots.
    #[arg(
        long,
        hide = true,
        requires = "valid_until_slot",
        conflicts_with = "valid_for_slots"
    )]
    unsafe_skip_validity_check: bool,
    /// Cluster you intend to sign for (the name the vault program was built
    /// with, e.g. x1-mainnet). The signed cluster id is derived from it, and
    /// the CLI refuses to sign if the vault account belongs to another
    /// cluster. Required unless --url is a loopback address (then x1-localnet).
    #[arg(long)]
    cluster: Option<String>,
    #[command(flatten)]
    txo: TxArgs,
}

#[derive(clap::ValueEnum, Clone, Copy, PartialEq, Eq)]
enum ModeArg {
    Inline,
    Precompile,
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
        #[arg(long, default_value = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")]
        token_program: Pubkey,
        #[arg(long)]
        mint: Pubkey,
        /// Vault-owned source token account (default: the vault's ATA). Signed.
        #[arg(long)]
        source: Option<Pubkey>,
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
    Cancel,
}

impl ActionArgs {
    fn to_action(&self, vault: &Pubkey) -> Result<VaultAction> {
        let action = self.to_action_unchecked(vault)?;
        action.validate(vault)?;
        Ok(action)
    }

    fn to_action_unchecked(&self, vault: &Pubkey) -> Result<VaultAction> {
        Ok(match self {
            Self::Transfer { to, lamports } => VaultAction::Transfer {
                destination: *to,
                lamports: *lamports,
            },
            Self::Cancel => VaultAction::Cancel,
            Self::TransferToken {
                token_program,
                mint,
                source,
                dest_ata,
                amount,
            } => VaultAction::TransferToken {
                token_program: *token_program,
                mint: *mint,
                source: source
                    .unwrap_or_else(|| vault::associated_token_address(vault, mint, token_program)),
                dest_ata: *dest_ata,
                amount: *amount,
            },
            Self::Rotate { new_key } => {
                let k = MlDsaKeypair::read(new_key)?;
                derive::check_44_key(
                    "the vault program",
                    k.parameter_set().into(),
                    &k.public_key(),
                )
                .context("--new-key")?;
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
    /// Transfer from the native ML-DSA account; the ML-DSA key is the fee
    /// payer and only signer (no Ed25519 payer). Needs enable_mldsa_accounts;
    /// an ML-DSA-87 key also needs enable_mldsa_87 and enable_tx_v1_8k (the
    /// transfer is 7487 bytes, over the 4096-byte v1 limit).
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
        /// Use this recent blockhash instead of asking the RPC.
        #[arg(long)]
        blockhash: Option<solana_hash::Hash>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Show the native account's address and balance.
    Show {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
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

fn run_send(
    net: &NetArgs,
    txo: &TxArgs,
    label: &str,
    extra_signers: &[&Keypair],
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
        let signers = tx::unique_signers(&payer, extra_signers);
        tx = tx::tamper_mldsa_signature(tx, &signers)?;
    }
    finish_send(&client, &tx, txo, label)
}

fn finish_send(
    client: &RpcClient,
    tx: &solana_transaction::versioned::VersionedTransaction,
    txo: &TxArgs,
    label: &str,
) -> Result<()> {
    let size = tx::check_size(tx)?;
    if tx::needs_tx_v1_8k(size) {
        eprintln!(
            "note: {size} bytes is over the {}-byte v1 limit; the cluster needs enable_tx_v1_8k \
             (v1 up to {} bytes)",
            tx::MAX_V1_TX_SIZE,
            tx::MAX_V1_TX_SIZE_8K
        );
    }
    if txo.dry_run {
        let wire = tx::wire_bytes(tx)?;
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
    let report = tx::send_and_report(client, tx, txo.skip_preflight)?;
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
            match derive::vault_address(&VAULT_PROGRAM_ID, p, &pk) {
                Ok((a, _)) => println!("vault address:  {a}"),
                Err(_) => {
                    println!(
                        "vault address:  n/a (mldsa-cli vault commands support ML-DSA-44 only)"
                    )
                }
            }
            match native::address(&kp) {
                Ok(a) => println!("native address: {a}"),
                Err(_) => println!(
                    "native address: n/a (native accounts support ML-DSA-44 and ML-DSA-87 only)"
                ),
            }
        }
        Cmd::Ed25519Keygen { out, force, show } => {
            if let Some(path) = show {
                println!("{}", read_payer(&path)?.pubkey());
                return Ok(());
            }
            let out = out.expect("clap enforces --out");
            let kp = Keypair::new();
            // Solana CLI keypair format (JSON array of 64 bytes), written with
            // mode 0600 set before any secret byte lands in the file.
            let json = serde_json::to_string(&kp.to_bytes().to_vec())?;
            x1_mldsa_cli::key::write_secret_file(&out, json.as_bytes(), force)?;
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
            let (pda, bump) =
                derive::vault_address(&program_id, kp.parameter_set().into(), &kp.public_key())?;
            println!("{pda}");
            eprintln!("bump: {bump}");
        }
        Cmd::NativeAddress { key } => {
            let kp = MlDsaKeypair::read(&key)?;
            println!("{}", native::address(&kp)?);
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
            let opts = txo.options(PRECOMPILE_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "verify-send", &[], |payer, bh| {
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
            let opts = txo.options(PRECOMPILE_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "hybrid-send", &[], |payer, bh| {
                tx::build_hybrid_tx(payer, &kp, &ed, &msg, &ctx, bh, &opts)
            })?;
        }
        Cmd::Vault { cmd } => vault_cmd(cmd)?,
        Cmd::Account { cmd } => match cmd {
            AccountCmd::Airdrop { url, key, lamports } => {
                let kp = MlDsaKeypair::read(&key)?;
                // Same check as `account transfer`: never fund an address that
                // no transaction can spend (ML-DSA-65 keys).
                let addr = native::address(&kp)?;
                let client = rpc(&url);
                let sig = client
                    .request_airdrop(&addr, lamports)
                    .context("requestAirdrop")?;
                client
                    .poll_for_signature_with_commitment(&sig, CommitmentConfig::confirmed())
                    .context("confirming airdrop")?;
                println!("airdropped {lamports} lamports to {addr}: {sig}");
            }
            AccountCmd::Transfer {
                url,
                key,
                to,
                lamports,
                blockhash,
                txo,
            } => {
                let kp = MlDsaKeypair::read(&key)?;
                let client = rpc(&url);
                let bh = match blockhash {
                    Some(h) => h,
                    None => client
                        .get_latest_blockhash()
                        .context("getLatestBlockhash")?,
                };
                let d = native::default_options();
                let opts = txo.options(
                    d.compute_unit_limit.unwrap_or(0),
                    d.loaded_accounts_data_size_limit.unwrap_or(0),
                );
                let mut t = native::transfer(&kp, &to, lamports, bh, &opts)?;
                if txo.tamper {
                    t = native::tamper(t)?;
                }
                eprintln!("from (native ML-DSA address): {}", native::address(&kp)?);
                finish_send(&client, &t, &txo, "account-transfer")?;
            }
            AccountCmd::Show { url, key } => {
                let kp = MlDsaKeypair::read(&key)?;
                let addr = native::address(&kp)?;
                let bal = rpc(&url).get_balance(&addr).context("getBalance")?;
                println!("{}", json!({"address": addr.to_string(), "lamports": bal}));
            }
        },
    }
    Ok(())
}

/// `valid_until_slot` for a new signature: `explicit`, or the RPC's current
/// (confirmed) slot plus `valid_for`. Refused unless it lies in
/// `[slot, slot + MAX_VALIDITY_SLOTS]` (the program's rule) and, if given, at
/// or below `max_until`. The window bounds how long a signature, which anyone
/// holding it may submit, stays usable. The slot comes from the RPC: a
/// hostile node can still shift the window (not lengthen it); pass
/// `--max-valid-until-slot` from an independent source to bound it.
fn valid_until(
    client: &RpcClient,
    explicit: Option<u64>,
    valid_for: u64,
    max_until: Option<u64>,
    allow_expired: bool,
) -> Result<u64> {
    let slot = client.get_slot().context("getSlot")?;
    let vu = match explicit {
        Some(v) => v,
        None => {
            ensure!(
                (1..=vault::MAX_VALIDITY_SLOTS).contains(&valid_for),
                "--valid-for-slots must be 1..={} (the program's cap)",
                vault::MAX_VALIDITY_SLOTS
            );
            slot.checked_add(valid_for)
                .ok_or_else(|| anyhow!("valid_until_slot overflows (RPC slot {slot})"))?
        }
    };
    check_window(
        Some(slot),
        vu,
        max_until,
        allow_expired && explicit.is_some(),
    )?;
    eprintln!(
        "signature valid until slot {vu} (RPC slot {slot} + {}); the slot and nonce come from the RPC",
        vu.saturating_sub(slot)
    );
    Ok(vu)
}

/// The window checks shared by the online and offline paths. `allow_expired`
/// (hidden test-only flag) waives only the lower bound (`valid_until_slot <
/// slot`: already expired, can never execute); the `slot + MAX` cap and the
/// explicit `max_until` bound are always enforced, since a far-future
/// signature fails now but becomes valid later.
fn check_window(
    rpc_slot: Option<u64>,
    valid_until_slot: u64,
    max_until: Option<u64>,
    allow_expired: bool,
) -> Result<()> {
    if let Some(slot) = rpc_slot.filter(|&slot| allow_expired && valid_until_slot < slot) {
        eprintln!(
            "WARNING (--unsafe-skip-validity-check): signing valid_until_slot {valid_until_slot}, \
             already below the RPC's slot {slot}; the program rejects it with Custom 15 (Expired)"
        );
    } else if let Some(slot) = rpc_slot {
        ensure!(
            vault::validity_window_ok(slot, valid_until_slot),
            "refusing to sign: valid_until_slot {valid_until_slot} is not within [{slot}, {slot} + {}] \
             of the RPC's slot (the program rejects it with Custom 15 / 19)",
            vault::MAX_VALIDITY_SLOTS
        );
    }
    if let Some(max) = max_until {
        ensure!(
            valid_until_slot <= max,
            "refusing to sign: valid_until_slot {valid_until_slot} exceeds --max-valid-until-slot {max} \
             (is the RPC reporting a wrong slot?)"
        );
    }
    Ok(())
}

/// `--expect-nonce`: the RPC also reports the nonce.
fn check_nonce(expect: Option<u64>, account_nonce: u64) -> Result<()> {
    if let Some(n) = expect {
        ensure!(
            n == account_nonce,
            "refusing to sign: the RPC reports vault nonce {account_nonce}, --expect-nonce is {n}"
        );
    }
    Ok(())
}

/// The cluster to sign for: `--cluster`, or `x1-localnet` when the RPC URL is
/// a loopback address. Anything else must name the cluster explicitly; the id
/// stored in the vault account is never used to choose it.
fn resolve_cluster(cluster: Option<String>, url: &str) -> Result<String> {
    if let Some(c) = cluster {
        ensure!(!c.is_empty(), "--cluster must not be empty");
        return Ok(c);
    }
    if is_loopback_url(url) {
        eprintln!(
            "signing for cluster x1-localnet (loopback RPC; pass --cluster to choose another)"
        );
        return Ok("x1-localnet".to_string());
    }
    bail!(
        "--cluster NAME is required to sign for a non-local RPC ({url}), e.g. --cluster x1-mainnet"
    )
}

/// True if `url` parses and its host is a loopback IP or `localhost`, with no
/// userinfo (`http://localhost:1@host` connects to `host`, so it is not
/// loopback).
fn is_loopback_url(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return false;
    };
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// A hybrid-policy vault needs its stored Ed25519 key to co-sign: refuse
/// (instead of sending a transaction that must fail) unless the fee payer or
/// `--hybrid` is that key, and reject a `--hybrid` that is a different key.
fn check_hybrid_signer(state: &VaultAccount, payer: &Pubkey, hybrid: Option<Pubkey>) -> Result<()> {
    if state.policy != vault::Policy::Hybrid as u8 {
        return Ok(());
    }
    let want = state.hybrid_ed25519;
    if let Some(h) = hybrid {
        ensure!(
            h == want,
            "--hybrid is {h}, but the vault's hybrid co-signer is {want}"
        );
        return Ok(());
    }
    ensure!(
        *payer == want,
        "the vault policy is hybrid: pass --hybrid <keypair for {want}> (or use it as --payer)"
    );
    Ok(())
}

/// 32-byte cluster id from 64 hex characters.
fn parse_cluster_id(h: &str) -> Result<[u8; 32]> {
    decode_hex("cluster-id", h)?
        .try_into()
        .map_err(|_| anyhow!("--cluster-id must be 32 bytes (64 hex characters)"))
}

/// `--vault` if given, else the key's vault PDA (ML-DSA-44 keys only).
fn vault_address_for(key: &MlDsaKeypair, vault: Option<Pubkey>) -> Result<Pubkey> {
    match vault {
        Some(v) => Ok(v),
        None => Ok(derive::vault_address(
            &VAULT_PROGRAM_ID,
            key.parameter_set().into(),
            &key.public_key(),
        )?
        .0),
    }
}

/// The vault account, checked to be owned by the vault program.
fn fetch_vault_account(client: &RpcClient, vault: &Pubkey) -> Result<solana_account::Account> {
    let acc = client
        .get_account(vault)
        .with_context(|| format!("fetching vault {vault} (does it exist? `vault create` first)"))?;
    check_vault_owner(vault, &acc.owner)?;
    Ok(acc)
}

fn check_vault_owner(vault: &Pubkey, owner: &Pubkey) -> Result<()> {
    ensure!(
        *owner == VAULT_PROGRAM_ID,
        "{vault} is owned by {owner}, not the vault program {VAULT_PROGRAM_ID}"
    );
    Ok(())
}

/// Shared path of Transfer / TransferToken / RotateKey / SetPolicy.
fn vault_action(
    va: VaultTxArgs,
    label: &str,
    action: VaultAction,
    extra_hybrid: Option<Keypair>,
) -> Result<()> {
    let key = MlDsaKeypair::read(&va.key)?;
    let vault = vault_address_for(&key, va.vault)?;
    action.validate(&vault)?;
    let cluster = resolve_cluster(va.cluster.clone(), &va.net.url)?;
    let client = rpc(&va.net.url);
    let acc = fetch_vault_account(&client, &vault)?;
    // Derived from the selected cluster; refuses if the account disagrees.
    let cluster_id = vault::signing_cluster_id(&acc.data, &cluster)?;
    let state = VaultAccount::unpack(&acc.data)?;
    if state.mldsa_pubkey != key.public_key() {
        bail!(
            "--key is not the vault's current ML-DSA key (rotation {}); pass the rotated key",
            state.rotation
        );
    }
    let payer_pubkey = read_payer(&va.net.payer)?.pubkey();
    let mut hybrid = Vec::new();
    if let Some(p) = &va.hybrid {
        hybrid.push(read_payer(p)?);
    }
    check_hybrid_signer(&state, &payer_pubkey, hybrid.first().map(|k| k.pubkey()))?;
    hybrid.extend(extra_hybrid);
    if state.rotation_pending != 0 {
        eprintln!(
            "note: a key rotation is pending; this action (signed by the new key) confirms it"
        );
    }
    check_nonce(va.expect_nonce, state.nonce)?;
    let nonce = va.nonce.unwrap_or(state.nonce);
    let valid_until_slot = valid_until(
        &client,
        va.valid_until_slot,
        va.valid_for_slots,
        va.max_valid_until_slot,
        va.unsafe_skip_validity_check,
    )?;
    let message =
        vault::vault_signed_message(&cluster_id, &vault, nonce, valid_until_slot, &action);
    let signature = key.sign(&message, b"")?;
    let hybrid_refs: Vec<&Keypair> = hybrid.iter().collect();
    let hybrid_keys: Vec<Pubkey> = hybrid.iter().map(|k| k.pubkey()).collect();
    let opts = va.txo.options(VAULT_CU, VAULT_LOADED);
    eprintln!(
        "vault {vault} nonce {nonce} valid until slot {valid_until_slot} ({label}, {} mode)",
        match va.mode {
            ModeArg::Inline => "inline",
            ModeArg::Precompile => "precompile",
        }
    );
    run_send(&va.net, &va.txo, label, &hybrid_refs, |payer, bh| {
        let mut ixs = Vec::new();
        let inline_sig = match va.mode {
            ModeArg::Inline => Some(signature.as_slice()),
            ModeArg::Precompile => {
                ixs.push(
                    x1_mldsa_program::new_mldsa_instruction_with_signature(
                        key.parameter_set(),
                        &message,
                        &signature,
                        &key.public_key(),
                        b"",
                    )
                    .map_err(|e| anyhow!("{e}"))?,
                );
                None
            }
        };
        ixs.push(vault::authorized_instruction(
            &VAULT_PROGRAM_ID,
            &payer.pubkey(),
            &vault,
            &action,
            valid_until_slot,
            inline_sig,
            &hybrid_keys,
        )?);
        tx::build_v1_signed(payer, &hybrid_refs, &ixs, bh, &opts)
    })
}

fn vault_cmd(cmd: VaultCmd) -> Result<()> {
    match cmd {
        VaultCmd::Show { url, key, vault } => {
            let kp = MlDsaKeypair::read(&key)?;
            let pda = vault_address_for(&kp, vault)?;
            let client = rpc(&url);
            let acc = fetch_vault_account(&client, &pda)?;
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
                    "data_len": acc.data.len(),
                    "version": v.version,
                    "parameter_set": v.parameter_set,
                    "policy": v.policy,
                    "bump": v.bump,
                    "nonce": v.nonce,
                    "rotation": v.rotation,
                    "hybrid_ed25519": v.hybrid_ed25519.to_string(),
                    "mldsa_pubkey_sha256": pk_hash,
                    "key_matches": v.mldsa_pubkey == kp.public_key(),
                    "seed_hash": hex::encode(v.seed_hash),
                    "cluster_id": hex::encode(v.cluster_id),
                    "cluster": vault::cluster_name(&v.cluster_id),
                    "cache_flags": vault::cache_flags(&acc.data),
                    "rotation_pending": v.rotation_pending != 0,
                    "rotated_slot": v.rotated_slot,
                    "previous_pubkey_sha256": (v.rotation_pending != 0).then(|| {
                        use sha2::{Digest, Sha256};
                        hex::encode(Sha256::digest(&v.previous_pubkey))
                    }),
                    "revert_allowed_after_slot": (v.rotation_pending != 0)
                        .then(|| v.rotated_slot.saturating_add(vault::ROTATION_CONFIRM_SLOTS)),
                }))?
            );
        }
        VaultCmd::Message {
            key,
            vault,
            nonce,
            valid_until_slot,
            valid_for_slots,
            max_valid_until_slot,
            expect_nonce,
            cluster,
            cluster_id,
            url,
            action,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let pda = vault_address_for(&kp, vault)?;
            let action = action.to_action(&pda)?;
            let (cid, nonce, valid_until_slot) = match (cluster, cluster_id, url) {
                (Some(name), None, None) => (vault::cluster_id(&name), nonce, valid_until_slot),
                (None, Some(h), None) => (parse_cluster_id(&h)?, nonce, valid_until_slot),
                (name, hex, Some(url)) => {
                    let client = rpc(&url);
                    let acc = fetch_vault_account(&client, &pda)?;
                    let state = VaultAccount::unpack(&acc.data)?;
                    let cid = match (name, hex) {
                        (_, Some(h)) => {
                            let cid = parse_cluster_id(&h)?;
                            ensure!(
                                cid == state.cluster_id,
                                "refusing to sign: --cluster-id differs from the vault's stored cluster id {}",
                                hex::encode(state.cluster_id)
                            );
                            cid
                        }
                        (name, None) => {
                            vault::signing_cluster_id(&acc.data, &resolve_cluster(name, &url)?)?
                        }
                    };
                    check_nonce(expect_nonce, state.nonce)?;
                    let vu = valid_until(
                        &client,
                        valid_until_slot,
                        valid_for_slots,
                        max_valid_until_slot,
                        false,
                    )?;
                    (cid, Some(nonce.unwrap_or(state.nonce)), Some(vu))
                }
                _ => bail!(
                    "give --cluster NAME or --cluster-id HEX (offline), optionally with --url URL"
                ),
            };
            let nonce = nonce.ok_or_else(|| anyhow!("--nonce is required without --url"))?;
            let valid_until_slot = valid_until_slot
                .ok_or_else(|| anyhow!("--valid-until-slot is required without --url"))?;
            // Offline there is no current slot; only the explicit bound applies.
            check_window(None, valid_until_slot, max_valid_until_slot, false)?;
            let m = vault::vault_signed_message(&cid, &pda, nonce, valid_until_slot, &action);
            println!("{}", hex::encode(m));
        }
        VaultCmd::Create {
            net,
            key,
            fund,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let p = u8::from(kp.parameter_set());
            // mldsa-cli builds ML-DSA-44 vault instructions only (ML-DSA-87
            // vaults: syscall build of the program, x1_mldsa_vault builders).
            ensure!(
                p == 44,
                "mldsa-cli vault commands support ML-DSA-44 keys only (got ML-DSA-{p})"
            );
            let (vault, _) = derive::vault_pda(p, &kp.public_key());
            eprintln!("vault {vault}");
            let opts = txo.options(VAULT_CU, VAULT_LOADED);
            run_send(&net, &txo, "vault-create", &[], |payer, bh| {
                let mut ixs = vec![vault::create_instruction(
                    &VAULT_PROGRAM_ID,
                    &payer.pubkey(),
                    &vault,
                    p,
                    &kp.public_key(),
                )];
                if fund > 0 {
                    ixs.push(tx::system_transfer(&payer.pubkey(), &vault, fund));
                }
                tx::build_v1(payer, &ixs, bh, &opts)
            })?;
        }
        VaultCmd::Prepare {
            net,
            key,
            vault: vault_arg,
            max_rounds,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let vault = vault_address_for(&kp, vault_arg)?;
            let client = rpc(&net.url);
            let opts = txo.options(VAULT_CU, VAULT_LOADED);
            for round in 1..=max_rounds {
                let acc = fetch_vault_account(&client, &vault)?;
                let flags = vault::cache_flags(&acc.data);
                eprintln!(
                    "round {round}: data_len {} cache_flags {flags:?}",
                    acc.data.len()
                );
                let Some(mask) = vault::next_prepare_mask(flags.unwrap_or(0)) else {
                    eprintln!("key cache complete");
                    return Ok(());
                };
                eprintln!("sending Prepare row_mask {mask:#04x}");
                run_send(&net, &txo, "vault-prepare", &[], |payer, bh| {
                    let ix = vault::prepare_instruction(&VAULT_PROGRAM_ID, &vault, mask);
                    tx::build_v1(payer, &[ix], bh, &opts)
                })?;
                if txo.dry_run {
                    // Nothing was sent, so the on-chain cache flags cannot advance.
                    eprintln!("dry run: printed the first Prepare only");
                    return Ok(());
                }
            }
            bail!("key cache still incomplete after {max_rounds} Prepare transactions");
        }
        VaultCmd::Transfer { va, to, lamports } => vault_action(
            va,
            "vault-transfer",
            VaultAction::Transfer {
                destination: to,
                lamports,
            },
            None,
        )?,
        VaultCmd::TransferToken {
            va,
            token_program,
            mint,
            dest_ata,
            source,
            amount,
        } => {
            let key = MlDsaKeypair::read(&va.key)?;
            let vault = vault_address_for(&key, va.vault)?;
            let source = source
                .unwrap_or_else(|| vault::associated_token_address(&vault, &mint, &token_program));
            vault_action(
                va,
                "vault-transfer-token",
                VaultAction::TransferToken {
                    token_program,
                    mint,
                    source,
                    dest_ata,
                    amount,
                },
                None,
            )?
        }
        VaultCmd::Rotate { va, new_key } => {
            let nk = MlDsaKeypair::read(&new_key)?;
            derive::check_44_key(
                "the vault program",
                nk.parameter_set().into(),
                &nk.public_key(),
            )
            .context("--new-key")?;
            let vault_addr = vault_address_for(&MlDsaKeypair::read(&va.key)?, va.vault)?;
            let dry = va.txo.dry_run;
            vault_action(
                va,
                "vault-rotate",
                VaultAction::RotateKey {
                    new_parameter_set: nk.parameter_set().into(),
                    new_mldsa_pubkey: nk.public_key(),
                },
                None,
            )?;
            if !dry {
                eprintln!(
                    "rotation pending: run `vault prepare --key {nk} --vault {vault_addr}`, then confirm with \
                     `vault cancel --key {nk} --vault {vault_addr}` (until confirmed, anyone may revert \
                     to the old key after {} slots)",
                    vault::ROTATION_CONFIRM_SLOTS,
                    nk = new_key.display(),
                );
            }
        }
        VaultCmd::Cancel { va } => vault_action(va, "vault-cancel", VaultAction::Cancel, None)?,
        VaultCmd::RevertRotate { net, vault, txo } => {
            let client = rpc(&net.url);
            let acc = fetch_vault_account(&client, &vault)?;
            let v = VaultAccount::unpack(&acc.data)?;
            ensure!(
                v.rotation_pending != 0,
                "no rotation is pending on {vault} (the program would fail with Custom 17)"
            );
            let earliest = v.rotated_slot.saturating_add(vault::ROTATION_CONFIRM_SLOTS);
            let slot = client.get_slot().context("getSlot")?;
            if slot <= earliest && !txo.dry_run {
                bail!(
                    "too early: RevertRotate is allowed after slot {earliest} (now {slot}; Custom 16)"
                );
            }
            let opts = txo.options(VAULT_CU, VAULT_LOADED);
            run_send(&net, &txo, "vault-revert-rotate", &[], |payer, bh| {
                let ix = vault::revert_rotate_instruction(&VAULT_PROGRAM_ID, &vault);
                tx::build_v1(payer, &[ix], bh, &opts)
            })?;
        }
        VaultCmd::SetPolicy {
            va,
            policy,
            new_hybrid,
        } => {
            if vault::Policy::from_u8(policy).is_none() {
                bail!("--policy must be 0 (ML-DSA only) or 1 (hybrid)");
            }
            let new_hybrid = new_hybrid.as_ref().map(read_payer).transpose()?;
            let hybrid_ed25519 = match (&new_hybrid, policy) {
                (Some(k), 1) => k.pubkey(),
                (None, 1) => bail!("policy 1 needs --new-hybrid <ed25519 keypair> (it co-signs)"),
                _ => Pubkey::default(),
            };
            vault_action(
                va,
                "vault-set-policy",
                VaultAction::SetPolicy {
                    policy,
                    hybrid_ed25519,
                },
                new_hybrid.filter(|_| policy == 1),
            )?
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {super::*, x1_mldsa_program::MlDsaParameterSet};

    #[test]
    fn cluster_selection() {
        assert_eq!(
            resolve_cluster(None, "http://127.0.0.1:38899").unwrap(),
            "x1-localnet"
        );
        assert_eq!(
            resolve_cluster(None, "http://localhost:8899/").unwrap(),
            "x1-localnet"
        );
        assert!(resolve_cluster(None, "https://rpc.mainnet.x1.xyz").is_err());
        assert!(resolve_cluster(None, "http://127.0.0.1.evil.example:8899").is_err());
        // Round 5 (Fable r3 F-2): userinfo is not a host.
        assert!(resolve_cluster(None, "http://localhost:1@rpc.invalid").is_err());
        assert!(resolve_cluster(None, "http://127.0.0.1:1@rpc.invalid:8899").is_err());
        assert!(resolve_cluster(None, "http://user@127.0.0.1:8899").is_err());
        assert!(resolve_cluster(None, "not a url").is_err());
        assert_eq!(
            resolve_cluster(None, "http://[::1]:8899").unwrap(),
            "x1-localnet"
        );
        assert_eq!(
            resolve_cluster(None, "http://127.0.0.2:8899").unwrap(),
            "x1-localnet"
        );
        assert_eq!(
            resolve_cluster(None, "http://LOCALHOST:8899").unwrap(),
            "x1-localnet"
        );
        assert_eq!(
            resolve_cluster(Some("x1-mainnet".into()), "http://127.0.0.1:8899").unwrap(),
            "x1-mainnet"
        );
        assert!(resolve_cluster(Some(String::new()), "http://127.0.0.1:8899").is_err());
    }

    #[test]
    fn window_and_nonce_checks() {
        assert!(check_window(Some(100), 250, None, false).is_ok());
        assert!(check_window(Some(100), 99, None, false).is_err());
        assert!(check_window(Some(100), 100 + 216_001, None, false).is_err());
        // Hostile RPC reporting 2^63: an independent bound still refuses.
        assert!(check_window(Some(1 << 63), (1 << 63) + 150, None, false).is_ok());
        assert!(check_window(Some(1 << 63), (1 << 63) + 150, Some(5_000_000), false).is_err());
        assert!(check_window(None, 9, Some(9), false).is_ok());
        assert!(check_window(None, 10, Some(9), false).is_err());
        // Hidden test-only override (rounds 6-7): waives only "already
        // expired"; the cap and the explicit bound still apply.
        assert!(check_window(Some(1000), 1, None, true).is_ok());
        assert!(check_window(Some(1000), 999, None, true).is_ok());
        assert!(check_window(Some(1000), 1000 + 216_000, None, true).is_ok());
        assert!(check_window(Some(1000), 1000 + 216_001, None, true).is_err());
        assert!(check_window(Some(1000), 5_000_000, None, true).is_err());
        assert!(check_window(Some(1000), u64::MAX, None, true).is_err());
        assert!(check_window(Some(1000), 1, Some(0), true).is_err());
        assert!(check_window(Some(1000), 1, None, false).is_err());
        assert!(check_nonce(None, 9).is_ok());
        assert!(check_nonce(Some(3), 3).is_ok());
        assert!(check_nonce(Some(3), 9).is_err());
    }

    #[test]
    fn hybrid_signer_required_for_hybrid_vaults() {
        let h = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let mut st = VaultAccount {
            version: 3,
            parameter_set: 44,
            policy: 0,
            bump: 255,
            nonce: 0,
            rotation: 0,
            hybrid_ed25519: Pubkey::default(),
            mldsa_pubkey: vec![0; 1312],
            seed_hash: [0; 32],
            cluster_id: [0; 32],
            previous_pubkey: vec![0; 1312],
            rotated_slot: 0,
            cache_flags: 0x1f,
            rotation_pending: 0,
        };
        assert!(check_hybrid_signer(&st, &payer, None).is_ok());
        st.policy = 1;
        st.hybrid_ed25519 = h;
        assert!(check_hybrid_signer(&st, &payer, None).is_err());
        assert!(check_hybrid_signer(&st, &payer, Some(h)).is_ok());
        assert!(check_hybrid_signer(&st, &payer, Some(Pubkey::new_unique())).is_err());
        assert!(
            check_hybrid_signer(&st, &h, None).is_ok(),
            "payer is the hybrid key"
        );
    }

    #[test]
    fn vault_owner_check() {
        let v = Pubkey::new_unique();
        assert!(check_vault_owner(&v, &VAULT_PROGRAM_ID).is_ok());
        let e = check_vault_owner(&v, &Pubkey::default()).unwrap_err();
        assert!(e.to_string().contains("not the vault program"));
    }

    #[test]
    fn vault_address_for_non_44_key_needs_explicit_vault() {
        let k65 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa65, [1; 32]);
        assert!(vault_address_for(&k65, None).is_err());
        let v = Pubkey::new_unique();
        assert_eq!(vault_address_for(&k65, Some(v)).unwrap(), v);
        let k44 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [1; 32]);
        assert_eq!(
            vault_address_for(&k44, None).unwrap(),
            derive::vault_pda(44, &k44.public_key()).0
        );
    }
}
