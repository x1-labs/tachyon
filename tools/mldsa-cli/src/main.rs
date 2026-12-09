//! `mldsa-cli`: ML-DSA (FIPS 204) keys, X1 address derivation and v1
//! transactions for the ML-DSA precompile and native-account paths.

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
        MlDsaKeypair, key, native, parse_parameter_set,
        tx::{self, TxOptions},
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
        /// Parameter set (87 = default, 44 or 65). Native accounts take 87
        /// or 44; ML-DSA-87 needs enable_mldsa_87 and, at ~7.5 KB per tx,
        /// enable_tx_v1_8k. ML-DSA-44 stays available as an explicit option.
        #[arg(long, default_value_t = 87)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Generate an ML-DSA validator identity key file (mode 0600) for
    /// `agave-validator --mldsa-identity`. Same file format as `keygen`; the
    /// level must be 87 (default) or 44. Prints the short key commitment
    /// only, never the seed.
    IdentityKeygen {
        /// Output key file.
        #[arg(long)]
        out: PathBuf,
        /// Parameter set: 87 (default) or 44.
        #[arg(long, default_value_t = 87)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Set or rotate the validator's on-chain ML-DSA identity anchor: the
    /// commitment to its ML-DSA identity key in its vote account
    /// (enable_mldsa_identity_anchor). Signed by the node identity and the
    /// vote account's authorized withdrawer (Ed25519) and, through the
    /// ML-DSA precompile, by the identity key: the new key for a first set,
    /// the anchored key for a rotation (--new-key). An ML-DSA-87 signer needs
    /// enable_tx_v1_8k (the transaction is ~7.7 KB).
    IdentityAnchor {
        #[command(flatten)]
        net: NetArgs,
        /// The vote account.
        #[arg(long)]
        vote_account: Pubkey,
        /// The node identity keypair (Ed25519; must be the vote account's
        /// node identity). May be the same file as --payer.
        #[arg(long)]
        identity: PathBuf,
        /// The vote account's authorized withdrawer keypair (Ed25519). May
        /// be the same file as --payer.
        #[arg(long)]
        withdrawer: PathBuf,
        /// ML-DSA identity key: the key to anchor (set), or the anchored key
        /// (rotate).
        #[arg(long)]
        key: PathBuf,
        /// Rotate the anchor to this ML-DSA identity key (signed by --key).
        #[arg(long)]
        new_key: Option<PathBuf>,
        /// Record sequence the change applies to (default: read from the
        /// vote account).
        #[arg(long)]
        sequence: Option<u64>,
        /// Anchored slot of the record the change applies to (default: read
        /// from the vote account).
        #[arg(long)]
        anchored_slot: Option<u64>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Change the node identity of a vote account (UpdateValidatorIdentity,
    /// signed by the withdrawer and the new identity). If the account holds
    /// an active ML-DSA identity anchor, the anchored key must sign too
    /// (--key; enable_mldsa_identity_anchor) and the record is retired.
    IdentityChange {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        vote_account: Pubkey,
        /// The vote account's authorized withdrawer keypair (Ed25519).
        #[arg(long)]
        withdrawer: PathBuf,
        /// The new node identity keypair (Ed25519).
        #[arg(long)]
        new_identity: PathBuf,
        /// The anchored ML-DSA identity key (needed while the account is
        /// anchored).
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Withdraw the whole balance of a vote account (closing it), signed by
    /// the withdrawer; if the account holds an active ML-DSA identity anchor
    /// the anchored key must sign too (--key; enable_mldsa_identity_anchor).
    VoteClose {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        vote_account: Pubkey,
        /// The vote account's authorized withdrawer keypair (Ed25519).
        #[arg(long)]
        withdrawer: PathBuf,
        /// Recipient of the balance.
        #[arg(long)]
        recipient: Pubkey,
        /// The anchored ML-DSA identity key (needed while the account is
        /// anchored).
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Show the ML-DSA identity anchor record of a vote account.
    IdentityAnchorShow {
        #[arg(long, default_value = "http://127.0.0.1:18899")]
        url: String,
        #[arg(long)]
        vote_account: Pubkey,
        /// Print one JSON object.
        #[arg(long)]
        json: bool,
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
        #[arg(long, default_value_t = 87)]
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
    /// Native ML-DSA accounts (enable_mldsa_accounts), see docs/mldsa/native-accounts.md.
    /// ML-DSA-87 (default) or ML-DSA-44 keys; -87 needs enable_mldsa_87 and enable_tx_v1_8k.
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
    /// Ed25519 fee payer keypair (throwaway / relayer).
    #[arg(long)]
    payer: PathBuf,
    /// Use this recent blockhash instead of asking the RPC (offline signing / --dry-run).
    #[arg(long)]
    blockhash: Option<solana_hash::Hash>,
}

#[derive(Args)]
struct TxArgs {
    /// v1 compute-unit limit (0 = omit from the tx config).
    /// Default: 10000 for precompile txs, the native-transfer default for `account transfer`.
    #[arg(long)]
    cu_limit: Option<u32>,
    /// v1 loaded-accounts-data-size limit (0 = omit).
    /// Default: 65536 for precompile txs, the native-transfer default for `account transfer`.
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
    /// Negative test: flip one bit of the ML-DSA signature, so the tx must fail.
    #[arg(long)]
    tamper: bool,
}

const PRECOMPILE_CU: u32 = 10_000;
/// ML-DSA-87 precompile signature (38,400) + vote program (2,100) + margin.
const IDENTITY_ANCHOR_CU: u32 = 45_000;
const PRECOMPILE_LOADED: u32 = 64 * 1024;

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

/// The anchored key's authorization instruction for an identity change or
/// close of `vote_account` if `key` is given (empty otherwise): reads the
/// vote account's active record and the cluster's genesis hash.
fn anchor_authorized(
    net: &NetArgs,
    vote_account: &Pubkey,
    key: Option<&PathBuf>,
    build: impl FnOnce(
        &x1_mldsa_identity::MlDsaIdentityKeypair,
        &[u8; 32],
        &x1_mldsa_identity::anchor::AnchorRecord,
    ) -> std::result::Result<
        solana_instruction::Instruction,
        x1_mldsa_identity::IdentityError,
    >,
) -> Result<Vec<solana_instruction::Instruction>> {
    let Some(path) = key else {
        return Ok(vec![]);
    };
    let key = x1_mldsa_identity::MlDsaIdentityKeypair::read_key_file(path)
        .map_err(|e| anyhow!("reading ML-DSA identity key {}: {e}", path.display()))?;
    let client = rpc(&net.url);
    let account = client
        .get_account(vote_account)
        .with_context(|| format!("reading vote account {vote_account}"))?;
    let node = x1_mldsa_program::identity_anchor::vote_account_node_identity(&account.data)
        .ok_or_else(|| anyhow!("{vote_account} is not a V4 vote account"))?;
    let record = x1_mldsa_identity::anchor::AnchorRecord::for_identity(&account.data, &node)
        .ok_or_else(|| anyhow!("{vote_account} has no active ML-DSA identity anchor"))?;
    let genesis_hash = client
        .get_genesis_hash()
        .with_context(|| format!("getGenesisHash from {}", net.url))?
        .to_bytes();
    Ok(vec![build(&key, &genesis_hash, &record).map_err(|e| {
        anyhow!("building the ML-DSA authorization: {e}")
    })?])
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
            let p = u8::from(kp.parameter_set());
            println!("wrote {} (ML-DSA-{p}, mode 0600)", out.display());
            match native::address(&kp) {
                Ok(a) => println!("native address: {a}"),
                Err(_) => println!(
                    "native address: n/a (native accounts support ML-DSA-44 and ML-DSA-87 only)"
                ),
            }
        }
        Cmd::IdentityKeygen { out, param, force } => {
            let level = x1_mldsa_identity::identity_level(param)
                .ok_or_else(|| anyhow!("identity keys are ML-DSA-87 or ML-DSA-44, not {param}"))?;
            let key = x1_mldsa_identity::MlDsaIdentityKeypair::generate(level)
                .map_err(|e| anyhow!("generating the identity key: {e}"))?;
            key.write_key_file(&out, force).map_err(|e| {
                anyhow!("writing {}: {e} (use --force to overwrite)", out.display())
            })?;
            println!(
                "wrote {} (ML-DSA-{param} identity key, mode 0600)",
                out.display()
            );
            println!("identity key: {}", key.short());
        }
        Cmd::IdentityAnchor {
            net,
            vote_account,
            identity,
            withdrawer,
            key,
            new_key,
            sequence,
            anchored_slot,
            txo,
        } => {
            use x1_mldsa_identity::{
                MlDsaIdentityKeypair,
                anchor::{
                    AnchorRecord, AnchorTarget, RecordPosition, rotate_anchor_instructions,
                    set_anchor_instructions,
                },
            };
            let read_key = |path: &PathBuf| {
                MlDsaIdentityKeypair::read_key_file(path)
                    .map_err(|e| anyhow!("reading ML-DSA identity key {}: {e}", path.display()))
            };
            let identity = read_payer(&identity)?;
            let withdrawer = read_payer(&withdrawer)?;
            let key = read_key(&key)?;
            let new_key = new_key.as_ref().map(read_key).transpose()?;
            // The signed message carries the cluster's genesis hash.
            let genesis_hash = rpc(&net.url)
                .get_genesis_hash()
                .with_context(|| format!("getGenesisHash from {}", net.url))?
                .to_bytes();
            // The signed message carries the stored record's sequence and
            // anchored slot.
            let stored = if sequence.is_some() && anchored_slot.is_some() {
                RecordPosition::default()
            } else {
                let account = rpc(&net.url)
                    .get_account(&vote_account)
                    .with_context(|| format!("reading vote account {vote_account}"))?;
                RecordPosition::of(AnchorRecord::from_vote_account_data(&account.data).as_ref())
            };
            let position = RecordPosition {
                sequence: sequence.unwrap_or(stored.sequence),
                anchored_slot: anchored_slot.unwrap_or(stored.anchored_slot),
            };
            let (identity_pk, withdrawer_pk) = (identity.pubkey(), withdrawer.pubkey());
            let target = AnchorTarget {
                vote_account: &vote_account,
                node_identity: &identity_pk,
                withdrawer: &withdrawer_pk,
            };
            let instructions = match &new_key {
                None => set_anchor_instructions(&key, &genesis_hash, target, position),
                Some(new_key) => {
                    rotate_anchor_instructions(&key, new_key, &genesis_hash, target, position)
                }
            }
            .map_err(|e| anyhow!("building the anchor instructions: {e}"))?;
            let label = if new_key.is_some() {
                "identity-anchor-rotate"
            } else {
                "identity-anchor-set"
            };
            eprintln!(
                "{label}: vote account {vote_account}, signer key {}{}, sequence {}, anchored \
                 slot {}",
                key.short(),
                new_key
                    .as_ref()
                    .map(|k| format!(", new key {}", k.short()))
                    .unwrap_or_default(),
                position.sequence,
                position.anchored_slot,
            );
            let opts = txo.options(IDENTITY_ANCHOR_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, label, &[&identity, &withdrawer], |payer, bh| {
                tx::build_v1_signed(payer, &[&identity, &withdrawer], &instructions, bh, &opts)
            })?;
        }
        Cmd::IdentityChange {
            net,
            vote_account,
            withdrawer,
            new_identity,
            key,
            txo,
        } => {
            let withdrawer = read_payer(&withdrawer)?;
            let new_identity = read_payer(&new_identity)?;
            let update = solana_vote_interface::instruction::update_validator_identity(
                &vote_account,
                &withdrawer.pubkey(),
                &new_identity.pubkey(),
            );
            let instructions = anchor_authorized(&net, &vote_account, key.as_ref(), |k, g, r| {
                x1_mldsa_identity::anchor::identity_change_authorization(
                    k,
                    g,
                    &vote_account,
                    r,
                    &new_identity.pubkey(),
                )
            })?
            .into_iter()
            .chain([update])
            .collect::<Vec<_>>();
            eprintln!(
                "identity-change: vote account {vote_account} -> node identity {}{}",
                new_identity.pubkey(),
                if instructions.len() > 1 {
                    " (with the anchored ML-DSA key)"
                } else {
                    ""
                }
            );
            let opts = txo.options(IDENTITY_ANCHOR_CU, PRECOMPILE_LOADED);
            run_send(
                &net,
                &txo,
                "identity-change",
                &[&withdrawer, &new_identity],
                |payer, bh| {
                    tx::build_v1_signed(
                        payer,
                        &[&withdrawer, &new_identity],
                        &instructions,
                        bh,
                        &opts,
                    )
                },
            )?;
        }
        Cmd::VoteClose {
            net,
            vote_account,
            withdrawer,
            recipient,
            key,
            txo,
        } => {
            let withdrawer = read_payer(&withdrawer)?;
            let balance = rpc(&net.url)
                .get_balance(&vote_account)
                .with_context(|| format!("reading the balance of {vote_account}"))?;
            let withdraw = solana_vote_interface::instruction::withdraw(
                &vote_account,
                &withdrawer.pubkey(),
                balance,
                &recipient,
            );
            let instructions = anchor_authorized(&net, &vote_account, key.as_ref(), |k, g, r| {
                x1_mldsa_identity::anchor::close_authorization(k, g, &vote_account, r, &recipient)
            })?
            .into_iter()
            .chain([withdraw])
            .collect::<Vec<_>>();
            eprintln!("vote-close: vote account {vote_account}, {balance} lamports to {recipient}");
            let opts = txo.options(IDENTITY_ANCHOR_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "vote-close", &[&withdrawer], |payer, bh| {
                tx::build_v1_signed(payer, &[&withdrawer], &instructions, bh, &opts)
            })?;
        }
        Cmd::IdentityAnchorShow {
            url,
            vote_account,
            json,
        } => {
            let account = rpc(&url)
                .get_account(&vote_account)
                .with_context(|| format!("reading vote account {vote_account}"))?;
            let node = x1_mldsa_program::identity_anchor::vote_account_node_identity(&account.data);
            let record =
                x1_mldsa_identity::anchor::AnchorRecord::from_vote_account_data(&account.data);
            let current = node.is_some_and(|n| {
                x1_mldsa_identity::anchor::AnchorRecord::for_identity(&account.data, &n).is_some()
            });
            if json {
                println!(
                    "{}",
                    json!({
                        "vote_account": vote_account.to_string(),
                        "node_identity": node.map(|n| n.to_string()),
                        "anchored": record.is_some(),
                        "current": current,
                        "level": record.map(|r| r.level),
                        "sequence": record.map(|r| r.sequence),
                        "retired": record.map(|r| r.retired),
                        "anchored_slot": record.map(|r| r.anchored_slot),
                        "commitment": record.map(|r| hex::encode(r.commitment)),
                    })
                );
            } else if let Some(r) = record {
                println!("vote account: {vote_account}");
                println!("level:        ML-DSA-{}", r.level);
                println!("sequence:     {}", r.sequence);
                println!("anchored in:  slot {}", r.anchored_slot);
                println!("commitment:   {}", hex::encode(r.commitment));
                println!(
                    "identity:     {}{}",
                    r.node_identity,
                    if current {
                        ""
                    } else if r.retired {
                        " (retired: the node identity was changed)"
                    } else {
                        " (stale: not the current node identity)"
                    }
                );
            } else {
                println!("vote account: {vote_account}");
                println!("no ML-DSA identity anchor");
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
