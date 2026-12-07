//! v1 (SIMD-0385) transaction builders for the ML-DSA precompile paths and
//! a small send-and-report helper.
//!
//! ML-DSA-44 public key + signature is 3732 bytes, so these transactions
//! only fit the v1 format (`enable_tx_v1`, 4096 bytes). ML-DSA-87 (7219
//! bytes) and anything else over 4096 bytes needs the 8 KiB v1 cap of
//! `enable_tx_v1_8k` (8192 bytes); [`check_size`] allows up to 8192. RPC
//! `sendTransaction` accepts v1 transactions on branches that carry tachyon
//! PR #63.

use {
    anyhow::{Context, Result, anyhow, bail},
    serde_json::{Value, json},
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::{RpcClient, SerializableTransaction},
    solana_rpc_client_api::{config::RpcSendTransactionConfig, request::RpcRequest},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::time::{Duration, Instant},
    x1_mldsa_program::{CURRENT_INSTRUCTION_INDEX, new_mldsa_instruction_with_signature},
};

/// Ed25519 precompile program id.
pub const ED25519_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("Ed25519SigVerify111111111111111111111111111");

/// Maximum serialized v1 transaction size without `enable_tx_v1_8k` (4096).
pub const MAX_V1_TX_SIZE: usize = v1::MAX_TRANSACTION_SIZE;
/// Maximum serialized v1 transaction size with `enable_tx_v1_8k` (8192).
pub const MAX_V1_TX_SIZE_8K: usize = 8192;

/// v1 transaction-config knobs. v1 transactions default to a zero
/// compute-unit and loaded-accounts-data budget, so both are set by default.
#[derive(Debug, Clone, Copy)]
pub struct TxOptions {
    pub compute_unit_limit: Option<u32>,
    pub loaded_accounts_data_size_limit: Option<u32>,
    pub priority_fee: Option<u64>,
}

impl Default for TxOptions {
    fn default() -> Self {
        Self {
            compute_unit_limit: Some(10_000),
            loaded_accounts_data_size_limit: Some(64 * 1024),
            priority_fee: None,
        }
    }
}

impl TxOptions {
    pub fn config(&self) -> v1::TransactionConfig {
        v1::TransactionConfig {
            compute_unit_limit: self.compute_unit_limit,
            loaded_accounts_data_size_limit: self.loaded_accounts_data_size_limit,
            priority_fee: self.priority_fee,
            ..v1::TransactionConfig::empty()
        }
    }
}

/// Self-contained ML-DSA precompile instruction signed by `key`.
/// Returns the instruction and the offset of `message` inside its data.
pub fn mldsa_instruction(
    key: &crate::MlDsaKeypair,
    message: &[u8],
    context: &[u8],
) -> Result<(Instruction, usize)> {
    let signature = key.sign(message, context)?;
    let ix = new_mldsa_instruction_with_signature(
        key.parameter_set(),
        message,
        &signature,
        &key.public_key(),
        context,
    )
    .map_err(|e| anyhow!("building ML-DSA instruction: {e}"))?;
    let message_offset = ix.data.len() - message.len();
    debug_assert_eq!(&ix.data[message_offset..], message);
    Ok((ix, message_offset))
}

/// Ed25519 precompile instruction whose public key and signature are inline
/// and whose message is referenced from instruction `message_ix_index` at
/// `message_offset` (so the bytes are not carried twice in a hybrid tx).
///
/// Layout: `[1, 0] || offsets(14) || pubkey(32) || signature(64)`.
pub fn ed25519_instruction_referencing(
    signer: &Keypair,
    message: &[u8],
    message_ix_index: u16,
    message_offset: usize,
) -> Result<Instruction> {
    const OFFSETS_START: u16 = 2;
    const PUBKEY_OFFSET: u16 = OFFSETS_START + 14;
    const SIG_OFFSET: u16 = PUBKEY_OFFSET + 32;
    let signature = signer.sign_message(message);
    let msg_offset = u16::try_from(message_offset).context("message offset > u16")?;
    let msg_len = u16::try_from(message.len()).context("message length > u16")?;
    let mut data = Vec::with_capacity(112);
    data.extend_from_slice(&[1, 0]);
    for field in [
        SIG_OFFSET,
        CURRENT_INSTRUCTION_INDEX,
        PUBKEY_OFFSET,
        CURRENT_INSTRUCTION_INDEX,
        msg_offset,
        msg_len,
        message_ix_index,
    ] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(signer.pubkey().as_ref());
    data.extend_from_slice(signature.as_ref());
    Ok(Instruction {
        program_id: ED25519_PROGRAM_ID,
        accounts: vec![],
        data,
    })
}

/// Compile and sign a v1 transaction with `payer` as fee payer.
pub fn build_v1(
    payer: &Keypair,
    instructions: &[Instruction],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let message = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        instructions,
        recent_blockhash,
        opts.config(),
    )
    .map_err(|e| anyhow!("compiling v1 message: {e:?}"))?;
    VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer])
        .map_err(|e| anyhow!("signing v1 transaction: {e}"))
}

/// `verify-send`: payer-signed v1 tx with one ML-DSA precompile instruction.
pub fn build_verify_tx(
    payer: &Keypair,
    key: &crate::MlDsaKeypair,
    message: &[u8],
    context: &[u8],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let (ix, _) = mldsa_instruction(key, message, context)?;
    build_v1(payer, &[ix], recent_blockhash, opts)
}

/// `hybrid-send`: ML-DSA precompile instruction (index 0) plus an Ed25519
/// precompile instruction (index 1) over the *same* message bytes, which the
/// Ed25519 instruction references from instruction 0.
pub fn build_hybrid_tx(
    payer: &Keypair,
    key: &crate::MlDsaKeypair,
    ed25519: &Keypair,
    message: &[u8],
    context: &[u8],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let (mldsa_ix, msg_offset) = mldsa_instruction(key, message, context)?;
    let ed_ix = ed25519_instruction_referencing(ed25519, message, 0, msg_offset)?;
    build_v1(payer, &[mldsa_ix, ed_ix], recent_blockhash, opts)
}

/// Negative-test helper: flip one bit inside an ML-DSA signature and re-sign
/// with `signers` (payer first). Targets the first ML-DSA precompile
/// instruction, or else an inline-mode vault instruction (signature = last
/// 2420 bytes of its data).
pub fn tamper_mldsa_signature(
    mut tx: VersionedTransaction,
    signers: &[&Keypair],
) -> Result<VersionedTransaction> {
    let VersionedMessage::V1(message) = &mut tx.message else {
        bail!("not a v1 transaction");
    };
    let keys = message.account_keys.clone();
    let program = |ix: &solana_message::compiled_instruction::CompiledInstruction| {
        keys.get(usize::from(ix.program_id_index)).copied()
    };
    if let Some(ix) = message
        .instructions
        .iter_mut()
        .find(|ix| program(ix) == Some(x1_mldsa_program::id()))
    {
        let o = x1_mldsa_program::MlDsaSignatureOffsets::from_bytes(
            ix.data[2..x1_mldsa_program::DATA_START].try_into()?,
        );
        ix.data[usize::from(o.signature_offset) + 10] ^= 1;
    } else if let Some(ix) = message.instructions.iter_mut().find(|ix| {
        program(ix) == Some(crate::derive::VAULT_PROGRAM_ID)
            && ix.data.len() > x1_mldsa_program::ML_DSA_44_SIGNATURE_SIZE
            && ix.data.get(1) == Some(&(crate::vault::VerifyMode::Inline as u8))
    }) {
        let at = ix.data.len() - x1_mldsa_program::ML_DSA_44_SIGNATURE_SIZE + 10;
        ix.data[at] ^= 1;
    } else {
        bail!("no ML-DSA signature to tamper with");
    }
    let message = tx.message;
    let (first, rest) = signers.split_first().ok_or_else(|| anyhow!("no signers"))?;
    let signers = unique_signers(first, rest);
    VersionedTransaction::try_new(message, &signers).map_err(|e| anyhow!("re-signing: {e}"))
}

/// System program `Transfer` instruction (`u32 2 || u64 lamports`).
pub fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: crate::vault::SYSTEM_PROGRAM_ID,
        accounts: vec![
            solana_instruction::AccountMeta::new(*from, true),
            solana_instruction::AccountMeta::new(*to, false),
        ],
        data,
    }
}

/// `payer` followed by `extra` with duplicates (by pubkey, including the
/// payer) removed: the same key passed twice (e.g. `--hybrid` equal to the
/// payer, or `--hybrid` equal to `--new-hybrid`) signs once.
pub fn unique_signers<'a>(payer: &'a Keypair, extra: &[&'a Keypair]) -> Vec<&'a Keypair> {
    let mut out = vec![payer];
    for k in extra {
        if !out.iter().any(|o| o.pubkey() == k.pubkey()) {
            out.push(k);
        }
    }
    out
}

/// Like [`build_v1`], with extra (non-payer) Ed25519 signers.
pub fn build_v1_signed(
    payer: &Keypair,
    extra_signers: &[&Keypair],
    instructions: &[Instruction],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let message = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        instructions,
        recent_blockhash,
        opts.config(),
    )
    .map_err(|e| anyhow!("compiling v1 message: {e:?}"))?;
    let signers = unique_signers(payer, extra_signers);
    VersionedTransaction::try_new(VersionedMessage::V1(message), &signers)
        .map_err(|e| anyhow!("signing v1 transaction: {e}"))
}

/// Wire bytes of a transaction (v1: message then signatures).
pub fn wire_bytes(tx: &VersionedTransaction) -> Result<Vec<u8>> {
    tx.serialize_to_wire()
        .map_err(|e| anyhow!("serializing: {e}"))
}

/// Fail early, with the byte count, if `tx` is too large for v1 even with
/// `enable_tx_v1_8k` (8192 bytes). A size over 4096 is accepted here but
/// needs `enable_tx_v1_8k` on the cluster (see [`needs_tx_v1_8k`]).
pub fn check_size(tx: &VersionedTransaction) -> Result<usize> {
    let size = wire_bytes(tx)?.len();
    check_wire_size(size)?;
    Ok(size)
}

/// The size rule of [`check_size`] on a byte count.
pub fn check_wire_size(size: usize) -> Result<()> {
    if size > MAX_V1_TX_SIZE_8K {
        bail!(
            "transaction is {size} bytes, over the {MAX_V1_TX_SIZE_8K}-byte v1 limit \
             (enable_tx_v1_8k) by {} bytes (shorten the message or the instruction data; \
             the v1 config fields cost only 4-8 bytes each and are needed for a non-zero \
             budget)",
            size - MAX_V1_TX_SIZE_8K
        );
    }
    Ok(())
}

/// True if a transaction of `size` bytes exceeds the 4096-byte v1 limit and
/// so lands only where `enable_tx_v1_8k` is active.
pub fn needs_tx_v1_8k(size: usize) -> bool {
    size > MAX_V1_TX_SIZE
}

/// Outcome of a sent transaction, as recorded in RESULTS.md / results.json.
#[derive(Debug, Clone)]
pub struct SendReport {
    pub signature: String,
    pub slot: Option<u64>,
    pub ok: bool,
    pub err: Option<Value>,
    pub size: usize,
    pub compute_units: Option<u64>,
    pub fee: Option<u64>,
}

impl SendReport {
    pub fn to_json(&self) -> Value {
        json!({
            "signature": self.signature,
            "slot": self.slot,
            "ok": self.ok,
            "err": self.err,
            "size": self.size,
            "cu": self.compute_units,
            "fee": self.fee,
        })
    }
}

/// Send `tx`, wait for `confirmed`, then fetch slot / fee / CU via
/// `getTransaction` (maxSupportedTransactionVersion = 1).
pub fn send_and_report(
    rpc: &RpcClient,
    tx: &VersionedTransaction,
    skip_preflight: bool,
) -> Result<SendReport> {
    let size = check_size(tx)?;
    let config = RpcSendTransactionConfig {
        skip_preflight,
        preflight_commitment: Some(CommitmentConfig::confirmed().commitment),
        ..RpcSendTransactionConfig::default()
    };
    let signature = rpc
        .send_transaction_with_config(tx, config)
        .context("sendTransaction")?;
    let sig_str = signature.to_string();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut tx_json = Value::Null;
    while Instant::now() < deadline {
        let params = json!([
            sig_str,
            {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1}
        ]);
        match rpc.send::<Value>(RpcRequest::GetTransaction, params) {
            Ok(v) if !v.is_null() => {
                tx_json = v;
                break;
            }
            _ => std::thread::sleep(Duration::from_millis(500)),
        }
    }
    if tx_json.is_null() {
        bail!("transaction {sig_str} not confirmed within 60 s");
    }
    let meta = &tx_json["meta"];
    let err = meta.get("err").filter(|e| !e.is_null()).cloned();
    Ok(SendReport {
        signature: sig_str,
        slot: tx_json["slot"].as_u64(),
        ok: err.is_none(),
        err,
        size,
        compute_units: meta["computeUnitsConsumed"].as_u64(),
        fee: meta["fee"].as_u64(),
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::MlDsaKeypair,
        x1_mldsa_program::{DATA_START, MlDsaParameterSet, MlDsaSignatureOffsets},
    };

    fn key() -> MlDsaKeypair {
        MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [5u8; 32])
    }

    #[test]
    fn verify_tx_shape_and_size() {
        let payer = Keypair::new();
        let msg = [0xabu8; 32];
        let tx = build_verify_tx(
            &payer,
            &key(),
            &msg,
            b"",
            Hash::new_from_array([42u8; 32]),
            &TxOptions::default(),
        )
        .unwrap();
        let wire = wire_bytes(&tx).unwrap();
        assert_eq!(wire[0], v1::V1_PREFIX);
        // Matches the size documented in x1-mldsa-program (3970 bytes).
        assert_eq!(wire.len(), 3970);
        assert!(tx.signatures[0].verify(payer.pubkey().as_ref(), &tx.message.serialize()));
        let VersionedMessage::V1(m) = &tx.message else {
            panic!("not v1")
        };
        assert_eq!(m.instructions.len(), 1);
        let data = &m.instructions[0].data;
        let o = MlDsaSignatureOffsets::from_bytes(data[2..DATA_START].try_into().unwrap());
        let at = |off: u16, n: usize| &data[off as usize..off as usize + n];
        assert!(crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            at(o.public_key_offset, 1312),
            at(o.message_data_offset, 32),
            b"",
            at(o.signature_offset, 2420),
        ));
    }

    #[test]
    fn hybrid_ed25519_references_mldsa_message() {
        let payer = Keypair::new();
        let ed = Keypair::new();
        let msg = b"hybrid!!".to_vec();
        let (mldsa_ix, off) = mldsa_instruction(&key(), &msg, b"").unwrap();
        let ed_ix = ed25519_instruction_referencing(&ed, &msg, 0, off).unwrap();
        assert_eq!(ed_ix.data.len(), 112);
        let f = |i: usize| u16::from_le_bytes([ed_ix.data[2 + 2 * i], ed_ix.data[3 + 2 * i]]);
        // signature, pubkey inline; message from instruction 0
        assert_eq!((f(0), f(1)), (48, u16::MAX));
        assert_eq!((f(2), f(3)), (16, u16::MAX));
        assert_eq!((f(4) as usize, f(5) as usize, f(6)), (off, msg.len(), 0));
        assert_eq!(&mldsa_ix.data[off..off + msg.len()], &msg[..]);
        let pk = &ed_ix.data[16..48];
        let sig = solana_signature::Signature::try_from(&ed_ix.data[48..112]).unwrap();
        assert_eq!(pk, ed.pubkey().as_ref());
        assert!(sig.verify(pk, &msg));

        let tx = build_hybrid_tx(
            &payer,
            &key(),
            &ed,
            &msg,
            b"",
            Hash::new_from_array([42u8; 32]),
            &TxOptions::default(),
        )
        .unwrap();
        let size = wire_bytes(&tx).unwrap().len();
        // 3970 - 32 (message) + 8 (message) + 112 (ed25519 data)
        // + 32 (program id) + 4 (instruction header) = 4094.
        assert_eq!(size, 4094);
    }

    #[test]
    fn tamper_breaks_only_the_mldsa_signature() {
        let payer = Keypair::new();
        let msg = [1u8; 32];
        let k = key();
        let tx = build_verify_tx(
            &payer,
            &k,
            &msg,
            b"",
            Hash::new_from_array([42u8; 32]),
            &TxOptions::default(),
        )
        .unwrap();
        let bad = tamper_mldsa_signature(tx, &[&payer]).unwrap();
        // still a validly payer-signed tx...
        assert!(bad.signatures[0].verify(payer.pubkey().as_ref(), &bad.message.serialize()));
        // ...whose ML-DSA signature no longer verifies
        let VersionedMessage::V1(m) = &bad.message else {
            panic!()
        };
        let d = &m.instructions[0].data;
        let o = MlDsaSignatureOffsets::from_bytes(d[2..DATA_START].try_into().unwrap());
        let at = |off: u16, n: usize| &d[off as usize..off as usize + n];
        assert!(!crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            at(o.public_key_offset, 1312),
            &msg,
            b"",
            at(o.signature_offset, 2420),
        ));
    }

    #[test]
    fn duplicate_signers_sign_once() {
        use crate::vault::{VaultAction, authorized_instruction, vault_signed_message};
        let payer = Keypair::new();
        let hybrid = Keypair::new();
        let hybrid_again = Keypair::try_from(hybrid.to_bytes().as_slice()).unwrap();
        let payer_again = Keypair::try_from(payer.to_bytes().as_slice()).unwrap();
        let u = unique_signers(&payer, &[&hybrid, &hybrid_again, &payer_again]);
        assert_eq!(
            u.iter().map(|k| k.pubkey()).collect::<Vec<_>>(),
            vec![payer.pubkey(), hybrid.pubkey()]
        );
        // A vault tx with the same hybrid key twice (set-policy --hybrid h
        // --new-hybrid h) and with the payer as hybrid builds and tampers.
        let k = key();
        let vault = crate::derive::vault_pda(44, &k.public_key()).0;
        let action = VaultAction::Transfer {
            destination: Pubkey::new_from_array([3; 32]),
            lamports: 1,
        };
        let sig = k
            .sign(
                &vault_signed_message(
                    &crate::vault::cluster_id("x1-localnet"),
                    &vault,
                    0,
                    1000,
                    &action,
                ),
                b"",
            )
            .unwrap();
        let opts = TxOptions {
            compute_unit_limit: Some(1_400_000),
            loaded_accounts_data_size_limit: Some(8 << 20),
            priority_fee: None,
        };
        let bh = Hash::new_from_array([42u8; 32]);
        for extra in [vec![&hybrid, &hybrid_again], vec![&payer_again]] {
            let hk: Vec<Pubkey> = extra.iter().map(|h| h.pubkey()).collect();
            let ix = authorized_instruction(
                &crate::derive::VAULT_PROGRAM_ID,
                &payer.pubkey(),
                &vault,
                &action,
                1000,
                Some(&sig),
                &hk,
            )
            .unwrap();
            let tx = build_v1_signed(&payer, &extra, &[ix], bh, &opts).unwrap();
            let mut signers = vec![&payer];
            signers.extend(extra.iter().copied());
            let t = tamper_mldsa_signature(tx.clone(), &signers).unwrap();
            assert_eq!(t.signatures.len(), tx.signatures.len());
            let bytes = t.message.serialize();
            for (s, k) in t.signatures.iter().zip(t.message.static_account_keys()) {
                assert!(s.verify(k.as_ref(), &bytes));
            }
        }
    }

    #[test]
    fn vault_inline_tx_sizes_and_tamper() {
        use crate::vault::{VaultAction, authorized_instruction, vault_signed_message};
        let payer = Keypair::new();
        let k = key();
        let vault = crate::derive::vault_pda(44, &k.public_key()).0;
        let opts = TxOptions {
            compute_unit_limit: Some(1_400_000),
            loaded_accounts_data_size_limit: Some(8 << 20),
            priority_fee: None,
        };
        let bh = Hash::new_from_array([42u8; 32]);
        let size_of = |action: VaultAction, hybrid: &[&Keypair]| {
            let sig = k
                .sign(
                    &vault_signed_message(
                        &crate::vault::cluster_id("x1-localnet"),
                        &vault,
                        0,
                        1000,
                        &action,
                    ),
                    b"",
                )
                .unwrap();
            let hk: Vec<Pubkey> = hybrid.iter().map(|h| h.pubkey()).collect();
            let ix = authorized_instruction(
                &crate::derive::VAULT_PROGRAM_ID,
                &payer.pubkey(),
                &vault,
                &action,
                1000,
                Some(&sig),
                &hk,
            )
            .unwrap();
            let tx = build_v1_signed(&payer, hybrid, &[ix], bh, &opts).unwrap();
            (check_size(&tx).unwrap(), tx)
        };
        let (transfer, tx) = size_of(
            VaultAction::Transfer {
                destination: Pubkey::new_from_array([3; 32]),
                lamports: 1,
            },
            &[],
        );
        assert!(transfer < 2800, "{transfer}");
        let (rotate, _) = size_of(
            VaultAction::RotateKey {
                new_parameter_set: 44,
                new_mldsa_pubkey: vec![1; 1312],
            },
            &[],
        );
        assert!(rotate <= MAX_V1_TX_SIZE, "{rotate}");
        let h = Keypair::new();
        let (hybrid_transfer, _) = size_of(
            VaultAction::Transfer {
                destination: Pubkey::new_from_array([3; 32]),
                lamports: 1,
            },
            &[&h],
        );
        // + pubkey + signature + one account index in the vault instruction
        assert_eq!(hybrid_transfer, transfer + 32 + 64 + 1);

        // tamper flips a bit inside the inline signature (the last 2420 bytes)
        let before = match &tx.message {
            VersionedMessage::V1(m) => m.instructions[0].data.clone(),
            _ => unreachable!(),
        };
        let bad = tamper_mldsa_signature(tx, &[&payer]).unwrap();
        let VersionedMessage::V1(m) = &bad.message else {
            unreachable!()
        };
        let diff: Vec<usize> = (0..before.len())
            .filter(|&i| before[i] != m.instructions[0].data[i])
            .collect();
        assert_eq!(diff, vec![before.len() - 2420 + 10]);
        assert!(bad.signatures[0].verify(payer.pubkey().as_ref(), &bad.message.serialize()));
        let (cancel, _) = size_of(VaultAction::Cancel, &[]);
        // Cancel: no destination account, no lamports.
        assert_eq!(cancel, transfer - 32 - 1 - 8);
        println!(
            "vault inline sizes: transfer {transfer}, rotate {rotate}, hybrid transfer {hybrid_transfer}, cancel {cancel}"
        );
    }

    /// Cross-check vector for the JS SDK (`buildVaultActionTx`): vault v3,
    /// cluster id `cluster_id("x1-localnet")`, nonce 7, valid_until_slot 1000.
    #[test]
    fn vault_transfer_vector() {
        use crate::vault::{VaultAction, authorized_instruction, vault_signed_message};
        let payer = Keypair::new_from_array([1u8; 32]);
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let k = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
        let vault = crate::derive::vault_pda(44, &k.public_key()).0;
        let action = VaultAction::Transfer {
            destination: Pubkey::new_from_array([3; 32]),
            lamports: 1_000,
        };
        let sig = k
            .sign(
                &vault_signed_message(
                    &crate::vault::cluster_id("x1-localnet"),
                    &vault,
                    7,
                    1000,
                    &action,
                ),
                b"",
            )
            .unwrap();
        let ix = authorized_instruction(
            &crate::derive::VAULT_PROGRAM_ID,
            &payer.pubkey(),
            &vault,
            &action,
            1000,
            Some(&sig),
            &[],
        )
        .unwrap();
        let bh: Hash = "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM"
            .parse()
            .unwrap();
        let opts = TxOptions {
            compute_unit_limit: Some(1_400_000),
            loaded_accounts_data_size_limit: Some(8 << 20),
            priority_fee: None,
        };
        let tx = build_v1_signed(&payer, &[], &[ix], bh, &opts).unwrap();
        let wire = wire_bytes(&tx).unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(wire.len(), 2687);
        assert_eq!(
            hex::encode(Sha256::digest(&wire)),
            crate::test_vectors::VAULT_TRANSFER_WIRE_SHA256
        );
    }

    #[test]
    fn oversize_is_rejected_with_count() {
        let payer = Keypair::new();
        // Over 4096 bytes: accepted (needs enable_tx_v1_8k on the cluster).
        let build = |n: usize| {
            build_verify_tx(
                &payer,
                &key(),
                &vec![1u8; n],
                b"",
                Hash::new_from_array([42u8; 32]),
                &TxOptions::default(),
            )
            .unwrap()
        };
        let size = check_size(&build(200)).unwrap();
        assert_eq!(size, 4138);
        assert!(needs_tx_v1_8k(size));
        assert!(!needs_tx_v1_8k(4096));
        // Over 8192 bytes: refused with the count.
        let err = check_size(&build(4300)).unwrap_err().to_string();
        assert!(
            err.contains("over the 8192-byte v1 limit (enable_tx_v1_8k) by 46 bytes"),
            "{err}"
        );
    }

    /// Exact boundary: a real v1 transaction of 8192 bytes passes, 8193 fails.
    #[test]
    fn size_boundary_8192_8193() {
        let payer = Keypair::new();
        let bh = Hash::new_from_array([42u8; 32]);
        let build = |n: usize| {
            let ix = Instruction {
                program_id: Pubkey::new_from_array([9; 32]),
                accounts: vec![],
                data: vec![7u8; n],
            };
            build_v1_signed(&payer, &[], &[ix], bh, &TxOptions::default()).unwrap()
        };
        let base = wire_bytes(&build(0)).unwrap().len();
        let at = |size: usize| build(size - base);
        assert_eq!(wire_bytes(&at(8192)).unwrap().len(), 8192);
        assert_eq!(check_size(&at(8192)).unwrap(), 8192);
        assert_eq!(wire_bytes(&at(8193)).unwrap().len(), 8193);
        let err = check_size(&at(8193)).unwrap_err().to_string();
        assert!(err.contains("by 1 bytes"), "{err}");
        assert_eq!(check_size(&at(4097)).unwrap(), 4097);
        assert!(check_wire_size(MAX_V1_TX_SIZE_8K).is_ok());
        assert!(check_wire_size(MAX_V1_TX_SIZE_8K + 1).is_err());
        assert_eq!((MAX_V1_TX_SIZE, MAX_V1_TX_SIZE_8K), (4096, 8192));
    }
}
