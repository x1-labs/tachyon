//! v1 (SIMD-0385) transaction builders for the ML-DSA precompile paths and
//! a small send-and-report helper.
//!
//! ML-DSA-44 public key + signature is 3732 bytes, so these transactions
//! only fit the 4096-byte v1 format (`enable_tx_v1`). RPC `sendTransaction`
//! accepts them on branches that carry tachyon PR #63.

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

/// Maximum serialized v1 transaction size.
pub const MAX_V1_TX_SIZE: usize = v1::MAX_TRANSACTION_SIZE;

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

/// Negative-test helper: flip one bit inside the ML-DSA signature of the
/// first ML-DSA precompile instruction and re-sign with `payer`.
pub fn tamper_mldsa_signature(
    mut tx: VersionedTransaction,
    payer: &Keypair,
) -> Result<VersionedTransaction> {
    let VersionedMessage::V1(message) = &mut tx.message else {
        bail!("not a v1 transaction");
    };
    let keys = message.account_keys.clone();
    let ix = message
        .instructions
        .iter_mut()
        .find(|ix| keys.get(usize::from(ix.program_id_index)) == Some(&x1_mldsa_program::id()))
        .ok_or_else(|| anyhow!("no ML-DSA instruction to tamper with"))?;
    let o = x1_mldsa_program::MlDsaSignatureOffsets::from_bytes(
        ix.data[2..x1_mldsa_program::DATA_START].try_into()?,
    );
    ix.data[usize::from(o.signature_offset) + 10] ^= 1;
    let message = tx.message;
    VersionedTransaction::try_new(message, &[payer]).map_err(|e| anyhow!("re-signing: {e}"))
}

/// Wire bytes of a transaction (v1: message then signatures).
pub fn wire_bytes(tx: &VersionedTransaction) -> Result<Vec<u8>> {
    tx.serialize_to_wire()
        .map_err(|e| anyhow!("serializing: {e}"))
}

/// Fail early, with the byte count, if `tx` is too large for v1.
pub fn check_size(tx: &VersionedTransaction) -> Result<usize> {
    let size = wire_bytes(tx)?.len();
    if size > MAX_V1_TX_SIZE {
        bail!(
            "transaction is {size} bytes, over the {MAX_V1_TX_SIZE}-byte v1 limit by {} bytes \
             (shorten the message, or drop the v1 config with --cu-limit 0 \
             --loaded-data-limit 0)",
            size - MAX_V1_TX_SIZE
        );
    }
    Ok(size)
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
        let bad = tamper_mldsa_signature(tx, &payer).unwrap();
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
    fn oversize_is_rejected_with_count() {
        let payer = Keypair::new();
        let msg = vec![1u8; 200];
        let tx = build_verify_tx(
            &payer,
            &key(),
            &msg,
            b"",
            Hash::new_from_array([42u8; 32]),
            &TxOptions::default(),
        )
        .unwrap();
        let err = check_size(&tx).unwrap_err().to_string();
        assert!(err.contains("over the 4096-byte v1 limit"), "{err}");
    }
}
