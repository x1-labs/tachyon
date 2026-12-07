//! Native ML-DSA accounts (`enable_mldsa_accounts`), wire format from
//! `native-accounts/notes/native-wire.md`:
//!
//! * ML-DSA-44 (scheme tag 1) and ML-DSA-87 (scheme tag 3) keys; tag 2
//!   (ML-DSA-65) is reserved and not a native scheme. ML-DSA-87 objects need
//!   `enable_mldsa_87`, and an ML-DSA-87 transaction (~7.4 KB) needs the
//!   8 KiB v1 cap of `enable_tx_v1_8k`;
//! * address = v2 off-curve grind: first `bump` in 255..=0 for which
//!   `sha256(b"x1-mldsa-account-v2" || p || pubkey || bump)` (p = 44 or 87)
//!   is not an Ed25519 point (see `derive::native_address`);
//! * the v1 framing is unchanged; the ML-DSA signer's 64-byte signature slot
//!   holds `sha256(sig) (32) || sha256(0x01 || sig)[..24] (24) || scheme (1)
//!   || SLOT_MAGIC b"x1mldsa" (7)`. The magic sits at the end so every
//!   20-byte window of the transaction id is high-entropy (the status cache
//!   indexes signatures by a random 20-byte slice), and its last byte puts
//!   the Ed25519 scalar above the group order, so a marker slot is never a
//!   valid Ed25519 signature;
//! * one auth instruction to `MLDSAAccountAuth111…` (no accounts) carries
//!   `num_entries | version=1 | (signer_index | scheme | pubkey | sig)*`;
//!   (entry size set by the scheme tag: 3734 bytes for -44, 7221 for -87);
//! * the ML-DSA signature covers the serialized v1 message with every auth
//!   entry's signature bytes zeroed, context `b"x1-mldsa-account-v1"` (both
//!   levels);
//! * Ed25519 co-signers sign the final message bytes.

use {
    crate::{MlDsaKeypair, tx::TxOptions},
    anyhow::{Result, anyhow, bail, ensure},
    sha2::{Digest, Sha256},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    x1_mldsa_program::{
        ML_DSA_44_PUBLIC_KEY_SIZE, ML_DSA_44_SIGNATURE_SIZE, ML_DSA_87_PUBLIC_KEY_SIZE,
        ML_DSA_87_SIGNATURE_SIZE, MlDsaParameterSet,
    },
};

/// Auth "precompile" program id (gated by `enable_mldsa_accounts`).
pub const AUTH_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("MLDSAAccountAuth111111111111111111111111111");
/// `enable_mldsa_accounts` feature id.
pub const FEATURE_ID: Pubkey =
    solana_pubkey::pubkey!("A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo");
/// `enable_mldsa_87` feature id (any ML-DSA-87 native transaction).
pub const FEATURE_ID_MLDSA_87: Pubkey =
    solana_pubkey::pubkey!("CHeGhZ2gGUW8hM9LMbvpQ8nRrLpF7C9MVUBZ8DfTKQ6Q");
/// `enable_tx_v1_8k` feature id (v1 transactions up to 8192 bytes; every
/// ML-DSA-87 native transaction is larger than 4096 bytes).
pub const FEATURE_ID_TX_V1_8K: Pubkey =
    solana_pubkey::pubkey!("CE7PWvRGpgFB3gRrYsCz1JC7uUii5BUXrX9pYqZJS9Jg");
/// FIPS 204 context string of native-account signatures.
pub const SIGNING_CONTEXT: &[u8] = b"x1-mldsa-account-v1";
/// Scheme tag of an ML-DSA-44 signer.
pub const SCHEME_MLDSA_44: u8 = 1;
/// Scheme tag reserved for ML-DSA-65; not a native scheme (rejected).
pub const SCHEME_MLDSA_65_RESERVED: u8 = 2;
/// Scheme tag of an ML-DSA-87 signer.
pub const SCHEME_MLDSA_87: u8 = 3;
/// Auth instruction layout version.
pub const AUTH_VERSION: u8 = 1;
/// `num_entries`, `version`.
pub const AUTH_HEADER_SIZE: usize = 2;
/// `signer_index | scheme | pubkey | signature` of an ML-DSA-44 entry (3734).
pub const AUTH_ENTRY_SIZE: usize = 2 + ML_DSA_44_PUBLIC_KEY_SIZE + ML_DSA_44_SIGNATURE_SIZE;
/// Offset of the signature inside an ML-DSA-44 auth entry.
pub const AUTH_ENTRY_SIGNATURE_OFFSET: usize = 2 + ML_DSA_44_PUBLIC_KEY_SIZE;
/// Size of an ML-DSA-87 auth entry (2 + 2592 + 4627 = 7221).
pub const AUTH_ENTRY_SIZE_87: usize = 2 + ML_DSA_87_PUBLIC_KEY_SIZE + ML_DSA_87_SIGNATURE_SIZE;
/// Offset of the signature inside an ML-DSA-87 auth entry.
pub const AUTH_ENTRY_SIGNATURE_OFFSET_87: usize = 2 + ML_DSA_87_PUBLIC_KEY_SIZE;

/// Native scheme tag of a parameter set: 1 (ML-DSA-44) or 3 (ML-DSA-87).
pub fn scheme_tag(parameter_set: MlDsaParameterSet) -> Result<u8> {
    match parameter_set {
        MlDsaParameterSet::MlDsa44 => Ok(SCHEME_MLDSA_44),
        MlDsaParameterSet::MlDsa87 => Ok(SCHEME_MLDSA_87),
        MlDsaParameterSet::MlDsa65 => bail!(
            "native ML-DSA accounts support ML-DSA-44 and ML-DSA-87 keys only (got ML-DSA-65; \
             scheme tag {SCHEME_MLDSA_65_RESERVED} is reserved)"
        ),
    }
}

/// Parameter set of a native scheme tag (`None` for 2 = reserved ML-DSA-65
/// and any unknown tag).
pub fn scheme_parameter_set(scheme: u8) -> Option<MlDsaParameterSet> {
    match scheme {
        SCHEME_MLDSA_44 => Some(MlDsaParameterSet::MlDsa44),
        SCHEME_MLDSA_87 => Some(MlDsaParameterSet::MlDsa87),
        _ => None,
    }
}

/// Auth entry size for a scheme tag (`signer_index | scheme | pubkey | sig`).
pub fn auth_entry_size(scheme: u8) -> Option<usize> {
    scheme_parameter_set(scheme).map(|p| 2 + p.public_key_size() + p.signature_size())
}

/// Last 7 bytes of an ML-DSA signer's signature slot.
pub const SLOT_MAGIC: [u8; 7] = *b"x1mldsa";
/// Offset of the scheme tag in the signature slot.
pub const SLOT_SCHEME_OFFSET: usize = 56;
/// Offset of [`SLOT_MAGIC`] in the signature slot.
pub const SLOT_MAGIC_OFFSET: usize = 57;

/// 64-byte signature slot of an ML-DSA-44 signer (scheme tag 1), see
/// [`signature_slot_with_scheme`].
pub fn signature_slot(mldsa_signature: &[u8]) -> Signature {
    signature_slot_with_scheme(SCHEME_MLDSA_44, mldsa_signature)
}

/// 64-byte signature slot of an ML-DSA signer:
/// `sha256(sig) || sha256(0x01 || sig)[..24] || scheme || b"x1mldsa"`.
pub fn signature_slot_with_scheme(scheme: u8, mldsa_signature: &[u8]) -> Signature {
    let mut slot = [0u8; 64];
    slot[..32].copy_from_slice(&Sha256::digest(mldsa_signature));
    let h2 = Sha256::new()
        .chain_update([1u8])
        .chain_update(mldsa_signature)
        .finalize();
    slot[32..SLOT_SCHEME_OFFSET].copy_from_slice(&h2[..24]);
    slot[SLOT_SCHEME_OFFSET] = scheme;
    slot[SLOT_MAGIC_OFFSET..].copy_from_slice(&SLOT_MAGIC);
    Signature::from(slot)
}

/// Scheme tag of a signature slot if it is a native ML-DSA marker slot.
pub fn slot_scheme(signature: &Signature) -> Option<u8> {
    let b = signature.as_ref();
    (b[SLOT_MAGIC_OFFSET..] == SLOT_MAGIC).then(|| b[SLOT_SCHEME_OFFSET])
}

/// Auth instruction with one entry and a zeroed signature (data length 3736
/// for ML-DSA-44, 7223 for ML-DSA-87).
pub fn unsigned_auth_instruction(
    parameter_set: MlDsaParameterSet,
    signer_index: u8,
    public_key: &[u8],
) -> Result<Instruction> {
    let scheme = scheme_tag(parameter_set)?;
    ensure!(
        public_key.len() == parameter_set.public_key_size(),
        "ML-DSA-{} public key must be {} bytes, got {}",
        u8::from(parameter_set),
        parameter_set.public_key_size(),
        public_key.len()
    );
    let len = AUTH_HEADER_SIZE + 2 + public_key.len() + parameter_set.signature_size();
    let mut data = Vec::with_capacity(len);
    data.extend_from_slice(&[1, AUTH_VERSION, signer_index, scheme]);
    data.extend_from_slice(public_key);
    data.resize(len, 0);
    Ok(Instruction {
        program_id: AUTH_PROGRAM_ID,
        accounts: vec![],
        data,
    })
}

/// Native address of an ML-DSA-44 or ML-DSA-87 key (fee payer / signer
/// address). ML-DSA-65 keys are refused.
pub fn address(key: &MlDsaKeypair) -> Result<Pubkey> {
    scheme_tag(key.parameter_set())?;
    crate::derive::native_address(key.parameter_set().into(), &key.public_key())
}

/// Build and sign a v1 transaction whose fee payer (account 0, slot 0) is
/// the native ML-DSA account of `key`. `ed25519_signers` sign afterwards.
pub fn build_transaction(
    key: &MlDsaKeypair,
    instructions: &[Instruction],
    ed25519_signers: &[&Keypair],
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let payer = address(key)?;
    let parameter_set = key.parameter_set();
    let scheme = scheme_tag(parameter_set)?;
    let mut all = instructions.to_vec();
    all.push(unsigned_auth_instruction(
        parameter_set,
        0,
        &key.public_key(),
    )?);
    let mut message =
        v1::Message::try_compile_with_config(&payer, &all, recent_blockhash, opts.config())
            .map_err(|e| anyhow!("compiling v1 message: {e:?}"))?;
    ensure!(
        message.account_keys.first() == Some(&payer),
        "ML-DSA address is not the fee payer"
    );
    let auth_index = message
        .instructions
        .iter()
        .position(|ix| {
            message.account_keys.get(usize::from(ix.program_id_index)) == Some(&AUTH_PROGRAM_ID)
        })
        .ok_or_else(|| anyhow!("auth instruction missing"))?;

    // Signature bytes are still zero, so this is exactly the signing payload.
    let payload = VersionedMessage::V1(message.clone()).serialize();
    let mldsa_signature = key.sign_any_context(&payload, SIGNING_CONTEXT)?;
    let start = AUTH_HEADER_SIZE + 2 + parameter_set.public_key_size();
    message.instructions[auth_index].data[start..start + parameter_set.signature_size()]
        .copy_from_slice(&mldsa_signature);

    let message = VersionedMessage::V1(message);
    let bytes = message.serialize();
    let num_signers = usize::from(message.header().num_required_signatures);
    let keys = message.static_account_keys();
    let mut signatures = vec![Signature::default(); num_signers];
    signatures[0] = signature_slot_with_scheme(scheme, &mldsa_signature);
    for (slot, k) in signatures.iter_mut().zip(keys).skip(1) {
        let Some(signer) = ed25519_signers.iter().find(|s| s.pubkey() == *k) else {
            bail!("missing Ed25519 signer {k}");
        };
        *slot = signer.sign_message(&bytes);
    }
    Ok(VersionedTransaction {
        signatures,
        message,
    })
}

/// Default config: CU limit 1000 (transfer uses 150; auth uses 0) and 64 KiB
/// loaded data, as in the reference builder.
pub fn default_options() -> TxOptions {
    TxOptions {
        compute_unit_limit: Some(1_000),
        loaded_accounts_data_size_limit: Some(64 * 1024),
        priority_fee: None,
    }
}

/// System transfer from the native ML-DSA account of `key`.
pub fn transfer(
    key: &MlDsaKeypair,
    to: &Pubkey,
    lamports: u64,
    recent_blockhash: Hash,
    opts: &TxOptions,
) -> Result<VersionedTransaction> {
    let from = address(key)?;
    let ix = Instruction {
        program_id: crate::tx::SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(from, true), AccountMeta::new(*to, false)],
        data: {
            let mut d = 2u32.to_le_bytes().to_vec();
            d.extend_from_slice(&lamports.to_le_bytes());
            d
        },
    };
    build_transaction(key, &[ix], &[], recent_blockhash, opts)
}

/// Negative test: flip a bit of the ML-DSA signature in the auth entry and
/// update the slot hash to match, so only the ML-DSA verification fails.
pub fn tamper(mut tx: VersionedTransaction) -> Result<VersionedTransaction> {
    let VersionedMessage::V1(m) = &mut tx.message else {
        bail!("not a v1 transaction");
    };
    let keys = m.account_keys.clone();
    let ix = m
        .instructions
        .iter_mut()
        .find(|ix| keys.get(usize::from(ix.program_id_index)) == Some(&AUTH_PROGRAM_ID))
        .ok_or_else(|| anyhow!("no auth instruction"))?;
    let scheme = ix.data[3];
    let p = scheme_parameter_set(scheme).ok_or_else(|| anyhow!("bad scheme {scheme}"))?;
    let start = AUTH_HEADER_SIZE + 2 + p.public_key_size();
    ix.data[start + 10] ^= 1;
    let idx = usize::from(ix.data[2]);
    let slot = signature_slot_with_scheme(scheme, &ix.data[start..start + p.signature_size()]);
    tx.signatures[idx] = slot;
    Ok(tx)
}

/// Client-side check mirroring the validator's ML-DSA signer verification
/// (one auth entry): slot, address and signature. Used by tests and
/// `--dry-run` sanity checks.
pub fn verify_transaction(tx: &VersionedTransaction) -> Result<()> {
    let VersionedMessage::V1(m) = &tx.message else {
        bail!("not a v1 transaction");
    };
    let auth: Vec<_> = m
        .instructions
        .iter()
        .filter(|ix| m.account_keys.get(usize::from(ix.program_id_index)) == Some(&AUTH_PROGRAM_ID))
        .collect();
    ensure!(
        tx.signatures.len() == usize::from(m.header.num_required_signatures),
        "{} signatures for {} required signers",
        tx.signatures.len(),
        m.header.num_required_signatures
    );
    ensure!(auth.len() == 1, "need exactly one auth instruction");
    // Same as the validator (agent D): the auth instruction takes no accounts.
    ensure!(
        auth[0].accounts.is_empty(),
        "auth instruction must have no accounts"
    );
    let d = &auth[0].data;
    ensure!(
        d.len() > AUTH_HEADER_SIZE + 2 && d[0] == 1 && d[1] == AUTH_VERSION,
        "bad auth data"
    );
    let (idx, scheme) = (usize::from(d[2]), d[3]);
    ensure!(
        scheme != SCHEME_MLDSA_65_RESERVED,
        "bad scheme 2 (reserved for ML-DSA-65; native accounts support ML-DSA-44 and ML-DSA-87)"
    );
    let p = scheme_parameter_set(scheme).ok_or_else(|| anyhow!("bad scheme {scheme}"))?;
    ensure!(
        Some(d.len()) == auth_entry_size(scheme).map(|n| AUTH_HEADER_SIZE + n),
        "bad auth data length {} for scheme {scheme}",
        d.len()
    );
    let sig_start = AUTH_HEADER_SIZE + 2 + p.public_key_size();
    let pk = &d[4..sig_start];
    let sig = &d[sig_start..];
    ensure!(
        tx.signatures.get(idx) == Some(&signature_slot_with_scheme(scheme, sig)),
        "slot mismatch"
    );
    ensure!(
        crate::derive::native_address(p.into(), pk)
            .is_ok_and(|a| m.account_keys.get(idx) == Some(&a)),
        "address mismatch"
    );
    let mut zeroed = m.clone();
    let ai = m
        .instructions
        .iter()
        .position(|ix| {
            m.account_keys.get(usize::from(ix.program_id_index)) == Some(&AUTH_PROGRAM_ID)
        })
        .unwrap();
    zeroed.instructions[ai].data[sig_start..].fill(0);
    let payload = VersionedMessage::V1(zeroed).serialize();
    ensure!(
        crate::key::verify(p, pk, &payload, SIGNING_CONTEXT, sig),
        "ML-DSA signature does not verify"
    );
    let bytes = tx.message.serialize();
    for (i, (s, k)) in tx.signatures.iter().zip(&m.account_keys).enumerate() {
        if i != idx {
            ensure!(
                s.verify(k.as_ref(), &bytes),
                "Ed25519 signature {i} invalid"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MlDsaKeypair {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed)
    }

    #[test]
    fn slot_layout() {
        let sig = [7u8; 2420];
        let s = signature_slot(&sig);
        let b = s.as_ref();
        assert_eq!(&b[..32], Sha256::digest(sig).as_slice());
        let mut pre = vec![1u8];
        pre.extend_from_slice(&sig);
        assert_eq!(&b[32..56], &Sha256::digest(&pre)[..24]);
        assert_eq!(b[56], 1);
        assert_eq!(&b[57..], b"x1mldsa");
        assert_eq!(b[63], 0x61);
        assert_eq!(slot_scheme(&s), Some(SCHEME_MLDSA_44));
        // An ordinary signature is not a marker slot.
        assert_eq!(slot_scheme(&Signature::from([0u8; 64])), None);
        // No constant prefix: two different signatures share no leading 20 bytes.
        let other = signature_slot(&[8u8; 2420]);
        assert_ne!(&b[..20], &other.as_ref()[..20]);
    }

    #[test]
    fn verify_transaction_mirrors_validator_checks() {
        use solana_message::compiled_instruction::CompiledInstruction;
        let k = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [4; 32]);
        let tx = transfer(
            &k,
            &Pubkey::new_from_array([3; 32]),
            1000,
            Hash::new_from_array([42; 32]),
            &default_options(),
        )
        .unwrap();
        verify_transaction(&tx).unwrap();
        // Auth instruction with an account attached: validators reject it.
        let mut bad = tx.clone();
        let VersionedMessage::V1(m) = &mut bad.message else {
            unreachable!()
        };
        let ai = m
            .instructions
            .iter()
            .position(|ix| m.account_keys[usize::from(ix.program_id_index)] == AUTH_PROGRAM_ID)
            .unwrap();
        let CompiledInstruction { accounts, .. } = &mut m.instructions[ai];
        accounts.push(0);
        assert!(
            verify_transaction(&bad)
                .unwrap_err()
                .to_string()
                .contains("no accounts")
        );
        // Signature count must equal num_required_signatures.
        let mut extra = tx.clone();
        extra.signatures.push(Signature::default());
        assert!(
            verify_transaction(&extra)
                .unwrap_err()
                .to_string()
                .contains("required signers")
        );
    }

    #[test]
    fn address_refuses_65_keys() {
        // `account airdrop` / `native-address` use this: a 65 key must not
        // get an address that funds could be sent to but never spent from.
        let err = address(&MlDsaKeypair::from_seed(
            MlDsaParameterSet::MlDsa65,
            [1; 32],
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("ML-DSA-44 and ML-DSA-87"), "{err}");
        assert!(scheme_tag(MlDsaParameterSet::MlDsa65).is_err());
        for p in [MlDsaParameterSet::MlDsa44, MlDsaParameterSet::MlDsa87] {
            let k = MlDsaKeypair::from_seed(p, [1; 32]);
            let a = address(&k).unwrap();
            assert!(!a.is_on_curve());
            assert_eq!(
                a,
                crate::derive::native_address(p.into(), &k.public_key()).unwrap()
            );
        }
        assert_ne!(
            address(&MlDsaKeypair::from_seed(
                MlDsaParameterSet::MlDsa44,
                [1; 32]
            ))
            .unwrap(),
            address(&MlDsaKeypair::from_seed(
                MlDsaParameterSet::MlDsa87,
                [1; 32]
            ))
            .unwrap()
        );
    }

    #[test]
    fn scheme_tags_and_entry_sizes() {
        assert_eq!(scheme_tag(MlDsaParameterSet::MlDsa44).unwrap(), 1);
        assert_eq!(scheme_tag(MlDsaParameterSet::MlDsa87).unwrap(), 3);
        assert_eq!(scheme_parameter_set(1), Some(MlDsaParameterSet::MlDsa44));
        assert_eq!(scheme_parameter_set(3), Some(MlDsaParameterSet::MlDsa87));
        for t in [0, 2, 4, 44, 87, 255] {
            assert_eq!(scheme_parameter_set(t), None, "{t}");
        }
        assert_eq!((AUTH_ENTRY_SIZE, auth_entry_size(1)), (3734, Some(3734)));
        assert_eq!((AUTH_ENTRY_SIZE_87, auth_entry_size(3)), (7221, Some(7221)));
        assert_eq!(auth_entry_size(2), None);
        assert_eq!(AUTH_ENTRY_SIGNATURE_OFFSET_87, 2594);
        let k87 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa87, [1; 32]);
        let ix =
            unsigned_auth_instruction(MlDsaParameterSet::MlDsa87, 0, &k87.public_key()).unwrap();
        assert_eq!(ix.data.len(), 7223);
        assert_eq!(&ix.data[..4], &[1, 1, 0, 3]);
        assert_eq!(&ix.data[4..4 + 2592], &k87.public_key()[..]);
        assert!(ix.data[4 + 2592..].iter().all(|b| *b == 0));
        let k44 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [1; 32]);
        let ix =
            unsigned_auth_instruction(MlDsaParameterSet::MlDsa44, 0, &k44.public_key()).unwrap();
        assert_eq!(ix.data.len(), 3736);
        assert_eq!(&ix.data[..4], &[1, 1, 0, 1]);
        // Key length must match the level; 65 is refused.
        assert!(
            unsigned_auth_instruction(MlDsaParameterSet::MlDsa87, 0, &k44.public_key()).is_err()
        );
        assert!(unsigned_auth_instruction(MlDsaParameterSet::MlDsa65, 0, &[0; 1952]).is_err());
    }

    #[test]
    fn slot_layout_87() {
        let sig = [7u8; 4627];
        let s = signature_slot_with_scheme(SCHEME_MLDSA_87, &sig);
        let b = s.as_ref();
        assert_eq!(&b[..32], Sha256::digest(sig).as_slice());
        let mut pre = vec![1u8];
        pre.extend_from_slice(&sig);
        assert_eq!(&b[32..56], &Sha256::digest(&pre)[..24]);
        assert_eq!(b[56], 3);
        assert_eq!(&b[57..], b"x1mldsa");
        assert_eq!(slot_scheme(&s), Some(SCHEME_MLDSA_87));
        // The -44 helper is unchanged (tag 1).
        assert_eq!(
            signature_slot(&sig).as_ref()[..56],
            b[..56],
            "hashes do not depend on the tag"
        );
        assert_eq!(slot_scheme(&signature_slot(&sig)), Some(SCHEME_MLDSA_44));
    }

    fn auth_index(m: &v1::Message) -> usize {
        m.instructions
            .iter()
            .position(|ix| m.account_keys[usize::from(ix.program_id_index)] == AUTH_PROGRAM_ID)
            .unwrap()
    }

    /// Native ML-DSA-87 transfer and hybrid (ML-DSA-87 payer + Ed25519
    /// co-signer): sizes, layout, zeroed signing payload, self-verification.
    #[test]
    fn transfer_and_hybrid_87() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let k = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa87, seed);
        let to = Pubkey::new_from_array([3; 32]);
        let bh = Hash::new_from_array([42; 32]);
        let tx = transfer(&k, &to, 1_000, bh, &default_options()).unwrap();
        let wire = crate::tx::wire_bytes(&tx).unwrap();
        // 4000 (-44) + (2592 - 1312) + (4627 - 2420) = 7487.
        assert_eq!(wire.len(), 7487);
        assert!(crate::tx::needs_tx_v1_8k(wire.len()));
        assert_eq!(crate::tx::check_size(&tx).unwrap(), 7487);
        assert_eq!(tx.signatures.len(), 1);
        assert_eq!(slot_scheme(&tx.signatures[0]), Some(SCHEME_MLDSA_87));
        assert_eq!(tx.message.static_account_keys()[0], address(&k).unwrap());
        let VersionedMessage::V1(m) = &tx.message else {
            unreachable!()
        };
        let ai = auth_index(m);
        let d = &m.instructions[ai].data;
        assert_eq!(d.len(), 7223);
        assert_eq!(&d[..4], &[1, 1, 0, 3]);
        assert_eq!(&d[4..2596], &k.public_key()[..]);
        let sig = &d[2596..];
        assert_eq!(sig.len(), 4627);
        assert_eq!(tx.signatures[0], signature_slot_with_scheme(3, sig));
        // Signed bytes: the message with the signature bytes zeroed.
        let mut zeroed = m.clone();
        zeroed.instructions[ai].data[2596..].fill(0);
        let payload = VersionedMessage::V1(zeroed).serialize();
        assert!(crate::key::verify(
            MlDsaParameterSet::MlDsa87,
            &k.public_key(),
            &payload,
            SIGNING_CONTEXT,
            sig
        ));
        // ...not the final message, and not without the context.
        assert!(!crate::key::verify(
            MlDsaParameterSet::MlDsa87,
            &k.public_key(),
            &tx.message.serialize(),
            SIGNING_CONTEXT,
            sig
        ));
        assert!(!crate::key::verify(
            MlDsaParameterSet::MlDsa87,
            &k.public_key(),
            &payload,
            b"",
            sig
        ));
        verify_transaction(&tx).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&wire)),
            crate::test_vectors::NATIVE_TRANSFER_87_WIRE_SHA256
        );

        // Hybrid: the ML-DSA-87 account pays, an Ed25519 co-signer also
        // transfers (both sign; Ed25519 over the final message).
        let ed = Keypair::new_from_array([2; 32]);
        let ix = |from: Pubkey| Instruction {
            program_id: crate::tx::SYSTEM_PROGRAM_ID,
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data: {
                let mut d = 2u32.to_le_bytes().to_vec();
                d.extend_from_slice(&5u64.to_le_bytes());
                d
            },
        };
        let instructions = [ix(address(&k).unwrap()), ix(ed.pubkey())];
        let h = build_transaction(&k, &instructions, &[&ed], bh, &default_options()).unwrap();
        let size = crate::tx::check_size(&h).unwrap();
        // + 64 (signature) + 32 (key) + 1+1+2+1+1+12 (instruction) = 7601.
        assert_eq!(size, 7601);
        assert_eq!(h.signatures.len(), 2);
        assert_eq!(slot_scheme(&h.signatures[0]), Some(SCHEME_MLDSA_87));
        assert!(h.signatures[1].verify(ed.pubkey().as_ref(), &h.message.serialize()));
        verify_transaction(&h).unwrap();
        // A missing co-signer is refused.
        assert!(build_transaction(&k, &instructions, &[], bh, &default_options()).is_err());
        // A bad co-signer signature fails local verification.
        let mut bad = h.clone();
        bad.signatures[1] = Signature::from([1u8; 64]);
        assert!(
            verify_transaction(&bad)
                .unwrap_err()
                .to_string()
                .contains("Ed25519 signature 1")
        );
        assert_eq!(
            hex::encode(Sha256::digest(crate::tx::wire_bytes(&h).unwrap())),
            crate::test_vectors::NATIVE_HYBRID_87_WIRE_SHA256
        );
    }

    #[test]
    fn hybrid_44_size() {
        let k = key();
        let ed = Keypair::new_from_array([2; 32]);
        let to = Pubkey::new_from_array([3; 32]);
        let ix = |from: Pubkey| Instruction {
            program_id: crate::tx::SYSTEM_PROGRAM_ID,
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data: {
                let mut d = 2u32.to_le_bytes().to_vec();
                d.extend_from_slice(&5u64.to_le_bytes());
                d
            },
        };
        let h = build_transaction(
            &k,
            &[ix(address(&k).unwrap()), ix(ed.pubkey())],
            &[&ed],
            Hash::new_from_array([42; 32]),
            &default_options(),
        )
        .unwrap();
        assert_eq!(crate::tx::check_size(&h).unwrap(), 4114);
        assert!(!crate::tx::needs_tx_v1_8k(4000));
        assert!(crate::tx::needs_tx_v1_8k(4114));
        verify_transaction(&h).unwrap();
    }

    /// Tampering and wrong-level entries fail local verification.
    #[test]
    fn tamper_and_wrong_level_87() {
        let k87 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa87, [6; 32]);
        let k44 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [6; 32]);
        let to = Pubkey::new_from_array([3; 32]);
        let bh = Hash::new_from_array([42; 32]);
        let tx = transfer(&k87, &to, 1_000, bh, &default_options()).unwrap();
        verify_transaction(&tx).unwrap();
        // tamper(): slot stays consistent, so only ML-DSA verification fails.
        let t = tamper(tx.clone()).unwrap();
        assert_eq!(slot_scheme(&t.signatures[0]), Some(SCHEME_MLDSA_87));
        let err = verify_transaction(&t).unwrap_err().to_string();
        assert!(err.contains("does not verify"), "{err}");

        let VersionedMessage::V1(m) = &tx.message else {
            unreachable!()
        };
        let ai = auth_index(m);
        let with_data = |f: &dyn Fn(&mut Vec<u8>), slot_scheme: u8| {
            let mut t = tx.clone();
            let VersionedMessage::V1(m) = &mut t.message else {
                unreachable!()
            };
            f(&mut m.instructions[ai].data);
            let d = &m.instructions[ai].data;
            if let Some(p) = scheme_parameter_set(d[3]) {
                let s = 4 + p.public_key_size();
                if d.len() >= s {
                    t.signatures[0] = signature_slot_with_scheme(slot_scheme, &d[s..]);
                }
            }
            verify_transaction(&t).map_err(|e| e.to_string())
        };
        // Scheme tag 1 on an -87 entry: wrong entry length for the tag.
        let err = with_data(&|d| d[3] = 1, 1).unwrap_err();
        assert!(err.contains("bad auth data length"), "{err}");
        // Reserved tag 2 (ML-DSA-65) and unknown tags are refused.
        let err = with_data(&|d| d[3] = 2, 2).unwrap_err();
        assert!(err.contains("reserved"), "{err}");
        let err = with_data(&|d| d[3] = 4, 4).unwrap_err();
        assert!(err.contains("bad scheme 4"), "{err}");
        // Slot tag disagreeing with the entry tag.
        let err = with_data(&|_| {}, 1).unwrap_err();
        assert!(err.contains("slot mismatch"), "{err}");
        // An ML-DSA-44 signature of the payload in the -87 entry (zero padded).
        let mut zeroed = m.clone();
        zeroed.instructions[ai].data[2596..].fill(0);
        let payload = VersionedMessage::V1(zeroed).serialize();
        let sig44 = k44.sign_any_context(&payload, SIGNING_CONTEXT).unwrap();
        let err = with_data(
            &|d| {
                d[2596..].fill(0);
                d[2596..2596 + sig44.len()].copy_from_slice(&sig44);
            },
            3,
        )
        .unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        // An -87 signature does not verify as -44 and vice versa.
        let sig87 = &m.instructions[ai].data[2596..];
        assert!(!crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            &k44.public_key(),
            &payload,
            SIGNING_CONTEXT,
            &sig87[..2420]
        ));
        // A -44 key in an -87 entry (tag 3, -87 sizes): address mismatch.
        let err = with_data(
            &|d| {
                d[4..4 + 1312].copy_from_slice(&k44.public_key());
            },
            3,
        )
        .unwrap_err();
        assert!(err.contains("address mismatch"), "{err}");
    }

    #[test]
    fn transfer_shape_size_and_self_verify() {
        let k = key();
        let to = Pubkey::new_from_array([3; 32]);
        let bh = Hash::new_from_array([42; 32]);
        let tx = transfer(&k, &to, 1_000, bh, &default_options()).unwrap();
        let size = crate::tx::wire_bytes(&tx).unwrap().len();
        // native-wire.md: 4,000 bytes.
        assert_eq!(size, 4000);
        assert_eq!(tx.signatures.len(), 1);
        assert_eq!(tx.message.static_account_keys()[0], address(&k).unwrap());
        verify_transaction(&tx).unwrap();
        // Pinned vector (seed 0..31, to [3;32], 1000 lamports, blockhash [42;32]).
        // Uses the v2 (off-curve) address. Byte-identical to agent D's round-2
        // `x1_mldsa_account::builder::transfer` (v2 address, slot magic at the
        // end), whose `check_transaction_signatures` accepts it and rejects
        // `tamper(..)` (checked against a copy of D's crate; the earlier
        // 698ce2b builder used the v1 address and gave 57bc2c5f…).
        let wire = crate::tx::wire_bytes(&tx).unwrap();
        println!(
            "native transfer sha256 = {}",
            hex::encode(Sha256::digest(&wire))
        );
        assert_eq!(
            hex::encode(Sha256::digest(&wire)),
            crate::test_vectors::NATIVE_TRANSFER_WIRE_SHA256
        );

        // Any change to the message breaks the ML-DSA signature.
        let mut bad = tx.clone();
        if let VersionedMessage::V1(m) = &mut bad.message {
            m.instructions[0].data[4] ^= 1; // lamports
        }
        assert!(verify_transaction(&bad).is_err());
        let t = tamper(tx.clone()).unwrap();
        let err = verify_transaction(&t).unwrap_err().to_string();
        assert!(err.contains("does not verify"), "{err}");
        // Tampered signature bytes break the slot hash.
        let mut bad = tx;
        if let VersionedMessage::V1(m) = &mut bad.message {
            let last = m.instructions.len() - 1;
            m.instructions[last].data[3000] ^= 1;
        }
        assert!(verify_transaction(&bad).is_err());
    }
}
