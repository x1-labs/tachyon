//! Native ML-DSA accounts (`enable_mldsa_accounts`), wire format from
//! `native-accounts/notes/native-wire.md`:
//!
//! * address = v2 off-curve grind: first `bump` in 255..=0 for which
//!   `sha256(b"x1-mldsa-account-v2" || 44 || pubkey || bump)` is not an
//!   Ed25519 point (see `derive::native_address`);
//! * the v1 framing is unchanged; the ML-DSA signer's 64-byte signature slot
//!   holds `sha256(sig) (32) || sha256(0x01 || sig)[..24] (24) || scheme (1)
//!   || SLOT_MAGIC b"x1mldsa" (7)`. The magic sits at the end so every
//!   20-byte window of the transaction id is high-entropy (the status cache
//!   indexes signatures by a random 20-byte slice), and its last byte puts
//!   the Ed25519 scalar above the group order, so a marker slot is never a
//!   valid Ed25519 signature;
//! * one auth instruction to `MLDSAAccountAuth111…` (no accounts) carries
//!   `num_entries | version=1 | (signer_index | scheme | pubkey | sig)*`;
//! * the ML-DSA signature covers the serialized v1 message with every auth
//!   entry's signature bytes zeroed, context `b"x1-mldsa-account-v1"`;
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
    x1_mldsa_program::{ML_DSA_44_PUBLIC_KEY_SIZE, ML_DSA_44_SIGNATURE_SIZE, MlDsaParameterSet},
};

/// Auth "precompile" program id (gated by `enable_mldsa_accounts`).
pub const AUTH_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("MLDSAAccountAuth111111111111111111111111111");
/// `enable_mldsa_accounts` feature id.
pub const FEATURE_ID: Pubkey =
    solana_pubkey::pubkey!("A27ygqEhsViuDE3TA6QzCsudfxawNsjTfoRuJpn8Pjmo");
/// FIPS 204 context string of native-account signatures.
pub const SIGNING_CONTEXT: &[u8] = b"x1-mldsa-account-v1";
/// Scheme tag of an ML-DSA-44 signer.
pub const SCHEME_MLDSA_44: u8 = 1;
/// Auth instruction layout version.
pub const AUTH_VERSION: u8 = 1;
/// `num_entries`, `version`.
pub const AUTH_HEADER_SIZE: usize = 2;
/// `signer_index | scheme | pubkey | signature`.
pub const AUTH_ENTRY_SIZE: usize = 2 + ML_DSA_44_PUBLIC_KEY_SIZE + ML_DSA_44_SIGNATURE_SIZE;
/// Offset of the signature inside an auth entry.
pub const AUTH_ENTRY_SIGNATURE_OFFSET: usize = 2 + ML_DSA_44_PUBLIC_KEY_SIZE;

/// Last 7 bytes of an ML-DSA signer's signature slot.
pub const SLOT_MAGIC: [u8; 7] = *b"x1mldsa";
/// Offset of the scheme tag in the signature slot.
pub const SLOT_SCHEME_OFFSET: usize = 56;
/// Offset of [`SLOT_MAGIC`] in the signature slot.
pub const SLOT_MAGIC_OFFSET: usize = 57;

/// 64-byte signature slot of an ML-DSA signer:
/// `sha256(sig) || sha256(0x01 || sig)[..24] || scheme || b"x1mldsa"`.
pub fn signature_slot(mldsa_signature: &[u8]) -> Signature {
    let mut slot = [0u8; 64];
    slot[..32].copy_from_slice(&Sha256::digest(mldsa_signature));
    let h2 = Sha256::new()
        .chain_update([1u8])
        .chain_update(mldsa_signature)
        .finalize();
    slot[32..SLOT_SCHEME_OFFSET].copy_from_slice(&h2[..24]);
    slot[SLOT_SCHEME_OFFSET] = SCHEME_MLDSA_44;
    slot[SLOT_MAGIC_OFFSET..].copy_from_slice(&SLOT_MAGIC);
    Signature::from(slot)
}

/// Scheme tag of a signature slot if it is a native ML-DSA marker slot.
pub fn slot_scheme(signature: &Signature) -> Option<u8> {
    let b = signature.as_ref();
    (b[SLOT_MAGIC_OFFSET..] == SLOT_MAGIC).then(|| b[SLOT_SCHEME_OFFSET])
}

/// Auth instruction with one entry and a zeroed signature.
pub fn unsigned_auth_instruction(signer_index: u8, public_key: &[u8]) -> Instruction {
    let mut data = Vec::with_capacity(AUTH_HEADER_SIZE + AUTH_ENTRY_SIZE);
    data.extend_from_slice(&[1, AUTH_VERSION, signer_index, SCHEME_MLDSA_44]);
    data.extend_from_slice(public_key);
    data.resize(AUTH_HEADER_SIZE + AUTH_ENTRY_SIZE, 0);
    Instruction {
        program_id: AUTH_PROGRAM_ID,
        accounts: vec![],
        data,
    }
}

/// Native address of an ML-DSA-44 key (fee payer / signer address).
pub fn address(key: &MlDsaKeypair) -> Result<Pubkey> {
    ensure!(
        key.parameter_set() == MlDsaParameterSet::MlDsa44,
        "native ML-DSA accounts support ML-DSA-44 only"
    );
    crate::derive::native_address(44, &key.public_key())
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
    let mut all = instructions.to_vec();
    all.push(unsigned_auth_instruction(0, &key.public_key()));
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
    let mldsa_signature = key.sign(&payload, SIGNING_CONTEXT)?;
    let start = AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET;
    message.instructions[auth_index].data[start..start + ML_DSA_44_SIGNATURE_SIZE]
        .copy_from_slice(&mldsa_signature);

    let message = VersionedMessage::V1(message);
    let bytes = message.serialize();
    let num_signers = usize::from(message.header().num_required_signatures);
    let keys = message.static_account_keys();
    let mut signatures = vec![Signature::default(); num_signers];
    signatures[0] = signature_slot(&mldsa_signature);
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
        program_id: crate::vault::SYSTEM_PROGRAM_ID,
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
    let start = AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET;
    ix.data[start + 10] ^= 1;
    let idx = usize::from(ix.data[2]);
    let slot = signature_slot(&ix.data[start..start + ML_DSA_44_SIGNATURE_SIZE]);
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
        d.len() == AUTH_HEADER_SIZE + AUTH_ENTRY_SIZE && d[0] == 1 && d[1] == AUTH_VERSION,
        "bad auth data"
    );
    let (idx, scheme) = (usize::from(d[2]), d[3]);
    ensure!(scheme == SCHEME_MLDSA_44, "bad scheme");
    let pk = &d[4..4 + ML_DSA_44_PUBLIC_KEY_SIZE];
    let sig = &d[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..];
    ensure!(
        tx.signatures.get(idx) == Some(&signature_slot(sig)),
        "slot mismatch"
    );
    ensure!(
        crate::derive::native_address(44, pk).is_ok_and(|a| m.account_keys.get(idx) == Some(&a)),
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
    zeroed.instructions[ai].data[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..].fill(0);
    let payload = VersionedMessage::V1(zeroed).serialize();
    ensure!(
        crate::key::verify(
            MlDsaParameterSet::MlDsa44,
            pk,
            &payload,
            SIGNING_CONTEXT,
            sig
        ),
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
    fn address_refuses_non_44_keys() {
        // `account airdrop` / `native-address` use this: a 65/87 key must not
        // get an address that funds could be sent to but never spent from.
        for p in [MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87] {
            assert!(address(&MlDsaKeypair::from_seed(p, [1; 32])).is_err());
        }
        let a = address(&MlDsaKeypair::from_seed(
            MlDsaParameterSet::MlDsa44,
            [1; 32],
        ))
        .unwrap();
        assert!(!a.is_on_curve());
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
