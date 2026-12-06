use {
    super::{builder::*, *},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
};

const SEED: [u8; 32] = [42u8; 32];

fn check(tx: &VersionedTransaction, enabled: bool) -> Result<(), SignerVerifyError> {
    check_transaction_signatures(
        &tx.message.serialize(),
        &tx.signatures,
        tx.message.static_account_keys(),
        enabled,
    )
}

fn transfer_tx() -> (MlDsaAccountKeypair, VersionedTransaction) {
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    let tx = transfer(&key, &Pubkey::new_unique(), 1_000, bh()).unwrap();
    (key, tx)
}

fn resign_slot(tx: &mut VersionedTransaction) {
    // keep the slot consistent with a (tampered) signature so that the ML-DSA
    // check itself is exercised
    let auth = tx
        .message
        .instructions()
        .iter()
        .find(|ix| tx.message.static_account_keys()[ix.program_id_index as usize] == id())
        .unwrap();
    let sig = &auth.data[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..];
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_44, sig);
}

fn auth_data_mut(tx: &mut VersionedTransaction) -> &mut Vec<u8> {
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!("v1 expected")
    };
    let keys = message.account_keys.clone();
    &mut message
        .instructions
        .iter_mut()
        .find(|ix| keys[ix.program_id_index as usize] == id())
        .unwrap()
        .data
}

#[test]
fn test_ids_and_constants() {
    assert_eq!(
        id().to_string(),
        "MLDSAAccountAuth111111111111111111111111111"
    );
    assert_eq!(AUTH_ENTRY_SIZE, 3734);
    assert_eq!(&SLOT_MAGIC, b"x1mldsa");
    // the magic forces S >= L: never a canonical Ed25519 signature
    assert!(SLOT_MAGIC[6] > 0x10);
}

#[test]
fn test_derive_address() {
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    assert_eq!(key.public_key().len(), MLDSA_44_PUBLIC_KEY_SIZE);
    let mut preimage = b"x1-mldsa-account-v1".to_vec();
    preimage.push(44);
    preimage.extend_from_slice(key.public_key());
    let expected = Pubkey::new_from_array(solana_sha256_hasher::hash(&preimage).to_bytes());
    assert_eq!(key.address(), expected);
    assert_ne!(derive_address(65, key.public_key()), expected);
}

#[test]
fn test_transfer_verifies_and_fits() {
    let (key, tx) = transfer_tx();
    assert_eq!(tx.signatures.len(), 1);
    assert_eq!(tx.message.static_account_keys()[0], key.address());
    assert_eq!(slot_scheme(&tx.signatures[0]), Some(SCHEME_MLDSA_44));
    check(&tx, true).unwrap();
    let size = wincode::serialized_size(&tx).unwrap() as usize;
    assert!(size <= v1::MAX_TRANSACTION_SIZE, "size {size}");
    assert_eq!(size, tx.message.serialize().len() + 64);
    // instruction data matches the system interface encoding
    let ix = solana_system_interface::instruction::transfer(
        &key.address(),
        &tx.message.static_account_keys()[1],
        1_000,
    );
    assert_eq!(tx.message.instructions()[0].data, ix.data);
}

#[test]
fn test_gate_off_rejects() {
    let (_, tx) = transfer_tx();
    assert_eq!(
        check(&tx, false),
        Err(SignerVerifyError::MlDsaAccountsDisabled)
    );
    // and as a plain Ed25519 signature it never verifies
    assert!(!tx.signatures[0].verify(
        tx.message.static_account_keys()[0].as_ref(),
        &tx.message.serialize()
    ));
}

#[test]
fn test_tampered_message_rejected() {
    let (_, mut tx) = transfer_tx();
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!()
    };
    message.instructions[0].data[4] ^= 1; // lamports
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));
}

#[test]
fn test_tampered_signature_rejected() {
    let (_, mut tx) = transfer_tx();
    let data = auth_data_mut(&mut tx);
    let last = data.len() - 1;
    data[last] ^= 1;
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::SlotHashMismatch(0))
    );
    resign_slot(&mut tx);
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));
}

#[test]
fn test_wrong_public_key_rejected() {
    let (_, mut tx) = transfer_tx();
    let other = MlDsaAccountKeypair::from_seed(&[1u8; 32]);
    auth_data_mut(&mut tx)[4..4 + MLDSA_44_PUBLIC_KEY_SIZE].copy_from_slice(other.public_key());
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
}

#[test]
fn test_signature_by_other_key_rejected() {
    // A key signs a message that names someone else's address as fee payer.
    let victim = MlDsaAccountKeypair::from_seed(&SEED);
    let attacker = MlDsaAccountKeypair::from_seed(&[9u8; 32]);
    let (_, mut tx) = transfer_tx();
    let unsigned = {
        let mut t = tx.clone();
        auth_data_mut(&mut t)[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..].fill(0);
        t.message.serialize()
    };
    let sig = attacker.sign(&signing_payload(&unsigned).unwrap());
    auth_data_mut(&mut tx)[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..].copy_from_slice(&sig);
    resign_slot(&mut tx);
    assert_eq!(tx.message.static_account_keys()[0], victim.address());
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));
}

#[test]
fn test_structural_errors() {
    // bad version
    let (_, mut tx) = transfer_tx();
    auth_data_mut(&mut tx)[1] = 2;
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MalformedAuthData));
    // bad scheme
    let (_, mut tx) = transfer_tx();
    auth_data_mut(&mut tx)[3] = 2;
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::UnsupportedScheme(0))
    );
    // entry points at a missing slot
    let (_, mut tx) = transfer_tx();
    auth_data_mut(&mut tx)[2] = 1;
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::AuthEntryMismatch(1))
    );
    // slot tag differs from the entry scheme
    let (_, mut tx) = transfer_tx();
    let mut slot = <[u8; 64]>::try_from(tx.signatures[0].as_ref()).unwrap();
    slot[SLOT_SCHEME_OFFSET] = 7;
    tx.signatures[0] = Signature::from(slot);
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::UnsupportedScheme(0))
    );
    // more signatures than keys
    let (_, tx) = transfer_tx();
    assert_eq!(
        check_transaction_signatures(&tx.message.serialize(), &tx.signatures, &[], true),
        Err(SignerVerifyError::MissingSignerKey)
    );
}

#[test]
fn test_marker_slot_without_auth_instruction() {
    let payer = Keypair::new();
    let message = v1::Message::try_compile(
        &payer.pubkey(),
        &[Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &[1],
            vec![],
        )],
        bh(),
    )
    .unwrap();
    let mut tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
    check(&tx, false).unwrap();
    check(&tx, true).unwrap();
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_44, &[0u8; 2420]);
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::AuthInstructionCount)
    );
}

#[test]
fn test_duplicate_auth_instruction_rejected() {
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    // a second (unsigned) auth instruction inside the user instructions; it is
    // too large to fit with the real one, so just check the scanner logic on
    // a message containing two small auth instructions.
    let ix = Instruction::new_with_bytes(id(), &[0], vec![]);
    let message = v1::Message::try_compile(&key.address(), &[ix.clone(), ix], bh()).unwrap();
    let bytes = VersionedMessage::V1(message).serialize();
    assert_eq!(
        check_transaction_signatures(
            &bytes,
            &[signature_slot(SCHEME_MLDSA_44, &[])],
            &[key.address()],
            true
        ),
        Err(SignerVerifyError::AuthInstructionCount)
    );
}

#[test]
fn test_mldsa_payer_with_ed25519_cosigner() {
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    let cosigner = Keypair::new();
    let ix = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[7],
        vec![AccountMeta::new_readonly(cosigner.pubkey(), true)],
    );
    let tx = build_v1_transaction(
        &key,
        &[ix],
        &[&cosigner],
        bh(),
        v1::TransactionConfig::empty(),
    )
    .unwrap();
    assert_eq!(tx.signatures.len(), 2);
    check(&tx, true).unwrap();
    let mut bad = tx.clone();
    bad.signatures[1] = Signature::from([3u8; 64]);
    assert_eq!(check(&bad, true), Err(SignerVerifyError::Ed25519Failure(1)));
    // gate off rejects even though the Ed25519 signature is valid
    assert_eq!(
        check(&tx, false),
        Err(SignerVerifyError::MlDsaAccountsDisabled)
    );
}

#[test]
fn test_scanner_matches_compiled_message() {
    let (_, tx) = transfer_tx();
    let bytes = tx.message.serialize();
    let scanned = scan_v1_instructions(&bytes).unwrap();
    assert_eq!(scanned.len(), tx.message.instructions().len());
    for (s, ix) in scanned.iter().zip(tx.message.instructions()) {
        assert_eq!(s.data, ix.data.as_slice());
        assert_eq!(
            s.program_id,
            tx.message.static_account_keys()[ix.program_id_index as usize]
        );
        assert_eq!(&bytes[s.data_offset..s.data_offset + s.data.len()], s.data);
    }
    // truncated / extended messages do not parse
    assert!(scan_v1_instructions(&bytes[..bytes.len() - 1]).is_none());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(scan_v1_instructions(&longer).is_none());
    // config words are skipped correctly
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    let with_config = build_v1_transaction(
        &key,
        &[],
        &[],
        bh(),
        v1::TransactionConfig::empty()
            .with_compute_unit_limit(1_000)
            .with_priority_fee(5),
    )
    .unwrap();
    check(&with_config, true).unwrap();
}

#[test]
fn test_num_signatures_in_auth_data() {
    let (_, tx) = transfer_tx();
    let auth = tx.message.instructions().last().unwrap();
    assert_eq!(num_signatures_in_auth_data(&auth.data), 1);
    assert_eq!(num_signatures_in_auth_data(&[]), 0);
    assert_eq!(parse_auth_data(&auth.data).unwrap().len(), 1);
}

#[test]
fn test_deterministic_signature() {
    let (_, a) = transfer_tx();
    let key = MlDsaAccountKeypair::from_seed(&SEED);
    let b = transfer(
        &key,
        &a.message.static_account_keys()[1],
        1_000,
        a.message.recent_blockhash().clone(),
    )
    .unwrap();
    assert_eq!(a, b);
}

fn bh() -> Hash {
    use std::sync::atomic::{AtomicU8, Ordering};
    static NEXT: AtomicU8 = AtomicU8::new(1);
    Hash::new_from_array([NEXT.fetch_add(1, Ordering::Relaxed); 32])
}

#[test]
fn test_slot_windows_are_high_entropy() {
    // The status cache indexes signatures by a 20-byte window at a random
    // offset in 0..=43; every such window must differ between two ML-DSA
    // signature slots.
    let a = signature_slot(SCHEME_MLDSA_44, &[1u8; 2420]);
    let b = signature_slot(SCHEME_MLDSA_44, &[2u8; 2420]);
    for i in 0..=43 {
        assert_ne!(a.as_ref()[i..i + 20], b.as_ref()[i..i + 20], "window {i}");
    }
    assert_eq!(slot_scheme(&a), Some(SCHEME_MLDSA_44));
    assert_eq!(slot_scheme(&Signature::from([0x61u8; 64])), None);
}
