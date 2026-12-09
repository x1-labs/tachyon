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
    check_with(tx, AccountFeatures::new(enabled, true))
}

fn check_with(
    tx: &VersionedTransaction,
    features: AccountFeatures,
) -> Result<(), SignerVerifyError> {
    check_transaction_signatures(
        &tx.message.serialize(),
        &tx.signatures,
        tx.message.static_account_keys(),
        features,
    )
}

fn transfer_tx() -> (MlDsaAccountKeypair, VersionedTransaction) {
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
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

fn seed_for(i: u64) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[b"x1-mldsa-test-seed", &i.to_le_bytes()]).to_bytes()
}

/// The v1 (pre-review) derivation: a raw digest, ~50% on the Ed25519 curve.
fn legacy_v1_address(public_key: &[u8]) -> Pubkey {
    Pubkey::new_from_array(
        solana_sha256_hasher::hashv(&[b"x1-mldsa-account-v1", &[44], public_key]).to_bytes(),
    )
}

#[test]
fn test_derive_address() {
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
    assert_eq!(key.public_key().len(), MLDSA_44_PUBLIC_KEY_SIZE);
    let (address, bump) = derive_address(PARAMETER_SET_MLDSA_44, key.public_key()).unwrap();
    // spec: first bump from 255 down whose digest is off the curve
    for higher in (u32::from(bump) + 1)..=255 {
        let h = solana_sha256_hasher::hashv(&[
            b"x1-mldsa-account-v2",
            &[44],
            key.public_key(),
            &[higher as u8],
        ]);
        assert!(Pubkey::new_from_array(h.to_bytes()).is_on_curve());
    }
    let h =
        solana_sha256_hasher::hashv(&[b"x1-mldsa-account-v2", &[44], key.public_key(), &[bump]]);
    assert_eq!(address, Pubkey::new_from_array(h.to_bytes()));
    assert!(!address.is_on_curve());
    assert_eq!(key.address(), address);
    assert_eq!(key.address_and_bump(), Some((address, bump)));
    assert_eq!(derive_address_only(44, key.public_key()), Some(address));
    assert_ne!(derive_address_only(65, key.public_key()), Some(address));
}

#[test]
fn test_derived_addresses_are_off_curve() {
    // >= 1000 keys: every derived address is off the Ed25519 curve, and the
    // grind actually triggers (some bumps < 255).
    let mut below_255 = 0;
    let mut legacy_on_curve = 0;
    for i in 0..1000 {
        let key = MlDsaAccountKeypair::from_seed_44(&seed_for(i));
        let (address, bump) = derive_address(44, key.public_key()).unwrap();
        assert!(!address.is_on_curve(), "key {i}");
        below_255 += usize::from(bump < 255);
        legacy_on_curve += usize::from(legacy_v1_address(key.public_key()).is_on_curve());
    }
    // ~50% of candidates are on the curve
    assert!((300..700).contains(&below_255), "{below_255}");
    assert!((300..700).contains(&legacy_on_curve), "{legacy_on_curve}");
    // arbitrary public-key bytes too
    for i in 0..1000u64 {
        let pk = solana_sha256_hasher::hash(&i.to_le_bytes())
            .to_bytes()
            .repeat(41);
        let (address, _) = derive_address(44, &pk).unwrap();
        assert!(!address.is_on_curve());
    }
}

/// Shared vectors with the CLI / JS implementations.
#[test]
fn test_address_v2_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../tests/native-address-v2-vectors.json")).unwrap();
    let vectors = vectors["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 8);
    let mut saw_low_bump = false;
    for v in vectors {
        let seed_hex = v["seed_hex"].as_str().unwrap();
        let seed: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let key = MlDsaAccountKeypair::from_seed_44(&seed);
        let pk_sha256 = solana_sha256_hasher::hash(key.public_key()).to_bytes();
        let pk_sha256_hex: String = pk_sha256.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(v["pk_sha256"].as_str().unwrap(), pk_sha256_hex);
        let (address, bump) = derive_address(44, key.public_key()).unwrap();
        assert_eq!(v["bump"].as_u64().unwrap(), u64::from(bump));
        assert_eq!(v["address"].as_str().unwrap(), address.to_string());
        saw_low_bump |= bump < 255;
    }
    assert!(saw_low_bump);
}

/// Prints the vector file (run with `--ignored --nocapture`).
#[test]
#[ignore]
fn print_address_v2_vectors() {
    let mut out = Vec::new();
    let mut i = 0u64;
    let mut low = 0;
    while out.len() < 10 || low < 3 {
        let seed = seed_for(i);
        i += 1;
        let key = MlDsaAccountKeypair::from_seed_44(&seed);
        let (address, bump) = derive_address(44, key.public_key()).unwrap();
        if out.len() >= 10 && bump == 255 {
            continue;
        }
        low += usize::from(bump < 255);
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        out.push(serde_json::json!({
            "seed_hex": hex(&seed),
            "pk_sha256": hex(&solana_sha256_hasher::hash(key.public_key()).to_bytes()),
            "bump": bump,
            "address": address.to_string(),
        }));
    }
    let doc = serde_json::json!({
        "description": "X1 native ML-DSA account address v2: for bump in 255..=0, h = sha256(b\"x1-mldsa-account-v2\" || 44 || ml_dsa_44_public_key(seed) || [bump]); the address is the first h that is not a valid compressed Ed25519 point. Keys are ML-DSA-44 KeyGen_internal from the 32-byte seed (xi).",
        "domain": "x1-mldsa-account-v2",
        "parameter_set": 44,
        "vectors": out,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}

#[test]
fn test_on_curve_address_rejected_as_signer() {
    // Find a key whose legacy (v1) address is on the curve, i.e. a valid
    // Ed25519 public key, and sign a transaction for it with the ML-DSA key.
    let (key, legacy) = (0..)
        .map(|i| MlDsaAccountKeypair::from_seed_44(&seed_for(i)))
        .map(|key| {
            let legacy = legacy_v1_address(key.public_key());
            (key, legacy)
        })
        .find(|(_, legacy)| legacy.is_on_curve())
        .unwrap();
    let ix = Instruction::new_with_bytes(
        Pubkey::default(),
        &[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        vec![
            AccountMeta::new(legacy, true),
            AccountMeta::new(Pubkey::new_unique(), false),
        ],
    );
    let tx =
        builder::build_v1_transaction_for_address(&key, legacy, &[ix], &[], bh(), default_config())
            .unwrap();
    assert_eq!(tx.message.static_account_keys()[0], legacy);
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
    // An Ed25519 key's own address (always on the curve) is rejected too.
    let ed = Keypair::new().pubkey();
    assert!(ed.is_on_curve());
    let tx = builder::build_v1_transaction_for_address(
        &key,
        ed,
        &[Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &[],
            vec![AccountMeta::new(ed, true)],
        )],
        &[],
        bh(),
        default_config(),
    )
    .unwrap();
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
}

/// With two ML-DSA signers a co-signer could re-sign (new
/// signature, new message hash, other signature still valid) and replay the
/// transaction. Two entries are therefore rejected outright.
#[test]
fn test_two_mldsa_signers_rejected() {
    let a = MlDsaAccountKeypair::from_seed_44(&seed_for(1));
    let b = MlDsaAccountKeypair::from_seed_44(&seed_for(2));
    let mut data = vec![2u8, AUTH_VERSION];
    for (index, key) in [(0u8, &a), (1u8, &b)] {
        data.extend_from_slice(&[index, SCHEME_MLDSA_44]);
        data.extend_from_slice(key.public_key());
        data.resize(data.len() + MLDSA_44_SIGNATURE_SIZE, 0);
    }
    assert_eq!(
        parse_auth_data(&data),
        Err(SignerVerifyError::MalformedAuthData)
    );
    let ix = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[],
        vec![AccountMeta::new_readonly(b.address(), true)],
    );
    let auth = Instruction::new_with_bytes(id(), &data, vec![]);
    let mut message =
        v1::Message::try_compile_with_config(&a.address(), &[ix, auth], bh(), default_config())
            .unwrap();
    let auth_index = message.instructions.len() - 1;
    let unsigned = VersionedMessage::V1(message.clone()).serialize();
    // Build the payload by hand (signing_payload itself now rejects 2 entries).
    let payload = unsigned.clone();
    let sig_a = a.sign_payload_unchecked(&payload);
    let sig_b = b.sign_payload_unchecked(&payload);
    let entry_sig = |i: usize| {
        let start = AUTH_HEADER_SIZE + i * AUTH_ENTRY_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET;
        start..start + MLDSA_44_SIGNATURE_SIZE
    };
    message.instructions[auth_index].data[entry_sig(0)].copy_from_slice(&sig_a);
    message.instructions[auth_index].data[entry_sig(1)].copy_from_slice(&sig_b);
    let tx = VersionedTransaction {
        signatures: vec![
            signature_slot(SCHEME_MLDSA_44, &sig_a),
            signature_slot(SCHEME_MLDSA_44, &sig_b),
        ],
        message: VersionedMessage::V1(message.clone()),
    };
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MalformedAuthData));

    // Why: B's signature is part of the hashed message. Any other valid B
    // signature (hedged re-sign) changes the message hash while A's slot and
    // signature stay the same.
    let mut resigned = message;
    resigned.instructions[auth_index].data[entry_sig(1)][0] ^= 1;
    let resigned = VersionedMessage::V1(resigned);
    assert_ne!(resigned.serialize(), tx.message.serialize());
    assert_ne!(
        VersionedMessage::hash_raw_message(&resigned.serialize()),
        VersionedMessage::hash_raw_message(&tx.message.serialize())
    );
}

#[test]
fn test_auth_instruction_with_accounts_rejected() {
    let (_, mut tx) = transfer_tx();
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!()
    };
    let keys = message.account_keys.clone();
    let auth = message
        .instructions
        .iter_mut()
        .find(|ix| keys[ix.program_id_index as usize] == id())
        .unwrap();
    auth.accounts = vec![0];
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MalformedAuthData));
    // out-of-range account index anywhere: not a well-formed v1 message
    let (_, mut tx) = transfer_tx();
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!()
    };
    message.instructions[0].accounts[1] = 200;
    assert_eq!(check(&tx, true), Err(SignerVerifyError::NotV1Message));
}

#[test]
fn test_structural_checks_before_signature_verification() {
    // ML-DSA payer with an invalid ML-DSA signature (tampered message) and an
    // Ed25519 co-signer slot. Cheap failures must be reported before the
    // expensive ML-DSA check runs.
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
    let cosigner = Keypair::new();
    let ix = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[7],
        vec![AccountMeta::new_readonly(cosigner.pubkey(), true)],
    );
    let tx = build_v1_transaction(&key, &[ix], &[&cosigner], bh(), default_config()).unwrap();
    check(&tx, true).unwrap();
    let mut tampered = tx.clone();
    let VersionedMessage::V1(message) = &mut tampered.message else {
        panic!()
    };
    message.instructions[0].data[0] ^= 1;
    // Ed25519 co-signature (now also invalid) is checked before ML-DSA.
    assert_eq!(
        check(&tampered, true),
        Err(SignerVerifyError::Ed25519Failure(1))
    );
    // An orphan marker slot (no auth entry) is found in the structural pass.
    let mut orphan = tampered.clone();
    orphan.signatures[1] = signature_slot(SCHEME_MLDSA_44, &[3u8; 2420]);
    assert_eq!(
        check(&orphan, true),
        Err(SignerVerifyError::AuthEntryMismatch(1))
    );
    // With a valid co-signature only the ML-DSA failure remains.
    let message_bytes = tampered.message.serialize();
    tampered.signatures[1] = cosigner.sign_message(&message_bytes);
    assert_eq!(
        check(&tampered, true),
        Err(SignerVerifyError::MlDsaFailure(0))
    );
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
    let other = MlDsaAccountKeypair::from_seed_44(&[1u8; 32]);
    auth_data_mut(&mut tx)[4..4 + MLDSA_44_PUBLIC_KEY_SIZE].copy_from_slice(other.public_key());
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
}

#[test]
fn test_signature_by_other_key_rejected() {
    // A key signs a message that names someone else's address as fee payer.
    let victim = MlDsaAccountKeypair::from_seed_44(&SEED);
    let attacker = MlDsaAccountKeypair::from_seed_44(&[9u8; 32]);
    let (_, mut tx) = transfer_tx();
    let unsigned = {
        let mut t = tx.clone();
        auth_data_mut(&mut t)[AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET..].fill(0);
        t.message.serialize()
    };
    let sig = attacker.sign(&signing_payload(&unsigned).unwrap()).unwrap();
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
        check_transaction_signatures(
            &tx.message.serialize(),
            &tx.signatures,
            &[],
            AccountFeatures::all()
        ),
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
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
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
            AccountFeatures::all()
        ),
        Err(SignerVerifyError::AuthInstructionCount)
    );
}

#[test]
fn test_mldsa_payer_with_ed25519_cosigner() {
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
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
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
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
    let key = MlDsaAccountKeypair::from_seed_44(&SEED);
    let b = transfer(
        &key,
        &a.message.static_account_keys()[1],
        1_000,
        *a.message.recent_blockhash(),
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

// ---------------------------------------------------------------------------
// ML-DSA-87 (`enable_mldsa_87`)
// ---------------------------------------------------------------------------

const SEED_87: [u8; 32] = [87u8; 32];

fn transfer_tx_87() -> (MlDsaAccountKeypair, VersionedTransaction) {
    let key = MlDsaAccountKeypair::from_seed_87(&SEED_87);
    let tx = transfer(&key, &Pubkey::new_unique(), 1_000, bh()).unwrap();
    (key, tx)
}

fn auth_signature(tx: &VersionedTransaction) -> Vec<u8> {
    let auth = tx
        .message
        .instructions()
        .iter()
        .find(|ix| tx.message.static_account_keys()[ix.program_id_index as usize] == id())
        .unwrap();
    parse_auth_data(&auth.data).unwrap()[0].signature.to_vec()
}

fn wire_size(tx: &VersionedTransaction) -> usize {
    wincode::serialized_size(tx).unwrap() as usize
}

#[test]
fn test_constants_87() {
    assert_eq!(AUTH_ENTRY_SIZE_87, 7221);
    assert_eq!(AUTH_ENTRY_SIGNATURE_OFFSET_87, 2594);
    assert_eq!(auth_entry_size(SCHEME_MLDSA_44), Some(AUTH_ENTRY_SIZE));
    assert_eq!(auth_entry_size(SCHEME_MLDSA_87), Some(AUTH_ENTRY_SIZE_87));
    assert_eq!(auth_entry_size(SCHEME_MLDSA_65_RESERVED), None);
    assert_eq!(auth_entry_size(0), None);
    assert_eq!(scheme_parameter_set(SCHEME_MLDSA_87), Some(87));
    assert_eq!(parameter_set_scheme(87), Some(SCHEME_MLDSA_87));
    assert_eq!(parameter_set_scheme(65), None);
    assert_eq!(MLDSA_SIGNER_VERIFY_COMPUTE_UNITS, 14_400);
    assert_eq!(MLDSA_87_SIGNER_VERIFY_COMPUTE_UNITS, 38_400);
    assert!(MlDsaAccountKeypair::from_seed_with_parameter_set(65, &SEED).is_none());
    let k = MlDsaAccountKeypair::from_seed_with_parameter_set(87, &SEED).unwrap();
    assert_eq!(k.public_key().len(), MLDSA_87_PUBLIC_KEY_SIZE);
    assert_eq!((k.parameter_set(), k.scheme()), (87, SCHEME_MLDSA_87));
}

/// The -87 vectors shared with the CLI / JS (same seeds as the -44 ones),
/// and per-level domain separation.
#[test]
fn test_address_v2_vectors_87() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../tests/native-address-v2-vectors.json")).unwrap();
    assert_eq!(doc["parameter_set"], 44);
    assert_eq!(doc["parameter_set_87"], 87);
    let v44 = doc["vectors"].as_array().unwrap();
    let v87 = doc["vectors_87"].as_array().unwrap();
    assert_eq!(v44.len(), v87.len());
    for (a, v) in v44.iter().zip(v87) {
        let seed_hex = v["seed_hex"].as_str().unwrap();
        assert_eq!(seed_hex, a["seed_hex"].as_str().unwrap());
        let seed: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let key = MlDsaAccountKeypair::from_seed_87(&seed);
        let pk_sha256: String = solana_sha256_hasher::hash(key.public_key())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(v["pk_sha256"].as_str().unwrap(), pk_sha256);
        let (address, bump) = derive_address(87, key.public_key()).unwrap();
        assert_eq!(key.address_and_bump(), Some((address, bump)));
        assert_eq!(v["bump"].as_u64().unwrap(), u64::from(bump));
        assert_eq!(v["address"].as_str().unwrap(), address.to_string());
        assert!(!address.is_on_curve());
        // same seed, different level: different address
        assert_ne!(v["address"], a["address"]);
        assert_eq!(
            MlDsaAccountKeypair::from_seed_44(&seed)
                .address()
                .to_string(),
            a["address"].as_str().unwrap()
        );
        // the parameter byte alone separates the domains
        assert_ne!(
            derive_address_only(44, key.public_key()),
            Some(address),
            "level byte must domain-separate"
        );
    }
}

#[test]
fn test_transfer_87_verifies_and_fits_8k() {
    let (key, tx) = transfer_tx_87();
    assert_eq!(tx.message.static_account_keys()[0], key.address());
    assert_eq!(slot_scheme(&tx.signatures[0]), Some(SCHEME_MLDSA_87));
    let size = wire_size(&tx);
    assert!(size > 4096 && size <= 8192, "{size}");
    assert_eq!(size, 7487);
    check(&tx, true).unwrap();
    // ML-DSA-44 is unchanged: 4000 bytes
    assert_eq!(wire_size(&transfer_tx().1), 4000);
}

#[test]
fn test_gates_87() {
    let (_, tx87) = transfer_tx_87();
    let (_, tx44) = transfer_tx();
    for (accounts, mldsa_87) in [(false, false), (false, true), (true, false), (true, true)] {
        let features = AccountFeatures::new(accounts, mldsa_87);
        let expected87 = match (accounts, mldsa_87) {
            (false, _) => Err(SignerVerifyError::MlDsaAccountsDisabled),
            (true, false) => Err(SignerVerifyError::MlDsa87Disabled),
            (true, true) => Ok(()),
        };
        assert_eq!(check_with(&tx87, features), expected87);
        assert_eq!(features.check_slots(&tx87.signatures), expected87);
        // -44 does not depend on enable_mldsa_87
        let expected44 = if accounts {
            Ok(())
        } else {
            Err(SignerVerifyError::MlDsaAccountsDisabled)
        };
        assert_eq!(check_with(&tx44, features), expected44);
        assert_eq!(features.check_slots(&tx44.signatures), expected44);
    }
    assert!(
        SignerVerifyError::MlDsa87Disabled
            .to_string()
            .contains("enable_mldsa_87")
    );
}

#[test]
fn test_tampered_87_rejected() {
    // tampered message
    let (_, mut tx) = transfer_tx_87();
    if let VersionedMessage::V1(message) = &mut tx.message {
        message.instructions[0].data[4] ^= 1;
    }
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));

    // tampered signature, slot kept consistent
    let (_, mut tx) = transfer_tx_87();
    let data = auth_data_mut(&mut tx);
    let last = data.len() - 10;
    data[last] ^= 1;
    let sig = auth_signature(&tx);
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_87, &sig);
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));

    // tampered signature, stale slot
    let (_, mut tx) = transfer_tx_87();
    let data = auth_data_mut(&mut tx);
    let last = data.len() - 10;
    data[last] ^= 1;
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::SlotHashMismatch(0))
    );

    // all-zero signature (slot consistent)
    let (_, mut tx) = transfer_tx_87();
    let data = auth_data_mut(&mut tx);
    let start = AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET_87;
    data[start..].fill(0);
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_87, &[0u8; MLDSA_87_SIGNATURE_SIZE]);
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MlDsaFailure(0)));
}

#[test]
fn test_wrong_key_87_rejected() {
    // public key of another -87 key in the entry: address mismatch
    let (_, mut tx) = transfer_tx_87();
    let other = MlDsaAccountKeypair::from_seed_87(&[1u8; 32]);
    let data = auth_data_mut(&mut tx);
    data[AUTH_HEADER_SIZE + 2..AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET_87]
        .copy_from_slice(other.public_key());
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));

    // signed by another -87 key over the right payload, for our address
    let key = MlDsaAccountKeypair::from_seed_87(&SEED_87);
    let tx =
        build_v1_transaction_for_address(&other, key.address(), &[], &[], bh(), default_config())
            .unwrap();
    assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
}

/// A key of one level can never authorize an account of the other level.
#[test]
fn test_wrong_level_rejected() {
    let k44 = MlDsaAccountKeypair::from_seed_44(&SEED);
    let k87 = MlDsaAccountKeypair::from_seed_87(&SEED);
    assert_ne!(k44.address(), k87.address());
    // -87 key signing for the -44 account (and vice versa)
    for (signer, account) in [(&k87, k44.address()), (&k44, k87.address())] {
        let tx =
            build_v1_transaction_for_address(signer, account, &[], &[], bh(), default_config())
                .unwrap();
        assert_eq!(check(&tx, true), Err(SignerVerifyError::AddressMismatch(0)));
    }
    // -87 public key derived at level 44 is not the -87 address either
    assert_ne!(
        derive_address_only(44, k87.public_key()),
        Some(k87.address())
    );

    // slot says 87, entry says 44 (and vice versa)
    let (_, mut tx) = transfer_tx();
    let sig = auth_signature(&tx);
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_87, &sig);
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::UnsupportedScheme(0))
    );
    let (_, mut tx) = transfer_tx_87();
    let sig = auth_signature(&tx);
    tx.signatures[0] = signature_slot(SCHEME_MLDSA_44, &sig);
    assert_eq!(
        check(&tx, true),
        Err(SignerVerifyError::UnsupportedScheme(0))
    );

    // entry re-tagged to the other level: the sizes no longer match
    let (_, mut tx) = transfer_tx_87();
    auth_data_mut(&mut tx)[3] = SCHEME_MLDSA_44;
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MalformedAuthData));
    let (_, mut tx) = transfer_tx();
    auth_data_mut(&mut tx)[3] = SCHEME_MLDSA_87;
    assert_eq!(check(&tx, true), Err(SignerVerifyError::MalformedAuthData));

    // a -44 signature (right size for -44 only) cannot verify under a -87 key
    let payload = b"payload";
    let sig44 = k44.sign_payload_unchecked(payload);
    assert!(verify_mldsa_44(k44.public_key(), payload, &sig44));
    assert!(!verify_mldsa_87(k87.public_key(), payload, &sig44));
    let sig87 = k87.sign_payload_unchecked(payload);
    assert!(verify_mldsa_87(k87.public_key(), payload, &sig87));
    assert!(!verify_mldsa_44(k44.public_key(), payload, &sig87));
    assert!(!verify_mldsa(
        SCHEME_MLDSA_65_RESERVED,
        k87.public_key(),
        payload,
        &sig87
    ));
}

#[test]
fn test_wrong_length_and_scheme_87() {
    let (_, tx) = transfer_tx_87();
    for (mutate, expected) in [
        (
            Box::new(|d: &mut Vec<u8>| {
                d.pop();
            }) as Box<dyn Fn(&mut Vec<u8>)>,
            SignerVerifyError::MalformedAuthData,
        ),
        (
            Box::new(|d: &mut Vec<u8>| d.push(0)),
            SignerVerifyError::MalformedAuthData,
        ),
        (
            Box::new(|d: &mut Vec<u8>| d[3] = SCHEME_MLDSA_65_RESERVED),
            SignerVerifyError::UnsupportedScheme(0),
        ),
        (
            Box::new(|d: &mut Vec<u8>| d[3] = 4),
            SignerVerifyError::UnsupportedScheme(0),
        ),
    ] {
        let mut t = tx.clone();
        mutate(auth_data_mut(&mut t));
        let data = auth_data_mut(&mut t).clone();
        assert_eq!(parse_auth_data(&data).unwrap_err(), expected);
        assert!(check(&t, true).is_err());
    }
    let mut good = tx.clone();
    let data = auth_data_mut(&mut good).clone();
    assert_eq!(data.len(), AUTH_HEADER_SIZE + AUTH_ENTRY_SIZE_87);
    let entries = parse_auth_data(&data).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].scheme, SCHEME_MLDSA_87);
    assert_eq!(entries[0].public_key.len(), MLDSA_87_PUBLIC_KEY_SIZE);
    assert_eq!(entries[0].signature.len(), MLDSA_87_SIGNATURE_SIZE);
}

#[test]
fn test_signing_payload_87_zeroes_signature() {
    let (key, tx) = transfer_tx_87();
    let message = tx.message.serialize();
    let payload = signing_payload(&message).unwrap();
    assert_eq!(payload.len(), message.len());
    let sig = auth_signature(&tx);
    // the signature is the only difference, and the payload verifies
    let diff: Vec<usize> = (0..message.len())
        .filter(|&i| message[i] != payload[i])
        .collect();
    assert!(!diff.is_empty());
    assert!(diff.len() <= MLDSA_87_SIGNATURE_SIZE);
    let sig_start = message.len() - MLDSA_87_SIGNATURE_SIZE;
    assert!(diff.iter().all(|&i| i >= sig_start));
    assert!(payload[sig_start..].iter().all(|&b| b == 0));
    assert!(verify_mldsa_87(key.public_key(), &payload, &sig));
}

#[test]
fn test_mldsa_87_payer_with_ed25519_cosigner() {
    let key = MlDsaAccountKeypair::from_seed_87(&SEED_87);
    let cosigner = Keypair::new();
    let ix = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[1, 2, 3],
        vec![AccountMeta::new_readonly(cosigner.pubkey(), true)],
    );
    let tx = build_v1_transaction(&key, &[ix], &[&cosigner], bh(), default_config()).unwrap();
    assert!(wire_size(&tx) <= 8192, "{}", wire_size(&tx));
    check(&tx, true).unwrap();
    let mut bad = tx.clone();
    bad.signatures[1] = Signature::from([7u8; 64]);
    assert_eq!(check(&bad, true), Err(SignerVerifyError::Ed25519Failure(1)));
    assert_eq!(
        check_with(&tx, AccountFeatures::new(true, false)),
        Err(SignerVerifyError::MlDsa87Disabled)
    );
}

#[test]
fn test_auth_signature_count_per_level() {
    let (_, tx44) = transfer_tx();
    let (_, tx87) = transfer_tx_87();
    let auth = |tx: &VersionedTransaction| {
        let mut t = tx.clone();
        auth_data_mut(&mut t).clone()
    };
    let (a44, a87) = (auth(&tx44), auth(&tx87));
    assert_eq!(num_mldsa_87_signatures_in_auth_data(&a44), 0);
    assert_eq!(num_mldsa_87_signatures_in_auth_data(&a87), 1);
    assert_eq!(num_mldsa_87_signatures_in_auth_data(&[]), 0);
    assert_eq!(num_mldsa_87_signatures_in_auth_data(&[0, 1, 0, 3]), 0);
    assert_eq!(num_mldsa_87_signatures_in_auth_data(&[1, 1, 0, 3]), 1);

    let c44 = AuthSignatureCount::default().add_auth_data(&a44);
    let c87 = AuthSignatureCount::default().add_auth_data(&a87);
    assert_eq!(
        c44,
        AuthSignatureCount {
            total: 1,
            mldsa_87: 0
        }
    );
    assert_eq!(
        c87,
        AuthSignatureCount {
            total: 1,
            mldsa_87: 1
        }
    );
    for gate in [false, true] {
        assert_eq!(c44.compute_units(gate), 14_400);
    }
    assert_eq!(c87.compute_units(true), 38_400);
    // gate off: priced like any entry (as before the gate existed)
    assert_eq!(c87.compute_units(false), 14_400);
    // the per-transaction cap of one signer: a second auth instruction adds
    // nothing, whatever its level
    assert_eq!(c44.add_auth_data(&a87), c44);
    assert_eq!(c87.add_auth_data(&a44), c87);
    assert_eq!(c87.add_auth_data(&a87), c87);
}

/// ML-DSA-87 is the default parameter set of the Rust SDK; ML-DSA-44 is an
/// explicit option. Every seed derivation names its level (there is no
/// level-less `from_seed`).
#[test]
fn default_key_is_ml_dsa_87() {
    assert_eq!(
        crate::builder::DEFAULT_PARAMETER_SET,
        PARAMETER_SET_MLDSA_87
    );
    let k = MlDsaAccountKeypair::from_seed_with_parameter_set(
        crate::builder::DEFAULT_PARAMETER_SET,
        &SEED,
    )
    .unwrap();
    assert_eq!(k.parameter_set(), PARAMETER_SET_MLDSA_87);
    assert_eq!(k.scheme(), SCHEME_MLDSA_87);
    assert_eq!(
        k.public_key(),
        MlDsaAccountKeypair::from_seed_87(&SEED).public_key()
    );
    let k44 = MlDsaAccountKeypair::from_seed_44(&SEED);
    assert_eq!(k44.parameter_set(), PARAMETER_SET_MLDSA_44);
    assert_ne!(k.address(), k44.address());
}

/// `sign` only signs v1 signing payloads: the reserved native-account
/// context can never be applied to arbitrary bytes through the SDK.
#[test]
fn sign_refuses_anything_but_a_signing_payload() {
    for key in [
        MlDsaAccountKeypair::from_seed_87(&SEED),
        MlDsaAccountKeypair::from_seed_44(&SEED),
    ] {
        assert!(key.sign(b"arbitrary message").is_err());
        assert!(key.sign(&[]).is_err());
        let dest = Pubkey::new_unique();
        let blockhash = bh();
        let tx = transfer(&key, &dest, 1, blockhash).unwrap();
        let signed = tx.message.serialize();
        // A signed message (non-zero auth signature) is not a payload.
        assert!(key.sign(&signed).is_err());
        let payload = signing_payload(&signed).unwrap();
        let sig = key.sign(&payload).unwrap();
        // Deterministic: the same payload always gives the same signature.
        assert_eq!(sig, key.sign(&payload).unwrap());
        assert!(verify_mldsa(key.scheme(), key.public_key(), &payload, &sig));
        // Building the same transaction twice gives identical bytes.
        let again = transfer(&key, &dest, 1, blockhash).unwrap();
        assert_eq!(again.signatures[0], tx.signatures[0]);
    }
}
