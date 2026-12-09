//! Client-side helpers: ML-DSA-87 (default) / ML-DSA-44 account keys and v1
//! transaction building.
//!
//! ```ignore
//! let key = MlDsaAccountKeypair::from_seed_87(&seed); // ML-DSA-87 (default level)
//! let key44 = MlDsaAccountKeypair::from_seed_44(&seed); // ML-DSA-44 (explicit option)
//! let tx = builder::transfer(&key, &destination, lamports, recent_blockhash)?;
//! // send `tx` with RpcClient::send_transaction (v1 / wincode path)
//! ```

use {
    crate::{
        AUTH_HEADER_SIZE, AUTH_VERSION, MLDSA_44_PUBLIC_KEY_SIZE, MLDSA_87_PUBLIC_KEY_SIZE,
        PARAMETER_SET_MLDSA_44, PARAMETER_SET_MLDSA_87, SCHEME_MLDSA_44, SCHEME_MLDSA_87,
        SIGNING_CONTEXT, derive_address, scheme_key_sizes, signature_slot, signing_payload,
    },
    ml_dsa::{KeyExport, MlDsa44, MlDsa87, SigningKey},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::fmt,
};

enum Inner {
    P44(Box<SigningKey<MlDsa44>>),
    P87(Box<SigningKey<MlDsa87>>),
}

/// An ML-DSA-44 or ML-DSA-87 key controlling a native account.
pub struct MlDsaAccountKeypair {
    seed: [u8; 32],
    signing_key: Inner,
    public_key: Vec<u8>,
}

/// Default parameter set of the tooling: ML-DSA-87. ML-DSA-44 is an explicit
/// option.
///
/// There is deliberately no level-less `from_seed`: the same seed derives a
/// different key and address at each level, so every caller names the level
/// ([`MlDsaAccountKeypair::from_seed_87`], [`MlDsaAccountKeypair::from_seed_44`]
/// or [`MlDsaAccountKeypair::from_seed_with_parameter_set`]) and a change of
/// default can never silently change the key derived from a stored seed.
pub const DEFAULT_PARAMETER_SET: u8 = PARAMETER_SET_MLDSA_87;

impl MlDsaAccountKeypair {
    /// Derive an ML-DSA-44 key pair from its 32-byte FIPS 204 seed (`xi`).
    /// ML-DSA-44 is supported as an explicit option; ML-DSA-87 is the default.
    pub fn from_seed_44(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
        let public_key = signing_key.as_ref().to_bytes().to_vec();
        debug_assert_eq!(public_key.len(), MLDSA_44_PUBLIC_KEY_SIZE);
        Self {
            seed: *seed,
            signing_key: Inner::P44(Box::new(signing_key)),
            public_key,
        }
    }

    /// Derive an ML-DSA-87 key pair from its 32-byte FIPS 204 seed (`xi`).
    /// Transactions signed with it need `enable_mldsa_87` and, being larger
    /// than 4096 bytes, `enable_tx_v1_8k`.
    pub fn from_seed_87(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&(*seed).into());
        let public_key = signing_key.as_ref().to_bytes().to_vec();
        debug_assert_eq!(public_key.len(), MLDSA_87_PUBLIC_KEY_SIZE);
        Self {
            seed: *seed,
            signing_key: Inner::P87(Box::new(signing_key)),
            public_key,
        }
    }

    /// Key pair of `parameter_set` (44 or 87) from its seed; `None` for any
    /// other parameter set (ML-DSA-65 is not supported for accounts).
    pub fn from_seed_with_parameter_set(parameter_set: u8, seed: &[u8; 32]) -> Option<Self> {
        match parameter_set {
            PARAMETER_SET_MLDSA_44 => Some(Self::from_seed_44(seed)),
            PARAMETER_SET_MLDSA_87 => Some(Self::from_seed_87(seed)),
            _ => None,
        }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Parameter set: 44 or 87.
    pub fn parameter_set(&self) -> u8 {
        match self.signing_key {
            Inner::P44(_) => PARAMETER_SET_MLDSA_44,
            Inner::P87(_) => PARAMETER_SET_MLDSA_87,
        }
    }

    /// Scheme tag of this key's signer slot and auth entry.
    pub fn scheme(&self) -> u8 {
        match self.signing_key {
            Inner::P44(_) => SCHEME_MLDSA_44,
            Inner::P87(_) => SCHEME_MLDSA_87,
        }
    }

    /// Encoded public key (1312 bytes for ML-DSA-44, 2592 for ML-DSA-87).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Native account address of this key and its off-curve bump
    /// (`None` with probability 2^-256: the key is unusable).
    pub fn address_and_bump(&self) -> Option<(Pubkey, u8)> {
        derive_address(self.parameter_set(), &self.public_key)
    }

    /// Native account address of this key (off the Ed25519 curve).
    ///
    /// # Panics
    /// If all 256 bump candidates are on the curve (probability 2^-256).
    pub fn address(&self) -> Pubkey {
        self.address_and_bump()
            .expect("no off-curve address for this ML-DSA key (probability 2^-256)")
            .0
    }

    /// Deterministic ML-DSA signature with the native-account context
    /// (`x1-mldsa-account-v1`, reserved for native-account transactions).
    ///
    /// Only signs a v1 signing payload: a serialized v1 message with exactly
    /// one auth instruction whose signatures are all zero (what
    /// [`signing_payload`] returns). Anything else is refused, so the key can
    /// never be used to produce a reserved-context signature over arbitrary
    /// bytes. Signing is deterministic: the same payload always gives the
    /// same signature (resend a transaction, never re-sign it).
    pub fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, BuildError> {
        match signing_payload(payload) {
            Ok(expected) if expected == payload => Ok(self.sign_payload_unchecked(payload)),
            Ok(_) => Err(BuildError::Sign(
                "not a signing payload: auth entry signatures are not zero".into(),
            )),
            Err(e) => Err(BuildError::Sign(format!("not a v1 signing payload: {e}"))),
        }
    }

    /// Signs any bytes with the reserved context. Crate-internal: negative
    /// tests use it to build malformed transactions.
    pub(crate) fn sign_payload_unchecked(&self, payload: &[u8]) -> Vec<u8> {
        const MSG: &str = "context is shorter than 256 bytes";
        match &self.signing_key {
            Inner::P44(key) => key
                .expanded_key()
                .sign_deterministic(payload, SIGNING_CONTEXT)
                .expect(MSG)
                .encode()
                .to_vec(),
            Inner::P87(key) => key
                .expanded_key()
                .sign_deterministic(payload, SIGNING_CONTEXT)
                .expect(MSG)
                .encode()
                .to_vec(),
        }
    }
}

impl fmt::Debug for MlDsaAccountKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaAccountKeypair")
            .field("parameter_set", &self.parameter_set())
            .field("address", &self.address())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum BuildError {
    Compile(String),
    Sign(String),
    /// The ML-DSA key is not a signer of the compiled message.
    NotASigner,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compile(e) => write!(f, "failed to compile v1 message: {e}"),
            Self::Sign(e) => write!(f, "failed to sign: {e}"),
            Self::NotASigner => write!(f, "ML-DSA key is not a signer of the message"),
        }
    }
}

impl std::error::Error for BuildError {}

/// ML-DSA-44 auth instruction with one entry whose signature is still zero
/// (use [`new_unsigned_auth_instruction_for_scheme`] for ML-DSA-87).
pub fn new_unsigned_auth_instruction(signer_index: u8, public_key: &[u8]) -> Instruction {
    new_unsigned_auth_instruction_for_scheme(signer_index, SCHEME_MLDSA_44, public_key)
}

/// Auth instruction with one entry of `scheme` (ML-DSA-44 or ML-DSA-87) whose
/// signature is still zero.
///
/// # Panics
/// If `scheme` is not a supported scheme tag.
pub fn new_unsigned_auth_instruction_for_scheme(
    signer_index: u8,
    scheme: u8,
    public_key: &[u8],
) -> Instruction {
    let (_, signature_size) = scheme_key_sizes(scheme).expect("supported scheme tag");
    let len = AUTH_HEADER_SIZE
        .saturating_add(2)
        .saturating_add(public_key.len())
        .saturating_add(signature_size);
    let mut data = Vec::with_capacity(len);
    data.extend_from_slice(&[1, AUTH_VERSION, signer_index, scheme]);
    data.extend_from_slice(public_key);
    data.resize(len, 0);
    Instruction::new_with_bytes(crate::id(), &data, Vec::<AccountMeta>::new())
}

/// Build and sign a v1 transaction whose fee payer is the native ML-DSA
/// account of `payer`. `ed25519_signers` (optional) sign after the ML-DSA
/// signature is in place.
pub fn build_v1_transaction(
    payer: &MlDsaAccountKeypair,
    instructions: &[Instruction],
    ed25519_signers: &[&dyn Signer],
    recent_blockhash: Hash,
    config: v1::TransactionConfig,
) -> Result<VersionedTransaction, BuildError> {
    build_v1_transaction_for_address(
        payer,
        payer.address(),
        instructions,
        ed25519_signers,
        recent_blockhash,
        config,
    )
}

/// [`build_v1_transaction`] with an explicit fee-payer address (tests use it
/// to build transactions for addresses the key does not derive).
pub(crate) fn build_v1_transaction_for_address(
    payer: &MlDsaAccountKeypair,
    payer_address: Pubkey,
    instructions: &[Instruction],
    ed25519_signers: &[&dyn Signer],
    recent_blockhash: Hash,
    config: v1::TransactionConfig,
) -> Result<VersionedTransaction, BuildError> {
    // The fee payer is always account key 0 / signature slot 0.
    let mut all = instructions.to_vec();
    all.push(new_unsigned_auth_instruction_for_scheme(
        0,
        payer.scheme(),
        payer.public_key(),
    ));
    let mut message =
        v1::Message::try_compile_with_config(&payer_address, &all, recent_blockhash, config)
            .map_err(|e| BuildError::Compile(e.to_string()))?;
    if message.account_keys.first() != Some(&payer_address) {
        return Err(BuildError::NotASigner);
    }
    let auth_index = message
        .instructions
        .iter()
        .position(|ix| {
            message.account_keys.get(usize::from(ix.program_id_index)) == Some(&crate::id())
        })
        .ok_or_else(|| BuildError::Compile("auth instruction missing".into()))?;

    let unsigned = VersionedMessage::V1(message.clone()).serialize();
    let payload = signing_payload(&unsigned).map_err(|e| BuildError::Sign(e.to_string()))?;
    let mldsa_signature = payer.sign(&payload)?;
    let start = AUTH_HEADER_SIZE
        .saturating_add(2)
        .saturating_add(payer.public_key().len());
    message.instructions[auth_index].data[start..start.saturating_add(mldsa_signature.len())]
        .copy_from_slice(&mldsa_signature);

    let message = VersionedMessage::V1(message);
    let message_bytes = message.serialize();
    let num_signers = usize::from(message.header().num_required_signatures);
    let keys = message.static_account_keys();
    let mut signatures = vec![Signature::default(); num_signers];
    signatures[0] = signature_slot(payer.scheme(), &mldsa_signature);
    for (slot, key) in signatures.iter_mut().zip(keys).skip(1) {
        let signer = ed25519_signers
            .iter()
            .find(|s| s.pubkey() == *key)
            .ok_or_else(|| BuildError::Sign(format!("missing Ed25519 signer {key}")))?;
        *slot = signer
            .try_sign_message(&message_bytes)
            .map_err(|e| BuildError::Sign(e.to_string()))?;
    }
    Ok(VersionedTransaction {
        signatures,
        message,
    })
}

/// Default v1 transaction config for simple native-account transactions.
///
/// v1 transactions carry their compute budget in the header instead of
/// compute-budget instructions; an absent compute-unit limit or loaded-data
/// limit is treated as zero. The auth instruction is a precompile and uses no
/// execution compute units; a system transfer uses 150.
pub const fn default_config() -> v1::TransactionConfig {
    v1::TransactionConfig::empty()
        .with_compute_unit_limit(1_000)
        .with_loaded_accounts_data_size_limit(64 * 1024)
}

/// System transfer from the native ML-DSA account of `from`.
pub fn transfer(
    from: &MlDsaAccountKeypair,
    to: &Pubkey,
    lamports: u64,
    recent_blockhash: Hash,
) -> Result<VersionedTransaction, BuildError> {
    // System program `Transfer` = enum index 2 (u32 le) || lamports (u64 le).
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    let instruction = Instruction::new_with_bytes(
        Pubkey::default(), // system program id is all zeros
        &data,
        vec![
            AccountMeta::new(from.address(), true),
            AccountMeta::new(*to, false),
        ],
    );
    build_v1_transaction(
        from,
        &[instruction],
        &[],
        recent_blockhash,
        default_config(),
    )
}

/// Test-only (`dev-context-only-utils`): `tx`, a native ML-DSA transaction
/// whose fee payer is `key`'s account, signed again over the same signing
/// payload with the hedged (randomized) FIPS 204 variant and randomness
/// `rnd`. The copy is valid, with a different signature, transaction id and
/// message hash (the ML-DSA signature is inside the v1 message), and the same
/// signing payload. Nodes accept hedged signatures (the FIPS 204 default); the
/// SDK itself only signs deterministically. Tests use this to check that a
/// re-signed copy is never executed twice.
///
/// # Panics
/// If `tx` is not a v1 transaction with an auth instruction for `key`.
#[cfg(feature = "dev-context-only-utils")]
pub fn resign_hedged(
    tx: &VersionedTransaction,
    key: &MlDsaAccountKeypair,
    rnd: [u8; 32],
) -> VersionedTransaction {
    let payload = signing_payload(&tx.message.serialize()).expect("native ML-DSA transaction");
    let ctx_len = [u8::try_from(SIGNING_CONTEXT.len()).expect("context is shorter than 256 bytes")];
    // FIPS 204 pure ML-DSA message prefix: 0 || len(ctx) || ctx || M.
    let mp: [&[u8]; 4] = [&[0], &ctx_len, SIGNING_CONTEXT, &payload];
    let signature = match &key.signing_key {
        Inner::P44(k) => k
            .expanded_key()
            .sign_internal(&mp, &rnd.into())
            .encode()
            .to_vec(),
        Inner::P87(k) => k
            .expanded_key()
            .sign_internal(&mp, &rnd.into())
            .encode()
            .to_vec(),
    };
    let mut tx = tx.clone();
    let VersionedMessage::V1(message) = &mut tx.message else {
        panic!("native ML-DSA transactions are v1");
    };
    let auth = message
        .instructions
        .iter_mut()
        .find(|ix| {
            message
                .account_keys
                .get(usize::from(ix.program_id_index))
                .is_some_and(|program_id| *program_id == crate::id())
        })
        .expect("auth instruction");
    let start = AUTH_HEADER_SIZE
        .saturating_add(2)
        .saturating_add(key.public_key().len());
    auth.data[start..start.saturating_add(signature.len())].copy_from_slice(&signature);
    tx.signatures[0] = signature_slot(key.scheme(), &signature);
    tx
}
