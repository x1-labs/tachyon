//! Client-side helpers: ML-DSA-44 account keys and v1 transaction building.
//!
//! ```ignore
//! let key = MlDsaAccountKeypair::from_seed(&seed);
//! let tx = builder::transfer(&key, &destination, lamports, recent_blockhash)?;
//! // send `tx` with RpcClient::send_transaction (v1 / wincode path)
//! ```

use {
    crate::{
        AUTH_ENTRY_SIGNATURE_OFFSET, AUTH_HEADER_SIZE, AUTH_VERSION, MLDSA_44_PUBLIC_KEY_SIZE,
        MLDSA_44_SIGNATURE_SIZE, PARAMETER_SET_MLDSA_44, SCHEME_MLDSA_44, SIGNING_CONTEXT,
        derive_address, signature_slot, signing_payload,
    },
    ml_dsa::{KeyExport, MlDsa44, SigningKey},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_message::{VersionedMessage, v1},
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::fmt,
};

/// An ML-DSA-44 key controlling a native account.
pub struct MlDsaAccountKeypair {
    seed: [u8; 32],
    signing_key: SigningKey<MlDsa44>,
    public_key: Vec<u8>,
}

impl MlDsaAccountKeypair {
    /// Derive the key pair from its 32-byte FIPS 204 seed (`xi`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
        let public_key = signing_key.as_ref().to_bytes().to_vec();
        debug_assert_eq!(public_key.len(), MLDSA_44_PUBLIC_KEY_SIZE);
        Self {
            seed: *seed,
            signing_key,
            public_key,
        }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Encoded ML-DSA-44 public key (1312 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Native account address of this key and its off-curve bump
    /// (`None` with probability 2^-256: the key is unusable).
    pub fn address_and_bump(&self) -> Option<(Pubkey, u8)> {
        derive_address(PARAMETER_SET_MLDSA_44, &self.public_key)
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

    /// Deterministic ML-DSA-44 signature with the native-account context.
    pub fn sign(&self, payload: &[u8]) -> Vec<u8> {
        self.signing_key
            .expanded_key()
            .sign_deterministic(payload, SIGNING_CONTEXT)
            .expect("context is shorter than 256 bytes")
            .encode()
            .to_vec()
    }
}

impl fmt::Debug for MlDsaAccountKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaAccountKeypair")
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

/// Auth instruction with one entry whose signature is still zero.
pub fn new_unsigned_auth_instruction(signer_index: u8, public_key: &[u8]) -> Instruction {
    let mut data = Vec::with_capacity(AUTH_HEADER_SIZE + crate::AUTH_ENTRY_SIZE);
    data.extend_from_slice(&[1, AUTH_VERSION, signer_index, SCHEME_MLDSA_44]);
    data.extend_from_slice(public_key);
    data.resize(AUTH_HEADER_SIZE + crate::AUTH_ENTRY_SIZE, 0);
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
    all.push(new_unsigned_auth_instruction(0, payer.public_key()));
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
    let mldsa_signature = payer.sign(&payload);
    debug_assert_eq!(mldsa_signature.len(), MLDSA_44_SIGNATURE_SIZE);
    let start = AUTH_HEADER_SIZE + AUTH_ENTRY_SIGNATURE_OFFSET;
    message.instructions[auth_index].data[start..start + MLDSA_44_SIGNATURE_SIZE]
        .copy_from_slice(&mldsa_signature);

    let message = VersionedMessage::V1(message);
    let message_bytes = message.serialize();
    let num_signers = usize::from(message.header().num_required_signatures);
    let keys = message.static_account_keys();
    let mut signatures = vec![Signature::default(); num_signers];
    signatures[0] = signature_slot(SCHEME_MLDSA_44, &mldsa_signature);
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
