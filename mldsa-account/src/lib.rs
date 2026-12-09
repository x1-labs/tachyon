//! X1 native ML-DSA accounts (prototype, feature `enable_mldsa_accounts`).
//!
//! A native ML-DSA account is an ordinary 32-byte address whose authority is
//! an ML-DSA-44 or ML-DSA-87 ([FIPS 204]) public key instead of an Ed25519
//! key (ML-DSA-87 needs the `enable_mldsa_87` feature as well; ML-DSA-65 is
//! not supported for accounts):
//!
//! ```text
//! for bump in 255..=0:
//!     h = sha256(b"x1-mldsa-account-v2" || parameter_set || mldsa_public_key || [bump])
//!     if h is not a valid Ed25519 point: address = h; stop
//! ```
//!
//! with `parameter_set = 44` or `87` (see [`derive_address`]). The
//! parameter byte domain-separates the levels: the same seed gives
//! different keys and, even for equal key bytes, different addresses. The address is forced
//! **off** the Ed25519 curve, like a PDA, so no Ed25519 private key exists
//! for it: a quantum attacker who breaks Ed25519 still cannot sign for it
//! through the ordinary Ed25519 signature path. The address fits the existing accounts DB, can
//! receive lamports like any other system account, and, once the feature is
//! active, can be a transaction signer and fee payer with no Ed25519 key in
//! the transaction.
//!
//! # Wire format (v1 transactions only)
//!
//! The v1 (SIMD-0385) transaction layout is **unchanged**; ML-DSA signers are
//! expressed inside it, so every existing serializer, the ledger, replay and
//! RPC round-trip such transactions byte-for-byte.
//!
//! 1. **Signature slot.** Each signer still owns one 64-byte signature slot.
//!    For an ML-DSA signer the slot is a *scheme marker*:
//!
//!    ```text
//!    0   56  commitment  = sha256(sig) || sha256(0x01 || sig)[..24]
//!    56  1   scheme tag  (1 = ML-DSA-44, 3 = ML-DSA-87; 2 is reserved for
//!                         ML-DSA-65 and rejected; 0 = Ed25519 is implicit:
//!                         any slot without the magic is an Ed25519 signature)
//!    57  7   SLOT_MAGIC  = b"x1mldsa"
//!    ```
//!
//!    The magic sits at the end, in the high bytes of the Ed25519 scalar `S`:
//!    its last byte (0x61) makes `S >= L`, so a marker slot can never be a
//!    canonical (verifiable) Ed25519 signature. The 56-byte commitment keeps
//!    every 20-byte window of the slot high-entropy, which the status cache
//!    relies on (it indexes signatures by a 20-byte slice at a random
//!    offset); a constant prefix there would make all ML-DSA transaction ids
//!    collide in `getSignatureStatuses`.
//!
//!    The slot binds the transaction id (first signature) to the ML-DSA
//!    signature that authorizes it.
//!
//! 2. **Auth instruction.** Exactly one instruction to [`id()`]
//!    (`MLDSAAccountAuth111111111111111111111111111`, no accounts) carries the
//!    public keys and signatures:
//!
//!    ```text
//!    offset  size   field
//!    0       1      num_entries (must be 1 = MAX_AUTH_ENTRIES, see below)
//!    1       1      version = 1
//!    2       n entries, each (size set by its scheme tag):
//!                     0     1     signer_index (index of the signer's slot / key)
//!                     1     1     scheme       (1 = ML-DSA-44, 3 = ML-DSA-87)
//!                     2     pk    public key   (1312 / 2592 bytes)
//!                     2+pk  sig   signature    (2420 / 4627 bytes)
//!    ```
//!
//!    An ML-DSA-44 entry is 3734 bytes (auth data 3736), an ML-DSA-87 entry
//!    7221 bytes (auth data 7223): an ML-DSA-87 transaction is larger than
//!    4096 bytes and needs `enable_tx_v1_8k` (8192-byte v1 transactions).
//!
//!    `num_entries` is the first byte so the runtime can count the entries
//!    cheaply (`num_mldsa_account_signatures`, priced by the cost model and
//!    the fee model only while `enable_mldsa_accounts` is active).
//!
//!    **One ML-DSA signer per transaction.** The ML-DSA signatures are
//!    instruction data, so they are part of the message hash, which is the
//!    status-cache replay key. Each signer signs the message with *all* auth
//!    signatures zeroed, so with two ML-DSA signers one of them could re-sign
//!    (hedged signing gives a new valid signature), producing a new message
//!    hash while the other signer's signature stays valid, and replay the
//!    transaction. With one ML-DSA signer this cannot be done by anyone else:
//!    Ed25519 co-signers sign the full message, including the ML-DSA
//!    signature, and a third party cannot forge a second ML-DSA signature.
//!    The sole ML-DSA signer can still create several distinct valid
//!    transactions for one intent (against itself), so clients must not
//!    re-sign on retry: resend the same signed bytes, or sign
//!    deterministically. Multiple ML-DSA signers need a signature-independent
//!    dedup key first (future work).
//!
//! 3. **Signed bytes.** Each ML-DSA signature is a pure ML-DSA signature
//!    (FIPS 204 Alg. 2/3) with context string [`SIGNING_CONTEXT`] (the same
//!    for both levels) over the serialized v1 message
//!    (`VersionedMessage::serialize()`, version byte included) in which the
//!    signature bytes of **every** auth entry are replaced by zeros. The
//!    entry's scheme tag and public key stay in the signed bytes, so a
//!    signature is bound to its level; a signature of one level can never
//!    verify under a key of the other (different sizes, different address
//!    domain byte). Everything else (fee payer, header, blockhash, all
//!    other instructions, the entry's index / scheme / public key) is covered.
//!
//! Verification of a signer `i` whose slot carries the magic:
//! the feature must be active, the message must be v1 with exactly one auth
//! instruction, it must contain exactly one entry with `signer_index == i`,
//! the entry scheme must equal the slot tag (an ML-DSA-87 tag additionally
//! needs `enable_mldsa_87`), the slot's first 56 bytes must equal the
//! commitment to the entry's signature, `derive_address(level, public_key)`
//! (off-curve; level 44 for tag 1, 87 for tag 3) must equal account key `i`,
//! and the ML-DSA signature must verify at that level. Every entry must point at such a slot. All other
//! slots are verified as Ed25519 signatures as before.
//!
//! Naming: the address domain is `x1-mldsa-account-v2` (off-curve address
//! derivation) while the signing context stays
//! `x1-mldsa-account-v1` (the signed-bytes format did not change).
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

use {solana_pubkey::Pubkey, solana_signature::Signature, std::fmt};

#[cfg(feature = "builder")]
pub mod builder;

solana_pubkey::declare_id!("MLDSAAccountAuth111111111111111111111111111");

/// Domain separator for address derivation (v2: off-curve bump grind).
pub const ADDRESS_DOMAIN: &[u8] = b"x1-mldsa-account-v2";
/// FIPS 204 context string used for every native-account ML-DSA signature.
pub const SIGNING_CONTEXT: &[u8] = b"x1-mldsa-account-v1";
// The precompile and the syscall refuse this context.
const _: () = assert!(
    SIGNING_CONTEXT.len() == x1_mldsa_program::RESERVED_CONTEXTS[0].len()
        && const_eq(SIGNING_CONTEXT, x1_mldsa_program::RESERVED_CONTEXTS[0])
);
const fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i = i.saturating_add(1);
    }
    true
}
/// Parameter-set byte for ML-DSA-44 (same naming as the ML-DSA precompile).
pub const PARAMETER_SET_MLDSA_44: u8 = 44;
/// Parameter-set byte for ML-DSA-87 (same naming as the ML-DSA precompile).
pub const PARAMETER_SET_MLDSA_87: u8 = 87;

/// Scheme tag for an Ed25519 signer (implicit: a slot without [`SLOT_MAGIC`]).
pub const SCHEME_ED25519: u8 = 0;
/// Scheme tag for an ML-DSA-44 signer.
pub const SCHEME_MLDSA_44: u8 = 1;
/// Scheme tag reserved for ML-DSA-65 (not supported for accounts: rejected).
pub const SCHEME_MLDSA_65_RESERVED: u8 = 2;
/// Scheme tag for an ML-DSA-87 signer (needs `enable_mldsa_87`).
pub const SCHEME_MLDSA_87: u8 = 3;

/// Last 7 bytes of an ML-DSA signer's signature slot.
pub const SLOT_MAGIC: [u8; 7] = *b"x1mldsa";
/// Offset of the scheme tag in the signature slot.
pub const SLOT_SCHEME_OFFSET: usize = 56;
/// Offset of [`SLOT_MAGIC`] in the signature slot.
pub const SLOT_MAGIC_OFFSET: usize = 57;

/// Auth instruction layout version.
pub const AUTH_VERSION: u8 = 1;
/// Size of the auth instruction header (`num_entries`, `version`).
pub const AUTH_HEADER_SIZE: usize = 2;
pub const MLDSA_44_PUBLIC_KEY_SIZE: usize = 1312;
pub const MLDSA_44_SIGNATURE_SIZE: usize = 2420;
pub const MLDSA_87_PUBLIC_KEY_SIZE: usize = 2592;
pub const MLDSA_87_SIGNATURE_SIZE: usize = 4627;
/// Size of one ML-DSA-44 auth entry.
pub const AUTH_ENTRY_SIZE: usize = 2 + MLDSA_44_PUBLIC_KEY_SIZE + MLDSA_44_SIGNATURE_SIZE;
/// Offset of the signature inside an ML-DSA-44 auth entry.
pub const AUTH_ENTRY_SIGNATURE_OFFSET: usize = 2 + MLDSA_44_PUBLIC_KEY_SIZE;
/// Size of one ML-DSA-87 auth entry.
pub const AUTH_ENTRY_SIZE_87: usize = 2 + MLDSA_87_PUBLIC_KEY_SIZE + MLDSA_87_SIGNATURE_SIZE;
/// Offset of the signature inside an ML-DSA-87 auth entry.
pub const AUTH_ENTRY_SIGNATURE_OFFSET_87: usize = 2 + MLDSA_87_PUBLIC_KEY_SIZE;

/// Parameter set (44 or 87) of a supported scheme tag.
pub const fn scheme_parameter_set(scheme: u8) -> Option<u8> {
    match scheme {
        SCHEME_MLDSA_44 => Some(PARAMETER_SET_MLDSA_44),
        SCHEME_MLDSA_87 => Some(PARAMETER_SET_MLDSA_87),
        _ => None,
    }
}

/// Scheme tag of a supported parameter set (44 or 87).
pub const fn parameter_set_scheme(parameter_set: u8) -> Option<u8> {
    match parameter_set {
        PARAMETER_SET_MLDSA_44 => Some(SCHEME_MLDSA_44),
        PARAMETER_SET_MLDSA_87 => Some(SCHEME_MLDSA_87),
        _ => None,
    }
}

/// `(public key size, signature size)` of a supported scheme tag.
pub const fn scheme_key_sizes(scheme: u8) -> Option<(usize, usize)> {
    match scheme {
        SCHEME_MLDSA_44 => Some((MLDSA_44_PUBLIC_KEY_SIZE, MLDSA_44_SIGNATURE_SIZE)),
        SCHEME_MLDSA_87 => Some((MLDSA_87_PUBLIC_KEY_SIZE, MLDSA_87_SIGNATURE_SIZE)),
        _ => None,
    }
}

/// Size of one auth entry of a supported scheme tag.
pub const fn auth_entry_size(scheme: u8) -> Option<usize> {
    match scheme_key_sizes(scheme) {
        Some((public_key, signature)) => {
            Some(2usize.saturating_add(public_key).saturating_add(signature))
        }
        None => None,
    }
}
/// Number of auth entries allowed per transaction: exactly one ML-DSA signer
/// (see the module docs: with two, a co-signer could re-sign and replay).
pub const MAX_AUTH_ENTRIES: u8 = 1;

/// Compute units charged per ML-DSA-44 signer signature (cost model and, with
/// the feature active, the X1 fee model). Equal to the cost model's
/// `MLDSA_VERIFY_COST` (480 us x 30 CU/us) and the precompile's per-signature
/// price, `x1_mldsa_program::MLDSA_VERIFY_COMPUTE_UNITS`.
pub const MLDSA_SIGNER_VERIFY_COMPUTE_UNITS: u64 = x1_mldsa_program::MLDSA_VERIFY_COMPUTE_UNITS;
/// Compute units charged per ML-DSA-87 signer signature once
/// `enable_mldsa_87` is active (`x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS`).
pub const MLDSA_87_SIGNER_VERIFY_COMPUTE_UNITS: u64 =
    x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS;

/// Feature gates that change which native ML-DSA signers verify.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountFeatures {
    /// `enable_mldsa_accounts`: native ML-DSA signers at all.
    pub enable_mldsa_accounts: bool,
    /// `enable_mldsa_87`: ML-DSA-87 signers (scheme tag 3).
    pub enable_mldsa_87: bool,
}

impl AccountFeatures {
    pub const fn new(enable_mldsa_accounts: bool, enable_mldsa_87: bool) -> Self {
        Self {
            enable_mldsa_accounts,
            enable_mldsa_87,
        }
    }

    /// Both gates active.
    pub const fn all() -> Self {
        Self::new(true, true)
    }

    /// Reject the signature slots up front if a gate they need is inactive:
    /// any ML-DSA marker slot needs `enable_mldsa_accounts`, an ML-DSA-87 slot
    /// (tag 3) also `enable_mldsa_87`. Cheap (no parsing); used by the bank,
    /// RPC and [`check_transaction_signatures`] so that a gated-off
    /// transaction fails the same way everywhere.
    pub fn check_slots(&self, signatures: &[Signature]) -> Result<(), SignerVerifyError> {
        let mut has_mldsa = false;
        let mut has_mldsa_87 = false;
        for scheme in signatures.iter().filter_map(slot_scheme) {
            has_mldsa = true;
            has_mldsa_87 |= scheme == SCHEME_MLDSA_87;
        }
        if has_mldsa && !self.enable_mldsa_accounts {
            return Err(SignerVerifyError::MlDsaAccountsDisabled);
        }
        if has_mldsa_87 && !self.enable_mldsa_87 {
            return Err(SignerVerifyError::MlDsa87Disabled);
        }
        Ok(())
    }
}

/// Derive the native account address of an ML-DSA public key and its bump.
///
/// ```text
/// for bump in (0..=255).rev():
///     h = sha256(ADDRESS_DOMAIN || parameter_set || public_key || [bump])
///     if !is_on_curve(h): return (h, bump)
/// ```
///
/// The address is the first candidate that is **not** a valid compressed
/// Ed25519 point (same check as `Pubkey::is_on_curve`), so it has no Ed25519
/// private key and can only be authorized by the ML-DSA key. About half the
/// candidates are on the curve, so this costs ~2 SHA-256 on average. Returns
/// `None` only if all 256 candidates are on the curve (probability 2^-256);
/// such a key is unusable. The bump is not carried on the wire: verifiers
/// recompute it from the public key.
pub fn derive_address(parameter_set: u8, public_key: &[u8]) -> Option<(Pubkey, u8)> {
    (0..=u8::MAX).rev().find_map(|bump| {
        let hash =
            solana_sha256_hasher::hashv(&[ADDRESS_DOMAIN, &[parameter_set], public_key, &[bump]]);
        let address = Pubkey::new_from_array(hash.to_bytes());
        (!address.is_on_curve()).then_some((address, bump))
    })
}

/// The native account address of an ML-DSA public key ([`derive_address`]
/// without the bump).
pub fn derive_address_only(parameter_set: u8, public_key: &[u8]) -> Option<Pubkey> {
    derive_address(parameter_set, public_key).map(|(address, _)| address)
}

/// Build the 64-byte signature slot for an ML-DSA signer.
pub fn signature_slot(scheme: u8, mldsa_signature: &[u8]) -> Signature {
    let mut slot = [0u8; 64];
    slot[..32].copy_from_slice(&solana_sha256_hasher::hash(mldsa_signature).to_bytes());
    slot[32..SLOT_SCHEME_OFFSET]
        .copy_from_slice(&solana_sha256_hasher::hashv(&[&[1u8], mldsa_signature]).to_bytes()[..24]);
    slot[SLOT_SCHEME_OFFSET] = scheme;
    slot[SLOT_MAGIC_OFFSET..].copy_from_slice(&SLOT_MAGIC);
    Signature::from(slot)
}

/// The scheme tag of a signature slot: `Some(tag)` for a native ML-DSA marker
/// slot, `None` for an ordinary (Ed25519) signature.
#[inline]
pub fn slot_scheme(signature: &Signature) -> Option<u8> {
    let bytes = signature.as_ref();
    (bytes[SLOT_MAGIC_OFFSET..] == SLOT_MAGIC).then(|| bytes[SLOT_SCHEME_OFFSET])
}

/// True if any signature slot is a native ML-DSA marker.
#[inline]
pub fn has_mldsa_slots(signatures: &[Signature]) -> bool {
    signatures.iter().any(|s| slot_scheme(s).is_some())
}

/// Why a transaction's signer signatures were rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerVerifyError {
    /// The transaction has an ML-DSA signer but `enable_mldsa_accounts` is
    /// not active.
    MlDsaAccountsDisabled,
    /// The transaction has an ML-DSA-87 signer but `enable_mldsa_87` is not
    /// active.
    MlDsa87Disabled,
    /// More signatures than account keys.
    MissingSignerKey,
    /// Ed25519 signature `i` did not verify.
    Ed25519Failure(u8),
    /// ML-DSA signers are only supported in v1 messages (or the message did
    /// not parse).
    NotV1Message,
    /// No auth instruction, or more than one.
    AuthInstructionCount,
    /// The auth instruction data is malformed.
    MalformedAuthData,
    /// Signer `i` has a marker slot but no (or a duplicate) auth entry, or an
    /// entry points at a non-marker slot.
    AuthEntryMismatch(u8),
    /// Unsupported scheme tag, or entry scheme differs from the slot tag.
    UnsupportedScheme(u8),
    /// sha256(signature) does not match the slot.
    SlotHashMismatch(u8),
    /// derive_address(public_key) does not match account key `i`.
    AddressMismatch(u8),
    /// ML-DSA signature for signer `i` did not verify.
    MlDsaFailure(u8),
}

impl fmt::Display for SignerVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlDsaAccountsDisabled => write!(
                f,
                "transaction has a native ML-DSA signer but feature enable_mldsa_accounts \
                 (J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh) is not active"
            ),
            Self::MlDsa87Disabled => write!(
                f,
                "transaction has a native ML-DSA-87 signer but feature enable_mldsa_87 \
                 (GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB) is not active"
            ),
            Self::MissingSignerKey => write!(f, "more signatures than account keys"),
            Self::Ed25519Failure(i) => write!(f, "Ed25519 signature {i} failed to verify"),
            Self::NotV1Message => write!(f, "native ML-DSA signers require a v1 message"),
            Self::AuthInstructionCount => {
                write!(f, "expected exactly one ML-DSA account auth instruction")
            }
            Self::MalformedAuthData => write!(f, "malformed ML-DSA account auth instruction"),
            Self::AuthEntryMismatch(i) => {
                write!(f, "ML-DSA auth entries do not match signature slot {i}")
            }
            Self::UnsupportedScheme(i) => write!(f, "unsupported signature scheme for signer {i}"),
            Self::SlotHashMismatch(i) => {
                write!(
                    f,
                    "signature slot {i} does not commit to the ML-DSA signature"
                )
            }
            Self::AddressMismatch(i) => {
                write!(f, "ML-DSA public key does not derive signer address {i}")
            }
            Self::MlDsaFailure(i) => write!(f, "ML-DSA signature {i} failed to verify"),
        }
    }
}

impl std::error::Error for SignerVerifyError {}

/// One instruction of a serialized v1 message.
#[derive(Clone, Copy, Debug)]
pub struct V1Instruction<'a> {
    pub program_id: Pubkey,
    /// Number of account indexes the instruction references.
    pub num_accounts: u8,
    pub data: &'a [u8],
    /// Offset of `data` within the serialized message.
    pub data_offset: usize,
}

/// Minimal bounds-checked scanner over a serialized v1 message
/// (`VersionedMessage::serialize()`, i.e. starting with the version byte).
/// Returns `None` if `message` is not a well-formed v1 message.
pub fn scan_v1_instructions(message: &[u8]) -> Option<Vec<V1Instruction<'_>>> {
    // version(1) header(3) config_mask(4) lifetime(32) num_ix(1) num_addr(1)
    const PREFIX: usize = 1 + 3 + 4 + 32 + 1 + 1;
    if message.len() < PREFIX || message[0] != 0x81 {
        return None;
    }
    let mask = u32::from_le_bytes(message[4..8].try_into().ok()?);
    let num_instructions = usize::from(message[40]);
    let num_addresses = usize::from(message[41]);
    let addresses_offset = PREFIX;
    let config_offset = addresses_offset.checked_add(num_addresses.checked_mul(32)?)?;
    let config_len = (mask.count_ones() as usize).checked_mul(4)?;
    let headers_offset = config_offset.checked_add(config_len)?;
    let mut payload_offset = headers_offset.checked_add(num_instructions.checked_mul(4)?)?;
    if payload_offset > message.len() {
        return None;
    }
    let mut instructions = Vec::with_capacity(num_instructions);
    let headers = message.get(headers_offset..)?.chunks_exact(4);
    for header in headers.take(num_instructions) {
        let &[program_id_index, num_accounts_u8, len_lo, len_hi] = header else {
            return None;
        };
        let program_id_index = usize::from(program_id_index);
        let num_accounts = usize::from(num_accounts_u8);
        let data_len = usize::from(u16::from_le_bytes([len_lo, len_hi]));
        if program_id_index >= num_addresses {
            return None;
        }
        let key_offset = addresses_offset.checked_add(program_id_index.checked_mul(32)?)?;
        let program_id = Pubkey::new_from_array(
            message
                .get(key_offset..key_offset.checked_add(32)?)?
                .try_into()
                .ok()?,
        );
        let data_offset = payload_offset.checked_add(num_accounts)?;
        let accounts = message.get(payload_offset..data_offset)?;
        if accounts.iter().any(|&a| usize::from(a) >= num_addresses) {
            return None;
        }
        let end = data_offset.checked_add(data_len)?;
        let data = message.get(data_offset..end)?;
        instructions.push(V1Instruction {
            program_id,
            num_accounts: num_accounts_u8,
            data,
            data_offset,
        });
        payload_offset = end;
    }
    (payload_offset == message.len()).then_some(instructions)
}

/// A parsed auth entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthEntry<'a> {
    pub signer_index: u8,
    pub scheme: u8,
    pub public_key: &'a [u8],
    pub signature: &'a [u8],
}

/// Parse auth instruction data (structure only; no cryptography, no feature
/// gates). Each entry's size follows from its scheme tag (ML-DSA-44 or
/// ML-DSA-87); any other tag is [`SignerVerifyError::UnsupportedScheme`].
pub fn parse_auth_data(data: &[u8]) -> Result<Vec<AuthEntry<'_>>, SignerVerifyError> {
    let (&num_entries, rest) = data
        .split_first()
        .ok_or(SignerVerifyError::MalformedAuthData)?;
    let (&version, mut entries) = rest
        .split_first()
        .ok_or(SignerVerifyError::MalformedAuthData)?;
    if version != AUTH_VERSION || num_entries == 0 || num_entries > MAX_AUTH_ENTRIES {
        return Err(SignerVerifyError::MalformedAuthData);
    }
    let mut parsed = Vec::with_capacity(usize::from(num_entries));
    for _ in 0..num_entries {
        let &[signer_index, scheme, ..] = entries else {
            return Err(SignerVerifyError::MalformedAuthData);
        };
        let (public_key_size, signature_size) =
            scheme_key_sizes(scheme).ok_or(SignerVerifyError::UnsupportedScheme(signer_index))?;
        let (entry, rest) = entries
            .split_at_checked(
                2usize
                    .saturating_add(public_key_size)
                    .saturating_add(signature_size),
            )
            .ok_or(SignerVerifyError::MalformedAuthData)?;
        let (public_key, signature) = entry[2..].split_at(public_key_size);
        parsed.push(AuthEntry {
            signer_index,
            scheme,
            public_key,
            signature,
        });
        entries = rest;
    }
    if !entries.is_empty() {
        return Err(SignerVerifyError::MalformedAuthData);
    }
    Ok(parsed)
}

/// Locate the single auth instruction in a serialized v1 message. The auth
/// instruction must reference no accounts.
fn find_auth_instruction(message: &[u8]) -> Result<V1Instruction<'_>, SignerVerifyError> {
    let instructions = scan_v1_instructions(message).ok_or(SignerVerifyError::NotV1Message)?;
    let mut auth = instructions
        .into_iter()
        .filter(|ix| check_id(&ix.program_id));
    let first = auth.next().ok_or(SignerVerifyError::AuthInstructionCount)?;
    if auth.next().is_some() {
        return Err(SignerVerifyError::AuthInstructionCount);
    }
    if first.num_accounts != 0 {
        return Err(SignerVerifyError::MalformedAuthData);
    }
    Ok(first)
}

/// The bytes an ML-DSA signer signs: the serialized v1 message with every
/// auth entry's signature zeroed.
pub fn signing_payload(message: &[u8]) -> Result<Vec<u8>, SignerVerifyError> {
    let auth = find_auth_instruction(message)?;
    let entries = parse_auth_data(auth.data)?;
    Ok(signing_payload_parsed(message, &auth, &entries))
}

/// [`signing_payload`] for an already located and parsed auth instruction.
fn signing_payload_parsed(
    message: &[u8],
    auth: &V1Instruction<'_>,
    entries: &[AuthEntry<'_>],
) -> Vec<u8> {
    // `auth.data` was parsed by `parse_auth_data` into `entries`, laid out
    // back to back after the header, so every range below lies inside the
    // message.
    let mut payload = message.to_vec();
    let mut offset = auth.data_offset.saturating_add(AUTH_HEADER_SIZE);
    for entry in entries {
        let signature_start = offset
            .saturating_add(2)
            .saturating_add(entry.public_key.len());
        let end = signature_start.saturating_add(entry.signature.len());
        payload[signature_start..end].fill(0);
        offset = end;
    }
    payload
}

/// Verify one ML-DSA signature of the scheme tag's level with the
/// native-account context (`false` for an unsupported tag).
#[cfg(feature = "verify")]
pub fn verify_mldsa(scheme: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let level = match scheme {
        SCHEME_MLDSA_44 => x1_mldsa_verify::Level::MlDsa44,
        SCHEME_MLDSA_87 => x1_mldsa_verify::Level::MlDsa87,
        _ => return false,
    };
    x1_mldsa_verify::verify(level, public_key, message, SIGNING_CONTEXT, signature).is_ok()
}

/// Verify one ML-DSA-87 signature with the native-account context.
#[cfg(feature = "verify")]
pub fn verify_mldsa_87(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_mldsa(SCHEME_MLDSA_87, public_key, message, signature)
}

/// Verify one ML-DSA-44 signature with the native-account context.
///
/// Goes through `x1-mldsa-verify`, the validator's single ML-DSA verify entry
/// point (AWS-LC on x86_64, otherwise RustCrypto; see that crate); wrong
/// lengths are a reject. Needs the `verify` feature (default).
#[cfg(feature = "verify")]
pub fn verify_mldsa_44(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    x1_mldsa_verify::verify(
        x1_mldsa_verify::Level::MlDsa44,
        public_key,
        message,
        SIGNING_CONTEXT,
        signature,
    )
    .is_ok()
}

/// Verify every signer signature of a transaction.
///
/// `message` is the serialized message (`VersionedMessage::serialize()`),
/// `signatures` the transaction's signature slots and `account_keys` its
/// static account keys (signers first). Transactions without ML-DSA marker
/// slots take the unchanged Ed25519 path. `features` are the native-account
/// gates of the bank the transaction is verified for.
#[cfg(feature = "verify")]
pub fn check_transaction_signatures(
    message: &[u8],
    signatures: &[Signature],
    account_keys: &[Pubkey],
    features: AccountFeatures,
) -> Result<(), SignerVerifyError> {
    if signatures.len() > account_keys.len() {
        return Err(SignerVerifyError::MissingSignerKey);
    }
    if !has_mldsa_slots(signatures) {
        return signatures
            .iter()
            .zip(account_keys)
            .enumerate()
            .try_for_each(|(i, (signature, key))| {
                if signature.verify(key.as_ref(), message) {
                    Ok(())
                } else {
                    Err(SignerVerifyError::Ed25519Failure(i as u8))
                }
            });
    }
    features.check_slots(signatures)?;

    let auth = find_auth_instruction(message)?;
    let entries = parse_auth_data(auth.data)?;

    // Pass 1 (cheap, no signature verification): match entries to marker
    // slots one-to-one, check every slot commitment and address binding.
    let mut entry_for_slot: Vec<Option<usize>> = vec![None; signatures.len()];
    for (entry_index, entry) in entries.iter().enumerate() {
        let i = usize::from(entry.signer_index);
        let slot = signatures
            .get(i)
            .ok_or(SignerVerifyError::AuthEntryMismatch(entry.signer_index))?;
        match slot_scheme(slot) {
            Some(tag) if tag == entry.scheme => {}
            Some(_) => return Err(SignerVerifyError::UnsupportedScheme(entry.signer_index)),
            None => return Err(SignerVerifyError::AuthEntryMismatch(entry.signer_index)),
        }
        if entry_for_slot[i].replace(entry_index).is_some() {
            return Err(SignerVerifyError::AuthEntryMismatch(entry.signer_index));
        }
    }
    for (i, ((signature, key), entry_index)) in signatures
        .iter()
        .zip(account_keys)
        .zip(&entry_for_slot)
        .enumerate()
    {
        let index = i as u8;
        match (slot_scheme(signature), entry_index) {
            (None, None) => {}
            (Some(_), Some(entry_index)) => {
                let entry = &entries[*entry_index];
                if *signature != signature_slot(entry.scheme, entry.signature) {
                    return Err(SignerVerifyError::SlotHashMismatch(index));
                }
                // Entry and slot tags are equal and supported (pass 1 /
                // `parse_auth_data`), so the level is known.
                let parameter_set = scheme_parameter_set(entry.scheme)
                    .ok_or(SignerVerifyError::UnsupportedScheme(index))?;
                if derive_address_only(parameter_set, entry.public_key) != Some(*key) {
                    return Err(SignerVerifyError::AddressMismatch(index));
                }
            }
            _ => return Err(SignerVerifyError::AuthEntryMismatch(index)),
        }
    }

    // Pass 2: Ed25519 slots (cheaper than ML-DSA).
    for (i, ((signature, key), entry_index)) in signatures
        .iter()
        .zip(account_keys)
        .zip(&entry_for_slot)
        .enumerate()
    {
        if entry_index.is_none() && !signature.verify(key.as_ref(), message) {
            return Err(SignerVerifyError::Ed25519Failure(i as u8));
        }
    }

    // Pass 3: ML-DSA signatures, over the payload built from the auth
    // instruction already located above (no second parse).
    let payload = signing_payload_parsed(message, &auth, &entries);
    for (i, entry_index) in entry_for_slot.iter().enumerate() {
        if let Some(entry_index) = entry_index {
            let entry = &entries[*entry_index];
            if !verify_mldsa(entry.scheme, entry.public_key, &payload, entry.signature) {
                return Err(SignerVerifyError::MlDsaFailure(i as u8));
            }
        }
    }
    Ok(())
}

/// Boolean form of [`check_transaction_signatures`].
#[cfg(feature = "verify")]
pub fn verify_transaction_signatures(
    message: &[u8],
    signatures: &[Signature],
    account_keys: &[Pubkey],
    features: AccountFeatures,
) -> bool {
    check_transaction_signatures(message, signatures, account_keys, features).is_ok()
}

/// Number of ML-DSA signer signatures an auth instruction is priced for by
/// the cost and fee models: its declared `num_entries` (first data byte),
/// capped at [`MAX_AUTH_ENTRIES`]. A transaction that executes always has
/// exactly one auth instruction with exactly one entry (the verifier rejects
/// anything else), so the cap only matters for transactions that are rejected
/// anyway; it keeps a raw byte such as 255 from inflating their cost or fee
/// estimate. Consumers must also cap the **total** over all instructions of a
/// transaction, see [`add_auth_signatures`].
pub fn num_signatures_in_auth_data(data: &[u8]) -> u64 {
    u64::from(data.first().copied().unwrap_or(0).min(MAX_AUTH_ENTRIES))
}

/// Add the signatures of one more auth instruction to a per-transaction
/// running total, keeping the total at most [`MAX_AUTH_ENTRIES`] (one ML-DSA
/// signer per transaction). Used by the fee model and the cost model so both
/// price the same count.
pub fn add_auth_signatures(total: u64, data: &[u8]) -> u64 {
    total
        .saturating_add(num_signatures_in_auth_data(data))
        .min(u64::from(MAX_AUTH_ENTRIES))
}

/// Number of ML-DSA-87 signer signatures among those
/// [`num_signatures_in_auth_data`] counts: the first entry's scheme tag (at
/// most [`MAX_AUTH_ENTRIES`] = 1 entry is counted) is
/// [`SCHEME_MLDSA_87`].
pub fn num_mldsa_87_signatures_in_auth_data(data: &[u8]) -> u64 {
    // data = num_entries | version | signer_index | scheme | ...
    if num_signatures_in_auth_data(data) > 0 && data.get(3) == Some(&SCHEME_MLDSA_87) {
        1
    } else {
        0
    }
}

/// Per-transaction running count of native ML-DSA signer signatures priced
/// by the fee and cost models ([`add_auth_signatures`] semantics: at most
/// [`MAX_AUTH_ENTRIES`] in total), and how many of them are ML-DSA-87.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthSignatureCount {
    /// All counted signer signatures (ML-DSA-44 and ML-DSA-87).
    pub total: u64,
    /// The ML-DSA-87 ones among them.
    pub mldsa_87: u64,
}

impl AuthSignatureCount {
    /// Add one auth instruction's data.
    pub fn add_auth_data(self, data: &[u8]) -> Self {
        let total = add_auth_signatures(self.total, data);
        let added = total.saturating_sub(self.total);
        let mldsa_87 = if added > 0 {
            self.mldsa_87
                .saturating_add(num_mldsa_87_signatures_in_auth_data(data).min(added))
        } else {
            self.mldsa_87
        };
        Self { total, mldsa_87 }
    }

    /// Compute units of the counted signatures: [`MLDSA_SIGNER_VERIFY_COMPUTE_UNITS`]
    /// each, plus `x1_mldsa_program::MLDSA_87_EXTRA_COMPUTE_UNITS` per
    /// ML-DSA-87 signature while `enable_mldsa_87` is active (before that an
    /// ML-DSA-87 signer cannot verify and is priced like any other entry).
    pub fn compute_units(&self, enable_mldsa_87: bool) -> u64 {
        let extra = if enable_mldsa_87 {
            self.mldsa_87
                .saturating_mul(x1_mldsa_program::MLDSA_87_EXTRA_COMPUTE_UNITS)
        } else {
            0
        };
        self.total
            .saturating_mul(MLDSA_SIGNER_VERIFY_COMPUTE_UNITS)
            .saturating_add(extra)
    }
}

#[cfg(test)]
mod tests;
