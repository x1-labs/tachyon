//! Instruction layout and builders for the X1 ML-DSA signature verification
//! precompile.
//!
//! ML-DSA is the module-lattice digital signature algorithm standardized in
//! [FIPS 204] (formerly CRYSTALS-Dilithium). The precompile mirrors the
//! ed25519 / secp256r1 precompiles: a transaction carries one instruction to
//! [`id()`] whose data describes one or more `(signature, public key, message,
//! context)` tuples. Every tuple must verify, otherwise the whole transaction
//! fails before any program executes. On-chain programs (e.g. a post-quantum
//! wallet program) then read the instructions sysvar to check that such an
//! instruction is present and refers to the expected key and message.
//!
//! The precompile is only active once the `enable_mldsa_precompile` feature
//! (see `agave-feature-set`) is activated. Until then the program id is not a
//! precompile and an instruction to it fails like an instruction to any other
//! non-existent program.
//!
//! # Algorithm
//!
//! * **Pure ML-DSA** (FIPS 204 Algorithm 3, `ML-DSA.Verify`), *not* the
//!   pre-hash variant HashML-DSA. The signed message is
//!   `M' = 0x00 || len(ctx) || ctx || M`, exactly as produced by
//!   `ML-DSA.Sign(sk, M, ctx)`.
//! * **Context string**: optional, `0..=255` bytes ([`MAX_CONTEXT_LEN`]). An
//!   empty context (`context_size == 0`) is the default and matches signers
//!   that do not support contexts.
//! * **Parameter sets**: ML-DSA-44, ML-DSA-65 and ML-DSA-87, selected per
//!   signature by [`MlDsaSignatureOffsets::parameter_set`].
//!
//! # Instruction data layout
//!
//! ```text
//! offset  size        field
//! 0       1           num_signatures (1..=MAX_SIGNATURES_PER_INSTRUCTION)
//! 1       1           padding, must be 0
//! 2       22 * n      MlDsaSignatureOffsets[num_signatures], little-endian
//! ...                 free-form data referenced by the offsets
//! ```
//!
//! [`MlDsaSignatureOffsets`] (22 bytes, all multi-byte fields little-endian):
//!
//! ```text
//! offset  size  field
//! 0       1     parameter_set            44, 65 or 87 (see MlDsaParameterSet)
//! 1       1     reserved                 must be 0
//! 2       2     signature_offset
//! 4       2     signature_instruction_index
//! 6       2     public_key_offset
//! 8       2     public_key_instruction_index
//! 10      2     message_data_offset
//! 12      2     message_data_size
//! 14      2     message_instruction_index
//! 16      2     context_offset
//! 18      2     context_size             0..=255
//! 20      2     context_instruction_index
//! ```
//!
//! Each `*_instruction_index` selects the instruction (in the same
//! transaction) whose data holds the referenced bytes. The special value
//! [`CURRENT_INSTRUCTION_INDEX`] (`u16::MAX`) refers to the ML-DSA instruction
//! itself, as in the ed25519 precompile. Signature and public-key lengths are
//! implied by the parameter set; message and context lengths are explicit.
//! Offsets can only reference *instruction data* of the same transaction —
//! never account data or data in other transactions.
//!
//! # Transaction size
//!
//! ML-DSA keys and signatures are large compared with the transaction size
//! limits:
//!
//! | parameter set | public key | signature | pk + sig |
//! |---------------|-----------:|----------:|---------:|
//! | ML-DSA-44     |       1312 |      2420 |     3732 |
//! | ML-DSA-65     |       1952 |      3309 |     5261 |
//! | ML-DSA-87     |       2592 |      4627 |     7219 |
//!
//! * Legacy and v0 transactions are limited to 1232 bytes
//!   (`PACKET_DATA_SIZE`). **No** ML-DSA signature fits — not even a bare
//!   ML-DSA-44 signature.
//! * Transaction v1 (SIMD-0385, `enable_tx_v1` feature) raises the limit to
//!   4096 bytes. A **single ML-DSA-44 verification fits**, and only just: a
//!   v1 transaction with one signer, a self-contained ML-DSA-44 instruction
//!   over a 32-byte message (empty context) and a compute-unit +
//!   loaded-data-size config is 3970 bytes, leaving ~126 bytes for the
//!   consuming program's instruction (a program id, one account and 8 bytes
//!   of data bring it to 4047 bytes). ML-DSA-65 and ML-DSA-87 do **not** fit
//!   in one transaction with their public key inline (ML-DSA-87's signature
//!   alone exceeds 4096 bytes). They are implemented so that they become
//!   usable without a new instruction format if/when larger transactions are
//!   supported.
//! * Precompiles only see the instruction data of the current transaction:
//!   the public key, signature, message and context can never come from an
//!   account or another transaction. A hybrid Ed25519 + ML-DSA-44 pair of
//!   precompile instructions over a 32-byte message plus a consumer
//!   instruction is 4195 bytes and does **not** fit.
//! * To get headroom, keep the public key in an account and verify from a
//!   program with the `sol_mldsa_verify` syscall ([`syscall`], feature
//!   `enable_mldsa_verify_syscall`): the transaction then carries only the
//!   signature and the message. The same hybrid (Ed25519 precompile +
//!   ML-DSA-44 via the syscall over a 32-byte message + a small consumer
//!   instruction) is 2861 bytes, ~1.2 KB under the limit.
//! * JSON-RPC `sendTransaction` / `simulateTransaction` accept v1
//!   transactions up to 4096 bytes (as do the TPU QUIC endpoints).
//! * With `enable_tx_v1_8k` v1 transactions may be up to 8192 bytes: a
//!   self-contained ML-DSA-87 instruction (7,219 bytes of key and signature)
//!   then fits, and so do ML-DSA-65.
//! * ML-DSA-87 (parameter set 87) is accepted only while `enable_mldsa_87` is
//!   active; before that the precompile rejects it with `InvalidDataOffsets`
//!   (like an unknown parameter set) and `sol_mldsa_verify` returns
//!   `InvalidParameterSet`. ML-DSA-65 is unchanged (no extra gate).
//!
//! # Fees
//!
//! A v1 message is priced under the *v1 fee rules* whenever
//! `enable_x1_tx_v1_fees` (or either ML-DSA fee gate) is active: each ML-DSA signature costs
//! [`MLDSA_VERIFY_COMPUTE_UNITS`] (14,400 CU = 144,000 lamports) once
//! `enable_mldsa_precompile` is active (an ML-DSA-87 signature
//! [`MLDSA_87_VERIFY_COMPUTE_UNITS`], 38,400 CU = 384,000 lamports, once
//! `enable_mldsa_87` is active too; see [`verify_compute_units`]), the configured
//! `TransactionConfig.compute_unit_limit` prices its non-builtin
//! instructions, compute-budget instructions inside it are ignored, and the
//! minimum base fee (1,500 lamports) applies. `enable_mldsa_fee_model` applies
//! the per-signature price and the minimum fee to legacy / v0 messages too.
//! Before the precompile is active, [`id()`] is an ordinary (missing)
//! non-builtin program.
//!
//! Block cost (cost model) charges the same per-signature amount
//! ([`verify_compute_units`]) whenever `enable_mldsa_precompile` is active,
//! independent of the fee gates.
//!
//! # Activation and release
//!
//! The ML-DSA fee rules are tied to the ML-DSA gates in code.
//! v1 transactions are accepted only while `enable_x1_tx_v1_fees` and
//! `enable_tx_v1` are both active, and all of these gates (and
//! `enable_tx_v1`) must stay inactive until every validator runs a
//! release that has these fee and cost rules: see `docs/mldsa/rollout.md`.
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

use {solana_instruction::Instruction, std::fmt};

pub mod identity_anchor;
pub mod syscall;

solana_pubkey::declare_id!("MLDSASigVerify11111111111111111111111111111");

/// Compute units charged per ML-DSA-44 (and ML-DSA-65) signature verified by
/// the precompile, the `sol_mldsa_verify` syscall or a native ML-DSA-44
/// account signer (480 us x 30 CU/us; originally sized for ML-DSA-87 on the
/// RustCrypto backend). The cost model's `MLDSA_VERIFY_COST` and, once
/// `enable_mldsa_fee_model` is active, the fee model both use this value.
/// ML-DSA-87 is priced separately, see [`MLDSA_87_VERIFY_COMPUTE_UNITS`].
pub const MLDSA_VERIFY_COMPUTE_UNITS: u64 = 14_400;

/// Compute units charged per ML-DSA-87 signature once `enable_mldsa_87` is
/// active: `MLDSA_VERIFY_COMPUTE_UNITS * 8 / 3` = 38,400 CU (384,000 lamports
/// at the fee model's 10 lamports/CU).
///
/// Method (docs/mldsa/mldsa-87.md): ML-DSA-87 verify time measured against
/// ML-DSA-44 with `precompiles/examples/mldsa_verify_bench.rs` on the shipped
/// AWS-LC backend is 2.4x-2.66x (precompile path, 32-byte message), 2.24x on
/// RustCrypto (the non-x86_64 backend). The ML-DSA-44 price is kept
/// unchanged and the ML-DSA-87 price is that price times the largest measured
/// ratio, rounded up to 8/3 (2.67x).
///
/// This module is the single place the per-level prices are defined: the fee
/// model, the cost model, `getFeeForMessage` and the syscall all use
/// [`verify_compute_units`] or these constants.
pub const MLDSA_87_VERIFY_COMPUTE_UNITS: u64 = MLDSA_VERIFY_COMPUTE_UNITS * 8 / 3;

/// Extra compute units of an ML-DSA-87 signature over the ML-DSA-44 price
/// (24,000 CU). Callers that count all ML-DSA signatures at
/// [`MLDSA_VERIFY_COMPUTE_UNITS`] add this once per ML-DSA-87 signature.
pub const MLDSA_87_EXTRA_COMPUTE_UNITS: u64 =
    MLDSA_87_VERIFY_COMPUTE_UNITS - MLDSA_VERIFY_COMPUTE_UNITS;

/// Compute units of one ML-DSA signature of `parameter_set` (the raw
/// parameter byte). ML-DSA-87 costs [`MLDSA_87_VERIFY_COMPUTE_UNITS`] only
/// while `enable_mldsa_87` is active; before that (when validators without
/// it reject ML-DSA-87 anyway) every parameter byte, including unknown ones,
/// costs [`MLDSA_VERIFY_COMPUTE_UNITS`], exactly as before the gate existed.
pub const fn verify_compute_units(parameter_set: u8, enable_mldsa_87: bool) -> u64 {
    if enable_mldsa_87 && parameter_set == MlDsaParameterSet::MlDsa87 as u8 {
        MLDSA_87_VERIFY_COMPUTE_UNITS
    } else {
        MLDSA_VERIFY_COMPUTE_UNITS
    }
}

/// Number of signatures the fee and cost models count for one ML-DSA
/// precompile instruction: its declared `num_signatures` (first data byte),
/// capped at [`MAX_SIGNATURES_PER_INSTRUCTION`]. The precompile rejects an
/// instruction declaring more, so no executed instruction is priced
/// differently by the cap; it bounds what a malformed instruction can make a
/// leader account for.
pub fn num_counted_signatures(data: &[u8]) -> u64 {
    u64::from(
        data.first()
            .copied()
            .unwrap_or(0)
            .min(MAX_SIGNATURES_PER_INSTRUCTION),
    )
}

/// Number of ML-DSA-87 offsets records in ML-DSA precompile instruction
/// `data`: records among the first [`num_counted_signatures`] whose
/// parameter-set byte is 87 and that lie inside `data`. Used by the fee and
/// cost models, together with the counted signatures, to price an
/// instruction per level; structure is not validated here (the precompile
/// rejects malformed instructions).
pub fn num_mldsa_87_signatures(data: &[u8]) -> u64 {
    let num_signatures = num_counted_signatures(data) as usize;
    (0..num_signatures)
        .filter(|i| {
            let offset = i
                .saturating_mul(SIGNATURE_OFFSETS_SERIALIZED_SIZE)
                .saturating_add(SIGNATURE_OFFSETS_START);
            data.get(offset) == Some(&(MlDsaParameterSet::MlDsa87 as u8))
        })
        .count() as u64
}

/// Size of the instruction header (`num_signatures` + padding byte).
pub const SIGNATURE_OFFSETS_START: usize = 2;
/// Serialized size of [`MlDsaSignatureOffsets`].
pub const SIGNATURE_OFFSETS_SERIALIZED_SIZE: usize = 22;
/// Start of the free-form data region for a single-signature instruction.
pub const DATA_START: usize = SIGNATURE_OFFSETS_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE;
/// Maximum number of signatures that one precompile instruction may verify
/// (same bound as the secp256r1 precompile).
pub const MAX_SIGNATURES_PER_INSTRUCTION: u8 = 8;
/// Maximum FIPS 204 context string length.
pub const MAX_CONTEXT_LEN: usize = 255;

/// FIPS 204 context strings reserved for X1 protocol signatures. The
/// precompile and the `sol_mldsa_verify` syscall refuse them, so a signature
/// made for the protocol (a native ML-DSA account authorizing a transaction,
/// context `x1-mldsa-account-v1`, see `x1-mldsa-account`) is never accepted
/// as an application signature, and wallets refuse to sign arbitrary
/// messages under them.
pub const RESERVED_CONTEXTS: &[&[u8]] = &[b"x1-mldsa-account-v1"];

/// Whether `context` is one of the [`RESERVED_CONTEXTS`].
pub fn is_reserved_context(context: &[u8]) -> bool {
    RESERVED_CONTEXTS.contains(&context)
}
/// Instruction index value that refers to the precompile instruction itself.
pub const CURRENT_INSTRUCTION_INDEX: u16 = u16::MAX;

/// ML-DSA-44 public key size in bytes.
pub const ML_DSA_44_PUBLIC_KEY_SIZE: usize = 1312;
/// ML-DSA-44 signature size in bytes.
pub const ML_DSA_44_SIGNATURE_SIZE: usize = 2420;
/// ML-DSA-65 public key size in bytes.
pub const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;
/// ML-DSA-65 signature size in bytes.
pub const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;
/// ML-DSA-87 public key size in bytes.
pub const ML_DSA_87_PUBLIC_KEY_SIZE: usize = 2592;
/// ML-DSA-87 signature size in bytes.
pub const ML_DSA_87_SIGNATURE_SIZE: usize = 4627;

/// ML-DSA parameter set, encoded as a single byte whose value is the
/// parameter set's name (44, 65 or 87).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MlDsaParameterSet {
    /// ML-DSA-44 (NIST security category 2).
    MlDsa44 = 44,
    /// ML-DSA-65 (NIST security category 3).
    MlDsa65 = 65,
    /// ML-DSA-87 (NIST security category 5).
    MlDsa87 = 87,
}

impl MlDsaParameterSet {
    /// All supported parameter sets.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// Decode the parameter-set byte. Returns `None` for unknown values.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            44 => Some(Self::MlDsa44),
            65 => Some(Self::MlDsa65),
            87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Encoded public key size in bytes.
    pub const fn public_key_size(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_PUBLIC_KEY_SIZE,
            Self::MlDsa65 => ML_DSA_65_PUBLIC_KEY_SIZE,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_SIZE,
        }
    }

    /// Encoded signature size in bytes.
    pub const fn signature_size(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_SIZE,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_SIZE,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_SIZE,
        }
    }
}

impl From<MlDsaParameterSet> for u8 {
    fn from(value: MlDsaParameterSet) -> Self {
        value as u8
    }
}

/// Per-signature offsets record. See the [crate docs](crate) for the wire
/// layout; serialization is explicit little-endian, so the struct itself has
/// no layout requirements.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MlDsaSignatureOffsets {
    /// Parameter-set byte (44, 65 or 87).
    pub parameter_set: u8,
    /// Reserved for future use; must be zero.
    pub reserved: u8,
    /// Offset of the signature within its instruction's data.
    pub signature_offset: u16,
    /// Index of the instruction holding the signature.
    pub signature_instruction_index: u16,
    /// Offset of the public key within its instruction's data.
    pub public_key_offset: u16,
    /// Index of the instruction holding the public key.
    pub public_key_instruction_index: u16,
    /// Offset of the message within its instruction's data.
    pub message_data_offset: u16,
    /// Size of the message in bytes.
    pub message_data_size: u16,
    /// Index of the instruction holding the message.
    pub message_instruction_index: u16,
    /// Offset of the FIPS 204 context string within its instruction's data.
    pub context_offset: u16,
    /// Size of the context string in bytes (`0..=255`).
    pub context_size: u16,
    /// Index of the instruction holding the context string.
    pub context_instruction_index: u16,
}

impl MlDsaSignatureOffsets {
    /// Serialize to the 22-byte little-endian wire format.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE] {
        let mut out = [0u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE];
        out[0] = self.parameter_set;
        out[1] = self.reserved;
        let fields = [
            self.signature_offset,
            self.signature_instruction_index,
            self.public_key_offset,
            self.public_key_instruction_index,
            self.message_data_offset,
            self.message_data_size,
            self.message_instruction_index,
            self.context_offset,
            self.context_size,
            self.context_instruction_index,
        ];
        for (chunk, field) in out[2..].chunks_exact_mut(2).zip(fields) {
            chunk.copy_from_slice(&field.to_le_bytes());
        }
        out
    }

    /// Deserialize from the 22-byte little-endian wire format.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE]) -> Self {
        let field = |i: usize| -> u16 {
            // `i` is a compile-time field index in 0..10, so this never overflows.
            let start = 2usize.saturating_add(i.saturating_mul(2));
            u16::from_le_bytes([bytes[start], bytes[start.saturating_add(1)]])
        };
        Self {
            parameter_set: bytes[0],
            reserved: bytes[1],
            signature_offset: field(0),
            signature_instruction_index: field(1),
            public_key_offset: field(2),
            public_key_instruction_index: field(3),
            message_data_offset: field(4),
            message_data_size: field(5),
            message_instruction_index: field(6),
            context_offset: field(7),
            context_size: field(8),
            context_instruction_index: field(9),
        }
    }
}

/// Errors returned by the instruction builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaInstructionError {
    /// The public key length does not match the parameter set.
    InvalidPublicKeyLength,
    /// The signature length does not match the parameter set.
    InvalidSignatureLength,
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// The instruction data would not be addressable with 16-bit offsets.
    DataTooLarge,
    /// Zero or more than [`MAX_SIGNATURES_PER_INSTRUCTION`] offsets records.
    InvalidNumberOfSignatures,
}

impl fmt::Display for MlDsaInstructionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKeyLength => "public key length does not match parameter set",
            Self::InvalidSignatureLength => "signature length does not match parameter set",
            Self::ContextTooLong => "context string longer than 255 bytes",
            Self::DataTooLarge => "instruction data exceeds 16-bit offset range",
            Self::InvalidNumberOfSignatures => "invalid number of signatures",
        })
    }
}

impl std::error::Error for MlDsaInstructionError {}

/// Build a precompile instruction that only contains offsets records; the
/// referenced bytes must live in other instructions of the same transaction
/// (or after the offsets, if the caller appends them and uses
/// [`CURRENT_INSTRUCTION_INDEX`]).
pub fn offsets_to_mldsa_instruction(
    offsets: &[MlDsaSignatureOffsets],
) -> Result<Instruction, MlDsaInstructionError> {
    let num_signatures = u8::try_from(offsets.len())
        .ok()
        .filter(|n| (1..=MAX_SIGNATURES_PER_INSTRUCTION).contains(n))
        .ok_or(MlDsaInstructionError::InvalidNumberOfSignatures)?;
    let mut data = Vec::with_capacity(
        SIGNATURE_OFFSETS_START.saturating_add(
            offsets
                .len()
                .saturating_mul(SIGNATURE_OFFSETS_SERIALIZED_SIZE),
        ),
    );
    data.extend_from_slice(&[num_signatures, 0]);
    for o in offsets {
        data.extend_from_slice(&o.to_bytes());
    }
    Ok(Instruction {
        program_id: id(),
        accounts: vec![],
        data,
    })
}

/// Build a self-contained single-signature precompile instruction.
///
/// The instruction data is laid out as
/// `header || offsets || public_key || signature || context || message` and
/// all offsets use [`CURRENT_INSTRUCTION_INDEX`], so the instruction can be
/// placed at any position in the transaction.
pub fn new_mldsa_instruction_with_signature(
    parameter_set: MlDsaParameterSet,
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<Instruction, MlDsaInstructionError> {
    if public_key.len() != parameter_set.public_key_size() {
        return Err(MlDsaInstructionError::InvalidPublicKeyLength);
    }
    if signature.len() != parameter_set.signature_size() {
        return Err(MlDsaInstructionError::InvalidSignatureLength);
    }
    if context.len() > MAX_CONTEXT_LEN {
        return Err(MlDsaInstructionError::ContextTooLong);
    }

    let to_u16 = |v: usize| u16::try_from(v).map_err(|_| MlDsaInstructionError::DataTooLarge);
    let public_key_offset = DATA_START;
    let signature_offset = public_key_offset.saturating_add(public_key.len());
    let context_offset = signature_offset.saturating_add(signature.len());
    let message_data_offset = context_offset.saturating_add(context.len());
    let total_len = message_data_offset.saturating_add(message.len());
    // The last byte must be addressable, and the message size must fit in u16.
    to_u16(total_len)?;

    let offsets = MlDsaSignatureOffsets {
        parameter_set: parameter_set.into(),
        reserved: 0,
        signature_offset: to_u16(signature_offset)?,
        signature_instruction_index: CURRENT_INSTRUCTION_INDEX,
        public_key_offset: to_u16(public_key_offset)?,
        public_key_instruction_index: CURRENT_INSTRUCTION_INDEX,
        message_data_offset: to_u16(message_data_offset)?,
        message_data_size: to_u16(message.len())?,
        message_instruction_index: CURRENT_INSTRUCTION_INDEX,
        context_offset: to_u16(context_offset)?,
        context_size: to_u16(context.len())?,
        context_instruction_index: CURRENT_INSTRUCTION_INDEX,
    };

    let mut data = Vec::with_capacity(total_len);
    data.extend_from_slice(&[1, 0]);
    data.extend_from_slice(&offsets.to_bytes());
    data.extend_from_slice(public_key);
    data.extend_from_slice(signature);
    data.extend_from_slice(context);
    data.extend_from_slice(message);
    debug_assert_eq!(data.len(), total_len);

    Ok(Instruction {
        program_id: id(),
        accounts: vec![],
        data,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87},
    };

    #[test]
    fn test_program_id() {
        assert_eq!(
            id().to_string(),
            "MLDSASigVerify11111111111111111111111111111"
        );
    }

    #[test]
    fn test_sizes_match_crate() {
        fn sizes<P: ml_dsa::MlDsaParams>() -> (usize, usize) {
            (
                EncodedVerifyingKey::<P>::default().len(),
                EncodedSignature::<P>::default().len(),
            )
        }
        let p44 = MlDsaParameterSet::MlDsa44;
        let p65 = MlDsaParameterSet::MlDsa65;
        let p87 = MlDsaParameterSet::MlDsa87;
        assert_eq!(
            sizes::<MlDsa44>(),
            (p44.public_key_size(), p44.signature_size())
        );
        assert_eq!(
            sizes::<MlDsa65>(),
            (p65.public_key_size(), p65.signature_size())
        );
        assert_eq!(
            sizes::<MlDsa87>(),
            (p87.public_key_size(), p87.signature_size())
        );
    }

    #[test]
    fn test_parameter_set_roundtrip() {
        for p in MlDsaParameterSet::ALL {
            assert_eq!(MlDsaParameterSet::from_u8(p.into()), Some(p));
        }
        for v in [0u8, 1, 2, 3, 43, 45, 64, 66, 86, 88, 255] {
            assert_eq!(MlDsaParameterSet::from_u8(v), None);
        }
    }

    #[test]
    fn test_offsets_roundtrip() {
        let offsets = MlDsaSignatureOffsets {
            parameter_set: 44,
            reserved: 0,
            signature_offset: 0x0102,
            signature_instruction_index: 0x0304,
            public_key_offset: 0x0506,
            public_key_instruction_index: 0x0708,
            message_data_offset: 0x090a,
            message_data_size: 0x0b0c,
            message_instruction_index: 0x0d0e,
            context_offset: 0x0f10,
            context_size: 0x1112,
            context_instruction_index: 0x1314,
        };
        let bytes = offsets.to_bytes();
        assert_eq!(
            bytes,
            [
                44, 0, 0x02, 0x01, 0x04, 0x03, 0x06, 0x05, 0x08, 0x07, 0x0a, 0x09, 0x0c, 0x0b,
                0x0e, 0x0d, 0x10, 0x0f, 0x12, 0x11, 0x14, 0x13
            ]
        );
        assert_eq!(MlDsaSignatureOffsets::from_bytes(&bytes), offsets);
    }

    #[test]
    fn test_builder_rejects_bad_lengths() {
        let p = MlDsaParameterSet::MlDsa44;
        let pk = vec![0u8; p.public_key_size()];
        let sig = vec![0u8; p.signature_size()];
        assert_eq!(
            new_mldsa_instruction_with_signature(p, b"m", &sig, &pk[1..], b""),
            Err(MlDsaInstructionError::InvalidPublicKeyLength)
        );
        assert_eq!(
            new_mldsa_instruction_with_signature(p, b"m", &sig[1..], &pk, b""),
            Err(MlDsaInstructionError::InvalidSignatureLength)
        );
        assert_eq!(
            new_mldsa_instruction_with_signature(p, b"m", &sig, &pk, &[0u8; 256]),
            Err(MlDsaInstructionError::ContextTooLong)
        );
        assert_eq!(
            new_mldsa_instruction_with_signature(p, &vec![0u8; u16::MAX as usize], &sig, &pk, b""),
            Err(MlDsaInstructionError::DataTooLarge)
        );
        assert_eq!(
            offsets_to_mldsa_instruction(&[]),
            Err(MlDsaInstructionError::InvalidNumberOfSignatures)
        );
        assert_eq!(
            offsets_to_mldsa_instruction(&[MlDsaSignatureOffsets::default(); 9]),
            Err(MlDsaInstructionError::InvalidNumberOfSignatures)
        );
    }

    #[test]
    fn test_builder_layout() {
        let p = MlDsaParameterSet::MlDsa44;
        let pk = vec![1u8; p.public_key_size()];
        let sig = vec![2u8; p.signature_size()];
        let ix = new_mldsa_instruction_with_signature(p, b"hello", &sig, &pk, b"ctx").unwrap();
        assert_eq!(ix.program_id, id());
        assert!(ix.accounts.is_empty());
        assert_eq!(ix.data.len(), DATA_START + 1312 + 2420 + 3 + 5);
        assert_eq!(&ix.data[..2], &[1, 0]);
        let offsets = MlDsaSignatureOffsets::from_bytes(ix.data[2..DATA_START].try_into().unwrap());
        assert_eq!(offsets.parameter_set, 44);
        let at = |o: u16, n: usize| &ix.data[o as usize..o as usize + n];
        assert_eq!(at(offsets.public_key_offset, pk.len()), &pk[..]);
        assert_eq!(at(offsets.signature_offset, sig.len()), &sig[..]);
        assert_eq!(at(offsets.context_offset, 3), b"ctx");
        assert_eq!(at(offsets.message_data_offset, 5), b"hello");
        assert_eq!(offsets.message_data_size, 5);
        assert_eq!(offsets.context_size, 3);
        assert_eq!(
            offsets.signature_instruction_index,
            CURRENT_INSTRUCTION_INDEX
        );
    }

    #[test]
    fn test_per_level_prices() {
        assert_eq!(MLDSA_VERIFY_COMPUTE_UNITS, 14_400);
        assert_eq!(MLDSA_87_VERIFY_COMPUTE_UNITS, 38_400);
        assert_eq!(MLDSA_87_EXTRA_COMPUTE_UNITS, 24_000);
        for gate in [false, true] {
            assert_eq!(verify_compute_units(44, gate), 14_400);
            assert_eq!(verify_compute_units(65, gate), 14_400);
            assert_eq!(verify_compute_units(0, gate), 14_400);
            assert_eq!(verify_compute_units(255, gate), 14_400);
        }
        assert_eq!(verify_compute_units(87, false), 14_400);
        assert_eq!(verify_compute_units(87, true), 38_400);
    }

    #[test]
    fn test_num_mldsa_87_signatures() {
        let record = |parameter_set: u8| {
            MlDsaSignatureOffsets {
                parameter_set,
                ..Default::default()
            }
            .to_bytes()
        };
        let data = |levels: &[u8], declared: u8| {
            let mut d = vec![declared, 0];
            for l in levels {
                d.extend_from_slice(&record(*l));
            }
            d
        };
        assert_eq!(num_mldsa_87_signatures(&[]), 0);
        assert_eq!(num_mldsa_87_signatures(&data(&[44], 1)), 0);
        assert_eq!(num_mldsa_87_signatures(&data(&[87], 1)), 1);
        assert_eq!(num_mldsa_87_signatures(&data(&[87, 44, 87, 65], 4)), 2);
        // only declared records count
        assert_eq!(num_mldsa_87_signatures(&data(&[44, 87], 1)), 0);
        // declared but missing records do not count
        assert_eq!(num_mldsa_87_signatures(&data(&[87], 3)), 1);
        assert_eq!(num_mldsa_87_signatures(&data(&[87], 0)), 0);
    }
}
