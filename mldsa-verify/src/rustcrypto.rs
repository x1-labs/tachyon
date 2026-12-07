//! RustCrypto `ml-dsa =0.1.2` backend: exactly the code the precompile, the
//! `sol_mldsa_verify` syscall and the native-account signer used before this
//! crate existed (pkDecode, sigDecode, `verify_with_context`).

use {
    crate::Level,
    ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
        VerifyingKey,
    },
};

pub(crate) const NAME: &str = "rustcrypto";

/// Nothing to set up or self-check: pure Rust, no foreign library.
pub(crate) fn init() {}

pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    match level {
        Level::MlDsa44 => verify_one::<MlDsa44>(public_key, message, context, signature),
        Level::MlDsa65 => verify_one::<MlDsa65>(public_key, message, context, signature),
        Level::MlDsa87 => verify_one::<MlDsa87>(public_key, message, context, signature),
    }
}

fn verify_one<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // Every byte string of the right length is a valid encoded public key
    // (pkDecode cannot fail); only the length can be wrong.
    let Ok(public_key) = EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    // sigDecode rejects malformed hints and out-of-range `z`.
    let Ok(signature) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<P>::decode(&signature) else {
        return false;
    };
    // `verify_with_context` rejects a context longer than 255 bytes.
    VerifyingKey::<P>::decode(&public_key).verify_with_context(message, context, &signature)
}
