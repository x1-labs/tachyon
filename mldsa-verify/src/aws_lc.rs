//! AWS-LC backend (via `aws-lc-sys`). This module holds ALL of the crate's
//! `unsafe` code.
//!
//! Why the raw EVP API and not `aws-lc-rs`: the safe
//! `aws_lc_rs::signature::UnparsedPublicKey::verify` with `ML_DSA_*` can only
//! verify with an EMPTY context string, but native ML-DSA accounts sign with
//! the context `x1-mldsa-account-v1` and the precompile/syscall take a
//! caller-chosen context. Rather than two code paths (safe API for empty
//! contexts, FFI otherwise) with possibly different semantics, every call takes
//! this one path, which is what `aws-lc-rs` does internally plus the context
//! string:
//!
//! 1. `EVP_PKEY_pqdsa_new_raw_public_key(nid, pk)` -- copies the raw key.
//! 2. `EVP_MD_CTX_new` + `EVP_DigestVerifyInit(md, &pctx, NULL, NULL, pkey)`
//!    -- pure ML-DSA, no pre-hash (`type == NULL`).
//! 3. `EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx)` -- always called,
//!    also for an empty context (length 0 is valid and selects `ctx = ""`).
//! 4. `EVP_DigestVerify(md, sig, msg)` -- one-shot verify, returns 1 iff valid.
//!
//! # Reject vs. abort: which failures depend on the input (AWS-LC 5.12.0)
//!
//! A verdict must be a pure function of `(level, pk, msg, ctx, sig)`, identical
//! on every validator. A node-local failure (allocation failure, internal
//! error) must therefore never become "invalid signature": that would make
//! this node reject what the rest of the cluster accepts (for
//! `sol_mldsa_verify`, even commit different account state). Such failures
//! **abort the process** (fail-stop), exactly as Rust's allocator does on OOM
//! and hence as the RustCrypto backend does. Only input-dependent failures are
//! a reject. With the inputs [`verify`] has already validated (known NID,
//! exact public key and signature length, context ≤ 255 bytes, non-NULL
//! pointers), reading the aws-lc-sys 0.47.0 sources gives:
//!
//! | call | input-dependent failure | everything else (→ abort) |
//! |---|---|---|
//! | `EVP_PKEY_pqdsa_new_raw_public_key` (`p_pqdsa.c`, `pqdsa.c`) | **none**: it only rejects a NULL pointer, an unknown NID and a wrong length (all excluded), then `memdup`s the key; key *content* is never examined (FIPS 204 pkDecode cannot fail) | `EVP_PKEY_new` / `PQDSA_KEY_new` / `OPENSSL_memdup` allocation failure |
//! | `EVP_MD_CTX_new` | none | allocation failure |
//! | `EVP_DigestVerifyInit` (`digestsign.c` `do_sigver_init`) | **none**: `EVP_PKEY_CTX_new` + `EVP_PKEY_verify_init`; no digest for pure ML-DSA | allocation failure / internal state |
//! | `EVP_PKEY_CTX_set1_signature_context_string` (`evp.c`, `p_pqdsa.c` ctrl) | **none**: only rejects `len > 255` or NULL params (excluded); copies into a fixed 255-byte buffer | internal state |
//! | `EVP_DigestVerify` → `pkey_pqdsa_verify_generic` → `ml_dsa_NN_verify` → mldsa-native `mld_sign_verify` | **invalid signature**: returns 0 and queues exactly one error, `ERR_PACK(ERR_LIB_EVP, EVP_R_INVALID_SIGNATURE)`; mldsa-native returns `MLD_ERR_INVALID_SIGNATURE` (malformed hints, `‖z‖∞` bound, challenge mismatch) and queues nothing itself | any other return value or queued error. mldsa-native's `MLD_ERR_OUT_OF_MEMORY` is unreachable (AWS-LC builds it with stack `MLD_ALLOC`), `MLD_ERR_INVALID_ARG` only for `ctx > 255` (excluded); "no key set" / "not initialized" are internal |
//!
//! So steps 1-3 abort on any failure, and step 4 is a reject only when it
//! returns exactly 0 with exactly that one error queued (the queue is cleared
//! right before the call, see below); every other outcome aborts. The
//! differential tests (well-sized garbage keys and signatures, ~140k tampered
//! signatures, Wycheproof, ACVP) exercise the reject path and would crash on
//! any misclassification.
//!
//! # FFI hygiene (checked for every call below)
//!
//! * **Lengths.** The public key and signature lengths must equal the
//!   parameter set's and the context must be ≤ 255 bytes. `crate::verify`
//!   checks this first, and [`verify`] re-checks it before any FFI call (a
//!   failed check is a reject), so this module never relies on its caller.
//! * **`usize` → `size_t`.** `aws-lc-sys` binds C `size_t` as Rust `usize`
//!   (bindgen `size_t_is_usize`, the default), so every length is passed
//!   unchanged, with no cast that could truncate; the compiler enforces the
//!   types, and a `const` item below asserts it.
//! * **Pointers.** Every pointer passed in comes from a live Rust slice that
//!   outlives the call, and AWS-LC copies what it keeps (key, context) and
//!   retains no pointer into our buffers. An empty slice is passed as a pointer
//!   to a static byte (never a dangling pointer), with length 0. Every pointer
//!   returned by AWS-LC is NULL-checked before use.
//! * **Return codes.** Every `int` result is compared to exactly `1` (success);
//!   for `EVP_DigestVerify` exactly `0` (plus the queued reason above) is the
//!   only reject; anything else aborts.
//! * **Ownership.** The `EVP_PKEY` and the `EVP_MD_CTX` are owned by RAII
//!   guards and freed exactly once on every path, including early returns. The
//!   `EVP_PKEY_CTX` set by `EVP_DigestVerifyInit` is owned by the `EVP_MD_CTX`
//!   and freed with it (the guard for the key is declared first, so it is
//!   dropped last).
//! * **Error queue / thread-local state.** The queue is cleared before every
//!   verification (so the only thing that can be in it when step 4 fails is
//!   what step 4 queued) and after it (so nothing leaks to the next call or
//!   accumulates on a thread). The verdict reads the queue only to classify a
//!   step-4 failure, as described above.
//! * **Panics.** No Rust callback is passed to C, so no panic can unwind
//!   across the FFI boundary; nothing in this module panics (internal failures
//!   abort, they do not unwind).

use {
    crate::{Level, MAX_CONTEXT_LEN},
    aws_lc_sys as sys,
    std::{io::Write, ptr, sync::Once},
};

pub(crate) const NAME: &str = "aws-lc";

/// `EVP_R_INVALID_SIGNATURE` from AWS-LC's `include/openssl/evp_errors.h`
/// (not exported by the bindings).
const EVP_R_INVALID_SIGNATURE: u32 = 131;

/// `ERR_PACK(ERR_LIB_EVP, EVP_R_INVALID_SIGNATURE)` (`include/openssl/err.h`:
/// `((lib & 0xff) << 24) | (reason & 0xfff)`): the one error an
/// input-dependent verification failure queues.
const INVALID_SIGNATURE_ERROR: u32 =
    ((sys::ERR_LIB_EVP as u32 & 0xff) << 24) | (EVP_R_INVALID_SIGNATURE & 0xfff);

/// Compile-time proof that the bindings' `size_t` is `usize` (see module docs).
const _: fn(*mut sys::EVP_MD_CTX, *const u8, usize, *const u8, usize) -> i32 =
    |ctx, sig, sig_len, msg, msg_len| {
        // SAFETY: never called; this only type-checks the signature.
        unsafe { sys::EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) }
    };

/// Target for empty slices, so C never sees a dangling pointer.
static EMPTY: [u8; 1] = [0];

/// The pointer to pass to C for `bytes`: the slice's own pointer, or a pointer
/// to a static byte when it is empty (always passed with length 0).
fn c_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        EMPTY.as_ptr()
    } else {
        bytes.as_ptr()
    }
}

fn nid(level: Level) -> i32 {
    match level {
        Level::MlDsa44 => sys::NID_MLDSA44,
        Level::MlDsa65 => sys::NID_MLDSA65,
        Level::MlDsa87 => sys::NID_MLDSA87,
    }
}

fn init() {
    static INIT: Once = Once::new();
    // SAFETY: `CRYPTO_library_init` takes no arguments, is idempotent and
    // thread-safe; `Once` additionally makes us call it exactly once (this is
    // what `aws-lc-rs` does before its first use of the library).
    INIT.call_once(|| unsafe { sys::CRYPTO_library_init() });
}

fn clear_error_queue() {
    // SAFETY: no arguments, no preconditions; empties the calling thread's
    // AWS-LC error queue.
    unsafe { sys::ERR_clear_error() }
}

/// Node-local failure inside AWS-LC (allocation failure / internal error):
/// fail-stop instead of returning a verdict (see module docs). Best-effort
/// message to stderr (a failed write is ignored), then abort -- no unwinding.
#[cold]
fn internal_failure(step: &str, detail: u64) -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "x1-mldsa-verify: AWS-LC internal failure in {step} ({detail:#x}); aborting instead of \
         returning a verdict that other validators would not compute"
    );
    std::process::abort()
}

/// Owns an `EVP_PKEY`, frees it on drop.
struct PKey(ptr::NonNull<sys::EVP_PKEY>);

impl Drop for PKey {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful
        // `EVP_PKEY_pqdsa_new_raw_public_key`, this guard is its only Rust
        // owner, and it is freed exactly once, here. (`EVP_PKEY_free` only
        // drops our reference; a context still holding one keeps it alive.)
        unsafe { sys::EVP_PKEY_free(self.0.as_ptr()) }
    }
}

/// Owns an `EVP_MD_CTX` (and, through it, the `EVP_PKEY_CTX` that
/// `EVP_DigestVerifyInit` attaches to it), frees it on drop.
struct MdCtx(ptr::NonNull<sys::EVP_MD_CTX>);

impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful `EVP_MD_CTX_new`, this
        // guard is its only owner, and it is freed exactly once, here.
        // `EVP_MD_CTX_free` also frees the attached `EVP_PKEY_CTX`, which
        // releases that context's own reference to the `EVP_PKEY`.
        unsafe { sys::EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

/// Verify; see the module docs for the FFI contract. An invalid signature is
/// `false`; an internal AWS-LC failure aborts the process.
pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // Re-check what `crate::verify` already checked: this module never
    // relies on its caller for the lengths it passes to C, and the
    // reject/abort classification above assumes these hold.
    if public_key.len() != level.public_key_size()
        || signature.len() != level.signature_size()
        || context.len() > MAX_CONTEXT_LEN
    {
        return false;
    }
    init();
    clear_error_queue();
    let ok = verify_inner(level, public_key, message, context, signature);
    clear_error_queue();
    ok
}

fn verify_inner(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // SAFETY: `c_ptr(public_key)` points to `public_key.len()` readable bytes
    // (the exact key size for `nid(level)`, checked in `verify`), alive for the
    // whole call; AWS-LC copies them into the new key and keeps no pointer to
    // our buffer.
    let pkey = unsafe {
        sys::EVP_PKEY_pqdsa_new_raw_public_key(nid(level), c_ptr(public_key), public_key.len())
    };
    // NULL cannot be input-dependent here (module docs): internal failure.
    let Some(pkey) = ptr::NonNull::new(pkey).map(PKey) else {
        internal_failure("EVP_PKEY_pqdsa_new_raw_public_key", 0);
    };

    // SAFETY: no arguments; returns a new context or NULL on allocation
    // failure.
    let md = unsafe { sys::EVP_MD_CTX_new() };
    let Some(md) = ptr::NonNull::new(md).map(MdCtx) else {
        internal_failure("EVP_MD_CTX_new", 0);
    };

    let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
    // SAFETY: `md` and `pkey` are valid, non-NULL, owned pointers (guards
    // above, alive until the end of this function); `&mut pctx` is a valid
    // out-pointer to a local; `type_ == NULL` selects pure ML-DSA (no
    // pre-hash) and `e == NULL` the default engine. On success AWS-LC stores
    // in `pctx` a context owned by `md` and takes its own reference on `pkey`.
    let rc = unsafe {
        sys::EVP_DigestVerifyInit(
            md.0.as_ptr(),
            &mut pctx,
            ptr::null(),
            ptr::null_mut(),
            pkey.0.as_ptr(),
        )
    };
    // No input-dependent failure exists for this call (module docs).
    if rc != 1 || pctx.is_null() {
        internal_failure("EVP_DigestVerifyInit", rc as u64);
    }

    // SAFETY: `pctx` is the non-NULL context just attached to `md` (alive
    // until `md` drops at the end of this function); `c_ptr(context)` points to
    // `context.len()` (≤ 255, checked in `verify`) readable bytes that AWS-LC
    // copies into the context; for an empty context the length is 0 and the
    // (valid, static) pointer is not read.
    let rc = unsafe {
        sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, c_ptr(context), context.len())
    };
    // No input-dependent failure exists for this call (module docs).
    if rc != 1 {
        internal_failure("EVP_PKEY_CTX_set1_signature_context_string", rc as u64);
    }

    // SAFETY: `md` is valid and was initialized for verification above;
    // `c_ptr(signature)` / `c_ptr(message)` point to `signature.len()` /
    // `message.len()` readable bytes alive for the whole call (an empty
    // message is a static pointer with length 0); AWS-LC only reads them and
    // keeps no pointer. Returns 1 iff the signature is valid.
    let rc = unsafe {
        sys::EVP_DigestVerify(
            md.0.as_ptr(),
            c_ptr(signature),
            signature.len(),
            c_ptr(message),
            message.len(),
        )
    };
    match rc {
        1 => true,
        0 => {
            // SAFETY: no arguments; read (without removing) the oldest and
            // newest error codes on this thread's queue (0 if empty). The
            // queue was cleared right before this verification, so these are
            // exactly what steps 1-4 queued.
            let (first, last) = unsafe { (sys::ERR_peek_error(), sys::ERR_peek_last_error()) };
            if first == INVALID_SIGNATURE_ERROR && last == INVALID_SIGNATURE_ERROR {
                false
            } else {
                internal_failure("EVP_DigestVerify", u64::from(first));
            }
        }
        other => internal_failure("EVP_DigestVerify", other as u64),
    }
    // Drop order: `md` (declared last) first, then `pkey`.
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The backend refuses ill-sized input on its own, without calling C.
    #[test]
    fn backend_rechecks_lengths() {
        for level in Level::ALL {
            let pk = vec![0u8; level.public_key_size()];
            let sig = vec![0u8; level.signature_size()];
            assert!(!verify(level, &pk[1..], b"m", b"", &sig));
            assert!(!verify(level, &pk, b"m", b"", &sig[1..]));
            assert!(!verify(level, &pk, b"m", &[0u8; 256], &sig));
            assert!(!verify(level, &pk, b"", b"", &sig));
        }
    }

    /// Well-sized garbage public keys and signatures are an input-dependent
    /// failure: they must REJECT (return false), never take the abort path.
    #[test]
    fn well_sized_garbage_rejects() {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let mut garbage = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect()
        };
        for level in Level::ALL {
            let (pk_len, sig_len) = (level.public_key_size(), level.signature_size());
            for (pk, sig) in [
                (vec![0u8; pk_len], vec![0u8; sig_len]),
                (vec![0xffu8; pk_len], vec![0xffu8; sig_len]),
                (garbage(pk_len), garbage(sig_len)),
                (garbage(pk_len), vec![0u8; sig_len]),
                (vec![0u8; pk_len], garbage(sig_len)),
            ] {
                for ctx in [&b""[..], b"x1-mldsa-account-v1", &[7u8; 255]] {
                    assert!(!verify(level, &pk, b"message", ctx, &sig));
                    assert!(!verify(level, &pk, b"", ctx, &sig));
                }
            }
        }
    }

    /// Pins the classification: an invalid signature queues exactly
    /// `ERR_PACK(ERR_LIB_EVP, EVP_R_INVALID_SIGNATURE)`. If a future AWS-LC
    /// changed this, this test fails (instead of validators aborting).
    #[test]
    fn invalid_signature_error_code() {
        let level = Level::MlDsa44;
        let pk = vec![0x11u8; level.public_key_size()];
        let sig = vec![0x22u8; level.signature_size()];
        init();
        clear_error_queue();
        assert!(!verify_inner(level, &pk, b"m", b"ctx", &sig));
        // SAFETY: no arguments; peeks this thread's error queue.
        let (first, last) = unsafe { (sys::ERR_peek_error(), sys::ERR_peek_last_error()) };
        assert_eq!(first, INVALID_SIGNATURE_ERROR);
        assert_eq!(last, INVALID_SIGNATURE_ERROR);
        clear_error_queue();
    }

    /// A failed verification leaves nothing in the thread's error queue.
    #[test]
    fn error_queue_is_cleared() {
        let level = Level::MlDsa44;
        let pk = vec![0u8; level.public_key_size()];
        let sig = vec![0xffu8; level.signature_size()];
        assert!(!verify(level, &pk, b"m", b"ctx", &sig));
        // SAFETY: no arguments; reads (without removing) this thread's oldest
        // queued error code, 0 if the queue is empty.
        assert_eq!(unsafe { sys::ERR_peek_error() }, 0);
    }

    /// N-6: the linked AWS-LC is the vendored, symbol-prefixed build that
    /// aws-lc-sys =0.47.0 pins (AWS-LC 5.12.0), not some other libcrypto: the
    /// runtime version string of the library actually linked (resolved through
    /// the `aws_lc_0_47_0_` prefixed symbol) must equal the one the bindings
    /// were generated for.
    #[test]
    fn linked_aws_lc_is_the_pinned_vendored_build() {
        // SAFETY: `OpenSSL_version(OPENSSL_VERSION)` returns a pointer to a
        // static NUL-terminated string (never NULL for this argument).
        let linked =
            unsafe { std::ffi::CStr::from_ptr(sys::OpenSSL_version(sys::OPENSSL_VERSION)) };
        let bindings_version =
            std::ffi::CStr::from_bytes_with_nul(sys::AWSLC_VERSION_NUMBER_STRING).unwrap();
        let expected = format!("AWS-LC {}", bindings_version.to_str().unwrap());
        assert_eq!(linked.to_str().unwrap(), expected);
        assert_eq!(expected, "AWS-LC 5.12.0");
    }
}
