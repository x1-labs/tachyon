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
//!   any other value (0, negative, unexpected) is a reject.
//! * **Ownership.** The `EVP_PKEY` and the `EVP_MD_CTX` are owned by RAII
//!   guards and freed exactly once on every path, including early returns. The
//!   `EVP_PKEY_CTX` set by `EVP_DigestVerifyInit` is owned by the `EVP_MD_CTX`
//!   and freed with it (the guard for the key is declared first, so it is
//!   dropped last).
//! * **Error queue / thread-local state.** The verdict depends only on return
//!   codes, never on AWS-LC's thread-local error queue. The queue is cleared
//!   before and after every verification, so nothing can leak from one call
//!   to the next or accumulate on a thread.
//! * **Allocation failure.** `EVP_MD_CTX_new` returning NULL can only be an
//!   allocation failure: we abort, as Rust's own allocator does on OOM (and so
//!   the RustCrypto backend does), instead of turning an OOM into an "invalid
//!   signature" verdict that would differ from what other validators compute.
//!   Every other failure, including the library refusing the input for any
//!   reason, is a reject.
//! * **Panics.** No Rust callback is passed to C, so no panic can unwind
//!   across the FFI boundary; nothing in this module panics.

use {
    crate::{Level, MAX_CONTEXT_LEN},
    aws_lc_sys as sys,
    std::{ptr, sync::Once},
};

pub(crate) const NAME: &str = "aws-lc";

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

/// Verify; see the module docs for the FFI contract. Any failure is `false`.
pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // Re-check what `crate::verify` already checked: this module never
    // relies on its caller for the lengths it passes to C.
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
    // our buffer. NULL (refused input / allocation failure) is handled below.
    let pkey = unsafe {
        sys::EVP_PKEY_pqdsa_new_raw_public_key(nid(level), c_ptr(public_key), public_key.len())
    };
    let Some(pkey) = ptr::NonNull::new(pkey).map(PKey) else {
        return false;
    };

    // SAFETY: no arguments; returns a new context or NULL on allocation
    // failure (handled below).
    let md = unsafe { sys::EVP_MD_CTX_new() };
    let Some(md) = ptr::NonNull::new(md).map(MdCtx) else {
        // Allocation failure: abort like Rust's allocator (see module docs).
        std::process::abort();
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
    if rc != 1 || pctx.is_null() {
        return false;
    }

    // SAFETY: `pctx` is the non-NULL context just attached to `md` (alive
    // until `md` drops at the end of this function); `c_ptr(context)` points to
    // `context.len()` (≤ 255, checked in `verify`) readable bytes that AWS-LC
    // copies into the context; for an empty context the length is 0 and the
    // (valid, static) pointer is not read.
    let rc = unsafe {
        sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, c_ptr(context), context.len())
    };
    if rc != 1 {
        return false;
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
    rc == 1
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
}
