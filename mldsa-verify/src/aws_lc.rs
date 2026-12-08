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
//! # Reject, log, never abort (AWS-LC 5.12.0)
//!
//! A verdict must be a pure function of `(level, pk, msg, ctx, sig)`. With the
//! inputs [`verify`] has already validated (known NID, exact public key and
//! signature length, context ≤ 255 bytes, non-NULL pointers), the only
//! input-dependent failure is an invalid signature. Everything else (an
//! allocation failure or an unexpected AWS-LC error) is node-local. Once the
//! process is running, such a failure is **treated as a rejection, counted
//! and logged** (`crate::unexpected_failure_count`; `log::error!`,
//! rate-limited to the first 16 failures and then every power of two), never
//! as an abort: a validator must not crash in the
//! middle of replay, sigverify or RPC because of a transaction. Process aborts
//! are reserved for the start-up checks (linked version and known-answer
//! self-check, below), which run before the first verdict. Reading the
//! aws-lc-sys 0.47.0 sources gives:
//!
//! | call | input-dependent failure | everything else (→ reject + log) |
//! |---|---|---|
//! | `EVP_PKEY_pqdsa_new_raw_public_key` (`p_pqdsa.c`, `pqdsa.c`) | **none**: it only rejects a NULL pointer, an unknown NID and a wrong length (all excluded), then `memdup`s the key; key *content* is never examined (FIPS 204 pkDecode cannot fail) | `EVP_PKEY_new` / `PQDSA_KEY_new` / `OPENSSL_memdup` allocation failure |
//! | `EVP_MD_CTX_new` | none | allocation failure |
//! | `EVP_DigestVerifyInit` (`digestsign.c` `do_sigver_init`) | **none**: `EVP_PKEY_CTX_new` + `EVP_PKEY_verify_init`; no digest for pure ML-DSA | allocation failure / internal state |
//! | `EVP_PKEY_CTX_set1_signature_context_string` (`evp.c`, `p_pqdsa.c` ctrl) | **none**: only rejects `len > 255` or NULL params (excluded); copies into a fixed 255-byte buffer | internal state |
//! | `EVP_DigestVerify` → `pkey_pqdsa_verify_generic` → `ml_dsa_NN_verify` → mldsa-native `mld_sign_verify` | **invalid signature**: returns 0 and queues exactly one error, `ERR_PACK(ERR_LIB_EVP, EVP_R_INVALID_SIGNATURE)`; mldsa-native returns `MLD_ERR_INVALID_SIGNATURE` (malformed hints, `‖z‖∞` bound, challenge mismatch) and queues nothing itself | any other return value or queued error. mldsa-native's `MLD_ERR_OUT_OF_MEMORY` is unreachable (AWS-LC builds it with stack `MLD_ALLOC`), `MLD_ERR_INVALID_ARG` only for `ctx > 255` (excluded); "no key set" / "not initialized" are internal |
//!
//! So a failure in steps 1-3, or step 4 returning anything but 1 without
//! exactly that one error queued (the queue is cleared right before the call,
//! see below), is an unexpected failure: rejected and logged with the step
//! and the AWS-LC error code. The differential tests (well-sized garbage keys
//! and signatures, ~140k tampered signatures, Wycheproof, ACVP) exercise the
//! reject path; `invalid_signature_error_code` pins the expected error code
//! so a classification change in a future AWS-LC shows up as a test failure.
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
//!   anything else is a reject (logged unless it is the expected
//!   invalid-signature outcome of `EVP_DigestVerify`).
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
//!   across the FFI boundary; nothing in this module panics.
//!
//! # Start-up checks (`init`, once per process, before the first verdict)
//!
//! 1. **Linked library.** The version string of the AWS-LC actually linked
//!    (through the `aws_lc_0_47_0_`-prefixed `OpenSSL_version`) must be
//!    exactly `AWS-LC 5.12.0`, the version `aws-lc-sys =0.47.0` vendors and
//!    its bindings were generated for. Anything else aborts: a validator must
//!    not produce verdicts with an AWS-LC other than the pinned one.
//! 2. **Known-answer self-check.** Three pinned Wycheproof vectors per
//!    parameter set (`src/selfcheck/mldsa{44,65,87}.bin`, from
//!    `tests/data/wycheproof_mldsa_*_verify.json`): the baseline valid
//!    signature (tcId 1), a signature with hints in reverse order
//!    (`InvalidHintsEncoding`, tcId 15 / 16 / 18) and an `‖z‖∞` bound
//!    violation (`InfinityNormViolation`, tcId 81 / 84 / 77). They run on the
//!    CPU path AWS-LC dispatched to on this machine (x86_64 AVX2 or portable
//!    C, aarch64 NEON, ...); a wrong verdict aborts before any transaction is
//!    verified. Cost: nine verifies, once.
//!
//! These run on the first [`crate::init`] or [`crate::verify`] call, whichever
//! comes first. The validator calls `crate::init` at boot
//! (`solana_core::validator::Validator::new`, unconditionally, whatever the
//! log level) and logs the result as `ML-DSA verify backend: aws-lc`. This
//! crate has no `log` dependency; the backend is also exposed as
//! [`crate::BACKEND`].

use {
    crate::{Level, MAX_CONTEXT_LEN},
    aws_lc_sys as sys,
    std::{
        io::Write,
        ptr,
        sync::{
            Once,
            atomic::{AtomicU64, Ordering},
        },
    },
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

/// The AWS-LC version `aws-lc-sys =0.47.0` vendors (see the start-up checks).
const PINNED_AWS_LC_VERSION: &[u8] = b"AWS-LC 5.12.0";

pub(crate) fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // SAFETY: `CRYPTO_library_init` takes no arguments, is idempotent and
        // thread-safe; `Once` additionally makes us call it exactly once (this
        // is what `aws-lc-rs` does before its first use of the library).
        unsafe { sys::CRYPTO_library_init() };
        check_linked_version();
        self_check();
    });
}

/// The linked library's version string, e.g. `AWS-LC 5.12.0`.
fn linked_version() -> &'static [u8] {
    // SAFETY: `OpenSSL_version(OPENSSL_VERSION)` returns a pointer to a static
    // NUL-terminated string; it is NULL-checked anyway.
    let version = unsafe { sys::OpenSSL_version(sys::OPENSSL_VERSION) };
    if version.is_null() {
        startup_failure("OpenSSL_version", 0);
    }
    // SAFETY: non-NULL, static, NUL-terminated (above).
    unsafe { std::ffi::CStr::from_ptr(version) }.to_bytes()
}

/// `"AWS-LC " + AWSLC_VERSION_NUMBER_STRING` from the bindings.
fn bindings_version_matches(linked: &[u8]) -> bool {
    let number = sys::AWSLC_VERSION_NUMBER_STRING;
    let number = number.strip_suffix(&[0]).unwrap_or(number);
    linked.strip_prefix(b"AWS-LC ") == Some(number)
}

/// Start-up check 1 (module docs): abort unless the linked AWS-LC is exactly
/// the pinned vendored build.
fn check_linked_version() {
    let linked = linked_version();
    if linked != PINNED_AWS_LC_VERSION || !bindings_version_matches(linked) {
        let _ = writeln!(
            std::io::stderr(),
            "x1-mldsa-verify: linked {:?}, expected {:?}; refusing to verify with an unpinned \
             AWS-LC",
            String::from_utf8_lossy(linked),
            String::from_utf8_lossy(PINNED_AWS_LC_VERSION),
        );
        std::process::abort();
    }
}

/// Pinned known-answer vectors for one parameter set, sliced out of
/// `src/selfcheck/mldsa{44,65,87}.bin`, laid out as
/// `msg_valid (11) | msg_hints (32) | msg_norm (47) | pk_a | sig_valid |
/// sig_hints | pk_b | sig_norm` (all with an empty context).
struct SelfCheck {
    level: Level,
    bytes: &'static [u8],
}

const SELF_CHECK_MSG_LENS: [usize; 3] = [11, 32, 47];
const SELF_CHECK_MSGS_LEN: usize =
    SELF_CHECK_MSG_LENS[0] + SELF_CHECK_MSG_LENS[1] + SELF_CHECK_MSG_LENS[2];

const SELF_CHECKS: [SelfCheck; 3] = [
    SelfCheck {
        level: Level::MlDsa44,
        bytes: include_bytes!("selfcheck/mldsa44.bin"),
    },
    SelfCheck {
        level: Level::MlDsa65,
        bytes: include_bytes!("selfcheck/mldsa65.bin"),
    },
    SelfCheck {
        level: Level::MlDsa87,
        bytes: include_bytes!("selfcheck/mldsa87.bin"),
    },
];

// The vector files have exactly the layout `SelfCheck::cases` slices, so its
// `split_at`s cannot panic (checked at compile time; overflow here would be a
// compile error too).
const _: () = {
    let mut i = 0;
    while i < SELF_CHECKS.len() {
        let level = SELF_CHECKS[i].level;
        let expected =
            SELF_CHECK_MSGS_LEN + 2 * level.public_key_size() + 3 * level.signature_size();
        assert!(SELF_CHECKS[i].bytes.len() == expected);
        i += 1;
    }
};

/// `(what, public key, message, signature, expected verdict)`; empty context.
type SelfCheckCase = (
    &'static str,
    &'static [u8],
    &'static [u8],
    &'static [u8],
    bool,
);

impl SelfCheck {
    fn cases(&self) -> [SelfCheckCase; 3] {
        let (pk_len, sig_len) = (self.level.public_key_size(), self.level.signature_size());
        let (msg_valid, rest) = self.bytes.split_at(SELF_CHECK_MSG_LENS[0]);
        let (msg_hints, rest) = rest.split_at(SELF_CHECK_MSG_LENS[1]);
        let (msg_norm, rest) = rest.split_at(SELF_CHECK_MSG_LENS[2]);
        let (pk_a, rest) = rest.split_at(pk_len);
        let (sig_valid, rest) = rest.split_at(sig_len);
        let (sig_hints, rest) = rest.split_at(sig_len);
        let (pk_b, sig_norm) = rest.split_at(pk_len);
        [
            ("valid signature", pk_a, msg_valid, sig_valid, true),
            ("InvalidHintsEncoding", pk_a, msg_hints, sig_hints, false),
            ("InfinityNormViolation", pk_b, msg_norm, sig_norm, false),
        ]
    }
}

/// Start-up check 2 (module docs): known-answer self-check; aborts on any
/// wrong verdict. Runs inside `init`'s `Once`, so it calls `checked_verify`
/// directly (not `verify`, which would re-enter `init`).
fn self_check() {
    for check in &SELF_CHECKS {
        for (what, pk, msg, sig, expected) in check.cases() {
            if checked_verify(check.level, pk, msg, b"", sig) != expected {
                let _ = writeln!(
                    std::io::stderr(),
                    "x1-mldsa-verify: AWS-LC self-check failed: ML-DSA-{} {what} did not {}; \
                     aborting instead of producing verdicts other validators would not",
                    check.level.as_u8(),
                    if expected { "verify" } else { "reject" },
                );
                std::process::abort();
            }
        }
    }
}

fn clear_error_queue() {
    // SAFETY: no arguments, no preconditions; empties the calling thread's
    // AWS-LC error queue.
    unsafe { sys::ERR_clear_error() }
}

/// Failure of the start-up checks only: best-effort message to stderr (a
/// failed write is ignored), then abort -- no unwinding.
#[cold]
fn startup_failure(step: &str, detail: u64) -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "x1-mldsa-verify: AWS-LC start-up failure in {step} ({detail:#x}); aborting"
    );
    std::process::abort()
}

/// Unexpected AWS-LC failures since start-up (`crate::unexpected_failure_count`).
static UNEXPECTED_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Log the first this-many unexpected failures, then only every power of two.
const UNEXPECTED_FAILURE_LOG_ALL: u64 = 16;

pub(crate) fn unexpected_failure_count() -> u64 {
    UNEXPECTED_FAILURES.load(Ordering::Relaxed)
}

/// Unexpected (node-local) AWS-LC failure during a verification: the
/// signature is rejected, counted and logged, rate-limited (see module
/// docs). Never aborts.
#[cold]
fn unexpected_failure(level: Level, step: &str, detail: u64) -> bool {
    let count = UNEXPECTED_FAILURES
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    if count <= UNEXPECTED_FAILURE_LOG_ALL || count.is_power_of_two() {
        log::error!(
            "x1-mldsa-verify: unexpected AWS-LC failure in {step} ({detail:#x}) verifying an \
             ML-DSA-{} signature; treated as an invalid signature ({count} since start-up; this \
             node's verdict may differ from the cluster's, see docs/mldsa/rollout.md)",
            level.as_u8()
        );
    }
    false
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
/// `false`; so is an unexpected AWS-LC failure (logged).
pub(crate) fn verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // Re-check what `crate::verify` already checked: this module never
    // relies on its caller for the lengths it passes to C, and the
    // reject classification above assumes these hold.
    if public_key.len() != level.public_key_size()
        || signature.len() != level.signature_size()
        || context.len() > MAX_CONTEXT_LEN
    {
        return false;
    }
    init();
    checked_verify(level, public_key, message, context, signature)
}

/// `verify_inner` with the error queue cleared before (so the classification
/// only sees what this verification queued) and after (so nothing leaks to
/// the next call). Lengths must already be checked.
fn checked_verify(
    level: Level,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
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
    // NULL cannot be input-dependent here (module docs): unexpected failure.
    let Some(pkey) = ptr::NonNull::new(pkey).map(PKey) else {
        return unexpected_failure(level, "EVP_PKEY_pqdsa_new_raw_public_key", 0);
    };

    // SAFETY: no arguments; returns a new context or NULL on allocation
    // failure.
    let md = unsafe { sys::EVP_MD_CTX_new() };
    let Some(md) = ptr::NonNull::new(md).map(MdCtx) else {
        return unexpected_failure(level, "EVP_MD_CTX_new", 0);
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
        return unexpected_failure(level, "EVP_DigestVerifyInit", rc as u64);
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
        return unexpected_failure(
            level,
            "EVP_PKEY_CTX_set1_signature_context_string",
            rc as u64,
        );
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
                unexpected_failure(level, "EVP_DigestVerify", u64::from(first))
            }
        }
        other => unexpected_failure(level, "EVP_DigestVerify", other as u64),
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
    /// failure: they must REJECT (return false).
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
    /// changed this, this test fails (instead of validators logging unexpected failures). Covers
    /// all three parameter sets and every kind of invalid signature: garbage,
    /// a malformed hint encoding, an `‖z‖∞` bound violation, plus a valid
    /// signature over the wrong message and a valid one with the wrong
    /// context.
    #[test]
    fn invalid_signature_error_code() {
        init();
        let expect_reject = |level: Level, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| {
            clear_error_queue();
            assert!(!verify_inner(level, pk, msg, ctx, sig));
            // SAFETY: no arguments; peeks this thread's error queue.
            let (first, last) = unsafe { (sys::ERR_peek_error(), sys::ERR_peek_last_error()) };
            assert_eq!(first, INVALID_SIGNATURE_ERROR, "ML-DSA-{}", level.as_u8());
            assert_eq!(last, INVALID_SIGNATURE_ERROR, "ML-DSA-{}", level.as_u8());
            clear_error_queue();
        };
        for check in &SELF_CHECKS {
            let level = check.level;
            let pk = vec![0x11u8; level.public_key_size()];
            let sig = vec![0x22u8; level.signature_size()];
            expect_reject(level, &pk, b"m", b"ctx", &sig);
            let [valid, hints, norm] = check.cases();
            for (what, pk, msg, sig, expected) in [hints, norm] {
                assert!(!expected, "{what}");
                expect_reject(level, pk, msg, b"", sig);
            }
            let (_, pk, msg, sig, expected) = valid;
            assert!(expected);
            expect_reject(level, pk, b"another message", b"", sig);
            expect_reject(level, pk, msg, b"x1-mldsa-account-v1", sig);
        }
    }

    /// The pinned self-check vectors give the expected verdicts through the
    /// public path too (this is what `init` checks at start-up).
    #[test]
    fn self_check_vectors() {
        for check in &SELF_CHECKS {
            for (what, pk, msg, sig, expected) in check.cases() {
                assert_eq!(verify(check.level, pk, msg, b"", sig), expected, "{what}");
            }
        }
    }

    /// An unexpected AWS-LC failure is a rejection, never an abort.
    #[test]
    fn unexpected_failure_rejects() {
        let before = crate::unexpected_failure_count();
        for level in Level::ALL {
            assert!(!unexpected_failure(level, "EVP_DigestVerify", 0x1234));
        }
        // Counted (tests run in parallel, so at least these three).
        assert!(crate::unexpected_failure_count().saturating_sub(before) >= 3);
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

    /// The linked AWS-LC is the vendored, symbol-prefixed build that
    /// aws-lc-sys =0.47.0 pins (AWS-LC 5.12.0), not some other libcrypto: the
    /// runtime version string of the library actually linked (resolved through
    /// the `aws_lc_0_47_0_` prefixed symbol) must equal the one the bindings
    /// were generated for.
    #[test]
    fn linked_aws_lc_is_the_pinned_vendored_build() {
        // (`init` enforces the same at start-up, aborting on a mismatch.)
        let linked = linked_version();
        assert_eq!(linked, PINNED_AWS_LC_VERSION);
        assert!(bindings_version_matches(linked));
        let bindings_version =
            std::ffi::CStr::from_bytes_with_nul(sys::AWSLC_VERSION_NUMBER_STRING).unwrap();
        assert_eq!(bindings_version.to_str().unwrap(), "5.12.0");
        assert!(!bindings_version_matches(b"AWS-LC 5.12.1"));
        assert!(!bindings_version_matches(b"OpenSSL 3.0.0"));
    }
}
