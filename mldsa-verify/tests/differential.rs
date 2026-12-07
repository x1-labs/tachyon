//! Differential tests: the compiled-in backend (`x1_mldsa_verify::BACKEND`)
//! must accept and reject exactly what RustCrypto `ml-dsa =0.1.2` (the
//! previous implementation, always compiled in here as the oracle) accepts and
//! rejects, on:
//!
//! (a) random valid signatures at 44/65/87, empty / random / 255-byte /
//!     native-account contexts, messages from 0 bytes to 4 KiB;
//! (b) tampered signatures (bit flips, malformed hint encodings, out-of-range
//!     `z`, challenge flips), tampered public keys / messages / contexts, wrong
//!     lengths, wrong parameter set, 255- and 256-byte contexts;
//! (c) NIST ACVP sigVer (external/pure) and Wycheproof verify vectors
//!     (`tests/data`, see `tests/data/README.md`).
//!
//! Run with `--nocapture` to see the counts. `X1_MLDSA_DIFF_ITERS` scales the
//! number of random keys per parameter set (default 24).
#![allow(clippy::arithmetic_side_effects)]

use {
    ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, KeyExport, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
        Signature, SigningKey, VerifyingKey,
    },
    serde_json::Value,
    std::sync::atomic::{AtomicUsize, Ordering},
    x1_mldsa_verify::{BACKEND, Error, Level, verify},
};

/// The native-account signing context (`x1_mldsa_account::SIGNING_CONTEXT`).
const ACCOUNT_CONTEXT: &[u8] = b"x1-mldsa-account-v1";

// ---------------------------------------------------------------- oracle

fn oracle_one<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<P>::decode(&pk).verify_with_context(msg, ctx, &sig)
}

/// RustCrypto `ml-dsa =0.1.2`, called exactly as tachyon did before
/// `x1-mldsa-verify` existed.
fn oracle(level: Level, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match level {
        Level::MlDsa44 => oracle_one::<MlDsa44>(pk, msg, ctx, sig),
        Level::MlDsa65 => oracle_one::<MlDsa65>(pk, msg, ctx, sig),
        Level::MlDsa87 => oracle_one::<MlDsa87>(pk, msg, ctx, sig),
    }
}

static CHECKED: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);

/// Assert backend == oracle on one input; returns the (common) verdict.
#[track_caller]
fn check(what: &str, level: Level, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let got = verify(level, pk, msg, ctx, sig);
    let want = oracle(level, pk, msg, ctx, sig);
    assert_eq!(
        got.is_ok(),
        want,
        "{BACKEND} vs RustCrypto disagree on {what} (level {}, pk {} B, msg {} B, ctx {} B, sig \
         {} B): backend {got:?}, oracle {want}",
        level.as_u8(),
        pk.len(),
        msg.len(),
        ctx.len(),
        sig.len(),
    );
    CHECKED.fetch_add(1, Ordering::Relaxed);
    if want {
        ACCEPTED.fetch_add(1, Ordering::Relaxed);
    }
    want
}

// ---------------------------------------------------------------- helpers

/// SplitMix64: a deterministic, dependency-free PRNG (reproducible failures).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn seed(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
}

fn sign_one<P: MlDsaParams>(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = SigningKey::<P>::from_seed(&(*seed).into());
    let pk = sk.as_ref().to_bytes().to_vec();
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .unwrap()
        .encode()
        .to_vec();
    (pk, sig)
}

fn sign(level: Level, seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match level {
        Level::MlDsa44 => sign_one::<MlDsa44>(seed, msg, ctx),
        Level::MlDsa65 => sign_one::<MlDsa65>(seed, msg, ctx),
        Level::MlDsa87 => sign_one::<MlDsa87>(seed, msg, ctx),
    }
}

/// FIPS 204 signature layout: c~ (λ/4 bytes) || z (ℓ·32·(1+bitlen(γ1−1)) bytes)
/// || h (ω + k bytes).
struct Layout {
    c_tilde: usize,
    z: usize,
    omega: usize,
    k: usize,
}

fn layout(level: Level) -> Layout {
    match level {
        Level::MlDsa44 => Layout {
            c_tilde: 32,
            z: 4 * 576,
            omega: 80,
            k: 4,
        },
        Level::MlDsa65 => Layout {
            c_tilde: 48,
            z: 5 * 640,
            omega: 55,
            k: 6,
        },
        Level::MlDsa87 => Layout {
            c_tilde: 64,
            z: 7 * 640,
            omega: 75,
            k: 8,
        },
    }
}

fn iters() -> usize {
    std::env::var("X1_MLDSA_DIFF_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24)
}

// ---------------------------------------------------------------- (a) + (b)

/// Tampered variants of one valid (pk, msg, ctx, sig). Nothing is assumed
/// about each verdict: the oracle decides and the backend must agree. Returns
/// the number of variants compared.
fn tamper(rng: &mut Rng, level: Level, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> usize {
    let lay = layout(level);
    assert_eq!(lay.c_tilde + lay.z + lay.omega + lay.k, sig.len());
    let h = lay.c_tilde + lay.z; // start of the hint section
    let mut n = 0;
    let mut extra = 0;
    let mut run = |what: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| {
        check(what, level, pk, msg, ctx, sig);
        n += 1;
    };

    // Random single-bit flips anywhere in the signature, and in each section.
    for (what, lo, hi) in [
        ("sig bit flip", 0, sig.len()),
        ("c~ bit flip", 0, lay.c_tilde),
        ("z bit flip", lay.c_tilde, h),
        ("hint bit flip", h, sig.len()),
    ] {
        for _ in 0..4 {
            let mut s = sig.to_vec();
            let i = lo + rng.below(hi - lo);
            s[i] ^= 1 << rng.below(8);
            run(what, pk, msg, ctx, &s);
        }
    }
    // ‖z‖∞ out of range: saturate a z coefficient's bytes.
    for _ in 0..2 {
        let mut s = sig.to_vec();
        let i = lay.c_tilde + rng.below(lay.z - 8);
        s[i..i + 8].fill(0xff);
        run("z out of range (0xff)", pk, msg, ctx, &s);
        let mut s = sig.to_vec();
        s[i..i + 8].fill(0x00);
        run("z boundary (0x00)", pk, msg, ctx, &s);
    }
    // Malformed hint encodings (FIPS 204 HintBitUnpack, Alg. 21).
    {
        // cumulative count > ω
        let mut s = sig.to_vec();
        s[h + lay.omega] = (lay.omega + 1) as u8;
        run("hint count > omega", pk, msg, ctx, &s);
        // counts not monotone
        let mut s = sig.to_vec();
        let last = sig.len() - 1;
        s[last - 1] = s[last].wrapping_add(1);
        run("hint counts decreasing", pk, msg, ctx, &s);
        // all counts = ω (indices section must then be strictly increasing)
        let mut s = sig.to_vec();
        s[h + lay.omega..].fill(lay.omega as u8);
        run("hint counts all omega", pk, msg, ctx, &s);
        // non-zero padding after the last used index
        let mut s = sig.to_vec();
        s[h + lay.omega - 1] = 0xff;
        run("hint nonzero padding", pk, msg, ctx, &s);
        // indices of the first polynomial not strictly increasing
        let first = usize::from(sig[h + lay.omega]);
        if first >= 2 {
            let mut s = sig.to_vec();
            s.swap(h, h + 1);
            run("hint indices unordered", pk, msg, ctx, &s);
            let mut s = sig.to_vec();
            s[h + 1] = s[h];
            run("hint indices duplicated", pk, msg, ctx, &s);
        }
    }
    // Public key tampering (every pk of the right length decodes).
    for _ in 0..3 {
        let mut p = pk.to_vec();
        let i = rng.below(p.len());
        p[i] ^= 1 << rng.below(8);
        run("pk bit flip", &p, msg, ctx, sig);
    }
    // Message tampering.
    {
        let mut m = msg.to_vec();
        if m.is_empty() {
            m.push(0);
        } else {
            let i = rng.below(m.len());
            m[i] ^= 1 << rng.below(8);
        }
        run("msg bit flip", pk, &m, ctx, sig);
        let mut m = msg.to_vec();
        m.push(0);
        run("msg extended", pk, &m, ctx, sig);
        if !msg.is_empty() {
            run("msg truncated", pk, &msg[..msg.len() - 1], ctx, sig);
        }
    }
    // Context tampering, incl. "empty vs non-empty" and the 256-byte limit.
    {
        let mut c = ctx.to_vec();
        if c.is_empty() {
            run("ctx added", pk, msg, b"\0", sig);
        } else {
            let i = rng.below(c.len());
            c[i] ^= 1 << rng.below(8);
            run("ctx bit flip", pk, msg, &c, sig);
            run("ctx dropped", pk, msg, b"", sig);
        }
        let mut c = ctx.to_vec();
        c.resize(256, 0);
        run("ctx 256 bytes", pk, msg, &c, sig);
        let c = vec![0u8; 300];
        run("ctx 300 bytes", pk, msg, &c, sig);
    }
    // Wrong lengths.
    {
        run("sig truncated", pk, msg, ctx, &sig[..sig.len() - 1]);
        let mut s = sig.to_vec();
        s.push(0);
        run("sig extended", pk, msg, ctx, &s);
        run("sig empty", pk, msg, ctx, &[]);
        run("pk truncated", &pk[..pk.len() - 1], msg, ctx, sig);
        let mut p = pk.to_vec();
        p.push(0);
        run("pk extended", &p, msg, ctx, sig);
        run("pk empty", &[], msg, ctx, sig);
    }
    // Wrong parameter set for this (pk, sig).
    for other in Level::ALL {
        if other != level {
            check("wrong parameter set", other, pk, msg, ctx, sig);
            extra += 1;
        }
    }
    // All-zero / all-0xff well-sized garbage.
    run("zero sig", pk, msg, ctx, &vec![0u8; sig.len()]);
    run("0xff sig", pk, msg, ctx, &vec![0xffu8; sig.len()]);
    n + extra
}

#[test]
fn differential_random_and_tampered() {
    let mut rng = Rng(0x5831_4d4c_4453_4131); // "X1MLDSA1"
    let mut valid = 0;
    let mut tampered = 0;
    for level in Level::ALL {
        for i in 0..iters() {
            let ctx = match i % 5 {
                0 => Vec::new(),
                1 => ACCOUNT_CONTEXT.to_vec(),
                2 => vec![0xa5; 255],
                3 => {
                    let len = 1 + rng.below(255);
                    rng.bytes(len)
                }
                _ => {
                    let len = rng.below(32);
                    rng.bytes(len)
                }
            };
            let msg_len = match i % 4 {
                0 => 32,
                1 => 4096,
                2 => 0,
                _ => rng.below(4097),
            };
            let msg = rng.bytes(msg_len);
            let seed = rng.seed();
            let (pk, sig) = sign(level, &seed, &msg, &ctx);
            assert!(
                check("valid", level, &pk, &msg, &ctx, &sig),
                "valid signature rejected"
            );
            valid += 1;
            tampered += tamper(&mut rng, level, &pk, &msg, &ctx, &sig);
        }
    }
    eprintln!(
        "[{BACKEND}] random valid: {valid} accepted by both; tampered: {tampered} compared, all \
         agree"
    );
}

/// The native-account shape: ML-DSA-44, `x1-mldsa-account-v1`, ~4 KiB message.
#[test]
fn differential_account_path() {
    let mut rng = Rng(0x4143_434f_554e_5431); // "ACCOUNT1"
    let mut n = 0;
    for len in [0usize, 1, 3800, 4000, 4096] {
        let msg = rng.bytes(len);
        let (pk, sig) = sign(Level::MlDsa44, &rng.seed(), &msg, ACCOUNT_CONTEXT);
        assert!(check(
            "account valid",
            Level::MlDsa44,
            &pk,
            &msg,
            ACCOUNT_CONTEXT,
            &sig
        ));
        // Same signature with an empty / other context must fail on both.
        assert!(!check(
            "account empty ctx",
            Level::MlDsa44,
            &pk,
            &msg,
            b"",
            &sig
        ));
        assert!(!check(
            "account other ctx",
            Level::MlDsa44,
            &pk,
            &msg,
            b"x1-mldsa-account-v2",
            &sig
        ));
        n += 3 + tamper(&mut rng, Level::MlDsa44, &pk, &msg, ACCOUNT_CONTEXT, &sig);
    }
    eprintln!("[{BACKEND}] account path: {n} inputs compared, all agree");
}

#[test]
fn context_255_and_256() {
    for level in Level::ALL {
        let ctx255 = vec![0x5a; 255];
        let (pk, sig) = sign(level, &[1; 32], b"msg", &ctx255);
        assert_eq!(verify(level, &pk, b"msg", &ctx255, &sig), Ok(()));
        assert!(check("ctx 255", level, &pk, b"msg", &ctx255, &sig));
        let mut ctx256 = ctx255.clone();
        ctx256.push(0x5a);
        assert_eq!(
            verify(level, &pk, b"msg", &ctx256, &sig),
            Err(Error::ContextTooLong)
        );
        assert!(!check("ctx 256", level, &pk, b"msg", &ctx256, &sig));
    }
}

// ---------------------------------------------------------------- (c) vectors

fn hexd(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap()
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

#[test]
fn acvp_sigver_external_pure() {
    let v = load("acvp_sigver_external_pure.json");
    let (mut total, mut valid) = (0, 0);
    for t in v["tests"].as_array().unwrap() {
        let level = Level::from_u8(t["level"].as_u64().unwrap() as u8).unwrap();
        let expect = t["valid"].as_bool().unwrap();
        let what = format!("ACVP tc{} ({})", t["tcId"], t["reason"]);
        let got = check(
            &what,
            level,
            &hexd(&t["pk"]),
            &hexd(&t["msg"]),
            &hexd(&t["ctx"]),
            &hexd(&t["sig"]),
        );
        assert_eq!(got, expect, "{what}: expected {expect}");
        total += 1;
        valid += usize::from(expect);
    }
    assert_eq!(total, 45);
    eprintln!(
        "[{BACKEND}] ACVP sigVer external/pure: {total} vectors ({valid} valid, {} invalid), all \
         match expected",
        total - valid
    );
}

#[test]
fn wycheproof_verify() {
    let mut summary = Vec::new();
    for (level, file, count) in [
        (Level::MlDsa44, "wycheproof_mldsa_44_verify.json", 180),
        (Level::MlDsa65, "wycheproof_mldsa_65_verify.json", 210),
        (Level::MlDsa87, "wycheproof_mldsa_87_verify.json", 241),
    ] {
        let v = load(file);
        let (mut total, mut valid, mut invalid) = (0, 0, 0);
        for g in v["testGroups"].as_array().unwrap() {
            let pk = hexd(&g["publicKey"]);
            for t in g["tests"].as_array().unwrap() {
                let what = format!("Wycheproof {file} tc{} ({})", t["tcId"], t["comment"]);
                let got = check(
                    &what,
                    level,
                    &pk,
                    &hexd(&t["msg"]),
                    &hexd(&t["ctx"]),
                    &hexd(&t["sig"]),
                );
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(got, "{what}: expected valid");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(!got, "{what}: expected invalid");
                        invalid += 1;
                    }
                    other => panic!("{what}: unexpected result {other}"),
                }
                total += 1;
            }
        }
        assert_eq!(total, count, "{file}");
        summary.push(format!(
            "{}: {total} ({valid} valid, {invalid} invalid)",
            level.as_u8()
        ));
    }
    eprintln!(
        "[{BACKEND}] Wycheproof verify: {}, all match expected",
        summary.join("; ")
    );
}

#[test]
fn zz_totals() {
    // Runs last alphabetically in the single-threaded harness; with the default
    // multi-threaded harness it is just a best-effort summary.
    eprintln!(
        "[{BACKEND}] differential checks so far: {} ({} accepted)",
        CHECKED.load(Ordering::Relaxed),
        ACCEPTED.load(Ordering::Relaxed)
    );
}

// ---------------------------------------------------------------- dispatch

/// Reports (and, with `X1_MLDSA_EXPECT_PORTABLE=1`, asserts) which x86-64 SIMD
/// paths AWS-LC may dispatch to in this process. mldsa-native inside AWS-LC
/// picks its AVX2 backend iff `CRYPTO_is_AVX2_capable()`, i.e. bit 5 of
/// `OPENSSL_ia32cap_P[2]` (CPUID leaf 7 EBX); `OPENSSL_ia32cap` in the
/// environment masks it. Running the whole suite with
/// `OPENSSL_ia32cap='~0x0:~0xffffffffffffffff' X1_MLDSA_EXPECT_PORTABLE=1`
/// therefore differential-tests AWS-LC's portable C ML-DSA (no AVX2 / AVX-512 /
/// BMI) against RustCrypto.
#[cfg(all(feature = "aws-lc", target_arch = "x86_64"))]
#[test]
fn aws_lc_cpu_dispatch_probe() {
    unsafe extern "C" {
        // AWS-LC's capability vector (hidden visibility, resolvable in a static
        // link). Prefixed like every aws-lc-sys 0.47.0 symbol.
        #[link_name = "aws_lc_0_47_0_OPENSSL_ia32cap_P"]
        static IA32CAP: [u32; 4];
    }
    // Make sure the library (and its CPUID setup) is initialized.
    let (pk, sig) = sign(Level::MlDsa44, &[3; 32], b"probe", b"");
    assert_eq!(verify(Level::MlDsa44, &pk, b"probe", b"", &sig), Ok(()));
    // SAFETY: a plain `uint32_t[4]` written once during library init, which
    // has completed (the verify above); read by value.
    let cap = unsafe { std::ptr::addr_of!(IA32CAP).read_volatile() };
    let avx2 = cap[2] & (1 << 5) != 0;
    let avx512f = cap[2] & (1 << 16) != 0;
    let bmi2 = cap[2] & (1 << 8) != 0;
    eprintln!(
        "[{BACKEND}] AWS-LC dispatch: OPENSSL_ia32cap={:?} avx2={avx2} avx512f={avx512f} \
         bmi2={bmi2} -> ML-DSA {} path",
        std::env::var("OPENSSL_ia32cap").ok(),
        if avx2 { "AVX2" } else { "portable C" }
    );
    if std::env::var("X1_MLDSA_EXPECT_PORTABLE").as_deref() == Ok("1") {
        assert!(!avx2 && !avx512f && !bmi2, "SIMD not masked: {cap:x?}");
    }
}
