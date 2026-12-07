//! Minimal ML-DSA-44 verifier (FIPS 204, pure ML-DSA, Algorithms 3 and 8)
//! for use inside an SBF program.
//!
//! Only verification is implemented; there is no secret data, so the code is
//! written for low compute and low stack use rather than constant time. Large
//! buffers live on the heap so no SBF stack frame exceeds 4 KiB.
//!
//! # Key cache
//!
//! On SBF one Keccak-f\[1600\] permutation costs ~12.7k CU. Expanding the
//! public matrix `Â = ExpandA(rho)` needs ~80 of them (~1M CU) and
//! `tr = H(pk)` ~10 more, which together with the NTTs exceeds the 1.4M CU
//! transaction limit. Everything that depends only on the public key is
//! therefore precomputed once and stored next to the key (the vault's key cache, see [`crate::state`]):
//!
//! ```text
//! offset  size    field
//! 0       64      tr = H(pk, 64)
//! 64      4096    NTT(t1 * 2^d), 4 polys x 256 u32 le
//! 4160    16384   Â, 16 polys (row-major A[r][s]) x 256 u32 le
//! ```
//!
//! The cache is computed on chain from the stored key ([`precompute_tr_t1`],
//! [`precompute_a_row`]), never supplied by a client, so it needs no trust.
//! [`verify`] (no cache) builds it in memory and is used by the tests to
//! cross-check against the `ml-dsa` crate (the precompile's implementation).

use sha3::{
    Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// ML-DSA-44 public key size.
pub const PUBLIC_KEY_SIZE: usize = 1312;
/// ML-DSA-44 signature size.
pub const SIGNATURE_SIZE: usize = 2420;
/// Maximum FIPS 204 context length.
pub const MAX_CONTEXT_LEN: usize = 255;

const Q: u32 = 8_380_417;
const Q64: u64 = Q as u64;
const D: u32 = 13;
const K: usize = 4;
const L: usize = 4;
const TAU: usize = 39;
const GAMMA1: i32 = 1 << 17;
const GAMMA2: u32 = (Q - 1) / 88;
const BETA: i32 = 78; // tau * eta
const OMEGA: usize = 80;
const C_TILDE_BYTES: usize = 32; // lambda / 4
const T1_POLY_BYTES: usize = 320; // 256 * 10 bits
const Z_POLY_BYTES: usize = 576; // 256 * 18 bits
const W1_POLY_BYTES: usize = 192; // 256 * 6 bits
const N: usize = 256;
/// 256^-1 mod q.
const N_INV: u32 = 8_347_681;
const POLY_BYTES: usize = N * 4;

/// Cache offsets / sizes (see module docs).
pub const CACHE_TR: usize = 0;
pub const CACHE_T1: usize = 64;
pub const CACHE_A: usize = CACHE_T1 + K * POLY_BYTES;
pub const CACHE_LEN: usize = CACHE_A + K * L * POLY_BYTES;
/// Number of matrix rows ([`precompute_a_row`] steps).
pub const ROWS: usize = K;
/// Bytes of one cached matrix row.
pub const ROW_BYTES: usize = L * POLY_BYTES;

type Poly = [u32; N];

macro_rules! cu {
    ($l:expr) => {
        #[cfg(all(target_os = "solana", feature = "cu-trace"))]
        {
            solana_program::msg!($l);
            solana_program::log::sol_log_compute_units();
        }
    };
}

const fn pow_mod(base: u64, mut exp: u64) -> u32 {
    let mut result: u64 = 1;
    let mut b = base % Q64;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * b % Q64;
        }
        b = b * b % Q64;
        exp >>= 1;
    }
    result as u32
}

/// `zetas[k] = 1753^BitRev8(k) mod q`.
const ZETAS: [u32; N] = {
    let mut z = [0u32; N];
    let mut k = 0;
    while k < N {
        z[k] = pow_mod(1753, (k as u8).reverse_bits() as u64);
        k += 1;
    }
    z
};

#[inline(always)]
fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline(always)]
fn sub(a: u32, b: u32) -> u32 {
    if a >= b { a - b } else { a + Q - b }
}

#[inline(always)]
fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q64) as u32
}

/// FIPS 204 Algorithm 41.
fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        for block in w.chunks_exact_mut(2 * len) {
            m += 1;
            let z = ZETAS[m] as u64;
            let (lo, hi) = block.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = ((z * *b as u64) % Q64) as u32;
                *b = sub(*a, t);
                *a = add(*a, t);
            }
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42.
fn ntt_inverse(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        for block in w.chunks_exact_mut(2 * len) {
            m -= 1;
            let z = (Q - ZETAS[m]) as u64;
            let (lo, hi) = block.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *a;
                *a = add(t, *b);
                *b = ((z * sub(t, *b) as u64) % Q64) as u32;
            }
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mul(*c, N_INV);
    }
}

/// Decode a t1 polynomial (10-bit packed, 4 coefficients per 5 bytes).
fn unpack_t1(bytes: &[u8], out: &mut Poly) {
    for (c, b) in out.chunks_exact_mut(4).zip(bytes.chunks_exact(5)) {
        let (b0, b1, b2, b3, b4) = (
            b[0] as u32,
            b[1] as u32,
            b[2] as u32,
            b[3] as u32,
            b[4] as u32,
        );
        c[0] = b0 | ((b1 & 0x03) << 8);
        c[1] = (b1 >> 2) | ((b2 & 0x0f) << 6);
        c[2] = (b2 >> 4) | ((b3 & 0x3f) << 4);
        c[3] = (b3 >> 6) | (b4 << 2);
    }
}

/// Decode a z polynomial (18-bit packed, `gamma1 - v`, 4 coefficients per 9
/// bytes) into `[0, q)`, enforcing `||z||_inf < gamma1 - beta`.
fn unpack_z(bytes: &[u8], out: &mut Poly) -> Result<(), VerifyError> {
    const MASK: u32 = (1 << 18) - 1;
    for (c, b) in out.chunks_exact_mut(4).zip(bytes.chunks_exact(9)) {
        let v = [
            (b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16) & MASK,
            ((b[2] as u32) >> 2 | (b[3] as u32) << 6 | (b[4] as u32) << 14) & MASK,
            ((b[4] as u32) >> 4 | (b[5] as u32) << 4 | (b[6] as u32) << 12) & MASK,
            ((b[6] as u32) >> 6 | (b[7] as u32) << 2 | (b[8] as u32) << 10) & MASK,
        ];
        for (dst, v) in c.iter_mut().zip(v) {
            let z = GAMMA1 - v as i32;
            if z.abs() >= GAMMA1 - BETA {
                return Err(VerifyError::NormCheck);
            }
            *dst = if z < 0 {
                (z + Q as i32) as u32
            } else {
                z as u32
            };
        }
    }
    Ok(())
}

fn load_poly(bytes: &[u8], out: &mut Poly) {
    for (c, b) in out.iter_mut().zip(bytes.chunks_exact(4)) {
        *c = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    }
}

fn store_poly(p: &Poly, bytes: &mut [u8]) {
    for (c, b) in p.iter().zip(bytes.chunks_exact_mut(4)) {
        b.copy_from_slice(&c.to_le_bytes());
    }
}

/// FIPS 204 Algorithm 30 (RejNTTPoly) for `A[r][s]`, seeded with
/// `rho || s || r`.
fn expand_a_entry(rho: &[u8], r: u8, s: u8, out: &mut Poly) {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[s, r]);
    let mut reader = h.finalize_xof();
    let mut block = [0u8; 168];
    let mut j = 0;
    while j < N {
        reader.read(&mut block);
        for chunk in block.chunks_exact(3) {
            let v = chunk[0] as u32 | (chunk[1] as u32) << 8 | ((chunk[2] & 0x7f) as u32) << 16;
            if v < Q {
                out[j] = v;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
}

/// FIPS 204 Algorithm 29 (SampleInBall).
fn sample_in_ball(c_tilde: &[u8], out: &mut Poly) {
    let mut h = Shake256::default();
    h.update(c_tilde);
    let mut reader = h.finalize_xof();
    let mut buf = [0u8; 136];
    reader.read(&mut buf);
    let signs = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let mut pos = 8;
    out.fill(0);
    for (k, i) in (N - TAU..N).enumerate() {
        let j = loop {
            if pos == buf.len() {
                reader.read(&mut buf);
                pos = 0;
            }
            let b = buf[pos] as usize;
            pos += 1;
            if b <= i {
                break b;
            }
        };
        out[i] = out[j];
        out[j] = if (signs >> k) & 1 == 1 { Q - 1 } else { 1 };
    }
}

/// FIPS 204 Algorithm 36 (Decompose) followed by Algorithm 40 (UseHint).
#[inline(always)]
fn use_hint(hint: bool, r: u32) -> u32 {
    const TWO_G2: u32 = 2 * GAMMA2;
    const M: u32 = (Q - 1) / TWO_G2; // 44
    let mut r0 = (r % TWO_G2) as i32;
    if r0 > GAMMA2 as i32 {
        r0 -= TWO_G2 as i32;
    }
    let (r1, r0) = if (r as i32 - r0) as u32 == Q - 1 {
        (0u32, r0 - 1)
    } else {
        ((r as i32 - r0) as u32 / TWO_G2, r0)
    };
    if !hint {
        r1
    } else if r0 > 0 {
        (r1 + 1) % M
    } else {
        (r1 + M - 1) % M
    }
}

/// FIPS 204 Algorithm 21 (HintBitUnpack). Returns `None` if malformed.
fn hint_unpack(y: &[u8], h: &mut [[bool; N]; K]) -> Option<()> {
    let mut index = 0usize;
    for (i, row) in h.iter_mut().enumerate() {
        let end = y[OMEGA + i] as usize;
        if end < index || end > OMEGA {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            row[y[index] as usize] = true;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|b| *b != 0) {
        return None;
    }
    Some(())
}

/// `tr = H(pk, 64)`.
pub fn public_key_hash(public_key: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    let mut h = Shake256::default();
    h.update(public_key);
    h.finalize_xof().read(&mut tr);
    tr
}

/// Cache step 0: `tr` and `NTT(t1 * 2^d)` (~0.35M CU on SBF).
/// `BadLength` if the key is not 1312 bytes or the cache is shorter than
/// [`CACHE_A`].
pub fn precompute_tr_t1(public_key: &[u8], cache: &mut [u8]) -> Result<(), VerifyError> {
    if public_key.len() != PUBLIC_KEY_SIZE || cache.len() < CACHE_A {
        return Err(VerifyError::BadLength);
    }
    cache[CACHE_TR..CACHE_TR + 64].copy_from_slice(&public_key_hash(public_key));
    let mut p: Box<Poly> = Box::new([0u32; N]);
    for r in 0..K {
        unpack_t1(
            &public_key[32 + r * T1_POLY_BYTES..32 + (r + 1) * T1_POLY_BYTES],
            &mut p,
        );
        for c in p.iter_mut() {
            *c <<= D;
        }
        ntt(&mut p);
        let off = CACHE_T1 + r * POLY_BYTES;
        store_poly(&p, &mut cache[off..off + POLY_BYTES]);
    }
    Ok(())
}

/// Cache step `1 + r`: row `r` of `Â` (4 SHAKE128 expansions, ~0.25M CU).
/// `BadLength` if the key is not 1312 bytes, `r >= 4`, or the cache does not
/// reach the end of row `r`.
pub fn precompute_a_row(public_key: &[u8], r: usize, cache: &mut [u8]) -> Result<(), VerifyError> {
    if public_key.len() != PUBLIC_KEY_SIZE || r >= K || cache.len() < CACHE_A + (r + 1) * ROW_BYTES
    {
        return Err(VerifyError::BadLength);
    }
    let mut p: Box<Poly> = Box::new([0u32; N]);
    for s in 0..L {
        expand_a_entry(&public_key[..32], r as u8, s as u8, &mut p);
        let off = CACHE_A + (r * L + s) * POLY_BYTES;
        store_poly(&p, &mut cache[off..off + POLY_BYTES]);
    }
    Ok(())
}

/// Errors returned by [`verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Wrong public key, signature, cache or context length.
    BadLength,
    /// Signature encoding is malformed (hint vector).
    Malformed,
    /// `||z||_inf >= gamma1 - beta`.
    NormCheck,
    /// Challenge mismatch: the signature does not verify.
    Mismatch,
}

/// ML-DSA-44 `Verify(pk, M, sig, ctx)` (FIPS 204 Algorithm 3, pure variant:
/// `M' = 0x00 || len(ctx) || ctx || M`). Computes the key cache in memory.
pub fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    if public_key.len() != PUBLIC_KEY_SIZE {
        return Err(VerifyError::BadLength);
    }
    let mut cache = vec![0u8; CACHE_LEN];
    precompute_tr_t1(public_key, &mut cache)?;
    for r in 0..K {
        precompute_a_row(public_key, r, &mut cache)?;
    }
    verify_cached(&cache, message, signature, context)
}

/// [`verify`] using a key cache produced by [`precompute_tr_t1`] and
/// [`precompute_a_row`] for the public key.
pub fn verify_cached(
    cache: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    if cache.len() < CACHE_LEN
        || signature.len() != SIGNATURE_SIZE
        || context.len() > MAX_CONTEXT_LEN
    {
        return Err(VerifyError::BadLength);
    }
    cu!("start");
    let c_tilde = &signature[..C_TILDE_BYTES];
    let z_bytes = &signature[C_TILDE_BYTES..C_TILDE_BYTES + L * Z_POLY_BYTES];
    let h_bytes = &signature[C_TILDE_BYTES + L * Z_POLY_BYTES..];

    let mut hints: Box<[[bool; N]; K]> = Box::new([[false; N]; K]);
    hint_unpack(h_bytes, &mut hints).ok_or(VerifyError::Malformed)?;

    let mut z_hat: Box<[Poly; L]> = Box::new([[0u32; N]; L]);
    for (p, poly) in z_hat.iter_mut().enumerate() {
        unpack_z(&z_bytes[p * Z_POLY_BYTES..(p + 1) * Z_POLY_BYTES], poly)?;
        ntt(poly);
    }
    cu!("z+ntt");

    // mu = H(tr || M', 64).
    let mut mu = [0u8; 64];
    {
        let mut h = Shake256::default();
        h.update(&cache[CACHE_TR..CACHE_TR + 64]);
        h.update(&[0u8, context.len() as u8]);
        h.update(context);
        h.update(message);
        h.finalize_xof().read(&mut mu);
    }
    cu!("mu");

    let mut scratch: Box<[Poly; 3]> = Box::new([[0u32; N]; 3]);
    let [c_hat, acc, tmp] = &mut *scratch;
    sample_in_ball(c_tilde, c_hat);
    ntt(c_hat);
    cu!("c_hat");

    // w'_approx = NTT^-1(Â * ẑ - ĉ * NTT(t1 * 2^d)), row by row, then
    // UseHint + w1Encode into the challenge hash.
    let mut w1_hasher = Shake256::default();
    w1_hasher.update(&mu);
    let mut w1_enc = [0u8; W1_POLY_BYTES];
    for r in 0..K {
        acc.fill(0);
        for (s, zs) in z_hat.iter().enumerate() {
            let off = CACHE_A + (r * L + s) * POLY_BYTES;
            load_poly(&cache[off..off + POLY_BYTES], tmp);
            for ((a, x), z) in acc.iter_mut().zip(tmp.iter()).zip(zs.iter()) {
                *a = add(*a, mul(*x, *z));
            }
        }
        let off = CACHE_T1 + r * POLY_BYTES;
        load_poly(&cache[off..off + POLY_BYTES], tmp);
        for ((a, c), t) in acc.iter_mut().zip(c_hat.iter()).zip(tmp.iter()) {
            *a = sub(*a, mul(*c, *t));
        }
        ntt_inverse(acc);
        w1_enc.fill(0);
        for (i, (w, h)) in acc.iter().zip(hints[r].iter()).enumerate() {
            let w1 = use_hint(*h, *w);
            let bit = 6 * i;
            let v = (w1 as u16) << (bit % 8);
            w1_enc[bit / 8] |= v as u8;
            if bit % 8 > 2 {
                w1_enc[bit / 8 + 1] |= (v >> 8) as u8;
            }
        }
        w1_hasher.update(&w1_enc);
    }
    cu!("rows");
    let mut c_tilde2 = [0u8; C_TILDE_BYTES];
    w1_hasher.finalize_xof().read(&mut c_tilde2);
    cu!("done");
    if c_tilde2.as_slice() == c_tilde {
        Ok(())
    } else {
        Err(VerifyError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        ml_dsa::{KeyExport, MlDsa44, SigningKey},
        rand::{Rng, RngCore, SeedableRng},
    };

    fn keypair(seed: [u8; 32]) -> SigningKey<MlDsa44> {
        SigningKey::<MlDsa44>::from_seed(&seed.into())
    }

    fn sign(sk: &SigningKey<MlDsa44>, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        sk.expanded_key()
            .sign_deterministic(msg, ctx)
            .unwrap()
            .encode()
            .to_vec()
    }

    #[test]
    fn precompute_rejects_bad_lengths() {
        let pk = keypair([3; 32]).as_ref().to_bytes().to_vec();
        let mut c = vec![0u8; CACHE_LEN];
        assert_eq!(
            precompute_tr_t1(&pk[..1311], &mut c),
            Err(VerifyError::BadLength)
        );
        assert_eq!(
            precompute_tr_t1(&pk, &mut c[..CACHE_A - 1]),
            Err(VerifyError::BadLength)
        );
        assert_eq!(
            precompute_a_row(&pk, 4, &mut c),
            Err(VerifyError::BadLength)
        );
        assert_eq!(
            precompute_a_row(&pk, 1, &mut c[..CACHE_A + 2 * ROW_BYTES - 1]),
            Err(VerifyError::BadLength)
        );
        assert_eq!(precompute_tr_t1(&pk, &mut c), Ok(()));
        for r in 0..ROWS {
            assert_eq!(precompute_a_row(&pk, r, &mut c), Ok(()));
        }
    }

    #[test]
    fn ntt_roundtrip() {
        let mut p = [0u32; N];
        for (i, c) in p.iter_mut().enumerate() {
            *c = (i as u32 * 7919) % Q;
        }
        let orig = p;
        ntt(&mut p);
        ntt_inverse(&mut p);
        assert_eq!(p, orig);
    }

    #[test]
    fn matches_ml_dsa_crate() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(44);
        for round in 0..40 {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let sk = keypair(seed);
            let pk = sk.as_ref().to_bytes().to_vec();
            let mut msg = vec![0u8; rng.gen_range(0..300)];
            rng.fill_bytes(&mut msg);
            let ctx: Vec<u8> = if round % 3 == 0 {
                b"x1-ctx".to_vec()
            } else {
                vec![]
            };
            let sig = sign(&sk, &msg, &ctx);
            assert_eq!(verify(&pk, &msg, &sig, &ctx), Ok(()), "round {round}");

            // Wrong message.
            let mut bad = msg.clone();
            bad.push(1);
            assert!(verify(&pk, &bad, &sig, &ctx).is_err());
            // Wrong context.
            assert!(verify(&pk, &msg, &sig, b"other").is_err());
            // Flipped signature bit (anywhere).
            let mut bad_sig = sig.clone();
            let idx = rng.gen_range(0..SIGNATURE_SIZE);
            bad_sig[idx] ^= 1 << rng.gen_range(0..8);
            assert!(
                verify(&pk, &msg, &bad_sig, &ctx).is_err(),
                "round {round} idx {idx}"
            );
            // Wrong key.
            let other = keypair([round as u8; 32]).as_ref().to_bytes().to_vec();
            assert!(verify(&other, &msg, &sig, &ctx).is_err());
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let sk = keypair([1; 32]);
        let pk = sk.as_ref().to_bytes().to_vec();
        let sig = sign(&sk, b"m", b"");
        assert_eq!(
            verify(&pk[1..], b"m", &sig, b""),
            Err(VerifyError::BadLength)
        );
        assert_eq!(
            verify(&pk, b"m", &sig[1..], b""),
            Err(VerifyError::BadLength)
        );
        assert_eq!(
            verify(&pk, b"m", &sig, &[0u8; 256]),
            Err(VerifyError::BadLength)
        );
    }

    #[test]
    fn rejects_malformed_hints() {
        let sk = keypair([2; 32]);
        let pk = sk.as_ref().to_bytes().to_vec();
        let sig = sign(&sk, b"m", b"");
        let hint_start = SIGNATURE_SIZE - (OMEGA + K);
        // Counter larger than omega.
        let mut bad = sig.clone();
        bad[hint_start + OMEGA] = (OMEGA + 1) as u8;
        assert!(verify(&pk, b"m", &bad, b"").is_err());
        // Non-zero padding after the last hint.
        let mut bad = sig.clone();
        let used = bad[SIGNATURE_SIZE - 1] as usize;
        if used < OMEGA {
            bad[hint_start + OMEGA - 1] = 1;
            assert_eq!(verify(&pk, b"m", &bad, b""), Err(VerifyError::Malformed));
        }
    }
}
