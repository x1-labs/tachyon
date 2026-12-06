//! Minimal, allocation-light ML-DSA-44 verifier (FIPS 204, pure ML-DSA,
//! Algorithms 3 and 8) for use inside an SBF program.
//!
//! Only verification is implemented; there is no secret data, so the code is
//! written for clarity and low stack use rather than constant time. Large
//! buffers live on the heap so that no SBF stack frame exceeds 4 KiB.
//!
//! Cross-checked against the `ml-dsa` crate (the implementation used by the
//! `MLDSASigVerify1111…` precompile) in the unit tests below.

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

type Poly = [u32; N];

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
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42.
fn ntt_inverse(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = Q - ZETAS[m];
            for j in start..start + len {
                let t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mul(*c, N_INV);
    }
}

/// Read `nbits` (<= 24) bits starting at bit `bitpos` of a little-endian bit
/// stream.
#[inline(always)]
fn get_bits(buf: &[u8], bitpos: usize, nbits: u32) -> u32 {
    let byte = bitpos / 8;
    let shift = (bitpos % 8) as u32;
    let mut v: u32 = 0;
    let needed = (shift + nbits).div_ceil(8) as usize;
    for i in 0..needed {
        v |= (buf[byte + i] as u32) << (8 * i as u32);
    }
    (v >> shift) & ((1u32 << nbits) - 1)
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
    let mut s = [0u8; 8];
    reader.read(&mut s);
    let signs = u64::from_le_bytes(s);
    out.fill(0);
    let mut byte = [0u8; 1];
    for (k, i) in (N - TAU..N).enumerate() {
        let j = loop {
            reader.read(&mut byte);
            if (byte[0] as usize) <= i {
                break byte[0] as usize;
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

/// Errors returned by [`verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Wrong public key, signature or context length.
    BadLength,
    /// Signature encoding is malformed (hint vector).
    Malformed,
    /// `||z||_inf >= gamma1 - beta`.
    NormCheck,
    /// Challenge mismatch: the signature does not verify.
    Mismatch,
}

/// ML-DSA-44 `Verify(pk, M, sig, ctx)` (FIPS 204 Algorithm 3, pure variant:
/// `M' = 0x00 || len(ctx) || ctx || M`).
pub fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    if public_key.len() != PUBLIC_KEY_SIZE
        || signature.len() != SIGNATURE_SIZE
        || context.len() > MAX_CONTEXT_LEN
    {
        return Err(VerifyError::BadLength);
    }
    let tr = public_key_hash(public_key);
    verify_with_tr(public_key, &tr, message, signature, context)
}

/// [`verify`] with a precomputed `tr = H(pk, 64)`.
pub fn verify_with_tr(
    public_key: &[u8],
    tr: &[u8; 64],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    if public_key.len() != PUBLIC_KEY_SIZE
        || signature.len() != SIGNATURE_SIZE
        || context.len() > MAX_CONTEXT_LEN
    {
        return Err(VerifyError::BadLength);
    }
    let rho = &public_key[..32];
    let t1_bytes = &public_key[32..];
    let c_tilde = &signature[..C_TILDE_BYTES];
    let z_bytes = &signature[C_TILDE_BYTES..C_TILDE_BYTES + L * Z_POLY_BYTES];
    let h_bytes = &signature[C_TILDE_BYTES + L * Z_POLY_BYTES..];

    // Hints.
    let mut hints: Box<[[bool; N]; K]> = Box::new([[false; N]; K]);
    hint_unpack(h_bytes, &mut hints).ok_or(VerifyError::Malformed)?;

    // z, norm check, NTT(z).
    let mut z_hat: Box<[Poly; L]> = Box::new([[0u32; N]; L]);
    for (p, poly) in z_hat.iter_mut().enumerate() {
        let bytes = &z_bytes[p * Z_POLY_BYTES..(p + 1) * Z_POLY_BYTES];
        for (i, c) in poly.iter_mut().enumerate() {
            let v = GAMMA1 - get_bits(bytes, 18 * i, 18) as i32;
            if v.abs() >= GAMMA1 - BETA {
                return Err(VerifyError::NormCheck);
            }
            *c = if v < 0 {
                (v + Q as i32) as u32
            } else {
                v as u32
            };
        }
        ntt(poly);
    }

    // mu = H(tr || M', 64).
    let mut mu = [0u8; 64];
    {
        let mut h = Shake256::default();
        h.update(tr);
        h.update(&[0u8, context.len() as u8]);
        h.update(context);
        h.update(message);
        h.finalize_xof().read(&mut mu);
    }

    // c_hat = NTT(SampleInBall(c_tilde)).
    let mut scratch: Box<[Poly; 3]> = Box::new([[0u32; N]; 3]);
    let [c_hat, acc, tmp] = &mut *scratch;
    sample_in_ball(c_tilde, c_hat);
    ntt(c_hat);

    // w'_approx = NTT^-1(A_hat * z_hat - c_hat * NTT(t1 * 2^d)), row by row,
    // then UseHint + w1Encode into the challenge hash input.
    let mut w1_hasher = Shake256::default();
    w1_hasher.update(&mu);
    let mut w1_enc = [0u8; W1_POLY_BYTES];
    for r in 0..K {
        acc.fill(0);
        for (s, zs) in z_hat.iter().enumerate() {
            expand_a_entry(rho, r as u8, s as u8, tmp);
            for i in 0..N {
                acc[i] = add(acc[i], mul(tmp[i], zs[i]));
            }
        }
        let t1 = &t1_bytes[r * T1_POLY_BYTES..(r + 1) * T1_POLY_BYTES];
        for (i, c) in tmp.iter_mut().enumerate() {
            *c = get_bits(t1, 10 * i, 10) << D;
        }
        ntt(tmp);
        for i in 0..N {
            acc[i] = sub(acc[i], mul(c_hat[i], tmp[i]));
        }
        ntt_inverse(acc);
        w1_enc.fill(0);
        for i in 0..N {
            let w1 = use_hint(hints[r][i], acc[i]);
            let bit = 6 * i;
            let v = (w1 as u16) << (bit % 8);
            w1_enc[bit / 8] |= v as u8;
            if bit % 8 > 2 {
                w1_enc[bit / 8 + 1] |= (v >> 8) as u8;
            }
        }
        w1_hasher.update(&w1_enc);
    }
    let mut c_tilde2 = [0u8; C_TILDE_BYTES];
    w1_hasher.finalize_xof().read(&mut c_tilde2);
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
