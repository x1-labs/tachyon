//! ML-DSA verify microbenchmark through `x1-mldsa-verify` (whichever backend
//! is compiled in), with the Ed25519 precompile measured in the same run as an
//! anchor.
//!
//! ```text
//! cargo run --release -p agave-precompiles --example mldsa_verify_bench            # AWS-LC
//! cargo run --release -p agave-precompiles --example mldsa_verify_bench \
//!     --features x1-mldsa-verify/rustcrypto                                       # RustCrypto
//! ```
//!
//! Each row: 64 distinct keys/signatures cycled, `ROUNDS` timed batches of 64
//! verifies; the per-verify median and minimum over the batches are printed.
#![allow(clippy::arithmetic_side_effects)]

use {
    agave_feature_set::FeatureSet,
    ed25519_dalek::Signer as _,
    ml_dsa::{KeyExport, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey},
    solana_ed25519_program::new_ed25519_instruction_with_signature,
    std::{hint::black_box, time::Instant},
    x1_mldsa_program::{MlDsaParameterSet, new_mldsa_instruction_with_signature},
    x1_mldsa_verify::{BACKEND, Level},
};

const KEYS: usize = 64;
const ROUNDS: usize = 60;
const ACCOUNT_CONTEXT: &[u8] = b"x1-mldsa-account-v1";

fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Case {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn mldsa_cases<P: MlDsaParams>(msg_len: usize, ctx: &[u8]) -> Vec<Case> {
    (0..KEYS)
        .map(|i| {
            let seed: [u8; 32] = bytes(i as u64 + 1, 32).try_into().unwrap();
            let sk = SigningKey::<P>::from_seed(&seed.into());
            let msg = bytes(i as u64 + 1000, msg_len);
            let sig = sk
                .expanded_key()
                .sign_deterministic(&msg, ctx)
                .unwrap()
                .encode()
                .to_vec();
            Case {
                pk: sk.as_ref().to_bytes().to_vec(),
                msg,
                sig,
            }
        })
        .collect()
}

/// Times `ROUNDS` batches of `KEYS` calls of `f(i)`; returns (median, min) µs
/// per call.
fn time(mut f: impl FnMut(usize)) -> (f64, f64) {
    for i in 0..KEYS {
        f(i); // warm-up
    }
    let mut per_op: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let start = Instant::now();
            for i in 0..KEYS {
                f(i);
            }
            start.elapsed().as_secs_f64() * 1e6 / KEYS as f64
        })
        .collect();
    per_op.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (per_op[ROUNDS / 2], per_op[0])
}

fn row(name: &str, (median, min): (f64, f64)) {
    println!("{BACKEND:>10}  {name:<44} median {median:8.1} us   min {min:8.1} us");
}

fn main() {
    let feature_set = FeatureSet::all_enabled();

    // Ed25519 precompile anchor (32-byte message), same run.
    let ed_ixs: Vec<_> = (0..KEYS)
        .map(|i| {
            let secret =
                ed25519_dalek::SecretKey::from_bytes(&bytes(i as u64 + 7, 32)).unwrap();
            let public: ed25519_dalek::PublicKey = (&secret).into();
            let keypair = ed25519_dalek::Keypair { secret, public };
            let msg = bytes(i as u64 + 2000, 32);
            let sig = keypair.sign(&msg).to_bytes();
            new_ed25519_instruction_with_signature(&msg, &sig, &keypair.public.to_bytes())
        })
        .collect();
    let ed_anchor = time(|i| {
        let ix = &ed_ixs[i];
        agave_precompiles::ed25519::verify(&ix.data, &[&ix.data], &feature_set).unwrap();
    });
    row("ed25519 precompile verify (32 B msg)", ed_anchor);

    // x1_mldsa_verify::verify, 32-byte message, empty context.
    for (level, cases) in [
        (Level::MlDsa44, mldsa_cases::<MlDsa44>(32, b"")),
        (Level::MlDsa65, mldsa_cases::<MlDsa65>(32, b"")),
        (Level::MlDsa87, mldsa_cases::<MlDsa87>(32, b"")),
    ] {
        let t = time(|i| {
            let c = &cases[i];
            black_box(x1_mldsa_verify::verify(level, &c.pk, &c.msg, b"", &c.sig)).unwrap();
        });
        row(&format!("ML-DSA-{} verify (32 B msg, empty ctx)", level.as_u8()), t);

        // Same through the precompile (instruction parsing included).
        let parameter_set = MlDsaParameterSet::from_u8(level.as_u8()).unwrap();
        let ixs: Vec<_> = cases
            .iter()
            .map(|c| {
                new_mldsa_instruction_with_signature(parameter_set, &c.msg, &c.sig, &c.pk, b"")
                    .unwrap()
            })
            .collect();
        let t = time(|i| {
            let ix = &ixs[i];
            agave_precompiles::mldsa::verify(&ix.data, &[&ix.data], &feature_set).unwrap();
        });
        row(&format!("ML-DSA-{} precompile verify (32 B msg)", level.as_u8()), t);
    }

    // Native-account signer shape: ML-DSA-44, account context, 4,000-byte
    // message (`x1_mldsa_account::verify_mldsa_44`).
    let cases = mldsa_cases::<MlDsa44>(4000, ACCOUNT_CONTEXT);
    let t = time(|i| {
        let c = &cases[i];
        assert!(black_box(x1_mldsa_account::verify_mldsa_44(
            &c.pk, &c.msg, &c.sig
        )));
    });
    row("ML-DSA-44 account path (ctx, 4000 B msg)", t);

    // Ed25519 over the same 4,000-byte message.
    let ed_ixs: Vec<_> = (0..KEYS)
        .map(|i| {
            let secret =
                ed25519_dalek::SecretKey::from_bytes(&bytes(i as u64 + 7, 32)).unwrap();
            let public: ed25519_dalek::PublicKey = (&secret).into();
            let keypair = ed25519_dalek::Keypair { secret, public };
            let msg = bytes(i as u64 + 3000, 4000);
            let sig = keypair.sign(&msg).to_bytes();
            new_ed25519_instruction_with_signature(&msg, &sig, &keypair.public.to_bytes())
        })
        .collect();
    let t = time(|i| {
        let ix = &ed_ixs[i];
        agave_precompiles::ed25519::verify(&ix.data, &[&ix.data], &feature_set).unwrap();
    });
    row("ed25519 precompile verify (4000 B msg)", t);
    let t = time(|i| {
        let ix = &ed_ixs[i];
        agave_precompiles::ed25519::verify(&ix.data, &[&ix.data], &feature_set).unwrap();
    });
    let _ = t;
    // Repeat the 32-byte anchor at the end to show drift from box load.
    let ed_ixs32: Vec<_> = (0..KEYS)
        .map(|i| {
            let secret =
                ed25519_dalek::SecretKey::from_bytes(&bytes(i as u64 + 7, 32)).unwrap();
            let public: ed25519_dalek::PublicKey = (&secret).into();
            let keypair = ed25519_dalek::Keypair { secret, public };
            let msg = bytes(i as u64 + 2000, 32);
            let sig = keypair.sign(&msg).to_bytes();
            new_ed25519_instruction_with_signature(&msg, &sig, &keypair.public.to_bytes())
        })
        .collect();
    let t = time(|i| {
        let ix = &ed_ixs32[i];
        agave_precompiles::ed25519::verify(&ix.data, &[&ix.data], &feature_set).unwrap();
    });
    row("ed25519 precompile verify (32 B msg, again)", t);
}
