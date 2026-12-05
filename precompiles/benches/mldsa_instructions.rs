#![feature(test)]

extern crate test;
use {
    agave_feature_set::FeatureSet,
    agave_precompiles::mldsa::verify,
    ml_dsa::{KeyExport, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey},
    rand::Rng,
    solana_instruction::Instruction,
    test::Bencher,
    x1_mldsa_program::{MlDsaParameterSet, new_mldsa_instruction_with_signature},
};

// ML-DSA signing is slow compared to ed25519, keep the pool smaller.
const IX_COUNT: u16 = 256;

fn create_test_instructions<P: MlDsaParams>(
    parameter_set: MlDsaParameterSet,
    message_length: u16,
) -> Vec<Instruction> {
    let mut rng = rand::rng();
    (0..IX_COUNT)
        .map(|_| {
            let seed: [u8; 32] = rand::random();
            let signing_key = SigningKey::<P>::from_seed(&seed.into());
            let message: Vec<u8> = (0..message_length)
                .map(|_| rng.random_range(0..255))
                .collect();
            let signature = signing_key
                .expanded_key()
                .sign_deterministic(&message, b"")
                .unwrap()
                .encode();
            let public_key = signing_key.as_ref().to_bytes();
            new_mldsa_instruction_with_signature(
                parameter_set,
                &message,
                &signature,
                &public_key,
                b"",
            )
            .unwrap()
        })
        .collect()
}

fn bench<P: MlDsaParams>(b: &mut Bencher, parameter_set: MlDsaParameterSet, message_length: u16) {
    let feature_set = FeatureSet::all_enabled();
    let ixs = create_test_instructions::<P>(parameter_set, message_length);
    let mut ix_iter = ixs.iter().cycle();
    b.iter(|| {
        let instruction = ix_iter.next().unwrap();
        verify(&instruction.data, &[&instruction.data], &feature_set).unwrap();
    });
}

#[bench]
fn bench_mldsa44_len_032(b: &mut Bencher) {
    bench::<MlDsa44>(b, MlDsaParameterSet::MlDsa44, 32);
}

#[bench]
fn bench_mldsa44_len_256(b: &mut Bencher) {
    bench::<MlDsa44>(b, MlDsaParameterSet::MlDsa44, 256);
}

#[bench]
fn bench_mldsa44_len_32k(b: &mut Bencher) {
    bench::<MlDsa44>(b, MlDsaParameterSet::MlDsa44, 32 * 1024);
}

#[bench]
fn bench_mldsa65_len_032(b: &mut Bencher) {
    bench::<MlDsa65>(b, MlDsaParameterSet::MlDsa65, 32);
}

#[bench]
fn bench_mldsa87_len_032(b: &mut Bencher) {
    bench::<MlDsa87>(b, MlDsaParameterSet::MlDsa87, 32);
}
