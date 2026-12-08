//! Times identity-key signing (RustCrypto `ml-dsa`, deterministic) and
//! verification (AWS-LC through `x1-mldsa-verify`) on this machine.
//!
//! cargo run --release -p x1-mldsa-identity --example identity_bench [iterations]

use {
    solana_pubkey::Pubkey,
    std::time::Instant,
    x1_mldsa_identity::{
        Level, MlDsaIdentityBinding, MlDsaIdentityCache, MlDsaIdentityKeypair, SlotRootSignature,
        chunks,
    },
};

fn per_op(n: u32, f: impl FnMut()) -> u128 {
    let mut f = f;
    let start = Instant::now();
    for _ in 0..n {
        f();
    }
    start
        .elapsed()
        .as_nanos()
        .checked_div(u128::from(n))
        .unwrap_or_default()
}

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    println!("backend: {}", x1_mldsa_verify::init());
    for level in [Level::MlDsa87, Level::MlDsa44] {
        let key = MlDsaIdentityKeypair::from_seed(level, &[1; 32]).unwrap();
        let leader = Pubkey::new_unique();
        let mut slot = 0u64;
        let sign_ns = per_op(n, || {
            slot = slot.wrapping_add(1);
            std::hint::black_box(SlotRootSignature::sign(&key, leader, slot, [9; 32]));
        });
        let sig = SlotRootSignature::sign(&key, leader, 1, [9; 32]);
        let verify_ns = per_op(n, || {
            sig.verify_with_key(level, key.public_key()).unwrap();
        });
        let binding = MlDsaIdentityBinding::new(leader, &key, 1);
        let encoded = binding.encode();
        let parts = chunks::split(&encoded, 1).unwrap();
        let mut t = 1u64;
        let binding_ns = per_op(n, || {
            t = t.wrapping_add(1);
            let mut cache = MlDsaIdentityCache::new();
            cache.insert_chunks(&leader, &parts).unwrap();
        });
        let _ = t;
        println!(
            "ML-DSA-{}: slot-root sign {} ns, slot-root verify {} ns, binding assemble+decode+verify \
             {} ns, binding {} B in {} chunks, slot signature {} B",
            level.as_u8(),
            sign_ns,
            verify_ns,
            binding_ns,
            encoded.len(),
            parts.len(),
            SlotRootSignature::encoded_len(level),
        );
    }
}
