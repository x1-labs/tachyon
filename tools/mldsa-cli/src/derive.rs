//! Address derivations from `notes/INTERFACES.md` ("Hash / address
//! derivation", native address v2 from "ROUND-2 FIX"). Domain-separated so a vault PDA and a native ML-DSA account
//! address never coincide in meaning.

use {
    sha2::{Digest, Sha256},
    solana_pubkey::Pubkey,
};

/// ML-DSA vault program id (agent C).
pub const VAULT_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm");
/// First PDA seed of a vault.
pub const VAULT_SEED_PREFIX: &[u8] = b"mldsa-vault";
/// Domain separator of the native ML-DSA account address (v2: off-curve grind).
pub const NATIVE_ADDRESS_DOMAIN: &[u8] = b"x1-mldsa-account-v2";

/// `sha256(parameter_set_byte || mldsa_pubkey)`, the second vault PDA seed.
pub fn vault_seed_hash(parameter_set: u8, mldsa_pubkey: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([parameter_set]);
    h.update(mldsa_pubkey);
    h.finalize().into()
}

/// Vault PDA: seeds `[b"mldsa-vault", sha256(parameter_set || pubkey)]`
/// under [`VAULT_PROGRAM_ID`] (or `program_id`, if given).
pub fn vault_pda_with_program(
    program_id: &Pubkey,
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> (Pubkey, u8) {
    let hash = vault_seed_hash(parameter_set, mldsa_pubkey);
    Pubkey::find_program_address(&[VAULT_SEED_PREFIX, &hash], program_id)
}

/// Vault PDA under the fixed vault program id.
pub fn vault_pda(parameter_set: u8, mldsa_pubkey: &[u8]) -> (Pubkey, u8) {
    vault_pda_with_program(&VAULT_PROGRAM_ID, parameter_set, mldsa_pubkey)
}

/// Public-key length of an ML-DSA parameter set byte (44 / 65 / 87).
pub fn mldsa_public_key_len(parameter_set: u8) -> Option<usize> {
    match parameter_set {
        44 => Some(1312),
        65 => Some(1952),
        87 => Some(2592),
        _ => None,
    }
}

/// Native ML-DSA account address v2 (INTERFACES.md "ROUND-2 FIX"):
///
/// ```text
/// for bump in 255..=0:
///     h = sha256(b"x1-mldsa-account-v2" || parameter_set || pubkey || [bump])
///     if h is not an Ed25519 point: return (h, bump)
/// ```
///
/// Off-curve, so no Ed25519 secret key (classical or quantum-recovered) can
/// ever sign for the address. Native accounts support ML-DSA-44 and ML-DSA-87
/// (ML-DSA-65 is not a native scheme), so this requires `parameter_set` 44
/// with a 1312-byte key or 87 with a 2592-byte key. It fails only for a bad
/// input or if all 256 candidates are on the curve (probability ~2^-256).
pub fn native_address_with_bump(
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> anyhow::Result<(Pubkey, u8)> {
    check_native_key(parameter_set, mldsa_pubkey)?;
    native_address_grind_unchecked(parameter_set, mldsa_pubkey).ok_or_else(|| {
        anyhow::anyhow!("every native address candidate is on the Ed25519 curve; key unusable")
    })
}

/// Native ML-DSA account address v2 (see [`native_address_with_bump`]).
pub fn native_address(parameter_set: u8, mldsa_pubkey: &[u8]) -> anyhow::Result<Pubkey> {
    native_address_with_bump(parameter_set, mldsa_pubkey).map(|(a, _)| a)
}

/// The raw v2 grind with **no input validation** (any parameter-set byte, any
/// key length). Only for cross-implementation vectors and tests: funds sent to
/// an address derived from anything but an ML-DSA-44/87 key can never be spent.
pub fn native_address_grind_unchecked(
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> Option<(Pubkey, u8)> {
    grind_native_address(parameter_set, mldsa_pubkey, |p| p.is_on_curve())
}

/// The grind with an injectable on-curve predicate (tests exercise the
/// rejection path with it).
pub(crate) fn grind_native_address(
    parameter_set: u8,
    mldsa_pubkey: &[u8],
    is_on_curve: impl Fn(&Pubkey) -> bool,
) -> Option<(Pubkey, u8)> {
    (0..=255u8).rev().find_map(|bump| {
        let mut h = Sha256::new();
        h.update(NATIVE_ADDRESS_DOMAIN);
        h.update([parameter_set]);
        h.update(mldsa_pubkey);
        h.update([bump]);
        let candidate = Pubkey::new_from_array(h.finalize().into());
        (!is_on_curve(&candidate)).then_some((candidate, bump))
    })
}

/// Native accounts accept ML-DSA-44 (scheme tag 1) and ML-DSA-87 (scheme
/// tag 3) keys; ML-DSA-65 (tag 2) is reserved and refused.
pub fn check_native_key(parameter_set: u8, mldsa_pubkey: &[u8]) -> anyhow::Result<()> {
    let Some(len) = mldsa_public_key_len(parameter_set) else {
        anyhow::bail!("unknown ML-DSA parameter set {parameter_set}");
    };
    anyhow::ensure!(
        parameter_set == 44 || parameter_set == 87,
        "native ML-DSA accounts support ML-DSA-44 and ML-DSA-87 keys only (got \
         ML-DSA-{parameter_set})"
    );
    anyhow::ensure!(
        mldsa_pubkey.len() == len,
        "ML-DSA-{parameter_set} public key must be {len} bytes, got {}",
        mldsa_pubkey.len()
    );
    Ok(())
}

/// The vault program accepts ML-DSA-44 keys only.
pub fn check_44_key(what: &str, parameter_set: u8, mldsa_pubkey: &[u8]) -> anyhow::Result<()> {
    anyhow::ensure!(
        mldsa_public_key_len(parameter_set).is_some(),
        "unknown ML-DSA parameter set {parameter_set}"
    );
    anyhow::ensure!(
        parameter_set == 44,
        "{what} support ML-DSA-44 keys only (got ML-DSA-{parameter_set})"
    );
    anyhow::ensure!(
        mldsa_pubkey.len() == 1312,
        "ML-DSA-44 public key must be 1312 bytes, got {}",
        mldsa_pubkey.len()
    );
    Ok(())
}

/// Vault PDA of an ML-DSA-44 key under `program_id`; errors for other keys
/// (the vault program supports ML-DSA-44 only).
pub fn vault_address(
    program_id: &Pubkey,
    parameter_set: u8,
    mldsa_pubkey: &[u8],
) -> anyhow::Result<(Pubkey, u8)> {
    check_44_key("the vault program", parameter_set, mldsa_pubkey)?;
    Ok(vault_pda_with_program(
        program_id,
        parameter_set,
        mldsa_pubkey,
    ))
}

#[cfg(test)]
mod tests {
    use {super::*, crate::MlDsaKeypair, x1_mldsa_program::MlDsaParameterSet};

    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    #[test]
    fn vault_pda_matches_spec() {
        let pk = vec![9u8; 1312];
        let (pda, bump) = vault_pda(44, &pk);
        let hash = sha256(&[&[44u8], &pk]);
        assert_eq!(vault_seed_hash(44, &pk), hash);
        let expect =
            Pubkey::create_program_address(&[b"mldsa-vault", &hash, &[bump]], &VAULT_PROGRAM_ID)
                .unwrap();
        assert_eq!(pda, expect);
        assert!(!pda.is_on_curve());
        // Parameter set byte is part of the hash.
        assert_ne!(vault_pda(65, &pk).0, pda);
    }

    #[test]
    fn native_address_matches_spec() {
        let pk = vec![9u8; 1312];
        let (addr, bump) = native_address_with_bump(44, &pk).unwrap();
        let expect = sha256(&[b"x1-mldsa-account-v2", &[44u8], &pk, &[bump]]);
        assert_eq!(addr.to_bytes(), expect);
        assert!(!addr.is_on_curve());
        // Every higher bump was on the curve.
        for b in (u16::from(bump) + 1)..=255 {
            let h = sha256(&[b"x1-mldsa-account-v2", &[44u8], &pk, &[b as u8]]);
            assert!(Pubkey::new_from_array(h).is_on_curve());
        }
        assert_eq!(native_address(44, &pk).unwrap(), addr);
        // The raw helper still hashes the parameter-set byte.
        assert_ne!(native_address_grind_unchecked(65, &pk).unwrap().0, addr);
    }

    #[test]
    fn native_address_87_matches_spec() {
        let pk = vec![9u8; 2592];
        let (addr, bump) = native_address_with_bump(87, &pk).unwrap();
        let expect = sha256(&[b"x1-mldsa-account-v2", &[87u8], &pk, &[bump]]);
        assert_eq!(addr.to_bytes(), expect);
        assert!(!addr.is_on_curve());
        for b in (u16::from(bump) + 1)..=255 {
            let h = sha256(&[b"x1-mldsa-account-v2", &[87u8], &pk, &[b as u8]]);
            assert!(Pubkey::new_from_array(h).is_on_curve());
        }
        assert_eq!(
            native_address_grind_unchecked(87, &pk).unwrap(),
            (addr, bump)
        );
    }

    #[test]
    fn native_address_differs_per_level_for_the_same_seed() {
        for seed in [[0u8; 32], [3u8; 32], core::array::from_fn(|i| i as u8)] {
            let k44 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
            let k87 = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa87, seed);
            let a44 = native_address(44, &k44.public_key()).unwrap();
            let a87 = native_address(87, &k87.public_key()).unwrap();
            assert_ne!(a44, a87);
            assert!(!a87.is_on_curve());
            // Mixing a key with the wrong parameter-set byte is refused.
            assert!(native_address(44, &k87.public_key()).is_err());
            assert!(native_address(87, &k44.public_key()).is_err());
        }
    }

    #[test]
    fn native_address_rejects_bad_inputs() {
        for f in [native_address, |p, k: &[u8]| {
            native_address_with_bump(p, k).map(|r| r.0)
        }] {
            assert!(f(44, &[9u8; 1311]).is_err());
            assert!(f(44, &[9u8; 1952]).is_err());
            assert!(f(45, &[9u8; 1312]).is_err());
            // Native accounts are ML-DSA-44 or ML-DSA-87; 65 is not a native scheme.
            assert!(f(65, &[9u8; 1952]).is_err());
            assert!(f(87, &[9u8; 2592]).is_ok());
            assert!(f(87, &[9u8; 1312]).is_err());
            assert!(f(87, &[9u8; 2591]).is_err());
            assert!(f(44, &[9u8; 2592]).is_err());
            assert!(f(44, &[9u8; 1312]).is_ok());
        }
    }

    #[test]
    fn vault_address_is_44_only() {
        let pk = vec![9u8; 1312];
        assert_eq!(
            vault_address(&VAULT_PROGRAM_ID, 44, &pk).unwrap(),
            vault_pda(44, &pk)
        );
        assert!(vault_address(&VAULT_PROGRAM_ID, 65, &[9u8; 1952]).is_err());
        assert!(vault_address(&VAULT_PROGRAM_ID, 44, &[9u8; 1311]).is_err());
    }

    #[test]
    fn native_address_on_curve_rejection_path() {
        let pk = vec![5u8; 1312];
        // Every candidate "on curve": no address.
        assert_eq!(grind_native_address(44, &pk, |_| true), None);
        // Bump 255 rejected: falls through to 254.
        let (a, b) = grind_native_address(44, &pk, |p| {
            *p == Pubkey::new_from_array(sha256(&[b"x1-mldsa-account-v2", &[44u8], &pk, &[255]]))
        })
        .unwrap();
        assert_eq!(b, 254);
        assert_eq!(
            a.to_bytes(),
            sha256(&[b"x1-mldsa-account-v2", &[44u8], &pk, &[254]])
        );
    }

    #[test]
    fn native_addresses_off_curve_for_1000_random_keys() {
        let mut below_255 = 0;
        let mut seed = [0u8; 32];
        for i in 0..1000u32 {
            seed[..4].copy_from_slice(&i.to_le_bytes());
            seed[4..].copy_from_slice(&sha256(&[b"rand", &i.to_le_bytes()])[..28]);
            let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
            let (a, b) = native_address_with_bump(44, &kp.public_key()).unwrap();
            assert!(!a.is_on_curve(), "key {i}");
            below_255 += usize::from(b < 255);
        }
        // About half of raw sha256 outputs are on the curve, so bump < 255 is common.
        assert!((300..700).contains(&below_255), "{below_255}");
    }

    #[test]
    fn vault_and_native_differ() {
        let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [3u8; 32]);
        let pk = kp.public_key();
        assert_ne!(vault_pda(44, &pk).0, native_address(44, &pk).unwrap());
    }

    /// Shared v2 vectors from agent D (`notes/native-address-v2-vectors.json`,
    /// copied to `testdata/`; the JS SDK tests the same file).
    #[test]
    fn native_address_v2_shared_vectors() {
        let raw = include_str!("../testdata/native-address-v2-vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(doc["domain"], "x1-mldsa-account-v2");
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 8);
        let mut saw_below_255 = false;
        for v in vectors {
            let seed: [u8; 32] = hex::decode(v["seed_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let pk = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed).public_key();
            assert_eq!(
                hex::encode(sha256(&[&pk])),
                v["pk_sha256"].as_str().unwrap()
            );
            let (addr, bump) = native_address_with_bump(44, &pk).unwrap();
            assert_eq!(addr.to_string(), v["address"].as_str().unwrap());
            assert_eq!(u64::from(bump), v["bump"].as_u64().unwrap());
            saw_below_255 |= bump < 255;
        }
        assert!(saw_below_255);
    }

    /// ML-DSA-87 vectors (`vectors_87`, same seeds as `vectors`): KeyGen_internal
    /// from the 32-byte seed, parameter-set byte 87. The JS SDK tests the same file.
    #[test]
    fn native_address_v2_shared_vectors_87() {
        let raw = include_str!("../testdata/native-address-v2-vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(doc["parameter_set_87"], 87);
        let v44 = doc["vectors"].as_array().unwrap();
        let v87 = doc["vectors_87"].as_array().unwrap();
        assert_eq!(v87.len(), v44.len());
        for (a, v) in v44.iter().zip(v87) {
            assert_eq!(a["seed_hex"], v["seed_hex"]);
            assert_ne!(a["address"], v["address"]);
            assert_eq!(v87_vector(v["seed_hex"].as_str().unwrap()), *v);
        }
    }

    /// `{seed_hex, address, bump, pk_sha256}` of the ML-DSA-87 key of `seed_hex`.
    fn v87_vector(seed_hex: &str) -> serde_json::Value {
        let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
        let pk = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa87, seed).public_key();
        assert_eq!(pk.len(), 2592);
        let (addr, bump) = native_address_with_bump(87, &pk).unwrap();
        serde_json::json!({
            "seed_hex": seed_hex,
            "address": addr.to_string(),
            "bump": bump,
            "pk_sha256": hex::encode(sha256(&[&pk])),
        })
    }

    /// Prints `vectors_87` for the seeds of `vectors` (run with --ignored --nocapture).
    #[test]
    #[ignore]
    fn print_vectors_87() {
        let raw = include_str!("../testdata/native-address-v2-vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let out: Vec<_> = doc["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v87_vector(v["seed_hex"].as_str().unwrap()))
            .collect();
        println!("VECTORS_87={}", serde_json::Value::from(out));
    }

    /// Fixed vectors so the JS SDK (and other agents) can cross-check.
    /// seed = 0x00..0x1f, ML-DSA-44.
    #[test]
    fn derivation_vectors() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
        let pk = kp.public_key();
        let (pda, bump) = vault_pda(44, &pk);
        println!("pk_sha256    = {}", hex::encode(sha256(&[&pk])));
        println!("vault_pda    = {pda} bump {bump}");
        println!("native_addr  = {:?}", native_address_with_bump(44, &pk));
        assert_eq!(
            pda,
            crate::test_vectors::SEED_0_31_VAULT_PDA.parse().unwrap()
        );
        assert_eq!(
            native_address(44, &pk).unwrap(),
            crate::test_vectors::SEED_0_31_NATIVE_ADDRESS
                .parse()
                .unwrap()
        );
    }
}
