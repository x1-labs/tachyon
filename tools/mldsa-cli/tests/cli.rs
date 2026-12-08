//! End-to-end checks of `mldsa-cli` argument handling and guards that need no
//! network (the binary is run as a subprocess).
use std::{path::Path, process::Command};

fn cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mldsa-cli"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn keygen(dir: &Path, name: &str, param: &str) -> String {
    let p = dir.join(name).to_str().unwrap().to_string();
    let (ok, out, err) = cli(&["keygen", "--out", &p, "--param", param]);
    assert!(ok, "{err}");
    assert_eq!(out.contains("native address: n/a"), param == "65", "{out}");
    p
}

#[test]
fn keygen_defaults_to_ml_dsa_87() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("default.json");
    let ps = p.to_str().unwrap();
    let (ok, out, err) = cli(&["keygen", "--out", ps]);
    assert!(ok, "{err}");
    assert!(out.contains("ML-DSA-87"), "{out}");
    let (ok, pk, _) = cli(&["pubkey", "--key", ps]);
    assert!(ok);
    assert_eq!(pk.trim().len(), 2 * 2592);
}

#[test]
fn ml_dsa_65_keys_get_no_native_address() {
    let dir = tempfile::tempdir().unwrap();
    for param in ["44", "65", "87"] {
        let k = keygen(dir.path(), &format!("k{param}.json"), param);
        let (ok, out, err) = cli(&["native-address", "--key", &k]);
        if param != "65" {
            assert!(ok && !out.trim().is_empty(), "{err}");
        } else {
            assert!(!ok && err.contains("ML-DSA-44 and ML-DSA-87"), "{err}");
            // Refused before any RPC call (the URL is unreachable on purpose).
            let (ok, _, err) = cli(&[
                "account",
                "airdrop",
                "--url",
                "http://127.0.0.1:9",
                "--key",
                &k,
                "--lamports",
                "1",
            ]);
            assert!(!ok && err.contains("ML-DSA-44 and ML-DSA-87"), "{err}");
        }
    }
}

#[cfg(unix)]
#[test]
fn keygen_force_sets_0600_on_existing_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("k.json");
    std::fs::write(&p, "old").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let ps = p.to_str().unwrap();
    assert!(!cli(&["keygen", "--out", ps]).0);
    assert!(cli(&["keygen", "--out", ps, "--force"]).0);
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn ed25519_keygen_force_sets_0600_before_writing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("payer.json");
    std::fs::write(&p, "x".repeat(4000)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let ps = p.to_str().unwrap();
    assert!(
        !cli(&["ed25519-keygen", "--out", ps]).0,
        "refuses without --force"
    );
    let (ok, out, err) = cli(&["ed25519-keygen", "--out", ps, "--force"]);
    assert!(ok, "{err}");
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Still a Solana CLI keypair file (64-byte JSON array), readable by --show.
    let (ok, shown, _) = cli(&["ed25519-keygen", "--show", ps]);
    assert!(ok && shown == out);
    let arr: Vec<u8> = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(arr.len(), 64);
}

/// Offline native transfers (`--dry-run --blockhash`): ML-DSA-44 stays at
/// 4000 bytes with no note; ML-DSA-87 is 7487 bytes and flags enable_tx_v1_8k.
#[test]
fn native_transfer_dry_run_44_and_87() {
    let dir = tempfile::tempdir().unwrap();
    for (param, size) in [("44", 4000u64), ("87", 7487)] {
        let k = keygen(dir.path(), &format!("n{param}.json"), param);
        let (ok, addr, err) = cli(&["native-address", "--key", &k]);
        assert!(ok, "{err}");
        let (ok, out, err) = cli(&[
            "account",
            "transfer",
            "--url",
            "http://127.0.0.1:9",
            "--key",
            &k,
            "--to",
            "11111111111111111111111111111112",
            "--lamports",
            "1000",
            "--blockhash",
            "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM",
            "--dry-run",
            "--json",
        ]);
        assert!(ok, "{err}");
        let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["size"].as_u64(), Some(size), "{out}");
        assert!(err.contains(addr.trim()), "{err}");
        assert_eq!(err.contains("enable_tx_v1_8k"), param == "87", "{err}");
    }
}

#[test]
fn identity_keygen_levels_and_secrecy() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("identity.json");
    let ps = p.to_str().unwrap();
    let (ok, out, err) = cli(&["identity-keygen", "--out", ps]);
    assert!(ok, "{err}");
    assert!(out.contains("ML-DSA-87 identity key"), "{out}");
    assert!(out.contains("identity key: 87:"), "{out}");
    // The seed never reaches stdout.
    let text = std::fs::read_to_string(&p).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let seed = v["seed"].as_str().unwrap();
    assert!(!out.contains(seed));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // Same file format as keygen: the public key reads back at 2,592 bytes.
    let (ok, pk, _) = cli(&["pubkey", "--key", ps]);
    assert!(ok);
    assert_eq!(pk.trim().len(), 2 * 2592);
    // No overwrite without --force; -44 explicit; -65 refused.
    let (ok, _, _) = cli(&["identity-keygen", "--out", ps]);
    assert!(!ok);
    let (ok, out, err) = cli(&["identity-keygen", "--out", ps, "--param", "44", "--force"]);
    assert!(ok, "{err}");
    assert!(out.contains("identity key: 44:"), "{out}");
    let p65 = dir.path().join("65.json");
    let (ok, _, err) = cli(&[
        "identity-keygen",
        "--out",
        p65.to_str().unwrap(),
        "--param",
        "65",
    ]);
    assert!(!ok);
    assert!(err.contains("87 or ML-DSA-44"), "{err}");
    // `sign` refuses the identity contexts.
    let ctx = hex::encode("x1-mldsa-slot-root-v1");
    let (ok, _, err) = cli(&["sign", "--key", ps, "--msg-hex", "00", "--ctx-hex", &ctx]);
    assert!(!ok);
    assert!(err.contains("reserved"), "{err}");
}
