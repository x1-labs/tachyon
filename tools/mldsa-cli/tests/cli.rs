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
    if param == "44" {
        assert!(!out.contains("n/a"), "{out}");
    } else {
        assert!(out.contains("vault address:  n/a"), "{out}");
        assert!(out.contains("native address: n/a"), "{out}");
    }
    p
}

#[test]
fn non_44_keys_get_no_vault_or_native_address() {
    let dir = tempfile::tempdir().unwrap();
    let k44 = keygen(dir.path(), "k44.json", "44");
    for param in ["65", "87"] {
        let k = keygen(dir.path(), &format!("k{param}.json"), param);
        let (ok, _, err) = cli(&["vault-address", "--key", &k]);
        assert!(!ok && err.contains("ML-DSA-44"), "{err}");
        let (ok, _, err) = cli(&["native-address", "--key", &k]);
        assert!(!ok && err.contains("ML-DSA-44"), "{err}");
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
        assert!(!ok && err.contains("ML-DSA-44"), "{err}");
        let (ok, _, err) = cli(&[
            "vault",
            "rotate",
            "--url",
            "http://127.0.0.1:9",
            "--payer",
            &k44,
            "--key",
            &k44,
            "--new-key",
            &k,
        ]);
        assert!(!ok && err.contains("ML-DSA-44"), "{err}");
    }
    let (ok, out, _) = cli(&["vault-address", "--key", &k44]);
    assert!(ok && !out.trim().is_empty());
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

#[test]
fn vault_message_offline_with_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let k = keygen(dir.path(), "k.json", "44");
    let to = "11111111111111111111111111111112";
    let base = ["vault", "message", "--key", &k, "--nonce", "7"];
    let run = |extra: &[&str]| {
        let mut a: Vec<&str> = base.to_vec();
        a.extend_from_slice(extra);
        a.extend_from_slice(&["transfer", "--to", to, "--lamports", "1000"]);
        cli(&a)
    };
    let (ok, by_name, err) = run(&["--cluster", "x1-localnet"]);
    assert!(ok, "{err}");
    let m = by_name.trim();
    // "x1-mldsa-vault-v2" || cluster_id || vault || nonce || tag || payload = 130 bytes.
    assert_eq!(m.len(), 260);
    assert!(m.starts_with(&hex_of(b"x1-mldsa-vault-v2")));
    let cid = &m[34..98];
    assert_eq!(
        cid,
        "cf6ee4386bb010b960cd2d05a9707fd8ab731dd249154ed84cb4b8b6fb1306e9"
    );
    let (ok, by_id, err) = run(&["--cluster-id", cid]);
    assert!(ok, "{err}");
    assert_eq!(by_id, by_name);
    let (ok, other, _) = run(&["--cluster", "x1-mainnet"]);
    assert!(ok && other != by_name);
    // No cluster given: refused (the signature would not verify anywhere).
    let (ok, _, err) = run(&[]);
    assert!(!ok && err.contains("--cluster"), "{err}");
    let (ok, _, err) = run(&["--cluster-id", "abcd"]);
    assert!(!ok && err.contains("32 bytes"), "{err}");
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
