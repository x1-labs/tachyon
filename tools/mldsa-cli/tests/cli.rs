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
    match param {
        "44" => assert!(!out.contains("n/a"), "{out}"),
        "87" => {
            assert!(out.contains("vault address:  n/a"), "{out}");
            assert!(!out.contains("native address: n/a"), "{out}");
        }
        _ => {
            assert!(out.contains("vault address:  n/a"), "{out}");
            assert!(out.contains("native address: n/a"), "{out}");
        }
    }
    p
}

#[test]
fn non_44_keys_get_no_vault_address_and_65_no_native_address() {
    let dir = tempfile::tempdir().unwrap();
    let k44 = keygen(dir.path(), "k44.json", "44");
    for param in ["65", "87"] {
        let k = keygen(dir.path(), &format!("k{param}.json"), param);
        let (ok, _, err) = cli(&["vault-address", "--key", &k]);
        assert!(!ok && err.contains("ML-DSA-44"), "{err}");
        let (ok, out, err) = cli(&["native-address", "--key", &k]);
        if param == "87" {
            // Native accounts take ML-DSA-87 keys (scheme tag 3).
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
    let base = [
        "vault",
        "message",
        "--key",
        &k,
        "--nonce",
        "7",
        "--valid-until-slot",
        "1000",
    ];
    let run = |extra: &[&str]| {
        let mut a: Vec<&str> = base.to_vec();
        a.extend_from_slice(extra);
        a.extend_from_slice(&["transfer", "--to", to, "--lamports", "1000"]);
        cli(&a)
    };
    let (ok, by_name, err) = run(&["--cluster", "x1-localnet"]);
    assert!(ok, "{err}");
    let m = by_name.trim();
    // "x1-mldsa-vault-v3" || cluster_id || vault || nonce || valid_until || tag || payload = 138 bytes.
    assert_eq!(m.len(), 276);
    assert!(m.starts_with(&hex_of(b"x1-mldsa-vault-v3")));
    assert_eq!(&m[178..194], hex_of(&1000u64.to_le_bytes()));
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
    // Offline, the expiry slot must be given explicitly.
    let (ok, _, err) = cli(&[
        "vault",
        "message",
        "--key",
        &k,
        "--nonce",
        "7",
        "--cluster",
        "x1-localnet",
        "transfer",
        "--to",
        to,
        "--lamports",
        "1000",
    ]);
    assert!(!ok && err.contains("--valid-until-slot"), "{err}");
    // Cancel: empty payload, 98 bytes, tag 06.
    let (ok, c, err) = cli(&[
        "vault",
        "message",
        "--key",
        &k,
        "--nonce",
        "7",
        "--valid-until-slot",
        "1000",
        "--cluster",
        "x1-localnet",
        "cancel",
    ]);
    assert!(ok, "{err}");
    assert_eq!(c.trim().len(), 196);
    assert!(c.trim().ends_with("06"));
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn vault_message_validates_like_the_send_path() {
    let dir = tempfile::tempdir().unwrap();
    let k = keygen(dir.path(), "k.json", "44");
    let msg = |action: &[&str]| {
        let mut a = vec![
            "vault",
            "message",
            "--key",
            &k,
            "--cluster",
            "x1-localnet",
            "--nonce",
            "0",
            "--valid-until-slot",
            "9",
        ];
        a.extend_from_slice(action);
        cli(&a)
    };
    let h = "11111111111111111111111111111112";
    assert!(msg(&["set-policy", "--policy", "0"]).0);
    assert!(msg(&["set-policy", "--policy", "1", "--hybrid-ed25519", h]).0);
    let (ok, _, err) = msg(&["set-policy", "--policy", "7", "--hybrid-ed25519", h]);
    assert!(!ok && err.contains("policy must be 0"), "{err}");
    let (ok, _, err) = msg(&["set-policy", "--policy", "1"]);
    assert!(!ok && err.contains("non-zero hybrid"), "{err}");
    let mint = "So11111111111111111111111111111111111111112";
    let (ok, _, err) = msg(&[
        "transfer-token",
        "--mint",
        mint,
        "--source",
        h,
        "--dest-ata",
        h,
        "--amount",
        "1",
    ]);
    assert!(!ok && err.contains("must differ"), "{err}");
}

#[test]
fn vault_actions_need_an_explicit_cluster_for_remote_rpc() {
    let dir = tempfile::tempdir().unwrap();
    let k = keygen(dir.path(), "k.json", "44");
    let payer = dir.path().join("payer.json");
    assert!(cli(&["ed25519-keygen", "--out", payer.to_str().unwrap()]).0);
    // Refused before any RPC call (the host does not resolve).
    let (ok, _, err) = cli(&[
        "vault",
        "transfer",
        "--url",
        "http://rpc.invalid:8899",
        "--payer",
        payer.to_str().unwrap(),
        "--key",
        &k,
        "--to",
        "11111111111111111111111111111112",
        "--lamports",
        "1",
    ]);
    assert!(!ok && err.contains("--cluster NAME is required"), "{err}");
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
fn round5_client_checks() {
    let dir = tempfile::tempdir().unwrap();
    let k = keygen(dir.path(), "k.json", "44");
    let (ok, vault, err) = cli(&["vault-address", "--key", &k]);
    assert!(ok, "{err}");
    let vault = vault.trim().to_string();
    let msg = |extra: &[&str]| {
        let mut a = vec![
            "vault",
            "message",
            "--key",
            &k,
            "--cluster",
            "x1-localnet",
            "--nonce",
            "0",
            "--valid-until-slot",
            "9",
        ];
        a.extend_from_slice(extra);
        cli(&a)
    };
    // F-3: policy 0 with a non-zero hybrid key; transfer to the vault itself.
    let (ok, _, err) = msg(&[
        "set-policy",
        "--policy",
        "0",
        "--hybrid-ed25519",
        "11111111111111111111111111111112",
    ]);
    assert!(!ok && err.contains("zero hybrid key"), "{err}");
    let (ok, _, err) = msg(&["transfer", "--to", &vault, "--lamports", "1"]);
    assert!(!ok && err.contains("vault itself"), "{err}");
    // F-1: an explicit upper bound applies offline too.
    let (ok, _, err) = msg(&["--max-valid-until-slot", "8", "cancel"]);
    assert!(!ok && err.contains("--max-valid-until-slot"), "{err}");
    assert!(msg(&["--max-valid-until-slot", "9", "cancel"]).0);
    // F-2: a userinfo URL is not loopback, so --cluster is required (refused
    // before any network access).
    let payer = dir.path().join("payer.json");
    assert!(cli(&["ed25519-keygen", "--out", payer.to_str().unwrap()]).0);
    let (ok, _, err) = cli(&[
        "vault",
        "transfer",
        "--url",
        "http://localhost:1@rpc.invalid",
        "--payer",
        payer.to_str().unwrap(),
        "--key",
        &k,
        "--to",
        "11111111111111111111111111111112",
        "--lamports",
        "1",
    ]);
    assert!(!ok && err.contains("--cluster NAME is required"), "{err}");
}

#[test]
fn unsafe_skip_validity_check_is_hidden_and_needs_an_explicit_slot() {
    let (ok, help, _) = cli(&["vault", "transfer", "--help"]);
    assert!(ok);
    assert!(
        !help.contains("unsafe-skip-validity-check"),
        "test-only flag must be hidden"
    );
    assert!(help.contains("--max-valid-until-slot"));
    let dir = tempfile::tempdir().unwrap();
    let k = keygen(dir.path(), "k.json", "44");
    let payer = dir.path().join("payer.json");
    assert!(cli(&["ed25519-keygen", "--out", payer.to_str().unwrap()]).0);
    // Rejected by clap before any RPC access: the override only applies to an
    // explicit --valid-until-slot.
    let (ok, _, err) = cli(&[
        "vault",
        "transfer",
        "--url",
        "http://127.0.0.1:1",
        "--payer",
        payer.to_str().unwrap(),
        "--key",
        &k,
        "--to",
        "11111111111111111111111111111112",
        "--lamports",
        "1",
        "--unsafe-skip-validity-check",
    ]);
    assert!(!ok && err.contains("--valid-until-slot"), "{err}");
    // Round 7: --valid-for-slots does not satisfy it either (clap conflict).
    let (ok, _, err) = cli(&[
        "vault",
        "transfer",
        "--url",
        "http://127.0.0.1:1",
        "--payer",
        payer.to_str().unwrap(),
        "--key",
        &k,
        "--to",
        "11111111111111111111111111111112",
        "--lamports",
        "1",
        "--valid-for-slots",
        "10",
        "--unsafe-skip-validity-check",
    ]);
    assert!(!ok && err.contains("cannot be used with"), "{err}");
}
