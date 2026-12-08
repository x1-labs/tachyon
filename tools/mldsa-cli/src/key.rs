//! ML-DSA key files.
//!
//! A key file is a small JSON document holding the 32-byte FIPS 204 key
//! generation seed (`xi`). The full signing key and the public key are
//! re-derived from the seed with `ML-DSA.KeyGen_internal`, so the file is
//! portable to any FIPS 204 implementation that accepts a seed (e.g.
//! `@noble/post-quantum`'s `ml_dsa44.keygen(seed)`, which the JS SDK uses).
//!
//! ```json
//! {
//!   "kind": "x1-mldsa-key",
//!   "version": 1,
//!   "parameter_set": 87,
//!   "seed": "<64 hex chars>",
//!   "public_key": "<hex, informational; checked on load>"
//! }
//! ```
//!
//! Files are written with mode 0600. The seed is the secret: never print it.

use {
    anyhow::{Context, Result, anyhow, bail},
    ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, SigningKey},
    serde_json::{Value, json},
    std::{fs, io::Write, path::Path},
    x1_mldsa_program::MlDsaParameterSet,
};

/// Signing contexts reserved for protocol use: the precompile, the syscall
/// and this client refuse to sign or verify arbitrary messages with them.
pub const RESERVED_SIGNING_CONTEXTS: &[&[u8]] = &[b"x1-mldsa-account-v1"];

/// Whether `context` is a reserved protocol signing context: the native
/// account context ([`RESERVED_SIGNING_CONTEXTS`]) or one of the validator
/// identity contexts (`x1_mldsa_identity::IDENTITY_SIGNING_CONTEXTS`), which
/// this client also refuses to sign arbitrary messages with.
pub fn is_reserved_signing_context(context: &[u8]) -> bool {
    RESERVED_SIGNING_CONTEXTS.contains(&context)
        || x1_mldsa_identity::IDENTITY_SIGNING_CONTEXTS.contains(&context)
}

/// Key file `kind` marker.
pub const KEY_FILE_KIND: &str = "x1-mldsa-key";
/// Key file format version.
pub const KEY_FILE_VERSION: u64 = 1;

enum Inner {
    P44(Box<SigningKey<MlDsa44>>),
    P65(Box<SigningKey<MlDsa65>>),
    P87(Box<SigningKey<MlDsa87>>),
}

/// An ML-DSA signing key together with its seed.
pub struct MlDsaKeypair {
    parameter_set: MlDsaParameterSet,
    seed: [u8; 32],
    inner: Inner,
}

impl std::fmt::Debug for MlDsaKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKeypair")
            .field("parameter_set", &self.parameter_set)
            .finish_non_exhaustive()
    }
}

impl MlDsaKeypair {
    /// Derive a key pair from a 32-byte FIPS 204 seed.
    pub fn from_seed(parameter_set: MlDsaParameterSet, seed: [u8; 32]) -> Self {
        let xi = seed.into();
        let inner = match parameter_set {
            MlDsaParameterSet::MlDsa44 => Inner::P44(Box::new(SigningKey::from_seed(&xi))),
            MlDsaParameterSet::MlDsa65 => Inner::P65(Box::new(SigningKey::from_seed(&xi))),
            MlDsaParameterSet::MlDsa87 => Inner::P87(Box::new(SigningKey::from_seed(&xi))),
        };
        Self {
            parameter_set,
            seed,
            inner,
        }
    }

    /// Generate a fresh key pair from the operating system RNG.
    pub fn generate(parameter_set: MlDsaParameterSet) -> Result<Self> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        Ok(Self::from_seed(parameter_set, seed))
    }

    /// Parameter set of this key.
    pub fn parameter_set(&self) -> MlDsaParameterSet {
        self.parameter_set
    }

    /// The secret 32-byte seed.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Encoded public key (1312 / 1952 / 2592 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        match &self.inner {
            Inner::P44(k) => k.verifying_key().encode().to_vec(),
            Inner::P65(k) => k.verifying_key().encode().to_vec(),
            Inner::P87(k) => k.verifying_key().encode().to_vec(),
        }
    }

    /// Pure ML-DSA signature (FIPS 204 Alg. 2, deterministic variant) over
    /// `message` with context string `context` (0..=255 bytes). This is
    /// exactly what the precompile verifies.
    ///
    /// Refuses the reserved protocol contexts ([`RESERVED_SIGNING_CONTEXTS`]):
    /// a signature with the native-account context is only ever produced
    /// over a v1 signing payload, by the native transaction builder.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        anyhow::ensure!(
            !is_reserved_signing_context(context),
            "context {:?} is reserved for protocol use (native-account transactions or \
             validator identity records)",
            String::from_utf8_lossy(context)
        );
        self.sign_any_context(message, context)
    }

    /// [`Self::sign`] without the reserved-context check (native builder).
    pub(crate) fn sign_any_context(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let err = |e| anyhow!("ML-DSA signing failed: {e}");
        Ok(match &self.inner {
            Inner::P44(k) => k
                .expanded_key()
                .sign_deterministic(message, context)
                .map_err(err)?
                .encode()
                .to_vec(),
            Inner::P65(k) => k
                .expanded_key()
                .sign_deterministic(message, context)
                .map_err(err)?
                .encode()
                .to_vec(),
            Inner::P87(k) => k
                .expanded_key()
                .sign_deterministic(message, context)
                .map_err(err)?
                .encode()
                .to_vec(),
        })
    }

    /// Serialize to the key file JSON.
    pub fn to_json(&self) -> Value {
        json!({
            "kind": KEY_FILE_KIND,
            "version": KEY_FILE_VERSION,
            "parameter_set": u8::from(self.parameter_set),
            "seed": hex::encode(self.seed),
            "public_key": hex::encode(self.public_key()),
        })
    }

    /// Parse a key file JSON document.
    pub fn from_json(value: &Value) -> Result<Self> {
        if value.get("kind").and_then(Value::as_str) != Some(KEY_FILE_KIND) {
            bail!("not an ML-DSA key file (kind != {KEY_FILE_KIND})");
        }
        let version = value.get("version").and_then(Value::as_u64);
        if version != Some(KEY_FILE_VERSION) {
            bail!("unsupported key file version {version:?}");
        }
        let param = value
            .get("parameter_set")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| anyhow!("missing parameter_set"))?;
        let parameter_set = crate::parse_parameter_set(param)?;
        let seed_hex = value
            .get("seed")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing seed"))?;
        let seed: [u8; 32] = hex::decode(seed_hex)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| anyhow!("seed must be 32 bytes of hex"))?;
        let keypair = Self::from_seed(parameter_set, seed);
        if let Some(pk) = value.get("public_key").and_then(Value::as_str) {
            if !pk.eq_ignore_ascii_case(&hex::encode(keypair.public_key())) {
                bail!("key file public_key does not match its seed");
            }
        }
        Ok(keypair)
    }

    /// Read a key file.
    pub fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading ML-DSA key file {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing ML-DSA key file {}", path.display()))?;
        Self::from_json(&value).with_context(|| format!("loading {}", path.display()))
    }

    /// Write a key file with mode 0600. Refuses to overwrite unless `force`.
    pub fn write(&self, path: &Path, force: bool) -> Result<()> {
        let mut text = serde_json::to_string_pretty(&self.to_json())?;
        text.push('\n');
        write_secret_file(path, text.as_bytes(), force)
    }
}

/// Fill `buf` from the OS RNG (`/dev/urandom`; this tool targets Linux/macOS).
fn fill_random(buf: &mut [u8]) -> Result<()> {
    use std::io::Read;
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .context("reading /dev/urandom")
}

/// Verify a pure ML-DSA signature (used by `mldsa-cli verify` and tests).
pub fn verify(
    parameter_set: MlDsaParameterSet,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey};
    fn inner<P: MlDsaParams>(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pk) else {
            return false;
        };
        let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
            return false;
        };
        let Some(sig) = Signature::<P>::decode(&sig) else {
            return false;
        };
        VerifyingKey::<P>::decode(&pk).verify_with_context(m, ctx, &sig)
    }
    match parameter_set {
        MlDsaParameterSet::MlDsa44 => inner::<MlDsa44>(public_key, message, context, signature),
        MlDsaParameterSet::MlDsa65 => inner::<MlDsa65>(public_key, message, context, signature),
        MlDsaParameterSet::MlDsa87 => inner::<MlDsa87>(public_key, message, context, signature),
    }
}

/// Write a secret (key file) with mode 0600. Refuses to overwrite unless
/// `force`. With `force` an existing file is opened without truncation, its
/// mode is set to 0600 on the open handle, and only then is it emptied and
/// written, so the secret never sits in a file others can read.
pub fn write_secret_file(path: &Path, contents: &[u8], force: bool) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("creating {} (use --force to overwrite)", path.display()))?;
    // `mode` above only applies to newly created files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting mode 0600 on {}", path.display()))?;
    }
    file.set_len(0)?;
    file.write_all(contents)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_sign_verify() {
        for p in MlDsaParameterSet::ALL {
            let kp = MlDsaKeypair::from_seed(p, [7u8; 32]);
            let pk = kp.public_key();
            assert_eq!(pk.len(), p.public_key_size());
            let sig = kp.sign(b"hello", b"ctx").unwrap();
            assert_eq!(sig.len(), p.signature_size());
            assert!(verify(p, &pk, b"hello", b"ctx", &sig));
            assert!(!verify(p, &pk, b"hello", b"", &sig));
            assert!(!verify(p, &pk, b"hellO", b"ctx", &sig));
        }
    }

    #[test]
    fn deterministic_from_seed() {
        let p = MlDsaParameterSet::MlDsa44;
        let a = MlDsaKeypair::from_seed(p, [1u8; 32]);
        let b = MlDsaKeypair::from_seed(p, [1u8; 32]);
        let c = MlDsaKeypair::from_seed(p, [2u8; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
        assert_eq!(a.sign(b"m", b"").unwrap(), b.sign(b"m", b"").unwrap());
        // The native-account context is reserved.
        let err = a.sign(b"m", b"x1-mldsa-account-v1").unwrap_err();
        assert!(err.to_string().contains("reserved"), "{err}");
        assert!(a.sign_any_context(b"m", b"x1-mldsa-account-v1").is_ok());
        // So are the validator identity contexts.
        for ctx in x1_mldsa_identity::IDENTITY_SIGNING_CONTEXTS {
            let err = a.sign(b"m", ctx).unwrap_err();
            assert!(err.to_string().contains("reserved"), "{err}");
        }
    }

    /// Known-answer value shared with the JS SDK test (`ts/test`): the first
    /// 16 bytes of the ML-DSA-44 public key for seed = 0x00..0x1f.
    #[test]
    fn seed_kat_prefix() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, seed);
        let pk = kp.public_key();
        assert_eq!(pk.len(), 1312);
        // Printed so the JS side can be cross-checked (`cargo test -- --nocapture`).
        println!(
            "ML-DSA-44 pk(seed=0..31)[..16] = {}",
            hex::encode(&pk[..16])
        );
    }

    #[cfg(unix)]
    #[test]
    fn force_overwrite_tightens_mode_to_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.json");
        fs::write(
            &path,
            "a much longer previous file content that must not survive the overwrite\n".repeat(50),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let kp = MlDsaKeypair::generate(MlDsaParameterSet::MlDsa44).unwrap();
        assert!(kp.write(&path, false).is_err(), "refuses without force");
        kp.write(&path, true).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back = MlDsaKeypair::read(&path).unwrap();
        assert_eq!(back.public_key(), kp.public_key());
    }

    #[test]
    fn key_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.json");
        let kp = MlDsaKeypair::generate(MlDsaParameterSet::MlDsa44).unwrap();
        kp.write(&path, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(kp.write(&path, false).is_err(), "must not overwrite");
        let back = MlDsaKeypair::read(&path).unwrap();
        assert_eq!(back.public_key(), kp.public_key());
        assert_eq!(back.seed(), kp.seed());

        let mut v = kp.to_json();
        v["public_key"] = json!(hex::encode([0u8; 1312]));
        assert!(MlDsaKeypair::from_json(&v).is_err());
        let mut v = kp.to_json();
        v["parameter_set"] = json!(45);
        assert!(MlDsaKeypair::from_json(&v).is_err());
    }
}
