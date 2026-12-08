//! The ML-DSA identity key and its key file.
//!
//! The key file is the `mldsa-cli` key file (`tools/mldsa-cli/src/key.rs`):
//!
//! ```json
//! {
//!   "kind": "x1-mldsa-key",
//!   "version": 1,
//!   "parameter_set": 87,
//!   "seed": "<64 hex chars>",
//!   "public_key": "<hex, checked against the seed on load>"
//! }
//! ```
//!
//! The 32-byte FIPS 204 seed (`xi`) is the secret; the signing key and the
//! public key are re-derived from it with `ML-DSA.KeyGen_internal`. Files are
//! written with mode 0600 and the seed is never printed (`Debug` shows the
//! level and the short key commitment only). An identity key must be level
//! 87 (default) or 44.
//!
//! On load, a key file that group or others may read or write is refused
//! (Unix; fix with `chmod 600`). The seed, the file text, the hex string and
//! the decoded bytes are zeroized after use, and the signing key (ml-dsa's
//! `zeroize` feature) and the seed are zeroized when the key is dropped.
//! (The anchored key decides whether a validator's slots are accepted, so
//! it gets at least the care of the Ed25519 identity file.)

use {
    crate::{
        ANCHOR_CONTEXT, BINDING_CONTEXT, IDENTITY_SIGNING_CONTEXTS, IdentityError, Level,
        ROTATION_CONTEXT, SLOT_ROOT_CONTEXT, identity_level, key_commitment, short_key,
    },
    ml_dsa::{KeyExport, MlDsa44, MlDsa87, SigningKey},
    serde_json::{Value, json},
    std::{fmt, fs, io::Write, path::Path},
    zeroize::{Zeroize, Zeroizing},
};

/// Key file `kind` (shared with `mldsa-cli`).
pub const KEY_FILE_KIND: &str = "x1-mldsa-key";
/// Key file format version.
pub const KEY_FILE_VERSION: u64 = 1;

enum Inner {
    P44(Box<SigningKey<MlDsa44>>),
    P87(Box<SigningKey<MlDsa87>>),
}

/// A validator's ML-DSA identity key.
pub struct MlDsaIdentityKeypair {
    level: Level,
    seed: [u8; 32],
    inner: Inner,
    public_key: Vec<u8>,
}

impl Drop for MlDsaIdentityKeypair {
    fn drop(&mut self) {
        // (The signing key zeroizes itself: ml-dsa `zeroize` feature.)
        self.seed.zeroize();
    }
}

impl fmt::Debug for MlDsaIdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaIdentityKeypair")
            .field("key", &self.short())
            .finish_non_exhaustive()
    }
}

/// Why a key file could not be read or written.
#[derive(Debug)]
pub enum KeyFileError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Invalid(String),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Json(e) => write!(f, "not JSON: {e}"),
            Self::Invalid(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for KeyFileError {}

impl From<std::io::Error> for KeyFileError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl MlDsaIdentityKeypair {
    /// Key of `level` (44 or 87) from its 32-byte FIPS 204 seed.
    pub fn from_seed(level: Level, seed: &[u8; 32]) -> Result<Self, IdentityError> {
        let (inner, public_key) = match level {
            Level::MlDsa44 => {
                let key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
                let pk = key.as_ref().to_bytes().to_vec();
                (Inner::P44(Box::new(key)), pk)
            }
            Level::MlDsa87 => {
                let key = SigningKey::<MlDsa87>::from_seed(&(*seed).into());
                let pk = key.as_ref().to_bytes().to_vec();
                (Inner::P87(Box::new(key)), pk)
            }
            Level::MlDsa65 => return Err(IdentityError::UnsupportedLevel(level.as_u8())),
        };
        debug_assert_eq!(public_key.len(), level.public_key_size());
        Ok(Self {
            level,
            seed: *seed,
            inner,
            public_key,
        })
    }

    /// Fresh key of `level` from the operating system RNG (`/dev/urandom`).
    pub fn generate(level: Level) -> Result<Self, KeyFileError> {
        use std::io::Read;
        let mut seed = Zeroizing::new([0u8; 32]);
        fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(seed.as_mut()))?;
        Self::from_seed(level, &seed).map_err(|e| KeyFileError::Invalid(e.to_string()))
    }

    pub fn level(&self) -> Level {
        self.level
    }

    /// Encoded public key (2,592 bytes for ML-DSA-87, 1,312 for ML-DSA-44).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// [`key_commitment`] of this key.
    pub fn commitment(&self) -> [u8; 32] {
        key_commitment(self.level, &self.public_key)
    }

    /// Printable short form (`87:1a2b..9f0e`), safe for logs.
    pub fn short(&self) -> String {
        short_key(self.level, &self.public_key)
    }

    fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        debug_assert!(
            IDENTITY_SIGNING_CONTEXTS.contains(&context),
            "identity keys sign only with the identity contexts"
        );
        const MSG: &str = "context is shorter than 256 bytes";
        match &self.inner {
            Inner::P44(key) => key
                .expanded_key()
                .sign_deterministic(message, context)
                .expect(MSG)
                .encode()
                .to_vec(),
            Inner::P87(key) => key
                .expanded_key()
                .sign_deterministic(message, context)
                .expect(MSG)
                .encode()
                .to_vec(),
        }
    }

    /// Binding signature over a binding payload (crate-internal: the payload
    /// is always built by [`crate::MlDsaIdentityBinding`]).
    pub(crate) fn sign_binding(&self, payload: &[u8]) -> Vec<u8> {
        self.sign(payload, BINDING_CONTEXT)
    }

    /// Rotation signature (this key endorses its successor's binding).
    pub(crate) fn sign_rotation(&self, payload: &[u8]) -> Vec<u8> {
        self.sign(payload, ROTATION_CONTEXT)
    }

    /// Per-slot leader signature (payload built by
    /// [`crate::SlotRootSignature`]).
    pub(crate) fn sign_slot_root(&self, payload: &[u8]) -> Vec<u8> {
        self.sign(payload, SLOT_ROOT_CONTEXT)
    }

    /// On-chain identity anchor signature (message built by
    /// [`crate::anchor`]).
    pub(crate) fn sign_anchor_message(
        &self,
        message: &[u8; x1_mldsa_program::identity_anchor::MESSAGE_SIZE],
    ) -> Vec<u8> {
        self.sign(message, ANCHOR_CONTEXT)
    }

    /// Key file JSON (contains the secret seed: never log it).
    fn to_json(&self) -> Value {
        json!({
            "kind": KEY_FILE_KIND,
            "version": KEY_FILE_VERSION,
            "parameter_set": self.level.as_u8(),
            "seed": hex::encode(self.seed),
            "public_key": hex::encode(&self.public_key),
        })
    }

    /// Parse key file JSON. The level must be 44 or 87 and the stored public
    /// key, when present, must match the seed.
    pub fn from_json(value: &Value) -> Result<Self, KeyFileError> {
        let invalid = |s: &str| KeyFileError::Invalid(s.to_string());
        if value.get("kind").and_then(Value::as_str) != Some(KEY_FILE_KIND) {
            return Err(invalid("not an ML-DSA key file (kind != x1-mldsa-key)"));
        }
        if value.get("version").and_then(Value::as_u64) != Some(KEY_FILE_VERSION) {
            return Err(invalid("unsupported ML-DSA key file version"));
        }
        let param = value
            .get("parameter_set")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| invalid("missing parameter_set"))?;
        let level = identity_level(param).ok_or_else(|| {
            KeyFileError::Invalid(format!(
                "ML-DSA identity keys are level 87 or 44, not {param}"
            ))
        })?;
        let decoded = Zeroizing::new(
            value
                .get("seed")
                .and_then(Value::as_str)
                .and_then(|s| hex::decode(s).ok())
                .unwrap_or_default(),
        );
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            decoded
                .as_slice()
                .try_into()
                .map_err(|_| invalid("seed must be 32 bytes of hex"))?,
        );
        let key =
            Self::from_seed(level, &seed).map_err(|e| KeyFileError::Invalid(e.to_string()))?;
        if let Some(pk) = value.get("public_key").and_then(Value::as_str) {
            if !pk.eq_ignore_ascii_case(&hex::encode(&key.public_key)) {
                return Err(invalid("key file public_key does not match its seed"));
            }
        }
        Ok(key)
    }

    /// Read a key file. Refused (Unix) if group or others have any access
    /// to it.
    pub fn read_key_file(path: &Path) -> Result<Self, KeyFileError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(KeyFileError::Invalid(format!(
                    "{} has mode {mode:03o}: an ML-DSA identity key file must be accessible by \
                     its owner only (chmod 600)",
                    path.display()
                )));
            }
        }
        let text = Zeroizing::new(fs::read_to_string(path)?);
        let mut value: Value = serde_json::from_str(&text).map_err(KeyFileError::Json)?;
        let key = Self::from_json(&value);
        zeroize_seed_string(&mut value);
        key
    }

    /// Write a key file with mode 0600; refuses to overwrite unless `force`.
    /// With `force` the mode of an existing file is set to 0600 before it is
    /// emptied and written.
    pub fn write_key_file(&self, path: &Path, force: bool) -> Result<(), KeyFileError> {
        let mut value = self.to_json();
        let text = serde_json::to_string_pretty(&value).map_err(KeyFileError::Json);
        zeroize_seed_string(&mut value);
        let mut text = Zeroizing::new(text?);
        text.push('\n');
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
        let mut file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.set_len(0)?;
        file.write_all(text.as_bytes())?;
        Ok(())
    }
}

/// Overwrite the hex seed held in key file JSON.
fn zeroize_seed_string(value: &mut Value) {
    if let Some(Value::String(seed)) = value.get_mut("seed") {
        seed.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_sizes() {
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[1; 32]).unwrap();
        assert_eq!(k.level(), Level::MlDsa87);
        assert_eq!(k.public_key().len(), 2592);
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap();
        assert_eq!(k.public_key().len(), 1312);
        assert_eq!(
            MlDsaIdentityKeypair::from_seed(Level::MlDsa65, &[1; 32]).unwrap_err(),
            IdentityError::UnsupportedLevel(65)
        );
    }

    #[test]
    fn debug_hides_the_seed() {
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[0xab; 32]).unwrap();
        let d = format!("{k:?}");
        assert!(!d.contains("abab"), "{d}");
        assert!(!d.contains("171, 171"), "{d}");
        assert!(d.contains(&k.short()), "{d}");
    }

    #[test]
    fn deterministic_signatures_verify_with_aws_lc() {
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[3; 32]).unwrap();
        let a = k.sign_binding(b"payload");
        assert_eq!(a, k.sign_binding(b"payload"));
        assert_eq!(a.len(), 4627);
        assert!(crate::verify(
            Level::MlDsa87,
            k.public_key(),
            b"payload",
            BINDING_CONTEXT,
            &a
        ));
        // Contexts separate the uses of the key.
        assert!(!crate::verify(
            Level::MlDsa87,
            k.public_key(),
            b"payload",
            SLOT_ROOT_CONTEXT,
            &a
        ));
        assert_ne!(a, k.sign_slot_root(b"payload"));
        assert_ne!(a, k.sign_rotation(b"payload"));
    }

    #[test]
    fn key_file_roundtrip_mode_and_checks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.json");
        for level in [Level::MlDsa87, Level::MlDsa44] {
            let _ = fs::remove_file(&path);
            let k = MlDsaIdentityKeypair::generate(level).unwrap();
            k.write_key_file(&path, false).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            assert!(k.write_key_file(&path, false).is_err(), "no overwrite");
            k.write_key_file(&path, true).unwrap();
            let back = MlDsaIdentityKeypair::read_key_file(&path).unwrap();
            assert_eq!(back.level(), level);
            assert_eq!(back.public_key(), k.public_key());
        }
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[5; 32]).unwrap();
        let mut v = k.to_json();
        v["parameter_set"] = json!(65);
        let err = MlDsaIdentityKeypair::from_json(&v).unwrap_err().to_string();
        assert!(err.contains("87 or 44"), "{err}");
        let mut v = k.to_json();
        v["public_key"] = json!(hex::encode([0u8; 2592]));
        assert!(MlDsaIdentityKeypair::from_json(&v).is_err());
        let mut v = k.to_json();
        v["kind"] = json!("solana-keypair");
        assert!(MlDsaIdentityKeypair::from_json(&v).is_err());
        // An Ed25519 keypair file (JSON byte array) is refused.
        fs::write(&path, format!("{:?}", vec![1u8; 64])).unwrap();
        assert!(MlDsaIdentityKeypair::read_key_file(&path).is_err());
    }

    /// A key file that group or others can access is refused on load.
    #[cfg(unix)]
    #[test]
    fn key_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.json");
        let k = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[5; 32]).unwrap();
        k.write_key_file(&path, false).unwrap();
        for mode in [0o640, 0o604, 0o620, 0o602, 0o644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let err = MlDsaIdentityKeypair::read_key_file(&path)
                .unwrap_err()
                .to_string();
            assert!(err.contains("chmod 600"), "{mode:o}: {err}");
            assert!(!err.contains(&hex::encode([5u8; 32])), "{err}");
        }
        for mode in [0o600, 0o400] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                MlDsaIdentityKeypair::read_key_file(&path)
                    .unwrap()
                    .public_key(),
                k.public_key()
            );
        }
        // The seed string of parsed JSON is overwritten after use.
        let mut v = k.to_json();
        zeroize_seed_string(&mut v);
        assert_eq!(v["seed"], json!(""));
    }
}
