//! Key files locked with a passphrase: `ABSL-KEY/1`.
//!
//! A secret key is never written in the clear. It is sealed with
//! XChaCha20-Poly1305 under a key stretched from the passphrase with
//! Argon2id (64 MiB, 3 passes), so a stolen file is useless without the
//! passphrase and slow to guess at. The file also names the key's public
//! key, so the right file can be found without unlocking it; opening checks
//! that the secret matches it.
//!
//! The file is one line of text:
//! `ABSL-KEY/1 <public key> <salt> <nonce> <sealed secret>`, all hex.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

pub const KEY_FILE_TAG: &str = "ABSL-KEY/1";
/// The shortest passphrase accepted for a new file.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyFileError {
    /// The passphrase is shorter than [`MIN_PASSPHRASE_CHARS`].
    WeakPassphrase,
    /// The text is not an `ABSL-KEY/1` file.
    NotAKeyFile,
    /// The passphrase does not open the file, or the file was changed.
    WrongPassphrase,
    /// No randomness was available.
    NoRandomness,
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WeakPassphrase => "the passphrase must be at least 12 characters",
            Self::NotAKeyFile => "this is not an ABSL-KEY/1 key file",
            Self::WrongPassphrase => {
                "the passphrase does not open this key file, or the file was changed"
            }
            Self::NoRandomness => "no randomness was available",
        })
    }
}

impl std::error::Error for KeyFileError {}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn stretch(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32], KeyFileError> {
    let params =
        Params::new(MEMORY_KIB, PASSES, 1, Some(32)).map_err(|_| KeyFileError::NotAKeyFile)?;
    let mut key = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| KeyFileError::NotAKeyFile)?;
    Ok(key)
}

/// The x-only public key of a secret key.
#[must_use]
pub fn public_key(secret: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
        .0
        .serialize()
}

/// A new random secret key.
pub fn new_secret() -> Result<SecretKey, KeyFileError> {
    loop {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).map_err(|_| KeyFileError::NoRandomness)?;
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
}

/// Lock `secret` with `passphrase`, using fresh randomness for the salt and
/// nonce.
pub fn lock(secret: &SecretKey, passphrase: &str) -> Result<String, KeyFileError> {
    let mut salt = [0; 16];
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut salt).map_err(|_| KeyFileError::NoRandomness)?;
    getrandom::getrandom(&mut nonce).map_err(|_| KeyFileError::NoRandomness)?;
    lock_with(secret, passphrase, salt, nonce)
}

/// Lock `secret` with `passphrase` and the given salt and nonce. Use
/// [`lock`] unless the bytes must be repeatable, as in a test.
pub fn lock_with(
    secret: &SecretKey,
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 24],
) -> Result<String, KeyFileError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(KeyFileError::WeakPassphrase);
    }
    let public = public_key(secret);
    let key = stretch(passphrase, &salt)?;
    let aad = [KEY_FILE_TAG.as_bytes(), &public].concat();
    let sealed = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &secret.secret_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| KeyFileError::NotAKeyFile)?;
    Ok(format!(
        "{KEY_FILE_TAG} {} {} {} {}\n",
        hex(&public),
        hex(&salt),
        hex(&nonce),
        hex(&sealed)
    ))
}

/// The public key a key file names, read without the passphrase.
pub fn file_public_key(text: &str) -> Result<[u8; 32], KeyFileError> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    match fields.as_slice() {
        [tag, public, _, _, _] if *tag == KEY_FILE_TAG => {
            unhex::<32>(public).ok_or(KeyFileError::NotAKeyFile)
        }
        _ => Err(KeyFileError::NotAKeyFile),
    }
}

/// Open a key file with its passphrase.
pub fn unlock(text: &str, passphrase: &str) -> Result<SecretKey, KeyFileError> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [tag, public, salt, nonce, sealed] = fields.as_slice() else {
        return Err(KeyFileError::NotAKeyFile);
    };
    if *tag != KEY_FILE_TAG {
        return Err(KeyFileError::NotAKeyFile);
    }
    let public = unhex::<32>(public).ok_or(KeyFileError::NotAKeyFile)?;
    let salt = unhex::<16>(salt).ok_or(KeyFileError::NotAKeyFile)?;
    let nonce = unhex::<24>(nonce).ok_or(KeyFileError::NotAKeyFile)?;
    let sealed = unhex::<48>(sealed).ok_or(KeyFileError::NotAKeyFile)?;
    let key = stretch(passphrase, &salt)?;
    let aad = [KEY_FILE_TAG.as_bytes(), &public].concat();
    let opened = XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &sealed,
                aad: &aad,
            },
        )
        .map_err(|_| KeyFileError::WrongPassphrase)?;
    let secret = SecretKey::from_slice(&opened).map_err(|_| KeyFileError::WrongPassphrase)?;
    if public_key(&secret) != public {
        return Err(KeyFileError::WrongPassphrase);
    }
    Ok(secret)
}

/// Load the secret key a program is configured with, by the name of its
/// setting (for example `ABSL_SEQUENCER_KEY`):
///
/// - `<NAME>_FILE`: an `ABSL-KEY/1` file, opened with the passphrase from
///   `ABSL_KEY_PASSPHRASE_FILE` (a file holding it) or `ABSL_KEY_PASSPHRASE`;
/// - `<NAME>_HEX`: the key in the clear, refused unless
///   `ABSL_ALLOW_PLAIN_KEYS=1` is set, which is meant for tests only.
pub fn load_from_env(name: &str) -> Result<SecretKey, String> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {name}_FILE {path}: {error}"))?;
        let passphrase = match std::env::var("ABSL_KEY_PASSPHRASE_FILE") {
            Ok(file) => std::fs::read_to_string(&file)
                .map_err(|error| format!("cannot read ABSL_KEY_PASSPHRASE_FILE {file}: {error}"))?
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
            Err(_) => std::env::var("ABSL_KEY_PASSPHRASE").map_err(|_| {
                format!(
                    "{name}_FILE is locked: set ABSL_KEY_PASSPHRASE_FILE or ABSL_KEY_PASSPHRASE"
                )
            })?,
        };
        return unlock(&text, &passphrase).map_err(|error| format!("{name}_FILE {path}: {error}"));
    }
    if let Ok(value) = std::env::var(format!("{name}_HEX")) {
        if std::env::var("ABSL_ALLOW_PLAIN_KEYS").as_deref() != Ok("1") {
            return Err(format!(
                "{name}_HEX holds a key in the clear and is refused; lock it in a key file with `abslctl key lock` and set {name}_FILE (ABSL_ALLOW_PLAIN_KEYS=1 allows it for tests)"
            ));
        }
        let bytes =
            unhex::<32>(value.trim()).ok_or(format!("{name}_HEX is not 64 hex characters"))?;
        return SecretKey::from_slice(&bytes).map_err(|_| format!("{name}_HEX is not a valid key"));
    }
    Err(format!("set {name}_FILE to the key file"))
}
