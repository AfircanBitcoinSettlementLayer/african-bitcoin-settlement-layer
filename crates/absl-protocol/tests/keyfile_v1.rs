use absl_protocol::keyfile::{
    KeyFileError, file_public_key, lock, lock_with, new_secret, public_key, unlock,
};

const PASSPHRASE: &str = "correct horse battery";

#[test]
fn a_locked_key_opens_only_with_its_passphrase_and_is_never_in_the_file() {
    let secret = new_secret().unwrap();
    let text = lock(&secret, PASSPHRASE).unwrap();
    assert!(text.starts_with("ABSL-KEY/1 "));
    // The secret is not in the file in any readable form.
    let secret_hex: String = secret
        .secret_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(!text.contains(&secret_hex));
    // The public key can be read without the passphrase.
    assert_eq!(file_public_key(&text).unwrap(), public_key(&secret));
    assert_eq!(unlock(&text, PASSPHRASE).unwrap(), secret);
    assert_eq!(
        unlock(&text, "correct horse battery!"),
        Err(KeyFileError::WrongPassphrase)
    );
    // Locking twice gives two different files for the same key.
    assert_ne!(lock(&secret, PASSPHRASE).unwrap(), text);
}

#[test]
fn a_changed_file_or_a_short_passphrase_is_refused() {
    let secret = new_secret().unwrap();
    assert_eq!(lock(&secret, "short"), Err(KeyFileError::WeakPassphrase));
    let text = lock_with(&secret, PASSPHRASE, [1; 16], [2; 24]).unwrap();
    // Another key's public key put in the file: refused.
    let other = public_key(&new_secret().unwrap());
    let other_hex: String = other.iter().map(|byte| format!("{byte:02x}")).collect();
    let fields: Vec<&str> = text.split_whitespace().collect();
    let swapped = format!(
        "{} {} {} {} {}",
        fields[0], other_hex, fields[2], fields[3], fields[4]
    );
    assert_eq!(
        unlock(&swapped, PASSPHRASE),
        Err(KeyFileError::WrongPassphrase)
    );
    // One sealed byte changed: refused.
    let mut sealed = fields[4].to_owned();
    let flipped = if sealed.ends_with('0') { '1' } else { '0' };
    sealed.pop();
    sealed.push(flipped);
    let changed = format!(
        "{} {} {} {} {}",
        fields[0], fields[1], fields[2], fields[3], sealed
    );
    assert_eq!(
        unlock(&changed, PASSPHRASE),
        Err(KeyFileError::WrongPassphrase)
    );
    assert_eq!(
        unlock("not a key file", PASSPHRASE),
        Err(KeyFileError::NotAKeyFile)
    );
}
