//! Signature that authorizes an operator request to the sequencer service.
//!
//! Operator requests make the sequencer sign something, so they must come
//! from whoever holds the sequencer key. The request body and the time it was
//! made are signed with that key; the service checks the signature against
//! its own public key and refuses a request that is too old.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr::Signature};
use sha2::{Digest, Sha256};

const OPERATOR_REQUEST_DOMAIN: &[u8] = b"ABSL/OPERATOR-REQUEST/1\0";

/// How far a request's time may be from the service's clock, either way.
pub const OPERATOR_REQUEST_MAX_SKEW_SECONDS: u64 = 120;

/// Header carrying the Unix time the request was signed at, in decimal.
pub const OPERATOR_TIME_HEADER: &str = "x-absl-operator-time";

/// Header carrying the 64-byte signature in hex.
pub const OPERATOR_SIGNATURE_HEADER: &str = "x-absl-operator-signature";

/// What is signed: the route, the time and the exact body bytes.
#[must_use]
pub fn operator_request_digest(route: &str, issued_at: u64, body: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(OPERATOR_REQUEST_DOMAIN);
    hash.update(u64::try_from(route.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(route.as_bytes());
    hash.update(issued_at.to_be_bytes());
    hash.update(Sha256::digest(body));
    hash.finalize().into()
}

/// Sign an operator request with the sequencer key.
#[must_use]
pub fn sign_operator_request(
    route: &str,
    issued_at: u64,
    body: &[u8],
    sequencer_secret: &SecretKey,
) -> [u8; 64] {
    let secp = Secp256k1::new();
    secp.sign_schnorr_no_aux_rand(
        &Message::from_digest(operator_request_digest(route, issued_at, body)),
        &Keypair::from_secret_key(&secp, sequencer_secret),
    )
    .serialize()
}

/// True when the signature is the sequencer key's over this route, time and
/// body, and the time is within the allowed skew of `now`.
#[must_use]
pub fn verify_operator_request(
    route: &str,
    issued_at: u64,
    body: &[u8],
    signature: &[u8; 64],
    sequencer_key: &[u8; 32],
    now: u64,
) -> bool {
    if issued_at.abs_diff(now) > OPERATOR_REQUEST_MAX_SKEW_SECONDS {
        return false;
    }
    let (Ok(key), Ok(signature)) = (
        XOnlyPublicKey::from_slice(sequencer_key),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(
            &signature,
            &Message::from_digest(operator_request_digest(route, issued_at, body)),
            &key,
        )
        .is_ok()
}
