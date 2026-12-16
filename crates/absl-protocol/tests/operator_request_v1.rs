use absl_protocol::operator_request::{
    OPERATOR_REQUEST_MAX_SKEW_SECONDS, sign_operator_request, verify_operator_request,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn key(byte: u8) -> (SecretKey, [u8; 32]) {
    let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
    let public =
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret))
            .0
            .serialize();
    (secret, public)
}

#[test]
fn only_the_sequencer_key_can_sign_and_nothing_signed_can_be_changed() {
    let (secret, public) = key(7);
    let (other_secret, _) = key(8);
    let body = br#"{"fee_reserve_sats":1}"#;
    let signature = sign_operator_request("/v1/operator/pools", 1_000, body, &secret);
    assert!(verify_operator_request(
        "/v1/operator/pools",
        1_000,
        body,
        &signature,
        &public,
        1_000
    ));
    // Another key, another route, another time or another body all fail.
    let forged = sign_operator_request("/v1/operator/pools", 1_000, body, &other_secret);
    assert!(!verify_operator_request(
        "/v1/operator/pools",
        1_000,
        body,
        &forged,
        &public,
        1_000
    ));
    assert!(!verify_operator_request(
        "/v1/operator/other",
        1_000,
        body,
        &signature,
        &public,
        1_000
    ));
    assert!(!verify_operator_request(
        "/v1/operator/pools",
        1_001,
        body,
        &signature,
        &public,
        1_001
    ));
    assert!(!verify_operator_request(
        "/v1/operator/pools",
        1_000,
        br#"{"fee_reserve_sats":2}"#,
        &signature,
        &public,
        1_000
    ));
}

#[test]
fn a_request_is_refused_once_it_is_too_old_or_too_far_ahead() {
    let (secret, public) = key(7);
    let signature = sign_operator_request("/r", 10_000, b"x", &secret);
    let check = |now| verify_operator_request("/r", 10_000, b"x", &signature, &public, now);
    assert!(check(10_000 + OPERATOR_REQUEST_MAX_SKEW_SECONDS));
    assert!(!check(10_001 + OPERATOR_REQUEST_MAX_SKEW_SECONDS));
    assert!(check(10_000 - OPERATOR_REQUEST_MAX_SKEW_SECONDS));
    assert!(!check(9_999 - OPERATOR_REQUEST_MAX_SKEW_SECONDS));
}
