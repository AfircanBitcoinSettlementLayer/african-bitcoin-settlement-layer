use absl_protocol::{
    errors::ProtocolError,
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
};
use secp256k1::SecretKey;

fn key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn intent() -> OrderIntentV1 {
    OrderIntentV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        sats_amount: 5_000,
        refund_commitment: [4; 32],
        wallet_nonce: [5; 32],
    }
}

#[test]
fn signed_intent_round_trips_and_is_valid_only_inside_its_short_window() {
    let signed = SignedOrderIntentV1::sign(intent(), 1_000, 1_120, &key(6)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(wire.len(), 312);
    assert_eq!(SignedOrderIntentV1::decode(&wire).unwrap(), signed);
    signed.verify_at(1_000).unwrap();
    signed.verify_at(1_120).unwrap();
    assert_eq!(
        signed.verify_at(999),
        Err(ProtocolError::InvalidOrderIntent)
    );
    assert_eq!(
        signed.verify_at(1_121),
        Err(ProtocolError::InvalidOrderIntent)
    );
}

#[test]
fn signed_intent_rejects_changed_request_identity_or_expiry() {
    let signed = SignedOrderIntentV1::sign(intent(), 1_000, 1_120, &key(6)).unwrap();
    let mut changed = signed.clone();
    changed.intent.sats_amount += 1;
    assert_eq!(
        changed.verify(),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    let mut changed = signed.clone();
    changed.expires_at += 1;
    assert_eq!(
        changed.verify(),
        Err(ProtocolError::InvalidSchnorrSignature)
    );

    assert_eq!(
        SignedOrderIntentV1::sign(intent(), 1_000, 1_181, &key(6)),
        Err(ProtocolError::InvalidOrderIntent)
    );
}

#[test]
fn public_request_commitment_binds_wallet_identity_and_validity_window() {
    let first = SignedOrderIntentV1::sign(intent(), 1_000, 1_120, &key(6)).unwrap();
    let second = SignedOrderIntentV1::sign(intent(), 1_001, 1_121, &key(7)).unwrap();
    assert_ne!(
        first.request_commitment().unwrap(),
        second.request_commitment().unwrap()
    );
}
