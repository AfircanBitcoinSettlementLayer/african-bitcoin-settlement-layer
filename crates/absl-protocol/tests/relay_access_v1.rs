use absl_protocol::{
    errors::ProtocolError,
    relay_access::{
        RELAY_ACCESS_V1_LEN, RELAY_ACCESS_V1_MAX_SKEW_SECONDS, RelayAccessV1,
        SIGNED_RELAY_ACCESS_V1_LEN, SignedRelayAccessV1,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

fn access() -> RelayAccessV1 {
    RelayAccessV1 {
        pool_id: [1; 32],
        order_id: [2; 32],
        party_key: xonly(22),
        issued_at: 1_000,
    }
}

#[test]
fn round_trips_and_has_fixed_lengths() {
    let signed = SignedRelayAccessV1::sign(access(), &secret(22)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(RELAY_ACCESS_V1_LEN, 120);
    assert_eq!(wire.len(), SIGNED_RELAY_ACCESS_V1_LEN);
    assert_eq!(wire.len(), 184);
    assert_eq!(&wire[..12], b"ABSL-RELAY/1");
    assert_eq!(SignedRelayAccessV1::decode(&wire).unwrap(), signed);
}

#[test]
fn only_the_named_key_can_sign_and_tampering_is_detected() {
    assert_eq!(
        SignedRelayAccessV1::sign(access(), &secret(23)),
        Err(ProtocolError::InvalidRelayAccess)
    );
    let mut wire = SignedRelayAccessV1::sign(access(), &secret(22))
        .unwrap()
        .encode()
        .unwrap();
    wire[60] ^= 1; // order id
    assert_eq!(
        SignedRelayAccessV1::decode(&wire),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    assert_eq!(
        SignedRelayAccessV1::decode(&wire[..183]),
        Err(ProtocolError::WrongLength)
    );
}

#[test]
fn a_request_is_bound_to_one_order_and_a_short_time() {
    let signed = SignedRelayAccessV1::sign(access(), &secret(22)).unwrap();
    signed.verify_for(&[1; 32], &[2; 32], 1_000).unwrap();
    signed
        .verify_for(&[1; 32], &[2; 32], 1_000 + RELAY_ACCESS_V1_MAX_SKEW_SECONDS)
        .unwrap();
    signed
        .verify_for(&[1; 32], &[2; 32], 1_000 - RELAY_ACCESS_V1_MAX_SKEW_SECONDS)
        .unwrap();
    for (pool, order, now) in [
        ([1; 32], [2; 32], 1_061),
        ([1; 32], [2; 32], 939),
        ([1; 32], [3; 32], 1_000),
        ([9; 32], [2; 32], 1_000),
    ] {
        assert_eq!(
            signed.verify_for(&pool, &order, now),
            Err(ProtocolError::InvalidRelayAccess)
        );
    }
}

#[test]
fn rejects_zero_fields_and_a_wrong_tag() {
    for broken in [
        RelayAccessV1 {
            pool_id: [0; 32],
            ..access()
        },
        RelayAccessV1 {
            order_id: [0; 32],
            ..access()
        },
        RelayAccessV1 {
            issued_at: 0,
            ..access()
        },
    ] {
        assert_eq!(broken.validate(), Err(ProtocolError::InvalidRelayAccess));
    }
    let mut wire = access().encode().unwrap();
    wire[0] = b'X';
    assert_eq!(
        RelayAccessV1::decode(&wire),
        Err(ProtocolError::InvalidRelayAccess)
    );
}
