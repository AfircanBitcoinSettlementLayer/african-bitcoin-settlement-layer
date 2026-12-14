use absl_protocol::{
    errors::ProtocolError,
    reservation_record::{ReservationRecordV1, SignedReservationV1},
};
use secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).expect("test secret is valid")
}

fn record(
    secret_key: &SecretKey,
    sequence: u64,
    previous_record_hash: [u8; 32],
) -> ReservationRecordV1 {
    let secp = Secp256k1::new();
    let keypair = secp256k1::Keypair::from_secret_key(&secp, secret_key);
    let (provider_key, _) = XOnlyPublicKey::from_keypair(&keypair);
    ReservationRecordV1 {
        chain_genesis_hash: [3; 32],
        provider_key: provider_key.serialize(),
        order_id: [2; 32],
        terms_digest: [4; 32],
        sats_amount: 25_000,
        sequence,
        previous_record_hash,
    }
}

#[test]
fn signed_reservation_round_trips_and_wallet_binds_provider_identity() {
    let provider_secret = secret(1);
    let signed = SignedReservationV1::sign(record(&provider_secret, 1, [0; 32]), &provider_secret)
        .expect("provider can sign its reservation");

    signed.verify().expect("signature verifies");
    signed
        .verify_from(&signed.record.provider_key)
        .expect("wallet-selected provider matches");
    let wire = signed.encode().expect("valid record encodes");
    assert_eq!(wire.len(), 254);
    assert_eq!(SignedReservationV1::decode(&wire), Ok(signed.clone()));

    let other_provider = record(&secret(2), 1, [0; 32]).provider_key;
    assert_eq!(
        signed.verify_from(&other_provider),
        Err(ProtocolError::ProviderIdentityMismatch)
    );
}

#[test]
fn any_signed_field_change_invalidates_signature() {
    let provider_secret = secret(1);
    let mut signed =
        SignedReservationV1::sign(record(&provider_secret, 1, [0; 32]), &provider_secret)
            .expect("provider can sign its reservation");
    signed.record.sats_amount += 1;
    assert_eq!(signed.verify(), Err(ProtocolError::InvalidSchnorrSignature));
}

#[test]
fn signed_successor_must_link_to_previous_record() {
    let provider_secret = secret(1);
    let first = SignedReservationV1::sign(record(&provider_secret, 1, [0; 32]), &provider_secret)
        .expect("first record signs");
    let next_record = record(
        &provider_secret,
        2,
        first.record.record_hash().expect("hashes record"),
    );
    let next = SignedReservationV1::sign(next_record, &provider_secret).expect("next signs");
    next.verify_successor_of(&first)
        .expect("sequence and parent hash match");

    let wrong_parent =
        SignedReservationV1::sign(record(&provider_secret, 2, [9; 32]), &provider_secret)
            .expect("record is still signed by provider");
    assert_eq!(
        wrong_parent.verify_successor_of(&first),
        Err(ProtocolError::InvalidRecordChain)
    );
}

#[test]
fn decoder_rejects_wrong_length_and_bad_tag() {
    let provider_secret = secret(1);
    let signed = SignedReservationV1::sign(record(&provider_secret, 1, [0; 32]), &provider_secret)
        .expect("provider can sign its reservation");
    let mut wire = signed.encode().expect("valid record encodes");
    assert_eq!(
        SignedReservationV1::decode(&wire[..wire.len() - 1]),
        Err(ProtocolError::WrongLength)
    );
    wire[0] ^= 1;
    assert_eq!(
        SignedReservationV1::decode(&wire),
        Err(ProtocolError::UnsupportedVersion)
    );
}
