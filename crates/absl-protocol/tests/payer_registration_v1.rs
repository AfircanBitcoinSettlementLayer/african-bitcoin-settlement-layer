use absl_protocol::{
    errors::ProtocolError,
    payer_registration::{
        PAYER_REGISTRATION_V1_LEN, PAYER_REGISTRATION_V1_MAX_VALIDITY_SECONDS, PayerRegistrationV1,
        SIGNED_PAYER_REGISTRATION_V1_LEN, SignedPayerRegistrationV1,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn key(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

fn record() -> PayerRegistrationV1 {
    PayerRegistrationV1 {
        chain_genesis_hash: [1; 32],
        payer_key: key(4),
        registrar_key: key(3),
        identity_commitment: [9; 32],
        affiliated_provider_key: [0; 32],
        registered_at: 1_000,
        valid_until: 1_000 + 86_400,
    }
}

#[test]
fn round_trips_and_has_fixed_lengths() {
    let signed = SignedPayerRegistrationV1::sign(record(), &secret(4), &secret(3)).unwrap();
    assert_eq!(PAYER_REGISTRATION_V1_LEN, 192);
    assert_eq!(SIGNED_PAYER_REGISTRATION_V1_LEN, 320);
    let bytes = signed.encode().unwrap();
    assert_eq!(SignedPayerRegistrationV1::decode(&bytes).unwrap(), signed);
    signed.verify_from(&key(3)).unwrap();
    assert!(signed.record.is_valid_at(1_000));
    assert!(signed.record.is_valid_at(1_000 + 86_400));
    assert!(!signed.record.is_valid_at(999));
    assert!(!signed.record.is_valid_at(1_000 + 86_401));
    assert!(!signed.record.has_affiliated_provider());
}

#[test]
fn signing_requires_the_named_payer_and_registrar_keys() {
    assert_eq!(
        SignedPayerRegistrationV1::sign(record(), &secret(5), &secret(3)),
        Err(ProtocolError::PayerIdentityMismatch)
    );
    assert_eq!(
        SignedPayerRegistrationV1::sign(record(), &secret(4), &secret(5)),
        Err(ProtocolError::RegistrarIdentityMismatch)
    );
}

#[test]
fn rejects_an_untrusted_registrar_and_tampered_bytes() {
    let signed = SignedPayerRegistrationV1::sign(record(), &secret(4), &secret(3)).unwrap();
    assert_eq!(
        signed.verify_from(&key(7)),
        Err(ProtocolError::RegistrarIdentityMismatch)
    );
    let mut bytes = signed.encode().unwrap();
    bytes[16 + 32 * 3] ^= 1; // identity commitment
    assert_eq!(
        SignedPayerRegistrationV1::decode(&bytes),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    // A registrar signature does not transfer to another payer signature.
    let other = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            identity_commitment: [8; 32],
            ..record()
        },
        &secret(4),
        &secret(3),
    )
    .unwrap();
    let mixed = SignedPayerRegistrationV1 {
        record: signed.record.clone(),
        payer_signature: signed.payer_signature,
        registrar_signature: other.registrar_signature,
    };
    assert_eq!(mixed.verify(), Err(ProtocolError::InvalidSchnorrSignature));
}

#[test]
fn rejects_invalid_fields() {
    let cases = [
        PayerRegistrationV1 {
            chain_genesis_hash: [0; 32],
            ..record()
        },
        PayerRegistrationV1 {
            identity_commitment: [0; 32],
            ..record()
        },
        PayerRegistrationV1 {
            registrar_key: key(4),
            ..record()
        },
        PayerRegistrationV1 {
            affiliated_provider_key: key(4),
            ..record()
        },
        PayerRegistrationV1 {
            registered_at: 0,
            ..record()
        },
        PayerRegistrationV1 {
            valid_until: 1_000,
            ..record()
        },
        PayerRegistrationV1 {
            valid_until: 1_000 + PAYER_REGISTRATION_V1_MAX_VALIDITY_SECONDS + 1,
            ..record()
        },
    ];
    for case in cases {
        assert_eq!(
            case.validate(),
            Err(ProtocolError::InvalidPayerRegistration),
            "{case:?}"
        );
    }
    assert_eq!(
        PayerRegistrationV1 {
            affiliated_provider_key: [0xff; 32],
            ..record()
        }
        .validate(),
        Err(ProtocolError::InvalidXOnlyPublicKey)
    );
}

#[test]
fn a_provider_can_register_as_a_payer_with_a_separate_key() {
    let provider_identity = key(20);
    let signed = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            affiliated_provider_key: provider_identity,
            ..record()
        },
        &secret(4),
        &secret(3),
    )
    .unwrap();
    assert!(signed.record.has_affiliated_provider());
    assert_eq!(signed.record.affiliated_provider_key, provider_identity);
}

#[test]
fn rejects_wrong_length_and_version() {
    let signed = SignedPayerRegistrationV1::sign(record(), &secret(4), &secret(3)).unwrap();
    let mut bytes = signed.encode().unwrap().to_vec();
    bytes.push(0);
    assert_eq!(
        SignedPayerRegistrationV1::decode(&bytes),
        Err(ProtocolError::WrongLength)
    );
    let mut bytes = signed.encode().unwrap();
    bytes[11] = b'2';
    assert_eq!(
        SignedPayerRegistrationV1::decode(&bytes),
        Err(ProtocolError::UnsupportedVersion)
    );
}
