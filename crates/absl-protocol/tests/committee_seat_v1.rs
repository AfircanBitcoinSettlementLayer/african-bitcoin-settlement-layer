use absl_protocol::{
    committee_seat::{
        COMMITTEE_SEAT_V1_LEN, CommitteeSeatV1, PROVIDER_ADMISSION_V1_LEN,
        PROVIDER_ADMISSION_V1_MAX_VALIDITY_SECONDS, ProviderAdmissionV1,
        SIGNED_COMMITTEE_SEAT_V1_LEN, SIGNED_PROVIDER_ADMISSION_V1_LEN, SeatHolderClass,
        SignedCommitteeSeatV1, SignedProviderAdmissionV1,
    },
    errors::ProtocolError,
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

// Provider 20, registrar 21, seat operator 30, committee key 40.
fn admission() -> ProviderAdmissionV1 {
    ProviderAdmissionV1 {
        chain_genesis_hash: [1; 32],
        provider_key: xonly(20),
        registrar_key: xonly(21),
        identity_commitment: [9; 32],
        registered_at: 1_000,
        valid_until: 1_000 + 86_400,
    }
}

fn seat(class: SeatHolderClass) -> CommitteeSeatV1 {
    CommitteeSeatV1 {
        chain_genesis_hash: [1; 32],
        pool_provider_key: xonly(20),
        operator_key: xonly(30),
        committee_key: xonly(40),
        class,
        issued_at: 1_000,
    }
}

#[test]
fn admission_round_trips_with_fixed_lengths_and_needs_both_signatures() {
    let signed = SignedProviderAdmissionV1::sign(admission(), &secret(20), &secret(21)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(PROVIDER_ADMISSION_V1_LEN, 160);
    assert_eq!(wire.len(), SIGNED_PROVIDER_ADMISSION_V1_LEN);
    assert_eq!(wire.len(), 288);
    assert_eq!(&wire[..15], b"ABSL-PROVIDER/1");
    assert_eq!(SignedProviderAdmissionV1::decode(&wire).unwrap(), signed);
    signed.verify_from(&xonly(21)).unwrap();
    // A registrar this sequencer does not trust.
    assert_eq!(
        signed.verify_from(&xonly(22)),
        Err(ProtocolError::InvalidProviderAdmission)
    );
    // Neither party can sign for the other.
    assert_eq!(
        SignedProviderAdmissionV1::sign(admission(), &secret(21), &secret(21)),
        Err(ProtocolError::InvalidProviderAdmission)
    );
    assert_eq!(
        SignedProviderAdmissionV1::sign(admission(), &secret(20), &secret(20)),
        Err(ProtocolError::InvalidProviderAdmission)
    );
    // The signatures are not interchangeable.
    let mut swapped = signed.clone();
    std::mem::swap(
        &mut swapped.provider_signature,
        &mut swapped.registrar_signature,
    );
    assert_eq!(
        swapped.verify(),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    // Changing any signed byte breaks it.
    let mut longer = wire;
    longer[159] ^= 1;
    assert_eq!(
        SignedProviderAdmissionV1::decode(&longer),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
}

#[test]
fn admission_is_time_limited_and_rejects_invalid_fields() {
    let record = admission();
    assert!(!record.is_valid_at(999));
    assert!(record.is_valid_at(1_000));
    assert!(!record.is_valid_at(1_000 + 86_400));
    for broken in [
        ProviderAdmissionV1 {
            chain_genesis_hash: [0; 32],
            ..admission()
        },
        ProviderAdmissionV1 {
            registered_at: 0,
            ..admission()
        },
        ProviderAdmissionV1 {
            valid_until: 1_000,
            ..admission()
        },
        ProviderAdmissionV1 {
            valid_until: 1_000 + PROVIDER_ADMISSION_V1_MAX_VALIDITY_SECONDS + 1,
            ..admission()
        },
        ProviderAdmissionV1 {
            registrar_key: xonly(20),
            ..admission()
        },
    ] {
        assert_eq!(
            broken.validate(),
            Err(ProtocolError::InvalidProviderAdmission)
        );
    }
    let wire = admission().encode().unwrap();
    let mut bad_tag = wire;
    bad_tag[0] = b'X';
    assert_eq!(
        ProviderAdmissionV1::decode(&bad_tag),
        Err(ProtocolError::InvalidProviderAdmission)
    );
    assert_eq!(
        ProviderAdmissionV1::decode(&wire[..159]),
        Err(ProtocolError::WrongLength)
    );
}

#[test]
fn seat_round_trips_and_needs_the_operator_and_the_committee_key() {
    for (class, code) in [(SeatHolderClass::Provider, 1), (SeatHolderClass::Wallet, 2)] {
        let signed = SignedCommitteeSeatV1::sign(seat(class), &secret(30), &secret(40)).unwrap();
        let wire = signed.encode().unwrap();
        assert_eq!(COMMITTEE_SEAT_V1_LEN, 153);
        assert_eq!(wire.len(), SIGNED_COMMITTEE_SEAT_V1_LEN);
        assert_eq!(wire.len(), 281);
        assert_eq!(&wire[..11], b"ABSL-SEAT/1");
        assert_eq!(wire[144], code);
        assert_eq!(SignedCommitteeSeatV1::decode(&wire).unwrap(), signed);
    }
    // An operator cannot claim a committee key it does not control, and the
    // holder of a committee key cannot name someone else as its operator.
    assert_eq!(
        SignedCommitteeSeatV1::sign(seat(SeatHolderClass::Provider), &secret(30), &secret(41)),
        Err(ProtocolError::InvalidCommitteeSeat)
    );
    assert_eq!(
        SignedCommitteeSeatV1::sign(seat(SeatHolderClass::Provider), &secret(31), &secret(40)),
        Err(ProtocolError::InvalidCommitteeSeat)
    );
}

#[test]
fn a_seat_cannot_be_moved_to_another_pool_class_or_key() {
    let wire = SignedCommitteeSeatV1::sign(seat(SeatHolderClass::Wallet), &secret(30), &secret(40))
        .unwrap()
        .encode()
        .unwrap();
    // Another provider's pool.
    let mut moved = wire;
    moved[48..80].copy_from_slice(&xonly(23));
    // A wallet seat presented as a provider seat.
    let mut reclassed = wire;
    reclassed[144] = 1;
    // Another committee key.
    let mut rekeyed = wire;
    rekeyed[112..144].copy_from_slice(&xonly(41));
    for tampered in [moved, reclassed, rekeyed] {
        assert_eq!(
            SignedCommitteeSeatV1::decode(&tampered),
            Err(ProtocolError::InvalidSchnorrSignature)
        );
    }
}

#[test]
fn seat_rejects_the_pools_own_provider_shared_keys_and_bad_bytes() {
    for broken in [
        // The pool's own provider holds no seat.
        CommitteeSeatV1 {
            operator_key: xonly(20),
            ..seat(SeatHolderClass::Provider)
        },
        // An identity key is never also a committee key.
        CommitteeSeatV1 {
            committee_key: xonly(30),
            ..seat(SeatHolderClass::Provider)
        },
        CommitteeSeatV1 {
            committee_key: xonly(20),
            ..seat(SeatHolderClass::Provider)
        },
        CommitteeSeatV1 {
            chain_genesis_hash: [0; 32],
            ..seat(SeatHolderClass::Provider)
        },
        CommitteeSeatV1 {
            issued_at: 0,
            ..seat(SeatHolderClass::Provider)
        },
    ] {
        assert_eq!(broken.validate(), Err(ProtocolError::InvalidCommitteeSeat));
    }
    let wire = seat(SeatHolderClass::Provider).encode().unwrap();
    for class in [0, 3] {
        let mut bad_class = wire;
        bad_class[144] = class;
        assert_eq!(
            CommitteeSeatV1::decode(&bad_class),
            Err(ProtocolError::InvalidCommitteeSeat)
        );
    }
    let mut bad_tag = wire;
    bad_tag[0] = b'X';
    assert_eq!(
        CommitteeSeatV1::decode(&bad_tag),
        Err(ProtocolError::InvalidCommitteeSeat)
    );
    assert_eq!(
        CommitteeSeatV1::decode(&wire[..152]),
        Err(ProtocolError::WrongLength)
    );
}
