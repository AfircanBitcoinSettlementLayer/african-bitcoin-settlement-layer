use absl_protocol::{
    errors::ProtocolError,
    payer_block::{
        PAYER_BLOCK_V1_LEN, PayerBlockV1, SIGNED_PAYER_BLOCK_V1_LEN, SignedPayerBlockV1,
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

fn record(blocked: bool) -> PayerBlockV1 {
    PayerBlockV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        provider_key: xonly(20),
        payer_key: xonly(22),
        blocked,
        issued_at: 1_000,
    }
}

#[test]
fn round_trips_both_instructions_and_has_fixed_lengths() {
    for blocked in [true, false] {
        let signed = SignedPayerBlockV1::sign(record(blocked), &secret(20)).unwrap();
        let wire = signed.encode().unwrap();
        assert_eq!(PAYER_BLOCK_V1_LEN, 153);
        assert_eq!(wire.len(), SIGNED_PAYER_BLOCK_V1_LEN);
        assert_eq!(wire.len(), 217);
        assert_eq!(&wire[..13], b"ABSL-PBLOCK/1");
        assert_eq!(wire[144], u8::from(blocked));
        assert_eq!(SignedPayerBlockV1::decode(&wire).unwrap(), signed);
    }
}

#[test]
fn only_the_named_provider_key_can_sign() {
    assert_eq!(
        SignedPayerBlockV1::sign(record(true), &secret(22)),
        Err(ProtocolError::InvalidPayerBlock)
    );
}

#[test]
fn a_block_cannot_be_turned_into_an_unblock_or_moved_to_another_payer() {
    let wire = SignedPayerBlockV1::sign(record(true), &secret(20))
        .unwrap()
        .encode()
        .unwrap();
    let mut flipped = wire;
    flipped[144] = 0;
    assert_eq!(
        SignedPayerBlockV1::decode(&flipped),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    let mut moved = wire;
    moved[112..144].copy_from_slice(&xonly(23));
    assert_eq!(
        SignedPayerBlockV1::decode(&moved),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    let mut later = wire;
    later[152] ^= 1;
    assert_eq!(
        SignedPayerBlockV1::decode(&later),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
}

#[test]
fn rejects_invalid_fields_flag_tag_and_length() {
    for broken in [
        PayerBlockV1 {
            chain_genesis_hash: [0; 32],
            ..record(true)
        },
        PayerBlockV1 {
            pool_id: [0; 32],
            ..record(true)
        },
        PayerBlockV1 {
            issued_at: 0,
            ..record(true)
        },
        PayerBlockV1 {
            payer_key: xonly(20),
            ..record(true)
        },
    ] {
        assert_eq!(broken.validate(), Err(ProtocolError::InvalidPayerBlock));
    }
    let wire = record(true).encode().unwrap();
    let mut bad_flag = wire;
    bad_flag[144] = 2;
    assert_eq!(
        PayerBlockV1::decode(&bad_flag),
        Err(ProtocolError::InvalidPayerBlock)
    );
    let mut bad_tag = wire;
    bad_tag[0] = b'X';
    assert_eq!(
        PayerBlockV1::decode(&bad_tag),
        Err(ProtocolError::InvalidPayerBlock)
    );
    assert_eq!(
        PayerBlockV1::decode(&wire[..152]),
        Err(ProtocolError::WrongLength)
    );
}
