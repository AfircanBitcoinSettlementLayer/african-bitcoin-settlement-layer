use absl_protocol::{
    errors::ProtocolError,
    pool_lifecycle::{
        POOL_LIFECYCLE_EVENT_V1_LEN, POOL_ORDER_ACTION_V1_LEN, PoolOrderActionKind,
        PoolOrderActionV1, SignedPoolLifecycleEventV1,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}
fn xonly(secret: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
        .0
        .serialize()
}

fn action(kind: PoolOrderActionKind) -> PoolOrderActionV1 {
    PoolOrderActionV1::sign(
        [1; 32],
        [2; 32],
        1,
        3,
        [4; 32],
        5_000,
        [6; 32],
        kind,
        &key(7),
    )
    .unwrap()
}

#[test]
fn actor_action_and_sequencer_event_are_canonical_and_bound() {
    let action = action(PoolOrderActionKind::FiatPaid);
    let bytes = action.encode().unwrap();
    assert_eq!(bytes.len(), POOL_ORDER_ACTION_V1_LEN);
    assert_eq!(PoolOrderActionV1::decode(&bytes).unwrap(), action);
    let event = SignedPoolLifecycleEventV1::sign(action, 1, [0; 32], 100, &key(8)).unwrap();
    let wire = event.encode().unwrap();
    assert_eq!(wire.len(), POOL_LIFECYCLE_EVENT_V1_LEN);
    assert_eq!(
        SignedPoolLifecycleEventV1::decode(&wire, &xonly(&key(8))).unwrap(),
        event
    );
    assert_eq!(
        SignedPoolLifecycleEventV1::decode(&wire, &xonly(&key(9))),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
    let mut changed = wire;
    changed[200] ^= 1;
    assert!(SignedPoolLifecycleEventV1::decode(&changed, &xonly(&key(8))).is_err());
}

#[test]
fn appeal_requires_payer_key_and_release_cannot_be_actor_signed() {
    let release = PoolOrderActionV1::release_for([1; 32], [2; 32], 1, 3, [4; 32], 5_000, [6; 32]);
    assert_eq!(release.encode(), Err(ProtocolError::InvalidRecordChain));
    let appeal = action(PoolOrderActionKind::Appeal);
    let event = SignedPoolLifecycleEventV1::sign(appeal, 1, [0; 32], 100, &key(8)).unwrap();
    let mut wire = event.encode().unwrap();
    wire[264] ^= 1;
    assert!(SignedPoolLifecycleEventV1::decode(&wire, &xonly(&key(8))).is_err());
}
