use absl_protocol::sequencer_takeover::{
    SIGNED_SEQUENCER_TAKEOVER_V1_LEN, SequencerTakeoverV1, SignedSequencerTakeoverV1,
    approve_takeover,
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

fn confirm(committee: u8, new: u8) -> SignedSequencerTakeoverV1 {
    SignedSequencerTakeoverV1::sign(
        SequencerTakeoverV1 {
            chain_genesis_hash: [1; 32],
            pool_id: [9; 32],
            old_sequencer_key: xonly(21),
            new_sequencer_key: xonly(new),
            last_head_hash: [5; 32],
            committee_key: xonly(committee),
            last_seen_alive_at: 1_000,
            silence_seconds: 600,
            issued_at: 1_600 + u64::from(committee),
        },
        &secret(committee),
    )
    .unwrap()
}

#[test]
fn a_confirmation_says_the_key_holder_waited_out_the_silence() {
    let one = confirm(31, 22);
    let wire = one.encode().unwrap();
    assert_eq!(wire.len(), SIGNED_SEQUENCER_TAKEOVER_V1_LEN);
    assert_eq!(SignedSequencerTakeoverV1::decode(&wire).unwrap(), one);
    let mut early = one.record.clone();
    early.issued_at = 1_599;
    assert!(SignedSequencerTakeoverV1::sign(early, &secret(31)).is_err());
    let mut changed = wire;
    changed[100] ^= 1;
    assert!(SignedSequencerTakeoverV1::decode(&changed).is_err());
}

#[test]
fn a_takeover_needs_enough_key_holders_for_one_of_the_pools_standbys() {
    let seats = [xonly(31), xonly(32), xonly(33)];
    let standbys = [xonly(22), xonly(23)];
    assert!(approve_takeover(&[confirm(31, 22)], &seats, 2, &standbys, 600).is_err());
    assert!(
        approve_takeover(
            &[confirm(31, 22), confirm(31, 22)],
            &seats,
            2,
            &standbys,
            600
        )
        .is_err()
    );
    assert!(
        approve_takeover(
            &[confirm(31, 22), confirm(34, 22)],
            &seats,
            2,
            &standbys,
            600
        )
        .is_err()
    );
    // Two standbys cannot add up: each key holder confirmed a different one.
    assert!(
        approve_takeover(
            &[confirm(31, 22), confirm(32, 23)],
            &seats,
            2,
            &standbys,
            600
        )
        .is_err()
    );
    // A key that is not a standby of the pool gets nothing.
    assert!(
        approve_takeover(
            &[confirm(31, 24), confirm(32, 24)],
            &seats,
            2,
            &standbys,
            600
        )
        .is_err()
    );
    // A confirmation that waited less than the pool's silence does not count.
    assert!(
        approve_takeover(
            &[confirm(31, 22), confirm(32, 22)],
            &seats,
            2,
            &standbys,
            900
        )
        .is_err()
    );
    let approved = approve_takeover(
        &[confirm(33, 22), confirm(31, 22)],
        &seats,
        2,
        &standbys,
        600,
    )
    .unwrap();
    assert_eq!(approved.new_sequencer_key, xonly(22));
    let mut expected = vec![xonly(31), xonly(33)];
    expected.sort_unstable();
    assert_eq!(approved.approved_by, expected);
}
