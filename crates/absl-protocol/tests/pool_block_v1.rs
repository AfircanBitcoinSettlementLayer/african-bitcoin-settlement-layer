use absl_protocol::{
    errors::ProtocolError,
    pool_block::{PoolBlockDecision, PoolBlockEntryV1, PoolBlockV1, SignedPoolBlockV1},
};
use secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};

fn key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn first_block(secret: &SecretKey) -> PoolBlockV1 {
    let keypair = secp256k1::Keypair::from_secret_key(&Secp256k1::new(), secret);
    let (pubkey, _) = XOnlyPublicKey::from_keypair(&keypair);
    PoolBlockV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        sequencer_key: pubkey.serialize(),
        sequence: 1,
        previous_block_hash: [0; 32],
        window_start: 100,
        committed_at: 160,
        net_base_sats: 20_000,
        aggregate_cap_sats: 10_000,
        active_exposure_before: 0,
        active_exposure_after: 5_000,
        available_after_sats: 5_000,
        unencumbered_after_sats: 15_000,
        entries: vec![PoolBlockEntryV1 {
            queue_sequence: 1,
            order_id: [3; 32],
            sats_amount: 5_000,
            request_commitment: [4; 32],
            decision: PoolBlockDecision::Accepted,
        }],
    }
}

#[test]
fn pool_block_round_trips_canonically_and_has_a_valid_sequencer_signature() {
    let secret = key(1);
    let block = first_block(&secret);
    let signed = SignedPoolBlockV1::sign(block.clone(), &secret).unwrap();
    signed.verify().unwrap();

    let encoded = block.encode().unwrap();
    assert_eq!(PoolBlockV1::decode(&encoded).unwrap(), block);
    assert_eq!(encoded.len(), 220 + 82);
    let signed_wire = signed.encode().unwrap();
    assert_eq!(SignedPoolBlockV1::decode(&signed_wire).unwrap(), signed);

    let mut changed = signed.clone();
    changed.block.entries[0].request_commitment = [9; 32];
    assert_eq!(
        changed.verify(),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
}

#[test]
fn successor_must_extend_the_same_pool_and_exact_exposure_head() {
    let secret = key(1);
    let first = first_block(&secret);
    let signed_first = SignedPoolBlockV1::sign(first.clone(), &secret).unwrap();
    let second = PoolBlockV1 {
        chain_genesis_hash: first.chain_genesis_hash,
        pool_id: first.pool_id,
        sequencer_key: first.sequencer_key,
        sequence: 2,
        previous_block_hash: first.block_hash().unwrap(),
        window_start: 160,
        committed_at: 220,
        net_base_sats: 20_000,
        aggregate_cap_sats: 10_000,
        active_exposure_before: 5_000,
        active_exposure_after: 8_000,
        available_after_sats: 2_000,
        unencumbered_after_sats: 12_000,
        entries: vec![PoolBlockEntryV1 {
            queue_sequence: 2,
            order_id: [5; 32],
            sats_amount: 3_000,
            request_commitment: [6; 32],
            decision: PoolBlockDecision::Accepted,
        }],
    };
    second.verify_successor_of(&first).unwrap();
    SignedPoolBlockV1::sign(second, &secret)
        .unwrap()
        .verify()
        .unwrap();

    let mut wrong_pool = first.clone();
    wrong_pool.pool_id = [7; 32];
    assert_eq!(
        wrong_pool.verify_successor_of(&first),
        Err(ProtocolError::InvalidPoolBlock)
    );
    signed_first.verify().unwrap();
}

#[test]
fn pool_block_rejects_wrong_totals_duplicate_ids_and_noncanonical_order() {
    let secret = key(1);
    let mut block = first_block(&secret);
    block.active_exposure_after = 4_999;
    assert_eq!(block.validate(), Err(ProtocolError::InvalidPoolBlock));

    let mut block = first_block(&secret);
    let mut duplicate = block.entries[0].clone();
    duplicate.queue_sequence = 2;
    block.entries.push(duplicate);
    block.active_exposure_after = 10_000;
    assert_eq!(block.validate(), Err(ProtocolError::InvalidPoolBlock));

    let mut block = first_block(&secret);
    let mut later = block.entries[0].clone();
    later.queue_sequence = 3;
    later.order_id = [8; 32];
    later.request_commitment = [9; 32];
    block.entries.push(later);
    block.entries.swap(0, 1);
    block.active_exposure_after = 10_000;
    assert_eq!(block.validate(), Err(ProtocolError::InvalidPoolBlock));
}
