use absl_protocol::{
    errors::ProtocolError,
    ledger_head::{HeadConflict, LedgerHeadV1, SignedLedgerHeadV1},
    sequencer_handover::{
        SEQUENCER_FAULT_V1_LEN, SIGNED_SEQUENCER_HANDOVER_V1_LEN, SequencerFaultV1,
        SequencerHandoverV1, SignedSequencerHandoverV1, approve_handover,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

const SEQUENCER: u8 = 21;
const NEW_SEQUENCER: u8 = 22;

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

fn head(blocks: u64, fork: u8) -> SignedLedgerHeadV1 {
    SignedLedgerHeadV1::sign(
        LedgerHeadV1 {
            chain_genesis_hash: [1; 32],
            pool_id: [2; 32],
            sequencer_key: xonly(SEQUENCER),
            block_sequence: blocks,
            block_hash: [fork; 32],
            event_count: 0,
            event_hash: [0; 32],
            judge_list_count: 0,
            judge_lists_commitment: [3; 32],
            chain_height: 1_000,
            issued_at: 5_000,
        },
        &secret(SEQUENCER),
    )
    .unwrap()
}

fn fault() -> SequencerFaultV1 {
    SequencerFaultV1::new(head(4, 7), head(4, 8)).unwrap()
}

fn approval(committee: u8, fault: &SequencerFaultV1) -> SignedSequencerHandoverV1 {
    SignedSequencerHandoverV1::sign(
        SequencerHandoverV1 {
            chain_genesis_hash: [1; 32],
            pool_id: [9; 32],
            old_sequencer_key: xonly(SEQUENCER),
            new_sequencer_key: xonly(NEW_SEQUENCER),
            fault_hash: fault.fault_hash().unwrap(),
            last_head_hash: [5; 32],
            committee_key: xonly(committee),
            issued_at: 6_000,
        },
        &secret(committee),
    )
    .unwrap()
}

#[test]
fn two_heads_that_cannot_both_be_true_are_a_fault_and_nothing_else_is() {
    let fault = fault();
    assert_eq!(
        fault.conflict().unwrap(),
        HeadConflict::TwoBlocksAtOneSequence
    );
    assert_eq!(fault.sequencer_key(), xonly(SEQUENCER));
    let wire = fault.encode().unwrap();
    assert_eq!(wire.len(), SEQUENCER_FAULT_V1_LEN);
    assert_eq!(SequencerFaultV1::decode(&wire).unwrap(), fault);
    // An early head and a later one that extends it prove nothing.
    assert_eq!(
        SequencerFaultV1::new(head(4, 7), head(5, 8)),
        Err(ProtocolError::InvalidSequencerFault)
    );
    // A changed byte breaks the proof.
    let mut changed = wire;
    changed[100] ^= 1;
    assert!(SequencerFaultV1::decode(&changed).is_err());
}

#[test]
fn a_handover_needs_as_many_of_the_pools_key_holders_as_its_collateral() {
    let fault = fault();
    let seats = [xonly(31), xonly(32), xonly(33)];
    let one = approval(31, &fault);
    let wire = one.encode().unwrap();
    assert_eq!(wire.len(), SIGNED_SEQUENCER_HANDOVER_V1_LEN);
    assert_eq!(SignedSequencerHandoverV1::decode(&wire).unwrap(), one);
    // One of three is not enough; the same key twice counts once.
    assert!(approve_handover(&fault, &[one.clone()], &seats, 2).is_err());
    assert!(approve_handover(&fault, &[one.clone(), one.clone()], &seats, 2).is_err());
    // A key that holds no seat does not count.
    assert!(approve_handover(&fault, &[one.clone(), approval(34, &fault)], &seats, 2).is_err());
    let approved =
        approve_handover(&fault, &[approval(33, &fault), one.clone()], &seats, 2).unwrap();
    assert_eq!(approved.new_sequencer_key, xonly(NEW_SEQUENCER));
    assert_eq!(approved.old_sequencer_key, xonly(SEQUENCER));
    assert_eq!(approved.approved_by, vec![xonly(31), xonly(33)]);
    // Approvals that name different new keys do not add up.
    let mut other = approval(32, &fault).record;
    other.new_sequencer_key = xonly(23);
    let other = SignedSequencerHandoverV1::sign(other, &secret(32)).unwrap();
    assert!(approve_handover(&fault, &[one.clone(), other], &seats, 2).is_err());
    // Approvals made for a different fault do not count against this one.
    let unrelated = SequencerFaultV1::new(head(6, 1), head(6, 2)).unwrap();
    assert!(approve_handover(&unrelated, &[one, approval(32, &fault)], &seats, 2).is_err());
    // Only the committee key can sign its approval.
    let mut record = approval(31, &fault).record;
    record.committee_key = xonly(32);
    assert!(SignedSequencerHandoverV1::sign(record, &secret(31)).is_err());
}
