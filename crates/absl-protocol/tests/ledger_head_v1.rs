use absl_protocol::{
    errors::ProtocolError,
    ledger_head::{
        HeadConflict, JudgeListV1, LEDGER_HEAD_V1_LEN, LedgerHeadV1, SIGNED_LEDGER_HEAD_V1_LEN,
        SignedLedgerHeadV1, heads_conflict, judge_lists_commitment,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

const SEQUENCER: u8 = 21;

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

/// A head at `blocks` blocks, `events` events and `lists` judge lists, with
/// hashes that depend only on those numbers and on `fork`.
fn head(blocks: u64, events: u64, lists: u64, fork: u8) -> LedgerHeadV1 {
    let tagged = |kind: u8, count: u64| {
        let mut hash = [fork; 32];
        hash[0] = kind;
        hash[1..9].copy_from_slice(&count.to_be_bytes());
        hash
    };
    LedgerHeadV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        sequencer_key: xonly(SEQUENCER),
        block_sequence: blocks,
        block_hash: tagged(1, blocks),
        event_count: events,
        event_hash: if events == 0 {
            [0; 32]
        } else {
            tagged(2, events)
        },
        judge_list_count: lists,
        judge_lists_commitment: tagged(3, lists),
        chain_height: 1_000,
        issued_at: 5_000,
    }
}

fn signed(record: LedgerHeadV1) -> SignedLedgerHeadV1 {
    SignedLedgerHeadV1::sign(record, &secret(SEQUENCER)).unwrap()
}

#[test]
fn round_trips_with_fixed_lengths_and_only_the_sequencer_key_can_sign() {
    let head = signed(head(4, 9, 1, 0));
    let wire = head.encode().unwrap();
    assert_eq!(LEDGER_HEAD_V1_LEN, 244);
    assert_eq!(wire.len(), SIGNED_LEDGER_HEAD_V1_LEN);
    assert_eq!(wire.len(), 308);
    assert_eq!(&wire[..11], b"ABSL-HEAD/1");
    assert_eq!(SignedLedgerHeadV1::decode(&wire).unwrap(), head);

    assert_eq!(
        SignedLedgerHeadV1::sign(head.record.clone(), &secret(30)),
        Err(ProtocolError::InvalidLedgerHead)
    );
    // Any changed byte breaks the signature.
    for at in [20, 115, 130, 155, 170, 195, 210, 233, 240, 250] {
        let mut changed = wire;
        changed[at] ^= 1;
        assert!(SignedLedgerHeadV1::decode(&changed).is_err(), "byte {at}");
    }
    assert_eq!(
        SignedLedgerHeadV1::decode(&wire[..307]),
        Err(ProtocolError::WrongLength)
    );
}

#[test]
fn rejects_invalid_fields() {
    let good = head(1, 1, 0, 0);
    let bad = [
        LedgerHeadV1 {
            chain_genesis_hash: [0; 32],
            ..good.clone()
        },
        LedgerHeadV1 {
            pool_id: [0; 32],
            ..good.clone()
        },
        LedgerHeadV1 {
            issued_at: 0,
            ..good.clone()
        },
        // No events means no event hash, and the other way round.
        LedgerHeadV1 {
            event_count: 0,
            ..good.clone()
        },
        LedgerHeadV1 {
            event_hash: [0; 32],
            ..good.clone()
        },
    ];
    for record in bad {
        assert_eq!(record.encode(), Err(ProtocolError::InvalidLedgerHead));
    }
}

#[test]
fn a_countersignature_binds_one_key_holder_to_one_signed_head() {
    let head = signed(head(4, 9, 1, 0));
    let (witness, signature) = head.countersign(&secret(31)).unwrap();
    assert_eq!(witness, xonly(31));
    head.verify_countersignature(&witness, &signature).unwrap();

    // Not valid under another key holder's name, nor for another head, even
    // one at the same position signed a second later.
    assert!(
        head.verify_countersignature(&xonly(32), &signature)
            .is_err()
    );
    let mut later = head.record.clone();
    later.issued_at += 1;
    let later = signed(later);
    assert!(later.record.same_position(&head.record));
    assert!(later.verify_countersignature(&witness, &signature).is_err());
    let mut tampered = signature;
    tampered[10] ^= 1;
    assert!(head.verify_countersignature(&witness, &tampered).is_err());
    // The sequencer cannot countersign its own head.
    assert_eq!(
        head.countersign(&secret(SEQUENCER)),
        Err(ProtocolError::InvalidLedgerHead)
    );
}

#[test]
fn heads_that_extend_each_other_do_not_conflict() {
    let chain = [
        head(0, 0, 0, 0),
        head(1, 0, 0, 0),
        head(1, 2, 0, 0),
        head(1, 2, 1, 0),
        head(3, 7, 2, 0),
    ];
    for earlier in &chain {
        for later in &chain {
            assert_eq!(
                heads_conflict(&signed(earlier.clone()), &signed(later.clone())),
                Ok(None)
            );
        }
    }
    // The same position signed twice at different times is not a fault.
    let mut again = head(3, 7, 2, 0);
    again.issued_at += 60;
    again.chain_height += 1;
    assert_eq!(
        heads_conflict(&signed(head(3, 7, 2, 0)), &signed(again)),
        Ok(None)
    );
}

#[test]
fn two_heads_that_cannot_both_be_true_are_a_proof_of_fault() {
    let honest = signed(head(3, 7, 2, 0));
    // Each of these keeps two counters where the honest head has them and
    // changes what the third one points at.
    let mut other_block = head(3, 7, 2, 0);
    other_block.block_hash = [9; 32];
    let mut other_event = head(3, 7, 2, 0);
    other_event.event_hash = [9; 32];
    let mut other_lists = head(3, 7, 2, 0);
    other_lists.judge_lists_commitment = [9; 32];
    for (forged, fault) in [
        (other_block, HeadConflict::TwoBlocksAtOneSequence),
        (other_event, HeadConflict::TwoEventsAtOnePosition),
        (other_lists, HeadConflict::TwoSetsOfJudgeLists),
        // More blocks but fewer events: no record was ever in both places.
        (head(4, 6, 2, 0), HeadConflict::CountersCrossed),
        (head(2, 7, 3, 0), HeadConflict::CountersCrossed),
    ] {
        let forged = signed(forged);
        assert_eq!(heads_conflict(&honest, &forged), Ok(Some(fault)));
        assert_eq!(heads_conflict(&forged, &honest), Ok(Some(fault)));
    }
}

#[test]
fn heads_of_other_pools_or_sequencers_prove_nothing_and_forged_heads_are_refused() {
    let honest = signed(head(3, 7, 2, 0));
    let mut other_pool = head(3, 7, 2, 0);
    other_pool.pool_id = [5; 32];
    other_pool.block_hash = [9; 32];
    assert_eq!(heads_conflict(&honest, &signed(other_pool)), Ok(None));

    let mut other_sequencer = head(3, 7, 2, 0);
    other_sequencer.sequencer_key = xonly(40);
    other_sequencer.block_hash = [9; 32];
    let other_sequencer = SignedLedgerHeadV1::sign(other_sequencer, &secret(40)).unwrap();
    assert_eq!(heads_conflict(&honest, &other_sequencer), Ok(None));

    // A head the sequencer never signed cannot be used to accuse it.
    let mut forged = honest.clone();
    forged.record.block_hash = [9; 32];
    assert!(heads_conflict(&honest, &forged).is_err());
}

#[test]
fn the_judge_lists_commitment_covers_every_list_in_any_order() {
    let list = |order: u8, round: u8, keys: &[u8]| JudgeListV1 {
        order_id: [order; 32],
        round,
        candidates: keys.iter().map(|key| [*key; 32]).collect(),
    };
    let lists = [
        list(61, 1, &[1, 2, 3]),
        list(61, 2, &[3]),
        list(70, 1, &[4, 5]),
    ];
    let commitment = judge_lists_commitment(&lists);
    // The order of the lists and of the keys inside one does not matter.
    let shuffled = [
        list(70, 1, &[5, 4]),
        list(61, 2, &[3]),
        list(61, 1, &[3, 1, 2]),
    ];
    assert_eq!(judge_lists_commitment(&shuffled), commitment);
    // A key added, dropped or moved to another list or round does.
    for changed in [
        vec![
            list(61, 1, &[1, 2, 3, 6]),
            list(61, 2, &[3]),
            list(70, 1, &[4, 5]),
        ],
        vec![
            list(61, 1, &[1, 2]),
            list(61, 2, &[3]),
            list(70, 1, &[4, 5]),
        ],
        vec![
            list(61, 1, &[1, 2]),
            list(61, 2, &[3]),
            list(70, 1, &[3, 4, 5]),
        ],
        vec![
            list(61, 1, &[1, 2, 3]),
            list(61, 3, &[3]),
            list(70, 1, &[4, 5]),
        ],
        vec![list(61, 1, &[1, 2, 3]), list(61, 2, &[3])],
    ] {
        assert_ne!(judge_lists_commitment(&changed), commitment);
    }
    assert_ne!(judge_lists_commitment(&[]), [0; 32]);
    assert_ne!(judge_lists_commitment(&[]), commitment);
}
