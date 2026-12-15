use absl_protocol::{
    errors::ProtocolError,
    judge_vote::{
        JUDGE_DECISION_V1_LEN, JUDGE_VOTE_V1_LEN, JudgeDecisionV1, JudgeOutcome, JudgeVoteV1,
        JudgingBody, SIGNED_JUDGE_DECISION_V1_LEN, SIGNED_JUDGE_VOTE_V1_LEN, SignedJudgeDecisionV1,
        SignedJudgeVoteV1,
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

// Judges 30, 31, 32; sequencer 21.
fn vote(judge: u8, outcome: JudgeOutcome) -> JudgeVoteV1 {
    JudgeVoteV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        round: 1,
        judge_key: xonly(judge),
        outcome,
        reasons_commitment: [7; 32],
        issued_at: 1_000,
    }
}

fn signed(judge: u8, outcome: JudgeOutcome) -> SignedJudgeVoteV1 {
    SignedJudgeVoteV1::sign(vote(judge, outcome), &secret(judge)).unwrap()
}

fn decision(votes_for: u8, panel_size: u8) -> JudgeDecisionV1 {
    JudgeDecisionV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        round: 1,
        body: JudgingBody::OutsideJudges,
        outcome: JudgeOutcome::Refund,
        votes_for,
        panel_size,
        votes_commitment: [8; 32],
        decided_at: 2_000,
        sequencer_key: xonly(21),
    }
}

#[test]
fn vote_round_trips_with_fixed_lengths_for_both_outcomes() {
    for (outcome, code) in [(JudgeOutcome::Refund, 1), (JudgeOutcome::NoRefund, 2)] {
        let signed = signed(30, outcome);
        let wire = signed.encode().unwrap();
        assert_eq!(JUDGE_VOTE_V1_LEN, 186);
        assert_eq!(wire.len(), SIGNED_JUDGE_VOTE_V1_LEN);
        assert_eq!(wire.len(), 250);
        assert_eq!(&wire[..12], b"ABSL-JVOTE/1");
        assert_eq!(wire[145], code);
        assert_eq!(SignedJudgeVoteV1::decode(&wire).unwrap(), signed);
    }
}

#[test]
fn only_the_named_judge_can_sign_and_a_vote_cannot_be_changed_or_moved() {
    assert_eq!(
        SignedJudgeVoteV1::sign(vote(30, JudgeOutcome::Refund), &secret(31)),
        Err(ProtocolError::InvalidJudgeVote)
    );
    let wire = signed(30, JudgeOutcome::Refund).encode().unwrap();
    // A refund vote turned into a dismissal.
    let mut flipped = wire;
    flipped[145] = 2;
    // The same vote presented for another order, another round, another judge.
    let mut other_order = wire;
    other_order[80] ^= 1;
    let mut other_round = wire;
    other_round[112] = 2;
    let mut other_judge = wire;
    other_judge[113..145].copy_from_slice(&xonly(31));
    for tampered in [flipped, other_order, other_round, other_judge] {
        assert_eq!(
            SignedJudgeVoteV1::decode(&tampered),
            Err(ProtocolError::InvalidSchnorrSignature)
        );
    }
}

#[test]
fn vote_rejects_invalid_fields_outcome_tag_and_length() {
    for broken in [
        JudgeVoteV1 {
            chain_genesis_hash: [0; 32],
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            pool_id: [0; 32],
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            order_id: [0; 32],
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            reasons_commitment: [0; 32],
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            issued_at: 0,
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            round: 0,
            ..vote(30, JudgeOutcome::Refund)
        },
        JudgeVoteV1 {
            round: 5,
            ..vote(30, JudgeOutcome::Refund)
        },
    ] {
        assert_eq!(broken.validate(), Err(ProtocolError::InvalidJudgeVote));
    }
    let wire = vote(30, JudgeOutcome::Refund).encode().unwrap();
    // Only refund and no refund exist. The older ballot's other codes, and
    // any code for a partial refund, are not votes.
    for outcome in [0, 3, 4, 5] {
        let mut bad = wire;
        bad[145] = outcome;
        assert_eq!(
            JudgeVoteV1::decode(&bad),
            Err(ProtocolError::InvalidJudgeVote)
        );
    }
    let mut bad_tag = wire;
    bad_tag[0] = b'X';
    assert_eq!(
        JudgeVoteV1::decode(&bad_tag),
        Err(ProtocolError::InvalidJudgeVote)
    );
    assert_eq!(
        JudgeVoteV1::decode(&wire[..185]),
        Err(ProtocolError::WrongLength)
    );
}

#[test]
fn decision_round_trips_and_only_the_sequencer_key_can_sign() {
    let signed = SignedJudgeDecisionV1::sign(decision(2, 3), &secret(21)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(JUDGE_DECISION_V1_LEN, 189);
    assert_eq!(wire.len(), SIGNED_JUDGE_DECISION_V1_LEN);
    assert_eq!(wire.len(), 253);
    assert_eq!(&wire[..16], b"ABSL-JDECISION/1");
    assert_eq!(SignedJudgeDecisionV1::decode(&wire).unwrap(), signed);
    assert_eq!(
        SignedJudgeDecisionV1::sign(decision(2, 3), &secret(30)),
        Err(ProtocolError::InvalidJudgeDecision)
    );
    // A second-vote decision in round four has its own body code.
    let second = SignedJudgeDecisionV1::sign(
        JudgeDecisionV1 {
            round: 4,
            body: JudgingBody::KeyHoldersSecondVote,
            votes_for: 3,
            panel_size: 5,
            ..decision(2, 3)
        },
        &secret(21),
    )
    .unwrap();
    let second_wire = second.encode().unwrap();
    assert_eq!((second_wire[112], second_wire[113]), (4, 3));
    assert_eq!(SignedJudgeDecisionV1::decode(&second_wire).unwrap(), second);
    // The outcome and the count cannot be changed after signing.
    let mut flipped = wire;
    flipped[114] = 2;
    let mut recounted = wire;
    recounted[115] = 3;
    for tampered in [flipped, recounted] {
        assert_eq!(
            SignedJudgeDecisionV1::decode(&tampered),
            Err(ProtocolError::InvalidSchnorrSignature)
        );
    }
}

#[test]
fn a_decision_must_be_a_strict_majority_of_the_judges_asked() {
    for (votes_for, panel_size) in [(2, 3), (3, 3), (3, 5), (5, 9)] {
        decision(votes_for, panel_size).validate().unwrap();
    }
    // Half is not a majority, and nobody can count more votes than judges.
    for (votes_for, panel_size) in [(1, 3), (2, 5), (2, 4), (4, 9), (4, 3), (0, 0)] {
        assert_eq!(
            decision(votes_for, panel_size).validate(),
            Err(ProtocolError::InvalidJudgeDecision)
        );
    }
    let wire = decision(2, 3).encode().unwrap();
    for body in [0, 4] {
        let mut bad = wire;
        bad[113] = body;
        assert_eq!(
            JudgeDecisionV1::decode(&bad),
            Err(ProtocolError::InvalidJudgeDecision)
        );
    }
    assert_eq!(
        JudgeDecisionV1::decode(&wire[..188]),
        Err(ProtocolError::WrongLength)
    );
}

#[test]
fn the_votes_commitment_covers_every_vote_in_any_order() {
    let a = signed(30, JudgeOutcome::Refund);
    let b = signed(31, JudgeOutcome::Refund);
    let dissent = signed(32, JudgeOutcome::NoRefund);
    let all =
        JudgeDecisionV1::votes_commitment_for(&[a.clone(), b.clone(), dissent.clone()]).unwrap();
    assert_eq!(
        JudgeDecisionV1::votes_commitment_for(&[dissent, b.clone(), a.clone()]).unwrap(),
        all
    );
    // Leaving the dissent out, or swapping a vote, changes the commitment.
    assert_ne!(
        JudgeDecisionV1::votes_commitment_for(&[a.clone(), b]).unwrap(),
        all
    );
    assert_ne!(
        JudgeDecisionV1::votes_commitment_for(&[
            a,
            signed(31, JudgeOutcome::NoRefund),
            signed(32, JudgeOutcome::NoRefund)
        ])
        .unwrap(),
        all
    );
}
