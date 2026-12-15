//! Emit a deterministic test-only ABSL-JVOTE/1 and ABSL-JDECISION/1 vector:
//! three judges, two for a refund and one against, and the decision.
//!
//! Usage: `cargo run -p absl-protocol --example generate_judge_vote_vector`.
//! The private keys are public test data.

use absl_protocol::{
    dispute_vote::DisputeVoteOutcome,
    judge_vote::{
        JudgeDecisionV1, JudgeVoteV1, JudgingBody, SignedJudgeDecisionV1, SignedJudgeVoteV1,
    },
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::json;

const SEQUENCER_SECRET: [u8; 32] = [3; 32];
const JUDGE_SECRETS: [[u8; 32]; 3] = [[7; 32], [8; 32], [9; 32]];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn secret(bytes: &[u8; 32]) -> SecretKey {
    SecretKey::from_slice(bytes).expect("fixed test key is valid")
}

fn xonly(bytes: &[u8; 32]) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(bytes)))
        .0
        .serialize()
}

fn main() {
    let outcomes = [
        DisputeVoteOutcome::Default,
        DisputeVoteOutcome::Dismiss,
        DisputeVoteOutcome::Default,
    ];
    let votes: Vec<SignedJudgeVoteV1> = JUDGE_SECRETS
        .iter()
        .zip(outcomes)
        .map(|(judge, outcome)| {
            SignedJudgeVoteV1::sign(
                JudgeVoteV1 {
                    chain_genesis_hash: [0x01; 32],
                    pool_id: [0x11; 32],
                    order_id: [0x22; 32],
                    round: 1,
                    judge_key: xonly(judge),
                    outcome,
                    reasons_commitment: [0x33; 32],
                    issued_at: 1_790_000_000,
                },
                &secret(judge),
            )
            .expect("valid test record")
        })
        .collect();
    let decision = JudgeDecisionV1 {
        chain_genesis_hash: [0x01; 32],
        pool_id: [0x11; 32],
        order_id: [0x22; 32],
        round: 1,
        body: JudgingBody::OutsideJudges,
        outcome: DisputeVoteOutcome::Default,
        votes_for: 2,
        panel_size: 3,
        votes_commitment: JudgeDecisionV1::votes_commitment_for(&votes)
            .expect("valid test records"),
        decided_at: 1_790_000_600,
        sequencer_key: xonly(&SEQUENCER_SECRET),
    };
    let signed_decision = SignedJudgeDecisionV1::sign(decision.clone(), &secret(&SEQUENCER_SECRET))
        .expect("valid test record");
    let vector = json!({
        "status": "self-generated-draft",
        "warning": "Test-only private keys. Each vote shows a judge key chose an outcome for one order and round. The decision shows the sequencer key counted a majority and commits to all three votes. It is not a Bitcoin spend authorization.",
        "votes": votes.iter().zip(JUDGE_SECRETS.iter()).map(|(vote, judge)| json!({
            "judge_key": hex(&vote.record.judge_key),
            "outcome": vote.record.outcome as u8,
            "test_judge_secret_key": hex(judge),
            "record_length": 186,
            "signed_wire_hex": hex(&vote.encode().expect("valid test record")),
            "signed_wire_length": 250,
        })).collect::<Vec<_>>(),
        "decision": {
            "outcome": decision.outcome as u8,
            "votes_for": decision.votes_for,
            "panel_size": decision.panel_size,
            "votes_commitment": hex(&decision.votes_commitment),
            "sequencer_key": hex(&decision.sequencer_key),
            "test_sequencer_secret_key": hex(&SEQUENCER_SECRET),
            "record_hex": hex(&decision.encode().expect("valid test record")),
            "record_length": 189,
            "signed_wire_hex": hex(&signed_decision.encode().expect("valid test record")),
            "signed_wire_length": 253,
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("vector serializes")
    );
}
