//! The record checker against a real record and against tampered copies.
//!
//! `fixtures/stage_one_refund_record.json` is what a real `absl-sequencerd`
//! published for one pool after the Signet daemon run: one order, reported
//! paid, appealed, judged two to one for a refund, refunded and closed. Every
//! record in it carries real signatures. The fixture also holds that run's
//! throwaway sequencer secret, so these tests can play a sequencer that signs
//! a false record, which is the case the checker exists for.

use std::collections::BTreeMap;

use absl_protocol::{
    judge_vote::{JudgeOutcome, SignedJudgeDecisionV1},
    pool_block::SignedPoolBlockV1,
};
use abslctl::check::{Report, Source, check_pool};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/stage_one_refund_record.json");
/// The same kind of record from a stage-two run: three outside judges drawn
/// by lot from six registered payers.
const STAGE_TWO: &str = include_str!("fixtures/stage_two_refund_record.json");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn fixed(text: &str) -> [u8; 32] {
    unhex(text).try_into().unwrap()
}

/// The published record, as path to (status, body).
struct Recorded {
    pool_id: [u8; 32],
    order: String,
    secret: SecretKey,
    responses: BTreeMap<String, (u16, Value)>,
}

impl Source for Recorded {
    fn get(&self, path: &str) -> Result<(u16, Value), String> {
        Ok(self
            .responses
            .get(path)
            .cloned()
            .unwrap_or((404, Value::Null)))
    }
}

impl Recorded {
    fn load() -> Self {
        Self::load_from(FIXTURE)
    }

    fn load_from(text: &str) -> Self {
        let fixture: Value = serde_json::from_str(text).unwrap();
        let responses = fixture["responses"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(path, answer)| {
                (
                    path.clone(),
                    (
                        u16::try_from(answer[0].as_u64().unwrap()).unwrap(),
                        answer[1].clone(),
                    ),
                )
            })
            .collect();
        Self {
            pool_id: fixed(fixture["pool_id"].as_str().unwrap()),
            order: fixture["order_id"].as_str().unwrap().to_owned(),
            secret: SecretKey::from_slice(&unhex(
                fixture["test_only_sequencer_secret_hex"].as_str().unwrap(),
            ))
            .unwrap(),
            responses,
        }
    }

    fn sequencer_key(&self) -> [u8; 32] {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &self.secret))
            .0
            .serialize()
    }

    fn path(&self, tail: &str) -> String {
        format!("/v1/pools/{}/{tail}", hex(&self.pool_id))
    }

    fn judging_path(&self) -> String {
        self.path(&format!("orders/{}/judging", self.order))
    }

    fn candidates_path(&self) -> String {
        self.path(&format!("orders/{}/judging/candidates", self.order))
    }

    /// Change one published answer.
    fn change(&mut self, path: &str, edit: impl FnOnce(&mut Value)) {
        edit(&mut self.responses.get_mut(path).expect("path in fixture").1);
    }

    fn check(&self) -> Result<Report, String> {
        check_pool(self, self.pool_id, self.sequencer_key())
    }

    fn finding(&self) -> String {
        self.check()
            .expect_err("the tampered record must be rejected")
    }
}

/// Flip one bit of a hex record at `byte_from_end` bytes from its end.
fn flip(record: &mut Value, byte_from_end: usize) {
    let mut bytes = unhex(record.as_str().unwrap());
    let at = bytes.len() - 1 - byte_from_end;
    bytes[at] ^= 1;
    *record = json!(hex(&bytes));
}

#[test]
fn the_real_record_passes_and_is_fully_counted() {
    let record = Recorded::load();
    let report = record.check().unwrap();
    assert_eq!(
        (
            report.blocks,
            report.orders_accepted,
            report.events,
            report.appeals,
            report.decisions,
            report.votes
        ),
        (1, 1, 3, 1, 1, 3)
    );
    // The limits are stated, not hidden.
    assert!(
        report
            .not_checked
            .iter()
            .any(|line| line.contains("complete"))
    );
    assert!(
        report
            .not_checked
            .iter()
            .any(|line| line.contains("Bitcoin"))
    );
}

#[test]
fn the_same_record_is_rejected_under_any_other_sequencer_key() {
    let record = Recorded::load();
    assert!(
        check_pool(&record, record.pool_id, [9; 32])
            .unwrap_err()
            .contains("different sequencer key")
    );
}

#[test]
fn a_changed_block_or_registration_is_rejected() {
    let mut record = Recorded::load();
    let block = record.path("blocks/1");
    record.change(&block, |answer| flip(&mut answer["block_hex"], 0));
    assert!(record.finding().contains("block 1"));

    let mut record = Recorded::load();
    let registration = record.path("registration");
    record.change(&registration, |answer| {
        flip(&mut answer["signed_pool_registration_hex"], 100);
    });
    assert!(record.finding().contains("registration"));
}

#[test]
fn a_removed_or_reordered_event_breaks_the_chain() {
    let mut record = Recorded::load();
    let events = record.path("events");
    record.change(&events, |answer| {
        answer["events"].as_array_mut().unwrap().remove(1);
    });
    assert!(record.finding().contains("does not follow"));

    let mut record = Recorded::load();
    record.change(&events, |answer| {
        answer["events"].as_array_mut().unwrap().swap(0, 1);
    });
    assert!(record.finding().contains("does not follow"));
}

#[test]
fn a_hidden_newest_event_is_not_detected_and_the_report_says_so() {
    // This is the limit of checking one copy of the record: the sequencer
    // can leave the newest entry out. Countersigned heads are the next step.
    let mut record = Recorded::load();
    let events = record.path("events");
    record.change(&events, |answer| {
        answer["events"].as_array_mut().unwrap().pop();
    });
    let report = record.check().unwrap();
    assert_eq!(report.events, 2);
    assert!(report.not_checked[0].contains("hide the newest entries"));
}

#[test]
fn a_changed_dropped_or_foreign_vote_is_rejected() {
    let judging = Recorded::load().judging_path();

    let mut record = Recorded::load();
    record.change(&judging, |answer| {
        flip(&mut answer["decision"]["votes_hex"][0], 0);
    });
    assert!(record.finding().contains("signed by the judge it names"));

    let mut record = Recorded::load();
    record.change(&judging, |answer| {
        answer["decision"]["votes_hex"]
            .as_array_mut()
            .unwrap()
            .pop();
    });
    assert!(
        record
            .finding()
            .contains("not the votes the decision commits to")
    );

    // A judge is swapped for someone who was never a seat holder.
    let mut record = Recorded::load();
    record.change(&judging, |answer| {
        answer["judges"][0]["judge_key"] = json!(hex(&[7; 32]));
    });
    assert!(record.finding().contains("not asked to judge"));
}

#[test]
fn a_sequencer_that_signs_a_decision_its_votes_do_not_support_is_caught() {
    // The votes are refund, no refund, refund. The sequencer signs "no
    // refund, two votes" anyway, with its real key.
    let mut record = Recorded::load();
    let secret = record.secret;
    let judging = record.judging_path();
    record.change(&judging, |answer| {
        let mut decision = SignedJudgeDecisionV1::decode(&unhex(
            answer["decision"]["decision_hex"].as_str().unwrap(),
        ))
        .unwrap()
        .record;
        assert_eq!(decision.outcome, JudgeOutcome::Refund);
        decision.outcome = JudgeOutcome::NoRefund;
        let forged = SignedJudgeDecisionV1::sign(decision, &secret).unwrap();
        forged.verify().unwrap();
        answer["decision"]["decision_hex"] = json!(hex(&forged.encode().unwrap()));
    });
    assert!(record.finding().contains("count does not match"));
}

#[test]
fn a_sequencer_that_frees_collateral_without_closing_the_order_is_caught() {
    // The sequencer hides the closing event and signs a second block that
    // shows nothing open, as if the order's sats had been freed.
    let mut record = Recorded::load();
    let secret = record.secret;
    let events = record.path("events");
    record.change(&events, |answer| {
        answer["events"].as_array_mut().unwrap().pop();
    });
    let first = SignedPoolBlockV1::decode(&unhex(
        record.responses[&record.path("blocks/1")].1["block_hex"]
            .as_str()
            .unwrap(),
    ))
    .unwrap();
    let mut body = first.block.clone();
    body.sequence = 2;
    body.previous_block_hash = first.block.block_hash().unwrap();
    body.window_start = first.block.committed_at;
    body.committed_at = first.block.committed_at + 60;
    body.active_exposure_before = 0;
    body.active_exposure_after = 0;
    body.available_after_sats = body.aggregate_cap_sats;
    body.unencumbered_after_sats = body.net_base_sats;
    body.entries.clear();
    let forged = SignedPoolBlockV1::sign(body, &secret).unwrap();
    forged.verify().unwrap();
    record.responses.insert(
        record.path("blocks/2"),
        (200, json!({"block_hex": hex(&forged.encode().unwrap())})),
    );
    let head = record.path("head");
    record.change(&head, |answer| {
        *answer = json!({
            "sequence": 2,
            "block_hash": hex(&forged.block.block_hash().unwrap()),
        });
    });
    assert!(
        record
            .finding()
            .contains("fell by more than the orders that were closed")
    );
}

#[test]
fn a_refund_recorded_for_less_than_the_order_is_rejected() {
    let mut record = Recorded::load();
    let refund = record.path(&format!("orders/{}/refund", record.order));
    record.change(&refund, |answer| answer["refund_sats"] = json!(49_999));
    assert!(record.finding().contains("full amount"));

    // Closed as refunded, but the service never recorded the refund as paid.
    let mut record = Recorded::load();
    record.change(&refund, |answer| answer["paid_at"] = Value::Null);
    assert!(record.finding().contains("before the service recorded"));
}

#[test]
fn an_outside_judge_draw_is_repeated_from_the_published_list() {
    let record = Recorded::load_from(STAGE_TWO);
    let report = record.check().unwrap();
    assert!(
        report
            .checked
            .iter()
            .any(|line| line.starts_with("draws: 1"))
    );
    // What the list cannot show is stated.
    assert!(
        report
            .not_checked
            .iter()
            .any(|line| line.contains("fixed before the draw block"))
    );
}

#[test]
fn judges_the_published_list_does_not_pick_are_rejected() {
    let judges: Vec<String> = Recorded::load_from(STAGE_TWO).responses
        [&Recorded::load_from(STAGE_TWO).judging_path()]
        .1["judges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|judge| judge["judge_key"].as_str().unwrap().to_owned())
        .collect();

    // A list without one of the judges who were asked.
    let mut record = Recorded::load_from(STAGE_TWO);
    let path = record.candidates_path();
    record.change(&path, |listed| {
        listed["rounds"][0]["candidates"]
            .as_array_mut()
            .unwrap()
            .retain(|key| key.as_str() != Some(judges[0].as_str()));
    });
    assert!(record.finding().contains("not the ones the draw picks"));

    // Another draw value: the same list picks other judges.
    let mut record = Recorded::load_from(STAGE_TWO);
    let path = record.judging_path();
    record.change(&path, |judging| {
        judging["draw_entropy"] = json!(hex(&[9; 32]));
    });
    assert!(record.finding().contains("not the ones the draw picks"));

    // No list at all.
    let mut record = Recorded::load_from(STAGE_TWO);
    let path = record.candidates_path();
    record.responses.remove(&path);
    assert!(record.finding().contains("is not published"));
}

#[test]
fn a_list_that_names_a_key_holder_or_the_provider_is_rejected() {
    let mut record = Recorded::load_from(STAGE_TWO);
    let committee = record.responses[&record.path("committee")].1.clone();
    let seat = absl_protocol::committee_seat::SignedCommitteeSeatV1::decode(&unhex(
        committee["seats"][0]["seat_hex"]
            .as_str()
            .or_else(|| committee["seats"][0]["record_hex"].as_str())
            .unwrap(),
    ))
    .unwrap();
    let path = record.candidates_path();
    record.change(&path, |listed| {
        listed["rounds"][0]["candidates"]
            .as_array_mut()
            .unwrap()
            .push(json!(hex(&seat.record.operator_key)));
    });
    assert!(
        record
            .finding()
            .contains("names a key holder or the provider")
    );
}
