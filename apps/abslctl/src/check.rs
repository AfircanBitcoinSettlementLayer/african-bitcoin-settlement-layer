//! Replay a pool's public record and check it without trusting the sequencer.
//!
//! The checker reads only what the sequencer publishes: the signed
//! registration, the committee seats, every signed block, every signed order
//! event, and for each appealed order the judges, their signed votes and the
//! signed decision. It trusts one thing it is given from outside: the
//! sequencer's public key.
//!
//! What it proves is that the record it was shown is internally sound: the
//! sequencer signed all of it, nothing in it is out of order, every vote was
//! signed by a judge who was asked, and every decision follows from its
//! votes. What it cannot prove is listed in [`Report::not_checked`], above
//! all that the record is complete and is the same record others were shown.

use std::collections::{BTreeMap, BTreeSet};

use absl_engine::{
    committee::{
        CommitteeSeat, CommitteeStage, KeyHolderRuling, SeatClass, check_committee_composition,
        draw_outside_judges, key_holder_ruling, outside_judges_per_case, votes_to_decide,
    },
    lifecycle::PAID_APPEAL_WINDOW_SECONDS,
};
use absl_protocol::{
    committee_seat::{SeatHolderClass, SignedCommitteeSeatV1},
    judge_vote::{
        JudgeDecisionV1, JudgeOutcome, JudgingBody, SignedJudgeDecisionV1, SignedJudgeVoteV1,
    },
    pool_block::{PoolBlockDecision, SignedPoolBlockV1},
    pool_lifecycle::{
        PoolOrderActionKind, SignedPoolLifecycleEventV1, silent_provider_appeal_opens_at,
    },
    pool_registration::SignedPoolRegistrationV1,
};
use serde_json::Value;

/// Where the record is read from. The service answers with an HTTP status
/// and a JSON body.
pub trait Source {
    /// # Errors
    /// Returns a description when the source cannot be reached.
    fn get(&self, path: &str) -> Result<(u16, Value), String>;
}

/// What a completed check found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// One line per thing that was checked and held.
    pub checked: Vec<String>,
    /// What this check cannot establish.
    pub not_checked: Vec<String>,
    pub blocks: u64,
    pub orders_accepted: u64,
    pub events: u64,
    pub appeals: u64,
    pub decisions: u64,
    pub votes: u64,
}

type Finding<T> = Result<T, String>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn short(id: &[u8; 32]) -> String {
    hex(&id[..6])
}

fn unhex(text: &str) -> Finding<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err("a record is not valid hex".to_owned());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| "a record is not valid hex".to_owned())
        })
        .collect()
}

fn fixed32(text: &str) -> Finding<[u8; 32]> {
    unhex(text)?
        .try_into()
        .map_err(|_| "a key or hash is not 32 bytes".to_owned())
}

fn text<'a>(value: &'a Value, name: &str) -> Finding<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the service's answer has no `{name}`"))
}

fn fetch(source: &dyn Source, path: &str) -> Finding<Value> {
    let (status, body) = source.get(path)?;
    if status == 200 {
        Ok(body)
    } else {
        Err(format!("GET {path} answered HTTP {status}"))
    }
}

/// An order a block accepted.
struct Accepted {
    block_sequence: u64,
    queue_sequence: u64,
    sats: u64,
    request_commitment: [u8; 32],
    committed_at: u64,
}

/// Where an order stands as its events are replayed.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Open,
    Paid { at: u64 },
    Appealed,
    ReleasedUnappealed,
    ReleasedAfterAppeal,
}

/// Check one pool's public record against the sequencer key the caller
/// trusts.
///
/// # Errors
/// Returns the first thing found wrong, in plain words.
#[allow(clippy::too_many_lines)]
pub fn check_pool(
    source: &dyn Source,
    pool_id: [u8; 32],
    sequencer_key: [u8; 32],
) -> Finding<Report> {
    let mut report = Report::default();
    let pool = format!("/v1/pools/{}", hex(&pool_id));

    // ---- Registration -------------------------------------------------
    let registration = SignedPoolRegistrationV1::decode(&unhex(text(
        &fetch(source, &format!("{pool}/registration"))?,
        "signed_pool_registration_hex",
    )?)?)
    .map_err(|_| "the registration is not a valid record")?;
    registration
        .verify()
        .map_err(|_| "the registration's signature is invalid")?;
    let registered = &registration.record;
    if registered.sequencer_key != sequencer_key {
        return Err("the registration is signed by a different sequencer key".to_owned());
    }
    if registered.pool_id != pool_id {
        return Err("the registration is for a different pool".to_owned());
    }
    registered
        .validate()
        .map_err(|_| "the registration breaks the format rules")?;
    let net_base = registered.net_base_sats();
    if registered.aggregate_cap_sats > net_base / 2 {
        return Err("the registered order limit is above half the net base".to_owned());
    }
    report.checked.push(format!(
        "registration: signed by the sequencer key; collateral {} sats, fee reserve {}, order limit {}",
        registered.collateral_sats, registered.fee_reserve_sats, registered.aggregate_cap_sats
    ));

    // ---- Committee seats ----------------------------------------------
    let committee = fetch(source, &format!("{pool}/committee"))?;
    let seats: Vec<SignedCommitteeSeatV1> = committee
        .get("seats")
        .and_then(Value::as_array)
        .ok_or("the committee answer has no seats list")?
        .iter()
        .map(|seat| {
            SignedCommitteeSeatV1::decode(&unhex(text(seat, "record_hex")?)?)
                .map_err(|_| "a committee seat is not a valid record".to_owned())
        })
        .collect::<Finding<_>>()?;
    let stage = if seats.is_empty() {
        None
    } else {
        Some(
            CommitteeStage::for_key_holders(seats.len())
                .ok_or_else(|| format!("{} key holders is not a committee stage", seats.len()))?,
        )
    };
    let mut committee_keys = BTreeSet::new();
    for seat in &seats {
        seat.verify()
            .map_err(|_| "a committee seat is not signed by its operator and its committee key")?;
        if seat.record.chain_genesis_hash != registered.chain_genesis_hash
            || seat.record.pool_provider_key != registered.provider_key
        {
            return Err("a committee seat was issued for another pool or chain".to_owned());
        }
        if !committee_keys.insert(seat.record.committee_key) {
            return Err("two seats use the same committee key".to_owned());
        }
    }
    let seat_operators: BTreeSet<[u8; 32]> =
        seats.iter().map(|seat| seat.record.operator_key).collect();
    if let Some(stage) = stage {
        check_committee_composition(
            stage,
            &registered.provider_key,
            &seats
                .iter()
                .map(|seat| CommitteeSeat {
                    operator_id: seat.record.operator_key,
                    class: match seat.record.class {
                        SeatHolderClass::Provider => SeatClass::Provider,
                        SeatHolderClass::Wallet => SeatClass::Wallet,
                    },
                })
                .collect::<Vec<_>>(),
        )
        .map_err(|rule| format!("the committee breaks a seat rule: {rule:?}"))?;
        report.checked.push(format!(
            "committee: stage {}, {} seats, each signed by its operator and its committee key; the provider holds none",
            stage.number(),
            seats.len()
        ));
    } else {
        report
            .checked
            .push("committee: the pool has no staged committee".to_owned());
    }

    // ---- Blocks ---------------------------------------------------------
    let head = fetch(source, &format!("{pool}/head"))?;
    let head_sequence = head.get("sequence").and_then(Value::as_u64).unwrap_or(0);
    let mut blocks: Vec<SignedPoolBlockV1> = Vec::new();
    let mut accepted: BTreeMap<[u8; 32], Accepted> = BTreeMap::new();
    for sequence in 1..=head_sequence {
        let block = SignedPoolBlockV1::decode(&unhex(text(
            &fetch(source, &format!("{pool}/blocks/{sequence}"))?,
            "block_hex",
        )?)?)
        .map_err(|_| format!("block {sequence} is not a valid record"))?;
        block
            .verify()
            .map_err(|_| format!("block {sequence}: the signature is invalid"))?;
        let body = &block.block;
        if body.sequencer_key != sequencer_key {
            return Err(format!(
                "block {sequence} is signed by a different sequencer key"
            ));
        }
        if body.pool_id != pool_id
            || body.chain_genesis_hash != registered.chain_genesis_hash
            || body.sequence != sequence
        {
            return Err(format!(
                "block {sequence} belongs to another pool, chain or position"
            ));
        }
        body.validate()
            .map_err(|_| format!("block {sequence} breaks the format rules"))?;
        if body.net_base_sats != net_base
            || body.aggregate_cap_sats != registered.aggregate_cap_sats
        {
            return Err(format!(
                "block {sequence} states a net base or order limit the registration does not"
            ));
        }
        if let Some(previous) = blocks.last() {
            body.verify_successor_of(&previous.block)
                .map_err(|_| format!("block {sequence} does not follow block {}", sequence - 1))?;
        }
        let mut taken = 0_u64;
        for entry in &body.entries {
            if entry.decision != PoolBlockDecision::Accepted {
                continue;
            }
            taken = taken
                .checked_add(entry.sats_amount)
                .ok_or_else(|| format!("block {sequence}: accepted amounts overflow"))?;
            if accepted
                .insert(
                    entry.order_id,
                    Accepted {
                        block_sequence: sequence,
                        queue_sequence: entry.queue_sequence,
                        sats: entry.sats_amount,
                        request_commitment: entry.request_commitment,
                        committed_at: body.committed_at,
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "order {} is accepted twice",
                    short(&entry.order_id)
                ));
            }
        }
        if body.active_exposure_before.checked_add(taken) != Some(body.active_exposure_after) {
            return Err(format!(
                "block {sequence}: open orders after the block are not those before it plus what it accepted"
            ));
        }
        blocks.push(block);
    }
    if let Some(last) = blocks.last() {
        let stated = fixed32(text(&head, "block_hash")?)?;
        if last
            .block
            .block_hash()
            .map_err(|_| "the last block cannot be hashed")?
            != stated
        {
            return Err("the head the service states is not the hash of its last block".to_owned());
        }
    }
    report.blocks = head_sequence;
    report.orders_accepted = accepted.len() as u64;
    report.checked.push(format!(
        "blocks: {head_sequence} signed by the sequencer key, each linked to the one before; {} orders accepted",
        accepted.len()
    ));

    // ---- Order events ---------------------------------------------------
    let events_answer = fetch(source, &format!("{pool}/events"))?;
    let events: Vec<SignedPoolLifecycleEventV1> = events_answer
        .get("events")
        .and_then(Value::as_array)
        .ok_or("the events answer has no events list")?
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let bytes = unhex(event.as_str().ok_or("an event is not text")?)?;
            let event =
                SignedPoolLifecycleEventV1::decode(&bytes, &sequencer_key).map_err(|_| {
                    format!(
                        "event {} is not a valid record of this sequencer",
                        index + 1
                    )
                })?;
            event
                .verify(&sequencer_key)
                .map_err(|_| format!("event {}: a signature is invalid", index + 1))?;
            Ok(event)
        })
        .collect::<Finding<_>>()?;
    let mut stages: BTreeMap<[u8; 32], Stage> = BTreeMap::new();
    let mut releases: Vec<u64> = Vec::new();
    let mut previous_hash = [0_u8; 32];
    for (index, event) in events.iter().enumerate() {
        let number = index as u64 + 1;
        let record = &event.record;
        let action = &record.action;
        if record.event_sequence != number || record.previous_event_hash != previous_hash {
            return Err(format!(
                "event {number} does not follow the event before it: one is missing, added or reordered"
            ));
        }
        previous_hash = event
            .event_hash()
            .map_err(|_| format!("event {number} cannot be hashed"))?;
        if action.pool_id != pool_id || action.chain_genesis_hash != registered.chain_genesis_hash {
            return Err(format!("event {number} belongs to another pool or chain"));
        }
        let order = accepted.get(&action.order_id).ok_or_else(|| {
            format!(
                "event {number} is about order {}, which no block accepted",
                short(&action.order_id)
            )
        })?;
        if action.accepted_block_sequence != order.block_sequence
            || action.queue_sequence != order.queue_sequence
            || action.sats_amount != order.sats
            || action.request_commitment != order.request_commitment
        {
            return Err(format!(
                "event {number} does not match the block entry of order {}",
                short(&action.order_id)
            ));
        }
        let at = record.appended_at;
        let stage = stages.entry(action.order_id).or_insert(Stage::Open);
        *stage = match (action.kind, *stage) {
            (PoolOrderActionKind::FiatPaid, Stage::Open) => {
                if action.actor_key != registered.provider_key {
                    return Err(format!(
                        "event {number}: fiat was reported paid by a key that is not the pool's provider"
                    ));
                }
                Stage::Paid { at }
            }
            (PoolOrderActionKind::Appeal, Stage::Paid { at: paid_at }) => {
                if at < paid_at || at > paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS) {
                    return Err(format!(
                        "event {number}: the appeal was recorded outside the 30-minute window"
                    ));
                }
                report.appeals += 1;
                Stage::Appealed
            }
            (PoolOrderActionKind::Appeal, Stage::Open) => {
                if at < silent_provider_appeal_opens_at(order.committed_at) {
                    return Err(format!(
                        "event {number}: an appeal against a silent provider was recorded too early"
                    ));
                }
                report.appeals += 1;
                Stage::Appealed
            }
            (PoolOrderActionKind::Release, Stage::Paid { at: paid_at }) => {
                if at < paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS) {
                    return Err(format!(
                        "event {number}: the order was closed before its appeal window ended"
                    ));
                }
                releases.push(order.sats);
                Stage::ReleasedUnappealed
            }
            (PoolOrderActionKind::Release, Stage::Appealed) => {
                releases.push(order.sats);
                Stage::ReleasedAfterAppeal
            }
            _ => {
                return Err(format!(
                    "event {number} is out of order for order {}",
                    short(&action.order_id)
                ));
            }
        };
    }
    report.events = events.len() as u64;
    report.checked.push(format!(
        "events: {} signed by the sequencer and by the provider or payer who acted, in an unbroken chain, each in a legal order and time",
        events.len()
    ));

    // ---- Open orders across blocks --------------------------------------
    // Between two blocks the total of open orders may only fall by orders
    // that were closed, and events record every closing in order.
    let mut closed = releases.iter();
    let mut carried = 0_u64;
    for block in &blocks {
        let body = &block.block;
        let mut fall = carried
            .checked_sub(body.active_exposure_before)
            .ok_or_else(|| {
                format!(
                    "block {}: open orders rose between blocks with nothing accepted",
                    body.sequence
                )
            })?;
        while fall > 0 {
            let sats = closed.next().ok_or_else(|| {
                format!(
                    "block {}: open orders fell by more than the orders that were closed",
                    body.sequence
                )
            })?;
            fall = fall.checked_sub(*sats).ok_or_else(|| {
                format!(
                    "block {}: open orders fell by an amount no closed order explains",
                    body.sequence
                )
            })?;
        }
        carried = body.active_exposure_after;
    }
    let open_now = carried.saturating_sub(closed.sum::<u64>());
    report.checked.push(format!(
        "open orders: every fall between blocks is explained by closed orders; {open_now} sats open now"
    ));

    // ---- Judging --------------------------------------------------------
    let threshold = stage.map(|stage| stage.rules().threshold);
    let mut outside_draws = 0_u64;
    let mut refunds_closed = 0_u64;
    for (order_id, stage_now) in &stages {
        if !matches!(stage_now, Stage::Appealed | Stage::ReleasedAfterAppeal) {
            continue;
        }
        let name = short(order_id);
        let path = format!("{pool}/orders/{}/judging", hex(order_id));
        let (status, judging) = source.get(&path)?;
        let decision_view = if status == 200 {
            judging
                .get("decision")
                .filter(|decision| !decision.is_null())
        } else if status == 404 {
            None
        } else {
            return Err(format!("GET {path} answered HTTP {status}"));
        };
        let Some(decision_view) = decision_view else {
            if *stage_now == Stage::ReleasedAfterAppeal {
                return Err(format!(
                    "order {name} was closed after an appeal, but no decision is published"
                ));
            }
            continue;
        };
        let judges: Vec<[u8; 32]> = judging
            .get("judges")
            .and_then(Value::as_array)
            .ok_or("the judging answer has no judges list")?
            .iter()
            .map(|judge| fixed32(text(judge, "judge_key")?))
            .collect::<Finding<_>>()?;
        let decision = SignedJudgeDecisionV1::decode(&unhex(text(decision_view, "decision_hex")?)?)
            .map_err(|_| format!("order {name}: the decision is not a valid record"))?;
        decision
            .verify()
            .map_err(|_| format!("order {name}: the decision's signature is invalid"))?;
        let ruling = &decision.record;
        if ruling.sequencer_key != sequencer_key {
            return Err(format!(
                "order {name}: the decision is signed by a different sequencer key"
            ));
        }
        if ruling.pool_id != pool_id
            || ruling.order_id != *order_id
            || ruling.chain_genesis_hash != registered.chain_genesis_hash
        {
            return Err(format!("order {name}: the decision is for another order"));
        }
        let votes: Vec<SignedJudgeVoteV1> = decision_view
            .get("votes_hex")
            .and_then(Value::as_array)
            .ok_or("the decision has no votes list")?
            .iter()
            .map(|vote| {
                SignedJudgeVoteV1::decode(&unhex(vote.as_str().ok_or("a vote is not text")?)?)
                    .map_err(|_| {
                        format!("order {name}: a vote is not a valid record signed by the judge it names")
                    })
            })
            .collect::<Finding<_>>()?;
        let mut voters = BTreeSet::new();
        let (mut for_refund, mut for_no_refund) = (0_usize, 0_usize);
        for vote in &votes {
            vote.verify()
                .map_err(|_| format!("order {name}: a vote is not signed by the judge it names"))?;
            let cast = &vote.record;
            if cast.pool_id != pool_id
                || cast.order_id != *order_id
                || cast.chain_genesis_hash != registered.chain_genesis_hash
                || cast.round != ruling.round
            {
                return Err(format!(
                    "order {name}: a vote was cast for another order or round"
                ));
            }
            if !judges.contains(&cast.judge_key) {
                return Err(format!(
                    "order {name}: a vote comes from someone who was not asked to judge"
                ));
            }
            if !voters.insert(cast.judge_key) {
                return Err(format!("order {name}: a judge is counted twice"));
            }
            match cast.outcome {
                JudgeOutcome::Refund => for_refund += 1,
                JudgeOutcome::NoRefund => for_no_refund += 1,
            }
        }
        if JudgeDecisionV1::votes_commitment_for(&votes)
            .map_err(|_| format!("order {name}: the votes cannot be committed to"))?
            != ruling.votes_commitment
        {
            return Err(format!(
                "order {name}: the published votes are not the votes the decision commits to"
            ));
        }
        let counted = match ruling.outcome {
            JudgeOutcome::Refund => for_refund,
            JudgeOutcome::NoRefund => for_no_refund,
        };
        if usize::from(ruling.votes_for) != counted
            || usize::from(ruling.panel_size) != judges.len()
        {
            return Err(format!(
                "order {name}: the decision's count does not match the votes and judges published"
            ));
        }
        match ruling.body {
            JudgingBody::OutsideJudges => {
                if counted < votes_to_decide(judges.len()) {
                    return Err(format!(
                        "order {name}: the decision has no majority of its judges"
                    ));
                }
                if judges.iter().any(|judge| {
                    seat_operators.contains(judge) || *judge == registered.provider_key
                }) {
                    return Err(format!(
                        "order {name}: an outside judge holds one of the pool's keys or is its provider"
                    ));
                }
                // Repeat the draw from the published list.
                let stage = stage.ok_or("an outside-judge decision on a pool with no committee")?;
                let entropy = fixed32(text(&judging, "draw_entropy")?)?;
                let listed = fetch(
                    source,
                    &format!("{pool}/orders/{}/judging/candidates", hex(order_id)),
                )
                .map_err(|_| {
                    format!("order {name}: the list of who could be drawn is not published")
                })?;
                let mut lists: BTreeMap<u64, Vec<[u8; 32]>> = BTreeMap::new();
                for entry in listed
                    .get("rounds")
                    .and_then(Value::as_array)
                    .ok_or("the candidates answer has no rounds")?
                {
                    let round = entry
                        .get("round")
                        .and_then(Value::as_u64)
                        .ok_or("a candidates round has no number")?;
                    let keys = entry
                        .get("candidates")
                        .and_then(Value::as_array)
                        .ok_or("a candidates round has no list")?
                        .iter()
                        .map(|key| fixed32(key.as_str().ok_or("a candidate is not text")?))
                        .collect::<Finding<Vec<_>>>()?;
                    lists.insert(round, keys);
                }
                let candidates = lists.get(&u64::from(ruling.round)).ok_or_else(|| {
                    format!("order {name}: no list is published for the round that decided")
                })?;
                if candidates
                    .iter()
                    .any(|key| seat_operators.contains(key) || *key == registered.provider_key)
                {
                    return Err(format!(
                        "order {name}: the list of who could be drawn names a key holder or the provider"
                    ));
                }
                if ruling.round > 1 {
                    let first = lists.get(&1).ok_or_else(|| {
                        format!("order {name}: the first list of who could be drawn is missing")
                    })?;
                    if candidates.iter().any(|key| !first.contains(key)) {
                        return Err(format!(
                            "order {name}: a later list names someone who was not on the first list"
                        ));
                    }
                }
                let mut asked = judges.clone();
                asked.sort_unstable();
                if draw_outside_judges(
                    &entropy,
                    &pool_id,
                    order_id,
                    ruling.round,
                    candidates,
                    outside_judges_per_case(stage),
                ) != asked
                {
                    return Err(format!(
                        "order {name}: the judges asked are not the ones the draw picks from the published list"
                    ));
                }
                outside_draws += 1;
            }
            JudgingBody::KeyHolders | JudgingBody::KeyHoldersSecondVote => {
                if judges.iter().copied().collect::<BTreeSet<_>>() != seat_operators {
                    return Err(format!(
                        "order {name}: the key holders asked to judge are not the pool's seat holders"
                    ));
                }
                let threshold =
                    threshold.ok_or("a key-holder decision on a pool with no committee")?;
                let second = ruling.body == JudgingBody::KeyHoldersSecondVote;
                let follows = match key_holder_ruling(
                    judges.len(),
                    threshold,
                    for_refund,
                    for_no_refund,
                    second,
                ) {
                    KeyHolderRuling::NoRefund => ruling.outcome == JudgeOutcome::NoRefund,
                    KeyHolderRuling::Refund | KeyHolderRuling::BindingRefund => {
                        ruling.outcome == JudgeOutcome::Refund
                    }
                    KeyHolderRuling::Undecided | KeyHolderRuling::SecondVote => false,
                };
                if !follows {
                    return Err(format!(
                        "order {name}: the decision does not follow from the votes under the key-holder rule"
                    ));
                }
            }
        }
        report.decisions += 1;
        report.votes += votes.len() as u64;
        if *stage_now == Stage::ReleasedAfterAppeal && ruling.outcome == JudgeOutcome::Refund {
            let refund = fetch(source, &format!("{pool}/orders/{}/refund", hex(order_id)))
                .map_err(|_| {
                    format!("order {name} was closed as refunded, but no refund is published")
                })?;
            if !refund.get("paid_at").is_some_and(Value::is_u64) {
                return Err(format!(
                    "order {name} was closed as refunded before the service recorded the refund as paid"
                ));
            }
            if refund.get("refund_sats").and_then(Value::as_u64)
                != accepted.get(order_id).map(|order| order.sats)
            {
                return Err(format!(
                    "order {name}: the refund is not the order's full amount"
                ));
            }
            refunds_closed += 1;
        }
    }
    report.checked.push(format!(
        "judging: {} appeals, {} decided; {} votes, each signed by a judge who was asked; every decision follows from its votes",
        report.appeals, report.decisions, report.votes
    ));
    if outside_draws > 0 {
        report.checked.push(format!(
            "draws: {outside_draws} outside-judge draw(s) repeated from the published list of who could be drawn; the judges asked are the ones it picks"
        ));
    }

    // ---- What this cannot establish -------------------------------------
    report.not_checked.push(
        "that the record is complete and is the one others were shown: a sequencer could hide the newest entries or show two versions"
            .to_owned(),
    );
    report.not_checked.push(
        "anything on Bitcoin: that the collateral exists, that the seats' keys are the keys in its script, that a draw value is a real block"
            .to_owned(),
    );
    if refunds_closed > 0 {
        report.not_checked.push(format!(
            "that the {refunds_closed} refund(s) the service records as paid are confirmed on Bitcoin; look the transaction up on your own node"
        ));
    }
    if outside_draws > 0 {
        report.not_checked.push(format!(
            "that the list behind the {outside_draws} outside-judge draw(s) is complete and was fixed before the draw block: a payer can look for its own key, and only someone who read the list before that block can vouch for the timing"
        ));
    }
    report.not_checked.push(
        "that each appeal was signed by the order's own payer, and that seat holders were admitted: those records are private"
            .to_owned(),
    );
    Ok(report)
}
