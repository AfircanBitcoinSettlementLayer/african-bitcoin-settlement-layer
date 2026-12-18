//! Evidence in a dispute, and the two clocks.
//!
//! When judges are drawn for an appealed order, each side has 12 hours to
//! file its statement, sealed to those judges. Votes are refused until the
//! evidence window closes. It closes when both sides have filed, or after 12
//! hours, whichever comes first. The judges' 12 hours start then.
//!
//! A side that files nothing in the first round's window loses: votes for it
//! are refused. When neither side files, the judges decide freely.
//!
//! Later rounds have new judges who cannot open what was sealed to the first
//! ones. A side that filed in the first round seals the same statement again
//! to the new judges, in the new round's window. A side that did not file in
//! the first round cannot file later. A round whose judges can already open
//! every first-round filing, such as the key holders' second vote, has no
//! evidence window.

use absl_protocol::{
    evidence::{EvidenceParty, SignedEvidenceV1, seal_recipients},
    judge_vote::JudgeOutcome,
};
use sha2::{Digest, Sha256};

use super::*;

/// How long each side has to file its statement.
pub const EVIDENCE_WINDOW_SECONDS: u64 = 12 * 60 * 60;
/// The largest sealed statement the service stores.
pub const MAX_SEALED_STATEMENT_BYTES: usize = 600 * 1024;

/// One filing as the service holds it. The sealed statement is public; only
/// the judges it is sealed to can open it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceFiling {
    pub record: SignedEvidenceV1,
    pub sealed: Vec<u8>,
    pub filed_at: u64,
}

/// Where the evidence stands in the latest judging round.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceStatus {
    pub round: u8,
    /// When votes are first accepted.
    pub closes_at: u64,
    /// Which sides have filed in this round.
    pub provider_filed: bool,
    pub payer_filed: bool,
    /// Which sides filed in the first round. A side that did not lost the
    /// right to have votes cast for it, unless neither did.
    pub provider_filed_first_round: bool,
    pub payer_filed_first_round: bool,
}

impl SqliteSequencerStore {
    /// File a party's evidence for the current judging round. The record
    /// must be signed by the order's provider or payer as it says, be for
    /// the current round, commit to these exact sealed bytes, and the seal
    /// must name exactly that round's judges. Filing the same thing again
    /// changes nothing.
    pub fn submit_evidence(
        &self,
        evidence: &SignedEvidenceV1,
        sealed: &[u8],
        now: u64,
    ) -> Result<EvidenceFiling, SequencerStoreError> {
        evidence
            .verify()
            .map_err(|_| SequencerStoreError::InvalidEvidence)?;
        let record = &evidence.record;
        let (pool_id, order_id) = (record.pool_id, record.order_id);
        let bundle_hash: [u8; 32] = Sha256::digest(sealed).into();
        if sealed.len() > MAX_SEALED_STATEMENT_BYTES
            || bundle_hash != record.bundle_hash
            || record.issued_at > now.saturating_add(120)
        {
            return Err(SequencerStoreError::InvalidEvidence);
        }
        let mut recipients =
            seal_recipients(sealed).map_err(|_| SequencerStoreError::InvalidEvidence)?;
        recipients.sort_unstable();
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (draw, _, closed) = latest_judge_draw(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::JudgingNotOpen)?;
        if closed || judge_decision(&transaction, pool_id, order_id)?.is_some() {
            return Err(SequencerStoreError::CaseAlreadyDecided);
        }
        let context = judging_context(&transaction, pool_id, order_id)?;
        let party_key = match record.party {
            EvidenceParty::Provider => context.provider_key,
            EvidenceParty::Payer => context.payer_key,
        };
        let mut judges: Vec<[u8; 32]> = draw.judges.iter().map(|(key, _)| *key).collect();
        judges.sort_unstable();
        if record.chain_genesis_hash != context.chain
            || record.party_key != party_key
            || record.round != draw.round
            || recipients != judges
        {
            return Err(SequencerStoreError::InvalidEvidence);
        }
        let encoded = evidence.encode()?;
        let existing: Option<(Vec<u8>, Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT record, sealed, filed_at FROM sequencer_evidence WHERE pool_id=?1 AND order_id=?2 AND round=?3 AND party=?4",
                params![
                    pool_id.as_slice(),
                    order_id.as_slice(),
                    i64::from(draw.round),
                    i64::from(record.party as u8)
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((stored, stored_sealed, filed_at)) = existing {
            if stored == encoded && stored_sealed == sealed {
                return Ok(EvidenceFiling {
                    record: evidence.clone(),
                    sealed: sealed.to_vec(),
                    filed_at: positive(filed_at)?,
                });
            }
            return Err(SequencerStoreError::EvidenceAlreadyFiled);
        }
        if now < draw.opened_at
            || now >= evidence_closes_at(&transaction, pool_id, order_id, &draw)?
        {
            return Err(SequencerStoreError::EvidenceWindowClosed);
        }
        if draw.round > 1 {
            // Only a side that filed in the first round may file again, and
            // only the same statement.
            let first = filing(&transaction, pool_id, order_id, 1, record.party)?
                .ok_or(SequencerStoreError::EvidenceWindowClosed)?;
            if first.record.record.statement_hash != record.statement_hash {
                return Err(SequencerStoreError::InvalidEvidence);
            }
        }
        transaction.execute(
            "INSERT INTO sequencer_evidence(pool_id, order_id, round, party, record, sealed, filed_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(draw.round),
                i64::from(record.party as u8),
                encoded.as_slice(),
                sealed,
                to_i64(now)?
            ],
        )?;
        // Everyone expected has filed: the window closes now, and the
        // judges' 12 hours start.
        if now >= evidence_closes_at(&transaction, pool_id, order_id, &draw)? {
            let deadline = now
                .checked_add(JUDGE_ANSWER_WINDOW_SECONDS)
                .ok_or(SequencerStoreError::IntegerRange)?;
            transaction.execute(
                "UPDATE sequencer_judge_draws SET deadline=?4 WHERE pool_id=?1 AND order_id=?2 AND round=?3 AND deadline>?4",
                params![
                    pool_id.as_slice(),
                    order_id.as_slice(),
                    i64::from(draw.round),
                    to_i64(deadline)?
                ],
            )?;
        }
        transaction.commit()?;
        Ok(EvidenceFiling {
            record: evidence.clone(),
            sealed: sealed.to_vec(),
            filed_at: now,
        })
    }

    /// Every filing for an order, in round order, provider first.
    pub fn evidence_filings(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<EvidenceFiling>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT record, sealed, filed_at FROM sequencer_evidence WHERE pool_id=?1 AND order_id=?2 ORDER BY round, party",
        )?;
        let rows = statement
            .query_map(params![pool_id.as_slice(), order_id.as_slice()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(record, sealed, filed_at)| {
                Ok(EvidenceFiling {
                    record: SignedEvidenceV1::decode(&record)?,
                    sealed,
                    filed_at: positive(filed_at)?,
                })
            })
            .collect()
    }

    /// Where the evidence stands in the latest round, once judges are drawn.
    pub fn evidence_status(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<EvidenceStatus>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let Some((draw, _, _)) = latest_judge_draw(&connection, pool_id, order_id)? else {
            return Ok(None);
        };
        let filed = |round: u8, party: EvidenceParty| -> Result<bool, SequencerStoreError> {
            Ok(filing(&connection, pool_id, order_id, round, party)?.is_some())
        };
        Ok(Some(EvidenceStatus {
            round: draw.round,
            closes_at: evidence_closes_at(&connection, pool_id, order_id, &draw)?,
            provider_filed: filed(draw.round, EvidenceParty::Provider)?,
            payer_filed: filed(draw.round, EvidenceParty::Payer)?,
            provider_filed_first_round: filed(1, EvidenceParty::Provider)?,
            payer_filed_first_round: filed(1, EvidenceParty::Payer)?,
        }))
    }
}

fn filing(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    party: EvidenceParty,
) -> Result<Option<EvidenceFiling>, SequencerStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT record, sealed, filed_at FROM sequencer_evidence WHERE pool_id=?1 AND order_id=?2 AND round=?3 AND party=?4",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(round),
                i64::from(party as u8)
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(record, sealed, filed_at)| {
        Ok(EvidenceFiling {
            record: SignedEvidenceV1::decode(&record)?,
            sealed,
            filed_at: positive(filed_at)?,
        })
    })
    .transpose()
}

/// True when some filing of `party` in a round up to `round` is sealed to
/// every one of `judges`: they can already open it.
fn covered(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    party: EvidenceParty,
    judges: &[[u8; 32]],
) -> Result<bool, SequencerStoreError> {
    for earlier in 1..=round {
        if let Some(found) = filing(connection, pool_id, order_id, earlier, party)? {
            let recipients = seal_recipients(&found.sealed)?;
            if judges.iter().all(|judge| recipients.contains(judge)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The sides whose filing the judges of `round` still need.
fn expected_filers(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    judges: &[[u8; 32]],
) -> Result<Vec<EvidenceParty>, SequencerStoreError> {
    let mut expected = Vec::new();
    for party in [EvidenceParty::Provider, EvidenceParty::Payer] {
        if round == 1 {
            expected.push(party);
            continue;
        }
        let filed_first = filing(connection, pool_id, order_id, 1, party)?.is_some();
        if filed_first && !covered(connection, pool_id, order_id, round - 1, party, judges)? {
            expected.push(party);
        }
    }
    Ok(expected)
}

/// When votes open for a round: when every side expected has filed, or 12
/// hours after the draw, whichever is first. A round that expects nothing
/// opens for votes at once.
pub(super) fn evidence_closes_at(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    draw: &JudgeDraw,
) -> Result<u64, SequencerStoreError> {
    let judges: Vec<[u8; 32]> = draw.judges.iter().map(|(key, _)| *key).collect();
    let expected = expected_filers(connection, pool_id, order_id, draw.round, &judges)?;
    if expected.is_empty() {
        return Ok(draw.opened_at);
    }
    let full = draw
        .opened_at
        .checked_add(EVIDENCE_WINDOW_SECONDS)
        .ok_or(SequencerStoreError::IntegerRange)?;
    let mut last = 0;
    for party in expected {
        match filing(connection, pool_id, order_id, draw.round, party)? {
            Some(found) => last = last.max(found.filed_at),
            None => return Ok(full),
        }
    }
    Ok(last.min(full))
}

/// The answer deadline for a new draw: the evidence window, then the
/// judges' 12 hours. A round that expects no evidence has only the 12 hours.
pub(super) fn new_draw_deadline(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    judges: &[[u8; 32]],
    now: u64,
) -> Result<u64, SequencerStoreError> {
    let evidence = if expected_filers(connection, pool_id, order_id, round, judges)?.is_empty() {
        0
    } else {
        EVIDENCE_WINDOW_SECONDS
    };
    now.checked_add(evidence + JUDGE_ANSWER_WINDOW_SECONDS)
        .ok_or(SequencerStoreError::IntegerRange)
}

/// Refuse a vote cast before the evidence window closes, or a vote for a
/// side that filed nothing in the first round while the other side did.
pub(super) fn check_vote_against_evidence(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    draw: &JudgeDraw,
    outcome: JudgeOutcome,
    now: u64,
) -> Result<(), SequencerStoreError> {
    if now < evidence_closes_at(connection, pool_id, order_id, draw)? {
        return Err(SequencerStoreError::EvidenceWindowOpen);
    }
    let provider = filing(connection, pool_id, order_id, 1, EvidenceParty::Provider)?.is_some();
    let payer = filing(connection, pool_id, order_id, 1, EvidenceParty::Payer)?.is_some();
    let against_silent = match (provider, payer, outcome) {
        // Only the provider filed: the payer cannot win.
        (true, false, JudgeOutcome::Refund) => true,
        // Only the payer filed: the provider cannot win.
        (false, true, JudgeOutcome::NoRefund) => true,
        _ => false,
    };
    if against_silent {
        return Err(SequencerStoreError::VoteForSilentParty);
    }
    Ok(())
}
