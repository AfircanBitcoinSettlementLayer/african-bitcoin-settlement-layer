//! A pool held as notes, and each order's refund signed in advance.
//!
//! A pool opens as [`NOTES_PER_POOL`] equal outputs to its script. Each
//! accepted order is given enough of them to cover its amount and its
//! refund's fee at the ceiling rate. Before its package is accepted, the
//! provider signs the order's refund at each of the three fee levels; the
//! key holders can later only complete one of those.

use absl_engine::committee::{CommitteeStage, NOTES_PER_POOL, REFUND_FEE_LEVELS_SAT_PER_VB};
use absl_protocol::order_intent::SignedOrderIntentV1;
use miniscript::bitcoin::{
    OutPoint, ScriptBuf, Transaction, Txid,
    consensus::{deserialize, encode::serialize},
    hashes::Hash,
};

use super::*;
use crate::{
    bitcoin_descriptor::CompiledTaprootLeaf,
    note_refund::{Note, NoteRefundError, PresignedLevel, presigned_levels},
};

/// What the service keeps about a pool held as notes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolNotes {
    /// The pool's script: every note is an output to it.
    pub script_pubkey: Vec<u8>,
    /// The spend path every refund and top-up uses: the provider and the key
    /// holders' threshold.
    pub leaf: CompiledTaprootLeaf,
    pub key_holders: usize,
    pub threshold: usize,
    /// A full note's value: one twentieth of the stage size.
    pub full_note_sats: u64,
    /// Every note the pool holds now.
    pub notes: Vec<Note>,
}

/// An order's refund, signed in advance by the provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresignedRefund {
    pub feerate: u64,
    pub fee_sats: u64,
    pub raw_transaction: Vec<u8>,
    pub txid: [u8; 32],
    /// One signature hash per input.
    pub sighashes: Vec<[u8; 32]>,
    /// The provider's signature on each input.
    pub provider_signatures: Vec<[u8; 64]>,
}

pub(super) fn note_from_row(
    txid: &[u8],
    vout: i64,
    value: i64,
) -> Result<Note, SequencerStoreError> {
    Ok(Note {
        outpoint: OutPoint {
            txid: Txid::from_byte_array(fixed::<32>(txid, "note txid")?),
            vout: u32::try_from(vout).map_err(|_| SequencerStoreError::IntegerRange)?,
        },
        value_sats: positive(value)?,
    })
}

/// Record the script, spend path and notes of a newly registered pool.
pub(super) fn record_pool_notes(
    connection: &Connection,
    pool_id: PoolId,
    pool: &PoolNotes,
) -> Result<(), SequencerStoreError> {
    connection.execute(
        "INSERT INTO sequencer_pool_scripts(pool_id, script_pubkey, leaf_script_hex, control_block_hex, key_holders, threshold, full_note_sats) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(pool_id) DO NOTHING",
        params![
            pool_id.as_slice(),
            pool.script_pubkey.as_slice(),
            pool.leaf.script_hex.as_str(),
            pool.leaf.control_block_hex.as_str(),
            pool.key_holders as i64,
            pool.threshold as i64,
            to_i64(pool.full_note_sats)?
        ],
    )?;
    for note in &pool.notes {
        connection.execute(
            "INSERT INTO sequencer_pool_notes(pool_id, txid, vout, value_sats) VALUES(?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![
                pool_id.as_slice(),
                note.outpoint.txid.to_byte_array().as_slice(),
                i64::from(note.outpoint.vout),
                to_i64(note.value_sats)?
            ],
        )?;
    }
    Ok(())
}

/// The pool's notes, if it is held as notes.
pub(super) fn pool_notes(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<PoolNotes>, SequencerStoreError> {
    let row: Option<(Vec<u8>, String, String, i64, i64, i64)> = connection
        .query_row(
            "SELECT script_pubkey, leaf_script_hex, control_block_hex, key_holders, threshold, full_note_sats FROM sequencer_pool_scripts WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((script_pubkey, leaf_script_hex, control_block_hex, key_holders, threshold, full)) =
        row
    else {
        return Ok(None);
    };
    let mut statement = connection.prepare(
        "SELECT txid, vout, value_sats FROM sequencer_pool_notes WHERE pool_id=?1 ORDER BY txid, vout",
    )?;
    let notes = statement
        .query_map(params![pool_id.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|(txid, vout, value)| note_from_row(txid, *vout, *value))
        .collect::<Result<Vec<_>, _>>()?;
    let mut notes = notes;
    notes.sort();
    Ok(Some(PoolNotes {
        script_pubkey,
        leaf: CompiledTaprootLeaf {
            depth: 0,
            script_hex: leaf_script_hex,
            tapleaf_hash: String::new(),
            control_block_hex,
        },
        key_holders: usize::try_from(key_holders).map_err(|_| SequencerStoreError::IntegerRange)?,
        threshold: usize::try_from(threshold).map_err(|_| SequencerStoreError::IntegerRange)?,
        full_note_sats: positive(full)?,
        notes,
    }))
}

/// The notes an order was given when it was accepted.
pub(super) fn order_notes(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Vec<Note>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT txid, vout, value_sats FROM sequencer_order_notes WHERE pool_id=?1 AND order_id=?2 ORDER BY txid, vout",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice(), order_id.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut notes = rows
        .iter()
        .map(|(txid, vout, value)| note_from_row(txid, *vout, *value))
        .collect::<Result<Vec<_>, _>>()?;
    notes.sort();
    Ok(notes)
}

/// Notes of the pool that no live order holds.
pub(super) fn free_notes(
    connection: &Connection,
    pool: &PoolNotes,
    sequencer_key: &[u8; 32],
) -> Result<Vec<Note>, SequencerStoreError> {
    let mut held = std::collections::HashSet::new();
    for note in &pool.notes {
        let mut statement = connection.prepare_cached(
            "SELECT pool_id, order_id FROM sequencer_order_notes WHERE txid=?1 AND vout=?2",
        )?;
        let owners = statement
            .query_map(
                params![
                    note.outpoint.txid.to_byte_array().as_slice(),
                    i64::from(note.outpoint.vout)
                ],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for (owner_pool, owner_order) in owners {
            let owner_pool = fixed::<32>(&owner_pool, "pool id")?;
            let owner_order = fixed::<32>(&owner_order, "order id")?;
            if order_is_live(connection, owner_pool, owner_order, sequencer_key)? {
                held.insert(note.outpoint);
            }
        }
    }
    Ok(pool
        .notes
        .iter()
        .filter(|note| !held.contains(&note.outpoint))
        .copied()
        .collect())
}

fn order_is_live(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    sequencer_key: &[u8; 32],
) -> Result<bool, SequencerStoreError> {
    let phase = pool_order_summaries(connection, pool_id, sequencer_key)?
        .into_iter()
        .zip(order_ids(connection, pool_id)?)
        .find(|(_, id)| *id == order_id)
        .map(|(summary, _)| summary.phase);
    Ok(matches!(
        phase,
        None | Some(
            OrderPhase::Queued | OrderPhase::Open | OrderPhase::Paid | OrderPhase::Appealed
        )
    ))
}

/// Choose notes for an order of `amount_sats`: the largest free notes first,
/// as few as cover the amount, the refund's fee at the ceiling and a change
/// note. `None` when the free notes cannot.
pub(super) fn pick_notes(free: &[Note], amount_sats: u64, pool: &PoolNotes) -> Option<Vec<Note>> {
    let mut by_size = free.to_vec();
    by_size.sort_by(|a, b| {
        b.value_sats
            .cmp(&a.value_sats)
            .then(a.outpoint.cmp(&b.outpoint))
    });
    let mut chosen = Vec::new();
    for note in by_size {
        chosen.push(note);
        if crate::note_refund::notes_cover(
            &chosen,
            amount_sats,
            pool.full_note_sats,
            pool.key_holders,
            pool.threshold,
        ) {
            chosen.sort();
            return Some(chosen);
        }
    }
    None
}

pub(super) fn assign_order_notes(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    notes: &[Note],
) -> Result<(), SequencerStoreError> {
    for note in notes {
        connection.execute(
            "INSERT INTO sequencer_order_notes(pool_id, order_id, txid, vout, value_sats) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                note.outpoint.txid.to_byte_array().as_slice(),
                i64::from(note.outpoint.vout),
                to_i64(note.value_sats)?
            ],
        )?;
    }
    Ok(())
}

/// The pool whose notes back an order now: its own pool, or the pool its
/// collateral moved to.
fn notes_pool_for(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<PoolNotes, SequencerStoreError> {
    pool_notes(connection, pool_id)?.ok_or(SequencerStoreError::PoolNotHeldAsNotes)
}

pub(super) fn presigned_refunds(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Vec<PresignedRefund>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT feerate, fee_sats, raw_transaction, sighashes, provider_signatures FROM sequencer_presigned_refunds WHERE pool_id=?1 AND order_id=?2 ORDER BY feerate",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice(), order_id.as_slice()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(feerate, fee, raw, sighashes, signatures)| {
            let transaction: Transaction =
                deserialize(&raw).map_err(|_| SequencerStoreError::Corrupt("presigned refund"))?;
            Ok(PresignedRefund {
                feerate: positive(feerate)?,
                fee_sats: positive(fee)?,
                txid: transaction.compute_txid().to_byte_array(),
                raw_transaction: raw,
                sighashes: sighashes
                    .chunks(32)
                    .map(|chunk| fixed::<32>(chunk, "sighash"))
                    .collect::<Result<_, _>>()?,
                provider_signatures: signatures
                    .chunks(64)
                    .map(|chunk| fixed::<64>(chunk, "provider signature"))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

impl SqliteSequencerStore {
    /// A pool's notes as the service holds them, if it is held as notes.
    pub fn pool_notes(&self, pool_id: PoolId) -> Result<Option<PoolNotes>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        pool_notes(&connection, pool_id)
    }

    /// The notes an order was given.
    pub fn order_notes(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<Note>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        order_notes(&connection, pool_id, order_id)
    }

    /// The order's refund at the three fee levels, as the provider must sign
    /// it, once the payer's refund script is known.
    pub fn refunds_to_presign(
        &self,
        signed_intent: &SignedOrderIntentV1,
        salt: [u8; 32],
        script_pubkey: &[u8],
    ) -> Result<Vec<PresignedLevel>, SequencerStoreError> {
        let intent = &signed_intent.intent;
        absl_protocol::refund::verify_refund_opening(
            &intent.chain_genesis_hash,
            &intent.refund_commitment,
            &salt,
            script_pubkey,
        )
        .map_err(|_| SequencerStoreError::InvalidRefundDestination)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        levels_for(&connection, intent.pool_id, intent.order_id, script_pubkey)
    }

    /// The provider hands in the order's refund, signed in advance at each
    /// of the three fee levels: `signatures[level][input]`. The payer's
    /// refund script must open the commitment in the signed intent, and
    /// every signature must be the provider's over that input's signature
    /// hash. Handing in the same set again changes nothing.
    pub fn presign_refunds(
        &self,
        signed_intent: &SignedOrderIntentV1,
        salt: [u8; 32],
        script_pubkey: &[u8],
        signatures: &[Vec<[u8; 64]>],
    ) -> Result<Vec<PresignedRefund>, SequencerStoreError> {
        let intent = signed_intent.intent.clone();
        // Checks the script against the intent's commitment and the accepted
        // order, and keeps it as the refund destination.
        self.record_refund_destination(signed_intent, salt, script_pubkey)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let levels = levels_for(&transaction, intent.pool_id, intent.order_id, script_pubkey)?;
        let provider = pool_provider_key(&transaction, intent.pool_id)?;
        let provider_key = XOnlyPublicKey::from_slice(&provider)
            .map_err(|_| SequencerStoreError::Corrupt("provider key"))?;
        if signatures.len() != levels.len() {
            return Err(SequencerStoreError::InvalidPresignedRefund);
        }
        let secp = secp256k1::Secp256k1::verification_only();
        for (level, level_signatures) in levels.iter().zip(signatures) {
            if level_signatures.len() != level.sighashes.len() {
                return Err(SequencerStoreError::InvalidPresignedRefund);
            }
            for (sighash, signature) in level.sighashes.iter().zip(level_signatures) {
                let valid = secp256k1::schnorr::Signature::from_slice(signature)
                    .ok()
                    .is_some_and(|signature| {
                        secp.verify_schnorr(
                            &signature,
                            &secp256k1::Message::from_digest(*sighash),
                            &provider_key,
                        )
                        .is_ok()
                    });
                if !valid {
                    return Err(SequencerStoreError::InvalidPresignedRefund);
                }
            }
        }
        for (level, level_signatures) in levels.iter().zip(signatures) {
            let raw = serialize(&level.transaction);
            let existing: Option<Vec<u8>> = transaction
                .query_row(
                    "SELECT raw_transaction FROM sequencer_presigned_refunds WHERE pool_id=?1 AND order_id=?2 AND feerate=?3",
                    params![
                        intent.pool_id.as_slice(),
                        intent.order_id.as_slice(),
                        to_i64(level.feerate)?
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            match existing {
                Some(stored) if stored == raw => continue,
                Some(_) => return Err(SequencerStoreError::InvalidPresignedRefund),
                None => {}
            }
            transaction.execute(
                "INSERT INTO sequencer_presigned_refunds(pool_id, order_id, feerate, fee_sats, raw_transaction, sighashes, provider_signatures) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    intent.pool_id.as_slice(),
                    intent.order_id.as_slice(),
                    to_i64(level.feerate)?,
                    to_i64(level.fee_sats)?,
                    raw.as_slice(),
                    level.sighashes.concat().as_slice(),
                    level_signatures.concat().as_slice()
                ],
            )?;
        }
        let stored = presigned_refunds(&transaction, intent.pool_id, intent.order_id)?;
        transaction.commit()?;
        Ok(stored)
    }

    /// Replace a refund that the nodes have but no block has confirmed after
    /// it was put out, with the order's next refund signed in advance at a
    /// higher fee (2, then 15, then 100 sat/vB). The provider's signatures
    /// are on it already; the key holders sign it again. The one it replaces
    /// is kept: if it confirms after all, it is the refund. `None` when the
    /// refund is at the highest level, not out yet, or paid.
    pub fn bump_presigned_refund(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        now: u64,
    ) -> Result<Option<RefundSigning>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(signing) = refund_signing(&transaction, pool_id, order_id)? else {
            return Ok(None);
        };
        if !signing.complete || signing.broadcast_at.is_none() || signing.paid_at.is_some() {
            return Ok(None);
        }
        let levels = presigned_refunds(&transaction, pool_id, order_id)?;
        let Some(current) = levels.iter().position(|level| level.txid == signing.txid) else {
            return Ok(None);
        };
        let Some(next) = levels.get(current + 1) else {
            return Ok(None);
        };
        transaction.execute(
            "INSERT OR REPLACE INTO sequencer_refund_replaced(pool_id, order_id, txid, raw_transaction, sighash, miner_fee_sats, replaced_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                signing.txid.as_slice(),
                signing.raw_transaction.as_slice(),
                signing.sighashes.concat().as_slice(),
                to_i64(signing.miner_fee_sats)?,
                to_i64(now)?
            ],
        )?;
        let deadline = now
            .checked_add(super::REFUND_SIGNING_WINDOW_SECONDS)
            .ok_or(SequencerStoreError::IntegerRange)?;
        transaction.execute(
            "UPDATE sequencer_refund_signing SET raw_transaction=?3, sighash=?4, miner_fee_sats=?5, txid=?6, opened_at=?7, deadline=?8, complete=0, overdue=0, broadcast_at=NULL WHERE pool_id=?1 AND order_id=?2",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                next.raw_transaction.as_slice(),
                next.sighashes.concat().as_slice(),
                to_i64(next.fee_sats)?,
                next.txid.as_slice(),
                to_i64(now)?,
                to_i64(deadline)?
            ],
        )?;
        let provider = pool_provider_key(&transaction, pool_id)?;
        transaction.execute(
            "INSERT OR REPLACE INTO sequencer_refund_tx_signatures(txid, committee_key, signature) VALUES(?1, ?2, ?3)",
            params![
                next.txid.as_slice(),
                provider.as_slice(),
                next.provider_signatures.concat().as_slice()
            ],
        )?;
        let bumped = refund_signing(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
        transaction.commit()?;
        Ok(Some(bumped))
    }

    /// The txids of the refunds an order's refund replaced at a higher fee.
    pub fn replaced_refund_txids(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT txid FROM sequencer_refund_replaced WHERE pool_id=?1 AND order_id=?2 ORDER BY replaced_at",
        )?;
        let rows = statement.query_map(params![pool_id.as_slice(), order_id.as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut txids = Vec::new();
        for row in rows {
            txids.push(fixed::<32>(&row?, "txid")?);
        }
        Ok(txids)
    }

    /// When a refund that was replaced at a higher fee confirms after all,
    /// make it the order's refund again. True when `txid` was one.
    pub fn restore_replaced_refund(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        txid: [u8; 32],
        now: u64,
    ) -> Result<bool, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(Vec<u8>, Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT raw_transaction, sighash, miner_fee_sats FROM sequencer_refund_replaced WHERE pool_id=?1 AND order_id=?2 AND txid=?3",
                params![pool_id.as_slice(), order_id.as_slice(), txid.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((raw, sighash, fee)) = row else {
            return Ok(false);
        };
        transaction.execute(
            "UPDATE sequencer_refund_signing SET raw_transaction=?3, sighash=?4, miner_fee_sats=?5, txid=?6, complete=1, broadcast_at=COALESCE(broadcast_at, ?7) WHERE pool_id=?1 AND order_id=?2 AND paid_at IS NULL",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                raw,
                sighash,
                fee,
                txid.as_slice(),
                to_i64(now)?
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Put a decided refund out for the key holders' signatures: the
    /// cheapest of the order's refunds signed in advance whose rate is at
    /// least `observed_feerate` (the ceiling one when no rate is known or
    /// none is high enough). The provider's signatures are already on it; the
    /// key holders complete it.
    pub fn open_presigned_refund(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        observed_feerate: Option<u64>,
        now: u64,
    ) -> Result<RefundSigning, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        judge_decision(&transaction, pool_id, order_id)?
            .filter(|decision| decision.record.outcome == JudgeOutcome::Refund)
            .ok_or(SequencerStoreError::RefundNotDecided)?;
        let open: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE pool_id=?1 AND order_id=?2)",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )?;
        if open {
            return Err(SequencerStoreError::RefundSigningAlreadyOpen);
        }
        let levels = presigned_refunds(&transaction, pool_id, order_id)?;
        if levels.len() != REFUND_FEE_LEVELS_SAT_PER_VB.len() {
            return Err(SequencerStoreError::RefundNotPresigned);
        }
        // Every note the refund spends must still be held by the pool that
        // holds the order's collateral now.
        let head = collateral_head(&transaction, pool_id)?;
        let pool = notes_pool_for(&transaction, head)?;
        let notes = order_notes(&transaction, pool_id, order_id)?;
        if notes.iter().any(|note| !pool.notes.contains(note)) {
            return Err(SequencerStoreError::CollateralRequestMismatch);
        }
        // One move of the pool's collateral at a time: a refund waits for a
        // top-up already with the nodes, and for another refund of the same
        // pool until that one is paid and the pool's successor registered.
        if super::top_up::refund_must_wait_for_top_up(&transaction, head)?
            || unpaid_refund_on(&transaction, head)?
        {
            return Err(SequencerStoreError::RefundAlreadyInFlight);
        }
        let chosen = levels
            .iter()
            .find(|level| observed_feerate.is_some_and(|rate| level.feerate >= rate))
            .or_else(|| levels.last())
            .ok_or(SequencerStoreError::RefundNotPresigned)?;
        let refund_sats: i64 = transaction.query_row(
            "SELECT sats_amount FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )?;
        let first = notes.first().ok_or(SequencerStoreError::OrderHasNoNotes)?;
        let context = judging_context(&transaction, pool_id, order_id)?;
        let deadline = now
            .checked_add(REFUND_SIGNING_WINDOW_SECONDS)
            .ok_or(SequencerStoreError::IntegerRange)?;
        transaction.execute(
            "INSERT INTO sequencer_refund_signing(pool_id, order_id, raw_transaction, sighash, refund_sats, miner_fee_sats, signatures_needed, opened_at, deadline, leaf_script_hex, control_block_hex, txid, source_txid, source_vout) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                chosen.raw_transaction.as_slice(),
                chosen.sighashes.concat().as_slice(),
                refund_sats,
                to_i64(chosen.fee_sats)?,
                context.stage.rules().threshold as i64,
                to_i64(now)?,
                to_i64(deadline)?,
                pool.leaf.script_hex.as_str(),
                pool.leaf.control_block_hex.as_str(),
                chosen.txid.as_slice(),
                first.outpoint.txid.to_byte_array().as_slice(),
                i64::from(first.outpoint.vout)
            ],
        )?;
        let provider = pool_provider_key(&transaction, pool_id)?;
        transaction.execute(
            "INSERT INTO sequencer_refund_tx_signatures(txid, committee_key, signature) VALUES(?1, ?2, ?3)",
            params![
                chosen.txid.as_slice(),
                provider.as_slice(),
                chosen.provider_signatures.concat().as_slice()
            ],
        )?;
        let signing = refund_signing(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
        transaction.commit()?;
        Ok(signing)
    }

    /// The order's refunds signed in advance, cheapest first. Empty until
    /// the provider has handed them in.
    pub fn presigned_refunds(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<PresignedRefund>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        presigned_refunds(&connection, pool_id, order_id)
    }
}

impl SqliteSequencerStore {
    /// Register the pool that holds a note-held pool's collateral after a
    /// refund or a top-up moved some of it. The successor holds every note
    /// the transaction did not spend, plus the one note it created: the
    /// refund's change (its last output), or the topped-up note (output 0),
    /// which must be a full note again.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_note_successor(
        &self,
        predecessor_pool_id: PoolId,
        predecessor_notes: PoolNotes,
        request: &crate::bitcoin::PoolCollateralRequest,
        spend: &Transaction,
        reason: SuccessionReason,
        fee_reserve_sats: u64,
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<SignedPoolRegistrationV1, SequencerStoreError> {
        use absl_protocol::pool_registration::PoolRegistrationV1;
        let txid = spend.compute_txid();
        let (predecessor, inherited_exposure, seats, new_notes) = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let registration: Vec<u8> = connection
                .query_row(
                    "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                    params![predecessor_pool_id.as_slice()],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(SequencerStoreError::UnknownPool)?;
            let predecessor = SignedPoolRegistrationV1::decode(&registration)?.record;
            if predecessor.sequencer_key != self.sequencer_key
                && !super::carry::adopted_here(&connection, predecessor_pool_id)?
            {
                return Err(SequencerStoreError::WrongSequencer);
            }
            if pool_succession(&connection, predecessor_pool_id)?.is_some() {
                return Err(SequencerStoreError::SuccessorAlreadyRegistered);
            }
            let spent: Vec<OutPoint> = spend
                .input
                .iter()
                .map(|input| input.previous_output)
                .collect();
            let from_pool: Vec<&OutPoint> = spent
                .iter()
                .filter(|outpoint| {
                    predecessor_notes
                        .notes
                        .iter()
                        .any(|note| note.outpoint == **outpoint)
                })
                .collect();
            // Every output of the spend at the pool's script is a new note.
            let new_notes: Vec<Note> = spend
                .output
                .iter()
                .enumerate()
                .filter(|(_, output)| {
                    output.script_pubkey.as_bytes() == predecessor_notes.script_pubkey
                })
                .map(|(vout, output)| {
                    Ok(Note {
                        outpoint: OutPoint {
                            txid,
                            vout: u32::try_from(vout)
                                .map_err(|_| SequencerStoreError::IntegerRange)?,
                        },
                        value_sats: output.value.to_sat(),
                    })
                })
                .collect::<Result<_, SequencerStoreError>>()?;
            let kept = predecessor_notes.notes.len() - from_pool.len();
            let allowed = !new_notes.is_empty()
                && kept + new_notes.len() <= NOTES_PER_POOL
                && match reason {
                    SuccessionReason::RefundPaid => {
                        let paid: bool = connection.query_row(
                            "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE txid=?1 AND paid_at IS NOT NULL)",
                            params![txid.to_byte_array().as_slice()],
                            |row| row.get(0),
                        )?;
                        // Every input of a refund is a note of the pool, and
                        // output 0 is the payer's.
                        paid && from_pool.len() == spent.len()
                            && !spent.is_empty()
                            && new_notes.iter().all(|note| note.outpoint.vout > 0)
                    }
                    // Every input is a free note of the pool and comes back
                    // as one note: the renewal the provider and the key
                    // holders signed.
                    SuccessionReason::Renewal => {
                        let opened: bool = connection.query_row(
                            "SELECT EXISTS(SELECT 1 FROM sequencer_note_renewals WHERE pool_id=?1 AND txid=?2)",
                            params![predecessor_pool_id.as_slice(), txid.to_byte_array().as_slice()],
                            |row| row.get(0),
                        )?;
                        let opened = opened
                            || super::fee_bump::was_replaced(
                                &connection,
                                super::fee_bump::ReplacedSpend::Renewal,
                                predecessor_pool_id,
                                txid.to_byte_array(),
                            )?;
                        opened
                            && !spent.is_empty()
                            && from_pool.len() == spent.len()
                            && new_notes.len() == spent.len()
                            && new_notes.len() == spend.output.len()
                    }
                    // Input 0 is one note of the pool and comes back full,
                    // with any new notes, all full, at the front.
                    SuccessionReason::TopUp => {
                        from_pool.len() == 1
                            && spent.first() == from_pool.first().copied()
                            && new_notes.iter().enumerate().all(|(index, note)| {
                                note.outpoint.vout as usize == index
                                    && note.value_sats == predecessor_notes.full_note_sats
                            })
                    }
                };
            if !allowed {
                return Err(SequencerStoreError::InvalidSuccession);
            }
            // Orders still open in this pool and the pools before it are
            // backed by the collateral that is moving.
            let mut inherited = 0_u64;
            let mut ancestor = Some(predecessor_pool_id);
            let mut steps = 0;
            while let Some(pool) = ancestor {
                for order in pool_order_summaries(&connection, pool, &self.sequencer_key)? {
                    if matches!(
                        order.phase,
                        OrderPhase::Open | OrderPhase::Paid | OrderPhase::Appealed
                    ) {
                        inherited = inherited
                            .checked_add(order.sats)
                            .ok_or(SequencerStoreError::IntegerRange)?;
                    }
                }
                let earlier: Option<Vec<u8>> = connection
                    .query_row(
                        "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                        params![pool.as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                ancestor = earlier
                    .map(|bytes| fixed::<32>(&bytes, "pool id"))
                    .transpose()?;
                steps += 1;
                if steps > 10_000 {
                    return Err(SequencerStoreError::Corrupt("pool succession chain"));
                }
            }
            let mut statement = connection.prepare(
                "SELECT record FROM sequencer_committee_seats WHERE pool_id=?1 ORDER BY committee_key",
            )?;
            let seats = statement
                .query_map(params![predecessor_pool_id.as_slice()], |row| {
                    row.get::<_, Vec<u8>>(0)
                })?
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .map(|bytes| SignedCommitteeSeatV1::decode(bytes).map_err(Into::into))
                .collect::<Result<Vec<_>, SequencerStoreError>>()?;
            (predecessor, inherited, seats, new_notes)
        };

        // The successor's notes: those the transaction left, and the new one.
        let mut successor_notes: Vec<Note> = predecessor_notes
            .notes
            .iter()
            .filter(|note| {
                !spend
                    .input
                    .iter()
                    .any(|input| input.previous_output == note.outpoint)
            })
            .copied()
            .collect();
        successor_notes.extend(new_notes.iter().copied());
        successor_notes.sort();
        let mut wanted: Vec<OutPoint> = successor_notes.iter().map(|note| note.outpoint).collect();
        wanted.sort();
        let mut asked: Vec<OutPoint> = request
            .outpoints
            .iter()
            .map(|outpoint| OutPoint {
                txid: Txid::from_byte_array(outpoint.txid),
                vout: outpoint.vout,
            })
            .collect();
        asked.sort();
        let commitment = PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)
            .map_err(|_| SequencerStoreError::InvalidSuccession)?;
        if asked != wanted
            || request.state != crate::bitcoin::CollateralState::C
            || request.chain_genesis_hash != predecessor.chain_genesis_hash
            || request.provider_key != predecessor.provider_key
            || request.collateral_policy_hash != predecessor.collateral_policy_hash
            || request.pool_id
                != PoolRegistrationV1::derive_pool_id(
                    &request.chain_genesis_hash,
                    &request.provider_key,
                    &request.collateral_policy_hash,
                    &commitment,
                )
        {
            return Err(SequencerStoreError::InvalidSuccession);
        }
        // Both nodes must show every note: confirmed, unspent, at the
        // pool's script, each with its value.
        let verified = verifier
            .verify_note_successor_collateral(request, predecessor_pool_id)
            .map_err(SequencerStoreError::BitcoinVerification)?;
        let expected_total: u64 = successor_notes.iter().map(|note| note.value_sats).sum();
        let values_match = verified.note_values.len() == request.outpoints.len()
            && request
                .outpoints
                .iter()
                .zip(&verified.note_values)
                .all(|(outpoint, value)| {
                    successor_notes.iter().any(|note| {
                        note.outpoint.txid.to_byte_array() == outpoint.txid
                            && note.outpoint.vout == outpoint.vout
                            && note.value_sats == *value
                    })
                });
        if verified.collateral_sats != expected_total || !values_match {
            return Err(SequencerStoreError::InvalidSuccession);
        }
        let net_base = verified
            .collateral_sats
            .checked_sub(fee_reserve_sats)
            .filter(|net| *net > 0)
            .ok_or(SequencerStoreError::InvalidSuccession)?;
        let signed = SignedPoolRegistrationV1::sign(
            PoolRegistrationV1 {
                chain_genesis_hash: request.chain_genesis_hash,
                pool_id: request.pool_id,
                provider_key: request.provider_key,
                collateral_policy_hash: request.collateral_policy_hash,
                outpoint_set_commitment: verified.outpoint_set_commitment,
                collateral_verification_ref: verified.verification_reference,
                collateral_sats: verified.collateral_sats,
                fee_reserve_sats,
                aggregate_cap_sats: (net_base / 2).saturating_sub(inherited_exposure),
                sequencer_key: self.sequencer_key,
                registry_sequence: predecessor
                    .registry_sequence
                    .checked_add(1)
                    .ok_or(SequencerStoreError::IntegerRange)?,
                previous_registration_hash: predecessor.record_hash()?,
            },
            signing_key,
        )?;
        self.store_committee_seats(request.pool_id, &seats)?;
        self.register_pool(signed.clone())?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        record_pool_notes(
            &connection,
            request.pool_id,
            &PoolNotes {
                notes: successor_notes,
                ..predecessor_notes
            },
        )?;
        // Notes the pool kept keep their age; new ones start theirs.
        super::renewal::record_note_heights(
            &connection,
            &request.outpoints,
            &verified.note_heights,
            verified.lowest_confirmation_height,
        )?;
        // An exit asked for goes on against the successor.
        connection.execute(
            "UPDATE sequencer_pool_exits SET pool_id=?2 WHERE pool_id=?1",
            params![predecessor_pool_id.as_slice(), request.pool_id.as_slice()],
        )?;
        // A refund round still running goes on against the successor.
        connection.execute(
            "UPDATE sequencer_refund_rounds SET collateral_pool_id=?2 WHERE collateral_pool_id=?1",
            params![predecessor_pool_id.as_slice(), request.pool_id.as_slice()],
        )?;
        connection.execute(
            "INSERT INTO sequencer_pool_successions(predecessor_pool_id, successor_pool_id, spending_txid, successor_vout, reason, rolled_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                predecessor_pool_id.as_slice(),
                request.pool_id.as_slice(),
                txid.to_byte_array().as_slice(),
                i64::from(new_notes.last().map_or(0, |note| note.outpoint.vout)),
                match reason {
                    SuccessionReason::RefundPaid => 1,
                    SuccessionReason::TopUp => 2,
                    SuccessionReason::Renewal => 3,
                },
                to_i64(now)?
            ],
        )?;
        Ok(signed)
    }
}

/// The three refunds for an order paying `script_pubkey`, built from its
/// notes and its pool's script.
fn levels_for(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    script_pubkey: &[u8],
) -> Result<Vec<PresignedLevel>, SequencerStoreError> {
    let notes = order_notes(connection, pool_id, order_id)?;
    if notes.is_empty() {
        return Err(SequencerStoreError::OrderHasNoNotes);
    }
    let pool = notes_pool_for(connection, pool_id)?;
    let amount: i64 = connection
        .query_row(
            "SELECT sats_amount FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(SequencerStoreError::OrderNotAccepted)?;
    presigned_levels(
        &notes,
        &ScriptBuf::from_bytes(script_pubkey.to_vec()),
        positive(amount)?,
        &ScriptBuf::from_bytes(pool.script_pubkey.clone()),
        pool.full_note_sats,
        &pool.leaf,
        pool.key_holders,
        pool.threshold,
    )
    .map_err(|error| match error {
        NoteRefundError::ScriptTooLong | NoteRefundError::EmptyScript => {
            SequencerStoreError::InvalidRefundDestination
        }
        _ => SequencerStoreError::Corrupt("order notes do not cover its refund"),
    })
}

/// True when a refund backed by this pool's collateral is out for signing
/// or with the Bitcoin nodes and not yet paid.
pub(super) fn unpaid_refund_on(
    connection: &Connection,
    collateral_pool: PoolId,
) -> Result<bool, SequencerStoreError> {
    let mut statement =
        connection.prepare("SELECT pool_id FROM sequencer_refund_signing WHERE paid_at IS NULL")?;
    let pools = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for pool in pools {
        if collateral_head(connection, fixed::<32>(&pool, "pool id")?)? == collateral_pool {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The stage's key holders and threshold for a committee of this size.
pub(super) fn stage_signers(key_holders: usize) -> Option<(usize, usize)> {
    let rules = CommitteeStage::for_key_holders(key_holders)?.rules();
    Some((rules.key_holders, rules.threshold))
}

/// The notes a pool opens with: exactly [`NOTES_PER_POOL`] outputs of one
/// twentieth of its collateral each.
pub(super) fn check_opening_notes(
    outpoints: &[absl_protocol::pool_registration::PoolOutPointV1],
    values: &[u64],
    collateral_sats: u64,
) -> Result<(Vec<Note>, u64), SequencerStoreError> {
    let full = absl_engine::committee::note_sats(collateral_sats)
        .ok_or(SequencerStoreError::CollateralNotInNotes)?;
    if outpoints.len() != NOTES_PER_POOL
        || values.len() != outpoints.len()
        || values.iter().any(|value| *value != full)
    {
        return Err(SequencerStoreError::CollateralNotInNotes);
    }
    Ok((
        outpoints
            .iter()
            .zip(values)
            .map(|(outpoint, value)| Note {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array(outpoint.txid),
                    vout: outpoint.vout,
                },
                value_sats: *value,
            })
            .collect(),
        full,
    ))
}

/// The notes of a pool taken over from a frozen sequencer: up to twenty,
/// none dust, the largest counted as a full note.
pub(super) fn check_taken_over_notes(
    outpoints: &[absl_protocol::pool_registration::PoolOutPointV1],
    values: &[u64],
) -> Result<(Vec<Note>, u64), SequencerStoreError> {
    let full = values.iter().copied().max().unwrap_or(0);
    if outpoints.is_empty()
        || outpoints.len() > NOTES_PER_POOL
        || values.len() != outpoints.len()
        || values
            .iter()
            .any(|value| *value < crate::note_refund::NOTE_DUST_SATS)
    {
        return Err(SequencerStoreError::CollateralNotInNotes);
    }
    Ok((
        outpoints
            .iter()
            .zip(values)
            .map(|(outpoint, value)| Note {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array(outpoint.txid),
                    vout: outpoint.vout,
                },
                value_sats: *value,
            })
            .collect(),
        full,
    ))
}
