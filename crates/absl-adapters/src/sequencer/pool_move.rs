//! Moving a pool's collateral to other key holders, or to a bigger stage.
//!
//! A move is a way of leaving. The provider asks to leave as for an exit;
//! payers have the same window to appeal, and nothing may be open when it
//! ends. Then, instead of paying itself, the provider moves every note, with
//! coins of its own added, to twenty full notes under the new key holders'
//! script, in one transaction. The pool's current key holders and the
//! provider sign the notes; the provider signs its own coins. Once it is six
//! blocks deep the old pool is closed for good, and the new notes are
//! registered as a new pool, with the new key holders' seats, like any other.
//! The new pool is linked to the one it came from.
//!
//! The coins never leave a lock held by key holders, and the provider's own
//! coins pay the fee and any top-up, so the new pool starts at its stage's
//! full size.

use miniscript::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::{deserialize, encode::serialize},
    hashes::Hash,
    transaction::Version,
};

use super::*;
use crate::bitcoin_tx::StageUpError;
use crate::note_refund::Note;
use absl_protocol::pool_registration::PoolOutPointV1;

/// Where a move takes the collateral.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoveTarget {
    /// The new key holders' collateral script (a Taproot output).
    pub script_pubkey: Vec<u8>,
    /// How many key holders the new committee has: 3, 5 or 9.
    pub key_holders: usize,
    /// Each of the twenty new notes.
    pub note_sats: u64,
}

/// A move out for signing, or done.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolMove {
    pub pool_id: PoolId,
    pub txid: [u8; 32],
    pub target: MoveTarget,
    /// The pool's notes are inputs `0..note_inputs`; the provider's coins
    /// follow.
    pub note_inputs: usize,
    pub provider_inputs: usize,
    /// Indexes of the provider's inputs whose witness is held.
    pub witnesses_held: Vec<u32>,
    /// What every input spends, in input order, as (sats, script).
    pub prevouts: Vec<(u64, Vec<u8>)>,
    /// The pool registered from the new notes, once there is one.
    pub new_pool_id: Option<PoolId>,
}

pub(super) fn move_of(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<PoolMove>, SequencerStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64, i64, i64, i64, Option<Vec<u8>>)> = connection
        .query_row(
            "SELECT txid, target_script, key_holders, note_sats, note_inputs, provider_inputs, new_pool_id FROM sequencer_pool_moves WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((txid, script, key_holders, note_sats, note_inputs, provider_inputs, new_pool)) = row
    else {
        return Ok(None);
    };
    let txid = fixed::<32>(&txid, "move txid")?;
    let mut statement = connection.prepare(
        "SELECT value_sats, script_pubkey FROM sequencer_move_prevouts WHERE txid=?1 ORDER BY input_index",
    )?;
    let prevouts = statement
        .query_map(params![txid.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(value, script)| Ok((positive(value)?, script)))
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    let mut statement = connection.prepare(
        "SELECT input_index FROM sequencer_move_witnesses WHERE txid=?1 ORDER BY input_index",
    )?;
    let witnesses_held = statement
        .query_map(params![txid.as_slice()], |row| row.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|index| u32::try_from(index).map_err(|_| SequencerStoreError::IntegerRange))
        .collect::<Result<Vec<_>, _>>()?;
    let count = |value: i64| usize::try_from(value).map_err(|_| SequencerStoreError::IntegerRange);
    Ok(Some(PoolMove {
        pool_id,
        txid,
        target: MoveTarget {
            script_pubkey: script,
            key_holders: count(key_holders)?,
            note_sats: positive(note_sats)?,
        },
        note_inputs: count(note_inputs)?,
        provider_inputs: count(provider_inputs)?,
        witnesses_held,
        prevouts,
        new_pool_id: new_pool.map(|id| fixed::<32>(&id, "pool id")).transpose()?,
    }))
}

/// The provider's witnesses on a move, by input index, when every one is
/// held.
pub(super) fn move_witnesses(
    connection: &Connection,
    found: &PoolMove,
) -> Result<Option<Vec<(usize, Witness)>>, SequencerStoreError> {
    if found.witnesses_held.len() != found.provider_inputs {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "SELECT input_index, witness FROM sequencer_move_witnesses WHERE txid=?1 ORDER BY input_index",
    )?;
    let rows = statement
        .query_map(params![found.txid.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(index, witness)| {
            Ok((
                usize::try_from(index).map_err(|_| SequencerStoreError::IntegerRange)?,
                deserialize::<Witness>(&witness)
                    .map_err(|_| SequencerStoreError::Corrupt("move witness"))?,
            ))
        })
        .collect::<Result<Vec<_>, SequencerStoreError>>()
        .map(Some)
}

impl SqliteSequencerStore {
    /// Put the move of a leaving provider's pool out for signing: every note
    /// and the provider's `funding` in, twenty full notes at the target and
    /// the provider's change out. As for a release, the exit window must be
    /// over and nothing open. The fee comes from the provider's coins.
    #[allow(clippy::too_many_arguments)]
    pub fn open_pool_move(
        &self,
        pool_id: PoolId,
        target: &MoveTarget,
        funding: &[top_up::TopUpFunding],
        change_script_pubkey: Option<Vec<u8>>,
        miner_fee_sats: u64,
        minimum_output_sats: u64,
        now: u64,
    ) -> Result<exit::ExitStatus, SequencerStoreError> {
        use absl_engine::committee::{CommitteeStage, NOTES_PER_POOL, check_stage_collateral};
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::faults::refuse_if_handed_over(&transaction, pool_id, &self.sequencer_key)?;
        let status =
            exit::exit_of(&transaction, pool_id)?.ok_or(SequencerStoreError::ExitNotRequested)?;
        if status.release.is_some() {
            transaction.commit()?;
            return Ok(status);
        }
        if now < status.release_after {
            return Err(SequencerStoreError::ExitWindowOpen);
        }
        let head = status.pool_id;
        if exit::anything_open(&transaction, head, &self.sequencer_key)? {
            return Err(SequencerStoreError::ExitBlockedByOpenItems);
        }
        let pool = notes::pool_notes(&transaction, head)?
            .ok_or(SequencerStoreError::PoolNotHeldAsNotes)?;
        let from = CommitteeStage::for_key_holders(pool.key_holders).ok_or(SequencerStoreError::InvalidExitRelease)?;
        let to = CommitteeStage::for_key_holders(target.key_holders).ok_or(SequencerStoreError::InvalidExitRelease)?;
        let target_script = ScriptBuf::from_bytes(target.script_pubkey.clone());
        let new_collateral = target
            .note_sats
            .checked_mul(NOTES_PER_POOL as u64)
            .ok_or(SequencerStoreError::IntegerRange)?;
        // A pool moves to new key holders at its stage, or to a bigger
        // stage; never down, never to the script it has.
        if to < from
            || !target_script.is_p2tr()
            || target.script_pubkey == pool.script_pubkey
            || check_stage_collateral(to, new_collateral).is_err()
            || funding.is_empty()
            || miner_fee_sats == 0
            || funding.iter().any(|input| {
                input.value_sats == 0
                    || !ScriptBuf::from_bytes(input.script_pubkey.clone()).is_witness_program()
            })
        {
            return Err(SequencerStoreError::InvalidExitRelease);
        }
        let outpoint = |point: &PoolOutPointV1| OutPoint {
            txid: Txid::from_byte_array(point.txid),
            vout: point.vout,
        };
        let mut notes: Vec<Note> = pool.notes.clone();
        notes.sort();
        let mut coins: Vec<&top_up::TopUpFunding> = funding.iter().collect();
        coins.sort_by_key(|input| (input.outpoint.txid, input.outpoint.vout));
        if coins
            .windows(2)
            .any(|pair| pair[0].outpoint == pair[1].outpoint)
            || coins.iter().any(|coin| {
                notes
                    .iter()
                    .any(|note| note.outpoint == outpoint(&coin.outpoint))
            })
        {
            return Err(SequencerStoreError::InvalidExitRelease);
        }
        let total = notes
            .iter()
            .map(|note| note.value_sats)
            .chain(coins.iter().map(|coin| coin.value_sats))
            .try_fold(0_u64, u64::checked_add)
            .ok_or(SequencerStoreError::IntegerRange)?;
        let change = total
            .checked_sub(new_collateral)
            .and_then(|rest| rest.checked_sub(miner_fee_sats))
            .ok_or(SequencerStoreError::TopUpTransaction(
                StageUpError::InsufficientFunds,
            ))?;
        let change_script = change_script_pubkey.map(ScriptBuf::from_bytes);
        if change > 0
            && (change < minimum_output_sats.max(1)
                || change_script.as_ref().is_none_or(|script| script.is_empty()))
        {
            return Err(SequencerStoreError::InvalidExitRelease);
        }
        let mut output: Vec<TxOut> = (0..NOTES_PER_POOL)
            .map(|_| TxOut {
                value: Amount::from_sat(target.note_sats),
                script_pubkey: target_script.clone(),
            })
            .collect();
        if change > 0 {
            output.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: change_script.unwrap_or_default(),
            });
        }
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: notes
                .iter()
                .map(|note| note.outpoint)
                .chain(coins.iter().map(|coin| outpoint(&coin.outpoint)))
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        let collateral_script = ScriptBuf::from_bytes(pool.script_pubkey.clone());
        let prevouts: Vec<TxOut> = notes
            .iter()
            .map(|note| TxOut {
                value: Amount::from_sat(note.value_sats),
                script_pubkey: collateral_script.clone(),
            })
            .chain(coins.iter().map(|coin| TxOut {
                value: Amount::from_sat(coin.value_sats),
                script_pubkey: ScriptBuf::from_bytes(coin.script_pubkey.clone()),
            }))
            .collect();
        let sighashes = (0..notes.len())
            .map(|index| {
                crate::bitcoin_tx::script_spend_sighash_at(&unsigned, &prevouts, &pool.leaf, index)
                    .ok_or(SequencerStoreError::CollateralRequestMismatch)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let txid = unsigned.compute_txid().to_byte_array();
        transaction.execute(
            "UPDATE sequencer_pool_exits SET raw_transaction=?2, sighashes=?3, released_sats=?4, miner_fee_sats=?5, signatures_needed=?6, opened_at=?7 WHERE pool_id=?1",
            params![
                head.as_slice(),
                serialize(&unsigned).as_slice(),
                sighashes.concat().as_slice(),
                to_i64(new_collateral)?,
                to_i64(miner_fee_sats)?,
                pool.threshold as i64,
                to_i64(now)?
            ],
        )?;
        transaction.execute(
            "INSERT OR REPLACE INTO sequencer_pool_moves(pool_id, txid, target_script, key_holders, note_sats, note_inputs, provider_inputs, opened_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                head.as_slice(),
                txid.as_slice(),
                target.script_pubkey.as_slice(),
                target.key_holders as i64,
                to_i64(target.note_sats)?,
                notes.len() as i64,
                coins.len() as i64,
                to_i64(now)?
            ],
        )?;
        for (index, prevout) in prevouts.iter().enumerate() {
            transaction.execute(
                "INSERT OR REPLACE INTO sequencer_move_prevouts(txid, input_index, value_sats, script_pubkey) VALUES(?1, ?2, ?3, ?4)",
                params![
                    txid.as_slice(),
                    index as i64,
                    to_i64(prevout.value.to_sat())?,
                    prevout.script_pubkey.as_bytes()
                ],
            )?;
        }
        let status =
            exit::exit_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("exit"))?;
        transaction.commit()?;
        Ok(status)
    }

    /// The move of the pool chain `pool_id` belongs to, if one was opened.
    pub fn pool_move(&self, pool_id: PoolId) -> Result<Option<PoolMove>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        move_of(&connection, head)
    }

    /// The provider's witness for one of its own coins in the move.
    pub fn submit_move_witness(
        &self,
        pool_id: PoolId,
        input_index: u32,
        witness: &[Vec<u8>],
    ) -> Result<exit::ExitStatus, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = collateral_head(&transaction, pool_id)?;
        let found = move_of(&transaction, head)?.ok_or(SequencerStoreError::ExitNotRequested)?;
        let status =
            exit::exit_of(&transaction, head)?.ok_or(SequencerStoreError::ExitNotRequested)?;
        let index = usize::try_from(input_index).unwrap_or(usize::MAX);
        if status
            .release
            .as_ref()
            .is_none_or(|release| release.broadcast_at.is_some() || release.txid != found.txid)
            || index < found.note_inputs
            || index >= found.note_inputs + found.provider_inputs
            || witness.is_empty()
            || witness.len() > 16
            || witness.iter().any(|item| item.len() > 520)
        {
            return Err(SequencerStoreError::InvalidTopUpWitness);
        }
        transaction.execute(
            "INSERT INTO sequencer_move_witnesses(txid, input_index, witness) VALUES(?1, ?2, ?3) ON CONFLICT(txid, input_index) DO UPDATE SET witness=excluded.witness",
            params![
                found.txid.as_slice(),
                i64::from(input_index),
                serialize(&Witness::from_slice(witness)).as_slice()
            ],
        )?;
        let status =
            exit::exit_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("exit"))?;
        transaction.commit()?;
        Ok(status)
    }

    /// The nodes refused the move: drop the provider's witnesses so it can
    /// send correct ones. The key holders' signatures were checked when they
    /// came and are kept.
    pub fn reopen_refused_move(&self, pool_id: PoolId) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        if let Some(found) = move_of(&connection, head)? {
            connection.execute(
                "DELETE FROM sequencer_move_witnesses WHERE txid=?1",
                params![found.txid.as_slice()],
            )?;
        }
        Ok(())
    }

    /// Link a pool just registered to the pool it was moved from: its
    /// collateral is the outputs of a move that is six blocks deep, and it
    /// has the same provider. Returns the old pool when there is one.
    pub fn link_moved_pool(
        &self,
        new_pool_id: PoolId,
        collateral_txid: [u8; 32],
    ) -> Result<Option<PoolId>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let old: Option<Vec<u8>> = connection
            .query_row(
                "SELECT m.pool_id FROM sequencer_pool_moves m JOIN sequencer_pool_exits e ON e.pool_id = m.pool_id WHERE m.txid=?1 AND e.released_at IS NOT NULL AND m.new_pool_id IS NULL",
                params![collateral_txid.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(old) = old else {
            return Ok(None);
        };
        let old = fixed::<32>(&old, "pool id")?;
        if pool_provider_key(&connection, old)? != pool_provider_key(&connection, new_pool_id)? {
            return Ok(None);
        }
        connection.execute(
            "UPDATE sequencer_pool_moves SET new_pool_id=?2 WHERE pool_id=?1",
            params![old.as_slice(), new_pool_id.as_slice()],
        )?;
        Ok(Some(old))
    }

    /// The pool a moved pool's notes went to, and the pool a new pool came
    /// from, as (moved_to, moved_from).
    pub fn move_links(
        &self,
        pool_id: PoolId,
    ) -> Result<(Option<PoolId>, Option<PoolId>), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        let to = move_of(&connection, head)?.and_then(|found| found.new_pool_id);
        let from: Option<Vec<u8>> = connection
            .query_row(
                "SELECT pool_id FROM sequencer_pool_moves WHERE new_pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok((to, from.map(|id| fixed::<32>(&id, "pool id")).transpose()?))
    }
}
