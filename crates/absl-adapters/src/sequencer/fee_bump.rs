//! Replacing a renewal or a provider's release that no block takes, with the
//! same transaction at a higher fee. The fee comes out of the pool's notes,
//! as before; the provider and the key holders sign the new one. The one it
//! replaces is kept: if a block takes it after all, that one stands.
//!
//! A refund is replaced the same way, but with the next refund the provider
//! signed in advance (see `notes.rs`). A top-up is paid for by the provider,
//! from its own coins; it speeds a stuck one up by spending the top-up's
//! change at a high fee (child pays for parent).

use miniscript::bitcoin::{Transaction, consensus::deserialize};

use super::*;

/// What a replaced transaction was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacedSpend {
    Renewal = 1,
    ExitRelease = 2,
}

pub(super) fn record_replaced(
    transaction: &rusqlite::Transaction<'_>,
    kind: ReplacedSpend,
    pool_id: PoolId,
    txid: [u8; 32],
    signed: &[u8],
    now: u64,
) -> Result<(), SequencerStoreError> {
    transaction.execute(
        "INSERT OR IGNORE INTO sequencer_spend_replaced(kind, pool_id, txid, signed_transaction, replaced_at) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            kind as i64,
            pool_id.as_slice(),
            txid.as_slice(),
            signed,
            to_i64(now)?
        ],
    )?;
    Ok(())
}

pub(super) fn was_replaced(
    connection: &Connection,
    kind: ReplacedSpend,
    pool_id: PoolId,
    txid: [u8; 32],
) -> Result<bool, SequencerStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_spend_replaced WHERE kind=?1 AND pool_id=?2 AND txid=?3)",
        params![kind as i64, pool_id.as_slice(), txid.as_slice()],
        |row| row.get(0),
    )?)
}

/// The feerate, in sat/vB, a replacement must at least pay: twice what the
/// stuck transaction pays, and never less than `observed`.
pub fn replacement_feerate(stuck_fee_sats: u64, stuck_transaction: &[u8], observed: u64) -> u64 {
    let vsize = deserialize::<Transaction>(stuck_transaction)
        .map(|transaction| transaction.vsize() as u64)
        .unwrap_or(1)
        .max(1);
    stuck_fee_sats
        .div_ceil(vsize)
        .saturating_mul(2)
        .max(observed)
        .max(2)
}

impl SqliteSequencerStore {
    /// The txids of the transactions of this kind replaced for the pool.
    pub fn replaced_spends(
        &self,
        kind: ReplacedSpend,
        pool_id: PoolId,
    ) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT txid FROM sequencer_spend_replaced WHERE kind=?1 AND pool_id=?2 ORDER BY replaced_at",
        )?;
        let rows = statement
            .query_map(params![kind as i64, pool_id.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter().map(|txid| fixed::<32>(txid, "txid")).collect()
    }

    /// Replace the pool's renewal, which is with the nodes but in no block,
    /// with the same renewal at `feerate`. The provider and the key holders
    /// sign it again. `None` when there is nothing to replace, or `feerate`
    /// would not pay more.
    pub fn bump_note_renewal(
        &self,
        pool_id: PoolId,
        feerate: u64,
        now: u64,
    ) -> Result<Option<renewal::NoteRenewal>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(stuck) = renewal::renewal_of(&transaction, pool_id)? else {
            return Ok(None);
        };
        let (Some(signed), Some(_)) = (stuck.signed_transaction.as_deref(), stuck.broadcast_at)
        else {
            return Ok(None);
        };
        if pool_succession(&transaction, stuck.pool_id)?.is_some() {
            return Ok(None);
        }
        record_replaced(
            &transaction,
            ReplacedSpend::Renewal,
            stuck.pool_id,
            stuck.txid,
            signed,
            now,
        )?;
        transaction.execute(
            "DELETE FROM sequencer_note_renewals WHERE pool_id=?1",
            params![stuck.pool_id.as_slice()],
        )?;
        let bumped = renewal::open_note_renewal_in(
            &transaction,
            &self.sequencer_key,
            stuck.pool_id,
            feerate,
            now,
        )?;
        if bumped.miner_fee_sats <= stuck.miner_fee_sats || bumped.txid == stuck.txid {
            // Dropped: the renewal stays as it was.
            return Ok(None);
        }
        transaction.commit()?;
        Ok(Some(bumped))
    }

    /// Replace the leaving provider's release, which is with the nodes but
    /// in no block, with the same release at `feerate`, to the same address.
    pub fn bump_exit_release(
        &self,
        pool_id: PoolId,
        feerate: u64,
        now: u64,
    ) -> Result<Option<exit::ExitStatus>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = collateral_head(&transaction, pool_id)?;
        let Some(status) = exit::exit_of(&transaction, head)? else {
            return Ok(None);
        };
        let Some(stuck) = status.release else {
            return Ok(None);
        };
        let (Some(signed), Some(_), None) = (
            stuck.signed_transaction.as_deref(),
            stuck.broadcast_at,
            stuck.released_at,
        ) else {
            return Ok(None);
        };
        // A move is paid for by the provider's own coins: it speeds a stuck
        // one up from its change, as for a top-up.
        if super::pool_move::move_of(&transaction, head)?.is_some() {
            return Ok(None);
        }
        let unsigned: Transaction = deserialize(&stuck.raw_transaction)
            .map_err(|_| SequencerStoreError::Corrupt("exit release"))?;
        let payout = unsigned
            .output
            .first()
            .ok_or(SequencerStoreError::Corrupt("exit release"))?
            .script_pubkey
            .to_bytes();
        record_replaced(
            &transaction,
            ReplacedSpend::ExitRelease,
            head,
            stuck.txid,
            signed,
            now,
        )?;
        transaction.execute(
            "UPDATE sequencer_pool_exits SET raw_transaction=NULL, sighashes=NULL, released_sats=NULL, miner_fee_sats=NULL, signatures_needed=NULL, opened_at=NULL, broadcast_at=NULL WHERE pool_id=?1",
            params![head.as_slice()],
        )?;
        let bumped =
            exit::open_exit_release_in(&transaction, &self.sequencer_key, head, &payout, feerate, now)?;
        let Some(release) = bumped.release.as_ref() else {
            return Ok(None);
        };
        if release.miner_fee_sats <= stuck.miner_fee_sats || release.txid == stuck.txid {
            return Ok(None);
        }
        transaction.commit()?;
        Ok(Some(bumped))
    }
}

impl SqliteSequencerStore {
    /// Every signed collateral transaction handed to the nodes at or after
    /// `since`: refunds, renewals, providers' releases and top-ups. After a
    /// reorg they are sent again, so that the next blocks take them.
    pub fn recent_signed_spends(&self, since: u64) -> Result<Vec<Vec<u8>>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let since = to_i64(since)?;
        let mut spends = Vec::new();
        let mut statement = connection.prepare(
            "SELECT pool_id, order_id FROM sequencer_refund_signing WHERE complete=1 AND broadcast_at >= ?1",
        )?;
        let refunds = statement
            .query_map(params![since], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for (pool, order) in refunds {
            let signing = refund_signing(
                &connection,
                fixed::<32>(&pool, "pool id")?,
                fixed::<32>(&order, "order id")?,
            )?;
            if let Some(signed) = signing.and_then(|signing| signing.signed_transaction) {
                spends.push(signed);
            }
        }
        for (table, kind) in [("sequencer_note_renewals", 1), ("sequencer_pool_exits", 2)] {
            let mut statement = connection.prepare(&format!(
                "SELECT pool_id FROM {table} WHERE broadcast_at >= ?1"
            ))?;
            let pools = statement
                .query_map(params![since], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            for pool in pools {
                let pool = fixed::<32>(&pool, "pool id")?;
                let signed = if kind == 1 {
                    renewal::renewal_of(&connection, pool)?.and_then(|r| r.signed_transaction)
                } else {
                    exit::exit_of(&connection, pool)?
                        .and_then(|status| status.release)
                        .and_then(|release| release.signed_transaction)
                };
                spends.extend(signed);
            }
        }
        let mut statement = connection.prepare(
            "SELECT signed_transaction FROM sequencer_top_ups WHERE signed_transaction IS NOT NULL AND broadcast_at >= ?1",
        )?;
        spends.extend(
            statement
                .query_map(params![since], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?,
        );
        Ok(spends)
    }
}
