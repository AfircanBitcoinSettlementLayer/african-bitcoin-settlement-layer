//! Signed ledger heads and the key holders' countersignatures on them.
//!
//! A head states where one pool's record stands. The sequencer signs a new
//! one whenever the record has moved. The pool's key holders fetch it, check
//! it against the head they hold, countersign it and send the
//! countersignature back, so that others can see who vouches for which
//! position. Nothing here blocks an order: a head is evidence, kept by
//! parties other than the sequencer, of what the record was.

use absl_protocol::ledger_head::{
    JudgeListV1, LedgerHeadV1, SignedLedgerHeadV1, judge_lists_commitment,
};

use super::*;

/// A signed head with the countersignatures received for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessedHead {
    pub head: SignedLedgerHeadV1,
    /// (key holder's operator key, signature), in key order.
    pub countersignatures: Vec<([u8; 32], [u8; 64])>,
}

impl SqliteSequencerStore {
    /// Every pool that has a record, whether or not it takes orders now. A
    /// halted, paused or retired pool still gets heads: its record still
    /// moves while open orders are settled, and it matters most then.
    pub fn pools_with_a_record(&self) -> Result<Vec<PoolId>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement =
            connection.prepare("SELECT pool_id FROM sequencer_pools ORDER BY pool_id")?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|pool| fixed::<32>(pool, "pool id"))
            .collect()
    }

    /// Sign a new head for the pool if its record has moved since the last
    /// one, unless this service's key is frozen. `chain_height` is the Bitcoin height the service's nodes agree
    /// on now. Returns the new head, or `None` when nothing changed.
    pub fn advance_ledger_head(
        &self,
        pool_id: PoolId,
        chain_height: u32,
        now: u64,
        signing_key: &SecretKey,
    ) -> Result<Option<SignedLedgerHeadV1>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A frozen key signs no more heads: its record ends where the proof
        // was shown, so the key holders' handover can name its last head.
        // Everything after is still in the public events.
        if super::faults::frozen_key(&transaction, &self.sequencer_key)?.is_some() {
            return Ok(None);
        }
        let (registration, next_block, block_hash): (Vec<u8>, i64, Vec<u8>) = transaction
            .query_row(
                "SELECT registration, next_block_sequence, head_hash FROM sequencer_pools WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(SequencerStoreError::UnknownPool)?;
        let registration = SignedPoolRegistrationV1::decode(&registration)?.record;
        let last_event: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT event_sequence, event_hash FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence DESC LIMIT 1",
                params![pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (event_count, event_hash) = match last_event {
            Some((sequence, hash)) => (positive(sequence)?, fixed::<32>(&hash, "event hash")?),
            None => (0, [0; 32]),
        };
        let lists = judge_lists(&transaction, pool_id)?;
        let record = LedgerHeadV1 {
            chain_genesis_hash: registration.chain_genesis_hash,
            pool_id,
            sequencer_key: self.sequencer_key,
            block_sequence: positive(next_block)?.saturating_sub(1),
            block_hash: fixed::<32>(&block_hash, "head hash")?,
            event_count,
            event_hash,
            judge_list_count: u64::try_from(lists.len())
                .map_err(|_| SequencerStoreError::IntegerRange)?,
            judge_lists_commitment: judge_lists_commitment(&lists),
            chain_height,
            issued_at: now,
        };
        let latest: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT number, encoded FROM sequencer_ledger_heads WHERE pool_id=?1 ORDER BY number DESC LIMIT 1",
                params![pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let number = match &latest {
            Some((number, encoded)) => {
                if SignedLedgerHeadV1::decode(encoded)?
                    .record
                    .same_position(&record)
                {
                    return Ok(None);
                }
                number
                    .checked_add(1)
                    .ok_or(SequencerStoreError::IntegerRange)?
            }
            None => 1,
        };
        let head = SignedLedgerHeadV1::sign(record, signing_key)?;
        transaction.execute(
            "INSERT INTO sequencer_ledger_heads(pool_id, number, head_hash, encoded) VALUES(?1, ?2, ?3, ?4)",
            params![
                pool_id.as_slice(),
                number,
                head.head_hash()?.as_slice(),
                head.encode()?.as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok(Some(head))
    }

    /// The pool's latest signed head, and the latest head that at least one
    /// key holder has countersigned. They are the same head once a key
    /// holder has caught up. `None` before the first head is signed.
    pub fn ledger_head(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<(WitnessedHead, Option<WitnessedHead>)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let Some(latest) = connection
            .query_row(
                "SELECT encoded FROM sequencer_ledger_heads WHERE pool_id=?1 ORDER BY number DESC LIMIT 1",
                params![pool_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let witnessed: Option<Vec<u8>> = connection
            .query_row(
                "SELECT h.encoded FROM sequencer_ledger_heads h WHERE h.pool_id=?1 AND EXISTS(SELECT 1 FROM sequencer_head_countersignatures c WHERE c.pool_id=h.pool_id AND c.head_hash=h.head_hash) ORDER BY h.number DESC LIMIT 1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let with_signatures = |encoded: &[u8]| -> Result<WitnessedHead, SequencerStoreError> {
            let head = SignedLedgerHeadV1::decode(encoded)?;
            let mut statement = connection.prepare(
                "SELECT witness_key, signature FROM sequencer_head_countersignatures WHERE pool_id=?1 AND head_hash=?2 ORDER BY witness_key",
            )?;
            let rows = statement
                .query_map(
                    params![pool_id.as_slice(), head.head_hash()?.as_slice()],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            let countersignatures = rows
                .iter()
                .map(|(key, signature)| {
                    Ok((
                        fixed::<32>(key, "witness key")?,
                        fixed::<64>(signature, "countersignature")?,
                    ))
                })
                .collect::<Result<Vec<_>, SequencerStoreError>>()?;
            Ok(WitnessedHead {
                head,
                countersignatures,
            })
        };
        Ok(Some((
            with_signatures(&latest)?,
            witnessed.as_deref().map(with_signatures).transpose()?,
        )))
    }

    /// Record a key holder's countersignature on one of the pool's signed
    /// heads. The key must hold a seat on this pool and the signature must
    /// be its own over that exact head. Returns the head with every
    /// countersignature now held for it.
    pub fn submit_head_countersignature(
        &self,
        pool_id: PoolId,
        head_hash: [u8; 32],
        witness_key: [u8; 32],
        signature: [u8; 64],
        now: u64,
    ) -> Result<WitnessedHead, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let encoded: Vec<u8> = connection
            .query_row(
                "SELECT encoded FROM sequencer_ledger_heads WHERE pool_id=?1 AND head_hash=?2",
                params![pool_id.as_slice(), head_hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(SequencerStoreError::UnknownLedgerHead)?;
        let head = SignedLedgerHeadV1::decode(&encoded)?;
        let holds_a_seat: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_committee_seats WHERE pool_id=?1 AND operator_key=?2)",
            params![pool_id.as_slice(), witness_key.as_slice()],
            |row| row.get(0),
        )?;
        if !holds_a_seat
            || head
                .verify_countersignature(&witness_key, &signature)
                .is_err()
        {
            return Err(SequencerStoreError::InvalidHeadCountersignature);
        }
        connection.execute(
            "INSERT OR IGNORE INTO sequencer_head_countersignatures(pool_id, head_hash, witness_key, signature, received_at) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                pool_id.as_slice(),
                head_hash.as_slice(),
                witness_key.as_slice(),
                signature.as_slice(),
                to_i64(now)?
            ],
        )?;
        let mut statement = connection.prepare(
            "SELECT witness_key, signature FROM sequencer_head_countersignatures WHERE pool_id=?1 AND head_hash=?2 ORDER BY witness_key",
        )?;
        let rows = statement
            .query_map(params![pool_id.as_slice(), head_hash.as_slice()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let countersignatures = rows
            .iter()
            .map(|(key, signature)| {
                Ok((
                    fixed::<32>(key, "witness key")?,
                    fixed::<64>(signature, "countersignature")?,
                ))
            })
            .collect::<Result<Vec<_>, SequencerStoreError>>()?;
        Ok(WitnessedHead {
            head,
            countersignatures,
        })
    }
}

/// Every judge list published for the pool's orders.
fn judge_lists(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Vec<JudgeListV1>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT order_id, round, payer_key FROM sequencer_judge_candidates WHERE pool_id=?1 ORDER BY order_id, round, payer_key",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut lists: Vec<JudgeListV1> = Vec::new();
    for (order, round, key) in rows {
        let order_id = fixed::<32>(&order, "order id")?;
        let round = u8::try_from(round).map_err(|_| SequencerStoreError::IntegerRange)?;
        let key = fixed::<32>(&key, "payer key")?;
        match lists.last_mut() {
            Some(list) if list.order_id == order_id && list.round == round => {
                list.candidates.push(key);
            }
            _ => lists.push(JudgeListV1 {
                order_id,
                round,
                candidates: vec![key],
            }),
        }
    }
    Ok(lists)
}
