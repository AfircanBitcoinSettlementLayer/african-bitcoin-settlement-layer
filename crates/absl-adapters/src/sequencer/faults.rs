//! A sequencer caught cheating, and handing its pools to a new key.
//!
//! Anyone who holds two heads one sequencer key signed that cannot both be
//! true can show them here. From then on that key is frozen: it takes no new
//! orders and opens no new pools. What is already promised keeps working,
//! because none of it depends on the sequencer being honest: refunds the
//! provider signed in advance still go out for the key holders to sign,
//! appeals are still judged and every decision still follows from signed
//! votes, renewals and exits still need only the provider and key holders.
//!
//! Once a pool has nothing open, its key holders approve a new sequencer key
//! (`ABSL-HANDOVER/1`). The frozen service records the handover and stops
//! acting for the pool; the new service registers the pool with the same
//! approvals and carries on. The collateral does not move.

use absl_protocol::sequencer_handover::{
    ApprovedHandover, SIGNED_SEQUENCER_HANDOVER_V1_LEN, SequencerFaultV1,
    SignedSequencerHandoverV1, approve_handover,
};

use super::*;

/// A sequencer key that has been proven to cheat.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenKey {
    pub sequencer_key: [u8; 32],
    /// Why the two heads cannot both be true, e.g. `TwoBlocksAtOneSequence`.
    pub conflict: String,
    pub fault: Vec<u8>,
    pub filed_at: u64,
}

/// A pool's move from one sequencer key to another.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoverRecord {
    pub approved: ApprovedHandover,
    pub approvals: Vec<SignedSequencerHandoverV1>,
    pub recorded_at: u64,
}

pub(super) fn frozen_key(
    connection: &Connection,
    sequencer_key: &[u8; 32],
) -> Result<Option<FrozenKey>, SequencerStoreError> {
    let row: Option<(String, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT conflict, fault, filed_at FROM sequencer_faults WHERE sequencer_key=?1",
            params![sequencer_key.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(conflict, fault, filed_at)| {
        Ok(FrozenKey {
            sequencer_key: *sequencer_key,
            conflict,
            fault,
            filed_at: u64::try_from(filed_at).map_err(|_| SequencerStoreError::IntegerRange)?,
        })
    })
    .transpose()
}

pub(super) fn refuse_if_frozen(
    connection: &Connection,
    sequencer_key: &[u8; 32],
) -> Result<(), SequencerStoreError> {
    if frozen_key(connection, sequencer_key)?.is_some() {
        return Err(SequencerStoreError::SequencerKeyFrozen);
    }
    Ok(())
}

/// Refused once the pool chain `pool_id` belongs to has moved to another key.
pub(super) fn refuse_if_handed_over(
    connection: &Connection,
    pool_id: PoolId,
    sequencer_key: &[u8; 32],
) -> Result<(), SequencerStoreError> {
    let head = collateral_head(connection, pool_id)?;
    let moved: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_handovers WHERE pool_id=?1 AND old_sequencer_key=?2)",
        params![head.as_slice(), sequencer_key.as_slice()],
        |row| row.get(0),
    )?;
    let taken: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_takeovers WHERE pool_id=?1 AND old_sequencer_key=?2)",
        params![head.as_slice(), sequencer_key.as_slice()],
        |row| row.get(0),
    )?;
    if moved || taken {
        return Err(SequencerStoreError::PoolHandedOver);
    }
    Ok(())
}

fn save_fault(
    connection: &Connection,
    fault: &SequencerFaultV1,
    now: u64,
) -> Result<(), SequencerStoreError> {
    let conflict = fault
        .conflict()
        .map_err(|_| SequencerStoreError::InvalidHandover)?;
    connection.execute(
        "INSERT OR IGNORE INTO sequencer_faults(sequencer_key, conflict, fault, filed_at) VALUES(?1, ?2, ?3, ?4)",
        params![
            fault.sequencer_key().as_slice(),
            format!("{conflict:?}"),
            fault.encode()?.as_slice(),
            to_i64(now)?
        ],
    )?;
    Ok(())
}

pub(super) fn committee_keys_and_threshold(
    seats: &[SignedCommitteeSeatV1],
) -> Result<(Vec<[u8; 32]>, usize), SequencerStoreError> {
    let keys: Vec<[u8; 32]> = seats.iter().map(|seat| seat.record.committee_key).collect();
    let stage =
        CommitteeStage::for_key_holders(keys.len()).ok_or(SequencerStoreError::InvalidHandover)?;
    Ok((keys, stage.rules().threshold))
}

fn read_handover(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<HandoverRecord>, SequencerStoreError> {
    #[allow(clippy::type_complexity)]
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT old_sequencer_key, new_sequencer_key, fault_hash, last_head_hash, approvals, recorded_at FROM sequencer_handovers WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        )
        .optional()?;
    let Some((old, new, fault_hash, last_head, approvals, recorded_at)) = row else {
        return Ok(None);
    };
    let approvals: Vec<SignedSequencerHandoverV1> = approvals
        .chunks(SIGNED_SEQUENCER_HANDOVER_V1_LEN)
        .map(SignedSequencerHandoverV1::decode)
        .collect::<Result<_, _>>()?;
    let mut approved_by: Vec<[u8; 32]> = approvals
        .iter()
        .map(|approval| approval.record.committee_key)
        .collect();
    approved_by.sort_unstable();
    Ok(Some(HandoverRecord {
        approved: ApprovedHandover {
            pool_id,
            old_sequencer_key: fixed::<32>(&old, "old sequencer key")?,
            new_sequencer_key: fixed::<32>(&new, "new sequencer key")?,
            fault_hash: fixed::<32>(&fault_hash, "fault hash")?,
            last_head_hash: fixed::<32>(&last_head, "last head")?,
            approved_by,
        },
        approvals,
        recorded_at: u64::try_from(recorded_at).map_err(|_| SequencerStoreError::IntegerRange)?,
    }))
}

fn save_handover(
    connection: &Connection,
    approved: &ApprovedHandover,
    approvals: &[SignedSequencerHandoverV1],
    now: u64,
) -> Result<(), SequencerStoreError> {
    let mut encoded = Vec::new();
    for approval in approvals {
        encoded.extend_from_slice(&approval.encode()?);
    }
    connection.execute(
        "INSERT OR IGNORE INTO sequencer_handovers(pool_id, old_sequencer_key, new_sequencer_key, fault_hash, last_head_hash, approvals, recorded_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            approved.pool_id.as_slice(),
            approved.old_sequencer_key.as_slice(),
            approved.new_sequencer_key.as_slice(),
            approved.fault_hash.as_slice(),
            approved.last_head_hash.as_slice(),
            encoded.as_slice(),
            to_i64(now)?
        ],
    )?;
    Ok(())
}

impl SqliteSequencerStore {
    /// Record a proof that a sequencer key signed two records. A proof
    /// against this service's own key freezes it; a proof against another
    /// key is kept so this service knows that key is not to be trusted. The
    /// first proof for a key stands; showing another changes nothing.
    pub fn report_fault(
        &self,
        fault: &SequencerFaultV1,
        now: u64,
    ) -> Result<FrozenKey, SequencerStoreError> {
        fault
            .conflict()
            .map_err(|_| SequencerStoreError::Protocol(ProtocolError::InvalidSequencerFault))?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        save_fault(&connection, fault, now)?;
        frozen_key(&connection, &fault.sequencer_key())?
            .ok_or(SequencerStoreError::Corrupt("fault"))
    }

    /// The proof against `sequencer_key`, if one was shown here.
    pub fn frozen_key(
        &self,
        sequencer_key: [u8; 32],
    ) -> Result<Option<FrozenKey>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        frozen_key(&connection, &sequencer_key)
    }

    /// The frozen service hands a pool to the key its key holders approved.
    /// Needs a proof against this service's key, nothing open in the pool,
    /// and approvals from as many of the pool's key holders as its
    /// collateral needs, naming the pool's latest head. From then on this
    /// service does nothing more for the pool. Asking again with the same
    /// approvals returns the same record.
    pub fn hand_over_pool(
        &self,
        fault: &SequencerFaultV1,
        approvals: &[SignedSequencerHandoverV1],
        now: u64,
    ) -> Result<HandoverRecord, SequencerStoreError> {
        if fault.sequencer_key() != self.sequencer_key {
            return Err(SequencerStoreError::InvalidHandover);
        }
        let pool_id = approvals
            .first()
            .ok_or(SequencerStoreError::InvalidHandover)?
            .record
            .pool_id;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        save_fault(&transaction, fault, now)?;
        if collateral_head(&transaction, pool_id)? != pool_id {
            return Err(SequencerStoreError::InvalidHandover);
        }
        if let Some(done) = read_handover(&transaction, pool_id)? {
            transaction.commit()?;
            return Ok(done);
        }
        if exit::anything_open(&transaction, pool_id, &self.sequencer_key)? {
            return Err(SequencerStoreError::HandoverBlockedByOpenItems);
        }
        let seats = seats_of(&transaction, pool_id)?;
        let (keys, threshold) = committee_keys_and_threshold(&seats)?;
        let approved = approve_handover(fault, approvals, &keys, threshold)
            .map_err(|_| SequencerStoreError::InvalidHandover)?;
        let latest: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT head_hash FROM sequencer_ledger_heads WHERE pool_id=?1 ORDER BY number DESC LIMIT 1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let latest = match latest {
            Some(hash) => fixed::<32>(&hash, "head hash")?,
            None => [0; 32],
        };
        if approved.last_head_hash != latest {
            return Err(SequencerStoreError::InvalidHandover);
        }
        save_handover(&transaction, &approved, approvals, now)?;
        let record = read_handover(&transaction, pool_id)?
            .ok_or(SequencerStoreError::Corrupt("handover"))?;
        transaction.commit()?;
        Ok(record)
    }

    /// The new service checks the approvals for a pool it is about to
    /// register: they must name this service's key, a key proven to cheat,
    /// and come from as many of the pool's key holders (`seats`) as its
    /// collateral needs. Nothing is written.
    pub fn check_incoming_handover(
        &self,
        pool_id: PoolId,
        fault: &SequencerFaultV1,
        approvals: &[SignedSequencerHandoverV1],
        seats: &[SignedCommitteeSeatV1],
    ) -> Result<ApprovedHandover, SequencerStoreError> {
        let (keys, threshold) = committee_keys_and_threshold(seats)?;
        let approved = approve_handover(fault, approvals, &keys, threshold)
            .map_err(|_| SequencerStoreError::InvalidHandover)?;
        if approved.pool_id != pool_id
            || approved.new_sequencer_key != self.sequencer_key
            || approved.old_sequencer_key == self.sequencer_key
        {
            return Err(SequencerStoreError::InvalidHandover);
        }
        Ok(approved)
    }

    /// Keep the approvals of a pool this service took over, and the proof
    /// against the key it took the pool from.
    pub fn record_incoming_handover(
        &self,
        fault: &SequencerFaultV1,
        approved: &ApprovedHandover,
        approvals: &[SignedSequencerHandoverV1],
        now: u64,
    ) -> Result<HandoverRecord, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        save_fault(&transaction, fault, now)?;
        save_handover(&transaction, approved, approvals, now)?;
        let record = read_handover(&transaction, approved.pool_id)?
            .ok_or(SequencerStoreError::Corrupt("handover"))?;
        transaction.commit()?;
        Ok(record)
    }

    /// The handover of the pool chain `pool_id` belongs to, in either
    /// direction, if there is one.
    pub fn handover(&self, pool_id: PoolId) -> Result<Option<HandoverRecord>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        read_handover(&connection, head)
    }

    /// Pools this service handed to another key; it stops watching them.
    pub fn handed_over_pools(&self) -> Result<Vec<PoolId>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection
            .prepare("SELECT pool_id FROM sequencer_handovers WHERE old_sequencer_key=?1 UNION SELECT pool_id FROM sequencer_takeovers WHERE old_sequencer_key=?1")?;
        let rows = statement
            .query_map(params![self.sequencer_key.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|pool| fixed::<32>(pool, "pool id"))
            .collect()
    }
}

pub(super) fn seats_of(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Vec<SignedCommitteeSeatV1>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT record FROM sequencer_committee_seats WHERE pool_id=?1 ORDER BY committee_key",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|bytes| SignedCommitteeSeatV1::decode(bytes).map_err(Into::into))
        .collect()
}
