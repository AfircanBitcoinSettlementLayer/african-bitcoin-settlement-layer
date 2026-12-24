//! Standby sequencers, and a standby carrying a pool on when the active
//! sequencer goes silent.
//!
//! A pool names its standbys when it is registered. A standby copies the
//! active service's public record while it runs; when the active one is
//! silent for the pool's silence, the standby collects `ABSL-TAKEOVER/1`
//! confirmations from the pool's key holders. With as many as the pool's
//! collateral needs, it registers the pool's free notes under its own key.
//! Notes held by orders that were open at the active service stay out of
//! that pool; the standby finishes those orders in the old pool, which it
//! adopts (see `carry`).
//!
//! The active service, when it answers again, learns of the takeover from its
//! standbys, checks the same confirmations and does nothing more for the
//! pool.

use absl_protocol::sequencer_takeover::{
    ApprovedTakeover, SIGNED_SEQUENCER_TAKEOVER_V1_LEN, SignedSequencerTakeoverV1, approve_takeover,
};

use super::{
    faults::{committee_keys_and_threshold, seats_of},
    *,
};

/// A pool's move from a silent sequencer to one of its standbys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TakeoverRecord {
    pub approved: ApprovedTakeover,
    /// The pool the standby registered, on the standby's side.
    pub new_pool_id: Option<PoolId>,
    pub approvals: Vec<SignedSequencerTakeoverV1>,
    pub recorded_at: u64,
}

fn read_standbys(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Vec<([u8; 32], String)>, SequencerStoreError> {
    let mut pool = Some(pool_id);
    let mut steps = 0;
    while let Some(current) = pool {
        let mut statement = connection.prepare(
            "SELECT sequencer_key, service FROM sequencer_standbys WHERE pool_id=?1 ORDER BY position",
        )?;
        let rows = statement
            .query_map(params![current.as_slice()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if !rows.is_empty() {
            return rows
                .into_iter()
                .map(|(key, service)| Ok((fixed::<32>(&key, "standby key")?, service)))
                .collect();
        }
        let earlier: Option<Vec<u8>> = connection
            .query_row(
                "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                params![current.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        pool = earlier
            .map(|bytes| fixed::<32>(&bytes, "pool id"))
            .transpose()?;
        steps += 1;
        if steps > 10_000 {
            return Err(SequencerStoreError::Corrupt("pool succession chain"));
        }
    }
    Ok(Vec::new())
}

fn read_takeover(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<TakeoverRecord>, SequencerStoreError> {
    #[allow(clippy::type_complexity)]
    let row: Option<(Vec<u8>, Option<Vec<u8>>, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT pool_id, new_pool_id, approvals, recorded_at FROM sequencer_takeovers WHERE pool_id=?1 OR new_pool_id=?1",
            params![pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((pool, new_pool, approvals, recorded_at)) = row else {
        return Ok(None);
    };
    let approvals: Vec<SignedSequencerTakeoverV1> = approvals
        .chunks(SIGNED_SEQUENCER_TAKEOVER_V1_LEN)
        .map(SignedSequencerTakeoverV1::decode)
        .collect::<Result<_, _>>()?;
    let first = &approvals
        .first()
        .ok_or(SequencerStoreError::Corrupt("takeover"))?
        .record;
    let mut approved_by: Vec<[u8; 32]> = approvals
        .iter()
        .map(|approval| approval.record.committee_key)
        .collect();
    approved_by.sort_unstable();
    Ok(Some(TakeoverRecord {
        approved: ApprovedTakeover {
            pool_id: fixed::<32>(&pool, "pool id")?,
            old_sequencer_key: first.old_sequencer_key,
            new_sequencer_key: first.new_sequencer_key,
            last_head_hash: first.last_head_hash,
            approved_by,
        },
        new_pool_id: new_pool
            .map(|bytes| fixed::<32>(&bytes, "pool id"))
            .transpose()?,
        approvals,
        recorded_at: u64::try_from(recorded_at).map_err(|_| SequencerStoreError::IntegerRange)?,
    }))
}

fn save_takeover(
    connection: &Connection,
    approved: &ApprovedTakeover,
    new_pool_id: Option<PoolId>,
    approvals: &[SignedSequencerTakeoverV1],
    now: u64,
) -> Result<(), SequencerStoreError> {
    let mut encoded = Vec::new();
    for approval in approvals {
        encoded.extend_from_slice(&approval.encode()?);
    }
    connection.execute(
        "INSERT OR IGNORE INTO sequencer_takeovers(pool_id, new_pool_id, old_sequencer_key, new_sequencer_key, last_head_hash, approvals, recorded_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            approved.pool_id.as_slice(),
            new_pool_id.as_ref().map(<[u8; 32]>::as_slice),
            approved.old_sequencer_key.as_slice(),
            approved.new_sequencer_key.as_slice(),
            approved.last_head_hash.as_slice(),
            encoded.as_slice(),
            to_i64(now)?
        ],
    )?;
    Ok(())
}

impl SqliteSequencerStore {
    /// Name the pool's standby sequencers, in the order they may take over.
    /// Successor pools keep their first pool's standbys.
    pub fn record_standbys(
        &self,
        pool_id: PoolId,
        standbys: &[([u8; 32], String)],
    ) -> Result<(), SequencerStoreError> {
        if standbys.iter().any(|(key, service)| {
            *key == self.sequencer_key
                || service.is_empty()
                || XOnlyPublicKey::from_slice(key).is_err()
        }) {
            return Err(SequencerStoreError::InvalidTakeover);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM sequencer_standbys WHERE pool_id=?1",
            params![pool_id.as_slice()],
        )?;
        for (position, (key, service)) in standbys.iter().enumerate() {
            transaction.execute(
                "INSERT INTO sequencer_standbys(pool_id, position, sequencer_key, service) VALUES(?1, ?2, ?3, ?4)",
                params![pool_id.as_slice(), to_i64(position as u64)?, key.as_slice(), service],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// The pool's standbys: key and service address, in order.
    pub fn standbys(
        &self,
        pool_id: PoolId,
    ) -> Result<Vec<([u8; 32], String)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        read_standbys(&connection, pool_id)
    }

    /// The standby keeps a key holder's confirmation that it may take the
    /// pool `pool_id` over. Only confirmations for this service's key are
    /// kept, one per committee key; a key holder cannot change its mind.
    /// Returns every confirmation kept for the pool.
    pub fn add_takeover_confirmation(
        &self,
        confirmation: &SignedSequencerTakeoverV1,
    ) -> Result<Vec<SignedSequencerTakeoverV1>, SequencerStoreError> {
        confirmation
            .verify()
            .map_err(|_| SequencerStoreError::InvalidTakeover)?;
        let record = &confirmation.record;
        if record.new_sequencer_key != self.sequencer_key {
            return Err(SequencerStoreError::InvalidTakeover);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "INSERT OR IGNORE INTO sequencer_takeover_approvals(pool_id, committee_key, record) VALUES(?1, ?2, ?3)",
            params![
                record.pool_id.as_slice(),
                record.committee_key.as_slice(),
                confirmation.encode()?.as_slice()
            ],
        )?;
        let mut statement = connection
            .prepare("SELECT record FROM sequencer_takeover_approvals WHERE pool_id=?1 ORDER BY committee_key")?;
        let rows = statement
            .query_map(params![record.pool_id.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|bytes| SignedSequencerTakeoverV1::decode(bytes).map_err(Into::into))
            .collect()
    }

    /// The standby carries the pool on. `old_pool_id` is the pool the key
    /// holders confirmed; `request` is its free notes at the same script,
    /// registered under this service's key. `standby_keys` are the pool's
    /// standbys as its entry names them.
    #[allow(clippy::too_many_arguments)]
    pub fn take_over_silent_pool(
        &self,
        old_pool_id: PoolId,
        request: &crate::bitcoin::PoolCollateralRequest,
        fee_reserve_sats: u64,
        aggregate_cap_sats: u64,
        seats: &[SignedCommitteeSeatV1],
        standby_keys: &[[u8; 32]],
        min_silence_seconds: u64,
        confirmations: &[SignedSequencerTakeoverV1],
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<(SignedPoolRegistrationV1, TakeoverRecord), SequencerStoreError> {
        let (keys, threshold) = committee_keys_and_threshold(seats)?;
        let approved = approve_takeover(
            confirmations,
            &keys,
            threshold,
            standby_keys,
            min_silence_seconds,
        )
        .map_err(|_| SequencerStoreError::InvalidTakeover)?;
        if approved.pool_id != old_pool_id
            || approved.new_sequencer_key != self.sequencer_key
            || approved.old_sequencer_key == self.sequencer_key
            || request.chain_genesis_hash != confirmations[0].record.chain_genesis_hash
        {
            return Err(SequencerStoreError::InvalidTakeover);
        }
        let registration = self.verify_and_register_pool_as(
            request,
            fee_reserve_sats,
            aggregate_cap_sats,
            1,
            [0; 32],
            seats,
            now,
            verifier,
            signing_key,
            true,
        )?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        save_takeover(
            &connection,
            &approved,
            Some(request.pool_id),
            confirmations,
            now,
        )?;
        let record = read_takeover(&connection, old_pool_id)?
            .ok_or(SequencerStoreError::Corrupt("takeover"))?;
        Ok((registration, record))
    }

    /// The silent service, answering again, learns that a standby took the
    /// pool over. The confirmations must be against this service's key, for
    /// the pool's latest pool, from enough of its key holders, for one of its
    /// standbys. From then on this service does nothing more for the pool.
    pub fn record_takeover_out(
        &self,
        confirmations: &[SignedSequencerTakeoverV1],
        min_silence_seconds: u64,
        now: u64,
    ) -> Result<TakeoverRecord, SequencerStoreError> {
        let pool_id = confirmations
            .first()
            .ok_or(SequencerStoreError::InvalidTakeover)?
            .record
            .pool_id;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(done) = read_takeover(&transaction, pool_id)? {
            return Ok(done);
        }
        if collateral_head(&transaction, pool_id)? != pool_id {
            return Err(SequencerStoreError::InvalidTakeover);
        }
        let seats = seats_of(&transaction, pool_id)?;
        let (keys, threshold) = committee_keys_and_threshold(&seats)?;
        let standby_keys: Vec<[u8; 32]> = read_standbys(&transaction, pool_id)?
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        let approved = approve_takeover(
            confirmations,
            &keys,
            threshold,
            &standby_keys,
            min_silence_seconds,
        )
        .map_err(|_| SequencerStoreError::InvalidTakeover)?;
        if approved.old_sequencer_key != self.sequencer_key {
            return Err(SequencerStoreError::InvalidTakeover);
        }
        save_takeover(&transaction, &approved, None, confirmations, now)?;
        let record = read_takeover(&transaction, pool_id)?
            .ok_or(SequencerStoreError::Corrupt("takeover"))?;
        transaction.commit()?;
        Ok(record)
    }

    /// The key holders' confirmations this standby holds for `pool_id`.
    pub fn takeover_confirmations(
        &self,
        pool_id: PoolId,
    ) -> Result<Vec<SignedSequencerTakeoverV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection
            .prepare("SELECT record FROM sequencer_takeover_approvals WHERE pool_id=?1 ORDER BY committee_key")?;
        let rows = statement
            .query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|bytes| SignedSequencerTakeoverV1::decode(bytes).map_err(Into::into))
            .collect()
    }

    /// The takeover of `pool_id`, as the old or the new pool, if there is one.
    pub fn takeover(&self, pool_id: PoolId) -> Result<Option<TakeoverRecord>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        // A standby is asked by the old pool's id, which it never registered.
        if let Some(record) = read_takeover(&connection, pool_id)? {
            return Ok(Some(record));
        }
        let head = collateral_head(&connection, pool_id)?;
        read_takeover(&connection, head)
    }
}
