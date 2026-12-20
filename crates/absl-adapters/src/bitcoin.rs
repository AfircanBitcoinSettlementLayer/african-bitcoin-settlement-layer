//! Bitcoin chain, UTXO, confirmation, transaction, and broadcast adapter contract.

use std::sync::Mutex;

use absl_protocol::pool_registration::{PoolOutPointV1, PoolRegistrationV1};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::bitcoin_script::Block7KeyProfileV1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// The state of a pool's collateral. There is one: the open pool C. The old
/// exit states E and F were removed on 20 December 2026.
pub enum CollateralState {
    C,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolCollateralRequest {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub provider_key: [u8; 32],
    pub collateral_policy_hash: [u8; 32],
    /// Key profile and public NUMS tweak used to rebuild the pool's Signet
    /// descriptor rather than trusting a caller-supplied script.
    pub key_profile: Block7KeyProfileV1,
    pub nums_tweak: [u8; 32],
    pub state: CollateralState,
    pub outpoints: Vec<PoolOutPointV1>,
    pub minimum_confirmations: u32,
}

/// Durable global uniqueness registry for collateral outpoints.
///
/// Use one database for every pool on a chain. Registration is atomic: either
/// every requested outpoint is assigned to this pool, or none are. Entries
/// should be released only after a chain verifier confirms they are no longer
/// collateral for that pool (for example, after a confirmed spend and policy
/// state transition).
pub struct SqliteOutpointRegistry {
    connection: Mutex<Connection>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutpointRegistryError {
    Database,
    InvalidRequest,
    AlreadyAssignedToAnotherPool,
    LockPoisoned,
    PoolHalted,
    InvalidHaltRecord,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolHaltRecord {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub reason_code: String,
    pub halted_at_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollateralSpendObservationRecord {
    pub spent_outpoint: PoolOutPointV1,
    pub spending_txid: [u8; 32],
    pub raw_transaction: Vec<u8>,
    pub block_hash: Option<[u8; 32]>,
    pub block_height: Option<u32>,
    pub confirmations: u32,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
}

impl SqliteOutpointRegistry {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, OutpointRegistryError> {
        let connection = Connection::open(path).map_err(|_| OutpointRegistryError::Database)?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, OutpointRegistryError> {
        let connection =
            Connection::open_in_memory().map_err(|_| OutpointRegistryError::Database)?;
        Self::initialize(connection)
    }

    fn initialize(connection: Connection) -> Result<Self, OutpointRegistryError> {
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE IF NOT EXISTS collateral_outpoints (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     txid BLOB NOT NULL CHECK(length(txid) = 32),
                     vout INTEGER NOT NULL CHECK(vout >= 0 AND vout <= 4294967295),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     PRIMARY KEY (genesis_hash, txid, vout)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS collateral_pool_halts (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64),
                     halted_at_unix INTEGER NOT NULL CHECK(halted_at_unix >= 0),
                     PRIMARY KEY (genesis_hash, pool_id)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS collateral_pool_pauses (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64),
                     paused_at_unix INTEGER NOT NULL CHECK(paused_at_unix >= 0),
                     PRIMARY KEY (genesis_hash, pool_id)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS collateral_pool_verifications (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     outpoint_set_commitment BLOB NOT NULL CHECK(length(outpoint_set_commitment) = 32),
                     collateral_sats INTEGER NOT NULL CHECK(collateral_sats > 0),
                     verification_reference BLOB NOT NULL CHECK(length(verification_reference) = 32),
                     tip_height INTEGER NOT NULL CHECK(tip_height >= 0),
                     tip_hash BLOB NOT NULL CHECK(length(tip_hash) = 32),
                     PRIMARY KEY (genesis_hash, pool_id)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS collateral_pool_committees (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     key_holders INTEGER NOT NULL CHECK(key_holders IN (3, 5, 9)),
                     PRIMARY KEY (genesis_hash, pool_id)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS collateral_spend_observations (
                     genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
                     pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
                     spent_txid BLOB NOT NULL CHECK(length(spent_txid) = 32),
                     spent_vout INTEGER NOT NULL CHECK(spent_vout >= 0 AND spent_vout <= 4294967295),
                     spending_txid BLOB NOT NULL CHECK(length(spending_txid) = 32),
                     raw_transaction BLOB NOT NULL,
                     block_hash BLOB CHECK(block_hash IS NULL OR length(block_hash) = 32),
                     block_height INTEGER CHECK(block_height IS NULL OR block_height >= 0),
                     confirmations INTEGER NOT NULL CHECK(confirmations >= 0),
                     first_seen_unix INTEGER NOT NULL CHECK(first_seen_unix >= 0),
                     last_seen_unix INTEGER NOT NULL CHECK(last_seen_unix >= first_seen_unix),
                     PRIMARY KEY (genesis_hash, pool_id, spent_txid, spent_vout, spending_txid)
                 ) WITHOUT ROWID;",
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Atomically assign all `outpoints` to `pool_id`. Re-registering an
    /// outpoint already assigned to the same pool is idempotent. An output
    /// owned by another pool rejects the whole batch without partial writes.
    pub fn reserve_for_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        outpoints: &[PoolOutPointV1],
    ) -> Result<(), OutpointRegistryError> {
        validate_registry_request(genesis_hash, pool_id, outpoints)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| OutpointRegistryError::Database)?;
        let halted: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM collateral_pool_halts
                 WHERE genesis_hash = ?1 AND pool_id = ?2)",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        if halted {
            return Err(OutpointRegistryError::PoolHalted);
        }
        for outpoint in outpoints {
            let result = transaction.execute(
                "INSERT INTO collateral_outpoints (genesis_hash, txid, vout, pool_id)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (genesis_hash, txid, vout) DO UPDATE SET pool_id = excluded.pool_id
                 WHERE pool_id = excluded.pool_id",
                params![
                    genesis_hash.as_slice(),
                    outpoint.txid.as_slice(),
                    i64::from(outpoint.vout),
                    pool_id.as_slice(),
                ],
            );
            match result {
                Ok(1) => {}
                Ok(_) => return Err(OutpointRegistryError::AlreadyAssignedToAnotherPool),
                Err(error) if is_constraint_violation(&error) => {
                    return Err(OutpointRegistryError::AlreadyAssignedToAnotherPool);
                }
                Err(_) => return Err(OutpointRegistryError::Database),
            }
        }
        transaction
            .commit()
            .map_err(|_| OutpointRegistryError::Database)
    }

    /// Record a clean recheck of a pool that is already verified. Only the
    /// tip the check was made at is updated. The verification reference is
    /// left as it was, because the pool's signed registration commits to it:
    /// replacing it would make every registered pool look unverified after
    /// the next block. Returns false if the pool has no verification record
    /// yet, in which case the caller records a first verification instead.
    pub fn note_revalidation(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        verified: &VerifiedPoolCollateral,
    ) -> Result<bool, OutpointRegistryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let halted: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM collateral_pool_halts WHERE genesis_hash = ?1 AND pool_id = ?2)",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        if halted {
            return Err(OutpointRegistryError::PoolHalted);
        }
        let stored: Option<(Vec<u8>, i64)> = connection
            .query_row(
                "SELECT outpoint_set_commitment, collateral_sats FROM collateral_pool_verifications
                 WHERE genesis_hash = ?1 AND pool_id = ?2",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| OutpointRegistryError::Database)?;
        let Some((commitment, collateral_sats)) = stored else {
            return Ok(false);
        };
        // The same outputs cannot hold a different amount. If they seem to,
        // the request does not describe the registered pool.
        if commitment.as_slice() != verified.outpoint_set_commitment
            || u64::try_from(collateral_sats).ok() != Some(verified.collateral_sats)
        {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        connection
            .execute(
                "UPDATE collateral_pool_verifications SET tip_height = ?3, tip_hash = ?4
                 WHERE genesis_hash = ?1 AND pool_id = ?2",
                params![
                    genesis_hash.as_slice(),
                    pool_id.as_slice(),
                    i64::from(verified.tip_height),
                    verified.tip_hash.as_slice()
                ],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(true)
    }

    /// Atomically reserve the verified outpoints and persist the exact
    /// verification result consumed by the sequencer admission gate. Call
    /// only after an independent chain/script verifier has checked the set.
    pub fn reserve_verified_for_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        outpoints: &[PoolOutPointV1],
        verified: &VerifiedPoolCollateral,
    ) -> Result<(), OutpointRegistryError> {
        validate_registry_request(genesis_hash, pool_id, outpoints)?;
        if verified.outpoint_set_commitment
            != PoolRegistrationV1::outpoint_set_commitment(outpoints)
                .map_err(|_| OutpointRegistryError::InvalidRequest)?
            || verified.collateral_sats == 0
            || verified.verification_reference == [0; 32]
        {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| OutpointRegistryError::Database)?;
        let halted: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM collateral_pool_halts WHERE genesis_hash = ?1 AND pool_id = ?2)",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        if halted {
            return Err(OutpointRegistryError::PoolHalted);
        }
        for outpoint in outpoints {
            let result = transaction.execute(
                "INSERT INTO collateral_outpoints (genesis_hash, txid, vout, pool_id)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (genesis_hash, txid, vout) DO UPDATE SET pool_id = excluded.pool_id
                 WHERE pool_id = excluded.pool_id",
                params![
                    genesis_hash.as_slice(),
                    outpoint.txid.as_slice(),
                    i64::from(outpoint.vout),
                    pool_id.as_slice()
                ],
            );
            match result {
                Ok(1) => {}
                Ok(_) => return Err(OutpointRegistryError::AlreadyAssignedToAnotherPool),
                Err(error) if is_constraint_violation(&error) => {
                    return Err(OutpointRegistryError::AlreadyAssignedToAnotherPool);
                }
                Err(_) => return Err(OutpointRegistryError::Database),
            }
        }
        transaction.execute(
            "INSERT INTO collateral_pool_verifications
             (genesis_hash, pool_id, outpoint_set_commitment, collateral_sats, verification_reference, tip_height, tip_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (genesis_hash, pool_id) DO UPDATE SET
                 outpoint_set_commitment = excluded.outpoint_set_commitment,
                 collateral_sats = excluded.collateral_sats,
                 verification_reference = excluded.verification_reference,
                 tip_height = excluded.tip_height,
                 tip_hash = excluded.tip_hash",
            params![
                genesis_hash.as_slice(), pool_id.as_slice(),
                verified.outpoint_set_commitment.as_slice(),
                i64::try_from(verified.collateral_sats).map_err(|_| OutpointRegistryError::InvalidRequest)?,
                verified.verification_reference.as_slice(),
                i64::from(verified.tip_height), verified.tip_hash.as_slice()
            ],
        ).map_err(|_| OutpointRegistryError::Database)?;
        transaction
            .commit()
            .map_err(|_| OutpointRegistryError::Database)
    }

    /// Hand the named outputs of `from_pool` to `to_pool`, which holds the
    /// same collateral after part of it moved. Outputs owned by another pool
    /// are left alone. Returns how many moved.
    pub fn transfer_outpoints(
        &self,
        genesis_hash: [u8; 32],
        from_pool: [u8; 32],
        to_pool: [u8; 32],
        outpoints: &[PoolOutPointV1],
    ) -> Result<usize, OutpointRegistryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let mut moved = 0;
        for outpoint in outpoints {
            moved += connection
                .execute(
                    "UPDATE collateral_outpoints SET pool_id = ?4
                     WHERE genesis_hash = ?1 AND txid = ?2 AND vout = ?3 AND pool_id = ?5",
                    params![
                        genesis_hash.as_slice(),
                        outpoint.txid.as_slice(),
                        i64::from(outpoint.vout),
                        to_pool.as_slice(),
                        from_pool.as_slice()
                    ],
                )
                .map_err(|_| OutpointRegistryError::Database)?;
        }
        Ok(moved)
    }

    /// Release only named outputs owned by the specified pool. If any output
    /// is actually removed, invalidate its verification and permanently halt
    /// the pool until an explicit recovery/reauthorization flow exists.
    pub fn release_from_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        outpoints: &[PoolOutPointV1],
    ) -> Result<(), OutpointRegistryError> {
        validate_registry_request(genesis_hash, pool_id, outpoints)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| OutpointRegistryError::Database)?;
        let mut released_any = false;
        for outpoint in outpoints {
            let released = transaction
                .execute(
                    "DELETE FROM collateral_outpoints
                     WHERE genesis_hash = ?1 AND txid = ?2 AND vout = ?3 AND pool_id = ?4",
                    params![
                        genesis_hash.as_slice(),
                        outpoint.txid.as_slice(),
                        i64::from(outpoint.vout),
                        pool_id.as_slice(),
                    ],
                )
                .map_err(|_| OutpointRegistryError::Database)?;
            released_any |= released > 0;
        }
        if released_any {
            let halted_at_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?
                .as_secs();
            transaction
                .execute(
                    "DELETE FROM collateral_pool_verifications WHERE genesis_hash = ?1 AND pool_id = ?2",
                    params![genesis_hash.as_slice(), pool_id.as_slice()],
                )
                .map_err(|_| OutpointRegistryError::Database)?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO collateral_pool_halts
                     (genesis_hash, pool_id, reason_code, halted_at_unix) VALUES (?1, ?2, 'collateral_set_changed', ?3)",
                    params![genesis_hash.as_slice(), pool_id.as_slice(), i64::try_from(halted_at_unix).map_err(|_| OutpointRegistryError::InvalidHaltRecord)?],
                )
                .map_err(|_| OutpointRegistryError::Database)?;
        }
        transaction
            .commit()
            .map_err(|_| OutpointRegistryError::Database)
    }

    /// Persist a fail-closed halt for a pool. The first reason is retained;
    /// verification success does not automatically reactivate a halted pool.
    pub fn halt_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        reason_code: &str,
    ) -> Result<(), OutpointRegistryError> {
        if genesis_hash == [0; 32]
            || pool_id == [0; 32]
            || reason_code.is_empty()
            || reason_code.len() > 64
        {
            return Err(OutpointRegistryError::InvalidHaltRecord);
        }
        let halted_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?
            .as_secs();
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO collateral_pool_halts
                 (genesis_hash, pool_id, reason_code, halted_at_unix)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    genesis_hash.as_slice(),
                    pool_id.as_slice(),
                    reason_code,
                    i64::try_from(halted_at_unix)
                        .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?,
                ],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(())
    }

    /// Pause a pool because a collateral check could not be completed. A
    /// pause is not a finding: new orders wait, and the next clean check
    /// lifts it with [`Self::clear_pool_pause`]. The first reason and time
    /// are kept until then.
    pub fn pause_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        reason_code: &str,
    ) -> Result<(), OutpointRegistryError> {
        if genesis_hash == [0; 32]
            || pool_id == [0; 32]
            || reason_code.is_empty()
            || reason_code.len() > 64
        {
            return Err(OutpointRegistryError::InvalidHaltRecord);
        }
        let paused_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?
            .as_secs();
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO collateral_pool_pauses
                 (genesis_hash, pool_id, reason_code, paused_at_unix)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    genesis_hash.as_slice(),
                    pool_id.as_slice(),
                    reason_code,
                    i64::try_from(paused_at_unix)
                        .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?,
                ],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(())
    }

    /// Lift a pool's pause after a clean collateral check. A halt is never
    /// lifted this way.
    pub fn clear_pool_pause(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
    ) -> Result<(), OutpointRegistryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .execute(
                "DELETE FROM collateral_pool_pauses WHERE genesis_hash = ?1 AND pool_id = ?2",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(())
    }

    /// Why and since when a pool is paused, if it is.
    pub fn pool_pause(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
    ) -> Result<Option<(String, u64)>, OutpointRegistryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .query_row(
                "SELECT reason_code, paused_at_unix FROM collateral_pool_pauses
                 WHERE genesis_hash = ?1 AND pool_id = ?2",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|_| OutpointRegistryError::Database)?
            .map(|(reason, at)| {
                Ok((
                    reason,
                    u64::try_from(at).map_err(|_| OutpointRegistryError::Database)?,
                ))
            })
            .transpose()
    }

    /// Store the raw transaction and confirmation facts observed for a spend.
    /// Repeated polling refreshes confirmation data without losing first-seen
    /// time. Successor authorization remains a separate protocol operation.
    pub fn record_spend_observation(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        spent_outpoint: PoolOutPointV1,
        spending_txid: [u8; 32],
        raw_transaction: &[u8],
        block_hash: Option<[u8; 32]>,
        block_height: Option<u32>,
        confirmations: u32,
    ) -> Result<(), OutpointRegistryError> {
        if genesis_hash == [0; 32]
            || pool_id == [0; 32]
            || spending_txid == [0; 32]
            || raw_transaction.is_empty()
            || (block_hash.is_some() != block_height.is_some())
            || (block_hash.is_none() && confirmations != 0)
            || (block_hash.is_some() && confirmations == 0)
        {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| OutpointRegistryError::InvalidHaltRecord)?
            .as_secs();
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .execute(
                "INSERT INTO collateral_spend_observations
                 (genesis_hash, pool_id, spent_txid, spent_vout, spending_txid,
                  raw_transaction, block_hash, block_height, confirmations, first_seen_unix, last_seen_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
                 ON CONFLICT (genesis_hash, pool_id, spent_txid, spent_vout, spending_txid)
                 DO UPDATE SET raw_transaction = excluded.raw_transaction,
                               block_hash = excluded.block_hash,
                               block_height = excluded.block_height,
                               confirmations = excluded.confirmations,
                               last_seen_unix = excluded.last_seen_unix",
                params![
                    genesis_hash.as_slice(), pool_id.as_slice(), spent_outpoint.txid.as_slice(),
                    i64::from(spent_outpoint.vout), spending_txid.as_slice(), raw_transaction,
                    block_hash.map(|hash| hash.to_vec()), block_height.map(i64::from),
                    i64::from(confirmations), i64::try_from(now).map_err(|_| OutpointRegistryError::InvalidHaltRecord)?
                ],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(())
    }

    pub fn pool_spend_observations(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
    ) -> Result<Vec<CollateralSpendObservationRecord>, OutpointRegistryError> {
        if genesis_hash == [0; 32] || pool_id == [0; 32] {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        let mut statement = connection
            .prepare(
                "SELECT spent_txid, spent_vout, spending_txid, raw_transaction,
                        block_hash, block_height, confirmations, first_seen_unix, last_seen_unix
                 FROM collateral_spend_observations
                 WHERE genesis_hash = ?1 AND pool_id = ?2
                 ORDER BY first_seen_unix, spent_txid, spent_vout, spending_txid",
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        let rows = statement
            .query_map(
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| {
                    let spent_txid: Vec<u8> = row.get(0)?;
                    let spent_vout: i64 = row.get(1)?;
                    let spending_txid: Vec<u8> = row.get(2)?;
                    let raw_transaction: Vec<u8> = row.get(3)?;
                    let block_hash: Option<Vec<u8>> = row.get(4)?;
                    let block_height: Option<i64> = row.get(5)?;
                    let confirmations: i64 = row.get(6)?;
                    let first_seen_unix: i64 = row.get(7)?;
                    let last_seen_unix: i64 = row.get(8)?;
                    Ok((
                        spent_txid,
                        spent_vout,
                        spending_txid,
                        raw_transaction,
                        block_hash,
                        block_height,
                        confirmations,
                        first_seen_unix,
                        last_seen_unix,
                    ))
                },
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        rows.map(|row| {
            let (
                spent_txid,
                spent_vout,
                spending_txid,
                raw_transaction,
                block_hash,
                block_height,
                confirmations,
                first_seen_unix,
                last_seen_unix,
            ) = row.map_err(|_| OutpointRegistryError::Database)?;
            Ok(CollateralSpendObservationRecord {
                spent_outpoint: PoolOutPointV1 {
                    txid: blob32(&spent_txid)?,
                    vout: u32::try_from(spent_vout).map_err(|_| OutpointRegistryError::Database)?,
                },
                spending_txid: blob32(&spending_txid)?,
                raw_transaction,
                block_hash: block_hash.as_deref().map(blob32).transpose()?,
                block_height: block_height
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| OutpointRegistryError::Database)?,
                confirmations: u32::try_from(confirmations)
                    .map_err(|_| OutpointRegistryError::Database)?,
                first_seen_unix: u64::try_from(first_seen_unix)
                    .map_err(|_| OutpointRegistryError::Database)?,
                last_seen_unix: u64::try_from(last_seen_unix)
                    .map_err(|_| OutpointRegistryError::Database)?,
            })
        })
        .collect()
    }

    /// Record how many key holders guard a verified pool's collateral. The
    /// verifier calls this once the descriptor and the stage's collateral
    /// limits have both been checked, so the sequencer can publish the stage.
    pub fn record_committee_size(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        key_holders: usize,
    ) -> Result<(), OutpointRegistryError> {
        if genesis_hash == [0; 32]
            || pool_id == [0; 32]
            || absl_engine::committee::CommitteeStage::for_key_holders(key_holders).is_none()
        {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .execute(
                "INSERT INTO collateral_pool_committees(genesis_hash, pool_id, key_holders)
                 VALUES(?1, ?2, ?3)
                 ON CONFLICT(genesis_hash, pool_id) DO UPDATE SET key_holders=excluded.key_holders",
                params![
                    genesis_hash.as_slice(),
                    pool_id.as_slice(),
                    i64::try_from(key_holders)
                        .map_err(|_| OutpointRegistryError::InvalidRequest)?
                ],
            )
            .map_err(|_| OutpointRegistryError::Database)?;
        Ok(())
    }

    pub fn pool_halt(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
    ) -> Result<Option<PoolHaltRecord>, OutpointRegistryError> {
        if genesis_hash == [0; 32] || pool_id == [0; 32] {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .query_row(
                "SELECT reason_code, halted_at_unix FROM collateral_pool_halts
                 WHERE genesis_hash = ?1 AND pool_id = ?2",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|_| OutpointRegistryError::Database)?
            .map(|(reason_code, halted_at_unix)| {
                Ok(PoolHaltRecord {
                    chain_genesis_hash: genesis_hash,
                    pool_id,
                    reason_code,
                    halted_at_unix: u64::try_from(halted_at_unix)
                        .map_err(|_| OutpointRegistryError::Database)?,
                })
            })
            .transpose()
    }

    pub fn pool_has_registered_outpoints(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
    ) -> Result<bool, OutpointRegistryError> {
        if genesis_hash == [0; 32] || pool_id == [0; 32] {
            return Err(OutpointRegistryError::InvalidRequest);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| OutpointRegistryError::LockPoisoned)?;
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM collateral_outpoints
                 WHERE genesis_hash = ?1 AND pool_id = ?2)",
                params![genesis_hash.as_slice(), pool_id.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| OutpointRegistryError::Database)
    }
}

fn validate_registry_request(
    genesis_hash: [u8; 32],
    pool_id: [u8; 32],
    outpoints: &[PoolOutPointV1],
) -> Result<(), OutpointRegistryError> {
    if genesis_hash == [0; 32] || pool_id == [0; 32] || outpoints.is_empty() {
        return Err(OutpointRegistryError::InvalidRequest);
    }
    let mut sorted = outpoints.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(OutpointRegistryError::InvalidRequest);
    }
    Ok(())
}

fn blob32(value: &[u8]) -> Result<[u8; 32], OutpointRegistryError> {
    value
        .try_into()
        .map_err(|_| OutpointRegistryError::Database)
}

fn is_constraint_violation(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPoolCollateral {
    pub outpoint_set_commitment: [u8; 32],
    pub collateral_sats: u64,
    /// The value of each output, in the order the request listed them.
    /// Empty where the verifier does not report them.
    pub note_values: Vec<u64>,
    /// The block each output was confirmed in, in the same order. Empty
    /// where the verifier does not report them.
    pub note_heights: Vec<u32>,
    pub tip_height: u32,
    pub lowest_confirmation_height: u32,
    pub tip_hash: [u8; 32],
    /// Stable commitment to the node/verifier report retained for audits.
    pub verification_reference: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitcoinVerificationError {
    Unavailable,
    WrongNetwork,
    MissingOrSpentOutpoint,
    InsufficientConfirmations,
    ScriptDoesNotMatchPolicy,
    InvalidPolicyDescriptor,
    DuplicateOutpoint,
    InvalidRequest,
    NodeDisagreement,
    ChainChangedDuringVerification,
    PoolHalted,
    /// The collateral is below the committee stage's minimum or above its
    /// maximum.
    CollateralOutsideStageLimits,
}

impl BitcoinVerificationError {
    /// True when the check could not be completed, as opposed to finding
    /// something wrong: a node did not answer, the two nodes did not agree
    /// at that moment, or a block arrived while the check was running. Such
    /// a result pauses a pool until the next clean check; it never halts it.
    #[must_use]
    pub const fn is_inconclusive(self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::NodeDisagreement | Self::ChainChangedDuringVerification
        )
    }

    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::Unavailable => "rpc_unavailable",
            Self::WrongNetwork => "wrong_network",
            Self::MissingOrSpentOutpoint => "missing_or_spent_outpoint",
            Self::InsufficientConfirmations => "insufficient_confirmations",
            Self::ScriptDoesNotMatchPolicy => "script_policy_mismatch",
            Self::InvalidPolicyDescriptor => "invalid_policy_descriptor",
            Self::DuplicateOutpoint => "duplicate_outpoint",
            Self::InvalidRequest => "invalid_request",
            Self::NodeDisagreement => "node_disagreement",
            Self::ChainChangedDuringVerification => "chain_changed_during_verification",
            Self::PoolHalted => "pool_already_halted",
            Self::CollateralOutsideStageLimits => "collateral_outside_stage_limits",
        }
    }
}

/// Implementations must query a trusted Bitcoin full node or a separately
/// specified proof verifier, verify every outpoint is unspent and controlled
/// by the committed script policy, enforce confirmation depth, and return the
/// exact satoshi sum. A provider's own claim is not a verification result.
pub trait BitcoinCollateralVerifier: Send + Sync {
    fn verify_pool_collateral(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError>;

    /// Verify the collateral left after a refund was paid out of a pool. It
    /// is checked exactly like new collateral, except that it may be below
    /// its committee stage's fixed size: a refund necessarily leaves a
    /// stage-one or stage-two pool short until the provider tops it up. It
    /// may never be above the stage's maximum. Implementations that do not
    /// distinguish the two cases apply the full check.
    fn verify_successor_collateral(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.verify_pool_collateral(request)
    }

    /// Verify the notes of a pool's successor, where the notes the spend did
    /// not touch move from `predecessor_pool_id` to the successor. Checked
    /// like [`Self::verify_successor_collateral`].
    fn verify_note_successor_collateral(
        &self,
        request: &PoolCollateralRequest,
        _predecessor_pool_id: [u8; 32],
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.verify_successor_collateral(request)
    }
}
