//! SQLite-backed durable reservation ledger.
//!
//! Every accepted mutation uses `BEGIN IMMEDIATE`, checks the expected revision
//! after acquiring SQLite's writer lock, applies the pure engine rules to a
//! snapshot, and writes the event, current order row, and new revision in one
//! transaction. This provides local multi-process compare-and-append. It does
//! not prove that a provider has not signed a conflicting history elsewhere.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use absl_engine::{
    capacity::{CapacityBreakdown, CapacityConditions},
    errors::EngineError,
    order::{OrderEvent, OrderState},
    reservation::{OrderId, Reservation, ReservationBook},
};
use absl_protocol::{
    errors::ProtocolError,
    exposure::{ExposureAction, ExposureEntryV1, SignedExposureEntryV1},
    reservation_record::SignedReservationV1,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secp256k1::SecretKey;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ledger_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    halted INTEGER NOT NULL CHECK (halted IN (0, 1))
);
INSERT OR IGNORE INTO ledger_meta(singleton, revision, halted) VALUES (1, 0, 0);

CREATE TABLE IF NOT EXISTS reservations (
    order_id BLOB PRIMARY KEY CHECK (length(order_id) = 32),
    sats INTEGER NOT NULL CHECK (sats > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 12)
);

CREATE TABLE IF NOT EXISTS ledger_events (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    expected_revision INTEGER NOT NULL CHECK (expected_revision >= 0),
    order_id BLOB NOT NULL CHECK (length(order_id) = 32),
    operation INTEGER NOT NULL CHECK (operation IN (0, 1)),
    sats INTEGER NOT NULL CHECK (sats >= 0),
    event_code INTEGER NOT NULL CHECK (event_code BETWEEN -1 AND 15),
    prior_state INTEGER NOT NULL CHECK (prior_state BETWEEN -1 AND 12),
    next_state INTEGER NOT NULL CHECK (next_state BETWEEN 0 AND 12)
);

CREATE TABLE IF NOT EXISTS signed_reservations (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    order_id BLOB NOT NULL UNIQUE CHECK (length(order_id) = 32),
    signed_record BLOB NOT NULL CHECK (length(signed_record) = 254)
);

CREATE TABLE IF NOT EXISTS signed_exposure_entries (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    order_id BLOB NOT NULL CHECK (length(order_id) = 32),
    signed_record BLOB NOT NULL CHECK (length(signed_record) = 328)
);
"#;

/// Failures from durable storage or the deterministic engine.
#[derive(Debug)]
pub enum StorageError {
    Database(rusqlite::Error),
    Engine(EngineError),
    Protocol(ProtocolError),
    CorruptLedger(&'static str),
    IntegerOutOfRange,
    LockPoisoned,
    LedgerHalted,
    SignedLifecycleRequiresSigner,
    SignedLogRequiresSignedMutation,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(f, "SQLite error: {error}"),
            Self::Engine(error) => write!(f, "engine rejected operation: {error}"),
            Self::Protocol(error) => write!(f, "signed reservation rejected: {error}"),
            Self::CorruptLedger(reason) => write!(f, "ledger integrity error: {reason}"),
            Self::IntegerOutOfRange => f.write_str("ledger integer is outside SQLite's range"),
            Self::LockPoisoned => f.write_str("storage connection lock was poisoned"),
            Self::LedgerHalted => f.write_str("ledger is halted; new insured orders are disabled"),
            Self::SignedLifecycleRequiresSigner => f.write_str(
                "signed reservation lifecycle changes require provider-signed exposure records",
            ),
            Self::SignedLogRequiresSignedMutation => f.write_str(
                "the provider log contains signed reservations; unsigned mutations are disabled",
            ),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}

impl From<EngineError> for StorageError {
    fn from(value: EngineError) -> Self {
        Self::Engine(value)
    }
}

impl From<ProtocolError> for StorageError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// A persistent reservation book backed by one SQLite database.
///
/// Each instance owns a connection. Separate instances and processes coordinate
/// through SQLite's immediate write transaction and busy timeout.
pub struct SqliteReservationStore {
    connection: Mutex<Connection>,
}

/// Signed exposure log material returned after an atomic append. `previous`
/// is the provider's immediately preceding exposure entry, if this is not the
/// first entry; it lets a wallet check that the new entry extends that head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedExposureAppend {
    pub previous: Option<SignedExposureEntryV1>,
    pub current: SignedExposureEntryV1,
}

impl SqliteReservationStore {
    /// Open or create a durable database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let connection = Connection::open(path)?;
        Self::initialize(connection)
    }

    /// Open an in-memory database, primarily for isolated tests.
    pub fn in_memory() -> Result<Self, StorageError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(connection: Connection) -> Result<Self, StorageError> {
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Current revision committed in the database.
    pub fn revision(&self) -> Result<u64, StorageError> {
        let connection = self.lock()?;
        let revision: i64 = connection.query_row(
            "SELECT revision FROM ledger_meta WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?;
        nonnegative(revision)
    }

    /// Read and verify the durable snapshot, then compute capacity from it.
    pub fn capacity(
        &self,
        conditions: CapacityConditions,
    ) -> Result<CapacityBreakdown, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let book = load_book(&transaction)?;
        let result = book.capacity(conditions)?;
        transaction.commit()?;
        Ok(result)
    }

    /// Return one reservation only after replaying and validating the durable
    /// ledger, so callers never make lifecycle decisions from an unchecked
    /// current-state row.
    pub fn reservation(&self, order_id: OrderId) -> Result<Option<Reservation>, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let book = load_book(&transaction)?;
        let reservation = book.get(&order_id).copied();
        transaction.commit()?;
        Ok(reservation)
    }

    /// Reserve capacity before exposing an invoice. The append is atomic across
    /// independent connections to this database.
    pub fn reserve(
        &self,
        expected_revision: u64,
        conditions: CapacityConditions,
        order_id: OrderId,
        sats: u64,
    ) -> Result<Reservation, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_revision = read_revision(&transaction)?;
        ensure_active(&transaction)?;
        let signed_count: i64 =
            transaction.query_row("SELECT COUNT(*) FROM signed_reservations", [], |row| {
                row.get(0)
            })?;
        if signed_count > 0 {
            return Err(StorageError::SignedLogRequiresSignedMutation);
        }
        if current_revision != expected_revision {
            return Err(EngineError::StaleRevision.into());
        }

        let mut book = load_book_at(&transaction, current_revision)?;
        let reservation = book.reserve(expected_revision, conditions, order_id, sats)?;
        let sequence = to_i64(reservation.sequence)?;
        let expected = to_i64(expected_revision)?;
        let amount = to_i64(sats)?;
        transaction.execute(
            "INSERT INTO reservations(order_id, sats, sequence, state) VALUES (?1, ?2, ?3, ?4)",
            params![
                order_id.as_slice(),
                amount,
                sequence,
                state_code(reservation.state)
            ],
        )?;
        transaction.execute(
            "INSERT INTO ledger_events(sequence, expected_revision, order_id, operation, sats, event_code, prior_state, next_state) VALUES (?1, ?2, ?3, 0, ?4, -1, -1, ?5)",
            params![sequence, expected, order_id.as_slice(), amount, state_code(reservation.state)],
        )?;
        update_revision(&transaction, current_revision, reservation.sequence)?;
        transaction.commit()?;
        Ok(reservation)
    }

    /// Reserve capacity and commit the signed wallet receipt and exposure-log
    /// entry in the same SQLite transaction as the reservation, event, and
    /// revision. The older `reserve` method remains for local engine fixtures
    /// and does not produce an insured receipt.
    pub fn reserve_signed(
        &self,
        expected_revision: u64,
        conditions: CapacityConditions,
        chain_genesis_hash: [u8; 32],
        collateral_set_hash: [u8; 32],
        order_id: OrderId,
        sats: u64,
        terms_digest: [u8; 32],
        signing_key: &SecretKey,
    ) -> Result<(Reservation, SignedReservationV1, SignedExposureAppend), StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_revision = read_revision(&transaction)?;
        ensure_active(&transaction)?;
        if current_revision != expected_revision {
            return Err(EngineError::StaleRevision.into());
        }

        let unsigned_count: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM ledger_events e LEFT JOIN signed_reservations s ON s.order_id = e.order_id WHERE e.operation = 0 AND s.order_id IS NULL",
            [],
            |row| row.get(0),
        )?;
        if unsigned_count != 0 {
            return Err(StorageError::CorruptLedger(
                "cannot issue insured receipt while legacy unsigned reservations exist",
            ));
        }

        let mut book = load_book_at(&transaction, current_revision)?;
        let current_active = book.capacity(conditions)?.active_exposure_sats;
        let reservation = book.reserve(expected_revision, conditions, order_id, sats)?;
        let (previous_sequence, previous_hash) = signed_reservation_head(&transaction)?;
        let signed_sequence = previous_sequence
            .checked_add(1)
            .ok_or(StorageError::IntegerOutOfRange)?;
        let signed = SignedReservationV1::create(
            chain_genesis_hash,
            reservation.order_id,
            terms_digest,
            reservation.sats,
            signed_sequence,
            previous_hash,
            signing_key,
        )?;
        let wire = signed.encode()?;
        let (previous_exposure, exposure_sequence, previous_exposure_hash, exposure_total, _) =
            signed_exposure_head(&transaction)?;
        if exposure_total != current_active {
            return Err(StorageError::CorruptLedger(
                "signed exposure head does not match current active reservations",
            ));
        }
        if previous_exposure
            .as_ref()
            .is_some_and(|entry| entry.record.collateral_set_hash != collateral_set_hash)
        {
            return Err(StorageError::CorruptLedger(
                "reservation changed collateral set without a new exposure log",
            ));
        }
        let exposure = SignedExposureEntryV1::sign(
            ExposureEntryV1 {
                chain_genesis_hash,
                provider_key: SignedReservationV1::provider_key_for(signing_key),
                collateral_set_hash,
                sequence: exposure_sequence
                    .checked_add(1)
                    .ok_or(StorageError::IntegerOutOfRange)?,
                previous_entry_hash: previous_exposure_hash,
                action: ExposureAction::Reserve,
                order_id,
                terms_digest,
                reservation_record_hash: signed.record.record_hash()?,
                sats_amount: sats,
                active_exposure_after: current_active
                    .checked_add(sats)
                    .ok_or(StorageError::IntegerOutOfRange)?,
            },
            signing_key,
        )?;
        let exposure_wire = exposure.encode()?;
        let sequence = to_i64(reservation.sequence)?;
        let expected = to_i64(expected_revision)?;
        let amount = to_i64(sats)?;
        transaction.execute(
            "INSERT INTO reservations(order_id, sats, sequence, state) VALUES (?1, ?2, ?3, ?4)",
            params![
                order_id.as_slice(),
                amount,
                sequence,
                state_code(reservation.state)
            ],
        )?;
        transaction.execute(
            "INSERT INTO ledger_events(sequence, expected_revision, order_id, operation, sats, event_code, prior_state, next_state) VALUES (?1, ?2, ?3, 0, ?4, -1, -1, ?5)",
            params![sequence, expected, order_id.as_slice(), amount, state_code(reservation.state)],
        )?;
        transaction.execute(
            "INSERT INTO signed_reservations(sequence, order_id, signed_record) VALUES (?1, ?2, ?3)",
            params![to_i64(signed_sequence)?, order_id.as_slice(), wire.as_slice()],
        )?;
        transaction.execute(
            "INSERT INTO signed_exposure_entries(sequence, order_id, signed_record) VALUES (?1, ?2, ?3)",
            params![
                to_i64(exposure.record.sequence)?,
                order_id.as_slice(),
                exposure_wire.as_slice()
            ],
        )?;
        update_revision(&transaction, current_revision, reservation.sequence)?;
        transaction.commit()?;
        Ok((
            reservation,
            signed,
            SignedExposureAppend {
                previous: previous_exposure,
                current: exposure,
            },
        ))
    }

    /// Read a reservation receipt only after validating the complete signed
    /// reservation chain and its correspondence to ledger admission events.
    pub fn signed_reservation(
        &self,
        order_id: OrderId,
    ) -> Result<Option<SignedReservationV1>, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let _ = signed_reservation_head(&transaction)?;
        let wire: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT signed_record FROM signed_reservations WHERE order_id = ?1",
                [order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        transaction.commit()?;
        wire.map(|bytes| SignedReservationV1::decode(&bytes).map_err(StorageError::from))
            .transpose()
    }

    /// Return the latest exposure entry for an order and its immediate parent,
    /// after verifying the complete local exposure chain.
    pub fn signed_exposure_entry(
        &self,
        order_id: OrderId,
    ) -> Result<Option<SignedExposureAppend>, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let revision = read_revision(&transaction)?;
        let _ = load_book_at(&transaction, revision)?;
        let current_wire: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT signed_record FROM signed_exposure_entries WHERE order_id = ?1 ORDER BY sequence DESC LIMIT 1",
                [order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let current = current_wire
            .as_deref()
            .map(SignedExposureEntryV1::decode)
            .transpose()?;
        let previous = if let Some(entry) = current.as_ref() {
            if entry.record.sequence == 1 {
                None
            } else {
                let previous_sequence = to_i64(entry.record.sequence - 1)?;
                let previous_wire: Vec<u8> = transaction.query_row(
                    "SELECT signed_record FROM signed_exposure_entries WHERE sequence = ?1",
                    [previous_sequence],
                    |row| row.get(0),
                )?;
                Some(SignedExposureEntryV1::decode(&previous_wire)?)
            }
        } else {
            None
        };
        transaction.commit()?;
        Ok(current.map(|current| SignedExposureAppend { previous, current }))
    }

    /// Apply one previously validated event and atomically append its new state.
    pub fn apply_event(
        &self,
        expected_revision: u64,
        order_id: OrderId,
        event: OrderEvent,
    ) -> Result<Reservation, StorageError> {
        self.apply_event_internal(expected_revision, order_id, event, None)
    }

    /// Apply an order event and sign any resulting aggregate-exposure change
    /// (release or restore) in the same database transaction.
    pub fn apply_event_signed(
        &self,
        expected_revision: u64,
        order_id: OrderId,
        event: OrderEvent,
        collateral_set_hash: [u8; 32],
        signing_key: &SecretKey,
    ) -> Result<Reservation, StorageError> {
        self.apply_event_internal(
            expected_revision,
            order_id,
            event,
            Some((collateral_set_hash, signing_key)),
        )
    }

    fn apply_event_internal(
        &self,
        expected_revision: u64,
        order_id: OrderId,
        event: OrderEvent,
        signer: Option<([u8; 32], &SecretKey)>,
    ) -> Result<Reservation, StorageError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_revision = read_revision(&transaction)?;
        ensure_active(&transaction)?;
        if current_revision != expected_revision {
            return Err(EngineError::StaleRevision.into());
        }

        let mut book = load_book_at(&transaction, current_revision)?;
        let prior = book
            .get(&order_id)
            .copied()
            .ok_or(EngineError::UnknownOrder)?;
        let reservation = book.apply_event(expected_revision, order_id, event)?;
        let signed_reservation_wire: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT signed_record FROM signed_reservations WHERE order_id = ?1",
                [order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let signed_reservation = signed_reservation_wire
            .as_deref()
            .map(SignedReservationV1::decode)
            .transpose()?;
        let prior_bucket = prior.state.exposure_bucket();
        let next_bucket = reservation.state.exposure_bucket();
        let exposure_action = match (prior_bucket, next_bucket) {
            (absl_engine::order::ExposureBucket::Released, next)
                if next != absl_engine::order::ExposureBucket::Released =>
            {
                Some(ExposureAction::Restore)
            }
            (prior, absl_engine::order::ExposureBucket::Released)
                if prior != absl_engine::order::ExposureBucket::Released =>
            {
                Some(ExposureAction::Release)
            }
            _ => None,
        };
        if let Some(action) = exposure_action {
            if let Some(signed_reservation) = signed_reservation.as_ref() {
                let (collateral_set_hash, signing_key) =
                    signer.ok_or(StorageError::SignedLifecycleRequiresSigner)?;
                if SignedReservationV1::provider_key_for(signing_key)
                    != signed_reservation.record.provider_key
                {
                    return Err(ProtocolError::ProviderIdentityMismatch.into());
                }
                let (_, exposure_sequence, previous_exposure_hash, previous_total, _) =
                    signed_exposure_head(&transaction)?;
                let active_after = match action {
                    ExposureAction::Release => previous_total.checked_sub(reservation.sats).ok_or(
                        StorageError::CorruptLedger(
                            "exposure release exceeds the signed active total",
                        ),
                    )?,
                    ExposureAction::Restore => previous_total
                        .checked_add(reservation.sats)
                        .ok_or(StorageError::IntegerOutOfRange)?,
                    ExposureAction::Reserve => unreachable!("lifecycle transition is not reserve"),
                };
                let exposure = SignedExposureEntryV1::sign(
                    ExposureEntryV1 {
                        chain_genesis_hash: signed_reservation.record.chain_genesis_hash,
                        provider_key: signed_reservation.record.provider_key,
                        collateral_set_hash,
                        sequence: exposure_sequence
                            .checked_add(1)
                            .ok_or(StorageError::IntegerOutOfRange)?,
                        previous_entry_hash: previous_exposure_hash,
                        action,
                        order_id,
                        terms_digest: signed_reservation.record.terms_digest,
                        reservation_record_hash: signed_reservation.record.record_hash()?,
                        sats_amount: reservation.sats,
                        active_exposure_after: active_after,
                    },
                    signing_key,
                )?;
                let wire = exposure.encode()?;
                transaction.execute(
                    "INSERT INTO signed_exposure_entries(sequence, order_id, signed_record) VALUES (?1, ?2, ?3)",
                    params![to_i64(exposure.record.sequence)?, order_id.as_slice(), wire.as_slice()],
                )?;
            }
        }
        if signed_reservation.is_some() && exposure_action.is_some() && signer.is_none() {
            return Err(StorageError::SignedLifecycleRequiresSigner);
        }
        let sequence = to_i64(reservation.sequence)?;
        let expected = to_i64(expected_revision)?;
        transaction.execute(
            "UPDATE reservations SET sequence = ?2, state = ?3 WHERE order_id = ?1",
            params![order_id.as_slice(), sequence, state_code(reservation.state)],
        )?;
        transaction.execute(
            "INSERT INTO ledger_events(sequence, expected_revision, order_id, operation, sats, event_code, prior_state, next_state) VALUES (?1, ?2, ?3, 1, 0, ?4, ?5, ?6)",
            params![
                sequence,
                expected,
                order_id.as_slice(),
                event_code(event),
                state_code(prior.state),
                state_code(reservation.state)
            ],
        )?;
        update_revision(&transaction, current_revision, reservation.sequence)?;
        transaction.commit()?;
        Ok(reservation)
    }

    /// Permanently stop new reservations after an externally verified fork.
    /// The fork evidence itself must be verified and retained by the caller.
    pub fn halt(&self) -> Result<(), StorageError> {
        let connection = self.lock()?;
        connection.execute("UPDATE ledger_meta SET halted = 1 WHERE singleton = 1", [])?;
        Ok(())
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StorageError> {
        self.connection
            .lock()
            .map_err(|_| StorageError::LockPoisoned)
    }
}

fn load_book(transaction: &Transaction<'_>) -> Result<ReservationBook, StorageError> {
    let revision = read_revision(transaction)?;
    ensure_active(transaction)?;
    load_book_at(transaction, revision)
}

fn load_book_at(
    transaction: &Transaction<'_>,
    revision: u64,
) -> Result<ReservationBook, StorageError> {
    let (signed_reservation_count, _) = signed_reservation_head(transaction)?;
    let event_snapshot = replay_event_log(transaction, revision)?;

    let mut statement = transaction
        .prepare("SELECT order_id, sats, sequence, state FROM reservations ORDER BY order_id")?;
    let rows = statement.query_map([], |row| {
        let id: Vec<u8> = row.get(0)?;
        let sats: i64 = row.get(1)?;
        let sequence: i64 = row.get(2)?;
        let state: i64 = row.get(3)?;
        Ok((id, sats, sequence, state))
    })?;

    let mut reservations = BTreeMap::new();
    for row in rows {
        let (id, sats, sequence, state) = row?;
        let order_id: OrderId = id
            .try_into()
            .map_err(|_| StorageError::CorruptLedger("order id is not 32 bytes"))?;
        let reservation = Reservation {
            order_id,
            sats: positive(sats)?,
            sequence: positive(sequence)?,
            state: parse_state(state)?,
        };
        if reservations.insert(order_id, reservation).is_some() {
            return Err(StorageError::CorruptLedger(
                "duplicate order id in reservation table",
            ));
        }
    }
    if reservations != event_snapshot {
        return Err(StorageError::CorruptLedger(
            "current reservations do not match append-only event history",
        ));
    }
    let (_, _, _, exposure_total, exposure_active) = signed_exposure_head(transaction)?;
    let expected_active: BTreeMap<_, _> = reservations
        .values()
        .filter(|reservation| {
            reservation.state.exposure_bucket() != absl_engine::order::ExposureBucket::Released
        })
        .map(|reservation| (reservation.order_id, reservation.sats))
        .collect();
    let actual_active: BTreeMap<_, _> = exposure_active
        .iter()
        .map(|(order_id, (sats, _))| (*order_id, *sats))
        .collect();
    let expected_total = expected_active.values().try_fold(0_u64, |total, sats| {
        total
            .checked_add(*sats)
            .ok_or(StorageError::IntegerOutOfRange)
    })?;
    if signed_reservation_count > 0
        && (exposure_total != expected_total || actual_active != expected_active)
    {
        return Err(StorageError::CorruptLedger(
            "signed exposure orders do not match current reservation states",
        ));
    }
    Ok(ReservationBook::from_snapshot(
        revision,
        reservations.into_values(),
    )?)
}

/// Verify every provider-signed exposure entry, its arithmetic, its link, and
/// its reference to the original signed reservation. Returns the validated
/// head, current active total, and active order set.
fn signed_exposure_head(
    transaction: &Transaction<'_>,
) -> Result<
    (
        Option<SignedExposureEntryV1>,
        u64,
        [u8; 32],
        u64,
        BTreeMap<OrderId, (u64, [u8; 32])>,
    ),
    StorageError,
> {
    let mut statement = transaction.prepare(
        "SELECT sequence, order_id, signed_record FROM signed_exposure_entries ORDER BY sequence",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut sequence = 0_u64;
    let mut head_hash = [0; 32];
    let mut previous: Option<SignedExposureEntryV1> = None;
    let mut active = BTreeMap::<OrderId, (u64, [u8; 32])>::new();

    for row in rows {
        let (stored_sequence, stored_order, wire) = row?;
        let signed = SignedExposureEntryV1::decode(&wire)?;
        let order_id: OrderId = stored_order
            .try_into()
            .map_err(|_| StorageError::CorruptLedger("exposure order id is not 32 bytes"))?;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(StorageError::IntegerOutOfRange)?;
        if nonnegative(stored_sequence)? != next_sequence
            || signed.record.sequence != next_sequence
            || signed.record.order_id != order_id
        {
            return Err(StorageError::CorruptLedger(
                "signed exposure sequence or order id is inconsistent",
            ));
        }
        if let Some(parent) = &previous {
            signed.verify_successor_of(parent)?;
            if signed.record.collateral_set_hash != parent.record.collateral_set_hash {
                return Err(StorageError::CorruptLedger(
                    "exposure log changed collateral set without a new log",
                ));
            }
        } else {
            signed.verify_first_entry()?;
        }

        let reservation_wire: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT signed_record FROM signed_reservations WHERE order_id = ?1",
                [order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let reservation = reservation_wire
            .as_deref()
            .ok_or(StorageError::CorruptLedger(
                "exposure entry has no signed reservation",
            ))
            .and_then(|bytes| SignedReservationV1::decode(bytes).map_err(StorageError::from))?;
        if signed.record.chain_genesis_hash != reservation.record.chain_genesis_hash
            || signed.record.provider_key != reservation.record.provider_key
            || signed.record.terms_digest != reservation.record.terms_digest
            || signed.record.reservation_record_hash != reservation.record.record_hash()?
            || signed.record.sats_amount != reservation.record.sats_amount
        {
            return Err(StorageError::CorruptLedger(
                "exposure entry does not match its signed reservation",
            ));
        }

        match signed.record.action {
            ExposureAction::Reserve => {
                if active
                    .insert(
                        order_id,
                        (signed.record.sats_amount, signed.record.terms_digest),
                    )
                    .is_some()
                {
                    return Err(StorageError::CorruptLedger(
                        "exposure log reserves an already-active order",
                    ));
                }
            }
            ExposureAction::Release => {
                if active.remove(&order_id)
                    != Some((signed.record.sats_amount, signed.record.terms_digest))
                {
                    return Err(StorageError::CorruptLedger(
                        "exposure log releases an order that is not active",
                    ));
                }
            }
            ExposureAction::Restore => {
                if active
                    .insert(
                        order_id,
                        (signed.record.sats_amount, signed.record.terms_digest),
                    )
                    .is_some()
                {
                    return Err(StorageError::CorruptLedger(
                        "exposure log restores an already-active order",
                    ));
                }
            }
        }

        sequence = next_sequence;
        head_hash = signed.record.entry_hash()?;
        previous = Some(signed);
    }

    let active_total = active.values().try_fold(0_u64, |total, (sats, _)| {
        total
            .checked_add(*sats)
            .ok_or(StorageError::IntegerOutOfRange)
    })?;
    if previous
        .as_ref()
        .is_some_and(|entry| entry.record.active_exposure_after != active_total)
    {
        return Err(StorageError::CorruptLedger(
            "exposure log head total differs from its active order set",
        ));
    }
    Ok((previous, sequence, head_hash, active_total, active))
}

/// Verify every persisted signed reservation and return the validated head.
/// Each receipt must correspond to one admission event in the same ledger.
fn signed_reservation_head(transaction: &Transaction<'_>) -> Result<(u64, [u8; 32]), StorageError> {
    let mut statement = transaction.prepare(
        "SELECT sequence, order_id, signed_record FROM signed_reservations ORDER BY sequence",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut sequence = 0_u64;
    let mut head_hash = [0; 32];
    let mut previous: Option<SignedReservationV1> = None;
    for row in rows {
        let (stored_sequence, stored_order, wire) = row?;
        let signed = SignedReservationV1::decode(&wire)?;
        let order_id: OrderId = stored_order
            .try_into()
            .map_err(|_| StorageError::CorruptLedger("signed receipt order id is not 32 bytes"))?;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(StorageError::IntegerOutOfRange)?;
        if nonnegative(stored_sequence)? != next_sequence
            || signed.record.sequence != next_sequence
            || signed.record.order_id != order_id
        {
            return Err(StorageError::CorruptLedger(
                "signed reservation sequence or order id is inconsistent",
            ));
        }
        if let Some(parent) = &previous {
            signed.verify_successor_of(parent)?;
        } else if signed.record.previous_record_hash != [0; 32] {
            return Err(StorageError::CorruptLedger(
                "first signed reservation does not have a zero parent hash",
            ));
        }
        let admitted_sats: Option<i64> = transaction
            .query_row(
                "SELECT sats FROM ledger_events WHERE operation = 0 AND order_id = ?1",
                [order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if admitted_sats.map(positive).transpose()? != Some(signed.record.sats_amount) {
            return Err(StorageError::CorruptLedger(
                "signed reservation does not match its admission event",
            ));
        }
        sequence = next_sequence;
        head_hash = signed.record.record_hash()?;
        previous = Some(signed);
    }
    Ok((sequence, head_hash))
}

fn replay_event_log(
    transaction: &Transaction<'_>,
    revision: u64,
) -> Result<BTreeMap<OrderId, Reservation>, StorageError> {
    let mut statement = transaction.prepare(
        "SELECT sequence, expected_revision, order_id, operation, sats, event_code, prior_state, next_state FROM ledger_events ORDER BY sequence",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
        ))
    })?;

    let mut reconstructed = BTreeMap::new();
    let mut expected_sequence = 1_u64;
    for row in rows {
        let (sequence_raw, parent_raw, id_raw, operation, sats_raw, event_raw, prior_raw, next_raw) =
            row?;
        let sequence = positive(sequence_raw)?;
        let parent = nonnegative(parent_raw)?;
        if sequence != expected_sequence || parent.checked_add(1) != Some(sequence) {
            return Err(StorageError::CorruptLedger(
                "event sequence or parent revision is invalid",
            ));
        }
        let order_id: OrderId = id_raw
            .try_into()
            .map_err(|_| StorageError::CorruptLedger("event order id is not 32 bytes"))?;
        let next_state = parse_state(next_raw)?;

        match operation {
            0 => {
                if sats_raw <= 0
                    || event_raw != -1
                    || prior_raw != -1
                    || next_state != OrderState::Reserved
                    || reconstructed.contains_key(&order_id)
                {
                    return Err(StorageError::CorruptLedger("reservation event is invalid"));
                }
                reconstructed.insert(
                    order_id,
                    Reservation {
                        order_id,
                        sats: positive(sats_raw)?,
                        sequence,
                        state: next_state,
                    },
                );
            }
            1 => {
                if sats_raw != 0 {
                    return Err(StorageError::CorruptLedger(
                        "state event unexpectedly changes amount",
                    ));
                }
                let current =
                    reconstructed
                        .get(&order_id)
                        .copied()
                        .ok_or(StorageError::CorruptLedger(
                            "state event has no prior reservation",
                        ))?;
                if state_code(current.state) != prior_raw {
                    return Err(StorageError::CorruptLedger(
                        "state event prior state does not match",
                    ));
                }
                let event = parse_event(event_raw)?;
                let derived = current.state.transition(event).map_err(|_| {
                    StorageError::CorruptLedger("event history contains an illegal transition")
                })?;
                if derived != next_state {
                    return Err(StorageError::CorruptLedger(
                        "event next state does not match transition",
                    ));
                }
                reconstructed.insert(
                    order_id,
                    Reservation {
                        sequence,
                        state: next_state,
                        ..current
                    },
                );
            }
            _ => return Err(StorageError::CorruptLedger("unknown event operation")),
        }
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(StorageError::IntegerOutOfRange)?;
    }
    if expected_sequence
        != revision
            .checked_add(1)
            .ok_or(StorageError::IntegerOutOfRange)?
    {
        return Err(StorageError::CorruptLedger(
            "event sequence does not reach ledger revision",
        ));
    }
    Ok(reconstructed)
}

fn read_revision(transaction: &Transaction<'_>) -> Result<u64, StorageError> {
    let revision: i64 = transaction.query_row(
        "SELECT revision FROM ledger_meta WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    nonnegative(revision)
}

fn ensure_active(transaction: &Transaction<'_>) -> Result<(), StorageError> {
    let halted: i64 = transaction.query_row(
        "SELECT halted FROM ledger_meta WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if halted == 1 {
        Err(StorageError::LedgerHalted)
    } else if halted == 0 {
        Ok(())
    } else {
        Err(StorageError::CorruptLedger("invalid halted flag"))
    }
}

fn update_revision(
    transaction: &Transaction<'_>,
    expected: u64,
    next: u64,
) -> Result<(), StorageError> {
    let changed = transaction.execute(
        "UPDATE ledger_meta SET revision = ?1 WHERE singleton = 1 AND revision = ?2 AND halted = 0",
        params![to_i64(next)?, to_i64(expected)?],
    )?;
    if changed != 1 {
        return Err(EngineError::StaleRevision.into());
    }
    Ok(())
}

fn state_code(state: OrderState) -> i64 {
    match state {
        OrderState::Reserved => 0,
        OrderState::InvoiceIssued => 1,
        OrderState::PaymentPending => 2,
        OrderState::PaymentUnknown => 3,
        OrderState::CancelRequested => 4,
        OrderState::ExpiredUnpaid => 5,
        OrderState::Paid => 6,
        OrderState::FiatPending => 7,
        OrderState::FiatPaid => 8,
        OrderState::ClaimWindow => 9,
        OrderState::Disputed => 10,
        OrderState::Resolved => 11,
        OrderState::Closed => 12,
    }
}

fn parse_state(code: i64) -> Result<OrderState, StorageError> {
    match code {
        0 => Ok(OrderState::Reserved),
        1 => Ok(OrderState::InvoiceIssued),
        2 => Ok(OrderState::PaymentPending),
        3 => Ok(OrderState::PaymentUnknown),
        4 => Ok(OrderState::CancelRequested),
        5 => Ok(OrderState::ExpiredUnpaid),
        6 => Ok(OrderState::Paid),
        7 => Ok(OrderState::FiatPending),
        8 => Ok(OrderState::FiatPaid),
        9 => Ok(OrderState::ClaimWindow),
        10 => Ok(OrderState::Disputed),
        11 => Ok(OrderState::Resolved),
        12 => Ok(OrderState::Closed),
        _ => Err(StorageError::CorruptLedger("unknown order state code")),
    }
}

fn event_code(event: OrderEvent) -> i64 {
    match event {
        OrderEvent::InvoiceDelivered => 0,
        OrderEvent::PaymentAttemptStarted => 1,
        OrderEvent::PaymentStatusUnknown => 2,
        OrderEvent::CancellationRequested => 3,
        OrderEvent::FinalUnpaidConfirmed => 4,
        OrderEvent::PaymentSettled => 5,
        OrderEvent::LatePaymentRestored => 6,
        OrderEvent::FiatDeliveryStarted => 7,
        OrderEvent::ProviderReportedFiatPaid => 8,
        OrderEvent::PayerConfirmed => 9,
        OrderEvent::ClaimWindowStarted => 10,
        OrderEvent::ClaimWindowEnded => 11,
        OrderEvent::DisputeFiled => 12,
        OrderEvent::DecisionRecorded => 13,
        OrderEvent::RefundConfirmed => 14,
        OrderEvent::CollateralPayoutConfirmed => 15,
        OrderEvent::FinalDisputeDismissed => 16,
        OrderEvent::FinalDisputeCured => 17,
    }
}

fn parse_event(code: i64) -> Result<OrderEvent, StorageError> {
    match code {
        0 => Ok(OrderEvent::InvoiceDelivered),
        1 => Ok(OrderEvent::PaymentAttemptStarted),
        2 => Ok(OrderEvent::PaymentStatusUnknown),
        3 => Ok(OrderEvent::CancellationRequested),
        4 => Ok(OrderEvent::FinalUnpaidConfirmed),
        5 => Ok(OrderEvent::PaymentSettled),
        6 => Ok(OrderEvent::LatePaymentRestored),
        7 => Ok(OrderEvent::FiatDeliveryStarted),
        8 => Ok(OrderEvent::ProviderReportedFiatPaid),
        9 => Ok(OrderEvent::PayerConfirmed),
        10 => Ok(OrderEvent::ClaimWindowStarted),
        11 => Ok(OrderEvent::ClaimWindowEnded),
        12 => Ok(OrderEvent::DisputeFiled),
        13 => Ok(OrderEvent::DecisionRecorded),
        14 => Ok(OrderEvent::RefundConfirmed),
        15 => Ok(OrderEvent::CollateralPayoutConfirmed),
        16 => Ok(OrderEvent::FinalDisputeDismissed),
        17 => Ok(OrderEvent::FinalDisputeCured),
        _ => Err(StorageError::CorruptLedger("unknown order event code")),
    }
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::IntegerOutOfRange)
}

fn nonnegative(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::CorruptLedger("negative integer"))
}

fn positive(value: i64) -> Result<u64, StorageError> {
    let value = nonnegative(value)?;
    if value == 0 {
        return Err(StorageError::CorruptLedger("expected positive integer"));
    }
    Ok(value)
}
