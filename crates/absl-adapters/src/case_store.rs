//! Durable private journal for signed Block 6 case events.
//!
//! This adapter verifies actor/service signatures and the per-case append
//! chain. It does not authenticate actor roles, adjudicate evidence, or decide
//! whether a transition is permitted; the Block 6 service must do those checks
//! before asking this journal to append an event.

use std::{path::Path, sync::Mutex, time::Duration};

use absl_engine::dispute::{CaseEvent, CaseState, transition_case};
use absl_protocol::{
    dispute_case::{DisputeCaseEventKind, SignedDisputeCaseEventV1},
    errors::ProtocolError,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secp256k1::XOnlyPublicKey;
use sha2::{Digest, Sha256};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS cases (
    case_id BLOB PRIMARY KEY CHECK(length(case_id) = 32),
    order_id BLOB NOT NULL UNIQUE CHECK(length(order_id) = 32),
    chain_genesis_hash BLOB NOT NULL CHECK(length(chain_genesis_hash) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    head_hash BLOB NOT NULL CHECK(length(head_hash) = 32),
    last_appended_at INTEGER NOT NULL CHECK(last_appended_at > 0)
);
CREATE TABLE IF NOT EXISTS case_events (
    case_id BLOB NOT NULL CHECK(length(case_id) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    action_digest BLOB NOT NULL CHECK(length(action_digest) = 32),
    event_hash BLOB NOT NULL CHECK(length(event_hash) = 32),
    encoded_event BLOB NOT NULL CHECK(length(encoded_event) = 385),
    PRIMARY KEY(case_id, sequence),
    UNIQUE(case_id, action_digest),
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);
"#;

#[derive(Debug)]
pub enum CaseStoreError {
    Database(rusqlite::Error),
    Protocol(ProtocolError),
    InvalidServiceKey,
    InvalidFirstEvent,
    CaseOrderConflict,
    CaseContextConflict,
    SequenceConflict,
    PreviousHashMismatch,
    NonMonotonicTime,
    InvalidCaseTransition,
    CorruptJournal,
    LockPoisoned,
    IntegerOutOfRange,
}

impl std::fmt::Display for CaseStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => write!(f, "case journal database error: {e}"),
            Self::Protocol(e) => write!(f, "invalid signed case event: {e}"),
            Self::InvalidServiceKey => f.write_str("invalid case-service public key"),
            Self::InvalidFirstEvent => f.write_str("first case event must be FILED at sequence 1"),
            Self::CaseOrderConflict => f.write_str("an order is already bound to another case"),
            Self::CaseContextConflict => f.write_str("event context does not match the case head"),
            Self::SequenceConflict => f.write_str("case event sequence is not the next sequence"),
            Self::PreviousHashMismatch => {
                f.write_str("case event does not extend the current head")
            }
            Self::NonMonotonicTime => f.write_str("case event append time did not advance"),
            Self::InvalidCaseTransition => {
                f.write_str("case event is not permitted from the current case state")
            }
            Self::CorruptJournal => {
                f.write_str("stored case journal failed signature or hash verification")
            }
            Self::LockPoisoned => f.write_str("case journal lock was poisoned"),
            Self::IntegerOutOfRange => {
                f.write_str("case sequence or time exceeds SQLite integer range")
            }
        }
    }
}

impl std::error::Error for CaseStoreError {}

impl From<rusqlite::Error> for CaseStoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}

impl From<ProtocolError> for CaseStoreError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendStatus {
    Appended,
    AlreadyPresent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseAppendResult {
    pub status: AppendStatus,
    /// The original service receipt. Retries return this exact event.
    pub event: SignedDisputeCaseEventV1,
}

/// SQLite case journal. Keep its database and events private; the records
/// expose case/order identifiers and actor keys even though evidence is only
/// represented by commitments.
pub struct SqliteCaseJournal {
    connection: Mutex<Connection>,
    service_public_key: [u8; 32],
}

impl SqliteCaseJournal {
    pub fn open(
        path: impl AsRef<Path>,
        service_public_key: [u8; 32],
    ) -> Result<Self, CaseStoreError> {
        XOnlyPublicKey::from_slice(&service_public_key)
            .map_err(|_| CaseStoreError::InvalidServiceKey)?;
        let connection = Connection::open(path)?;
        let store = Self::initialize(connection, service_public_key)?;
        store.verify_all()?;
        Ok(store)
    }

    pub fn in_memory(service_public_key: [u8; 32]) -> Result<Self, CaseStoreError> {
        XOnlyPublicKey::from_slice(&service_public_key)
            .map_err(|_| CaseStoreError::InvalidServiceKey)?;
        let store = Self::initialize(Connection::open_in_memory()?, service_public_key)?;
        store.verify_all()?;
        Ok(store)
    }

    fn initialize(
        connection: Connection,
        service_public_key: [u8; 32],
    ) -> Result<Self, CaseStoreError> {
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection: Mutex::new(connection),
            service_public_key,
        })
    }

    /// Append an already actor-signed and service-signed event. The expected
    /// sequence and predecessor are checked under `BEGIN IMMEDIATE`, so two
    /// concurrent writers cannot append conflicting successors.
    pub fn append(
        &self,
        event: &SignedDisputeCaseEventV1,
    ) -> Result<CaseAppendResult, CaseStoreError> {
        let encoded = event.encode()?;
        let verified = SignedDisputeCaseEventV1::decode(&encoded, &self.service_public_key)?;
        let event_hash = verified.event_hash()?;
        let action_digest: [u8; 32] = Sha256::digest(&encoded[..273]).into();
        let sequence =
            i64::try_from(verified.sequence).map_err(|_| CaseStoreError::IntegerOutOfRange)?;
        let appended_at =
            i64::try_from(verified.appended_at).map_err(|_| CaseStoreError::IntegerOutOfRange)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| CaseStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(existing) = transaction
            .query_row(
                "SELECT encoded_event FROM case_events WHERE case_id = ?1 AND action_digest = ?2",
                params![verified.action.case_id.as_slice(), action_digest.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            let original = SignedDisputeCaseEventV1::decode(&existing, &self.service_public_key)
                .map_err(|_| CaseStoreError::CorruptJournal)?;
            transaction.commit()?;
            return Ok(CaseAppendResult {
                status: AppendStatus::AlreadyPresent,
                event: original,
            });
        }

        let head = transaction
            .query_row(
                "SELECT order_id, chain_genesis_hash, pool_id, sequence, head_hash, last_appended_at FROM cases WHERE case_id = ?1",
                params![verified.action.case_id.as_slice()],
                |row| Ok((
                    row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, i64>(5)?,
                )),
            )
            .optional()?;

        if let Some((order_id, genesis, pool_id, head_sequence, head_hash, last_time)) = head {
            if order_id != verified.action.order_id
                || genesis != verified.action.chain_genesis_hash
                || pool_id != verified.action.pool_id
            {
                return Err(CaseStoreError::CaseContextConflict);
            }
            if sequence
                != head_sequence
                    .checked_add(1)
                    .ok_or(CaseStoreError::IntegerOutOfRange)?
            {
                return Err(CaseStoreError::SequenceConflict);
            }
            if head_hash.as_slice() != verified.previous_event_hash {
                return Err(CaseStoreError::PreviousHashMismatch);
            }
            if appended_at <= last_time {
                return Err(CaseStoreError::NonMonotonicTime);
            }
            let current_state = replay_state(
                &transaction,
                verified.action.case_id,
                &self.service_public_key,
            )?;
            advance_state(current_state, verified.action.kind)?;
            transaction.execute(
                "INSERT INTO case_events(case_id, sequence, action_digest, event_hash, encoded_event) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![verified.action.case_id.as_slice(), sequence, action_digest.as_slice(), event_hash.as_slice(), encoded.as_slice()],
            )?;
            transaction.execute(
                "UPDATE cases SET sequence = ?2, head_hash = ?3, last_appended_at = ?4 WHERE case_id = ?1",
                params![verified.action.case_id.as_slice(), sequence, event_hash.as_slice(), appended_at],
            )?;
        } else {
            if verified.sequence != 1
                || verified.previous_event_hash != [0; 32]
                || verified.action.kind != DisputeCaseEventKind::Filed
            {
                return Err(CaseStoreError::InvalidFirstEvent);
            }
            let order_case = transaction
                .query_row(
                    "SELECT case_id FROM cases WHERE order_id = ?1",
                    params![verified.action.order_id.as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if order_case.is_some() {
                return Err(CaseStoreError::CaseOrderConflict);
            }
            advance_state(None, verified.action.kind)?;
            transaction.execute(
                "INSERT INTO cases(case_id, order_id, chain_genesis_hash, pool_id, sequence, head_hash, last_appended_at) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
                params![verified.action.case_id.as_slice(), verified.action.order_id.as_slice(), verified.action.chain_genesis_hash.as_slice(), verified.action.pool_id.as_slice(), event_hash.as_slice(), appended_at],
            )?;
            transaction.execute(
                "INSERT INTO case_events(case_id, sequence, action_digest, event_hash, encoded_event) VALUES (?1, 1, ?2, ?3, ?4)",
                params![verified.action.case_id.as_slice(), action_digest.as_slice(), event_hash.as_slice(), encoded.as_slice()],
            )?;
        }
        transaction.commit()?;
        Ok(CaseAppendResult {
            status: AppendStatus::Appended,
            event: verified,
        })
    }

    /// Load a case in sequence order and verify every stored event, hash link,
    /// context and monotonic append timestamp before returning any records.
    pub fn replay(
        &self,
        case_id: [u8; 32],
    ) -> Result<Vec<SignedDisputeCaseEventV1>, CaseStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| CaseStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT encoded_event FROM case_events WHERE case_id = ?1 ORDER BY sequence ASC",
        )?;
        let rows =
            statement.query_map(params![case_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut events = Vec::new();
        let mut previous_hash = [0; 32];
        let mut previous_time = 0_u64;
        let mut context: Option<([u8; 32], [u8; 32], [u8; 32])> = None;
        let mut projected_state = None;
        for (index, row) in rows.enumerate() {
            let encoded = row?;
            let event = SignedDisputeCaseEventV1::decode(&encoded, &self.service_public_key)
                .map_err(|_| CaseStoreError::CorruptJournal)?;
            if event.action.case_id != case_id
                || event.sequence != index as u64 + 1
                || event.previous_event_hash != previous_hash
                || event.appended_at <= previous_time
            {
                return Err(CaseStoreError::CorruptJournal);
            }
            let current_context = (
                event.action.order_id,
                event.action.chain_genesis_hash,
                event.action.pool_id,
            );
            if context.is_some_and(|expected| expected != current_context) {
                return Err(CaseStoreError::CorruptJournal);
            }
            if index == 0 && event.action.kind != DisputeCaseEventKind::Filed {
                return Err(CaseStoreError::CorruptJournal);
            }
            projected_state = Some(
                advance_state(projected_state, event.action.kind)
                    .map_err(|_| CaseStoreError::CorruptJournal)?
                    .ok_or(CaseStoreError::CorruptJournal)?,
            );
            context = Some(current_context);
            previous_hash = event
                .event_hash()
                .map_err(|_| CaseStoreError::CorruptJournal)?;
            previous_time = event.appended_at;
            events.push(event);
        }
        let persisted_head = connection
            .query_row(
                "SELECT order_id, chain_genesis_hash, pool_id, sequence, head_hash, last_appended_at FROM cases WHERE case_id = ?1",
                params![case_id.as_slice()],
                |row| Ok((
                    row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, i64>(5)?,
                )),
            )
            .optional()?;
        if let Some((order, genesis, pool, sequence, hash, time)) = persisted_head {
            let Some(last) = events.last() else {
                return Err(CaseStoreError::CorruptJournal);
            };
            if order.as_slice() != last.action.order_id
                || genesis.as_slice() != last.action.chain_genesis_hash
                || pool.as_slice() != last.action.pool_id
                || sequence
                    != i64::try_from(last.sequence).map_err(|_| CaseStoreError::CorruptJournal)?
                || hash.as_slice() != previous_hash
                || time
                    != i64::try_from(last.appended_at)
                        .map_err(|_| CaseStoreError::CorruptJournal)?
            {
                return Err(CaseStoreError::CorruptJournal);
            }
        } else if !events.is_empty() {
            return Err(CaseStoreError::CorruptJournal);
        }
        Ok(events)
    }

    fn verify_all(&self) -> Result<(), CaseStoreError> {
        let case_ids = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| CaseStoreError::LockPoisoned)?;
            let mut statement = connection.prepare("SELECT case_id FROM cases ORDER BY case_id")?;
            let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for raw_id in case_ids {
            let case_id: [u8; 32] = raw_id
                .try_into()
                .map_err(|_| CaseStoreError::CorruptJournal)?;
            self.replay(case_id)?;
        }
        Ok(())
    }
}

fn replay_state(
    transaction: &Transaction<'_>,
    case_id: [u8; 32],
    service_public_key: &[u8; 32],
) -> Result<Option<CaseState>, CaseStoreError> {
    let mut statement = transaction.prepare(
        "SELECT encoded_event FROM case_events WHERE case_id = ?1 ORDER BY sequence ASC",
    )?;
    let rows = statement.query_map(params![case_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let mut state = None;
    for row in rows {
        let encoded = row?;
        let event = SignedDisputeCaseEventV1::decode(&encoded, service_public_key)
            .map_err(|_| CaseStoreError::CorruptJournal)?;
        state = advance_state(state, event.action.kind)?;
    }
    Ok(state)
}

/// Rebuild the state projection from event kinds alone. Outcome-specific
/// event tags are required so a restart never has to infer a decision from
/// an opaque evidence commitment.
fn advance_state(
    state: Option<CaseState>,
    kind: DisputeCaseEventKind,
) -> Result<Option<CaseState>, CaseStoreError> {
    use CaseEvent as E;
    use CaseState as S;
    use DisputeCaseEventKind as K;

    if state.is_none() {
        return if kind == K::Filed {
            Ok(Some(S::Filed))
        } else {
            Err(CaseStoreError::InvalidFirstEvent)
        };
    }
    let current = state.expect("state checked above");
    let next = match kind {
        K::EvidenceSubmitted => match current {
            S::Filed => transition_case(current, E::EvidenceOpened),
            S::Evidence | S::Cure => Ok(current),
            _ => Err(absl_engine::dispute::DisputeError::InvalidTransition),
        },
        K::ProviderResponse => match current {
            S::Evidence | S::Cure => Ok(current),
            _ => Err(absl_engine::dispute::DisputeError::InvalidTransition),
        },
        K::CureProposed => transition_case(current, E::CureOpened),
        K::VotingOpened => transition_case(current, E::VoteOpened),
        K::ProvisionalDefault => transition_case(current, E::ProvisionalDefault),
        K::ProvisionalDismissal => transition_case(current, E::ProvisionalDismissal),
        K::ProvisionalCure => transition_case(current, E::ProvisionalCure),
        K::ProvisionalFrivolous => transition_case(current, E::ProvisionalFrivolous),
        K::AppealFiled => transition_case(current, E::AppealFiled),
        K::FinalDefault => transition_case(current, E::FinalizeDefault),
        K::FinalDismissal => transition_case(current, E::FinalizeDismissal),
        K::FinalCure => transition_case(current, E::FinalizeCure),
        K::FinalFrivolous => transition_case(current, E::FinalizeFrivolous),
        K::AppealFinalDefault => transition_case(current, E::AppealFinalizeDefault),
        K::AppealFinalDismissal => transition_case(current, E::AppealFinalizeDismissal),
        K::AppealFinalCure => transition_case(current, E::AppealFinalizeCure),
        K::AppealFinalFrivolous => transition_case(current, E::AppealFinalizeFrivolous),
        K::PayoutPlanPublished => transition_case(current, E::PayoutPlanPublished),
        K::QuietPeriodElapsed => transition_case(current, E::QuietPeriodElapsed),
        K::CommitteeSpendSigned => transition_case(current, E::CommitteeSpendSigned),
        K::PayoutBroadcast => transition_case(current, E::TransactionBroadcast),
        K::PayoutConfirmed => transition_case(current, E::TransactionConfirmed),
        K::PayoutStuck => transition_case(current, E::PayoutStuck),
        K::CannotProceed => transition_case(current, E::MarkCannotProceed),
        K::ArbitrationResumed => transition_case(current, E::ReopenAfterGovernance),
        // The legacy generic outcome tags are intentionally not accepted for
        // new appends: they cannot produce a deterministic state projection.
        K::ProvisionalDecision | K::FinalDecision | K::Filed => {
            Err(absl_engine::dispute::DisputeError::InvalidTransition)
        }
    }
    .map_err(|_| CaseStoreError::InvalidCaseTransition)?;
    Ok(Some(next))
}
