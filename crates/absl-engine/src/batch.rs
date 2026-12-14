//! Deterministic per-pool reservation batch admission.
//!
//! This module computes request outcomes against one pool snapshot. It does
//! not create a public block, choose a globally canonical history, or authorize
//! an invoice to be shown. Queue sequence numbers must be assigned by the
//! canonical ledger ingress mechanism.

use std::collections::BTreeSet;

use crate::{
    capacity::CapacityConditions,
    errors::EngineError,
    reservation::{OrderId, Reservation, ReservationBook},
};
use absl_protocol::pool_block::{PoolBlockDecision, PoolBlockEntryV1};

pub type PoolId = [u8; 32];
pub const MAX_ORDERS_PER_BATCH: usize = 10_000;

/// One order waiting for the next block of a specific collateral pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueuedOrder {
    /// Monotonic sequence assigned when the canonical ledger accepts the
    /// request into its queue. It determines processing order, not wallet time.
    pub queue_sequence: u64,
    pub pool_id: PoolId,
    pub order_id: OrderId,
    pub sats: u64,
    pub request_commitment: [u8; 32],
    /// Last block commit time authorized by the wallet-signed request.
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestOutcome {
    Accepted(Reservation),
    Rejected(RequestRejection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestRejection {
    WrongPool,
    InvalidIntent,
    Admission(EngineError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchError {
    ZeroPoolId,
    InvalidPoolState,
    StalePoolRevision,
    ZeroQueueSequence,
    DuplicateQueueSequence,
    TooManyRequests,
    InvalidQueuedRequest,
}

/// Outcomes in canonical queue order for one provider pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchOutcome {
    pub pool_id: PoolId,
    pub revision_before: u64,
    pub revision_after: u64,
    pub active_exposure_before_sats: u64,
    pub active_exposure_after_sats: u64,
    pub requests: Vec<(QueuedOrder, RequestOutcome)>,
}

impl BatchOutcome {
    /// Convert evaluated requests to the public block's canonical entry type.
    pub fn block_entries(&self) -> Vec<PoolBlockEntryV1> {
        self.requests
            .iter()
            .map(|(request, outcome)| PoolBlockEntryV1 {
                queue_sequence: request.queue_sequence,
                order_id: request.order_id,
                sats_amount: request.sats,
                request_commitment: request.request_commitment,
                decision: match outcome {
                    RequestOutcome::Accepted(_) => PoolBlockDecision::Accepted,
                    RequestOutcome::Rejected(RequestRejection::WrongPool) => {
                        PoolBlockDecision::RejectedInvalidRequest
                    }
                    RequestOutcome::Rejected(RequestRejection::InvalidIntent) => {
                        PoolBlockDecision::RejectedInvalidRequest
                    }
                    RequestOutcome::Rejected(RequestRejection::Admission(
                        EngineError::OrderAbovePerOrderLimit,
                    )) => PoolBlockDecision::RejectedPerOrderLimit,
                    RequestOutcome::Rejected(RequestRejection::Admission(_)) => {
                        PoolBlockDecision::RejectedCapacity
                    }
                },
            })
            .collect()
    }
}

/// Reservation state permanently scoped to one collateral pool. Create one of
/// these per pool; its pool identity cannot be changed after construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolReservationBook {
    pool_id: PoolId,
    reservations: ReservationBook,
}

impl PoolReservationBook {
    pub fn new(pool_id: PoolId) -> Result<Self, BatchError> {
        if pool_id.iter().all(|byte| *byte == 0) {
            return Err(BatchError::ZeroPoolId);
        }
        Ok(Self {
            pool_id,
            reservations: ReservationBook::default(),
        })
    }

    pub fn from_snapshot(
        pool_id: PoolId,
        revision: u64,
        reservations: impl IntoIterator<Item = Reservation>,
    ) -> Result<Self, BatchError> {
        if pool_id.iter().all(|byte| *byte == 0) {
            return Err(BatchError::ZeroPoolId);
        }
        let reservations = ReservationBook::from_snapshot(revision, reservations)
            .map_err(|_| BatchError::InvalidPoolState)?;
        Ok(Self {
            pool_id,
            reservations,
        })
    }

    pub fn pool_id(&self) -> PoolId {
        self.pool_id
    }

    pub fn revision(&self) -> u64 {
        self.reservations.revision()
    }

    pub fn active_exposure_sats(&self) -> Result<u64, BatchError> {
        self.reservations
            .exposure()
            .map_err(|_| BatchError::InvalidPoolState)?
            .active_sats()
            .map_err(|_| BatchError::InvalidPoolState)
    }

    pub fn reservation(&self, order_id: &OrderId) -> Option<&Reservation> {
        self.reservations.get(order_id)
    }
}

/// Process one pool's queued requests in ascending ledger-assigned sequence.
///
/// Each accepted order consumes its full amount before the next request is
/// checked. A request that does not fit is rejected unchanged; later smaller
/// requests may still fit. A pool cannot consume a request addressed to another
/// pool. Callers must commit this result atomically as one canonical block.
pub fn process_pool_batch(
    book: &mut PoolReservationBook,
    expected_revision: u64,
    conditions: CapacityConditions,
    committed_at: u64,
    requests: &[QueuedOrder],
) -> Result<BatchOutcome, BatchError> {
    let pool_id = book.pool_id;
    if book.revision() != expected_revision {
        return Err(BatchError::StalePoolRevision);
    }
    if requests.len() > MAX_ORDERS_PER_BATCH {
        return Err(BatchError::TooManyRequests);
    }

    let mut ordered = requests.to_vec();
    ordered.sort_by_key(|request| request.queue_sequence);
    let mut sequences = BTreeSet::new();
    for request in &ordered {
        if request.queue_sequence == 0 {
            return Err(BatchError::ZeroQueueSequence);
        }
        if request.order_id == [0; 32] || request.sats == 0 || request.request_commitment == [0; 32]
        {
            return Err(BatchError::InvalidQueuedRequest);
        }
        if !sequences.insert(request.queue_sequence) {
            return Err(BatchError::DuplicateQueueSequence);
        }
    }

    let revision_before = book.revision();
    let active_exposure_before_sats = book.active_exposure_sats()?;
    let mut outcomes = Vec::with_capacity(ordered.len());

    for request in ordered {
        let outcome = if request.pool_id != pool_id {
            RequestOutcome::Rejected(RequestRejection::WrongPool)
        } else if request.expires_at < committed_at {
            RequestOutcome::Rejected(RequestRejection::InvalidIntent)
        } else {
            match book.reservations.reserve(
                book.reservations.revision(),
                conditions,
                request.order_id,
                request.sats,
            ) {
                Ok(reservation) => RequestOutcome::Accepted(reservation),
                Err(error) => RequestOutcome::Rejected(RequestRejection::Admission(error)),
            }
        };
        outcomes.push((request, outcome));
    }

    let active_exposure_after_sats = book.active_exposure_sats()?;
    Ok(BatchOutcome {
        pool_id,
        revision_before,
        revision_after: book.revision(),
        active_exposure_before_sats,
        active_exposure_after_sats,
        requests: outcomes,
    })
}
