//! In-memory reference reservation book and exposure transitions.
//!
//! This is a deterministic single-process model. Production persistence must
//! perform the revision check, capacity calculation, append, and revision bump
//! in one durable transaction (compare-and-append); this crate does not provide
//! database or cross-process locking.

use std::collections::BTreeMap;

use crate::{
    capacity::{CapacityBreakdown, CapacityConditions, CapacityInput, ExposureTotals, calculate},
    errors::EngineError,
    lifecycle::{LifecycleError, OrderLifecycle},
    order::{ExposureBucket, OrderEvent, OrderState},
};

pub type OrderId = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub order_id: OrderId,
    pub sats: u64,
    pub sequence: u64,
    pub state: OrderState,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReservationBook {
    revision: u64,
    orders: BTreeMap<OrderId, Reservation>,
    lifecycles: BTreeMap<OrderId, OrderLifecycle>,
}

impl ReservationBook {
    /// Rebuild a book from a verified durable snapshot. Storage adapters must
    /// validate their own append log and sequence before calling this method.
    pub fn from_snapshot(
        revision: u64,
        reservations: impl IntoIterator<Item = Reservation>,
    ) -> Result<Self, EngineError> {
        let mut orders = BTreeMap::new();
        for reservation in reservations {
            if reservation.order_id.iter().all(|byte| *byte == 0)
                || reservation.sats == 0
                || reservation.sequence == 0
                || reservation.sequence > revision
            {
                return Err(EngineError::InvalidSnapshot);
            }
            if orders.insert(reservation.order_id, reservation).is_some() {
                return Err(EngineError::InvalidSnapshot);
            }
        }
        let lifecycles = orders
            .iter()
            .map(|(order_id, reservation)| {
                (
                    *order_id,
                    OrderLifecycle::from_snapshot_state(reservation.state),
                )
            })
            .collect();
        let book = Self {
            revision,
            orders,
            lifecycles,
        };
        book.exposure()?;
        Ok(book)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn get(&self, order_id: &OrderId) -> Option<&Reservation> {
        self.orders.get(order_id)
    }

    pub fn exposure(&self) -> Result<ExposureTotals, EngineError> {
        let mut totals = ExposureTotals::default();
        for reservation in self.orders.values() {
            let bucket = reservation.state.exposure_bucket();
            let target = match bucket {
                ExposureBucket::Pending => &mut totals.pending_sats,
                ExposureBucket::Open => &mut totals.open_sats,
                ExposureBucket::Disputed => &mut totals.disputed_sats,
                ExposureBucket::Released => continue,
            };
            *target = target
                .checked_add(reservation.sats)
                .ok_or(EngineError::ExposureOverflow)?;
        }
        totals.active_sats()?;
        Ok(totals)
    }

    pub fn capacity(
        &self,
        conditions: CapacityConditions,
    ) -> Result<CapacityBreakdown, EngineError> {
        calculate(CapacityInput {
            conditions,
            exposure: self.exposure()?,
        })
    }

    /// Reserve capacity before an invoice is exposed. `expected_revision` is a
    /// compare-and-append guard; only one request can succeed for a given
    /// revision in this book instance.
    pub fn reserve(
        &mut self,
        expected_revision: u64,
        conditions: CapacityConditions,
        order_id: OrderId,
        sats: u64,
    ) -> Result<Reservation, EngineError> {
        self.check_revision(expected_revision)?;
        if order_id.iter().all(|byte| *byte == 0) {
            return Err(EngineError::ZeroOrderId);
        }
        if self.orders.contains_key(&order_id) {
            return Err(EngineError::DuplicateOrder);
        }
        self.capacity(conditions)?.admit(sats)?;
        let sequence = self
            .revision
            .checked_add(1)
            .ok_or(EngineError::RevisionOverflow)?;
        let reservation = Reservation {
            order_id,
            sats,
            sequence,
            state: OrderState::Reserved,
        };
        self.orders.insert(order_id, reservation);
        self.lifecycles.insert(order_id, OrderLifecycle::new());
        self.revision = sequence;
        Ok(reservation)
    }

    /// Apply a checked order event and move its principal between disjoint
    /// exposure buckets without changing the total amount.
    pub fn apply_event(
        &mut self,
        expected_revision: u64,
        order_id: OrderId,
        event: OrderEvent,
    ) -> Result<Reservation, EngineError> {
        self.check_revision(expected_revision)?;
        let current = *self
            .orders
            .get(&order_id)
            .ok_or(EngineError::UnknownOrder)?;
        let mut lifecycle = *self
            .lifecycles
            .get(&order_id)
            .ok_or(EngineError::InvalidSnapshot)?;
        lifecycle
            .apply_event(event)
            .map_err(|_| EngineError::IllegalTransition)?;
        let sequence = self
            .revision
            .checked_add(1)
            .ok_or(EngineError::RevisionOverflow)?;
        let updated = Reservation {
            sequence,
            state: lifecycle.state,
            ..current
        };
        self.orders.insert(order_id, updated);
        self.lifecycles.insert(order_id, lifecycle);
        self.revision = sequence;
        Ok(updated)
    }

    /// Record provider FIAT_PAID using the append time supplied by the
    /// sequencer. This opens the 30-minute payer appeal window.
    pub fn record_fiat_paid(
        &mut self,
        expected_revision: u64,
        order_id: OrderId,
        appended_at: u64,
    ) -> Result<Reservation, EngineError> {
        self.check_revision(expected_revision)?;
        self.apply_timed_event(order_id, appended_at, TimedLifecycleAction::FiatPaid)
    }

    /// Record a payer appeal at its sequencer append time. Timely appeals keep
    /// the full order principal in disputed exposure.
    pub fn file_appeal(
        &mut self,
        expected_revision: u64,
        order_id: OrderId,
        appended_at: u64,
    ) -> Result<Reservation, EngineError> {
        self.check_revision(expected_revision)?;
        self.apply_timed_event(order_id, appended_at, TimedLifecycleAction::Appeal)
    }

    /// Release the order's capacity only after the appeal deadline and only
    /// when no appeal has been recorded.
    pub fn release_after_appeal_window(
        &mut self,
        expected_revision: u64,
        order_id: OrderId,
        appended_at: u64,
    ) -> Result<Reservation, EngineError> {
        self.check_revision(expected_revision)?;
        self.apply_timed_event(order_id, appended_at, TimedLifecycleAction::Release)
    }

    fn apply_timed_event(
        &mut self,
        order_id: OrderId,
        appended_at: u64,
        action: TimedLifecycleAction,
    ) -> Result<Reservation, EngineError> {
        let current = *self
            .orders
            .get(&order_id)
            .ok_or(EngineError::UnknownOrder)?;
        let mut lifecycle = *self
            .lifecycles
            .get(&order_id)
            .ok_or(EngineError::InvalidSnapshot)?;
        match action {
            TimedLifecycleAction::FiatPaid => lifecycle.record_fiat_paid(appended_at).map(|_| ()),
            TimedLifecycleAction::Appeal => lifecycle.file_appeal(appended_at),
            TimedLifecycleAction::Release => lifecycle.release_after_window(appended_at),
        }
        .map_err(map_lifecycle_error)?;
        let sequence = self
            .revision
            .checked_add(1)
            .ok_or(EngineError::RevisionOverflow)?;
        let updated = Reservation {
            sequence,
            state: lifecycle.state,
            ..current
        };
        self.orders.insert(order_id, updated);
        self.lifecycles.insert(order_id, lifecycle);
        self.revision = sequence;
        Ok(updated)
    }

    fn check_revision(&self, expected_revision: u64) -> Result<(), EngineError> {
        if expected_revision == self.revision {
            Ok(())
        } else {
            Err(EngineError::StaleRevision)
        }
    }
}

#[derive(Clone, Copy)]
enum TimedLifecycleAction {
    FiatPaid,
    Appeal,
    Release,
}

fn map_lifecycle_error(error: LifecycleError) -> EngineError {
    match error {
        LifecycleError::IllegalTransition
        | LifecycleError::AppealWindowNotStarted
        | LifecycleError::AppealWindowStillOpen
        | LifecycleError::AppealTooLate => EngineError::IllegalTransition,
        LifecycleError::TimestampOverflow => EngineError::RevisionOverflow,
    }
}
