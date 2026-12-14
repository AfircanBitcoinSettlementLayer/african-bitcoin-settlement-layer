//! Time-aware order lifecycle rules used by the Block 4 ledger adapter.
//!
//! This module is a deterministic policy model. It does not persist events or
//! provide signatures; the adapter must append the accepted transition and
//! this state atomically before changing pool capacity.

use crate::{
    errors::EngineError,
    order::{OrderEvent, OrderState},
};

/// User-approved appeal period (30 minutes, set 2026-12-14; was 15) after the sequencer records provider `FIAT_PAID`.
pub const PAID_APPEAL_WINDOW_SECONDS: u64 = 30 * 60;
pub use absl_protocol::pool_lifecycle::{
    SILENT_PROVIDER_APPEAL_DELAY_SECONDS, silent_provider_appeal_opens_at,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    IllegalTransition,
    AppealWindowNotStarted,
    AppealWindowStillOpen,
    AppealTooLate,
    TimestampOverflow,
}

/// One order's state and the sequencer-time anchors needed to decide release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderLifecycle {
    pub state: OrderState,
    /// Time the provider's signed `FIAT_PAID` report was appended by ABSL.
    pub fiat_paid_recorded_at: Option<u64>,
    pub appeal_deadline: Option<u64>,
    pub appeal_recorded_at: Option<u64>,
    pub released_at: Option<u64>,
}

impl OrderLifecycle {
    pub const fn new() -> Self {
        Self {
            state: OrderState::Reserved,
            fiat_paid_recorded_at: None,
            appeal_deadline: None,
            appeal_recorded_at: None,
            released_at: None,
        }
    }

    pub(crate) const fn from_snapshot_state(state: OrderState) -> Self {
        Self {
            state,
            fiat_paid_recorded_at: None,
            appeal_deadline: None,
            appeal_recorded_at: None,
            released_at: None,
        }
    }

    /// Record provider `FIAT_PAID`. The protocol timer starts at this trusted
    /// append time, not a timestamp supplied by the provider.
    pub fn record_fiat_paid(&mut self, appended_at: u64) -> Result<u64, LifecycleError> {
        if self.fiat_paid_recorded_at.is_some() || self.state != OrderState::FiatPending {
            return Err(LifecycleError::IllegalTransition);
        }
        let deadline = appended_at
            .checked_add(PAID_APPEAL_WINDOW_SECONDS)
            .ok_or(LifecycleError::TimestampOverflow)?;
        self.state = OrderState::ClaimWindow;
        self.fiat_paid_recorded_at = Some(appended_at);
        self.appeal_deadline = Some(deadline);
        Ok(deadline)
    }

    /// Record a payer appeal. An appeal at the exact deadline is timely.
    pub fn file_appeal(&mut self, appended_at: u64) -> Result<(), LifecycleError> {
        let paid_at = self
            .fiat_paid_recorded_at
            .ok_or(LifecycleError::AppealWindowNotStarted)?;
        let deadline = self
            .appeal_deadline
            .ok_or(LifecycleError::AppealWindowNotStarted)?;
        if self.state != OrderState::ClaimWindow || self.appeal_recorded_at.is_some() {
            return Err(LifecycleError::IllegalTransition);
        }
        if appended_at < paid_at || appended_at > deadline {
            return Err(LifecycleError::AppealTooLate);
        }
        self.state = self
            .state
            .transition(OrderEvent::DisputeFiled)
            .map_err(map_transition_error)?;
        self.appeal_recorded_at = Some(appended_at);
        Ok(())
    }

    /// Record a payer appeal on an order whose provider never reported
    /// `FIAT_PAID`. It is allowed only once the public silent-provider delay
    /// has passed since the accepting pool block, and only while no report,
    /// appeal, or terminal outcome exists. The order moves to disputed
    /// exposure. Whether the payer actually paid is a question for the case,
    /// not for this timer.
    pub fn file_silent_provider_appeal(
        &mut self,
        appended_at: u64,
        accepted_block_committed_at: u64,
    ) -> Result<(), LifecycleError> {
        if self.fiat_paid_recorded_at.is_some()
            || self.appeal_recorded_at.is_some()
            || !matches!(
                self.state,
                OrderState::Reserved
                    | OrderState::InvoiceIssued
                    | OrderState::PaymentPending
                    | OrderState::PaymentUnknown
                    | OrderState::Paid
                    | OrderState::FiatPending
            )
        {
            return Err(LifecycleError::IllegalTransition);
        }
        if appended_at < silent_provider_appeal_opens_at(accepted_block_committed_at) {
            return Err(LifecycleError::AppealWindowNotStarted);
        }
        self.state = OrderState::Disputed;
        self.appeal_recorded_at = Some(appended_at);
        Ok(())
    }

    /// Release capacity only after the complete appeal window and only if no
    /// appeal was recorded. The caller must append this result durably first.
    pub fn release_after_window(&mut self, appended_at: u64) -> Result<(), LifecycleError> {
        let deadline = self
            .appeal_deadline
            .ok_or(LifecycleError::AppealWindowNotStarted)?;
        if self.state != OrderState::ClaimWindow || self.appeal_recorded_at.is_some() {
            return Err(LifecycleError::IllegalTransition);
        }
        if appended_at < deadline {
            return Err(LifecycleError::AppealWindowStillOpen);
        }
        self.state = self
            .state
            .transition(OrderEvent::ClaimWindowEnded)
            .map_err(map_transition_error)?;
        self.released_at = Some(appended_at);
        Ok(())
    }

    /// General transition for lifecycle events outside the timed paid-claim
    /// window. Timed FIAT_PAID, appeal, and release must use the methods above.
    pub fn apply_event(&mut self, event: OrderEvent) -> Result<(), LifecycleError> {
        if matches!(
            event,
            OrderEvent::ProviderReportedFiatPaid
                | OrderEvent::DisputeFiled
                | OrderEvent::ClaimWindowEnded
        ) {
            return Err(LifecycleError::IllegalTransition);
        }
        self.state = self.state.transition(event).map_err(map_transition_error)?;
        Ok(())
    }

    pub fn consumes_capacity(&self) -> bool {
        !matches!(
            self.state.exposure_bucket(),
            crate::order::ExposureBucket::Released
        )
    }
}

impl Default for OrderLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

fn map_transition_error(error: EngineError) -> LifecycleError {
    match error {
        EngineError::IllegalTransition => LifecycleError::IllegalTransition,
        _ => LifecycleError::IllegalTransition,
    }
}
