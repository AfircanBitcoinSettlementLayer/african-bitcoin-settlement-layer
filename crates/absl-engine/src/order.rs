//! Order states and permitted transitions.

use crate::errors::EngineError;

/// An order's accounting state. The state determines which exposure bucket
/// holds its principal; a state update never changes the principal amount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderState {
    Reserved,
    InvoiceIssued,
    PaymentPending,
    PaymentUnknown,
    CancelRequested,
    ExpiredUnpaid,
    Paid,
    FiatPending,
    FiatPaid,
    ClaimWindow,
    Disputed,
    Resolved,
    Closed,
}

/// Events are emitted only after the relevant evidence has been checked by the
/// caller (for example, a terminal unpaid backend status or payer signature).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderEvent {
    InvoiceDelivered,
    PaymentAttemptStarted,
    PaymentStatusUnknown,
    CancellationRequested,
    FinalUnpaidConfirmed,
    PaymentSettled,
    LatePaymentRestored,
    FiatDeliveryStarted,
    ProviderReportedFiatPaid,
    PayerConfirmed,
    ClaimWindowStarted,
    ClaimWindowEnded,
    DisputeFiled,
    DecisionRecorded,
    FinalDisputeDismissed,
    FinalDisputeCured,
    RefundConfirmed,
    CollateralPayoutConfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExposureBucket {
    Pending,
    Open,
    Disputed,
    Released,
}

impl OrderState {
    pub fn exposure_bucket(self) -> ExposureBucket {
        match self {
            Self::Reserved
            | Self::InvoiceIssued
            | Self::PaymentPending
            | Self::PaymentUnknown
            | Self::CancelRequested => ExposureBucket::Pending,
            Self::Paid | Self::FiatPending | Self::FiatPaid | Self::ClaimWindow => {
                ExposureBucket::Open
            }
            Self::Disputed | Self::Resolved => ExposureBucket::Disputed,
            Self::ExpiredUnpaid | Self::Closed => ExposureBucket::Released,
        }
    }

    /// Apply one allowed transition. Time, signatures, backend state, and
    /// adjudication evidence are checked by the service before this is called.
    pub fn transition(self, event: OrderEvent) -> Result<Self, EngineError> {
        use OrderEvent as E;
        use OrderState as S;

        let next = match (self, event) {
            (S::Reserved, E::InvoiceDelivered) => S::InvoiceIssued,
            (S::InvoiceIssued, E::PaymentAttemptStarted) => S::PaymentPending,
            (S::InvoiceIssued | S::PaymentPending, E::PaymentStatusUnknown) => S::PaymentUnknown,
            (
                S::InvoiceIssued | S::PaymentPending | S::PaymentUnknown,
                E::CancellationRequested,
            ) => S::CancelRequested,
            (S::CancelRequested, E::FinalUnpaidConfirmed) => S::ExpiredUnpaid,
            (
                S::InvoiceIssued | S::PaymentPending | S::PaymentUnknown | S::CancelRequested,
                E::PaymentSettled,
            ) => S::Paid,
            (S::ExpiredUnpaid, E::LatePaymentRestored) => S::Disputed,
            (S::Paid, E::FiatDeliveryStarted) => S::FiatPending,
            (S::FiatPending, E::ProviderReportedFiatPaid) => S::FiatPaid,
            (S::FiatPaid, E::ClaimWindowStarted) => S::ClaimWindow,
            (S::FiatPaid | S::ClaimWindow, E::PayerConfirmed) => S::Closed,
            (S::ClaimWindow, E::ClaimWindowEnded) => S::Closed,
            (S::FiatPaid | S::ClaimWindow, E::DisputeFiled) => S::Disputed,
            (S::Disputed, E::DecisionRecorded) => S::Resolved,
            (S::Disputed, E::FinalDisputeDismissed | E::FinalDisputeCured) => S::Closed,
            (
                S::Paid | S::FiatPending | S::FiatPaid | S::ClaimWindow | S::Resolved,
                E::RefundConfirmed,
            ) => S::Closed,
            (S::Resolved, E::CollateralPayoutConfirmed) => S::Closed,
            _ => return Err(EngineError::IllegalTransition),
        };
        Ok(next)
    }
}
