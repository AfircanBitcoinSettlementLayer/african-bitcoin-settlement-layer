use absl_engine::{
    capacity::CapacityConditions,
    lifecycle::{LifecycleError, OrderLifecycle, PAID_APPEAL_WINDOW_SECONDS},
    order::{OrderEvent, OrderState},
    reservation::ReservationBook,
};

fn verified_capacity() -> CapacityConditions {
    CapacityConditions {
        collateral_sats: Some(100_000),
        fee_reserve_sats: Some(0),
        provider_aggregate_cap_sats: Some(50_000),
        collateral_verified: true,
        ledger_verified: true,
        fork_resolved: true,
    }
}

fn fiat_pending() -> OrderLifecycle {
    let mut order = OrderLifecycle::new();
    order.apply_event(OrderEvent::InvoiceDelivered).unwrap();
    order
        .apply_event(OrderEvent::PaymentAttemptStarted)
        .unwrap();
    order.apply_event(OrderEvent::PaymentSettled).unwrap();
    order.apply_event(OrderEvent::FiatDeliveryStarted).unwrap();
    order
}

#[test]
fn fiat_paid_timer_starts_from_sequencer_append_time_and_blocks_early_release() {
    let mut order = fiat_pending();
    let deadline = order.record_fiat_paid(10_000).unwrap();
    assert_eq!(deadline, 10_000 + PAID_APPEAL_WINDOW_SECONDS);
    assert_eq!(order.state, OrderState::ClaimWindow);
    assert_eq!(order.fiat_paid_recorded_at, Some(10_000));
    assert!(order.consumes_capacity());
    assert_eq!(
        order.release_after_window(deadline - 1),
        Err(LifecycleError::AppealWindowStillOpen)
    );
    assert!(order.consumes_capacity());
}

#[test]
fn timely_appeal_keeps_capacity_reserved_and_blocks_release() {
    let mut order = fiat_pending();
    let deadline = order.record_fiat_paid(10_000).unwrap();
    order.file_appeal(deadline).unwrap();
    assert_eq!(order.state, OrderState::Disputed);
    assert_eq!(order.appeal_recorded_at, Some(deadline));
    assert!(order.consumes_capacity());
    assert_eq!(
        order.release_after_window(deadline + 1),
        Err(LifecycleError::IllegalTransition)
    );
}

#[test]
fn no_appeal_releases_capacity_only_at_or_after_deadline() {
    let mut order = fiat_pending();
    let deadline = order.record_fiat_paid(10_000).unwrap();
    order.release_after_window(deadline).unwrap();
    assert_eq!(order.state, OrderState::Closed);
    assert_eq!(order.released_at, Some(deadline));
    assert!(!order.consumes_capacity());
}

#[test]
fn invalid_timing_paths_and_timestamp_overflow_fail_closed() {
    let mut order = OrderLifecycle::new();
    assert_eq!(
        order.release_after_window(1),
        Err(LifecycleError::AppealWindowNotStarted)
    );
    assert_eq!(
        order.record_fiat_paid(u64::MAX),
        Err(LifecycleError::IllegalTransition)
    );

    let mut order = fiat_pending();
    assert_eq!(
        order.record_fiat_paid(u64::MAX),
        Err(LifecycleError::TimestampOverflow)
    );
    assert_eq!(order.state, OrderState::FiatPending);

    let mut order = fiat_pending();
    let deadline = order.record_fiat_paid(10_000).unwrap();
    assert_eq!(
        order.file_appeal(deadline + 1),
        Err(LifecycleError::AppealTooLate)
    );
    assert!(order.consumes_capacity());

    let mut order = fiat_pending();
    let deadline = order.record_fiat_paid(10_000).unwrap();
    assert_eq!(order.file_appeal(9_999), Err(LifecycleError::AppealTooLate));
    assert_eq!(order.appeal_deadline, Some(deadline));
    assert!(order.consumes_capacity());
}

#[test]
fn timed_events_cannot_bypass_the_time_aware_methods() {
    let mut order = fiat_pending();
    assert_eq!(
        order.apply_event(OrderEvent::ProviderReportedFiatPaid),
        Err(LifecycleError::IllegalTransition)
    );
    assert_eq!(
        order.apply_event(OrderEvent::ClaimWindowEnded),
        Err(LifecycleError::IllegalTransition)
    );
    assert_eq!(
        order.apply_event(OrderEvent::DisputeFiled),
        Err(LifecycleError::IllegalTransition)
    );
}

#[test]
fn reservation_book_keeps_full_order_amount_until_due_release_then_reuses_it() {
    let mut book = ReservationBook::default();
    book.reserve(0, verified_capacity(), [1; 32], 20_000)
        .unwrap();
    book.apply_event(1, [1; 32], OrderEvent::InvoiceDelivered)
        .unwrap();
    book.apply_event(2, [1; 32], OrderEvent::PaymentAttemptStarted)
        .unwrap();
    book.apply_event(3, [1; 32], OrderEvent::PaymentSettled)
        .unwrap();
    book.apply_event(4, [1; 32], OrderEvent::FiatDeliveryStarted)
        .unwrap();
    let paid_at = 50_000;
    book.record_fiat_paid(5, [1; 32], paid_at).unwrap();
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 20_000);

    let deadline = paid_at + PAID_APPEAL_WINDOW_SECONDS;
    assert_eq!(
        book.release_after_appeal_window(6, [1; 32], deadline - 1),
        Err(absl_engine::errors::EngineError::IllegalTransition)
    );
    assert_eq!(book.revision(), 6);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 20_000);

    book.release_after_appeal_window(6, [1; 32], deadline)
        .unwrap();
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 0);
    assert_eq!(book.revision(), 7);
    book.reserve(7, verified_capacity(), [2; 32], 20_000)
        .expect("released capacity is available to the next order");
}

#[test]
fn silent_provider_appeal_opens_only_after_the_public_delay_and_disputes_the_order() {
    use absl_engine::lifecycle::{
        SILENT_PROVIDER_APPEAL_DELAY_SECONDS, silent_provider_appeal_opens_at,
    };
    assert_eq!(SILENT_PROVIDER_APPEAL_DELAY_SECONDS, 10 * 60 + 45 * 60);
    let accepted_at = 1_000;
    let opens_at = silent_provider_appeal_opens_at(accepted_at);
    assert_eq!(opens_at, 1_000 + 3_300);

    let mut order = fiat_pending();
    assert_eq!(
        order.file_silent_provider_appeal(opens_at - 1, accepted_at),
        Err(LifecycleError::AppealWindowNotStarted)
    );
    order
        .file_silent_provider_appeal(opens_at, accepted_at)
        .unwrap();
    assert_eq!(order.state, OrderState::Disputed);
    assert_eq!(order.appeal_recorded_at, Some(opens_at));
    assert!(order.consumes_capacity());
    // No second appeal, no late FIAT_PAID, and no timed release afterwards.
    assert_eq!(
        order.file_silent_provider_appeal(opens_at + 1, accepted_at),
        Err(LifecycleError::IllegalTransition)
    );
    assert_eq!(
        order.record_fiat_paid(opens_at + 2),
        Err(LifecycleError::IllegalTransition)
    );
    assert_eq!(
        order.release_after_window(opens_at + 1_000_000),
        Err(LifecycleError::AppealWindowNotStarted)
    );

    // It also works for an order the ledger only knows as reserved.
    let mut reserved = OrderLifecycle::new();
    reserved
        .file_silent_provider_appeal(opens_at, accepted_at)
        .unwrap();
    assert_eq!(reserved.state, OrderState::Disputed);
}

#[test]
fn silent_provider_appeal_is_refused_once_the_provider_has_reported() {
    let mut order = fiat_pending();
    order.record_fiat_paid(10_000).unwrap();
    assert_eq!(
        order.file_silent_provider_appeal(1_000_000, 1_000),
        Err(LifecycleError::IllegalTransition)
    );
    // The ordinary 30-minute appeal still works inside its window.
    order.file_appeal(10_000 + 1_800).unwrap();
    assert_eq!(order.state, OrderState::Disputed);
}
