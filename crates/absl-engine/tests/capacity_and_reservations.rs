use absl_engine::{
    capacity::{CapacityConditions, CapacityInput, ExposureTotals, calculate},
    errors::EngineError,
    order::{ExposureBucket, OrderEvent, OrderState},
    reservation::ReservationBook,
};

fn conditions() -> CapacityConditions {
    CapacityConditions {
        collateral_sats: Some(100_000),
        fee_reserve_sats: Some(5_000),
        provider_aggregate_cap_sats: Some(47_500),
        collateral_verified: true,
        ledger_verified: true,
        fork_resolved: true,
    }
}

fn order_id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn adopted_cap_math_uses_one_fee_reserve_and_integer_flooring() {
    let result = calculate(CapacityInput {
        conditions: conditions(),
        exposure: ExposureTotals::default(),
    })
    .expect("complete verified inputs calculate");

    assert_eq!(result.net_base_sats, 95_000);
    assert_eq!(result.per_order_max_sats, 23_750);
    assert_eq!(result.protocol_aggregate_cap_sats, 47_500);
    assert_eq!(result.unencumbered_collateral_sats, 95_000);
    assert_eq!(result.available_sats, 47_500);
    assert_eq!(result.admit(23_750), Ok(()));
    assert_eq!(
        result.admit(23_751),
        Err(EngineError::OrderAbovePerOrderLimit)
    );

    let odd_sized = calculate(CapacityInput {
        conditions: CapacityConditions {
            collateral_sats: Some(101),
            fee_reserve_sats: Some(0),
            provider_aggregate_cap_sats: Some(50),
            collateral_verified: true,
            ledger_verified: true,
            fork_resolved: true,
        },
        exposure: ExposureTotals::default(),
    })
    .expect("odd sats are valid");
    assert_eq!(odd_sized.per_order_max_sats, 25);
    assert_eq!(odd_sized.protocol_aggregate_cap_sats, 50);
}

#[test]
fn every_order_is_backed_by_its_full_principal_and_exhaustion_rejects_new_orders() {
    let mut book = ReservationBook::default();
    let first = book
        .reserve(0, conditions(), order_id(40), 20_000)
        .expect("first order receives full 20,000-sat capacity reservation");
    assert_eq!(first.sats, 20_000);

    let capacity = book.capacity(conditions()).unwrap();
    assert_eq!(capacity.active_exposure_sats, 20_000);
    assert_eq!(capacity.unencumbered_collateral_sats, 75_000);
    assert_eq!(capacity.available_sats, 27_500);

    // The provider's 47,500-sat aggregate cap is exhausted after further
    // orders totaling 27,500 sats. Each order remains under the independent
    // 23,750-sat per-order ceiling and is reserved in full.
    book.reserve(1, conditions(), order_id(41), 20_000)
        .expect("second order is reserved in full");
    book.reserve(2, conditions(), order_id(43), 7_500)
        .expect("last permitted amount is reserved in full");
    assert_eq!(book.capacity(conditions()).unwrap().available_sats, 0);
    assert_eq!(
        book.reserve(3, conditions(), order_id(42), 1),
        Err(EngineError::OrderAboveAvailableCapacity)
    );
}

#[test]
fn full_collateral_check_rejects_an_order_larger_than_unencumbered_principal_cover() {
    let breakdown = absl_engine::capacity::CapacityBreakdown {
        net_base_sats: 100,
        per_order_max_sats: 100,
        protocol_aggregate_cap_sats: 100,
        effective_aggregate_cap_sats: 100,
        active_exposure_sats: 90,
        unencumbered_collateral_sats: 10,
        available_sats: 10,
    };
    assert_eq!(
        breakdown.admit(11),
        Err(EngineError::OrderAboveUnencumberedCollateral)
    );
}

#[test]
fn provider_can_lower_aggregate_cap_but_cannot_raise_it() {
    let mut input = CapacityInput {
        conditions: conditions(),
        exposure: ExposureTotals {
            pending_sats: 20_000,
            open_sats: 0,
            disputed_sats: 0,
        },
    };
    input.conditions.provider_aggregate_cap_sats = Some(30_000);
    let result = calculate(input).expect("lower provider cap is valid");
    assert_eq!(result.effective_aggregate_cap_sats, 30_000);
    assert_eq!(result.available_sats, 10_000);
    assert_eq!(result.admit(10_000), Ok(()));
    assert_eq!(
        result.admit(10_001),
        Err(EngineError::OrderAboveAvailableCapacity)
    );

    input.conditions.provider_aggregate_cap_sats = Some(47_501);
    assert_eq!(
        calculate(input),
        Err(EngineError::ProviderCapAboveProtocolLimit)
    );
}

#[test]
fn unknown_stale_or_conflicted_capacity_fails_closed() {
    let mut input = CapacityInput {
        conditions: conditions(),
        exposure: ExposureTotals::default(),
    };
    input.conditions.fee_reserve_sats = None;
    assert_eq!(calculate(input), Err(EngineError::MissingFeeReserve));

    input.conditions = conditions();
    input.conditions.collateral_verified = false;
    assert_eq!(calculate(input), Err(EngineError::CollateralNotVerified));

    input.conditions = conditions();
    input.conditions.ledger_verified = false;
    assert_eq!(calculate(input), Err(EngineError::LedgerNotVerified));

    input.conditions = conditions();
    input.conditions.fork_resolved = false;
    assert_eq!(calculate(input), Err(EngineError::UnresolvedFork));
}

#[test]
fn reservation_consumes_capacity_before_payment_and_dispute_keeps_it_reserved() {
    let mut book = ReservationBook::default();
    let reserved = book
        .reserve(0, conditions(), order_id(1), 20_000)
        .expect("reservation succeeds");
    assert_eq!(reserved.state, OrderState::Reserved);
    assert_eq!(book.exposure().unwrap().pending_sats, 20_000);
    assert_eq!(book.capacity(conditions()).unwrap().available_sats, 27_500);

    let invoice = book
        .apply_event(1, order_id(1), OrderEvent::InvoiceDelivered)
        .unwrap();
    assert_eq!(invoice.state.exposure_bucket(), ExposureBucket::Pending);
    let pending = book
        .apply_event(2, order_id(1), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    assert_eq!(pending.state, OrderState::PaymentPending);
    let unknown = book
        .apply_event(3, order_id(1), OrderEvent::PaymentStatusUnknown)
        .unwrap();
    assert_eq!(unknown.state, OrderState::PaymentUnknown);
    assert_eq!(book.exposure().unwrap().pending_sats, 20_000);

    let paid = book
        .apply_event(4, order_id(1), OrderEvent::PaymentSettled)
        .unwrap();
    assert_eq!(paid.state.exposure_bucket(), ExposureBucket::Open);
    let _ = book
        .apply_event(5, order_id(1), OrderEvent::FiatDeliveryStarted)
        .unwrap();
    let disputed = book.record_fiat_paid(6, order_id(1), 1_000).unwrap();
    assert_eq!(disputed.state, OrderState::ClaimWindow);
    let disputed = book.file_appeal(7, order_id(1), 1_001).unwrap();
    assert_eq!(disputed.state.exposure_bucket(), ExposureBucket::Disputed);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 20_000);
}

#[test]
fn explicit_ack_or_terminal_resolution_releases_capacity() {
    let mut book = ReservationBook::default();
    book.reserve(0, conditions(), order_id(2), 12_000).unwrap();
    book.apply_event(1, order_id(2), OrderEvent::InvoiceDelivered)
        .unwrap();
    book.apply_event(2, order_id(2), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    book.apply_event(3, order_id(2), OrderEvent::PaymentSettled)
        .unwrap();
    book.apply_event(4, order_id(2), OrderEvent::FiatDeliveryStarted)
        .unwrap();
    book.record_fiat_paid(5, order_id(2), 2_000).unwrap();
    let closed = book
        .apply_event(6, order_id(2), OrderEvent::PayerConfirmed)
        .unwrap();
    assert_eq!(closed.state, OrderState::Closed);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 0);

    book.reserve(7, conditions(), order_id(3), 8_000).unwrap();
    book.apply_event(8, order_id(3), OrderEvent::InvoiceDelivered)
        .unwrap();
    book.apply_event(9, order_id(3), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    book.apply_event(10, order_id(3), OrderEvent::CancellationRequested)
        .unwrap();
    let expired = book
        .apply_event(11, order_id(3), OrderEvent::FinalUnpaidConfirmed)
        .unwrap();
    assert_eq!(expired.state, OrderState::ExpiredUnpaid);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 0);

    let restored = book
        .apply_event(12, order_id(3), OrderEvent::LatePaymentRestored)
        .unwrap();
    assert_eq!(restored.state, OrderState::Disputed);
    assert_eq!(book.exposure().unwrap().disputed_sats, 8_000);
}

#[test]
fn compare_and_append_rejects_stale_revision_duplicates_and_illegal_events() {
    let mut book = ReservationBook::default();
    book.reserve(0, conditions(), order_id(4), 10_000).unwrap();
    assert_eq!(
        book.reserve(0, conditions(), order_id(5), 10_000),
        Err(EngineError::StaleRevision)
    );
    assert_eq!(
        book.reserve(1, conditions(), order_id(4), 10_000),
        Err(EngineError::DuplicateOrder)
    );
    assert_eq!(
        book.apply_event(1, order_id(4), OrderEvent::PayerConfirmed),
        Err(EngineError::IllegalTransition)
    );
    assert_eq!(
        book.revision(),
        1,
        "failed operations do not advance revision"
    );
}

#[test]
fn claim_window_timer_only_closes_an_order_after_the_window_started() {
    assert_eq!(
        OrderState::FiatPaid.transition(OrderEvent::ClaimWindowEnded),
        Err(EngineError::IllegalTransition),
        "the claim-window timer cannot be skipped"
    );
    assert_eq!(
        OrderState::ClaimWindow.transition(OrderEvent::ClaimWindowEnded),
        Ok(OrderState::Closed)
    );
}

#[test]
fn fee_reserve_requirement_uses_the_ceiling_the_floor_and_batches() {
    use absl_engine::capacity::{
        FEE_CEILING_SAT_PER_VB, FEE_GAUGE_HEADROOM, PAYOUT_SIZE_MODEL_V1, PayoutSizeModel,
        required_fee_reserve_sats,
    };
    let model = PAYOUT_SIZE_MODEL_V1;
    assert_eq!((FEE_CEILING_SAT_PER_VB, FEE_GAUGE_HEADROOM), (100, 2));
    assert_eq!(model.min_payout_transactions, 2);
    // Nothing open needs nothing. A zero feerate is not a reading.
    assert_eq!(required_fee_reserve_sats(model, 20, 0), Some(0));
    assert_eq!(required_fee_reserve_sats(model, 0, 3), None);

    // One open order still reserves two payout transactions:
    // 2 x 330 + 43 = 703 vbytes, at the 100 sat/vB ceiling.
    assert_eq!(required_fee_reserve_sats(model, 20, 1), Some(70_300));
    // Each further order adds one 43-vbyte refund output: 4,300 sats.
    assert_eq!(required_fee_reserve_sats(model, 20, 2), Some(74_600));
    assert_eq!(required_fee_reserve_sats(model, 20, 10), Some(109_000));
    // Below 50 sat/vB the ceiling decides, so the reading changes nothing.
    assert_eq!(
        required_fee_reserve_sats(model, 1, 10),
        required_fee_reserve_sats(model, 50, 10)
    );
    // Above it, twice the observed feerate decides: 2 x 80 x 1,090.
    assert_eq!(required_fee_reserve_sats(model, 80, 10), Some(174_400));

    // 500 refunds fit one transaction but the floor keeps two; 1,001 need three.
    assert_eq!(
        required_fee_reserve_sats(model, 1, 500),
        Some(100 * (2 * 330 + 500 * 43))
    );
    assert_eq!(
        required_fee_reserve_sats(model, 1, 1_001),
        Some(100 * (3 * 330 + 1_001 * 43))
    );
    let small_batches = PayoutSizeModel {
        max_claims_per_payout: 4,
        ..model
    };
    assert_eq!(
        required_fee_reserve_sats(small_batches, 1, 9),
        Some(100 * (3 * 330 + 9 * 43))
    );
    assert_eq!(required_fee_reserve_sats(model, u64::MAX, 2), None);
}
