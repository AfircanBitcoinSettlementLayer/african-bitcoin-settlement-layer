use absl_engine::{
    batch::{
        BatchError, PoolReservationBook, QueuedOrder, RequestOutcome, RequestRejection,
        process_pool_batch,
    },
    capacity::CapacityConditions,
    errors::EngineError,
};
use absl_protocol::pool_block::PoolBlockDecision;

fn pool(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn order(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn conditions() -> CapacityConditions {
    CapacityConditions {
        collateral_sats: Some(20_000),
        fee_reserve_sats: Some(0),
        provider_aggregate_cap_sats: Some(7_500),
        collateral_verified: true,
        ledger_verified: true,
        fork_resolved: true,
    }
}

fn request(sequence: u64, pool_id: u8, order_id: u8, sats: u64) -> QueuedOrder {
    QueuedOrder {
        queue_sequence: sequence,
        pool_id: pool(pool_id),
        order_id: order(order_id),
        sats,
        request_commitment: [order_id.saturating_add(1); 32],
        expires_at: 1_000,
    }
}

#[test]
fn batch_orders_requests_and_reserves_each_accepted_order_in_full() {
    let mut book = PoolReservationBook::new(pool(1)).unwrap();

    // Supply them out of order to show that ledger sequence, not caller input
    // order, determines the batch evaluation order.
    let outcome = process_pool_batch(
        &mut book,
        0,
        conditions(),
        100,
        &[
            request(3, 1, 3, 2_500),
            request(2, 1, 2, 4_000),
            request(1, 1, 1, 5_000),
        ],
    )
    .unwrap();

    assert_eq!(outcome.active_exposure_before_sats, 0);
    assert_eq!(outcome.active_exposure_after_sats, 7_500);
    assert_eq!(outcome.revision_after, 2);
    assert_eq!(outcome.requests[0].0.queue_sequence, 1);
    assert_eq!(
        outcome.requests[0].1,
        RequestOutcome::Accepted(*book.reservation(&order(1)).unwrap())
    );
    assert_eq!(
        outcome.requests[1],
        (
            request(2, 1, 2, 4_000),
            RequestOutcome::Rejected(RequestRejection::Admission(
                EngineError::OrderAboveAvailableCapacity
            ))
        )
    );
    assert_eq!(
        outcome.requests[2].1,
        RequestOutcome::Accepted(*book.reservation(&order(3)).unwrap())
    );
    assert_eq!(book.reservation(&order(1)).unwrap().sats, 5_000);
    assert_eq!(book.reservation(&order(3)).unwrap().sats, 2_500);
    assert_eq!(book.reservation(&order(2)), None);
    let block_entries = outcome.block_entries();
    assert_eq!(block_entries[0].decision, PoolBlockDecision::Accepted);
    assert_eq!(
        block_entries[1].decision,
        PoolBlockDecision::RejectedCapacity
    );
    assert_eq!(block_entries[2].decision, PoolBlockDecision::Accepted);
}

#[test]
fn batch_rejects_requests_for_another_pool_without_spending_its_capacity() {
    let mut book = PoolReservationBook::new(pool(1)).unwrap();
    let outcome =
        process_pool_batch(&mut book, 0, conditions(), 100, &[request(1, 2, 1, 5_000)]).unwrap();

    assert_eq!(
        outcome.requests[0].1,
        RequestOutcome::Rejected(RequestRejection::WrongPool)
    );
    assert_eq!(book.revision(), 0);
    assert_eq!(outcome.active_exposure_after_sats, 0);
}

#[test]
fn separate_pools_keep_separate_capacity_books() {
    let mut first_pool = PoolReservationBook::new(pool(1)).unwrap();
    let mut second_pool = PoolReservationBook::new(pool(2)).unwrap();
    let first = process_pool_batch(
        &mut first_pool,
        0,
        conditions(),
        100,
        &[request(1, 1, 10, 5_000)],
    )
    .unwrap();
    let second = process_pool_batch(
        &mut second_pool,
        0,
        conditions(),
        100,
        &[request(1, 2, 20, 5_000)],
    )
    .unwrap();

    assert_eq!(first.pool_id, pool(1));
    assert_eq!(second.pool_id, pool(2));
    assert_eq!(first.active_exposure_after_sats, 5_000);
    assert_eq!(second.active_exposure_after_sats, 5_000);
}

#[test]
fn duplicate_queue_positions_and_stale_pool_revisions_fail_before_mutation() {
    let mut book = PoolReservationBook::new(pool(1)).unwrap();
    assert_eq!(
        process_pool_batch(
            &mut book,
            0,
            conditions(),
            100,
            &[request(1, 1, 1, 1_000), request(1, 1, 2, 1_000)],
        ),
        Err(BatchError::DuplicateQueueSequence)
    );
    assert_eq!(
        process_pool_batch(&mut book, 1, conditions(), 100, &[]),
        Err(BatchError::StalePoolRevision)
    );
    assert_eq!(book.revision(), 0);
}

#[test]
fn expired_wallet_authorization_is_rejected_without_consuming_capacity() {
    let mut book = PoolReservationBook::new(pool(1)).unwrap();
    let mut expired = request(1, 1, 1, 5_000);
    expired.expires_at = 99;
    let outcome = process_pool_batch(&mut book, 0, conditions(), 100, &[expired]).unwrap();
    assert_eq!(
        outcome.requests[0].1,
        RequestOutcome::Rejected(RequestRejection::InvalidIntent)
    );
    assert_eq!(outcome.active_exposure_after_sats, 0);
    assert_eq!(book.reservation(&order(1)), None);
}
