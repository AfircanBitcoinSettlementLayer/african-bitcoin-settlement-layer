use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use absl_adapters::storage::{SqliteReservationStore, StorageError};
use absl_engine::{
    capacity::CapacityConditions,
    errors::EngineError,
    order::{OrderEvent, OrderState},
};
use absl_protocol::exposure::ExposureAction;
use rusqlite::Connection;
use secp256k1::SecretKey;

fn database_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "absl-{label}-{}-{nonce}.sqlite3",
        std::process::id()
    ))
}

fn remove_database(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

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

fn signing_key() -> SecretKey {
    SecretKey::from_slice(&[1; 32]).unwrap()
}

#[test]
fn committed_reservations_and_events_survive_reopen() {
    let path = database_path("restart");
    {
        let store = SqliteReservationStore::open(&path).unwrap();
        store.reserve(0, conditions(), order_id(1), 20_000).unwrap();
        let invoice = store
            .apply_event(1, order_id(1), OrderEvent::InvoiceDelivered)
            .unwrap();
        assert_eq!(invoice.state, OrderState::InvoiceIssued);
    }

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert_eq!(reopened.revision().unwrap(), 2);
    let capacity = reopened.capacity(conditions()).unwrap();
    assert_eq!(capacity.active_exposure_sats, 20_000);
    assert_eq!(capacity.available_sats, 27_500);
    let pending = reopened
        .apply_event(2, order_id(1), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    assert_eq!(pending.state, OrderState::PaymentPending);
    remove_database(&path);
}

#[test]
fn two_connections_racing_for_one_revision_only_allow_one_append() {
    let path = database_path("race");
    let start = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    let stores = [
        SqliteReservationStore::open(&path).unwrap(),
        SqliteReservationStore::open(&path).unwrap(),
    ];
    for (id, store) in [2_u8, 3_u8].into_iter().zip(stores) {
        let worker_start = Arc::clone(&start);
        workers.push(thread::spawn(move || {
            worker_start.wait();
            store.reserve(0, conditions(), order_id(id), 20_000)
        }));
    }
    start.wait();

    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(
                result,
                Err(StorageError::Engine(EngineError::StaleRevision))
            ))
            .count(),
        1
    );

    let store = SqliteReservationStore::open(&path).unwrap();
    assert_eq!(store.revision().unwrap(), 1);
    assert_eq!(
        store.capacity(conditions()).unwrap().active_exposure_sats,
        20_000
    );
    remove_database(&path);
}

#[test]
fn failed_database_write_rolls_back_order_event_and_revision_together() {
    let path = database_path("rollback");
    let store = SqliteReservationStore::open(&path).unwrap();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_event BEFORE INSERT ON ledger_events BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
        )
        .unwrap();

    assert!(matches!(
        store.reserve(0, conditions(), order_id(4), 10_000),
        Err(StorageError::Database(_))
    ));
    drop(connection);
    drop(store);

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert_eq!(reopened.revision().unwrap(), 0);
    assert_eq!(
        reopened
            .capacity(conditions())
            .unwrap()
            .active_exposure_sats,
        0
    );
    remove_database(&path);
}

#[test]
fn unresolved_fork_fails_closed_and_halt_survives_restart() {
    let path = database_path("halt");
    let store = SqliteReservationStore::open(&path).unwrap();
    let mut forked = conditions();
    forked.fork_resolved = false;
    assert!(matches!(
        store.reserve(0, forked, order_id(5), 10_000),
        Err(StorageError::Engine(EngineError::UnresolvedFork))
    ));
    store.halt().unwrap();
    drop(store);

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert!(matches!(
        reopened.reserve(0, conditions(), order_id(6), 10_000),
        Err(StorageError::LedgerHalted)
    ));
    assert_eq!(reopened.revision().unwrap(), 0);
    remove_database(&path);
}

#[test]
fn snapshot_mismatch_with_event_history_fails_closed() {
    let path = database_path("integrity");
    {
        let store = SqliteReservationStore::open(&path).unwrap();
        store.reserve(0, conditions(), order_id(7), 10_000).unwrap();
    }
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE reservations SET state = 12 WHERE order_id = ?1",
            [order_id(7).as_slice()],
        )
        .unwrap();
    drop(connection);

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert!(matches!(
        reopened.capacity(conditions()),
        Err(StorageError::CorruptLedger(_))
    ));
    remove_database(&path);
}

#[test]
fn signed_receipt_and_reservation_commit_together_and_survive_restart() {
    let path = database_path("signed-restart");
    let signed;
    {
        let store = SqliteReservationStore::open(&path).unwrap();
        let (reservation, receipt, exposure) = store
            .reserve_signed(
                0,
                conditions(),
                [7; 32],
                [8; 32],
                order_id(8),
                20_000,
                [9; 32],
                &signing_key(),
            )
            .unwrap();
        assert_eq!(reservation.sequence, 1);
        receipt.verify().unwrap();
        exposure.current.verify_first_entry().unwrap();
        assert_eq!(exposure.previous, None);
        signed = receipt;
    }

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert_eq!(reopened.revision().unwrap(), 1);
    assert_eq!(
        reopened.signed_reservation(order_id(8)).unwrap(),
        Some(signed)
    );
    assert_eq!(
        reopened
            .capacity(conditions())
            .unwrap()
            .active_exposure_sats,
        20_000
    );
    remove_database(&path);
}

#[test]
fn signed_exposure_releases_and_restores_atomically_with_order_state() {
    let store = SqliteReservationStore::in_memory().unwrap();
    let key = signing_key();
    let (_, _, first) = store
        .reserve_signed(
            0,
            conditions(),
            [7; 32],
            [8; 32],
            order_id(12),
            20_000,
            [9; 32],
            &key,
        )
        .unwrap();
    assert_eq!(first.current.record.action, ExposureAction::Reserve);
    assert_eq!(first.current.record.active_exposure_after, 20_000);
    assert!(matches!(
        store.reserve(1, conditions(), order_id(15), 10_000),
        Err(StorageError::SignedLogRequiresSignedMutation)
    ));
    assert_eq!(store.revision().unwrap(), 1);

    store
        .apply_event(1, order_id(12), OrderEvent::InvoiceDelivered)
        .unwrap();
    store
        .apply_event(2, order_id(12), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    store
        .apply_event(3, order_id(12), OrderEvent::CancellationRequested)
        .unwrap();
    assert!(matches!(
        store.apply_event(4, order_id(12), OrderEvent::FinalUnpaidConfirmed),
        Err(StorageError::SignedLifecycleRequiresSigner)
    ));
    assert_eq!(store.revision().unwrap(), 4);

    store
        .apply_event_signed(
            4,
            order_id(12),
            OrderEvent::FinalUnpaidConfirmed,
            [8; 32],
            &key,
        )
        .unwrap();
    let released = store.signed_exposure_entry(order_id(12)).unwrap().unwrap();
    assert_eq!(released.current.record.action, ExposureAction::Release);
    assert_eq!(released.current.record.active_exposure_after, 0);
    assert_eq!(released.previous, Some(first.current));
    assert_eq!(
        store.capacity(conditions()).unwrap().active_exposure_sats,
        0
    );

    store
        .apply_event_signed(
            5,
            order_id(12),
            OrderEvent::LatePaymentRestored,
            [8; 32],
            &key,
        )
        .unwrap();
    let restored = store.signed_exposure_entry(order_id(12)).unwrap().unwrap();
    assert_eq!(restored.current.record.action, ExposureAction::Restore);
    assert_eq!(restored.current.record.active_exposure_after, 20_000);
    assert_eq!(restored.previous, Some(released.current));
    assert_eq!(
        store.capacity(conditions()).unwrap().active_exposure_sats,
        20_000
    );
}

#[test]
fn consecutive_signed_orders_return_the_previous_exposure_head() {
    let store = SqliteReservationStore::in_memory().unwrap();
    let key = signing_key();
    let (_, _, first) = store
        .reserve_signed(
            0,
            conditions(),
            [7; 32],
            [8; 32],
            order_id(13),
            20_000,
            [9; 32],
            &key,
        )
        .unwrap();
    let (_, _, second) = store
        .reserve_signed(
            1,
            conditions(),
            [7; 32],
            [8; 32],
            order_id(14),
            20_000,
            [10; 32],
            &key,
        )
        .unwrap();
    second.current.verify_successor_of(&first.current).unwrap();
    assert_eq!(second.previous, Some(first.current));
    assert_eq!(second.current.record.active_exposure_after, 40_000);
    assert_eq!(
        store.capacity(conditions()).unwrap().active_exposure_sats,
        40_000
    );
}

#[test]
fn signed_exposure_insert_failure_rolls_back_reservation_and_receipt() {
    let path = database_path("signed-rollback");
    let store = SqliteReservationStore::open(&path).unwrap();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_signed BEFORE INSERT ON signed_exposure_entries BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
        )
        .unwrap();

    assert!(matches!(
        store.reserve_signed(
            0,
            conditions(),
            [7; 32],
            [8; 32],
            order_id(9),
            20_000,
            [9; 32],
            &signing_key(),
        ),
        Err(StorageError::Database(_))
    ));
    drop(connection);
    drop(store);

    let reopened = SqliteReservationStore::open(&path).unwrap();
    assert_eq!(reopened.revision().unwrap(), 0);
    assert_eq!(
        reopened
            .capacity(conditions())
            .unwrap()
            .active_exposure_sats,
        0
    );
    assert_eq!(reopened.signed_reservation(order_id(9)).unwrap(), None);
    assert_eq!(reopened.signed_exposure_entry(order_id(9)).unwrap(), None);
    remove_database(&path);
}

#[test]
fn signed_reservation_refuses_a_legacy_unsigned_exposure_history() {
    let store = SqliteReservationStore::in_memory().unwrap();
    store
        .reserve(0, conditions(), order_id(10), 10_000)
        .unwrap();
    assert!(matches!(
        store.reserve_signed(
            1,
            conditions(),
            [7; 32],
            [8; 32],
            order_id(11),
            10_000,
            [9; 32],
            &signing_key(),
        ),
        Err(StorageError::CorruptLedger(_))
    ));
}
