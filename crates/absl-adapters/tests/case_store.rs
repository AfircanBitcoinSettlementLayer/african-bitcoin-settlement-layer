use absl_adapters::case_store::{AppendStatus, CaseStoreError, SqliteCaseJournal};
use absl_protocol::dispute_case::{
    DisputeCaseActionV1, DisputeCaseEventKind, SignedDisputeCaseEventV1,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use std::path::PathBuf;

fn secret(n: u8) -> SecretKey {
    SecretKey::from_slice(&[n; 32]).unwrap()
}

fn public(key: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), key))
        .0
        .serialize()
}

fn event(
    actor: &SecretKey,
    service: &SecretKey,
    case_id: [u8; 32],
    order_id: [u8; 32],
    kind: DisputeCaseEventKind,
    sequence: u64,
    appended_at: u64,
    previous: [u8; 32],
) -> SignedDisputeCaseEventV1 {
    let action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        case_id,
        order_id,
        kind,
        [sequence as u8 + 9; 32],
        actor,
    )
    .unwrap();
    SignedDisputeCaseEventV1::append(action, sequence, appended_at, previous, service).unwrap()
}

#[test]
fn journal_appends_replays_and_returns_the_original_receipt_on_retry() {
    let actor = secret(41);
    let service = secret(42);
    let journal = SqliteCaseJournal::in_memory(public(&service)).unwrap();
    let first = event(
        &actor,
        &service,
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::Filed,
        1,
        100,
        [0; 32],
    );
    let appended = journal.append(&first).unwrap();
    assert_eq!(appended.status, AppendStatus::Appended);
    let retry = journal.append(&first).unwrap();
    assert_eq!(retry.status, AppendStatus::AlreadyPresent);
    assert_eq!(retry.event, first);

    let second = event(
        &actor,
        &service,
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::EvidenceSubmitted,
        2,
        101,
        first.event_hash().unwrap(),
    );
    assert_eq!(
        journal.append(&second).unwrap().status,
        AppendStatus::Appended
    );
    let replayed = journal.replay([3; 32]).unwrap();
    assert_eq!(replayed, vec![first, second]);
}

#[test]
fn journal_rejects_wrong_sequence_forked_head_and_second_case_for_order() {
    let actor = secret(43);
    let service = secret(44);
    let journal = SqliteCaseJournal::in_memory(public(&service)).unwrap();
    let first = event(
        &actor,
        &service,
        [5; 32],
        [6; 32],
        DisputeCaseEventKind::Filed,
        1,
        100,
        [0; 32],
    );
    journal.append(&first).unwrap();

    let skipped = event(
        &actor,
        &service,
        [5; 32],
        [6; 32],
        DisputeCaseEventKind::EvidenceSubmitted,
        3,
        102,
        first.event_hash().unwrap(),
    );
    assert!(matches!(
        journal.append(&skipped),
        Err(CaseStoreError::SequenceConflict)
    ));
    let fork = event(
        &actor,
        &service,
        [5; 32],
        [6; 32],
        DisputeCaseEventKind::EvidenceSubmitted,
        2,
        102,
        [99; 32],
    );
    assert!(matches!(
        journal.append(&fork),
        Err(CaseStoreError::PreviousHashMismatch)
    ));

    let duplicate_order = event(
        &actor,
        &service,
        [7; 32],
        [6; 32],
        DisputeCaseEventKind::Filed,
        1,
        103,
        [0; 32],
    );
    assert!(matches!(
        journal.append(&duplicate_order),
        Err(CaseStoreError::CaseOrderConflict)
    ));
}

#[test]
fn journal_reopens_and_verifies_persisted_case_history() {
    let actor = secret(45);
    let service = secret(46);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("case-journal-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let first = event(
        &actor,
        &service,
        [8; 32],
        [9; 32],
        DisputeCaseEventKind::Filed,
        1,
        200,
        [0; 32],
    );
    {
        let journal = SqliteCaseJournal::open(&path, public(&service)).unwrap();
        journal.append(&first).unwrap();
    }
    let reopened = SqliteCaseJournal::open(&path, public(&service)).unwrap();
    assert_eq!(reopened.replay([8; 32]).unwrap(), vec![first]);
    drop(reopened);
    let _ = std::fs::remove_file(path);
}

#[test]
fn journal_rejects_out_of_order_outcomes_and_rebuilds_payout_state() {
    let actor = secret(47);
    let service = secret(48);
    let journal = SqliteCaseJournal::in_memory(public(&service)).unwrap();
    let filed = event(
        &actor,
        &service,
        [10; 32],
        [11; 32],
        DisputeCaseEventKind::Filed,
        1,
        300,
        [0; 32],
    );
    journal.append(&filed).unwrap();

    let premature_final = event(
        &actor,
        &service,
        [10; 32],
        [11; 32],
        DisputeCaseEventKind::FinalDefault,
        2,
        301,
        filed.event_hash().unwrap(),
    );
    assert!(matches!(
        journal.append(&premature_final),
        Err(CaseStoreError::InvalidCaseTransition)
    ));

    let kinds = [
        DisputeCaseEventKind::EvidenceSubmitted,
        DisputeCaseEventKind::VotingOpened,
        DisputeCaseEventKind::ProvisionalDefault,
        DisputeCaseEventKind::FinalDefault,
        DisputeCaseEventKind::PayoutPlanPublished,
        DisputeCaseEventKind::QuietPeriodElapsed,
        DisputeCaseEventKind::CommitteeSpendSigned,
        DisputeCaseEventKind::PayoutBroadcast,
        DisputeCaseEventKind::PayoutConfirmed,
    ];
    let mut previous = filed.event_hash().unwrap();
    for (index, kind) in kinds.into_iter().enumerate() {
        let next = event(
            &actor,
            &service,
            [10; 32],
            [11; 32],
            kind,
            index as u64 + 2,
            301 + index as u64,
            previous,
        );
        journal.append(&next).unwrap();
        previous = next.event_hash().unwrap();
    }
    assert_eq!(journal.replay([10; 32]).unwrap().len(), 10);
}
