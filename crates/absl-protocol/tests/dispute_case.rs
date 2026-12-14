use absl_protocol::dispute_case::{
    DISPUTE_CASE_EVENT_V1_LEN, DisputeCaseActionV1, DisputeCaseEventKind, SignedDisputeCaseEventV1,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(value: u8) -> SecretKey {
    SecretKey::from_slice(&[value; 32]).unwrap()
}

fn xonly(key: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), key))
        .0
        .serialize()
}

#[test]
fn case_event_binds_actor_payload_order_and_service_chain() {
    let actor = secret(31);
    let service = secret(32);
    let action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::Filed,
        [5; 32],
        &actor,
    )
    .unwrap();
    let event =
        SignedDisputeCaseEventV1::append(action, 1, 1_800_000_000, [0; 32], &service).unwrap();
    let encoded = event.encode().unwrap();
    assert_eq!(encoded.len(), DISPUTE_CASE_EVENT_V1_LEN);
    let decoded = SignedDisputeCaseEventV1::decode(&encoded, &xonly(&service)).unwrap();
    assert_eq!(decoded, event);
    assert_ne!(event.event_hash().unwrap(), [0; 32]);
}

#[test]
fn case_event_rejects_tampering_wrong_service_and_invalid_chain_head() {
    let actor = secret(33);
    let service = secret(34);
    let wrong_service = secret(35);
    let action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::EvidenceSubmitted,
        [6; 32],
        &actor,
    )
    .unwrap();
    let event = SignedDisputeCaseEventV1::append(action, 1, 10, [0; 32], &service).unwrap();
    let mut bytes = event.encode().unwrap();
    bytes[200] ^= 1;
    assert!(SignedDisputeCaseEventV1::decode(&bytes, &xonly(&service)).is_err());
    assert!(
        SignedDisputeCaseEventV1::decode(&event.encode().unwrap(), &xonly(&wrong_service)).is_err()
    );

    let action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::ProviderResponse,
        [7; 32],
        &actor,
    )
    .unwrap();
    assert!(SignedDisputeCaseEventV1::append(action, 1, 10, [9; 32], &service).is_err());
}

#[test]
fn case_event_successor_links_prior_event_hash() {
    let actor = secret(36);
    let service = secret(37);
    let first_action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::Filed,
        [8; 32],
        &actor,
    )
    .unwrap();
    let first = SignedDisputeCaseEventV1::append(first_action, 1, 10, [0; 32], &service).unwrap();
    let previous = first.event_hash().unwrap();
    let second_action = DisputeCaseActionV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        DisputeCaseEventKind::EvidenceSubmitted,
        [9; 32],
        &actor,
    )
    .unwrap();
    let second =
        SignedDisputeCaseEventV1::append(second_action, 2, 11, previous, &service).unwrap();
    assert_eq!(second.previous_event_hash, previous);
    assert!(
        SignedDisputeCaseEventV1::append(second.action.clone(), 2, 11, [0; 32], &service).is_err()
    );
}

#[test]
fn case_stall_and_recovery_events_have_distinct_wire_codes() {
    assert_eq!(
        DisputeCaseEventKind::try_from(11).unwrap(),
        DisputeCaseEventKind::CannotProceed
    );
    assert_eq!(
        DisputeCaseEventKind::try_from(12).unwrap(),
        DisputeCaseEventKind::PayoutStuck
    );
    assert_eq!(
        DisputeCaseEventKind::try_from(13).unwrap(),
        DisputeCaseEventKind::ArbitrationResumed
    );
}

#[test]
fn outcome_specific_and_payout_stage_event_codes_round_trip() {
    let kinds = [
        DisputeCaseEventKind::ProvisionalDefault,
        DisputeCaseEventKind::ProvisionalDismissal,
        DisputeCaseEventKind::ProvisionalCure,
        DisputeCaseEventKind::ProvisionalFrivolous,
        DisputeCaseEventKind::FinalDefault,
        DisputeCaseEventKind::FinalDismissal,
        DisputeCaseEventKind::FinalCure,
        DisputeCaseEventKind::FinalFrivolous,
        DisputeCaseEventKind::AppealFinalDefault,
        DisputeCaseEventKind::AppealFinalDismissal,
        DisputeCaseEventKind::AppealFinalCure,
        DisputeCaseEventKind::AppealFinalFrivolous,
        DisputeCaseEventKind::QuietPeriodElapsed,
        DisputeCaseEventKind::CommitteeSpendSigned,
        DisputeCaseEventKind::PayoutBroadcast,
    ];
    for (offset, kind) in kinds.into_iter().enumerate() {
        assert_eq!(
            DisputeCaseEventKind::try_from(offset as u8 + 14).unwrap(),
            kind
        );
    }
}
