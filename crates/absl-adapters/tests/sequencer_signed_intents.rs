use absl_adapters::{
    bitcoin::VerifiedPoolCollateral,
    sequencer::{PayerStanding, QueueReceipt, SequencerStoreError, SqliteSequencerStore},
};
use absl_protocol::{
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_block::PoolBlockDecision,
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

#[test]
fn paid_order_appeal_and_release_are_durable_and_control_capacity() {
    let (store, pool_id) = setup();
    let wallet_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [31; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [32; 32],
        },
        100,
        220,
        &secret(22),
    )
    .unwrap();
    let receipt = store.submit_intent(&wallet_intent, 110).unwrap();
    let accepted = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted.block.entries[0].decision,
        PoolBlockDecision::Accepted
    );
    let paid = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        accepted.block.sequence,
        receipt.queue_sequence,
        [31; 32],
        2_500,
        wallet_intent.request_commitment().unwrap(),
        PoolOrderActionKind::FiatPaid,
        &secret(20),
    )
    .unwrap();
    let paid_event = store.append_order_action(&paid, 200, &secret(21)).unwrap();
    assert_eq!(paid_event.record.event_sequence, 1);

    let fill_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [41; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [42; 32],
        },
        230,
        350,
        &secret(23),
    )
    .unwrap();
    store.submit_intent(&fill_intent, 230).unwrap();
    let filled = store
        .commit_next_block(pool_id, 240, 240, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        filled.block.entries[0].decision,
        PoolBlockDecision::Accepted
    );
    let next_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [43; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [44; 32],
        },
        250,
        370,
        &secret(22),
    )
    .unwrap();
    store.submit_intent(&next_intent, 250).unwrap();
    let still_full = store
        .commit_next_block(pool_id, 300, 300, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        still_full.block.entries[0].decision,
        PoolBlockDecision::RejectedCapacity
    );

    let early_release = store
        .release_due_orders(pool_id, 1_999, &secret(21))
        .unwrap();
    assert!(early_release.is_empty());
    let appeal = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        accepted.block.sequence,
        receipt.queue_sequence,
        [31; 32],
        2_500,
        wallet_intent.request_commitment().unwrap(),
        PoolOrderActionKind::Appeal,
        &secret(22),
    )
    .unwrap();
    // Suspending a payer stops new orders only. It must not take away the
    // payer's right to appeal an order it already paid for.
    store
        .suspend_payer(xonly(&secret(22)), "under-review")
        .unwrap();
    store
        .append_order_action(&appeal, 1_000, &secret(21))
        .unwrap();
    assert!(
        store
            .release_due_orders(pool_id, 10_000, &secret(21))
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.order_events(pool_id, 0).unwrap().len(), 2);
}

#[test]
fn no_appeal_release_is_signed_and_replayed_before_capacity_reuse() {
    let (store, pool_id) = setup();
    let intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [51; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [52; 32],
        },
        100,
        220,
        &secret(22),
    )
    .unwrap();
    let receipt = store.submit_intent(&intent, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    let paid = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        block.block.sequence,
        receipt.queue_sequence,
        [51; 32],
        2_500,
        intent.request_commitment().unwrap(),
        PoolOrderActionKind::FiatPaid,
        &secret(20),
    )
    .unwrap();
    store.append_order_action(&paid, 200, &secret(21)).unwrap();
    let fill = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [61; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [62; 32],
        },
        230,
        350,
        &secret(23),
    )
    .unwrap();
    store.submit_intent(&fill, 230).unwrap();
    let fill_block = store
        .commit_next_block(pool_id, 240, 240, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        fill_block.block.entries[0].decision,
        PoolBlockDecision::Accepted
    );
    let waiting = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [63; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [64; 32],
        },
        250,
        370,
        &secret(22),
    )
    .unwrap();
    store.submit_intent(&waiting, 250).unwrap();
    let rejected = store
        .commit_next_block(pool_id, 300, 300, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        rejected.block.entries[0].decision,
        PoolBlockDecision::RejectedCapacity
    );
    // The window is 30 minutes from the sequencer's FIAT_PAID append time.
    assert!(
        store
            .release_due_orders(pool_id, 1_999, &secret(21))
            .unwrap()
            .is_empty()
    );
    let released = store
        .release_due_orders(pool_id, 2_000, &secret(21))
        .unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].record.action.kind, PoolOrderActionKind::Release);
    let after_release = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [65; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [66; 32],
        },
        2_000,
        2_120,
        &secret(22),
    )
    .unwrap();
    store.submit_intent(&after_release, 2_000).unwrap();
    let admitted = store
        .commit_next_block(pool_id, 2_040, 2_040, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        admitted.block.entries[0].decision,
        PoolBlockDecision::Accepted
    );
    assert_eq!(store.order_events(pool_id, 0).unwrap().len(), 2);
}

fn xonly(key: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), key))
        .0
        .serialize()
}

fn setup() -> (SqliteSequencerStore, [u8; 32]) {
    let sequencer_secret = secret(21);
    let sequencer_key = xonly(&sequencer_secret);
    let store = SqliteSequencerStore::in_memory(sequencer_key).unwrap();
    let outpoints = [PoolOutPointV1 {
        txid: [3; 32],
        vout: 0,
    }];
    let outpoint_set_commitment = PoolRegistrationV1::outpoint_set_commitment(&outpoints).unwrap();
    let provider_key = xonly(&secret(20));
    let chain_genesis_hash = [1; 32];
    let collateral_policy_hash = [2; 32];
    let record = PoolRegistrationV1 {
        chain_genesis_hash,
        pool_id: PoolRegistrationV1::derive_pool_id(
            &chain_genesis_hash,
            &provider_key,
            &collateral_policy_hash,
            &outpoint_set_commitment,
        ),
        provider_key,
        collateral_policy_hash,
        outpoint_set_commitment,
        collateral_verification_ref: [4; 32],
        collateral_sats: 10_000,
        fee_reserve_sats: 0,
        aggregate_cap_sats: 5_000,
        sequencer_key,
        registry_sequence: 1,
        previous_registration_hash: [0; 32],
    };
    let pool_id = record.pool_id;
    let verified = VerifiedPoolCollateral {
        outpoint_set_commitment,
        collateral_sats: 10_000,
        tip_height: 100,
        lowest_confirmation_height: 94,
        tip_hash: [9; 32],
        verification_reference: [4; 32],
    };
    store
        .register_verified_pool(
            SignedPoolRegistrationV1::sign(record, &sequencer_secret).unwrap(),
            &verified,
        )
        .unwrap();
    admit_payer(&store, [1; 32], &secret(22), &sequencer_secret);
    admit_payer(&store, [1; 32], &secret(23), &sequencer_secret);
    (store, pool_id)
}

/// Register `payer_secret`'s key as a payer, admitted by the sequencer key.
fn admit_payer(
    store: &SqliteSequencerStore,
    chain_genesis_hash: [u8; 32],
    payer_secret: &SecretKey,
    sequencer_secret: &SecretKey,
) {
    let key = |secret: &SecretKey| {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
            .0
            .serialize()
    };
    let registration = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash,
            payer_key: key(payer_secret),
            registrar_key: key(sequencer_secret),
            identity_commitment: [0x1d; 32],
            affiliated_provider_key: [0; 32],
            registered_at: 1,
            valid_until: 86_401,
        },
        payer_secret,
        sequencer_secret,
    )
    .unwrap();
    store.register_payer(&registration, 1).unwrap();
}

fn signed_intent(pool_id: [u8; 32], order: u8, nonce: u8) -> SignedOrderIntentV1 {
    SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [order; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [nonce; 32],
        },
        100,
        220,
        &secret(22),
    )
    .unwrap()
}

#[test]
fn signed_intent_admission_is_idempotent_and_rejects_nonce_replay() {
    let (store, pool_id) = setup();
    let original = signed_intent(pool_id, 6, 7);
    let receipt = store.submit_intent(&original, 110).unwrap();
    assert_eq!(
        store.submit_intent(&original, 111).unwrap(),
        QueueReceipt {
            pool_id,
            order_id: [6; 32],
            queue_sequence: receipt.queue_sequence,
        }
    );

    let replay = signed_intent(pool_id, 8, 7);
    assert!(matches!(
        store.submit_intent(&replay, 112),
        Err(SequencerStoreError::ReplayedIntent)
    ));
}

#[test]
fn persisted_collateral_halt_blocks_new_orders_and_queued_block_commit() {
    let (store, pool_id) = setup();
    let queued = signed_intent(pool_id, 91, 92);
    store.submit_intent(&queued, 110).unwrap();

    store
        .halt_pool([1; 32], pool_id, "node_disagreement")
        .unwrap();
    assert!(store.pool_ids().unwrap().is_empty());
    assert!(matches!(
        store.submit_intent(&signed_intent(pool_id, 93, 94), 111),
        Err(SequencerStoreError::PoolHalted)
    ));
    assert!(matches!(
        store.commit_next_block(pool_id, 120, 120, &secret(21)),
        Err(SequencerStoreError::PoolHalted)
    ));
}

#[test]
fn expired_or_unauthorized_intents_never_enter_the_queue() {
    let (store, pool_id) = setup();
    let expired = signed_intent(pool_id, 6, 7);
    assert!(matches!(
        store.submit_intent(&expired, 221),
        Err(SequencerStoreError::InvalidIntent)
    ));

    let mut changed = signed_intent(pool_id, 8, 9);
    changed.intent.sats_amount += 1;
    assert!(matches!(
        store.submit_intent(&changed, 110),
        Err(SequencerStoreError::InvalidIntent)
    ));
    assert_eq!(
        store.pending_order_sequence(pool_id, [6; 32]).unwrap(),
        None
    );
    assert_eq!(
        store.pending_order_sequence(pool_id, [8; 32]).unwrap(),
        None
    );
}

#[test]
fn intent_must_have_one_batch_interval_remaining_when_received() {
    let (store, pool_id) = setup();
    let too_close_to_expiry = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [9; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [10; 32],
        },
        100,
        169,
        &secret(22),
    )
    .unwrap();
    assert!(matches!(
        store.submit_intent(&too_close_to_expiry, 110),
        Err(SequencerStoreError::InvalidIntent)
    ));
}

fn payer_registration(
    payer: u8,
    registrar: u8,
    registered_at: u64,
    valid_until: u64,
) -> SignedPayerRegistrationV1 {
    SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: [1; 32],
            payer_key: xonly(&secret(payer)),
            registrar_key: xonly(&secret(registrar)),
            identity_commitment: [0x1d; 32],
            affiliated_provider_key: [0; 32],
            registered_at,
            valid_until,
        },
        &secret(payer),
        &secret(registrar),
    )
    .unwrap()
}

fn intent_from(pool_id: [u8; 32], payer: u8, order: u8, nonce: u8) -> SignedOrderIntentV1 {
    SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [order; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [nonce; 32],
        },
        100,
        220,
        &secret(payer),
    )
    .unwrap()
}

#[test]
fn an_unregistered_key_cannot_open_an_order() {
    let (store, pool_id) = setup();
    assert!(matches!(
        store.submit_intent(&intent_from(pool_id, 30, 70, 71), 110),
        Err(SequencerStoreError::PayerNotRegistered)
    ));
    assert_eq!(store.payer_status(xonly(&secret(30)), 110).unwrap(), None);
    // Once admitted, the same payer's fresh request is queued.
    store
        .register_payer(&payer_registration(30, 21, 1, 86_401), 105)
        .unwrap();
    store
        .submit_intent(&intent_from(pool_id, 30, 70, 71), 110)
        .unwrap();
}

#[test]
fn only_this_sequencer_can_admit_a_payer() {
    let (store, _) = setup();
    // Signed by some other registrar key.
    assert!(matches!(
        store.register_payer(&payer_registration(30, 29, 1, 86_401), 105),
        Err(SequencerStoreError::InvalidPayerRegistration)
    ));
    // Not yet valid, and already expired.
    assert!(matches!(
        store.register_payer(&payer_registration(30, 21, 200, 86_600), 105),
        Err(SequencerStoreError::InvalidPayerRegistration)
    ));
    assert!(matches!(
        store.register_payer(&payer_registration(30, 21, 1, 100), 105),
        Err(SequencerStoreError::InvalidPayerRegistration)
    ));
    assert_eq!(store.payer_status(xonly(&secret(30)), 105).unwrap(), None);
}

#[test]
fn a_suspended_payer_cannot_open_orders_until_reinstated() {
    let (store, pool_id) = setup();
    let payer_key = xonly(&secret(22));
    store.suspend_payer(payer_key, "false-appeals").unwrap();
    assert_eq!(
        store
            .payer_status(payer_key, 110)
            .unwrap()
            .unwrap()
            .standing,
        PayerStanding::Suspended
    );
    assert!(matches!(
        store.submit_intent(&signed_intent(pool_id, 80, 81), 110),
        Err(SequencerStoreError::PayerSuspended)
    ));
    // Another payer is unaffected.
    store
        .submit_intent(&intent_from(pool_id, 23, 82, 83), 110)
        .unwrap();
    // A renewal does not lift a suspension.
    store
        .register_payer(&payer_registration(22, 21, 1, 90_000), 110)
        .unwrap();
    assert!(matches!(
        store.submit_intent(&signed_intent(pool_id, 80, 81), 110),
        Err(SequencerStoreError::PayerSuspended)
    ));
    store.reinstate_payer(payer_key).unwrap();
    store
        .submit_intent(&signed_intent(pool_id, 80, 81), 110)
        .unwrap();
    assert!(matches!(
        store.suspend_payer(xonly(&secret(31)), "unknown"),
        Err(SequencerStoreError::PayerNotRegistered)
    ));
}

#[test]
fn an_expired_registration_stops_new_orders_and_renewal_must_extend_it() {
    let (store, pool_id) = setup();
    store
        .register_payer(&payer_registration(30, 21, 1, 150), 105)
        .unwrap();
    store
        .submit_intent(&intent_from(pool_id, 30, 90, 91), 110)
        .unwrap();
    assert_eq!(
        store
            .payer_status(xonly(&secret(30)), 151)
            .unwrap()
            .unwrap()
            .standing,
        PayerStanding::Expired
    );
    assert!(matches!(
        store.submit_intent(&intent_from(pool_id, 30, 92, 93), 151),
        Err(SequencerStoreError::PayerNotRegistered)
    ));
    // A "renewal" that does not extend validity is refused; a real one works.
    assert!(matches!(
        store.register_payer(&payer_registration(30, 21, 100, 140), 120),
        Err(SequencerStoreError::InvalidPayerRegistration)
    ));
    store
        .register_payer(&payer_registration(30, 21, 140, 5_000), 151)
        .unwrap();
    store
        .submit_intent(&intent_from(pool_id, 30, 92, 93), 151)
        .unwrap();
    // Re-importing the same record is harmless.
    store
        .register_payer(&payer_registration(30, 21, 140, 5_000), 152)
        .unwrap();
}

#[test]
fn a_payer_registered_for_another_chain_is_not_admitted_here() {
    let (store, pool_id) = setup();
    let other_chain = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: [7; 32],
            payer_key: xonly(&secret(30)),
            registrar_key: xonly(&secret(21)),
            identity_commitment: [0x1d; 32],
            affiliated_provider_key: [0; 32],
            registered_at: 1,
            valid_until: 86_401,
        },
        &secret(30),
        &secret(21),
    )
    .unwrap();
    store.register_payer(&other_chain, 105).unwrap();
    assert!(matches!(
        store.submit_intent(&intent_from(pool_id, 30, 94, 95), 110),
        Err(SequencerStoreError::PayerNotRegistered)
    ));
}

#[test]
fn payer_can_appeal_when_the_provider_never_reports_fiat_paid() {
    let (store, pool_id) = setup();
    // Two 2,500-sat orders fill the 5,000-sat pool.
    let silent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [101; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [102; 32],
        },
        100,
        220,
        &secret(22),
    )
    .unwrap();
    let other = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [103; 32],
            sats_amount: 2_500,
            refund_commitment: [5; 32],
            wallet_nonce: [104; 32],
        },
        100,
        220,
        &secret(23),
    )
    .unwrap();
    let receipt = store.submit_intent(&silent, 110).unwrap();
    store.submit_intent(&other, 110).unwrap();
    let accepted = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    assert!(
        accepted
            .block
            .entries
            .iter()
            .all(|entry| entry.decision == PoolBlockDecision::Accepted)
    );
    let action = |kind, signer: u8| {
        PoolOrderActionV1::sign(
            [1; 32],
            pool_id,
            accepted.block.sequence,
            receipt.queue_sequence,
            [101; 32],
            2_500,
            silent.request_commitment().unwrap(),
            kind,
            &secret(signer),
        )
        .unwrap()
    };
    let appeal = action(PoolOrderActionKind::Appeal, 22);

    // The block committed at 120. The path opens 60 s + 45 min later.
    let opens_at = 120 + 60 + 45 * 60;
    assert!(matches!(
        store.append_order_action(&appeal, opens_at - 1, &secret(21)),
        Err(SequencerStoreError::InvalidLifecycleAction)
    ));
    // Only the payer that opened the order can use it.
    assert!(
        PoolOrderActionV1::sign(
            [1; 32],
            pool_id,
            accepted.block.sequence,
            receipt.queue_sequence,
            [101; 32],
            2_500,
            silent.request_commitment().unwrap(),
            PoolOrderActionKind::Appeal,
            &secret(23),
        )
        .map_or(true, |wrong| store
            .append_order_action(&wrong, opens_at, &secret(21))
            .is_err())
    );
    let event = store
        .append_order_action(&appeal, opens_at, &secret(21))
        .unwrap();
    assert_eq!(event.record.action.kind, PoolOrderActionKind::Appeal);
    assert_eq!(event.record.appended_at, opens_at);

    // After a silent-provider appeal the provider cannot report FIAT_PAID,
    // the payer cannot appeal twice, and no timer releases the order.
    assert!(matches!(
        store.append_order_action(
            &action(PoolOrderActionKind::FiatPaid, 20),
            opens_at + 1,
            &secret(21)
        ),
        Err(SequencerStoreError::InvalidLifecycleAction)
    ));
    assert!(matches!(
        store.append_order_action(&appeal, opens_at + 2, &secret(21)),
        Err(SequencerStoreError::InvalidLifecycleAction)
    ));
    assert!(
        store
            .release_due_orders(pool_id, opens_at + 1_000_000, &secret(21))
            .unwrap()
            .is_empty()
    );

    // The disputed order still holds its full capacity when history is
    // replayed for the next block.
    let late = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [105; 32],
            sats_amount: 1_000,
            refund_commitment: [5; 32],
            wallet_nonce: [106; 32],
        },
        opens_at + 10,
        opens_at + 130,
        &secret(23),
    )
    .unwrap();
    store.submit_intent(&late, opens_at + 10).unwrap();
    let full = store
        .commit_next_block(pool_id, opens_at + 60, opens_at + 60, &secret(21))
        .unwrap()
        .unwrap();
    assert_eq!(
        full.block.entries[0].decision,
        PoolBlockDecision::RejectedCapacity
    );
    assert_eq!(store.order_events(pool_id, 0).unwrap().len(), 1);
}

#[test]
fn a_fiat_paid_report_closes_the_silent_provider_path() {
    let (store, pool_id) = setup();
    let intent = signed_intent(pool_id, 111, 112);
    let receipt = store.submit_intent(&intent, 110).unwrap();
    let accepted = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    let action = |kind, signer: u8| {
        PoolOrderActionV1::sign(
            [1; 32],
            pool_id,
            accepted.block.sequence,
            receipt.queue_sequence,
            [111; 32],
            1_000,
            intent.request_commitment().unwrap(),
            kind,
            &secret(signer),
        )
        .unwrap()
    };
    store
        .append_order_action(&action(PoolOrderActionKind::FiatPaid, 20), 200, &secret(21))
        .unwrap();
    // Once the provider has reported, only the 30-minute window applies:
    // an appeal long after it is late, however much time has passed.
    assert!(matches!(
        store.append_order_action(
            &action(PoolOrderActionKind::Appeal, 22),
            120 + 60 + 45 * 60,
            &secret(21)
        ),
        Err(SequencerStoreError::InvalidLifecycleAction)
    ));
    assert_eq!(
        store
            .release_due_orders(pool_id, 2_000, &secret(21))
            .unwrap()
            .len(),
        1
    );
}
