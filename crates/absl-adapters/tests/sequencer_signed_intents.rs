use absl_adapters::{
    bitcoin::VerifiedPoolCollateral,
    sequencer::{
        PayerStanding, ProviderOrderPackage, QueueReceipt, RelayParty, SequencerStoreError,
        SqliteSequencerStore,
    },
};
use absl_protocol::{
    fiat_offer::{
        DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id, recipient_commitment,
    },
    invoice_binding::{InvoiceBindingV1, SignedInvoiceBindingV1},
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_block::{PoolBlockDecision, SignedPoolBlockV1},
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    relay_access::{RelayAccessV1, SignedRelayAccessV1},
    terms::TermsV2,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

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
    deliver_and_accept(&store, &accepted, &wallet_intent, 22);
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
        &secret(25),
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
    deliver_and_accept(&store, &block, &intent, 22);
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
        &secret(25),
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
    setup_at(None)
}

fn setup_at(path: Option<&std::path::Path>) -> (SqliteSequencerStore, [u8; 32]) {
    setup_with(path, 10_000, 0, 5_000)
}

/// A verified pool with the given collateral, fee reserve and aggregate cap.
fn setup_with(
    path: Option<&std::path::Path>,
    collateral_sats: u64,
    fee_reserve_sats: u64,
    aggregate_cap_sats: u64,
) -> (SqliteSequencerStore, [u8; 32]) {
    let sequencer_secret = secret(21);
    let sequencer_key = xonly(&sequencer_secret);
    let store = match path {
        Some(path) => SqliteSequencerStore::open(path, sequencer_key).unwrap(),
        None => SqliteSequencerStore::in_memory(sequencer_key).unwrap(),
    };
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
        collateral_sats,
        fee_reserve_sats,
        aggregate_cap_sats,
        sequencer_key,
        registry_sequence: 1,
        previous_registration_hash: [0; 32],
    };
    let pool_id = record.pool_id;
    let verified = VerifiedPoolCollateral {
        note_values: Vec::new(),
        note_heights: Vec::new(),
        outpoint_set_commitment,
        collateral_sats,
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
    // A third payer, so tests can offer an order to a pool that two payers
    // have already filled without tripping the per-payer limit.
    admit_payer(&store, [1; 32], &secret(25), &sequencer_secret);
    // The provider is admitted and publishes the rails it pays out on.
    admit_provider_with_rails(&store, &secret(20), &sequencer_secret);
    (store, pool_id)
}

fn admit_provider_with_rails(
    store: &SqliteSequencerStore,
    provider_secret: &SecretKey,
    sequencer_secret: &SecretKey,
) {
    use absl_protocol::{
        committee_seat::{ProviderAdmissionV1, SignedProviderAdmissionV1},
        provider_rails::{ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1},
    };
    store
        .admit_provider(
            &SignedProviderAdmissionV1::sign(
                ProviderAdmissionV1 {
                    chain_genesis_hash: [1; 32],
                    provider_key: xonly(provider_secret),
                    registrar_key: xonly(sequencer_secret),
                    identity_commitment: [0x1d; 32],
                    registered_at: 1,
                    valid_until: 30 * 86_400 + 1,
                },
                provider_secret,
                sequencer_secret,
            )
            .unwrap(),
            50,
        )
        .unwrap();
    let rails = SignedProviderRailsV1::sign(
        ProviderRailsV1 {
            chain_genesis_hash: [1; 32],
            provider_key: xonly(provider_secret),
            sequence: 1,
            issued_at: 50,
            rails: vec![ListedRail {
                name: "mpesa-tz".into(),
                currency: *b"TZS",
                proof: RailProof::OperatorStatement,
            }],
        },
        provider_secret,
    )
    .unwrap();
    assert!(store.publish_provider_rails(&rails, 50).unwrap());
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
            // One business per key in these tests.
            identity_commitment: key(payer_secret),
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
    payer_registration_for(payer, registrar, registered_at, valid_until, None)
}

/// A payer registration under the business `identity` (its own key if none).
fn payer_registration_for(
    payer: u8,
    registrar: u8,
    registered_at: u64,
    valid_until: u64,
    identity: Option<[u8; 32]>,
) -> SignedPayerRegistrationV1 {
    SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: [1; 32],
            payer_key: xonly(&secret(payer)),
            registrar_key: xonly(&secret(registrar)),
            identity_commitment: identity.unwrap_or_else(|| xonly(&secret(payer))),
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
            identity_commitment: xonly(&secret(30)),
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
    let opens_at = 120 + 600 + 45 * 60;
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
        &secret(25),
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
    deliver_and_accept(&store, &accepted, &intent, 22);
    store
        .append_order_action(&action(PoolOrderActionKind::FiatPaid, 20), 200, &secret(21))
        .unwrap();
    // Once the provider has reported, only the 30-minute window applies:
    // an appeal long after it is late, however much time has passed.
    assert!(matches!(
        store.append_order_action(
            &action(PoolOrderActionKind::Appeal, 22),
            120 + 600 + 45 * 60,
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

/// The provider's private package for an accepted order, as the provider
/// (key 20) would build it at time 130: invoice Terms, the signed invoice
/// binding, and the signed fiat offer.
/// The secret only the provider's Lightning node knows for the test invoice.
const PREIMAGE: [u8; 32] = [7; 32];

fn payment_hash() -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(PREIMAGE).into()
}

/// A real, signed Signet invoice that says what the Terms say.
fn invoice_for(terms: &TermsV2) -> String {
    invoice_with(
        terms,
        absl_adapters::bolt11::InvoiceNetwork::Signet,
        terms.sats_amount,
        3,
    )
}

/// A real, signed invoice for these Terms' payment hash and times, on any
/// network and for any amount. `nonce` only makes the string different.
fn invoice_with(
    terms: &TermsV2,
    network: absl_adapters::bolt11::InvoiceNetwork,
    sats: u64,
    nonce: u8,
) -> String {
    absl_adapters::bolt11::sign_invoice(
        network,
        sats,
        terms.invoice_created_at,
        u32::try_from(terms.invoice_expiry - terms.invoice_created_at).unwrap(),
        terms.invoice_payment_hash,
        [nonce; 32],
        "ABSL test order",
        &secret(24),
    )
    .unwrap()
    .bolt11
}

fn provider_package(
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
) -> ProviderOrderPackage {
    let provider_secret = secret(20);
    let provider_key = xonly(&provider_secret);
    let order = &intent.intent;
    let entry = block
        .block
        .entries
        .iter()
        .find(|entry| entry.order_id == order.order_id)
        .unwrap();
    let terms = TermsV2 {
        chain_genesis_hash: order.chain_genesis_hash,
        order_id: order.order_id,
        invoice_payment_hash: payment_hash(),
        sats_amount: order.sats_amount,
        invoice_created_at: 130,
        invoice_expiry: 180,
        window_seconds: 900,
        refund_onchain_commit: order.refund_commitment,
        collateral_set_hash: order.pool_id,
        collateral_policy_hash: [2; 32],
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &secret(24)).serialize(),
        parameter_set_hash: [9; 32],
    };
    let binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: order.chain_genesis_hash,
            pool_id: order.pool_id,
            accepted_block_hash: block.block.block_hash().unwrap(),
            block_sequence: block.block.sequence,
            queue_sequence: entry.queue_sequence,
            order_id: order.order_id,
            sats_amount: order.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key,
        },
        &provider_secret,
    )
    .unwrap();
    let rail = rail_id("mpesa-tz").unwrap();
    let offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            chain_genesis_hash: order.chain_genesis_hash,
            pool_id: order.pool_id,
            order_id: order.order_id,
            sats_amount: order.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key,
            payer_key: intent.wallet_key,
            currency: *b"TZS",
            local_amount_minor: 150_000,
            rail_id: rail,
            delivery_kind: DeliveryKind::Money,
            delivery_class: DeliveryClass::Fast,
            delivery_window_seconds: 900,
            recipient_commitment: recipient_commitment(&rail, &[0x5a; 32], b"+255700000001")
                .unwrap(),
            issued_at: 130,
            expires_at: 180,
        },
        &provider_secret,
    )
    .unwrap();
    ProviderOrderPackage {
        bolt11: invoice_for(&terms),
        terms,
        binding,
        offer,
    }
}

/// Run the private relay steps for an accepted order: the provider delivers
/// its package at 130 and the payer countersigns the offer at 135.
fn deliver_and_accept(
    store: &SqliteSequencerStore,
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
    payer: u8,
) {
    let package = provider_package(block, intent);
    let order = &intent.intent;
    store
        .deliver_order_package(order.pool_id, order.order_id, &package, 130)
        .unwrap();
    let accepted = package.offer.accept(&secret(payer), 135).unwrap();
    store
        .accept_order_offer(order.pool_id, order.order_id, &accepted, 135)
        .unwrap();
}

fn relay_access(pool_id: [u8; 32], order: u8, party: u8, issued_at: u64) -> SignedRelayAccessV1 {
    SignedRelayAccessV1::sign(
        RelayAccessV1 {
            pool_id,
            order_id: [order; 32],
            party_key: xonly(&secret(party)),
            issued_at,
        },
        &secret(party),
    )
    .unwrap()
}

fn paid_action(
    block: &SignedPoolBlockV1,
    receipt: &QueueReceipt,
    intent: &SignedOrderIntentV1,
) -> PoolOrderActionV1 {
    PoolOrderActionV1::sign(
        intent.intent.chain_genesis_hash,
        intent.intent.pool_id,
        block.block.sequence,
        receipt.queue_sequence,
        intent.intent.order_id,
        intent.intent.sats_amount,
        intent.request_commitment().unwrap(),
        PoolOrderActionKind::FiatPaid,
        &secret(20),
    )
    .unwrap()
}

#[test]
fn fiat_paid_is_refused_until_the_payer_accepts_the_relayed_offer() {
    let (store, pool_id) = setup();
    let intent = signed_intent(pool_id, 121, 122);
    let receipt = store.submit_intent(&intent, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    let paid = paid_action(&block, &receipt, &intent);

    // Nothing relayed yet: the provider has no promise to report against.
    assert!(matches!(
        store.append_order_action(&paid, 125, &secret(21)),
        Err(SequencerStoreError::FiatOfferNotAccepted)
    ));
    // The payer cannot accept an offer the provider has not delivered.
    let package = provider_package(&block, &intent);
    let accepted = package.offer.clone().accept(&secret(22), 135).unwrap();
    assert!(matches!(
        store.accept_order_offer(pool_id, [121; 32], &accepted, 135),
        Err(SequencerStoreError::OrderPackageNotDelivered)
    ));
    // Delivered but not yet accepted: still refused.
    store
        .deliver_order_package(pool_id, [121; 32], &package, 130)
        .unwrap();
    assert!(matches!(
        store.append_order_action(&paid, 140, &secret(21)),
        Err(SequencerStoreError::FiatOfferNotAccepted)
    ));
    // Accepted: the report is appended and starts the appeal window.
    store
        .accept_order_offer(pool_id, [121; 32], &accepted, 135)
        .unwrap();
    let event = store.append_order_action(&paid, 200, &secret(21)).unwrap();
    assert_eq!(event.record.action.kind, PoolOrderActionKind::FiatPaid);
}

#[test]
fn relay_rejects_packages_that_do_not_match_the_accepted_order() {
    let (store, pool_id) = setup();
    let intent = signed_intent(pool_id, 131, 132);
    let other = intent_from(pool_id, 23, 133, 134);
    store.submit_intent(&intent, 110).unwrap();
    store.submit_intent(&other, 110).unwrap();

    // Not yet in a block: there is nothing to deliver against.
    let early = store.commit_next_block(pool_id, 120, 120, &secret(21));
    let block = early.unwrap().unwrap();
    let package = provider_package(&block, &intent);

    // A package built for another order in the same block.
    let wrong_order = provider_package(&block, &other);
    assert!(matches!(
        store.deliver_order_package(pool_id, [131; 32], &wrong_order, 130),
        Err(SequencerStoreError::InvalidOrderPackage)
    ));
    // An unknown order.
    assert!(matches!(
        store.deliver_order_package(pool_id, [99; 32], &package, 130),
        Err(SequencerStoreError::OrderNotAccepted)
    ));
    // A different local amount than the signed offer: the signature fails.
    let mut tampered = package.clone();
    tampered.offer.offer.local_amount_minor += 1;
    assert!(matches!(
        store.deliver_order_package(pool_id, [131; 32], &tampered, 130),
        Err(SequencerStoreError::InvalidOrderPackage)
    ));
    // Terms that do not match the signed binding.
    let mut wrong_terms = package.clone();
    wrong_terms.terms.invoice_payment_hash = [0x77; 32];
    assert!(matches!(
        store.deliver_order_package(pool_id, [131; 32], &wrong_terms, 130),
        Err(SequencerStoreError::InvalidOrderPackage)
    ));
    // The relay reads the invoice itself. Refused: no invoice, text that is
    // not an invoice, a real invoice for another amount than the Terms say,
    // and a real invoice for another network.
    use absl_adapters::bolt11::InvoiceNetwork;
    let sats = package.terms.sats_amount;
    for bad in [
        String::new(),
        "lntb-test-invoice".to_owned(),
        invoice_with(&package.terms, InvoiceNetwork::Signet, sats + 1, 3),
        invoice_with(&package.terms, InvoiceNetwork::Mainnet, sats, 3),
    ] {
        let mut wrong_invoice = package.clone();
        wrong_invoice.bolt11 = bad;
        assert!(matches!(
            store.deliver_order_package(pool_id, [131; 32], &wrong_invoice, 130),
            Err(SequencerStoreError::InvalidOrderPackage)
        ));
    }
    // Nothing can be proven paid before the package is in.
    assert!(matches!(
        store.record_payment_preimage(pool_id, [131; 32], PREIMAGE, 130),
        Err(SequencerStoreError::OrderPackageNotDelivered)
    ));
    // Too late: the offer and invoice have lapsed.
    assert!(matches!(
        store.deliver_order_package(pool_id, [131; 32], &package, 181),
        Err(SequencerStoreError::FiatOfferExpired)
    ));

    // The real package is stored once. An exact retry is fine; a second,
    // different package for the same order is refused.
    store
        .deliver_order_package(pool_id, [131; 32], &package, 130)
        .unwrap();
    store
        .deliver_order_package(pool_id, [131; 32], &package, 131)
        .unwrap();
    let mut second = package.clone();
    second.bolt11 = invoice_with(&package.terms, InvoiceNetwork::Signet, sats, 4);
    assert_ne!(second.bolt11, package.bolt11);
    assert!(matches!(
        store.deliver_order_package(pool_id, [131; 32], &second, 132),
        Err(SequencerStoreError::OrderPackageAlreadyDelivered)
    ));

    // Proof of payment. Only the preimage of the invoice's payment hash is
    // accepted, from anyone, and it is recorded once.
    assert!(store.payment_proof(pool_id, [131; 32]).unwrap().is_none());
    assert!(matches!(
        store.record_payment_preimage(pool_id, [131; 32], [9; 32], 133),
        Err(SequencerStoreError::InvalidPaymentPreimage)
    ));
    assert!(matches!(
        store.record_payment_preimage(pool_id, [99; 32], PREIMAGE, 133),
        Err(SequencerStoreError::OrderNotAccepted)
    ));
    let proof = store
        .record_payment_preimage(pool_id, [131; 32], PREIMAGE, 133)
        .unwrap();
    assert_eq!(
        (proof.payment_hash, proof.preimage, proof.recorded_at),
        (payment_hash(), PREIMAGE, 133)
    );
    // Handed in again later: still the first record.
    let again = store
        .record_payment_preimage(pool_id, [131; 32], PREIMAGE, 500)
        .unwrap();
    assert_eq!(again, proof);
    assert_eq!(
        store.payment_proof(pool_id, [131; 32]).unwrap(),
        Some(proof)
    );

    // Only the payer named in the offer can accept, and only in time.
    assert!(package.offer.clone().accept(&secret(23), 135).is_err());
    let accepted = package.offer.clone().accept(&secret(22), 135).unwrap();
    assert!(matches!(
        store.accept_order_offer(pool_id, [131; 32], &accepted, 181),
        Err(SequencerStoreError::FiatOfferExpired)
    ));
    // An acceptance of some other offer is not an acceptance of this one.
    let other_package = provider_package(&block, &other);
    store
        .deliver_order_package(pool_id, [133; 32], &other_package, 130)
        .unwrap();
    let other_accepted = other_package.offer.accept(&secret(23), 135).unwrap();
    assert!(matches!(
        store.accept_order_offer(pool_id, [131; 32], &other_accepted, 135),
        Err(SequencerStoreError::InvalidOrderPackage)
    ));
    store
        .accept_order_offer(pool_id, [131; 32], &accepted, 135)
        .unwrap();
    store
        .accept_order_offer(pool_id, [131; 32], &accepted, 136)
        .unwrap();
}

#[test]
fn relay_reads_are_limited_to_the_two_parties_and_survive_reopen() {
    let directory = std::env::temp_dir().join(format!("absl-relay-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("sequencer.sqlite");
    let _ = std::fs::remove_file(&path);
    let pool_id;
    let intent;
    let package;
    {
        let (memory_setup, id) = setup_at(Some(&path));
        pool_id = id;
        intent = signed_intent(pool_id, 141, 142);
        memory_setup.submit_intent(&intent, 110).unwrap();

        // Queued but not in a block: no party can read anything yet.
        assert!(matches!(
            memory_setup.relayed_order(&relay_access(pool_id, 141, 22, 115), 115),
            Err(SequencerStoreError::OrderNotAccepted)
        ));
        let block = memory_setup
            .commit_next_block(pool_id, 120, 120, &secret(21))
            .unwrap()
            .unwrap();

        // The provider reads the full signed intent to build its Terms.
        let (party, order) = memory_setup
            .relayed_order(&relay_access(pool_id, 141, 20, 125), 125)
            .unwrap();
        assert_eq!(party, RelayParty::Provider);
        assert_eq!(order.intent, intent);
        assert!(order.package.is_none() && order.accepted_offer.is_none());

        package = provider_package(&block, &intent);
        memory_setup
            .deliver_order_package(pool_id, [141; 32], &package, 130)
            .unwrap();
        let accepted = package.offer.clone().accept(&secret(22), 135).unwrap();
        memory_setup
            .accept_order_offer(pool_id, [141; 32], &accepted, 135)
            .unwrap();
    }

    let store = SqliteSequencerStore::open(&path, xonly(&secret(21))).unwrap();
    // The payer reads back exactly what the provider delivered.
    let (party, order) = store
        .relayed_order(&relay_access(pool_id, 141, 22, 140), 140)
        .unwrap();
    assert_eq!(party, RelayParty::Payer);
    let relayed = order.package.unwrap();
    assert_eq!(relayed.bolt11, package.bolt11);
    assert_eq!(relayed.terms, package.terms);
    assert_eq!(relayed.binding, package.binding);
    assert_eq!(relayed.offer, package.offer);
    assert_eq!(order.accepted_at, Some(135));
    assert_eq!(order.accepted_offer.unwrap().signed, package.offer);

    // Another registered payer is not a party to this order.
    assert!(matches!(
        store.relayed_order(&relay_access(pool_id, 141, 23, 140), 140),
        Err(SequencerStoreError::RelayAccessDenied)
    ));
    // A stale request, or one signed for a different order, is refused.
    assert!(matches!(
        store.relayed_order(&relay_access(pool_id, 141, 22, 140), 201),
        Err(SequencerStoreError::RelayAccessDenied)
    ));
    let mut wrong_order = relay_access(pool_id, 141, 22, 140);
    wrong_order.access.order_id = [142; 32];
    assert!(matches!(
        store.relayed_order(&wrong_order, 140),
        Err(SequencerStoreError::RelayAccessDenied)
    ));
    drop(store);
    let _ = std::fs::remove_dir_all(&directory);
}

fn intent_at(
    pool_id: [u8; 32],
    payer: u8,
    order: u8,
    sats_amount: u64,
    issued_at: u64,
) -> SignedOrderIntentV1 {
    SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            order_id: [order; 32],
            sats_amount,
            refund_commitment: [5; 32],
            wallet_nonce: [order.wrapping_add(50); 32],
        },
        issued_at,
        issued_at + 120,
        &secret(payer),
    )
    .unwrap()
}

fn payer_block(
    pool_id: [u8; 32],
    provider: u8,
    payer: u8,
    blocked: bool,
    issued_at: u64,
) -> absl_protocol::payer_block::SignedPayerBlockV1 {
    absl_protocol::payer_block::SignedPayerBlockV1::sign(
        absl_protocol::payer_block::PayerBlockV1 {
            chain_genesis_hash: [1; 32],
            pool_id,
            provider_key: xonly(&secret(provider)),
            payer_key: xonly(&secret(payer)),
            blocked,
            issued_at,
        },
        &secret(provider),
    )
    .unwrap()
}

#[test]
fn one_business_with_several_keys_has_one_limit() {
    // Net base 10,000 sats: a business may have 2,500 queued and open, however
    // many keys it uses. The registrar gives all its keys one identity.
    let (store, pool_id) = setup();
    for payer in [40, 41] {
        store
            .register_payer(
                &payer_registration_for(payer, 21, 1, 86_401, Some([0x42; 32])),
                105,
            )
            .unwrap();
    }
    store
        .submit_intent(&intent_at(pool_id, 40, 161, 2_000, 100), 110)
        .unwrap();
    // The second key of the same business gets only what is left.
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 41, 162, 501, 100), 110),
        Err(SequencerStoreError::PayerExposureLimit)
    ));
    store
        .submit_intent(&intent_at(pool_id, 41, 163, 500, 100), 110)
        .unwrap();
    // Another business still has its own limit.
    store
        .submit_intent(&intent_at(pool_id, 22, 164, 2_500, 100), 110)
        .unwrap();
    // A key cannot be moved to another business by renewing it.
    assert!(matches!(
        store.register_payer(
            &payer_registration_for(41, 21, 2, 86_402, Some([0x43; 32])),
            106,
        ),
        Err(SequencerStoreError::InvalidPayerRegistration)
    ));
}

#[test]
fn one_payer_cannot_hold_more_than_a_quarter_of_the_net_base() {
    // Net base 10,000 sats, so each payer may have 2,500 queued and open.
    let (store, pool_id) = setup();
    let first = intent_at(pool_id, 22, 151, 1_500, 100);
    let receipt = store.submit_intent(&first, 110).unwrap();
    store
        .submit_intent(&intent_at(pool_id, 22, 152, 1_000, 100), 110)
        .unwrap();
    // Queued orders count: a third order would take the payer to 2,501.
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 153, 1, 100), 110),
        Err(SequencerStoreError::PayerExposureLimit)
    ));
    // An exact retry of an order already queued is not a new order.
    assert_eq!(store.submit_intent(&first, 111).unwrap(), receipt);
    // The limit is per business: another payer still has its own 2,500.
    store
        .submit_intent(&intent_at(pool_id, 23, 154, 2_500, 100), 110)
        .unwrap();
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 25, 155, 2_501, 100), 110),
        Err(SequencerStoreError::PayerExposureLimit)
    ));

    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    // Accepted and open: still counted.
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 156, 1, 130), 130),
        Err(SequencerStoreError::PayerExposureLimit)
    ));

    // The 1,500-sat order is delivered and released with no appeal. Only then
    // does that part of the payer's limit come back.
    deliver_and_accept(&store, &block, &first, 22);
    store
        .append_order_action(&paid_action(&block, &receipt, &first), 200, &secret(21))
        .unwrap();
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 157, 1, 210), 210),
        Err(SequencerStoreError::PayerExposureLimit)
    ));
    assert_eq!(
        store
            .release_due_orders(pool_id, 2_000, &secret(21))
            .unwrap()
            .len(),
        1
    );
    store
        .submit_intent(&intent_at(pool_id, 22, 158, 1_500, 2_010), 2_010)
        .unwrap();
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 159, 1, 2_010), 2_010),
        Err(SequencerStoreError::PayerExposureLimit)
    ));
}

#[test]
fn an_appealed_order_keeps_counting_against_its_payer() {
    let (store, pool_id) = setup();
    let intent = intent_at(pool_id, 22, 161, 2_500, 100);
    let receipt = store.submit_intent(&intent, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    deliver_and_accept(&store, &block, &intent, 22);
    store
        .append_order_action(&paid_action(&block, &receipt, &intent), 200, &secret(21))
        .unwrap();
    let appeal = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        block.block.sequence,
        receipt.queue_sequence,
        [161; 32],
        2_500,
        intent.request_commitment().unwrap(),
        PoolOrderActionKind::Appeal,
        &secret(22),
    )
    .unwrap();
    store
        .append_order_action(&appeal, 300, &secret(21))
        .unwrap();
    assert!(
        store
            .release_due_orders(pool_id, 3_000, &secret(21))
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 162, 1, 3_000), 3_000),
        Err(SequencerStoreError::PayerExposureLimit)
    ));
}

#[test]
fn a_provider_can_block_a_payer_from_its_own_pool_only() {
    let (store, pool_id) = setup();
    // An order the payer opened before the block.
    let earlier = intent_at(pool_id, 22, 171, 1_000, 100);
    let receipt = store.submit_intent(&earlier, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();

    // Only this pool's provider can issue a block.
    assert!(matches!(
        store.set_payer_block(&payer_block(pool_id, 23, 22, true, 125), 125),
        Err(SequencerStoreError::InvalidPayerBlock)
    ));
    assert!(matches!(
        store.set_payer_block(&payer_block([77; 32], 20, 22, true, 125), 125),
        Err(SequencerStoreError::UnknownPool)
    ));
    // Not from the future.
    assert!(matches!(
        store.set_payer_block(&payer_block(pool_id, 20, 22, true, 500), 125),
        Err(SequencerStoreError::InvalidPayerBlock)
    ));
    assert!(
        store
            .payer_block(pool_id, xonly(&secret(22)))
            .unwrap()
            .is_none()
    );

    let blocked = payer_block(pool_id, 20, 22, true, 125);
    store.set_payer_block(&blocked, 125).unwrap();
    store.set_payer_block(&blocked, 126).unwrap(); // exact retry
    assert!(
        store
            .payer_block(pool_id, xonly(&secret(22)))
            .unwrap()
            .unwrap()
            .record
            .blocked
    );

    // New orders from that payer are refused; other payers are untouched, and
    // the payer stays registered and active on the network.
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 22, 172, 500, 130), 130),
        Err(SequencerStoreError::PayerBlockedByProvider)
    ));
    store
        .submit_intent(&intent_at(pool_id, 23, 173, 500, 130), 130)
        .unwrap();
    assert_eq!(
        store
            .payer_status(xonly(&secret(22)), 130)
            .unwrap()
            .unwrap()
            .standing,
        PayerStanding::Active
    );

    // The order opened before the block keeps every protection: the payer can
    // still accept the offer and still appeal.
    deliver_and_accept(&store, &block, &earlier, 22);
    store
        .append_order_action(&paid_action(&block, &receipt, &earlier), 200, &secret(21))
        .unwrap();
    let appeal = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        block.block.sequence,
        receipt.queue_sequence,
        [171; 32],
        1_000,
        earlier.request_commitment().unwrap(),
        PoolOrderActionKind::Appeal,
        &secret(22),
    )
    .unwrap();
    store
        .append_order_action(&appeal, 300, &secret(21))
        .unwrap();

    // An older "unblock" cannot be replayed over the block. A newer one lifts it.
    assert!(matches!(
        store.set_payer_block(&payer_block(pool_id, 20, 22, false, 124), 400),
        Err(SequencerStoreError::StalePayerBlock)
    ));
    store
        .set_payer_block(&payer_block(pool_id, 20, 22, false, 400), 400)
        .unwrap();
    store
        .submit_intent(&intent_at(pool_id, 22, 174, 500, 410), 410)
        .unwrap();
}

#[test]
fn pool_status_reports_cover_and_track_record() {
    let (store, pool_id) = setup();
    assert!(store.pool_status([77; 32], 100).unwrap().is_none());
    let fresh = store.pool_status(pool_id, 2_000).unwrap().unwrap();
    assert_eq!(
        (
            fresh.collateral_sats,
            fresh.net_base_sats,
            fresh.aggregate_cap_sats
        ),
        (10_000, 10_000, 5_000)
    );
    assert_eq!(fresh.payer_cap_sats, 2_500);
    assert!(fresh.covered && fresh.collateral_verified && !fresh.halted);
    assert_eq!(fresh.no_appeal_rate_bps, None);

    // Three accepted orders: one released clean, one appealed, one still open.
    let clean = intent_at(pool_id, 22, 181, 1_000, 100);
    let disputed = intent_at(pool_id, 23, 182, 1_500, 100);
    let open = intent_at(pool_id, 25, 183, 2_000, 100);
    let clean_receipt = store.submit_intent(&clean, 110).unwrap();
    let disputed_receipt = store.submit_intent(&disputed, 110).unwrap();
    store.submit_intent(&open, 110).unwrap();
    let queued = store.pool_status(pool_id, 2_000).unwrap().unwrap();
    assert_eq!((queued.queued_sats, queued.open_exposure_sats), (4_500, 0));

    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    deliver_and_accept(&store, &block, &clean, 22);
    deliver_and_accept(&store, &block, &disputed, 23);
    store
        .append_order_action(
            &paid_action(&block, &clean_receipt, &clean),
            200,
            &secret(21),
        )
        .unwrap();
    store
        .append_order_action(
            &paid_action(&block, &disputed_receipt, &disputed),
            200,
            &secret(21),
        )
        .unwrap();
    let appeal = PoolOrderActionV1::sign(
        [1; 32],
        pool_id,
        block.block.sequence,
        disputed_receipt.queue_sequence,
        [182; 32],
        1_500,
        disputed.request_commitment().unwrap(),
        PoolOrderActionKind::Appeal,
        &secret(23),
    )
    .unwrap();
    store
        .append_order_action(&appeal, 300, &secret(21))
        .unwrap();
    store
        .release_due_orders(pool_id, 2_000, &secret(21))
        .unwrap();

    let status = store.pool_status(pool_id, 2_000).unwrap().unwrap();
    assert_eq!(status.orders_accepted, 3);
    assert_eq!(status.orders_closed_without_appeal, 1);
    assert_eq!(status.orders_appealed, 1);
    assert_eq!(status.orders_open, 1);
    // The released order no longer counts; the appealed and open ones do.
    assert_eq!((status.queued_sats, status.open_exposure_sats), (0, 3_500));
    assert_eq!(status.no_appeal_rate_bps, Some(5_000));
    assert!(status.covered);

    // A halted pool is never reported as covered.
    store.halt_pool([1; 32], pool_id, "test_halt").unwrap();
    let halted = store.pool_status(pool_id, 2_000).unwrap().unwrap();
    assert!(halted.halted && !halted.covered);
}

#[test]
fn fee_gauge_limits_new_orders_to_what_the_reserve_can_refund() {
    use absl_adapters::sequencer::FeeGaugeState;
    // Collateral 375,000 with 75,000 set aside for miner fees.
    let (store, pool_id) = setup_with(None, 375_000, 75_000, 150_000);
    let before = store.pool_status(pool_id, 100).unwrap().unwrap();
    assert_eq!(before.fee_gauge.state, FeeGaugeState::NotObserved);
    assert_eq!(before.net_base_sats, 300_000);

    // A zero feerate is not a reading.
    assert!(matches!(
        store.record_feerate([1; 32], 0, 900, 105),
        Err(SequencerStoreError::InvalidFeeObservation)
    ));
    // At 20 sat/vB the 100 sat/vB ceiling decides. One open order needs two
    // payout transactions' worth: 100 x (660 + 43) = 70,300 sats. It fits.
    store.record_feerate([1; 32], 20, 900, 105).unwrap();
    store
        .submit_intent(&intent_at(pool_id, 22, 191, 1_000, 100), 110)
        .unwrap();
    let one = store.pool_status(pool_id, 110).unwrap().unwrap();
    assert_eq!(one.fee_gauge.state, FeeGaugeState::Sufficient);
    assert_eq!(one.fee_gauge.required_reserve_sats, Some(70_300));
    assert!(one.covered);
    // A second order adds one refund output: 74,600 sats. It fits.
    store
        .submit_intent(&intent_at(pool_id, 23, 192, 1_000, 100), 111)
        .unwrap();
    // A third would need 78,900 sats: refused, whichever payer sends it.
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 25, 193, 1_000, 100), 112),
        Err(SequencerStoreError::FeeReserveInsufficient)
    ));

    // Fees rise to 60 sat/vB, above half the ceiling, so twice the reading
    // decides: 2 x 60 x 746 = 89,520 sats. The orders already in keep their
    // protection, but the pool is no longer reported as covered.
    store.record_feerate([1; 32], 60, 901, 115).unwrap();
    let short = store.pool_status(pool_id, 116).unwrap().unwrap();
    assert_eq!(short.fee_gauge.state, FeeGaugeState::Short);
    assert_eq!(short.fee_gauge.required_reserve_sats, Some(89_520));
    assert!(!short.covered);
    // An older reading never replaces a newer one.
    store.record_feerate([1; 32], 1, 899, 114).unwrap();
    assert_eq!(
        store
            .pool_status(pool_id, 116)
            .unwrap()
            .unwrap()
            .fee_gauge
            .feerate_sat_per_vb,
        Some(60)
    );

    // Fees fall to 5 sat/vB: covered again at the ceiling amount.
    store.record_feerate([1; 32], 5, 902, 120).unwrap();
    let calm = store.pool_status(pool_id, 121).unwrap().unwrap();
    assert_eq!(calm.fee_gauge.state, FeeGaugeState::Sufficient);
    assert_eq!(calm.fee_gauge.required_reserve_sats, Some(74_600));
    assert!(calm.covered);

    // A reading for another chain does not apply here, and a reading more
    // than an hour old stops new orders until the monitor reports again.
    store.record_feerate([8; 32], 500, 902, 121).unwrap();
    let stale_at = 120 + 3_601;
    let stale = store.pool_status(pool_id, stale_at).unwrap().unwrap();
    assert_eq!(stale.fee_gauge.state, FeeGaugeState::Stale);
    assert!(!stale.covered);
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 25, 193, 1_000, stale_at - 1), stale_at),
        Err(SequencerStoreError::FeeObservationStale)
    ));
    // With a fresh reading the stale refusal goes, and the reserve decides.
    store.record_feerate([1; 32], 5, 930, stale_at).unwrap();
    assert!(matches!(
        store.submit_intent(&intent_at(pool_id, 25, 193, 1_000, stale_at - 1), stale_at),
        Err(SequencerStoreError::FeeReserveInsufficient)
    ));
}

#[test]
fn an_order_can_only_use_a_rail_its_provider_listed_with_a_proof() {
    use absl_protocol::provider_rails::{
        ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1,
    };
    let (store, pool_id) = setup();
    let intent = signed_intent(pool_id, 131, 132);
    store.submit_intent(&intent, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &secret(21))
        .unwrap()
        .unwrap();
    // The package's offer pays out on mpesa-tz in TZS.
    let package = provider_package(&block, &intent);
    let list = |sequence: u64, rails: Vec<(&str, [u8; 3], RailProof)>, issued_at: u64| {
        SignedProviderRailsV1::sign(
            ProviderRailsV1 {
                chain_genesis_hash: [1; 32],
                provider_key: xonly(&secret(20)),
                sequence,
                issued_at,
                rails: rails
                    .into_iter()
                    .map(|(name, currency, proof)| ListedRail {
                        name: name.into(),
                        currency,
                        proof,
                    })
                    .collect(),
            },
            &secret(20),
        )
        .unwrap()
    };
    let deliver = || store.deliver_order_package(pool_id, [131; 32], &package, 130);

    // The fixture listed mpesa-tz. The provider replaces the list with one
    // that does not have it: the order's rail is no longer offered.
    assert!(
        store
            .publish_provider_rails(
                &list(
                    2,
                    vec![("tigopesa-tz", *b"TZS", RailProof::OperatorStatement)],
                    60
                ),
                60
            )
            .unwrap()
    );
    assert!(matches!(deliver(), Err(SequencerStoreError::RailNotListed)));
    // An old list cannot be replayed to bring the rail back.
    assert!(matches!(
        store.publish_provider_rails(
            &list(
                1,
                vec![("mpesa-tz", *b"TZS", RailProof::OperatorStatement)],
                70
            ),
            70
        ),
        Err(SequencerStoreError::StaleProviderRails)
    ));
    // Listed in another currency is not the same rail.
    store
        .publish_provider_rails(
            &list(
                3,
                vec![("mpesa-tz", *b"KES", RailProof::OperatorStatement)],
                80,
            ),
            80,
        )
        .unwrap();
    assert!(matches!(deliver(), Err(SequencerStoreError::RailNotListed)));
    // A list dated in the future, or signed for someone not admitted, is
    // refused.
    assert!(matches!(
        store.publish_provider_rails(
            &list(
                4,
                vec![("mpesa-tz", *b"TZS", RailProof::OperatorStatement)],
                1_000
            ),
            80
        ),
        Err(SequencerStoreError::InvalidProviderRails)
    ));
    let stranger = SignedProviderRailsV1::sign(
        ProviderRailsV1 {
            chain_genesis_hash: [1; 32],
            provider_key: xonly(&secret(77)),
            sequence: 1,
            issued_at: 80,
            rails: vec![ListedRail {
                name: "mpesa-tz".into(),
                currency: *b"TZS",
                proof: RailProof::OperatorStatement,
            }],
        },
        &secret(77),
    )
    .unwrap();
    assert!(matches!(
        store.publish_provider_rails(&stranger, 80),
        Err(SequencerStoreError::ProviderNotAdmitted)
    ));

    // Listed again in TZS: the package is accepted, and the order keeps the
    // rail and proof it was accepted under.
    let current = list(
        5,
        vec![
            ("mpesa-tz", *b"TZS", RailProof::OperatorStatement),
            ("luku-tz", *b"TZS", RailProof::BillerReceipt),
        ],
        90,
    );
    assert!(store.publish_provider_rails(&current, 90).unwrap());
    // The same list again changes nothing.
    assert!(!store.publish_provider_rails(&current, 95).unwrap());
    assert!(store.order_rail(pool_id, [131; 32]).unwrap().is_none());
    deliver().unwrap();
    let bound = store.order_rail(pool_id, [131; 32]).unwrap().unwrap();
    assert_eq!(bound.rail_name, "mpesa-tz");
    assert_eq!(bound.proof, RailProof::OperatorStatement);
    assert_eq!(bound.rails_sequence, 5);
    // A later list that drops the rail does not change an accepted order.
    store
        .publish_provider_rails(
            &list(6, vec![("luku-tz", *b"TZS", RailProof::BillerReceipt)], 100),
            100,
        )
        .unwrap();
    assert_eq!(store.order_rail(pool_id, [131; 32]).unwrap(), Some(bound));
    assert_eq!(
        store
            .provider_rails(xonly(&secret(20)))
            .unwrap()
            .unwrap()
            .record
            .sequence,
        6
    );
}
