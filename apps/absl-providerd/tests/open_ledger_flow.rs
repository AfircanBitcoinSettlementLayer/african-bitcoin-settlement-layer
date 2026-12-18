use absl_adapters::{
    bitcoin::VerifiedPoolCollateral,
    bolt11::{Bolt11Decoder, InvoiceNetwork, sign_invoice},
    lightning::{InvoicePaymentStatus, LightningError, LightningInvoiceBackend},
    sequencer::{ProviderOrderPackage, SequencerStoreError, SqliteSequencerStore},
};
use absl_protocol::{
    fiat_offer::{
        DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id, recipient_commitment,
    },
    invoice_binding::{InvoiceBindingV1, SignedInvoiceBindingV1},
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_block::PoolBlockDecision,
    pool_lifecycle::PoolOrderActionKind,
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    terms::TermsV2,
};
use absl_providerd::open_ledger::{
    prepare_invoice_delivery, sign_fiat_paid_action_after_provider_delivery,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(secret: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
        .0
        .serialize()
}

struct SettledBackend([u8; 32], u64);
impl LightningInvoiceBackend for SettledBackend {
    fn create_invoice(
        &self,
        _: u64,
        _: u32,
    ) -> Result<absl_adapters::lightning::CreatedInvoice, LightningError> {
        Err(LightningError::Rejected)
    }
    fn cancel_invoice(&self, _: [u8; 32]) -> Result<(), LightningError> {
        Ok(())
    }
    fn lookup_payment(
        &self,
        payment_hash: [u8; 32],
    ) -> Result<InvoicePaymentStatus, LightningError> {
        if payment_hash != self.0 {
            return Ok(InvoicePaymentStatus::Unknown);
        }
        Ok(InvoicePaymentStatus::Settled {
            payment_hash: self.0,
            amount_sats: self.1,
        })
    }
}

#[test]
fn accepted_intent_invoice_settlement_and_paid_lifecycle_are_connected() {
    let provider_secret = secret(20);
    let sequencer_secret = secret(21);
    let wallet_secret = secret(22);
    let ln_secret = secret(23);
    let provider_key = xonly(&provider_secret);
    let sequencer_key = xonly(&sequencer_secret);
    let chain = [1; 32];
    let policy = [2; 32];
    let outpoints = [PoolOutPointV1 {
        txid: [3; 32],
        vout: 0,
    }];
    let outpoint_set_commitment = PoolRegistrationV1::outpoint_set_commitment(&outpoints).unwrap();
    let registration = SignedPoolRegistrationV1::sign(
        PoolRegistrationV1 {
            chain_genesis_hash: chain,
            pool_id: PoolRegistrationV1::derive_pool_id(
                &chain,
                &provider_key,
                &policy,
                &outpoint_set_commitment,
            ),
            provider_key,
            collateral_policy_hash: policy,
            outpoint_set_commitment,
            collateral_verification_ref: [4; 32],
            collateral_sats: 10_000,
            fee_reserve_sats: 0,
            aggregate_cap_sats: 5_000,
            sequencer_key,
            registry_sequence: 1,
            previous_registration_hash: [0; 32],
        },
        &sequencer_secret,
    )
    .unwrap();
    let pool_id = registration.record.pool_id;
    let store = SqliteSequencerStore::in_memory(sequencer_key).unwrap();
    let verified = VerifiedPoolCollateral {
        note_values: Vec::new(),
        note_heights: Vec::new(),
        outpoint_set_commitment,
        collateral_sats: registration.record.collateral_sats,
        tip_height: 100,
        lowest_confirmation_height: 94,
        tip_hash: [9; 32],
        verification_reference: registration.record.collateral_verification_ref,
    };
    store
        .register_verified_pool(registration.clone(), &verified)
        .unwrap();
    admit_payer(&store, chain, &wallet_secret, &sequencer_secret);
    // The provider is admitted and lists the rail its offers use, with the
    // proof it will show if a payout is disputed.
    {
        use absl_protocol::{
            committee_seat::{ProviderAdmissionV1, SignedProviderAdmissionV1},
            provider_rails::{ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1},
        };
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: chain,
                        provider_key,
                        registrar_key: sequencer_key,
                        identity_commitment: [0x1d; 32],
                        registered_at: 1,
                        valid_until: 86_400,
                    },
                    &provider_secret,
                    &sequencer_secret,
                )
                .unwrap(),
                50,
            )
            .unwrap();
        store
            .publish_provider_rails(
                &SignedProviderRailsV1::sign(
                    ProviderRailsV1 {
                        chain_genesis_hash: chain,
                        provider_key,
                        sequence: 1,
                        issued_at: 50,
                        rails: vec![ListedRail {
                            name: "mpesa-tz".into(),
                            currency: *b"TZS",
                            proof: RailProof::OperatorStatement,
                        }],
                    },
                    &provider_secret,
                )
                .unwrap(),
                50,
            )
            .unwrap();
    }

    // Block 1: payer signs a short-lived request. Block 3: sequencer accepts
    // it only after checking the full order against this pool's capacity.
    let intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain,
            pool_id,
            order_id: [5; 32],
            sats_amount: 1_000,
            refund_commitment: [6; 32],
            wallet_nonce: [7; 32],
        },
        100,
        220,
        &wallet_secret,
    )
    .unwrap();
    let queued = store.submit_intent(&intent, 110).unwrap();
    let block = store
        .commit_next_block(pool_id, 120, 120, &sequencer_secret)
        .unwrap()
        .unwrap();
    assert_eq!(block.block.entries[0].decision, PoolBlockDecision::Accepted);

    // Block 2: provider's private invoice and Terms are tied to the exact
    // accepted order; ABSL parses the invoice before returning it to the wallet.
    let payment_hash = [8; 32];
    let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret).serialize();
    let terms = TermsV2 {
        chain_genesis_hash: chain,
        order_id: intent.intent.order_id,
        invoice_payment_hash: payment_hash,
        sats_amount: intent.intent.sats_amount,
        invoice_created_at: 130,
        invoice_expiry: 180,
        window_seconds: 900,
        refund_onchain_commit: intent.intent.refund_commitment,
        collateral_set_hash: pool_id,
        collateral_policy_hash: policy,
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id: ln_node,
        parameter_set_hash: [9; 32],
    };
    let entry = &block.block.entries[0];
    assert_eq!(entry.queue_sequence, queued.queue_sequence);
    let binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: chain,
            pool_id,
            accepted_block_hash: block.block.block_hash().unwrap(),
            block_sequence: block.block.sequence,
            queue_sequence: queued.queue_sequence,
            order_id: intent.intent.order_id,
            sats_amount: intent.intent.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key,
        },
        &provider_secret,
    )
    .unwrap();
    // A real signed Signet invoice, decoded by the real decoder.
    let bolt11 = sign_invoice(
        InvoiceNetwork::Signet,
        1_000,
        130,
        50,
        payment_hash,
        [3; 32],
        "ABSL test order",
        &ln_secret,
    )
    .unwrap()
    .bolt11;
    let decoder = Bolt11Decoder {
        network: InvoiceNetwork::Signet,
    };
    let package = prepare_invoice_delivery(
        bolt11.clone(),
        &decoder,
        &registration,
        &block,
        &intent,
        &terms,
        &binding,
    )
    .unwrap();
    assert_eq!(package.order_id_hex, "05".repeat(32));

    // The provider signs what it will deliver: amount, currency, rail, window
    // and a salted commitment to the recipient. The payer checks it against
    // the order it placed and countersigns before paying.
    let rail = rail_id("mpesa-tz").unwrap();
    let recipient_salt = [0x5a; 32];
    let recipient = b"+255700000001";
    let wanted_recipient = recipient_commitment(&rail, &recipient_salt, recipient).unwrap();
    let signed_offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            chain_genesis_hash: chain,
            pool_id,
            order_id: intent.intent.order_id,
            sats_amount: intent.intent.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key,
            payer_key: xonly(&wallet_secret),
            currency: *b"TZS",
            local_amount_minor: 150_000,
            rail_id: rail,
            delivery_kind: DeliveryKind::Money,
            delivery_class: DeliveryClass::Fast,
            delivery_window_seconds: 900,
            recipient_commitment: wanted_recipient,
            issued_at: 130,
            expires_at: 180,
        },
        &provider_secret,
    )
    .unwrap();
    absl_wallet_sdk::verify_fiat_offer_before_accepting(
        &signed_offer,
        &intent,
        &terms,
        &binding,
        &provider_key,
        &wanted_recipient,
        135,
    )
    .unwrap();
    let offer = signed_offer.accept(&wallet_secret, 135).unwrap();
    absl_wallet_sdk::verify_pool_order_package_with_offer(
        &registration,
        &block,
        &intent,
        &terms,
        &binding,
        &offer,
        &sequencer_key,
        &provider_key,
    )
    .unwrap();

    // The payer pays the verified invoice. The provider's own Lightning node
    // confirms the exact hash and amount; only then can the provider create
    // its later FIAT_PAID report after it has delivered the fiat.
    let backend = SettledBackend(payment_hash, 1_000);
    let action = sign_fiat_paid_action_after_provider_delivery(
        &backend,
        bolt11.clone(),
        &decoder,
        &registration,
        &block,
        &intent,
        &terms,
        &binding,
        &offer,
        &provider_secret,
    )
    .unwrap();
    assert_eq!(action.kind, PoolOrderActionKind::FiatPaid);

    // An offer for a different order cannot be used to report this one paid.
    let other_order_offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            order_id: [55; 32],
            ..offer.offer().clone()
        },
        &provider_secret,
    )
    .unwrap()
    .accept(&wallet_secret, 135)
    .unwrap();
    assert!(
        sign_fiat_paid_action_after_provider_delivery(
            &backend,
            bolt11.clone(),
            &decoder,
            &registration,
            &block,
            &intent,
            &terms,
            &binding,
            &other_order_offer,
            &provider_secret,
        )
        .is_err()
    );
    // The sequencer refuses the report until its private relay holds the
    // provider's package and the payer's countersigned offer for this order.
    assert!(matches!(
        store.append_order_action(&action, 150, &sequencer_secret),
        Err(SequencerStoreError::FiatOfferNotAccepted)
    ));
    store
        .deliver_order_package(
            pool_id,
            intent.intent.order_id,
            &ProviderOrderPackage {
                bolt11: bolt11.clone(),
                terms: terms.clone(),
                binding: binding.clone(),
                offer: offer.signed.clone(),
            },
            131,
        )
        .unwrap();
    store
        .accept_order_offer(pool_id, intent.intent.order_id, &offer, 135)
        .unwrap();
    let paid_event = store
        .append_order_action(&action, 200, &sequencer_secret)
        .unwrap();
    assert_eq!(paid_event.record.appended_at, 200);

    // Block 4 starts its clock at that sequencer append time. No appeal means
    // the sequencer releases the exposure only after 30 minutes.
    assert!(
        store
            .release_due_orders(pool_id, 1_999, &sequencer_secret)
            .unwrap()
            .is_empty()
    );
    let release = store
        .release_due_orders(pool_id, 2_000, &sequencer_secret)
        .unwrap();
    assert_eq!(release.len(), 1);
    assert_eq!(release[0].record.action.kind, PoolOrderActionKind::Release);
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
