use absl_protocol::{
    errors::ProtocolError,
    fiat_offer::{
        ACCEPTED_FIAT_OFFER_V1_LEN, AcceptedFiatOfferV1, DeliveryClass, DeliveryKind,
        FIAT_OFFER_V1_LEN, FiatOfferV1, SignedFiatOfferV1, rail_id, recipient_commitment,
    },
    invoice_binding::InvoiceBindingV1,
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    terms::TermsV2,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

const PROVIDER: u8 = 1;
const PAYER: u8 = 4;
const SALT: [u8; 32] = [0x5a; 32];
const RECIPIENT: &[u8] = b"+255700000001";

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn key(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

struct Order {
    intent: SignedOrderIntentV1,
    terms: TermsV2,
    binding: InvoiceBindingV1,
}

fn order() -> Order {
    let intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: [1; 32],
            pool_id: [2; 32],
            order_id: [3; 32],
            sats_amount: 5_000,
            refund_commitment: [4; 32],
            wallet_nonce: [5; 32],
        },
        90,
        200,
        &secret(PAYER),
    )
    .unwrap();
    let terms = TermsV2 {
        chain_genesis_hash: [1; 32],
        order_id: [3; 32],
        invoice_payment_hash: [6; 32],
        sats_amount: 5_000,
        invoice_created_at: 100,
        invoice_expiry: 160,
        window_seconds: 900,
        refund_onchain_commit: [4; 32],
        collateral_set_hash: [2; 32],
        collateral_policy_hash: [7; 32],
        provider_key_epoch: 1,
        log_key_ref: key(PROVIDER),
        ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &secret(2)).serialize(),
        parameter_set_hash: [8; 32],
    };
    let binding = InvoiceBindingV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        accepted_block_hash: [9; 32],
        block_sequence: 1,
        queue_sequence: 1,
        order_id: [3; 32],
        sats_amount: 5_000,
        request_commitment: intent.request_commitment().unwrap(),
        terms_digest: terms.digest().unwrap(),
        provider_key: key(PROVIDER),
    };
    Order {
        intent,
        terms,
        binding,
    }
}

fn offer(order: &Order) -> FiatOfferV1 {
    let rail = rail_id("mpesa-tz").unwrap();
    FiatOfferV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        sats_amount: 5_000,
        request_commitment: order.intent.request_commitment().unwrap(),
        terms_digest: order.terms.digest().unwrap(),
        provider_key: key(PROVIDER),
        payer_key: key(PAYER),
        currency: *b"TZS",
        local_amount_minor: 750_000,
        rail_id: rail,
        delivery_kind: DeliveryKind::Money,
        delivery_class: DeliveryClass::Fast,
        delivery_window_seconds: 900,
        recipient_commitment: recipient_commitment(&rail, &SALT, RECIPIENT).unwrap(),
        issued_at: 100,
        expires_at: 160,
    }
}

fn accepted(order: &Order) -> AcceptedFiatOfferV1 {
    SignedFiatOfferV1::sign(offer(order), &secret(PROVIDER))
        .unwrap()
        .accept(&secret(PAYER), 110)
        .unwrap()
}

#[test]
fn accepted_offer_round_trips_and_binds_to_the_order() {
    let order = order();
    let accepted = accepted(&order);
    assert_eq!(FIAT_OFFER_V1_LEN, 345);
    assert_eq!(ACCEPTED_FIAT_OFFER_V1_LEN, 473);
    let bytes = accepted.encode().unwrap();
    assert_eq!(AcceptedFiatOfferV1::decode(&bytes).unwrap(), accepted);
    accepted
        .verify_for_order(&order.intent, &order.terms, &order.binding)
        .unwrap();
    accepted
        .offer()
        .verify_recipient_opening(&SALT, RECIPIENT)
        .unwrap();
}

#[test]
fn only_the_named_provider_can_sign_and_only_the_named_payer_can_accept() {
    let order = order();
    assert_eq!(
        SignedFiatOfferV1::sign(offer(&order), &secret(9)),
        Err(ProtocolError::ProviderIdentityMismatch)
    );
    let signed = SignedFiatOfferV1::sign(offer(&order), &secret(PROVIDER)).unwrap();
    assert_eq!(
        signed.clone().accept(&secret(9), 110),
        Err(ProtocolError::PayerIdentityMismatch)
    );
    assert_eq!(
        signed.clone().accept(&secret(PAYER), 161),
        Err(ProtocolError::InvalidFiatOffer)
    );
    assert_eq!(
        signed.accept(&secret(PAYER), 99),
        Err(ProtocolError::InvalidFiatOffer)
    );
}

#[test]
fn a_provider_cannot_change_the_promise_after_the_payer_accepts() {
    let order = order();
    let good = accepted(&order);
    // The provider re-signs a smaller amount and reuses the payer signature.
    let cheaper = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            local_amount_minor: 700_000,
            ..offer(&order)
        },
        &secret(PROVIDER),
    )
    .unwrap();
    let forged = AcceptedFiatOfferV1 {
        signed: cheaper,
        payer_signature: good.payer_signature,
    };
    assert_eq!(forged.verify(), Err(ProtocolError::InvalidSchnorrSignature));

    // Swapping the recipient is caught the same way.
    let rail = rail_id("mpesa-tz").unwrap();
    let other_recipient = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            recipient_commitment: recipient_commitment(&rail, &SALT, b"+255700000002").unwrap(),
            ..offer(&order)
        },
        &secret(PROVIDER),
    )
    .unwrap();
    let forged = AcceptedFiatOfferV1 {
        signed: other_recipient,
        payer_signature: good.payer_signature,
    };
    assert_eq!(forged.verify(), Err(ProtocolError::InvalidSchnorrSignature));
}

#[test]
fn an_offer_for_another_order_invoice_or_party_is_rejected() {
    let order = order();
    let mismatches: Vec<FiatOfferV1> = vec![
        FiatOfferV1 {
            order_id: [33; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            pool_id: [22; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            sats_amount: 4_999,
            ..offer(&order)
        },
        FiatOfferV1 {
            request_commitment: [44; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            terms_digest: [55; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            payer_key: key(10),
            ..offer(&order)
        },
        FiatOfferV1 {
            provider_key: key(11),
            ..offer(&order)
        },
        FiatOfferV1 {
            delivery_window_seconds: 600,
            ..offer(&order)
        },
    ];
    for candidate in mismatches {
        assert_eq!(
            candidate.verify_for_order(&order.intent, &order.terms, &order.binding),
            Err(ProtocolError::FiatOfferOrderMismatch),
            "{candidate:?}"
        );
    }
}

#[test]
fn rejects_invalid_fields_and_windows_longer_than_the_class_allows() {
    let order = order();
    let cases = [
        FiatOfferV1 {
            local_amount_minor: 0,
            ..offer(&order)
        },
        FiatOfferV1 {
            sats_amount: 0,
            ..offer(&order)
        },
        FiatOfferV1 {
            currency: *b"tzs",
            ..offer(&order)
        },
        FiatOfferV1 {
            currency: *b"T1S",
            ..offer(&order)
        },
        FiatOfferV1 {
            recipient_commitment: [0; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            rail_id: [0; 32],
            ..offer(&order)
        },
        FiatOfferV1 {
            delivery_window_seconds: 0,
            ..offer(&order)
        },
        FiatOfferV1 {
            delivery_window_seconds: 901,
            ..offer(&order)
        },
        FiatOfferV1 {
            delivery_class: DeliveryClass::Standard,
            delivery_window_seconds: 2_701,
            ..offer(&order)
        },
        FiatOfferV1 {
            payer_key: key(PROVIDER),
            ..offer(&order)
        },
        FiatOfferV1 {
            expires_at: 100,
            ..offer(&order)
        },
        FiatOfferV1 {
            expires_at: 281,
            ..offer(&order)
        },
    ];
    for case in cases {
        assert_eq!(
            case.validate(),
            Err(ProtocolError::InvalidFiatOffer),
            "{case:?}"
        );
    }
    // The standard class allows up to 45 minutes.
    FiatOfferV1 {
        delivery_class: DeliveryClass::Standard,
        delivery_window_seconds: 2_700,
        ..offer(&order)
    }
    .validate()
    .unwrap();
}

#[test]
fn service_delivery_uses_the_same_record() {
    let order = order();
    let rail = rail_id("luku-tz").unwrap();
    let meter = b"04123456789";
    let service = FiatOfferV1 {
        rail_id: rail,
        delivery_kind: DeliveryKind::Service,
        recipient_commitment: recipient_commitment(&rail, &SALT, meter).unwrap(),
        ..offer(&order)
    };
    let accepted = SignedFiatOfferV1::sign(service, &secret(PROVIDER))
        .unwrap()
        .accept(&secret(PAYER), 110)
        .unwrap();
    let decoded = AcceptedFiatOfferV1::decode(&accepted.encode().unwrap()).unwrap();
    assert_eq!(decoded.offer().delivery_kind, DeliveryKind::Service);
    decoded
        .offer()
        .verify_recipient_opening(&SALT, meter)
        .unwrap();
}

#[test]
fn recipient_commitment_hides_and_binds_the_identifier() {
    let rail = rail_id("mpesa-tz").unwrap();
    let order = order();
    let offer = offer(&order);
    assert_eq!(
        offer.verify_recipient_opening(&SALT, b"+255700000002"),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
    assert_eq!(
        offer.verify_recipient_opening(&[0x5b; 32], RECIPIENT),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
    // The same identifier on another rail gives a different commitment.
    assert_ne!(
        recipient_commitment(&rail, &SALT, RECIPIENT).unwrap(),
        recipient_commitment(&rail_id("mpesa-ke").unwrap(), &SALT, RECIPIENT).unwrap()
    );
    for bad in ["", "Mpesa-TZ", "mpesa tz", "mpesa_tz"] {
        assert_eq!(rail_id(bad), Err(ProtocolError::InvalidRecipientCommitment));
    }
    assert_eq!(
        rail_id(&"a".repeat(65)),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
    assert_eq!(
        recipient_commitment(&rail, &[0; 32], RECIPIENT),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
    assert_eq!(
        recipient_commitment(&rail, &SALT, b""),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
    assert_eq!(
        recipient_commitment(&rail, &SALT, &[b'1'; 129]),
        Err(ProtocolError::InvalidRecipientCommitment)
    );
}

#[test]
fn rejects_unknown_kind_class_version_and_length() {
    let order = order();
    let good = accepted(&order).encode().unwrap();
    let kind_at = 16 + 32 * 3 + 8 + 32 * 4 + 3 + 8 + 32;
    for (offset, value) in [
        (kind_at, 3u8),
        (kind_at, 0),
        (kind_at + 1, 3),
        (kind_at + 1, 0),
    ] {
        let mut bytes = good;
        bytes[offset] = value;
        assert_eq!(
            AcceptedFiatOfferV1::decode(&bytes),
            Err(ProtocolError::InvalidFiatOffer)
        );
    }
    let mut bytes = good;
    bytes[11] = b'2';
    assert_eq!(
        AcceptedFiatOfferV1::decode(&bytes),
        Err(ProtocolError::UnsupportedVersion)
    );
    assert_eq!(
        AcceptedFiatOfferV1::decode(&good[..good.len() - 1]),
        Err(ProtocolError::WrongLength)
    );
}
