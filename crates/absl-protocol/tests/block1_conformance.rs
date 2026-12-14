use absl_protocol::{
    errors::ProtocolError,
    exposure::{ForkEvidenceV1, ForkResolutionRecordV1, SignedCheckpointV1, SignedExposureEntryV1},
    receipts::SignedPayerPaymentReceiptV1,
    refund::{refund_commitment, verify_refund_opening},
};
use serde_json::Value;

fn vector(path: &str) -> Value {
    serde_json::from_str(path).expect("checked-in JSON vector is valid")
}

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut result = [0; N];
    for (index, value) in result.iter_mut().enumerate() {
        *value = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    result
}

fn vec_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn refund_commitment_matches_vector_and_rejects_empty_script() {
    let vector = vector(include_str!(
        "../../../spec/vectors/refund-v2/valid-p2wpkh.json"
    ));
    let input = &vector["input"];
    let actual = refund_commitment(
        &bytes::<32>(input["chain_genesis_hash"].as_str().unwrap()),
        &bytes::<32>(input["salt"].as_str().unwrap()),
        &vec_bytes(input["script_pubkey"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(
        actual,
        bytes::<32>(vector["expected"]["refund_commitment"].as_str().unwrap())
    );
    assert_eq!(
        refund_commitment(&[0; 32], &[0; 32], &[]),
        Err(ProtocolError::InvalidRefundScript)
    );
}

#[test]
fn refund_opening_checks_network_salt_and_exact_script() {
    let vector = vector(include_str!(
        "../../../spec/vectors/refund-v2/valid-p2wpkh.json"
    ));
    let input = &vector["input"];
    let chain = bytes::<32>(input["chain_genesis_hash"].as_str().unwrap());
    let salt = bytes::<32>(input["salt"].as_str().unwrap());
    let script = vec_bytes(input["script_pubkey"].as_str().unwrap());
    let commitment = bytes::<32>(vector["expected"]["refund_commitment"].as_str().unwrap());

    verify_refund_opening(&chain, &commitment, &salt, &script).unwrap();
    assert_eq!(
        verify_refund_opening(&[9; 32], &commitment, &salt, &script),
        Err(ProtocolError::InvalidRefundScript)
    );
    assert_eq!(
        verify_refund_opening(&chain, &commitment, &[9; 32], &script),
        Err(ProtocolError::InvalidRefundScript)
    );
    let mut substituted_script = script;
    substituted_script[0] ^= 1;
    assert_eq!(
        verify_refund_opening(&chain, &commitment, &salt, &substituted_script),
        Err(ProtocolError::InvalidRefundScript)
    );
}

#[test]
fn payer_receipt_vector_verifies_but_remains_a_signed_claim() {
    let vector = vector(include_str!(
        "../../../spec/vectors/payer-receipt-v1/valid-payment-claim.json"
    ));
    let signed_hex = vector["expected"]["signed_wire_hex"].as_str().unwrap();
    let signed = SignedPayerPaymentReceiptV1::decode(&vec_bytes(signed_hex)).unwrap();
    assert_eq!(signed.encode().unwrap().as_slice(), vec_bytes(signed_hex));

    let mut tampered = vec_bytes(signed_hex);
    tampered[172] ^= 1;
    assert_eq!(
        SignedPayerPaymentReceiptV1::decode(&tampered),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
}

#[test]
fn exposure_checkpoint_and_fork_vectors_are_canonical_and_signed() {
    let vector = vector(include_str!(
        "../../../spec/vectors/exposure-checkpoint-fork-v1/valid-exposure-checkpoint-fork.json"
    ));
    let expected = &vector["expected"];
    let first = SignedExposureEntryV1::decode(&vec_bytes(
        expected["exposure_first_entry"]["signed_hex"]
            .as_str()
            .unwrap(),
    ))
    .unwrap();
    first.verify_first_entry().unwrap();
    assert_eq!(
        first.encode().unwrap().as_slice(),
        vec_bytes(
            expected["exposure_first_entry"]["signed_hex"]
                .as_str()
                .unwrap()
        )
    );

    let checkpoint = SignedCheckpointV1::decode(&vec_bytes(
        expected["checkpoint"]["signed_hex"].as_str().unwrap(),
    ))
    .unwrap();
    checkpoint
        .record
        .matches_exposure_head(&first.record)
        .unwrap();

    let evidence = ForkEvidenceV1::decode(&vec_bytes(
        expected["fork_evidence"]["canonical_hex"].as_str().unwrap(),
    ))
    .unwrap();
    evidence.verify_equivocation().unwrap();
    let summary = ForkResolutionRecordV1::decode(&vec_bytes(
        expected["fork_resolution"]["canonical_hex"]
            .as_str()
            .unwrap(),
    ))
    .unwrap();
    assert_eq!(summary.obligation_count, 3);
    assert_eq!(summary.combined_active_exposure, 21_000);
}

#[test]
fn accepted_fiat_offer_vector_decodes_and_reproduces_its_commitments() {
    use absl_protocol::fiat_offer::{
        AcceptedFiatOfferV1, DeliveryClass, DeliveryKind, rail_id, recipient_commitment,
    };
    let vector = vector(include_str!(
        "../../../spec/vectors/fiat-offer-v1/valid-accepted-offer.json"
    ));
    let input = &vector["input"];
    let expected = &vector["expected"];
    let wire = vec_bytes(expected["accepted_wire_hex"].as_str().unwrap());
    assert_eq!(wire.len(), 473);
    let accepted = AcceptedFiatOfferV1::decode(&wire).unwrap();
    let offer = accepted.offer();
    assert_eq!(
        offer.encode().unwrap().to_vec(),
        vec_bytes(expected["record_hex"].as_str().unwrap())
    );
    assert_eq!(
        offer.digest().unwrap(),
        bytes::<32>(expected["offer_digest"].as_str().unwrap())
    );
    let rail = rail_id(input["rail_name"].as_str().unwrap()).unwrap();
    assert_eq!(rail, bytes::<32>(expected["rail_id"].as_str().unwrap()));
    assert_eq!(offer.rail_id, rail);
    let salt = bytes::<32>(input["recipient_salt"].as_str().unwrap());
    let recipient = input["recipient_identifier_utf8"].as_str().unwrap();
    assert_eq!(
        recipient_commitment(&rail, &salt, recipient.as_bytes()).unwrap(),
        bytes::<32>(expected["recipient_commitment"].as_str().unwrap())
    );
    offer
        .verify_recipient_opening(&salt, recipient.as_bytes())
        .unwrap();
    assert_eq!(&offer.currency, b"TZS");
    assert_eq!(
        offer.local_amount_minor,
        input["local_amount_minor"].as_u64().unwrap()
    );
    assert_eq!(offer.sats_amount, input["sats_amount"].as_u64().unwrap());
    assert_eq!(offer.delivery_kind, DeliveryKind::Money);
    assert_eq!(offer.delivery_class, DeliveryClass::Fast);
    assert_eq!(offer.delivery_window_seconds, 900);

    // One flipped bit anywhere in the signed body must be rejected.
    let mut tampered = wire.clone();
    tampered[200] ^= 1;
    assert!(AcceptedFiatOfferV1::decode(&tampered).is_err());
}

#[test]
fn payer_registration_vector_decodes_and_verifies_both_signatures() {
    use absl_protocol::payer_registration::SignedPayerRegistrationV1;
    let vector = vector(include_str!(
        "../../../spec/vectors/payer-registration-v1/valid-registration.json"
    ));
    let input = &vector["input"];
    let expected = &vector["expected"];
    let wire = vec_bytes(expected["signed_wire_hex"].as_str().unwrap());
    assert_eq!(wire.len(), 320);
    let signed = SignedPayerRegistrationV1::decode(&wire).unwrap();
    assert_eq!(
        signed.record.encode().unwrap().to_vec(),
        vec_bytes(expected["record_hex"].as_str().unwrap())
    );
    assert_eq!(
        signed.record.record_hash().unwrap(),
        bytes::<32>(expected["record_hash"].as_str().unwrap())
    );
    let registrar = bytes::<32>(input["registrar_key"].as_str().unwrap());
    signed.verify_from(&registrar).unwrap();
    assert_eq!(
        signed.record.payer_key,
        bytes::<32>(input["payer_key"].as_str().unwrap())
    );
    assert_eq!(
        signed.record.valid_until,
        input["valid_until"].as_u64().unwrap()
    );
    assert!(!signed.record.has_affiliated_provider());

    let mut tampered = wire.clone();
    tampered[100] ^= 1;
    assert!(SignedPayerRegistrationV1::decode(&tampered).is_err());
}

#[test]
fn relay_access_vector_decodes_and_is_bound_to_its_order_and_time() {
    use absl_protocol::relay_access::SignedRelayAccessV1;
    let vector = vector(include_str!(
        "../../../spec/vectors/relay-access-v1/valid-access.json"
    ));
    let input = &vector["input"];
    let expected = &vector["expected"];
    let wire = vec_bytes(expected["signed_wire_hex"].as_str().unwrap());
    assert_eq!(wire.len(), 184);
    let signed = SignedRelayAccessV1::decode(&wire).unwrap();
    assert_eq!(
        signed.access.encode().unwrap().to_vec(),
        vec_bytes(expected["record_hex"].as_str().unwrap())
    );
    assert_eq!(
        signed.access.party_key,
        bytes::<32>(input["party_key"].as_str().unwrap())
    );
    let pool = bytes::<32>(input["pool_id"].as_str().unwrap());
    let order = bytes::<32>(input["order_id"].as_str().unwrap());
    let issued_at = input["issued_at"].as_u64().unwrap();
    signed.verify_for(&pool, &order, issued_at + 60).unwrap();
    assert!(signed.verify_for(&pool, &order, issued_at + 61).is_err());

    let mut tampered = wire.clone();
    tampered[119] ^= 1;
    assert!(SignedRelayAccessV1::decode(&tampered).is_err());
}

#[test]
fn payer_block_vector_decodes_and_binds_payer_and_instruction() {
    use absl_protocol::payer_block::SignedPayerBlockV1;
    let vector = vector(include_str!(
        "../../../spec/vectors/payer-block-v1/valid-block.json"
    ));
    let input = &vector["input"];
    let expected = &vector["expected"];
    let wire = vec_bytes(expected["signed_wire_hex"].as_str().unwrap());
    assert_eq!(wire.len(), 217);
    let signed = SignedPayerBlockV1::decode(&wire).unwrap();
    assert_eq!(
        signed.record.encode().unwrap().to_vec(),
        vec_bytes(expected["record_hex"].as_str().unwrap())
    );
    assert_eq!(
        signed.record.payer_key,
        bytes::<32>(input["payer_key"].as_str().unwrap())
    );
    assert_eq!(
        signed.record.provider_key,
        bytes::<32>(input["provider_key"].as_str().unwrap())
    );
    assert!(signed.record.blocked);

    let mut unblock = wire.clone();
    unblock[144] = 0;
    assert!(SignedPayerBlockV1::decode(&unblock).is_err());
}
