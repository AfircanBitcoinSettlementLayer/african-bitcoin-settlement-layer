use absl_protocol::{
    exposure::{ExposureAction, ExposureEntryV1, SignedExposureEntryV1},
    reservation_record::{ReservationRecordV1, SignedReservationV1},
    terms::TermsV2,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

fn signed(secret_byte: u8, sequence: u64, previous_hash: [u8; 32]) -> SignedReservationV1 {
    let secret = SecretKey::from_slice(&[secret_byte; 32]).expect("test key is valid");
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
    let (provider_key, _) = XOnlyPublicKey::from_keypair(&keypair);
    SignedReservationV1::sign(
        ReservationRecordV1 {
            chain_genesis_hash: [3; 32],
            provider_key: provider_key.serialize(),
            order_id: [2; 32],
            terms_digest: [4; 32],
            sats_amount: 25_000,
            sequence,
            previous_record_hash: previous_hash,
        },
        &secret,
    )
    .expect("provider signs the record")
}

#[test]
fn wallet_requires_the_selected_provider_and_exact_terms() {
    let reservation = signed(1, 1, [0; 32]);
    assert_eq!(
        absl_wallet_sdk::verify_reservation(
            &reservation,
            &reservation.record.provider_key,
            &[4; 32]
        ),
        Ok(())
    );
    assert_eq!(
        absl_wallet_sdk::verify_reservation(
            &reservation,
            &reservation.record.provider_key,
            &[5; 32]
        ),
        Err(absl_protocol::errors::ProtocolError::TermsDigestMismatch)
    );
    let other_provider = signed(2, 1, [0; 32]);
    assert_eq!(
        absl_wallet_sdk::verify_reservation(
            &reservation,
            &other_provider.record.provider_key,
            &[4; 32]
        ),
        Err(absl_protocol::errors::ProtocolError::ProviderIdentityMismatch)
    );
}

#[test]
fn wallet_accepts_only_the_next_linked_signed_record() {
    let first = signed(1, 1, [0; 32]);
    let next = signed(
        1,
        2,
        first.record.record_hash().expect("record hash computes"),
    );
    assert_eq!(
        absl_wallet_sdk::verify_reservation_successor(
            &first,
            &next,
            &first.record.provider_key,
            &[4; 32]
        ),
        Ok(())
    );
    let forked = signed(1, 2, [9; 32]);
    assert_eq!(
        absl_wallet_sdk::verify_reservation_successor(
            &first,
            &forked,
            &first.record.provider_key,
            &[4; 32]
        ),
        Err(absl_protocol::errors::ProtocolError::InvalidRecordChain)
    );
}

#[test]
fn wallet_binds_provider_exposure_entry_to_the_exact_order() {
    let secret = SecretKey::from_slice(&[1; 32]).unwrap();
    let provider_key = SignedReservationV1::provider_key_for(&secret);
    let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
    let terms = TermsV2 {
        chain_genesis_hash: [3; 32],
        order_id: [2; 32],
        invoice_payment_hash: [4; 32],
        sats_amount: 25_000,
        invoice_created_at: 100,
        invoice_expiry: 160,
        window_seconds: 900,
        refund_onchain_commit: [5; 32],
        collateral_set_hash: [6; 32],
        collateral_policy_hash: [7; 32],
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret).serialize(),
        parameter_set_hash: [8; 32],
    };
    let reservation = SignedReservationV1::sign(
        ReservationRecordV1 {
            chain_genesis_hash: terms.chain_genesis_hash,
            provider_key,
            order_id: terms.order_id,
            terms_digest: terms.digest().unwrap(),
            sats_amount: terms.sats_amount,
            sequence: 1,
            previous_record_hash: [0; 32],
        },
        &secret,
    )
    .unwrap();
    let exposure = SignedExposureEntryV1::sign(
        ExposureEntryV1 {
            chain_genesis_hash: terms.chain_genesis_hash,
            provider_key,
            collateral_set_hash: terms.collateral_set_hash,
            sequence: 1,
            previous_entry_hash: [0; 32],
            action: ExposureAction::Reserve,
            order_id: terms.order_id,
            terms_digest: terms.digest().unwrap(),
            reservation_record_hash: reservation.record.record_hash().unwrap(),
            sats_amount: terms.sats_amount,
            active_exposure_after: terms.sats_amount,
        },
        &secret,
    )
    .unwrap();

    assert_eq!(
        absl_wallet_sdk::verify_exposure_reservation(
            &exposure,
            None,
            &reservation,
            &provider_key,
            &terms,
        ),
        Ok(())
    );

    let previous_exposure = SignedExposureEntryV1::sign(
        ExposureEntryV1 {
            chain_genesis_hash: terms.chain_genesis_hash,
            provider_key,
            collateral_set_hash: terms.collateral_set_hash,
            sequence: 1,
            previous_entry_hash: [0; 32],
            action: ExposureAction::Reserve,
            order_id: [1; 32],
            terms_digest: [11; 32],
            reservation_record_hash: [12; 32],
            sats_amount: 10_000,
            active_exposure_after: 10_000,
        },
        &secret,
    )
    .unwrap();
    let successor_exposure = SignedExposureEntryV1::sign(
        ExposureEntryV1 {
            chain_genesis_hash: terms.chain_genesis_hash,
            provider_key,
            collateral_set_hash: terms.collateral_set_hash,
            sequence: 2,
            previous_entry_hash: previous_exposure.record.entry_hash().unwrap(),
            action: ExposureAction::Reserve,
            order_id: terms.order_id,
            terms_digest: terms.digest().unwrap(),
            reservation_record_hash: reservation.record.record_hash().unwrap(),
            sats_amount: terms.sats_amount,
            active_exposure_after: 35_000,
        },
        &secret,
    )
    .unwrap();
    assert_eq!(
        absl_wallet_sdk::verify_exposure_reservation(
            &successor_exposure,
            Some(&previous_exposure),
            &reservation,
            &provider_key,
            &terms,
        ),
        Ok(())
    );
    let mut changed = terms.clone();
    changed.sats_amount += 1;
    assert!(
        absl_wallet_sdk::verify_exposure_reservation(
            &exposure,
            None,
            &reservation,
            &provider_key,
            &changed,
        )
        .is_err()
    );
}
