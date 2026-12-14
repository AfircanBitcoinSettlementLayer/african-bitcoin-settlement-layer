//! Wallet-side verification using shared Terms, receipt, and capacity rules.
//!
//! This is not a wallet application and must not handle production keys yet.

use absl_protocol::{
    errors::ProtocolError,
    exposure::{ExposureAction, SignedExposureEntryV1},
    fiat_offer::{AcceptedFiatOfferV1, SignedFiatOfferV1},
    invoice_binding::SignedInvoiceBindingV1,
    order_intent::SignedOrderIntentV1,
    pool_block::SignedPoolBlockV1,
    pool_registration::SignedPoolRegistrationV1,
    reservation_record::SignedReservationV1,
    terms::TermsV2,
};

/// Verify the new two-stage open-ledger order package. This is the wallet's
/// Block 1/2 trust check: sequencer registration + accepted pool-block entry,
/// then provider-signed binding from that entry to private invoice Terms.
/// It does not independently query Bitcoin; the registration verifier evidence
/// and sequencer trust policy still need a concrete chain adapter.
pub fn verify_pool_order_package(
    registration: &SignedPoolRegistrationV1,
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
    terms: &TermsV2,
    binding: &SignedInvoiceBindingV1,
    expected_sequencer_key: &[u8; 32],
    expected_provider_key: &[u8; 32],
) -> Result<(), ProtocolError> {
    registration.verify()?;
    block.verify()?;
    binding.verify()?;

    let registered = &registration.record;
    let committed = &block.block;
    let order_intent = &intent.intent;
    if &registered.sequencer_key != expected_sequencer_key
        || &committed.sequencer_key != expected_sequencer_key
        || &registered.provider_key != expected_provider_key
        || &binding.record.provider_key != expected_provider_key
        || registered.chain_genesis_hash != order_intent.chain_genesis_hash
        || registered.chain_genesis_hash != committed.chain_genesis_hash
        || registered.pool_id != order_intent.pool_id
        || registered.pool_id != committed.pool_id
        || registered.pool_id != terms.collateral_set_hash
        || registered.collateral_policy_hash != terms.collateral_policy_hash
        || registered.net_base_sats() != committed.net_base_sats
        || registered.aggregate_cap_sats != committed.aggregate_cap_sats
    {
        return Err(ProtocolError::InvalidPoolRegistration);
    }
    binding
        .record
        .verify_accepted_intent(committed, intent, terms)
}

/// Payer-side check before countersigning a provider's fiat offer. The payer
/// must already hold the accepted-order package. This confirms the provider
/// signed the offer, that it is for exactly this order and invoice, and that
/// it has not lapsed. The payer's software must separately show the amount,
/// currency, rail, and recipient to whoever approves the payment, and compare
/// the recipient commitment with the recipient it asked for.
pub fn verify_fiat_offer_before_accepting(
    offer: &SignedFiatOfferV1,
    intent: &SignedOrderIntentV1,
    terms: &TermsV2,
    binding: &SignedInvoiceBindingV1,
    expected_provider_key: &[u8; 32],
    expected_recipient_commitment: &[u8; 32],
    now: u64,
) -> Result<(), ProtocolError> {
    offer.verify()?;
    binding.verify()?;
    if &offer.offer.provider_key != expected_provider_key {
        return Err(ProtocolError::ProviderIdentityMismatch);
    }
    if &offer.offer.recipient_commitment != expected_recipient_commitment {
        return Err(ProtocolError::InvalidRecipientCommitment);
    }
    if now < offer.offer.issued_at || now > offer.offer.expires_at {
        return Err(ProtocolError::InvalidFiatOffer);
    }
    offer.offer.verify_for_order(intent, terms, &binding.record)
}

/// The full payer check before paying the invoice: the accepted pool-order
/// package plus a fiat offer signed by the provider and countersigned by the
/// payer. An order with no accepted offer has no signed delivery promise, so
/// a payer that wants ABSL protection must not pay it.
#[allow(clippy::too_many_arguments)]
pub fn verify_pool_order_package_with_offer(
    registration: &SignedPoolRegistrationV1,
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
    terms: &TermsV2,
    binding: &SignedInvoiceBindingV1,
    offer: &AcceptedFiatOfferV1,
    expected_sequencer_key: &[u8; 32],
    expected_provider_key: &[u8; 32],
) -> Result<(), ProtocolError> {
    verify_pool_order_package(
        registration,
        block,
        intent,
        terms,
        binding,
        expected_sequencer_key,
        expected_provider_key,
    )?;
    if &offer.offer().provider_key != expected_provider_key {
        return Err(ProtocolError::ProviderIdentityMismatch);
    }
    offer.verify_for_order(intent, terms, &binding.record)
}

/// Accept a provider reservation only when its signature matches the provider
/// identity the wallet selected. This authenticates the statement, not the
/// actual collateral amount or uniqueness of the provider's history.
pub fn verify_reservation(
    reservation: &SignedReservationV1,
    expected_provider_key: &[u8; 32],
    expected_terms_digest: &[u8; 32],
) -> Result<(), ProtocolError> {
    reservation.verify_from(expected_provider_key)?;
    if &reservation.record.terms_digest != expected_terms_digest {
        return Err(ProtocolError::TermsDigestMismatch);
    }
    Ok(())
}

/// Verify a reservation against the complete Terms record the wallet received.
/// This is the required wallet entry point: it checks the provider signature,
/// provider identity, Terms digest, chain, order ID, and exact reserved sats.
pub fn verify_reservation_for_terms(
    reservation: &SignedReservationV1,
    expected_provider_key: &[u8; 32],
    terms: &TermsV2,
) -> Result<(), ProtocolError> {
    let expected_terms_digest = terms.digest()?;
    verify_reservation(reservation, expected_provider_key, &expected_terms_digest)?;
    if terms.log_key_ref != *expected_provider_key {
        return Err(ProtocolError::ProviderIdentityMismatch);
    }
    if reservation.record.chain_genesis_hash != terms.chain_genesis_hash
        || reservation.record.order_id != terms.order_id
        || reservation.record.sats_amount != terms.sats_amount
    {
        return Err(ProtocolError::ReservationTermsMismatch);
    }
    Ok(())
}

/// Verify the exposure-log admission packaged with a signed reservation.
/// When the wallet has a previous log entry, the new entry must extend it;
/// otherwise the entry must be the first log record. This proves provider
/// signatures and local continuity, not that the provider disclosed every
/// branch or that the collateral exists.
pub fn verify_exposure_reservation(
    exposure: &SignedExposureEntryV1,
    previous_exposure: Option<&SignedExposureEntryV1>,
    reservation: &SignedReservationV1,
    expected_provider_key: &[u8; 32],
    terms: &TermsV2,
) -> Result<(), ProtocolError> {
    verify_reservation_for_terms(reservation, expected_provider_key, terms)?;
    exposure.verify()?;
    let entry = &exposure.record;
    if &entry.provider_key != expected_provider_key
        || entry.action != ExposureAction::Reserve
        || entry.chain_genesis_hash != terms.chain_genesis_hash
        || entry.collateral_set_hash != terms.collateral_set_hash
        || entry.order_id != terms.order_id
        || entry.terms_digest != terms.digest()?
        || entry.reservation_record_hash != reservation.record.record_hash()?
        || entry.sats_amount != terms.sats_amount
    {
        return Err(ProtocolError::ReservationTermsMismatch);
    }
    match previous_exposure {
        Some(previous) => exposure.verify_successor_of(previous),
        None => exposure.verify_first_entry(),
    }
}

/// Accept a later reservation only when it is signed by the same provider and
/// extends the wallet's previously verified record by one sequence number.
pub fn verify_reservation_successor(
    previous: &SignedReservationV1,
    next: &SignedReservationV1,
    expected_provider_key: &[u8; 32],
    expected_terms_digest: &[u8; 32],
) -> Result<(), ProtocolError> {
    verify_reservation(
        previous,
        expected_provider_key,
        &previous.record.terms_digest,
    )?;
    verify_reservation(next, expected_provider_key, expected_terms_digest)?;
    next.record.verify_successor_of(&previous.record)
}

/// Verify the wallet's previously accepted reservation and a next record
/// against the exact Terms for the new order.
pub fn verify_reservation_successor_for_terms(
    previous: &SignedReservationV1,
    next: &SignedReservationV1,
    expected_provider_key: &[u8; 32],
    terms: &TermsV2,
) -> Result<(), ProtocolError> {
    verify_reservation(
        previous,
        expected_provider_key,
        &previous.record.terms_digest,
    )?;
    verify_reservation_for_terms(next, expected_provider_key, terms)?;
    next.record.verify_successor_of(&previous.record)
}
