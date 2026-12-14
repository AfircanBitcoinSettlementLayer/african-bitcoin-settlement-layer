//! ABSL's private invoice-delivery gate for the future shared-ledger flow.
//!
//! A provider submits a fresh BOLT11 invoice only after its intent is accepted
//! in a signed pool block. This function verifies the invoice string itself,
//! checks the signed cross-record binding, and only then constructs the wallet
//! delivery package. The current `/v1/orders` route does not call this module;
//! it remains a legacy local provider flow. These functions compose the
//! accepted-order, invoice-verification, Lightning-status, and lifecycle-action
//! boundaries, but a production private invoice relay/API is not yet wired.

use absl_adapters::lightning::{
    InvoicePaymentStatus, LightningError, LightningInvoiceBackend, LightningInvoiceDecoder,
    validate_invoice_terms,
};
use absl_api::responses::OpenLedgerOrderPackageResponse;
use absl_protocol::{
    errors::ProtocolError,
    fiat_offer::AcceptedFiatOfferV1,
    invoice_binding::SignedInvoiceBindingV1,
    order_intent::SignedOrderIntentV1,
    pool_block::SignedPoolBlockV1,
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::SignedPoolRegistrationV1,
    terms::TermsV2,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

#[derive(Debug)]
pub enum InvoiceDeliveryError {
    Lightning(LightningError),
    Protocol(ProtocolError),
    NotAccepted,
    PaymentNotSettled,
    PaymentMismatch,
    ProviderKeyMismatch,
}

impl From<LightningError> for InvoiceDeliveryError {
    fn from(value: LightningError) -> Self {
        Self::Lightning(value)
    }
}

impl From<ProtocolError> for InvoiceDeliveryError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Verify and package the provider invoice for private delivery by ABSL.
/// Calling this before a matching accepted pool block exists is invalid: the
/// `InvoiceBindingV1` check fails, and no invoice package is produced.
#[allow(clippy::too_many_arguments)]
pub fn prepare_invoice_delivery(
    bolt11: String,
    decoder: &dyn LightningInvoiceDecoder,
    registration: &SignedPoolRegistrationV1,
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
    terms: &TermsV2,
    binding: &SignedInvoiceBindingV1,
) -> Result<OpenLedgerOrderPackageResponse, InvoiceDeliveryError> {
    let decoded = decoder.decode_and_verify(&bolt11)?;
    validate_invoice_terms(&decoded, terms)?;
    Ok(OpenLedgerOrderPackageResponse::new(
        intent,
        bolt11,
        registration,
        block,
        terms,
        binding,
    )?)
}

/// Create the provider-signed action to submit to the shared sequencer after
/// fiat was actually delivered. The provider receives no sequencer key: it
/// signs its report and submits the action; ABSL assigns append time and signs
/// the public event. Fiat delivery itself is not independently observable here.
/// The provider must hold the payer-accepted fiat offer for this order; without
/// it there is no signed promise to report delivery against.
#[allow(clippy::too_many_arguments)]
pub fn sign_fiat_paid_action_after_provider_delivery(
    lightning: &dyn LightningInvoiceBackend,
    bolt11: String,
    decoder: &dyn LightningInvoiceDecoder,
    registration: &SignedPoolRegistrationV1,
    block: &SignedPoolBlockV1,
    intent: &SignedOrderIntentV1,
    terms: &TermsV2,
    binding: &SignedInvoiceBindingV1,
    offer: &AcceptedFiatOfferV1,
    provider_key: &SecretKey,
) -> Result<PoolOrderActionV1, InvoiceDeliveryError> {
    let public_key =
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), provider_key))
            .0
            .serialize();
    if public_key != registration.record.provider_key || public_key != binding.record.provider_key {
        return Err(InvoiceDeliveryError::ProviderKeyMismatch);
    }

    // No FIAT_PAID report without a signed delivery promise. The offer must
    // be signed by this provider, countersigned by the payer, and bound to
    // this exact order, invoice Terms, and invoice binding.
    if offer.offer().provider_key != public_key {
        return Err(InvoiceDeliveryError::ProviderKeyMismatch);
    }
    offer.verify_for_order(intent, terms, &binding.record)?;

    // Block 1/2/3 gates: recheck the signed accepted block, exact intent/Terms
    // binding, registered provider, and independently decoded invoice.
    let _package =
        prepare_invoice_delivery(bolt11, decoder, registration, block, intent, terms, binding)?;

    // Payment verification is sourced from the provider's Lightning backend.
    // Pending/unknown cannot advance the order lifecycle.
    match lightning.lookup_payment(terms.invoice_payment_hash)? {
        InvoicePaymentStatus::Unknown | InvoicePaymentStatus::Pending => {
            return Err(InvoiceDeliveryError::PaymentNotSettled);
        }
        InvoicePaymentStatus::Settled {
            payment_hash,
            amount_sats,
        } if payment_hash != terms.invoice_payment_hash || amount_sats != terms.sats_amount => {
            return Err(InvoiceDeliveryError::PaymentMismatch);
        }
        InvoicePaymentStatus::Settled { .. } => {}
    }

    // The action alone does not start the appeal timer. The sequencer starts it
    // only when it accepts and appends this action to the pool event chain.
    let entry = block
        .block
        .entries
        .iter()
        .find(|entry| {
            entry.order_id == intent.intent.order_id
                && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
        })
        .ok_or(InvoiceDeliveryError::NotAccepted)?;
    let action = PoolOrderActionV1::sign(
        intent.intent.chain_genesis_hash,
        intent.intent.pool_id,
        block.block.sequence,
        entry.queue_sequence,
        intent.intent.order_id,
        intent.intent.sats_amount,
        intent.request_commitment()?,
        PoolOrderActionKind::FiatPaid,
        provider_key,
    )?;
    Ok(action)
}
