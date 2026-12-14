//! Versioned API response structures.

use absl_protocol::{
    errors::ProtocolError, exposure::SignedExposureEntryV1,
    invoice_binding::SignedInvoiceBindingV1, order_intent::SignedOrderIntentV1,
    pool_block::SignedPoolBlockV1, pool_registration::SignedPoolRegistrationV1,
    reservation_record::SignedReservationV1, terms::TermsV2,
};
use serde::Serialize;

/// Response to an accepted reservation. Wallets verify both the signed order
/// receipt and signed exposure entry before showing `INSURED`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReserveOrderResponse {
    pub order_id_hex: String,
    pub sats_amount: u64,
    pub ledger_revision: u64,
    pub signed_reservation_hex: String,
    pub signed_exposure_entry_hex: String,
    pub previous_signed_exposure_entry_hex: Option<String>,
}

/// Publicly returned order package. The BOLT11 invoice and canonical terms are
/// included only after the matching reservation and exposure entry commit durably.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CreateOrderHttpResponse {
    pub order_id_hex: String,
    pub sats_amount: u64,
    pub ledger_revision: u64,
    pub invoice_bolt11: String,
    pub terms_hex: String,
    pub signed_reservation_hex: String,
    pub signed_exposure_entry_hex: String,
    pub previous_signed_exposure_entry_hex: Option<String>,
}

/// Complete wallet-facing package for the new open-ledger flow. A sequencer
/// service returns `PendingOrderIntentResponse` first; this package can only be
/// assembled after a block accepts the intent and the provider creates and
/// binds the invoice.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenLedgerOrderPackageResponse {
    pub order_id_hex: String,
    pub sats_amount: u64,
    pub invoice_bolt11: String,
    pub intent_hex: String,
    pub signed_pool_registration_hex: String,
    pub signed_pool_block_hex: String,
    pub terms_hex: String,
    pub signed_invoice_binding_hex: String,
}

/// Response while an order intent is waiting for its pool's next block. This
/// must never be displayed as insured or accompanied by an invoice.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PendingOrderIntentResponse {
    pub order_id_hex: String,
    pub pool_id_hex: String,
    pub status: &'static str,
    pub insured: bool,
}

impl OpenLedgerOrderPackageResponse {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        intent: &SignedOrderIntentV1,
        invoice_bolt11: String,
        registration: &SignedPoolRegistrationV1,
        block: &SignedPoolBlockV1,
        terms: &TermsV2,
        binding: &SignedInvoiceBindingV1,
    ) -> Result<Self, ProtocolError> {
        if invoice_bolt11.is_empty() {
            return Err(ProtocolError::InvalidInvoiceBinding);
        }
        registration.verify()?;
        block.verify()?;
        binding.verify()?;
        binding
            .record
            .verify_accepted_intent(&block.block, intent, terms)?;
        let order_intent = &intent.intent;
        if registration.record.pool_id != order_intent.pool_id
            || registration.record.chain_genesis_hash != order_intent.chain_genesis_hash
            || registration.record.pool_id != terms.collateral_set_hash
            || registration.record.collateral_policy_hash != terms.collateral_policy_hash
            || binding.record.provider_key != registration.record.provider_key
            || block.block.pool_id != registration.record.pool_id
            || block.block.sequencer_key != registration.record.sequencer_key
            || block.block.net_base_sats != registration.record.net_base_sats()
            || block.block.aggregate_cap_sats != registration.record.aggregate_cap_sats
        {
            return Err(ProtocolError::InvalidPoolRegistration);
        }
        Ok(Self {
            order_id_hex: encode_hex(&order_intent.order_id),
            sats_amount: order_intent.sats_amount,
            invoice_bolt11,
            intent_hex: encode_hex(&intent.encode()?),
            signed_pool_registration_hex: encode_hex(&registration.encode()?),
            signed_pool_block_hex: encode_hex(&block.encode()?),
            terms_hex: encode_hex(&terms.encode()?),
            signed_invoice_binding_hex: encode_hex(&binding.encode()?),
        })
    }
}

impl CreateOrderHttpResponse {
    pub fn new(
        terms: &TermsV2,
        invoice_bolt11: String,
        ledger_revision: u64,
        signed_reservation: &SignedReservationV1,
        exposure: &SignedExposureEntryV1,
        previous_exposure: Option<&SignedExposureEntryV1>,
    ) -> Result<Self, ProtocolError> {
        Ok(Self {
            order_id_hex: encode_hex(&terms.order_id),
            sats_amount: terms.sats_amount,
            ledger_revision,
            invoice_bolt11,
            terms_hex: encode_hex(&terms.encode()?),
            signed_reservation_hex: encode_hex(&signed_reservation.encode()?),
            signed_exposure_entry_hex: encode_hex(&exposure.encode()?),
            previous_signed_exposure_entry_hex: previous_exposure
                .map(SignedExposureEntryV1::encode)
                .transpose()?
                .as_ref()
                .map(|wire| encode_hex(wire)),
        })
    }
}

impl ReserveOrderResponse {
    pub fn new(
        signed_reservation: &SignedReservationV1,
        exposure: &SignedExposureEntryV1,
        previous_exposure: Option<&SignedExposureEntryV1>,
        ledger_revision: u64,
    ) -> Result<Self, ProtocolError> {
        let wire = signed_reservation.encode()?;
        let order_id_hex = encode_hex(&signed_reservation.record.order_id);
        let signed_reservation_hex = encode_hex(&wire);
        let signed_exposure_entry_hex = encode_hex(&exposure.encode()?);
        let previous_signed_exposure_entry_hex = previous_exposure
            .map(SignedExposureEntryV1::encode)
            .transpose()?
            .as_ref()
            .map(|wire| encode_hex(wire));
        Ok(Self {
            order_id_hex,
            sats_amount: signed_reservation.record.sats_amount,
            ledger_revision,
            signed_reservation_hex,
            signed_exposure_entry_hex,
            previous_signed_exposure_entry_hex,
        })
    }

    /// Encode this response as JSON. All string fields are protocol hex, so
    /// they contain only JSON-safe hexadecimal characters.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self)
            .expect("serializing a response with strings and integers cannot fail")
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(HEX[(byte >> 4) as usize]));
        text.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    text
}
