//! Provider-side Lightning invoice backend contract.

use std::{error::Error, fmt};

use absl_protocol::terms::TermsV2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedInvoice {
    /// BOLT11 returned by the provider backend. In the planned open-ledger flow,
    /// the provider submits it to ABSL after admission and ABSL relays it.
    pub bolt11: String,
    pub payment_hash: [u8; 32],
    pub amount_sats: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub payee_node_id: [u8; 33],
}

/// Metadata independently decoded by the ABSL invoice gateway from the
/// provider-submitted BOLT11 string. Do not populate this from provider JSON.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedInvoice {
    pub payment_hash: [u8; 32],
    pub amount_sats: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub payee_node_id: [u8; 33],
}

/// BOLT11 parser/verifier boundary for the ABSL invoice-delivery service.
/// An implementation must parse the invoice string and validate its
/// signature/checksum before returning these fields.
pub trait LightningInvoiceDecoder: Send + Sync {
    fn decode_and_verify(&self, bolt11: &str) -> Result<DecodedInvoice, LightningError>;
}

/// Compare data parsed from the BOLT11 string with the accepted private Terms.
pub fn validate_invoice_terms(
    invoice: &DecodedInvoice,
    terms: &TermsV2,
) -> Result<(), LightningError> {
    if terms.validate().is_err()
        || invoice.payment_hash != terms.invoice_payment_hash
        || invoice.amount_sats != terms.sats_amount
        || invoice.created_at != terms.invoice_created_at
        || invoice.expires_at != terms.invoice_expiry
        || invoice.payee_node_id != terms.ln_payee_node_id
    {
        return Err(LightningError::InvalidInvoice);
    }
    Ok(())
}

/// Result of asking the provider's own Lightning backend about an invoice.
/// `Unknown` and `Pending` are deliberately non-terminal: neither may release
/// a reservation or be presented as proof that payment failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvoicePaymentStatus {
    Unknown,
    Pending,
    Settled {
        payment_hash: [u8; 32],
        amount_sats: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LightningError {
    Unavailable,
    Rejected,
    InvalidInvoice,
}

impl fmt::Display for LightningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unavailable => "Lightning backend is unavailable",
            Self::Rejected => "Lightning backend rejected the request",
            Self::InvalidInvoice => "Lightning backend returned invalid invoice metadata",
        };
        f.write_str(message)
    }
}

impl Error for LightningError {}

/// Implementations own their node credentials and must return metadata parsed
/// from the invoice they created, not values copied from the request.
pub trait LightningInvoiceBackend: Send + Sync + 'static {
    fn create_invoice(
        &self,
        amount_sats: u64,
        lifetime_seconds: u32,
    ) -> Result<CreatedInvoice, LightningError>;

    /// Try to invalidate an invoice that ABSL could not reserve. A failed
    /// cancellation must not cause the API to disclose that invoice.
    fn cancel_invoice(&self, payment_hash: [u8; 32]) -> Result<(), LightningError>;

    /// Read settlement status from the configured node/backend. A returned
    /// `Settled` result must be derived from backend payment state, not from a
    /// wallet report, provider database flag, or preimage supplied by a
    /// requester.
    fn lookup_payment(
        &self,
        payment_hash: [u8; 32],
    ) -> Result<InvoicePaymentStatus, LightningError>;
}
