//! Draft ABSL-TERMS/2 canonical encoding and validation.
//!
//! This implementation records the current project baseline as a concrete
//! proposal. The byte layout and its vectors still require protocol ratification
//! and an independently written second encoder before interoperability claims.

use secp256k1::{PublicKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

/// Fixed ASCII tag. Its bytes are included in the canonical record.
pub const TERMS_V2_TAG: &[u8; 12] = b"ABSL-TERMS/2";
/// The invoice may not remain payable for more than this period after
/// creation: ten minutes, so a payer on a slow or congested network can
/// still pay. The provider sets the exact lifetime in the signed Terms, and
/// both sides agree to it before payment.
pub const MAX_INVOICE_LIFETIME_SECONDS: u64 = 600;
/// Exact fixed-width canonical record size.
pub const TERMS_V2_LEN: usize = 337;
const DIGEST_DOMAIN: &[u8] = b"ABSL/TERMS/2/digest\0";

/// A version 2 order-terms record.
///
/// Every integer is encoded as unsigned big-endian. Hashes and public keys are
/// raw fixed-width bytes. Text is intentionally absent from this binary record
/// so there are no Unicode normalization or alternate-text encodings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TermsV2 {
    pub chain_genesis_hash: [u8; 32],
    pub order_id: [u8; 32],
    pub invoice_payment_hash: [u8; 32],
    pub sats_amount: u64,
    pub invoice_created_at: u64,
    pub invoice_expiry: u64,
    pub window_seconds: u32,
    pub refund_onchain_commit: [u8; 32],
    pub collateral_set_hash: [u8; 32],
    pub collateral_policy_hash: [u8; 32],
    /// Monotonic epoch for the provider log signing key.
    pub provider_key_epoch: u64,
    /// x-only secp256k1 point encoding (32 bytes).
    pub log_key_ref: [u8; 32],
    /// Compressed secp256k1 point encoding (33 bytes).
    pub ln_payee_node_id: [u8; 33],
    /// Hash of the versioned parameter set used for caps and admission rules.
    pub parameter_set_hash: [u8; 32],
}

impl TermsV2 {
    /// Validate semantic constraints that are independent of external invoice
    /// parsing and chain state.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.sats_amount == 0 {
            return Err(ProtocolError::ZeroAmount);
        }
        if self.provider_key_epoch == 0 {
            return Err(ProtocolError::InvalidProviderKeyEpoch);
        }
        for id in [
            &self.chain_genesis_hash,
            &self.order_id,
            &self.invoice_payment_hash,
            &self.refund_onchain_commit,
            &self.collateral_set_hash,
            &self.collateral_policy_hash,
            &self.parameter_set_hash,
        ] {
            if id.iter().all(|byte| *byte == 0) {
                return Err(ProtocolError::ZeroIdentifier);
            }
        }
        if self.window_seconds == 0
            || self.invoice_expiry <= self.invoice_created_at
            || self.invoice_expiry - self.invoice_created_at > MAX_INVOICE_LIFETIME_SECONDS
        {
            return Err(ProtocolError::InvalidInvoiceWindow);
        }
        XOnlyPublicKey::from_slice(&self.log_key_ref)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        PublicKey::from_slice(&self.ln_payee_node_id)
            .map_err(|_| ProtocolError::InvalidCompressedPublicKey)?;
        Ok(())
    }

    /// Produce the single canonical fixed-width byte representation.
    pub fn encode(&self) -> Result<[u8; TERMS_V2_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0_u8; TERMS_V2_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, TERMS_V2_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.order_id);
        append(&mut out, &mut cursor, &self.invoice_payment_hash);
        append(&mut out, &mut cursor, &self.sats_amount.to_be_bytes());
        append(
            &mut out,
            &mut cursor,
            &self.invoice_created_at.to_be_bytes(),
        );
        append(&mut out, &mut cursor, &self.invoice_expiry.to_be_bytes());
        append(&mut out, &mut cursor, &self.window_seconds.to_be_bytes());
        append(&mut out, &mut cursor, &self.refund_onchain_commit);
        append(&mut out, &mut cursor, &self.collateral_set_hash);
        append(&mut out, &mut cursor, &self.collateral_policy_hash);
        append(
            &mut out,
            &mut cursor,
            &self.provider_key_epoch.to_be_bytes(),
        );
        append(&mut out, &mut cursor, &self.log_key_ref);
        append(&mut out, &mut cursor, &self.ln_payee_node_id);
        append(&mut out, &mut cursor, &self.parameter_set_hash);
        debug_assert_eq!(cursor, TERMS_V2_LEN);
        Ok(out)
    }

    /// Parse exactly one canonical record; trailing bytes are rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != TERMS_V2_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<12>(bytes, &mut cursor) != *TERMS_V2_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            invoice_payment_hash: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            invoice_created_at: u64::from_be_bytes(take(bytes, &mut cursor)),
            invoice_expiry: u64::from_be_bytes(take(bytes, &mut cursor)),
            window_seconds: u32::from_be_bytes(take(bytes, &mut cursor)),
            refund_onchain_commit: take(bytes, &mut cursor),
            collateral_set_hash: take(bytes, &mut cursor),
            collateral_policy_hash: take(bytes, &mut cursor),
            provider_key_epoch: u64::from_be_bytes(take(bytes, &mut cursor)),
            log_key_ref: take(bytes, &mut cursor),
            ln_payee_node_id: take(bytes, &mut cursor),
            parameter_set_hash: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    /// SHA-256 digest with a dedicated domain prefix.
    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let encoded = self.encode()?;
        let mut hash = Sha256::new();
        hash.update(DIGEST_DOMAIN);
        hash.update(encoded);
        Ok(hash.finalize().into())
    }
}

fn append<const N: usize>(out: &mut [u8; TERMS_V2_LEN], cursor: &mut usize, value: &[u8; N]) {
    out[*cursor..*cursor + N].copy_from_slice(value);
    *cursor += N;
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let result = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length");
    *cursor += N;
    result
}
