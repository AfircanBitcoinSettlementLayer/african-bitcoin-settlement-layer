//! Proof that an order's Lightning invoice was paid.
//!
//! The Terms a provider signs for an order name the invoice's payment hash.
//! Only the provider's Lightning node knows the preimage of that hash, and
//! it gives the preimage up only by taking the payment. So a preimage that
//! hashes to the order's payment hash proves the provider was paid, whatever
//! the provider says. Anyone may hand the preimage in: it is the proof.

use absl_protocol::terms::TermsV2;

use super::*;
use crate::bolt11::preimage_matches;

/// A recorded proof of payment for one order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentProof {
    /// The payment hash in the order's signed Terms and in its invoice.
    pub payment_hash: [u8; 32],
    /// The secret whose SHA-256 is that hash.
    pub preimage: [u8; 32],
    pub recorded_at: u64,
}

impl SqliteSequencerStore {
    /// Record the preimage of an order's invoice. Refused when the provider
    /// has not delivered the order's package yet, or when the preimage does
    /// not hash to the payment hash in the order's Terms. Recording the same
    /// preimage again changes nothing.
    pub fn record_payment_preimage(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        preimage: [u8; 32],
        now: u64,
    ) -> Result<PaymentProof, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let terms: Option<Option<Vec<u8>>> = connection
            .query_row(
                "SELECT terms FROM sequencer_order_relay WHERE pool_id=?1 AND order_id=?2",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let terms = terms
            .ok_or(SequencerStoreError::OrderNotAccepted)?
            .ok_or(SequencerStoreError::OrderPackageNotDelivered)?;
        let payment_hash = TermsV2::decode(&terms)?.invoice_payment_hash;
        if !preimage_matches(&preimage, &payment_hash) {
            return Err(SequencerStoreError::InvalidPaymentPreimage);
        }
        connection.execute(
            "INSERT OR IGNORE INTO sequencer_payment_proofs(pool_id, order_id, preimage, recorded_at) VALUES(?1, ?2, ?3, ?4)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                preimage.as_slice(),
                to_i64(now)?
            ],
        )?;
        let recorded_at: i64 = connection.query_row(
            "SELECT recorded_at FROM sequencer_payment_proofs WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )?;
        Ok(PaymentProof {
            payment_hash,
            preimage,
            recorded_at: positive(recorded_at)?,
        })
    }

    /// The proof of payment recorded for an order, if any.
    pub fn payment_proof(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<PaymentProof>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let row: Option<(Vec<u8>, i64, Vec<u8>)> = connection
            .query_row(
                "SELECT p.preimage, p.recorded_at, r.terms FROM sequencer_payment_proofs p JOIN sequencer_order_relay r ON r.pool_id=p.pool_id AND r.order_id=p.order_id WHERE p.pool_id=?1 AND p.order_id=?2",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(preimage, recorded_at, terms)| {
            Ok(PaymentProof {
                payment_hash: TermsV2::decode(&terms)?.invoice_payment_hash,
                preimage: fixed::<32>(&preimage, "preimage")?,
                recorded_at: positive(recorded_at)?,
            })
        })
        .transpose()
    }
}
