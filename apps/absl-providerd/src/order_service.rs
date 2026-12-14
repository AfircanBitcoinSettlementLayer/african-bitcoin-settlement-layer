//! Provider-side reservation admission operation used by the future HTTP API.
//!
//! The HTTP layer calls this service after requesting an invoice from an
//! injected Lightning backend. Callers using this lower-level operation must
//! build TermsV2 from backend-reported invoice metadata and must not return the
//! invoice to the wallet until the signed receipt and reservation have committed.

use absl_adapters::storage::{SqliteReservationStore, StorageError};
use absl_api::{requests::ReserveOrderRequest, responses::ReserveOrderResponse};
use absl_engine::capacity::CapacityConditions;
use absl_protocol::{errors::ProtocolError, reservation_record::SignedReservationV1};
use secp256k1::SecretKey;

#[derive(Debug)]
pub enum OrderServiceError {
    Protocol(ProtocolError),
    Storage(StorageError),
    WrongChain,
    LogKeyMismatch,
}

impl From<ProtocolError> for OrderServiceError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<StorageError> for OrderServiceError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}

/// Atomically reserve capacity, persist the signed reservation and exposure
/// entry, and build the API response. A failed transaction returns no
/// accepted-order response.
pub fn reserve_order(
    store: &SqliteReservationStore,
    conditions: CapacityConditions,
    expected_chain_genesis_hash: [u8; 32],
    signing_key: &SecretKey,
    request: ReserveOrderRequest,
) -> Result<ReserveOrderResponse, OrderServiceError> {
    request.terms.validate()?;
    if request.terms.chain_genesis_hash != expected_chain_genesis_hash {
        return Err(OrderServiceError::WrongChain);
    }
    if request.terms.log_key_ref != SignedReservationV1::provider_key_for(signing_key) {
        return Err(OrderServiceError::LogKeyMismatch);
    }

    let terms_digest = request.terms.digest()?;
    let (reservation, signed, exposure) = store.reserve_signed(
        request.expected_ledger_revision,
        conditions,
        expected_chain_genesis_hash,
        request.terms.collateral_set_hash,
        request.terms.order_id,
        request.terms.sats_amount,
        terms_digest,
        signing_key,
    )?;
    Ok(ReserveOrderResponse::new(
        &signed,
        &exposure.current,
        exposure.previous.as_ref(),
        reservation.sequence,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use absl_protocol::{reservation_record::SignedReservationV1, terms::TermsV2};
    use secp256k1::{PublicKey, Secp256k1};

    fn conditions() -> CapacityConditions {
        CapacityConditions {
            collateral_sats: Some(100_000),
            fee_reserve_sats: Some(5_000),
            provider_aggregate_cap_sats: Some(47_500),
            collateral_verified: true,
            ledger_verified: true,
            fork_resolved: true,
        }
    }

    fn terms(secret: &SecretKey) -> TermsV2 {
        let key = SignedReservationV1::provider_key_for(secret);
        let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret);
        TermsV2 {
            chain_genesis_hash: [1; 32],
            order_id: [3; 32],
            invoice_payment_hash: [4; 32],
            sats_amount: 20_000,
            invoice_created_at: 100,
            invoice_expiry: 130,
            window_seconds: 900,
            refund_onchain_commit: [5; 32],
            collateral_set_hash: [6; 32],
            collateral_policy_hash: [7; 32],
            provider_key_epoch: 1,
            log_key_ref: key,
            ln_payee_node_id: ln_node.serialize(),
            parameter_set_hash: [8; 32],
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).unwrap();
                let low = (pair[1] as char).to_digit(16).unwrap();
                ((high << 4) | low) as u8
            })
            .collect()
    }

    #[test]
    fn accepted_order_response_contains_the_persisted_verified_receipt() {
        let store = SqliteReservationStore::in_memory().unwrap();
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let order_terms = terms(&key);
        let expected_digest = order_terms.digest().unwrap();
        let response = reserve_order(
            &store,
            conditions(),
            [1; 32],
            &key,
            ReserveOrderRequest {
                expected_ledger_revision: 0,
                terms: order_terms,
            },
        )
        .unwrap();

        assert_eq!(response.sats_amount, 20_000);
        assert_eq!(response.ledger_revision, 1);
        assert!(response.to_json().contains("\"signed_reservation_hex\":"));
        let receipt = SignedReservationV1::decode(&unhex(&response.signed_reservation_hex))
            .expect("API receipt is canonical and signed");
        assert_eq!(receipt.record.terms_digest, expected_digest);
        assert_eq!(store.signed_reservation([3; 32]).unwrap(), Some(receipt));
    }

    #[test]
    fn rejects_wrong_chain_before_reserving_capacity() {
        let store = SqliteReservationStore::in_memory().unwrap();
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let result = reserve_order(
            &store,
            conditions(),
            [9; 32],
            &key,
            ReserveOrderRequest {
                expected_ledger_revision: 0,
                terms: terms(&key),
            },
        );
        assert!(matches!(result, Err(OrderServiceError::WrongChain)));
        assert_eq!(store.revision().unwrap(), 0);
    }
}
