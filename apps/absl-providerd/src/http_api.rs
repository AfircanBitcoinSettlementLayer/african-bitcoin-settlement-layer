//! Legacy provider-local HTTP endpoint for invoices and reservations.
//!
//! This module is transport-ready but deliberately requires the caller to
//! inject a real Lightning backend, durable store, chain parameters, and signer.
//! It binds nowhere on its own and contains no production credentials. It does
//! not implement the planned ABSL-mediated, shared-pool-ledger invoice flow.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use absl_adapters::{
    lightning::{CreatedInvoice, InvoicePaymentStatus, LightningError, LightningInvoiceBackend},
    storage::SqliteReservationStore,
};
use absl_api::{
    requests::{CreateOrderHttpRequest, ReserveOrderRequest},
    responses::CreateOrderHttpResponse,
};
use absl_engine::capacity::CapacityConditions;
use absl_engine::order::{OrderEvent, OrderState};
use absl_protocol::{reservation_record::SignedReservationV1, terms::TermsV2};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secp256k1::SecretKey;
use serde::Deserialize;
use serde_json::json;

use crate::order_service::{OrderServiceError, reserve_order};

pub const CUSTOMER_INVOICE_LIFETIME_SECONDS: u32 = 60;

#[derive(Clone)]
pub struct ProviderHttpConfig {
    pub bind_address: SocketAddr,
    pub chain_genesis_hash: [u8; 32],
    pub collateral_set_hash: [u8; 32],
    pub collateral_policy_hash: [u8; 32],
    pub provider_key_epoch: u64,
    pub parameter_set_hash: [u8; 32],
    pub order_window_seconds: u32,
    pub capacity_conditions: CapacityConditions,
    /// The legacy provider-local `/v1/orders` routes create an invoice before
    /// any shared-ledger reservation and bind no fiat offer. They stay off
    /// unless an operator turns them on for local testing; the supported
    /// order path is the sequencer's intent, relay and offer flow.
    pub enable_legacy_local_orders: bool,
}

#[derive(Clone)]
pub struct ProviderHttpState {
    pub store: Arc<SqliteReservationStore>,
    pub lightning: Arc<dyn LightningInvoiceBackend>,
    pub signing_key: Arc<SecretKey>,
    pub config: ProviderHttpConfig,
}

#[derive(Debug)]
enum HttpApiError {
    BadRequest,
    Conflict,
    LegacyRouteDisabled,
    LightningUnavailable,
    LightningRejected,
    InvalidInvoice,
    Internal,
}

impl IntoResponse for HttpApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest => (StatusCode::BAD_REQUEST, "invalid order request"),
            Self::LegacyRouteDisabled => (
                StatusCode::GONE,
                "legacy provider-local orders are disabled; open orders through the ABSL sequencer",
            ),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "order could not be reserved at current capacity",
            ),
            Self::LightningUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Lightning backend unavailable",
            ),
            Self::LightningRejected => {
                (StatusCode::BAD_GATEWAY, "Lightning invoice creation failed")
            }
            Self::InvalidInvoice => (
                StatusCode::BAD_GATEWAY,
                "Lightning backend returned invalid invoice metadata",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "provider could not complete order admission",
            ),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

/// Create a router with a 8 KiB request-body limit. Bind it to loopback for
/// local development; public deployments need TLS, authentication/rate limits,
/// and operator-managed secrets at the edge.
pub fn router(state: ProviderHttpState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/orders", post(create_order))
        .route("/v1/orders/{order_id}/payment-status", post(payment_status))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(state)
}

/// Start the injected HTTP provider API on its configured address.
pub async fn serve(state: ProviderHttpState) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(state.config.bind_address).await?;
    axum::serve(listener, router(state)).await
}

async fn create_order(
    State(state): State<ProviderHttpState>,
    Json(request): Json<CreateOrderHttpRequest>,
) -> Result<Json<CreateOrderHttpResponse>, HttpApiError> {
    if !state.config.enable_legacy_local_orders {
        return Err(HttpApiError::LegacyRouteDisabled);
    }
    let result = tokio::task::spawn_blocking(move || create_order_blocking(state, request))
        .await
        .map_err(|_| HttpApiError::Internal)??;
    Ok(Json(result))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentStatusRequest {
    /// Canonical TermsV2 bytes returned with the order, hex encoded. This
    /// binds the lookup to the exact invoice in the provider-signed receipt.
    terms_hex: String,
}

#[derive(serde::Serialize)]
struct PaymentStatusResponse {
    payment_status: &'static str,
    order_state: &'static str,
    ledger_revision: u64,
    evidence_source: &'static str,
}

async fn payment_status(
    State(state): State<ProviderHttpState>,
    Path(order_id_hex): Path<String>,
    Json(request): Json<PaymentStatusRequest>,
) -> Result<Json<PaymentStatusResponse>, HttpApiError> {
    let response =
        tokio::task::spawn_blocking(move || payment_status_blocking(state, order_id_hex, request))
            .await
            .map_err(|_| HttpApiError::Internal)??;
    Ok(Json(response))
}

fn payment_status_blocking(
    provider: ProviderHttpState,
    order_id_hex: String,
    request: PaymentStatusRequest,
) -> Result<PaymentStatusResponse, HttpApiError> {
    let order_id = decode_hex_32(&order_id_hex).ok_or(HttpApiError::BadRequest)?;
    let terms = TermsV2::decode(&decode_hex(&request.terms_hex).ok_or(HttpApiError::BadRequest)?)
        .map_err(|_| HttpApiError::BadRequest)?;
    if terms.order_id != order_id {
        return Err(HttpApiError::BadRequest);
    }
    let signed = provider
        .store
        .signed_reservation(order_id)
        .map_err(|_| HttpApiError::Internal)?
        .ok_or(HttpApiError::BadRequest)?;
    let digest = terms.digest().map_err(|_| HttpApiError::BadRequest)?;
    let expected_provider_key = SignedReservationV1::provider_key_for(&provider.signing_key);
    if signed.record.order_id != order_id
        || signed.record.terms_digest != digest
        || signed.record.sats_amount != terms.sats_amount
        || signed.record.chain_genesis_hash != terms.chain_genesis_hash
        || terms.log_key_ref != expected_provider_key
        || signed.record.provider_key != expected_provider_key
    {
        return Err(HttpApiError::BadRequest);
    }

    let status = provider
        .lightning
        .lookup_payment(terms.invoice_payment_hash)
        .map_err(map_lightning_error)?;
    let (payment_status, order_state) = match status {
        InvoicePaymentStatus::Unknown => (
            "unknown",
            state_order(&provider.store, order_id)?
                .map(state_order_name)
                .ok_or(HttpApiError::BadRequest)?,
        ),
        InvoicePaymentStatus::Pending => (
            "pending",
            state_order(&provider.store, order_id)?
                .map(state_order_name)
                .ok_or(HttpApiError::BadRequest)?,
        ),
        InvoicePaymentStatus::Settled {
            payment_hash,
            amount_sats,
        } => {
            if payment_hash != terms.invoice_payment_hash || amount_sats != terms.sats_amount {
                return Err(HttpApiError::InvalidInvoice);
            }
            let order_state = record_settled_payment(&provider.store, order_id)?;
            ("settled", order_state)
        }
    };
    Ok(PaymentStatusResponse {
        payment_status,
        order_state,
        ledger_revision: state_revision(&provider.store)?,
        evidence_source: "provider_lightning_backend",
    })
}

fn record_settled_payment(
    store: &SqliteReservationStore,
    order_id: [u8; 32],
) -> Result<&'static str, HttpApiError> {
    for _ in 0..8 {
        let reservation = store
            .reservation(order_id)
            .map_err(|_| HttpApiError::Internal)?
            .ok_or(HttpApiError::BadRequest)?;
        match reservation.state {
            OrderState::Reserved => {
                apply_lifecycle_event(store, order_id, OrderEvent::InvoiceDelivered)?;
            }
            OrderState::InvoiceIssued
            | OrderState::PaymentPending
            | OrderState::PaymentUnknown
            | OrderState::CancelRequested => {
                apply_lifecycle_event(store, order_id, OrderEvent::PaymentSettled)?;
            }
            OrderState::Paid
            | OrderState::FiatPending
            | OrderState::FiatPaid
            | OrderState::ClaimWindow
            | OrderState::Disputed
            | OrderState::Resolved
            | OrderState::Closed => return Ok(state_order_name(reservation.state)),
            OrderState::ExpiredUnpaid => return Err(HttpApiError::Conflict),
        }
    }
    Err(HttpApiError::Conflict)
}

fn apply_lifecycle_event(
    store: &SqliteReservationStore,
    order_id: [u8; 32],
    event: OrderEvent,
) -> Result<(), HttpApiError> {
    for _ in 0..8 {
        let revision = store.revision().map_err(|_| HttpApiError::Internal)?;
        match store.apply_event(revision, order_id, event) {
            Ok(_) => return Ok(()),
            Err(absl_adapters::storage::StorageError::Engine(
                absl_engine::errors::EngineError::StaleRevision,
            )) => continue,
            Err(_) => return Err(HttpApiError::Conflict),
        }
    }
    Err(HttpApiError::Conflict)
}

fn state_order(
    store: &SqliteReservationStore,
    order_id: [u8; 32],
) -> Result<Option<OrderState>, HttpApiError> {
    Ok(store
        .reservation(order_id)
        .map_err(|_| HttpApiError::Internal)?
        .map(|reservation| reservation.state))
}

fn state_revision(store: &SqliteReservationStore) -> Result<u64, HttpApiError> {
    store.revision().map_err(|_| HttpApiError::Internal)
}

fn state_order_name(state: OrderState) -> &'static str {
    match state {
        OrderState::Reserved => "reserved",
        OrderState::InvoiceIssued => "invoice_issued",
        OrderState::PaymentPending => "payment_pending",
        OrderState::PaymentUnknown => "payment_unknown",
        OrderState::CancelRequested => "cancel_requested",
        OrderState::ExpiredUnpaid => "expired_unpaid",
        OrderState::Paid => "paid",
        OrderState::FiatPending => "fiat_pending",
        OrderState::FiatPaid => "fiat_paid",
        OrderState::ClaimWindow => "claim_window",
        OrderState::Disputed => "disputed",
        OrderState::Resolved => "resolved",
        OrderState::Closed => "closed",
    }
}

fn create_order_blocking(
    state: ProviderHttpState,
    request: CreateOrderHttpRequest,
) -> Result<CreateOrderHttpResponse, HttpApiError> {
    let order_id = decode_hex_32(&request.order_id_hex).ok_or(HttpApiError::BadRequest)?;
    let refund_commit =
        decode_hex_32(&request.refund_onchain_commit_hex).ok_or(HttpApiError::BadRequest)?;
    if request.sats_amount == 0 || order_id == [0; 32] || refund_commit == [0; 32] {
        return Err(HttpApiError::BadRequest);
    }

    let expected_revision = state.store.revision().map_err(|_| HttpApiError::Internal)?;
    let backend = Arc::clone(&state.lightning);
    let invoice = backend
        .create_invoice(request.sats_amount, CUSTOMER_INVOICE_LIFETIME_SECONDS)
        .map_err(map_lightning_error)?;
    if !valid_invoice(&invoice, request.sats_amount) {
        let _ = backend.cancel_invoice(invoice.payment_hash);
        return Err(HttpApiError::InvalidInvoice);
    }

    let signer_key = SignedReservationV1::provider_key_for(&state.signing_key);
    let terms = match build_terms(&state.config, order_id, refund_commit, signer_key, &invoice) {
        Ok(terms) => terms,
        Err(error) => {
            let _ = backend.cancel_invoice(invoice.payment_hash);
            return Err(error);
        }
    };
    let reserve_request = ReserveOrderRequest {
        expected_ledger_revision: expected_revision,
        terms: terms.clone(),
    };
    let accepted = reserve_order(
        &state.store,
        state.config.capacity_conditions,
        state.config.chain_genesis_hash,
        &state.signing_key,
        reserve_request,
    );

    match accepted {
        Ok(_response) => {
            if let Err(error) =
                apply_lifecycle_event(&state.store, order_id, OrderEvent::InvoiceDelivered)
            {
                let _ = backend.cancel_invoice(invoice.payment_hash);
                return Err(error);
            }
            let current_revision = state.store.revision().map_err(|_| HttpApiError::Internal)?;
            let signed = state
                .store
                .signed_reservation(order_id)
                .map_err(|_| HttpApiError::Internal)?
                .ok_or(HttpApiError::Internal)?;
            let exposure = state
                .store
                .signed_exposure_entry(order_id)
                .map_err(|_| HttpApiError::Internal)?
                .ok_or(HttpApiError::Internal)?;
            if signed.record.terms_digest != terms.digest().map_err(|_| HttpApiError::Internal)? {
                return Err(HttpApiError::Internal);
            }
            Ok(JsonResponseBuilder::build(
                &terms,
                invoice.bolt11,
                current_revision,
                &signed,
                &exposure.current,
                exposure.previous.as_ref(),
            )?)
        }
        Err(error) => {
            let _ = backend.cancel_invoice(invoice.payment_hash);
            Err(map_order_error(error))
        }
    }
}

struct JsonResponseBuilder;

impl JsonResponseBuilder {
    fn build(
        terms: &TermsV2,
        invoice: String,
        revision: u64,
        signed: &SignedReservationV1,
        exposure: &absl_protocol::exposure::SignedExposureEntryV1,
        previous_exposure: Option<&absl_protocol::exposure::SignedExposureEntryV1>,
    ) -> Result<CreateOrderHttpResponse, HttpApiError> {
        CreateOrderHttpResponse::new(
            terms,
            invoice,
            revision,
            signed,
            exposure,
            previous_exposure,
        )
        .map_err(|_| HttpApiError::Internal)
    }
}

fn build_terms(
    config: &ProviderHttpConfig,
    order_id: [u8; 32],
    refund_commit: [u8; 32],
    provider_key: [u8; 32],
    invoice: &CreatedInvoice,
) -> Result<TermsV2, HttpApiError> {
    let terms = TermsV2 {
        chain_genesis_hash: config.chain_genesis_hash,
        order_id,
        invoice_payment_hash: invoice.payment_hash,
        sats_amount: invoice.amount_sats,
        invoice_created_at: invoice.created_at,
        invoice_expiry: invoice.expires_at,
        window_seconds: config.order_window_seconds,
        refund_onchain_commit: refund_commit,
        collateral_set_hash: config.collateral_set_hash,
        collateral_policy_hash: config.collateral_policy_hash,
        provider_key_epoch: config.provider_key_epoch,
        log_key_ref: provider_key,
        ln_payee_node_id: invoice.payee_node_id,
        parameter_set_hash: config.parameter_set_hash,
    };
    terms.validate().map_err(|_| HttpApiError::InvalidInvoice)?;
    Ok(terms)
}

fn valid_invoice(invoice: &CreatedInvoice, requested_sats: u64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    invoice.amount_sats == requested_sats
        && !invoice.bolt11.is_empty()
        && invoice.payment_hash != [0; 32]
        && invoice.created_at <= now.saturating_add(5)
        && invoice.expires_at > invoice.created_at
        && invoice.expires_at - invoice.created_at <= u64::from(CUSTOMER_INVOICE_LIFETIME_SECONDS)
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect()
}

fn map_lightning_error(error: LightningError) -> HttpApiError {
    match error {
        LightningError::Unavailable => HttpApiError::LightningUnavailable,
        LightningError::Rejected => HttpApiError::LightningRejected,
        LightningError::InvalidInvoice => HttpApiError::InvalidInvoice,
    }
}

fn map_order_error(error: OrderServiceError) -> HttpApiError {
    match error {
        OrderServiceError::Storage(absl_adapters::storage::StorageError::Engine(
            absl_engine::errors::EngineError::StaleRevision
            | absl_engine::errors::EngineError::OrderAbovePerOrderLimit
            | absl_engine::errors::EngineError::OrderAboveUnencumberedCollateral
            | absl_engine::errors::EngineError::OrderAboveAvailableCapacity
            | absl_engine::errors::EngineError::ProviderCapAboveProtocolLimit,
        )) => HttpApiError::Conflict,
        OrderServiceError::Storage(absl_adapters::storage::StorageError::Engine(_)) => {
            HttpApiError::Conflict
        }
        OrderServiceError::WrongChain | OrderServiceError::LogKeyMismatch => HttpApiError::Internal,
        OrderServiceError::Protocol(_) | OrderServiceError::Storage(_) => HttpApiError::Internal,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use absl_protocol::exposure::{ExposureAction, SignedExposureEntryV1};
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use secp256k1::{PublicKey, Secp256k1};
    use tower::ServiceExt;

    use super::*;

    struct FakeLightning {
        invoice: CreatedInvoice,
        cancelled: Arc<Mutex<Vec<[u8; 32]>>>,
        payment_status: InvoicePaymentStatus,
    }

    impl LightningInvoiceBackend for FakeLightning {
        fn create_invoice(
            &self,
            amount_sats: u64,
            lifetime_seconds: u32,
        ) -> Result<CreatedInvoice, LightningError> {
            let mut invoice = self.invoice.clone();
            invoice.amount_sats = amount_sats;
            invoice.expires_at = invoice.created_at + u64::from(lifetime_seconds);
            Ok(invoice)
        }

        fn cancel_invoice(&self, payment_hash: [u8; 32]) -> Result<(), LightningError> {
            self.cancelled.lock().unwrap().push(payment_hash);
            Ok(())
        }

        fn lookup_payment(
            &self,
            _payment_hash: [u8; 32],
        ) -> Result<InvoicePaymentStatus, LightningError> {
            Ok(self.payment_status.clone())
        }
    }

    fn state(signing_key: SecretKey) -> ProviderHttpState {
        let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret);
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lightning = Arc::new(FakeLightning {
            invoice: CreatedInvoice {
                bolt11: "test-invoice-only".to_owned(),
                payment_hash: [6; 32],
                amount_sats: 1,
                created_at,
                expires_at: created_at + 60,
                payee_node_id: ln_node.serialize(),
            },
            cancelled: Arc::new(Mutex::new(Vec::new())),
            payment_status: InvoicePaymentStatus::Pending,
        });
        ProviderHttpState {
            store: Arc::new(SqliteReservationStore::in_memory().unwrap()),
            lightning,
            signing_key: Arc::new(signing_key),
            config: ProviderHttpConfig {
                bind_address: "127.0.0.1:0".parse().unwrap(),
                chain_genesis_hash: [1; 32],
                collateral_set_hash: [7; 32],
                collateral_policy_hash: [8; 32],
                provider_key_epoch: 1,
                parameter_set_hash: [9; 32],
                order_window_seconds: 900,
                capacity_conditions: CapacityConditions {
                    collateral_sats: Some(100_000),
                    fee_reserve_sats: Some(5_000),
                    provider_aggregate_cap_sats: Some(47_500),
                    collateral_verified: true,
                    ledger_verified: true,
                    fork_resolved: true,
                },
                enable_legacy_local_orders: true,
            },
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn body(order_id: [u8; 32], sats: u64) -> String {
        format!(
            "{{\"order_id_hex\":\"{}\",\"sats_amount\":{},\"refund_onchain_commit_hex\":\"{}\"}}",
            hex(&order_id),
            sats,
            hex(&[5; 32])
        )
    }

    #[tokio::test]
    async fn legacy_local_orders_are_refused_unless_the_operator_enables_them() {
        let mut provider_state = state(SecretKey::from_slice(&[1; 32]).unwrap());
        provider_state.config.enable_legacy_local_orders = false;
        let response = router(provider_state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/orders")
                    .header("content-type", "application/json")
                    .body(Body::from(body([3; 32], 20_000)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GONE);
        // Nothing was reserved and no invoice was created.
        assert_eq!(provider_state.store.revision().unwrap(), 0);
    }

    #[tokio::test]
    async fn endpoint_returns_invoice_only_with_committed_matching_receipt() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let mut provider_state = state(key);
        let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret);
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let lightning = Arc::new(FakeLightning {
            invoice: CreatedInvoice {
                bolt11: "ln-test-invoice".to_owned(),
                payment_hash: [6; 32],
                amount_sats: 1,
                created_at,
                expires_at: created_at + 60,
                payee_node_id: ln_node.serialize(),
            },
            cancelled: Arc::new(Mutex::new(Vec::new())),
            payment_status: InvoicePaymentStatus::Pending,
        });
        provider_state.lightning = lightning;
        let app = router(provider_state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/orders")
                    .header("content-type", "application/json")
                    .body(Body::from(body([3; 32], 20_000)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["invoice_bolt11"], "ln-test-invoice");
        let terms_bytes = unhex(json["terms_hex"].as_str().unwrap());
        let terms = TermsV2::decode(&terms_bytes).unwrap();
        let signed =
            SignedReservationV1::decode(&unhex(json["signed_reservation_hex"].as_str().unwrap()))
                .unwrap();
        assert_eq!(signed.record.terms_digest, terms.digest().unwrap());
        let exposure = SignedExposureEntryV1::decode(&unhex(
            json["signed_exposure_entry_hex"].as_str().unwrap(),
        ))
        .unwrap();
        exposure.verify_first_entry().unwrap();
        assert_eq!(exposure.record.action, ExposureAction::Reserve);
        assert_eq!(exposure.record.order_id, terms.order_id);
        assert_eq!(
            json["previous_signed_exposure_entry_hex"],
            serde_json::Value::Null
        );
        assert_eq!(provider_state.store.revision().unwrap(), 2);
    }

    #[tokio::test]
    async fn payment_status_requires_backend_settlement_and_keeps_exposure_reserved() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let mut provider_state = state(key);
        let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret);
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cancelled = Arc::new(Mutex::new(Vec::new()));
        provider_state.lightning = Arc::new(FakeLightning {
            invoice: CreatedInvoice {
                bolt11: "ln-test-invoice".to_owned(),
                payment_hash: [6; 32],
                amount_sats: 1,
                created_at,
                expires_at: created_at + 60,
                payee_node_id: ln_node.serialize(),
            },
            cancelled: Arc::clone(&cancelled),
            payment_status: InvoicePaymentStatus::Pending,
        });

        let create_response = router(provider_state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/orders")
                    .header("content-type", "application/json")
                    .body(Body::from(body([3; 32], 20_000)))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created: serde_json::Value = serde_json::from_slice(
            &to_bytes(create_response.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let terms_hex = created["terms_hex"].as_str().unwrap();

        let pending = router(provider_state.clone())
            .oneshot(payment_status_request([3; 32], terms_hex))
            .await
            .unwrap();
        assert_eq!(pending.status(), StatusCode::OK);
        let pending_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(pending.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(pending_json["payment_status"], "pending");
        assert_eq!(pending_json["order_state"], "invoice_issued");
        assert_eq!(
            provider_state
                .store
                .capacity(provider_state.config.capacity_conditions)
                .unwrap()
                .active_exposure_sats,
            20_000
        );

        provider_state.lightning = Arc::new(FakeLightning {
            invoice: CreatedInvoice {
                bolt11: "ln-test-invoice".to_owned(),
                payment_hash: [6; 32],
                amount_sats: 1,
                created_at,
                expires_at: created_at + 60,
                payee_node_id: ln_node.serialize(),
            },
            cancelled,
            payment_status: InvoicePaymentStatus::Settled {
                payment_hash: [6; 32],
                amount_sats: 20_000,
            },
        });
        let settled = router(provider_state.clone())
            .oneshot(payment_status_request([3; 32], terms_hex))
            .await
            .unwrap();
        assert_eq!(settled.status(), StatusCode::OK);
        let settled_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(settled.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(settled_json["payment_status"], "settled");
        assert_eq!(settled_json["order_state"], "paid");
        assert_eq!(
            provider_state
                .store
                .capacity(provider_state.config.capacity_conditions)
                .unwrap()
                .active_exposure_sats,
            20_000
        );
    }

    fn payment_status_request(order_id: [u8; 32], terms_hex: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/v1/orders/{}/payment-status", hex(&order_id)))
            .header("content-type", "application/json")
            .body(Body::from(format!("{{\"terms_hex\":\"{terms_hex}\"}}")))
            .unwrap()
    }

    #[tokio::test]
    async fn endpoint_cancels_invoice_and_does_not_return_it_if_capacity_rejects() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let mut provider_state = state(key);
        let lightning = Arc::new(FakeLightning {
            invoice: {
                let ln_secret = SecretKey::from_slice(&[2; 32]).unwrap();
                let ln_node = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret);
                let created_at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                CreatedInvoice {
                    bolt11: "must-not-escape".to_owned(),
                    payment_hash: [6; 32],
                    amount_sats: 1,
                    created_at,
                    expires_at: created_at + 60,
                    payee_node_id: ln_node.serialize(),
                }
            },
            cancelled: Arc::new(Mutex::new(Vec::new())),
            payment_status: InvoicePaymentStatus::Pending,
        });
        provider_state.lightning = lightning.clone();
        let app = router(provider_state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/orders")
                    .header("content-type", "application/json")
                    .body(Body::from(body([3; 32], 30_000)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("must-not-escape"));
        assert_eq!(provider_state.store.revision().unwrap(), 0);
        assert_eq!(lightning.cancelled.lock().unwrap().as_slice(), &[[6; 32]]);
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
}
