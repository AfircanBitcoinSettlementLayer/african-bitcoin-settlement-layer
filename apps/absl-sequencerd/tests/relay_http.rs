//! The open-ledger order flow over the sequencer's HTTP routes: intent, block,
//! private relay of the provider's package, payer acceptance, FIAT_PAID.
//!
//! Pool registration and block commit are done on the store directly: the
//! first needs verified Bitcoin collateral and the second runs on a timer.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use absl_adapters::{bitcoin::VerifiedPoolCollateral, sequencer::SqliteSequencerStore};
use absl_protocol::{
    fiat_offer::{
        AcceptedFiatOfferV1, DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id,
        recipient_commitment,
    },
    invoice_binding::{InvoiceBindingV1, SignedInvoiceBindingV1},
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_block::{PayerBlockV1, SignedPayerBlockV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_block::SignedPoolBlockV1,
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1, SignedPoolLifecycleEventV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    relay_access::{RelayAccessV1, SignedRelayAccessV1},
    terms::TermsV2,
};
use absl_sequencerd::{AppState, RELAY_ACCESS_HEADER, router};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{Value, json};
use tower::ServiceExt;

const CHAIN: [u8; 32] = [1; 32];
const POLICY: [u8; 32] = [2; 32];
const ORDER: [u8; 32] = [5; 32];
const PROVIDER: u8 = 20;
const SEQUENCER: u8 = 21;
const PAYER: u8 = 22;
const OUTSIDER: u8 = 23;

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    call(
        app,
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    call(
        app,
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn relay(app: &Router, pool: [u8; 32], party: u8, issued_at: u64) -> (StatusCode, Value) {
    let access = SignedRelayAccessV1::sign(
        RelayAccessV1 {
            pool_id: pool,
            order_id: ORDER,
            party_key: xonly(party),
            issued_at,
        },
        &secret(party),
    )
    .unwrap();
    call(
        app,
        Request::builder()
            .uri(format!(
                "/v1/pools/{}/orders/{}/relay",
                hex(&pool),
                hex(&ORDER)
            ))
            .header(RELAY_ACCESS_HEADER, hex(&access.encode().unwrap()))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn open_ledger_order_runs_end_to_end_over_http() {
    let store = Arc::new(SqliteSequencerStore::in_memory(xonly(SEQUENCER)).unwrap());
    let outpoints = [PoolOutPointV1 {
        txid: [3; 32],
        vout: 0,
    }];
    let commitment = PoolRegistrationV1::outpoint_set_commitment(&outpoints).unwrap();
    let registration = SignedPoolRegistrationV1::sign(
        PoolRegistrationV1 {
            chain_genesis_hash: CHAIN,
            pool_id: PoolRegistrationV1::derive_pool_id(
                &CHAIN,
                &xonly(PROVIDER),
                &POLICY,
                &commitment,
            ),
            provider_key: xonly(PROVIDER),
            collateral_policy_hash: POLICY,
            outpoint_set_commitment: commitment,
            collateral_verification_ref: [4; 32],
            collateral_sats: 10_000,
            fee_reserve_sats: 0,
            aggregate_cap_sats: 5_000,
            sequencer_key: xonly(SEQUENCER),
            registry_sequence: 1,
            previous_registration_hash: [0; 32],
        },
        &secret(SEQUENCER),
    )
    .unwrap();
    let pool = registration.record.pool_id;
    store
        .register_verified_pool(
            registration,
            &VerifiedPoolCollateral {
                note_values: Vec::new(),
                note_heights: Vec::new(),
                outpoint_set_commitment: commitment,
                collateral_sats: 10_000,
                tip_height: 100,
                lowest_confirmation_height: 94,
                tip_hash: [9; 32],
                verification_reference: [4; 32],
            },
        )
        .unwrap();
    let app = router(AppState::new(store.clone(), Arc::new(secret(SEQUENCER))));
    let order_path = format!("/v1/pools/{}/orders/{}", hex(&pool), hex(&ORDER));
    let start = now();

    // 0. The provider is admitted and publishes the rails it pays out on.
    //    A list signed by someone else is refused.
    {
        use absl_protocol::{
            committee_seat::{ProviderAdmissionV1, SignedProviderAdmissionV1},
            provider_rails::{ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1},
        };
        let admission = SignedProviderAdmissionV1::sign(
            ProviderAdmissionV1 {
                chain_genesis_hash: CHAIN,
                provider_key: xonly(PROVIDER),
                registrar_key: xonly(SEQUENCER),
                identity_commitment: [0x1d; 32],
                registered_at: start - 10,
                valid_until: start + 86_400,
            },
            &secret(PROVIDER),
            &secret(SEQUENCER),
        )
        .unwrap();
        let (status, _) = post(
            &app,
            "/v1/providers",
            json!({"record_hex": hex(&admission.encode().unwrap())}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let rails_path = format!("/v1/providers/{}/rails", hex(&xonly(PROVIDER)));
        let (status, _) = get(&app, &rails_path).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let list = SignedProviderRailsV1::sign(
            ProviderRailsV1 {
                chain_genesis_hash: CHAIN,
                provider_key: xonly(PROVIDER),
                sequence: 1,
                issued_at: start,
                rails: vec![ListedRail {
                    name: "mpesa-tz".into(),
                    currency: *b"TZS",
                    proof: RailProof::OperatorStatement,
                }],
            },
            &secret(PROVIDER),
        )
        .unwrap();
        let body = json!({"record_hex": hex(&list.encode().unwrap())});
        let wrong_path = format!("/v1/providers/{}/rails", hex(&xonly(PAYER)));
        let (status, _) = post(&app, &wrong_path, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = post(&app, &rails_path, body.clone()).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = post(&app, &rails_path, body).await;
        assert_eq!(status, StatusCode::OK);
        let (status, shown) = get(&app, &rails_path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(shown["rails"][0]["name"], "mpesa-tz");
        assert_eq!(shown["rails"][0]["currency"], "TZS");
        assert_eq!(shown["rails"][0]["proof"], "operator_statement");
    }

    // 1. The payer is admitted, then submits a signed intent.
    let payer_registration = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: CHAIN,
            payer_key: xonly(PAYER),
            registrar_key: xonly(SEQUENCER),
            identity_commitment: [0x1d; 32],
            affiliated_provider_key: [0; 32],
            registered_at: start - 10,
            valid_until: start + 86_400,
        },
        &secret(PAYER),
        &secret(SEQUENCER),
    )
    .unwrap();
    let (status, _) = post(
        &app,
        "/v1/payers",
        json!({"record_hex": hex(&payer_registration.encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: CHAIN,
            pool_id: pool,
            order_id: ORDER,
            sats_amount: 1_000,
            refund_commitment: [6; 32],
            wallet_nonce: [7; 32],
        },
        start - 1,
        start + 150,
        &secret(PAYER),
    )
    .unwrap();
    let (status, queued) = post(
        &app,
        "/v1/intents",
        json!({"record_hex": hex(&intent.encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(queued["insured"], false);

    // Before a block accepts the order, the relay shows nothing to anyone.
    let (status, _) = relay(&app, pool, PROVIDER, now()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 2. The sequencer commits the block that accepts the order.
    let committed_at = now();
    store
        .commit_next_block(pool, committed_at, committed_at, &secret(SEQUENCER))
        .unwrap()
        .unwrap();

    // 3. The provider fetches the signed intent and block from the relay.
    let (status, for_provider) = relay(&app, pool, PROVIDER, now()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(for_provider["party"], "provider");
    assert_eq!(for_provider["package"], Value::Null);
    let relayed_intent =
        SignedOrderIntentV1::decode(&unhex(for_provider["intent_hex"].as_str().unwrap())).unwrap();
    assert_eq!(relayed_intent, intent);
    let block = SignedPoolBlockV1::decode(&unhex(
        for_provider["signed_pool_block_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let entry = block
        .block
        .entries
        .iter()
        .find(|entry| entry.order_id == ORDER)
        .unwrap();

    // A registered stranger, and a request with no credentials, get nothing.
    let (status, _) = relay(&app, pool, OUTSIDER, now()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &app,
        Request::builder()
            .uri(format!("{order_path}/relay"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. The provider builds Terms, binding and fiat offer, and delivers them.
    let created = now();
    // Only the provider's Lightning node knows this secret; the invoice
    // carries its hash.
    let preimage = [7_u8; 32];
    let payment_hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(preimage).into()
    };
    let invoice = |amount_sats: u64| {
        absl_adapters::bolt11::sign_invoice(
            absl_adapters::bolt11::InvoiceNetwork::Signet,
            amount_sats,
            created,
            60,
            payment_hash,
            [3; 32],
            "ABSL test order",
            &secret(24),
        )
        .unwrap()
        .bolt11
    };
    let terms = TermsV2 {
        chain_genesis_hash: CHAIN,
        order_id: ORDER,
        invoice_payment_hash: payment_hash,
        sats_amount: 1_000,
        invoice_created_at: created,
        invoice_expiry: created + 60,
        window_seconds: 900,
        refund_onchain_commit: relayed_intent.intent.refund_commitment,
        collateral_set_hash: pool,
        collateral_policy_hash: POLICY,
        provider_key_epoch: 1,
        log_key_ref: xonly(PROVIDER),
        ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &secret(24)).serialize(),
        parameter_set_hash: [9; 32],
    };
    let binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: CHAIN,
            pool_id: pool,
            accepted_block_hash: block.block.block_hash().unwrap(),
            block_sequence: block.block.sequence,
            queue_sequence: entry.queue_sequence,
            order_id: ORDER,
            sats_amount: 1_000,
            request_commitment: relayed_intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key: xonly(PROVIDER),
        },
        &secret(PROVIDER),
    )
    .unwrap();
    let rail = rail_id("mpesa-tz").unwrap();
    let wanted_recipient = recipient_commitment(&rail, &[0x5a; 32], b"+255700000001").unwrap();
    let offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            chain_genesis_hash: CHAIN,
            pool_id: pool,
            order_id: ORDER,
            sats_amount: 1_000,
            request_commitment: relayed_intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key: xonly(PROVIDER),
            payer_key: xonly(PAYER),
            currency: *b"TZS",
            local_amount_minor: 150_000,
            rail_id: rail,
            delivery_kind: DeliveryKind::Money,
            delivery_class: DeliveryClass::Fast,
            delivery_window_seconds: 900,
            recipient_commitment: wanted_recipient,
            issued_at: created,
            expires_at: created + 120,
        },
        &secret(PROVIDER),
    )
    .unwrap();
    let package_body = |invoice_bolt11: String| {
        json!({
            "invoice_bolt11": invoice_bolt11,
            "terms_hex": hex(&terms.encode().unwrap()),
            "signed_invoice_binding_hex": hex(&binding.encode().unwrap()),
            "signed_fiat_offer_hex": hex(&offer.encode().unwrap()),
        })
    };
    // The relay reads the invoice itself. Text that is not an invoice, and a
    // real invoice for another amount than the Terms say, are both refused.
    for wrong in ["lntb-test-invoice".to_owned(), invoice(2_000)] {
        let (status, _) = post(&app, &format!("{order_path}/package"), package_body(wrong)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Nothing can be proven paid before the provider's package is in.
    let proof_path = format!("{order_path}/payment-proof");
    let (status, _) = post(&app, &proof_path, json!({"preimage_hex": hex(&preimage)})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = post(
        &app,
        &format!("{order_path}/package"),
        package_body(invoice(1_000)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Proof of payment: the preimage of the invoice's payment hash. A wrong
    // one is refused; the right one is recorded and anyone can read it.
    let (status, _) = get(&app, &proof_path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post(&app, &proof_path, json!({"preimage_hex": hex(&[9; 32])})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, proof) = post(&app, &proof_path, json!({"preimage_hex": hex(&preimage)})).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(proof["payment_hash"], hex(&payment_hash));
    let (status, proof) = get(&app, &proof_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(proof["paid"], true);
    assert_eq!(proof["preimage"], hex(&preimage));

    // The provider cannot report FIAT_PAID before the payer has accepted.
    let paid = PoolOrderActionV1::sign(
        CHAIN,
        pool,
        block.block.sequence,
        entry.queue_sequence,
        ORDER,
        1_000,
        relayed_intent.request_commitment().unwrap(),
        PoolOrderActionKind::FiatPaid,
        &secret(PROVIDER),
    )
    .unwrap();
    let paid_body = json!({"record_hex": hex(&paid.encode().unwrap())});
    let (status, refused) = post(&app, &format!("{order_path}/actions"), paid_body.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        refused["error"],
        "no payer-accepted fiat offer is recorded for this order"
    );

    // 5. The payer fetches the package, verifies it with the wallet SDK,
    //    countersigns the offer and returns it.
    let (status, for_payer) = relay(&app, pool, PAYER, now()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(for_payer["party"], "payer");
    let package = &for_payer["package"];
    assert_eq!(package["invoice_bolt11"], invoice(1_000));
    // The payer reads the invoice for itself before paying.
    let read =
        absl_adapters::bolt11::decode_bolt11(package["invoice_bolt11"].as_str().unwrap()).unwrap();
    assert_eq!(read.invoice.payment_hash, payment_hash);
    assert_eq!(read.invoice.amount_sats, 1_000);
    let field = |value: &Value| unhex(value.as_str().unwrap());
    let payer_registration_view =
        SignedPoolRegistrationV1::decode(&field(&for_payer["signed_pool_registration_hex"]))
            .unwrap();
    let payer_block =
        SignedPoolBlockV1::decode(&field(&for_payer["signed_pool_block_hex"])).unwrap();
    let payer_terms = TermsV2::decode(&field(&package["terms_hex"])).unwrap();
    let payer_binding =
        SignedInvoiceBindingV1::decode(&field(&package["signed_invoice_binding_hex"])).unwrap();
    let payer_offer = SignedFiatOfferV1::decode(&field(&package["signed_fiat_offer_hex"])).unwrap();
    absl_wallet_sdk::verify_pool_order_package(
        &payer_registration_view,
        &payer_block,
        &intent,
        &payer_terms,
        &payer_binding,
        &xonly(SEQUENCER),
        &xonly(PROVIDER),
    )
    .unwrap();
    absl_wallet_sdk::verify_fiat_offer_before_accepting(
        &payer_offer,
        &intent,
        &payer_terms,
        &payer_binding,
        &xonly(PROVIDER),
        &wanted_recipient,
        now(),
    )
    .unwrap();
    let accepted = payer_offer.accept(&secret(PAYER), now()).unwrap();
    let (status, _) = post(
        &app,
        &format!("{order_path}/offer-acceptance"),
        json!({"record_hex": hex(&accepted.encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 6. The provider sees the acceptance, delivers, and reports FIAT_PAID.
    let (_, for_provider) = relay(&app, pool, PROVIDER, now()).await;
    let seen =
        AcceptedFiatOfferV1::decode(&field(&for_provider["accepted_fiat_offer_hex"])).unwrap();
    assert_eq!(seen, accepted);
    let (status, appended) = post(&app, &format!("{order_path}/actions"), paid_body).await;
    assert_eq!(status, StatusCode::CREATED);
    let event =
        SignedPoolLifecycleEventV1::decode(&field(&appended["event_hex"]), &xonly(SEQUENCER))
            .unwrap();
    assert_eq!(event.record.action.kind, PoolOrderActionKind::FiatPaid);

    // The public event log shows the report; it carries no offer fields.
    let (status, events) = call(
        &app,
        Request::builder()
            .uri(format!("/v1/pools/{}/events", hex(&pool)))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events["events"].as_array().unwrap().len(), 1);

    // 7. Anyone can read the pool's cover and track record.
    let get = |uri: String| Request::builder().uri(uri).body(Body::empty()).unwrap();
    let (status, pool_status) = call(&app, get(format!("/v1/pools/{}/status", hex(&pool)))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pool_status["covered"], true);
    assert_eq!(pool_status["open_exposure_sats"], 1_000);
    assert_eq!(pool_status["payer_cap_sats"], 2_500);
    assert_eq!(pool_status["orders_accepted"], 1);
    assert_eq!(pool_status["no_appeal_rate_bps"], Value::Null);
    // No fee reading has been recorded in this test, and the route says so.
    assert_eq!(pool_status["fee_gauge"]["state"], "not_observed");
    assert_eq!(pool_status["fee_gauge"]["ceiling_sat_per_vb"], 100);
    // This pool was registered without the collateral verifier, so no
    // committee stage has been recorded for it.
    assert_eq!(pool_status["committee"], Value::Null);

    // 8. The per-payer limit: 1,000 open, so 1,501 more is refused.
    let over = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: CHAIN,
            pool_id: pool,
            order_id: [0x51; 32],
            sats_amount: 1_501,
            refund_commitment: [6; 32],
            wallet_nonce: [0x52; 32],
        },
        now() - 1,
        now() + 150,
        &secret(PAYER),
    )
    .unwrap();
    let (status, refused) = post(
        &app,
        "/v1/intents",
        json!({"record_hex": hex(&over.encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        refused["error"],
        "payer's queued and open orders would exceed its limit in this pool"
    );

    // 9. The provider blocks this payer from its own pool. Only the
    //    provider's signature is accepted.
    let block_uri = format!("/v1/pools/{}/payer-blocks", hex(&pool));
    let payer_block = |signer: u8, blocked: bool, issued_at: u64| {
        SignedPayerBlockV1::sign(
            PayerBlockV1 {
                chain_genesis_hash: CHAIN,
                pool_id: pool,
                provider_key: xonly(signer),
                payer_key: xonly(PAYER),
                blocked,
                issued_at,
            },
            &secret(signer),
        )
        .unwrap()
    };
    let (status, _) = post(
        &app,
        &block_uri,
        json!({"record_hex": hex(&payer_block(OUTSIDER, true, now()).encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let issued = now();
    let (status, body) = post(
        &app,
        &block_uri,
        json!({"record_hex": hex(&payer_block(PROVIDER, true, issued).encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["blocked"], true);
    let (_, seen) = call(&app, get(format!("{block_uri}/{}", hex(&xonly(PAYER))))).await;
    assert_eq!(seen["blocked"], true);
    let small = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: CHAIN,
            pool_id: pool,
            order_id: [0x53; 32],
            sats_amount: 100,
            refund_commitment: [6; 32],
            wallet_nonce: [0x54; 32],
        },
        now() - 1,
        now() + 150,
        &secret(PAYER),
    )
    .unwrap();
    let small_body = json!({"record_hex": hex(&small.encode().unwrap())});
    let (status, _) = post(&app, "/v1/intents", small_body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A newer instruction lifts the block.
    let (status, _) = post(
        &app,
        &block_uri,
        json!({"record_hex": hex(&payer_block(PROVIDER, false, issued + 1).encode().unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(&app, "/v1/intents", small_body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}
