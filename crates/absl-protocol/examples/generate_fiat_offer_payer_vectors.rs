//! Emit deterministic test-only ABSL-OFFER/1 and ABSL-PAYER/1 vectors.
//!
//! Usage: `cargo run -p absl-protocol --example generate_fiat_offer_payer_vectors -- offer`
//! or `-- payer`. The private keys are public test data.

use absl_protocol::{
    fiat_offer::{
        DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id, recipient_commitment,
    },
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::json;

const SIGNET_GENESIS: &str = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
const PROVIDER_SECRET: [u8; 32] = [1; 32];
const PAYER_SECRET: [u8; 32] = [4; 32];
const REGISTRAR_SECRET: [u8; 32] = [3; 32];
const RAIL_NAME: &str = "mpesa-tz";
const RECIPIENT: &str = "+255700000001";
const RECIPIENT_SALT: [u8; 32] = [0x5a; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).expect("valid hex");
    }
    bytes
}

fn key(secret: &[u8; 32]) -> (SecretKey, [u8; 32]) {
    let secret_key = SecretKey::from_slice(secret).expect("fixed test key is valid");
    let pair = Keypair::from_secret_key(&Secp256k1::new(), &secret_key);
    (
        secret_key,
        XOnlyPublicKey::from_keypair(&pair).0.serialize(),
    )
}

fn offer_vector() -> serde_json::Value {
    let (provider_secret, provider_key) = key(&PROVIDER_SECRET);
    let (payer_secret, payer_key) = key(&PAYER_SECRET);
    let rail = rail_id(RAIL_NAME).expect("rail name is valid");
    let offer = FiatOfferV1 {
        chain_genesis_hash: unhex(SIGNET_GENESIS),
        pool_id: [2; 32],
        order_id: [3; 32],
        sats_amount: 5_000,
        request_commitment: [4; 32],
        terms_digest: [5; 32],
        provider_key,
        payer_key,
        currency: *b"TZS",
        local_amount_minor: 750_000,
        rail_id: rail,
        delivery_kind: DeliveryKind::Money,
        delivery_class: DeliveryClass::Fast,
        delivery_window_seconds: 900,
        recipient_commitment: recipient_commitment(&rail, &RECIPIENT_SALT, RECIPIENT.as_bytes())
            .expect("recipient commitment"),
        issued_at: 1_790_000_000,
        expires_at: 1_790_000_060,
    };
    let signed = SignedFiatOfferV1::sign(offer, &provider_secret).expect("provider signs");
    let accepted = signed
        .accept(&payer_secret, 1_790_000_010)
        .expect("payer accepts");
    let offer = accepted.offer();
    json!({
        "status": "self-generated-draft",
        "warning": "Test-only private keys. The record proves a signed delivery promise and its acceptance; it proves neither Lightning settlement nor delivery.",
        "input": {
            "chain_genesis_hash": SIGNET_GENESIS,
            "pool_id": hex(&offer.pool_id),
            "order_id": hex(&offer.order_id),
            "sats_amount": offer.sats_amount,
            "request_commitment": hex(&offer.request_commitment),
            "terms_digest": hex(&offer.terms_digest),
            "provider_key": hex(&offer.provider_key),
            "payer_key": hex(&offer.payer_key),
            "currency": "TZS",
            "local_amount_minor": offer.local_amount_minor,
            "rail_name": RAIL_NAME,
            "delivery_kind": 1,
            "delivery_class": 1,
            "delivery_window_seconds": offer.delivery_window_seconds,
            "recipient_identifier_utf8": RECIPIENT,
            "recipient_salt": hex(&RECIPIENT_SALT),
            "issued_at": offer.issued_at,
            "expires_at": offer.expires_at,
            "test_provider_secret_key": hex(&PROVIDER_SECRET),
            "test_payer_secret_key": hex(&PAYER_SECRET)
        },
        "expected": {
            "rail_id": hex(&offer.rail_id),
            "recipient_commitment": hex(&offer.recipient_commitment),
            "record_length": 345,
            "accepted_wire_length": 473,
            "record_hex": hex(&offer.encode().expect("offer encodes")),
            "offer_digest": hex(&offer.digest().expect("digest")),
            "provider_signature": hex(&accepted.signed.provider_signature),
            "payer_signature": hex(&accepted.payer_signature),
            "accepted_wire_hex": hex(&accepted.encode().expect("accepted offer encodes"))
        }
    })
}

fn payer_vector() -> serde_json::Value {
    let (payer_secret, payer_key) = key(&PAYER_SECRET);
    let (registrar_secret, registrar_key) = key(&REGISTRAR_SECRET);
    let record = PayerRegistrationV1 {
        chain_genesis_hash: unhex(SIGNET_GENESIS),
        payer_key,
        registrar_key,
        identity_commitment: [9; 32],
        affiliated_provider_key: [0; 32],
        registered_at: 1_790_000_000,
        valid_until: 1_790_000_000 + 30 * 24 * 60 * 60,
    };
    let signed = SignedPayerRegistrationV1::sign(record, &payer_secret, &registrar_secret)
        .expect("registration signs");
    json!({
        "status": "self-generated-draft",
        "warning": "Test-only private keys. The record proves key control and registrar admission; it does not prove the payer's legal identity or honesty.",
        "input": {
            "chain_genesis_hash": SIGNET_GENESIS,
            "payer_key": hex(&signed.record.payer_key),
            "registrar_key": hex(&signed.record.registrar_key),
            "identity_commitment": hex(&signed.record.identity_commitment),
            "affiliated_provider_key": hex(&signed.record.affiliated_provider_key),
            "registered_at": signed.record.registered_at,
            "valid_until": signed.record.valid_until,
            "test_payer_secret_key": hex(&PAYER_SECRET),
            "test_registrar_secret_key": hex(&REGISTRAR_SECRET)
        },
        "expected": {
            "record_length": 192,
            "signed_wire_length": 320,
            "record_hex": hex(&signed.record.encode().expect("record encodes")),
            "record_hash": hex(&signed.record.record_hash().expect("hash")),
            "payer_signature": hex(&signed.payer_signature),
            "registrar_signature": hex(&signed.registrar_signature),
            "signed_wire_hex": hex(&signed.encode().expect("signed registration encodes"))
        }
    })
}

fn main() {
    let which = std::env::args().nth(1).unwrap_or_default();
    let vector = match which.as_str() {
        "offer" => offer_vector(),
        "payer" => payer_vector(),
        _ => {
            eprintln!("usage: generate_fiat_offer_payer_vectors <offer|payer>");
            std::process::exit(2);
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("vector serializes")
    );
}
