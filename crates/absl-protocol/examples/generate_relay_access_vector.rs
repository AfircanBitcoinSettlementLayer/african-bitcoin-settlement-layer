//! Emit a deterministic test-only ABSL-RELAY/1 vector.
//!
//! Usage: `cargo run -p absl-protocol --example generate_relay_access_vector`.
//! The private key is public test data.

use absl_protocol::relay_access::{RelayAccessV1, SignedRelayAccessV1};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::json;

const PARTY_SECRET: [u8; 32] = [4; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let secret = SecretKey::from_slice(&PARTY_SECRET).expect("fixed test key is valid");
    let party_key =
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret))
            .0
            .serialize();
    let access = RelayAccessV1 {
        pool_id: [0x11; 32],
        order_id: [0x22; 32],
        party_key,
        issued_at: 1_790_000_000,
    };
    let signed = SignedRelayAccessV1::sign(access.clone(), &secret).expect("valid test record");
    let vector = json!({
        "status": "self-generated-draft",
        "warning": "Test-only private key. The record proves the key holder asked for one order's private relay record at about issued_at. It is replayable until it lapses and is not transport security.",
        "input": {
            "pool_id": hex(&access.pool_id),
            "order_id": hex(&access.order_id),
            "party_key": hex(&access.party_key),
            "issued_at": access.issued_at,
            "test_party_secret_key": hex(&PARTY_SECRET),
        },
        "expected": {
            "record_hex": hex(&access.encode().expect("valid test record")),
            "record_length": 120,
            "signature": hex(&signed.signature),
            "signed_wire_hex": hex(&signed.encode().expect("valid test record")),
            "signed_wire_length": 184,
            "max_skew_seconds": 60,
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("vector serializes")
    );
}
