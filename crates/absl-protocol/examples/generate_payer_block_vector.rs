//! Emit a deterministic test-only ABSL-PBLOCK/1 vector.
//!
//! Usage: `cargo run -p absl-protocol --example generate_payer_block_vector`.
//! The private key is public test data.

use absl_protocol::payer_block::{PayerBlockV1, SignedPayerBlockV1};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::json;

const PROVIDER_SECRET: [u8; 32] = [2; 32];
const PAYER_SECRET: [u8; 32] = [4; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn xonly(secret: &[u8; 32]) -> [u8; 32] {
    let secret = SecretKey::from_slice(secret).expect("fixed test key is valid");
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret))
        .0
        .serialize()
}

fn main() {
    let record = PayerBlockV1 {
        chain_genesis_hash: [0x01; 32],
        pool_id: [0x11; 32],
        provider_key: xonly(&PROVIDER_SECRET),
        payer_key: xonly(&PAYER_SECRET),
        blocked: true,
        issued_at: 1_790_000_000,
    };
    let signed = SignedPayerBlockV1::sign(
        record.clone(),
        &SecretKey::from_slice(&PROVIDER_SECRET).expect("fixed test key is valid"),
    )
    .expect("valid test record");
    let vector = json!({
        "status": "self-generated-draft",
        "warning": "Test-only private key. The record proves the provider key issued this instruction for its own pool. It is not a finding against the payer and has no effect outside that pool.",
        "input": {
            "chain_genesis_hash": hex(&record.chain_genesis_hash),
            "pool_id": hex(&record.pool_id),
            "provider_key": hex(&record.provider_key),
            "payer_key": hex(&record.payer_key),
            "blocked": record.blocked,
            "issued_at": record.issued_at,
            "test_provider_secret_key": hex(&PROVIDER_SECRET),
        },
        "expected": {
            "record_hex": hex(&record.encode().expect("valid test record")),
            "record_length": 153,
            "signature": hex(&signed.signature),
            "signed_wire_hex": hex(&signed.encode().expect("valid test record")),
            "signed_wire_length": 217,
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("vector serializes")
    );
}
