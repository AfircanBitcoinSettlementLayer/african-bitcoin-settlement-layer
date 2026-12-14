//! Emit the deterministic, test-only ABSL-RESERVE/1 first-record vector.
//!
//! The private key is a public test fixture and MUST NOT be reused outside
//! protocol tests. Run with `cargo run -p absl-protocol --example
//! generate_reservation_vector`.

use absl_protocol::reservation_record::SignedReservationV1;
use secp256k1::SecretKey;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let secret_key = SecretKey::from_slice(&[1; 32]).expect("fixed test key is valid");
    let chain_genesis_hash =
        hex_decode::<32>("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    let signed = SignedReservationV1::create(
        chain_genesis_hash,
        [0x11; 32],
        [0x22; 32],
        25_000,
        1,
        [0; 32],
        &secret_key,
    )
    .expect("test vector record signs");
    let record = signed.record.encode().expect("record encodes");
    let wire = signed.encode().expect("signed record encodes");
    let record_hash = signed.record.record_hash().expect("record hashes");
    let signing_digest = signed.record.digest().expect("record signing digest");

    println!(
        "{{\n  \"status\": \"self-generated-draft\",\n  \"warning\": \"Test-only key; not independently cross-implemented or ratified.\",\n  \"input\": {{\n    \"chain_genesis_hash\": \"{}\",\n    \"order_id\": \"{}\",\n    \"terms_digest\": \"{}\",\n    \"sats_amount\": 25000,\n    \"sequence\": 1,\n    \"previous_record_hash\": \"{}\",\n    \"test_secret_key\": \"{}\"\n  }},\n  \"expected\": {{\n    \"provider_key\": \"{}\",\n    \"record_length\": 190,\n    \"signed_wire_length\": 254,\n    \"record_hex\": \"{}\",\n    \"signature\": \"{}\",\n    \"signed_wire_hex\": \"{}\",\n    \"signing_digest\": \"{}\",\n    \"record_hash\": \"{}\"\n  }}\n}}",
        hex(&chain_genesis_hash),
        hex(&[0x11; 32]),
        hex(&[0x22; 32]),
        hex(&[0; 32]),
        hex(&[1; 32]),
        hex(&signed.record.provider_key),
        hex(&record),
        hex(&signed.signature),
        hex(&wire),
        hex(&signing_digest),
        hex(&record_hash),
    );
}

fn hex_decode<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .expect("embedded chain hash is valid hex");
    }
    bytes
}
