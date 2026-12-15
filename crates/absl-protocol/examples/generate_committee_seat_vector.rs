//! Emit deterministic test-only ABSL-PROVIDER/1 and ABSL-SEAT/1 vectors.
//!
//! Usage: `cargo run -p absl-protocol --example generate_committee_seat_vector`.
//! The private keys are public test data.

use absl_protocol::committee_seat::{
    CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
    SignedProviderAdmissionV1,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::json;

const POOL_PROVIDER_SECRET: [u8; 32] = [2; 32];
const REGISTRAR_SECRET: [u8; 32] = [3; 32];
const OPERATOR_SECRET: [u8; 32] = [5; 32];
const COMMITTEE_KEY_SECRET: [u8; 32] = [6; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn secret(bytes: &[u8; 32]) -> SecretKey {
    SecretKey::from_slice(bytes).expect("fixed test key is valid")
}

fn xonly(bytes: &[u8; 32]) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(bytes)))
        .0
        .serialize()
}

fn main() {
    let admission = ProviderAdmissionV1 {
        chain_genesis_hash: [0x01; 32],
        provider_key: xonly(&OPERATOR_SECRET),
        registrar_key: xonly(&REGISTRAR_SECRET),
        identity_commitment: [0x1d; 32],
        registered_at: 1_790_000_000,
        valid_until: 1_790_000_000 + 30 * 86_400,
    };
    let signed_admission = SignedProviderAdmissionV1::sign(
        admission.clone(),
        &secret(&OPERATOR_SECRET),
        &secret(&REGISTRAR_SECRET),
    )
    .expect("valid test record");
    let seat = CommitteeSeatV1 {
        chain_genesis_hash: [0x01; 32],
        pool_provider_key: xonly(&POOL_PROVIDER_SECRET),
        operator_key: xonly(&OPERATOR_SECRET),
        committee_key: xonly(&COMMITTEE_KEY_SECRET),
        class: SeatHolderClass::Provider,
        issued_at: 1_790_000_100,
    };
    let signed_seat = SignedCommitteeSeatV1::sign(
        seat.clone(),
        &secret(&OPERATOR_SECRET),
        &secret(&COMMITTEE_KEY_SECRET),
    )
    .expect("valid test record");
    let vector = json!({
        "status": "self-generated-draft",
        "warning": "Test-only private keys. The admission shows the registrar key admitted this provider key. The seat shows one operator key and one committee key each signed the same claim. Neither proves who the operator is or that operators are independent of each other.",
        "provider_admission": {
            "input": {
                "chain_genesis_hash": hex(&admission.chain_genesis_hash),
                "provider_key": hex(&admission.provider_key),
                "registrar_key": hex(&admission.registrar_key),
                "identity_commitment": hex(&admission.identity_commitment),
                "registered_at": admission.registered_at,
                "valid_until": admission.valid_until,
                "test_provider_secret_key": hex(&OPERATOR_SECRET),
                "test_registrar_secret_key": hex(&REGISTRAR_SECRET),
            },
            "expected": {
                "record_hex": hex(&admission.encode().expect("valid test record")),
                "record_length": 160,
                "provider_signature": hex(&signed_admission.provider_signature),
                "registrar_signature": hex(&signed_admission.registrar_signature),
                "signed_wire_hex": hex(&signed_admission.encode().expect("valid test record")),
                "signed_wire_length": 288,
            },
        },
        "committee_seat": {
            "input": {
                "chain_genesis_hash": hex(&seat.chain_genesis_hash),
                "pool_provider_key": hex(&seat.pool_provider_key),
                "operator_key": hex(&seat.operator_key),
                "committee_key": hex(&seat.committee_key),
                "class": 1,
                "issued_at": seat.issued_at,
                "test_operator_secret_key": hex(&OPERATOR_SECRET),
                "test_committee_secret_key": hex(&COMMITTEE_KEY_SECRET),
            },
            "expected": {
                "record_hex": hex(&seat.encode().expect("valid test record")),
                "record_length": 153,
                "operator_signature": hex(&signed_seat.operator_signature),
                "committee_key_signature": hex(&signed_seat.committee_key_signature),
                "signed_wire_hex": hex(&signed_seat.encode().expect("valid test record")),
                "signed_wire_length": 281,
            },
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("vector serializes")
    );
}
