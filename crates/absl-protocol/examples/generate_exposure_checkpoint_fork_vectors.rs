//! Emit deterministic test-only exposure, checkpoint, and fork vectors.

use absl_protocol::exposure::{
    CheckpointV1, ExposureAction, ExposureEntryV1, ForkEvidenceV1, ForkResolutionRecordV1,
    SignedCheckpointV1, SignedExposureEntryV1,
};
use absl_protocol::reservation_record::{ReservationRecordV1, SignedReservationV1};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let secret_key = SecretKey::from_slice(&[5; 32]).expect("fixed test key is valid");
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret_key);
    let (provider_key, _) = XOnlyPublicKey::from_keypair(&keypair);
    let chain =
        hex_decode::<32>("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    let first_reservation = SignedReservationV1::sign(
        ReservationRecordV1 {
            chain_genesis_hash: chain,
            provider_key: provider_key.serialize(),
            order_id: [1; 32],
            terms_digest: [2; 32],
            sats_amount: 10_000,
            sequence: 1,
            previous_record_hash: [0; 32],
        },
        &secret_key,
    )
    .expect("first reservation signs");
    let first_reservation_hash = first_reservation
        .record
        .record_hash()
        .expect("first reservation hashes");

    let first_record = ExposureEntryV1 {
        chain_genesis_hash: chain,
        provider_key: provider_key.serialize(),
        collateral_set_hash: [9; 32],
        sequence: 1,
        previous_entry_hash: [0; 32],
        action: ExposureAction::Reserve,
        order_id: [1; 32],
        terms_digest: [2; 32],
        reservation_record_hash: first_reservation_hash,
        sats_amount: 10_000,
        active_exposure_after: 10_000,
    };
    let first =
        SignedExposureEntryV1::sign(first_record, &secret_key).expect("first exposure entry signs");
    first.verify_first_entry().expect("first exposure is valid");

    let branch = |order: u8, terms: u8, amount: u64| {
        let reservation = SignedReservationV1::sign(
            ReservationRecordV1 {
                chain_genesis_hash: chain,
                provider_key: provider_key.serialize(),
                order_id: [order; 32],
                terms_digest: [terms; 32],
                sats_amount: amount,
                sequence: 2,
                previous_record_hash: first_reservation_hash,
            },
            &secret_key,
        )
        .expect("branch reservation signs");
        let reservation_record_hash = reservation
            .record
            .record_hash()
            .expect("branch reservation hashes");
        let entry = SignedExposureEntryV1::sign(
            ExposureEntryV1 {
                chain_genesis_hash: chain,
                provider_key: provider_key.serialize(),
                collateral_set_hash: [9; 32],
                sequence: 2,
                previous_entry_hash: first.record.entry_hash().expect("first entry hashes"),
                action: ExposureAction::Reserve,
                order_id: [order; 32],
                terms_digest: [terms; 32],
                reservation_record_hash,
                sats_amount: amount,
                active_exposure_after: 10_000 + amount,
            },
            &secret_key,
        )
        .expect("conflicting branch entry signs");
        (entry, reservation)
    };
    let (branch_a, reservation_a) = branch(3, 4, 5_000);
    let (branch_b, reservation_b) = branch(5, 6, 6_000);
    let evidence = ForkEvidenceV1 {
        first: branch_a.clone(),
        second: branch_b.clone(),
    };
    let evidence_bytes = evidence.encode().expect("fork evidence encodes");

    let checkpoint = SignedCheckpointV1::sign(
        CheckpointV1 {
            chain_genesis_hash: chain,
            provider_key: provider_key.serialize(),
            collateral_set_hash: [9; 32],
            checkpoint_sequence: 1,
            exposure_sequence: 1,
            exposure_head_hash: first.record.entry_hash().expect("first entry hashes"),
            active_exposure: 10_000,
            previous_checkpoint_hash: [0; 32],
        },
        &secret_key,
    )
    .expect("checkpoint signs");
    let checkpoint_bytes = checkpoint.encode().expect("checkpoint encodes");

    let branch_history_a = vec![first.clone(), branch_a.clone()];
    let branch_history_b = vec![first.clone(), branch_b.clone()];
    let resolution = ForkResolutionRecordV1::from_branches(
        &evidence,
        &branch_history_a,
        &branch_history_b,
        &[first_reservation, reservation_a, reservation_b],
    )
    .expect("fork summary computes from both full branches and receipts");
    let resolution_bytes = resolution.encode().expect("fork summary encodes");

    println!(
        "{{\n  \"status\": \"self-generated-draft\",\n  \"warning\": \"Test-only signing key. Provider checkpoints are not independent witnesses; fork summary does not authorize a Bitcoin spend.\",\n  \"input\": {{\n    \"chain_genesis_hash\": \"{}\",\n    \"provider_key\": \"{}\",\n    \"test_secret_key\": \"{}\"\n  }},\n  \"expected\": {{\n    \"exposure_first_entry\": {{\n      \"record_length\": 264,\n      \"signed_length\": 328,\n      \"record_hex\": \"{}\",\n      \"signed_hex\": \"{}\",\n      \"entry_hash\": \"{}\"\n    }},\n    \"checkpoint\": {{\n      \"record_length\": 201,\n      \"signed_length\": 265,\n      \"record_hex\": \"{}\",\n      \"signed_hex\": \"{}\",\n      \"checkpoint_hash\": \"{}\"\n    }},\n    \"fork_evidence\": {{\n      \"length\": 676,\n      \"canonical_hex\": \"{}\",\n      \"digest\": \"{}\"\n    }},\n    \"fork_resolution\": {{\n      \"record_length\": 296,\n      \"canonical_hex\": \"{}\",\n      \"digest\": \"{}\",\n      \"obligation_count\": 3,\n      \"combined_active_exposure\": 21000\n    }}\n  }}\n}}",
        hex(&chain),
        hex(&provider_key.serialize()),
        hex(&[5; 32]),
        hex(&first.record.encode().expect("entry encodes")),
        hex(&first.encode().expect("signed entry encodes")),
        hex(&first.record.entry_hash().expect("entry hashes")),
        hex(&checkpoint.record.encode().expect("checkpoint encodes")),
        hex(&checkpoint_bytes),
        hex(&checkpoint
            .record
            .checkpoint_hash()
            .expect("checkpoint hashes")),
        hex(&evidence_bytes),
        hex(&evidence.digest().expect("evidence hashes")),
        hex(&resolution_bytes),
        hex(&resolution.digest().expect("resolution hashes")),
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
