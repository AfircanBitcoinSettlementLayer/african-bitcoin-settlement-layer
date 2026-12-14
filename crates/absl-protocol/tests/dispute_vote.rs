use absl_protocol::{
    dispute_vote::{
        DISPUTE_VOTE_COMMIT_V1_LEN, DISPUTE_VOTE_REVEAL_V1_LEN, DisputeVoteCommitV1,
        DisputeVoteOutcome, DisputeVoteRevealV1,
    },
    errors::ProtocolError,
};
use secp256k1::SecretKey;

fn secret() -> SecretKey {
    SecretKey::from_slice(&[3; 32]).unwrap()
}

fn reveal(salt: [u8; 32]) -> DisputeVoteRevealV1 {
    DisputeVoteRevealV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        [5; 32],
        1,
        DisputeVoteOutcome::Default,
        salt,
        500_000,
        &secret(),
    )
    .unwrap()
}

#[test]
fn signed_commit_and_reveal_round_trip_and_bind_the_same_ballot() {
    let reveal = reveal([9; 32]);
    let commit = DisputeVoteCommitV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        [5; 32],
        1,
        reveal.ballot_commitment().unwrap(),
        &secret(),
    )
    .unwrap();

    let commit_bytes = commit.encode().unwrap();
    assert_eq!(commit_bytes.len(), DISPUTE_VOTE_COMMIT_V1_LEN);
    let decoded_commit = DisputeVoteCommitV1::decode(&commit_bytes).unwrap();
    let reveal_bytes = reveal.encode().unwrap();
    assert_eq!(reveal_bytes.len(), DISPUTE_VOTE_REVEAL_V1_LEN);
    let decoded_reveal = DisputeVoteRevealV1::decode(&reveal_bytes).unwrap();
    decoded_reveal.verify_against(&decoded_commit).unwrap();
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/vectors/dispute-v1/signed-ballots.json"
    ))
    .unwrap();
    let commit_hex: String = commit_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let reveal_hex: String = reveal_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        commit_hex,
        vector["expected"]["commit_hex"].as_str().unwrap()
    );
    assert_eq!(
        reveal_hex,
        vector["expected"]["reveal_hex"].as_str().unwrap()
    );
}

#[test]
fn reveal_with_changed_salt_does_not_match_signed_commitment() {
    let commit = DisputeVoteCommitV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        [5; 32],
        1,
        reveal([9; 32]).ballot_commitment().unwrap(),
        &secret(),
    )
    .unwrap();
    let changed = reveal([8; 32]);
    assert_eq!(
        changed.verify_against(&commit),
        Err(ProtocolError::InvalidDisputeRecord)
    );
}

#[test]
fn wire_decoder_rejects_wrong_length_and_tampered_signature() {
    let reveal = reveal([9; 32]);
    let mut bytes = reveal.encode().unwrap().to_vec();
    assert_eq!(
        DisputeVoteRevealV1::decode(&bytes[..bytes.len() - 1]),
        Err(ProtocolError::WrongLength)
    );
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(
        DisputeVoteRevealV1::decode(&bytes),
        Err(ProtocolError::InvalidSchnorrSignature)
    );
}

#[test]
fn frivolous_outcome_has_a_stable_wire_code() {
    let record = DisputeVoteRevealV1::sign(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        [5; 32],
        1,
        DisputeVoteOutcome::Frivolous,
        [7; 32],
        500_000,
        &secret(),
    )
    .unwrap();
    let bytes = record.encode().unwrap();
    assert_eq!(bytes[177], 4);
    assert_eq!(
        DisputeVoteRevealV1::decode(&bytes).unwrap().outcome,
        DisputeVoteOutcome::Frivolous
    );
}
