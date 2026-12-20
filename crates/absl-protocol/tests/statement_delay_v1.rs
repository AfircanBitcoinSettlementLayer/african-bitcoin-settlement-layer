use absl_protocol::{
    evidence::EvidenceParty,
    provider_rails::{RailGroup, RailProof},
    statement_delay::{SIGNED_STATEMENT_DELAY_V1_LEN, SignedStatementDelayV1, StatementDelayV1},
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).unwrap()
}

fn key(seed: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(seed)))
        .0
        .serialize()
}

fn note(seed: u8) -> StatementDelayV1 {
    StatementDelayV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        round: 1,
        party: EvidenceParty::Payer,
        party_key: key(seed),
        requested_at: 1_000,
        issued_at: 1_100,
    }
}

#[test]
fn a_delay_note_round_trips_and_only_its_party_can_sign_it() {
    let signed = SignedStatementDelayV1::sign(note(5), &secret(5)).unwrap();
    let bytes = signed.encode().unwrap();
    assert_eq!(bytes.len(), SIGNED_STATEMENT_DELAY_V1_LEN);
    assert_eq!(SignedStatementDelayV1::decode(&bytes).unwrap(), signed);
    assert!(SignedStatementDelayV1::sign(note(5), &secret(6)).is_err());
    let mut changed = bytes;
    changed[150] ^= 1;
    assert!(SignedStatementDelayV1::decode(&changed).is_err());
    // A request after the note, or a note with no round, is refused.
    assert!(
        StatementDelayV1 {
            requested_at: 2_000,
            ..note(5)
        }
        .validate()
        .is_err()
    );
    assert!(
        StatementDelayV1 {
            round: 0,
            ..note(5)
        }
        .validate()
        .is_err()
    );
}

#[test]
fn rails_fall_into_two_groups_with_twelve_and_forty_eight_hours() {
    assert_eq!(RailProof::OperatorStatement.group(), RailGroup::MobileMoney);
    assert_eq!(RailProof::BillerReceipt.group(), RailGroup::MobileMoney);
    assert_eq!(RailProof::BankStatement.group(), RailGroup::Bank);
    assert_eq!(
        RailGroup::MobileMoney.evidence_window_seconds(),
        12 * 60 * 60
    );
    assert_eq!(RailGroup::Bank.evidence_window_seconds(), 48 * 60 * 60);
}
