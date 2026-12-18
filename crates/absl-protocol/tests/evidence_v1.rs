use absl_protocol::{
    errors::ProtocolError,
    evidence::{
        EVIDENCE_V1_LEN, EvidenceParty, EvidenceV1, MAX_SEAL_RECIPIENTS, SIGNED_EVIDENCE_V1_LEN,
        SignedEvidenceV1, open_statement, seal_context, seal_recipients, seal_statement,
    },
};
use secp256k1::{Keypair, Parity, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(secret: &SecretKey) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
        .0
        .serialize()
}

fn parity(secret: &SecretKey) -> Parity {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret)).1
}

const STATEMENT: &[u8] = b"2026-12-18 14:02 QFX81K2 TZS 75,000.00 to 255700000001";

fn context() -> [u8; 32] {
    seal_context(&[2; 32], &[3; 32], 1, EvidenceParty::Provider)
}

/// Judges whose keys have both even and odd y, so both paths are tested.
fn judges() -> Vec<SecretKey> {
    let mut found = Vec::new();
    let mut seed = 30;
    while found.len() < 4 {
        let key = secret(seed);
        let want = if found.len() % 2 == 0 {
            Parity::Even
        } else {
            Parity::Odd
        };
        if parity(&key) == want {
            found.push(key);
        }
        seed += 1;
    }
    found
}

fn seal(recipients: &[[u8; 32]]) -> Vec<u8> {
    seal_statement(
        STATEMENT,
        recipients,
        &context(),
        &secret(90),
        [7; 32],
        [8; 12],
    )
    .unwrap()
}

#[test]
fn every_judge_sealed_to_can_open_it_and_nobody_else() {
    let judges = judges();
    let keys: Vec<[u8; 32]> = judges.iter().map(xonly).collect();
    let sealed = seal(&keys[..3]);
    let mut listed = keys[..3].to_vec();
    listed.sort_unstable();
    assert_eq!(seal_recipients(&sealed).unwrap(), listed);
    for judge in &judges[..3] {
        assert_eq!(
            open_statement(&sealed, &context(), judge).unwrap(),
            STATEMENT
        );
    }
    // A fourth judge, the sender's one-time key, and the service hold
    // nothing that opens it.
    assert!(open_statement(&sealed, &context(), &judges[3]).is_err());
    assert!(open_statement(&sealed, &context(), &secret(90)).is_err());
    // The statement is not in the sealed bytes.
    assert!(
        !sealed
            .windows(STATEMENT.len())
            .any(|window| window == STATEMENT)
    );
}

#[test]
fn a_seal_cannot_be_moved_to_another_order_round_or_party_or_changed() {
    let judges = judges();
    let keys: Vec<[u8; 32]> = judges.iter().map(xonly).collect();
    let sealed = seal(&keys[..3]);
    for other in [
        seal_context(&[2; 32], &[4; 32], 1, EvidenceParty::Provider),
        seal_context(&[2; 32], &[3; 32], 2, EvidenceParty::Provider),
        seal_context(&[2; 32], &[3; 32], 1, EvidenceParty::Payer),
    ] {
        assert!(open_statement(&sealed, &other, &judges[0]).is_err());
    }
    for at in (16..sealed.len()).step_by(5) {
        let mut changed = sealed.clone();
        changed[at] ^= 1;
        assert!(
            open_statement(&changed, &context(), &judges[0]).is_err(),
            "byte {at}"
        );
    }
}

#[test]
fn a_seal_needs_one_to_nine_different_judges_and_a_statement() {
    let keys: Vec<[u8; 32]> = (40..50).map(|seed| xonly(&secret(seed))).collect();
    let attempt = |recipients: &[[u8; 32]], statement: &[u8]| {
        seal_statement(
            statement,
            recipients,
            &context(),
            &secret(90),
            [7; 32],
            [8; 12],
        )
    };
    assert_eq!(attempt(&[], STATEMENT), Err(ProtocolError::InvalidSeal));
    assert_eq!(
        attempt(&keys[..=MAX_SEAL_RECIPIENTS], STATEMENT),
        Err(ProtocolError::InvalidSeal)
    );
    assert_eq!(
        attempt(&[keys[0], keys[0]], STATEMENT),
        Err(ProtocolError::InvalidSeal)
    );
    assert_eq!(attempt(&keys[..2], b""), Err(ProtocolError::InvalidSeal));
    assert!(attempt(&keys[..MAX_SEAL_RECIPIENTS], STATEMENT).is_ok());
    assert!(seal_recipients(b"not a seal").is_err());
}

#[test]
fn the_evidence_record_commits_to_the_statement_and_the_seal() {
    let judges = judges();
    let keys: Vec<[u8; 32]> = judges.iter().map(xonly).collect();
    let sealed = seal(&keys[..3]);
    let record = EvidenceV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        round: 1,
        party: EvidenceParty::Provider,
        party_key: xonly(&secret(20)),
        statement_hash: Sha256::digest(STATEMENT).into(),
        bundle_hash: Sha256::digest(&sealed).into(),
        issued_at: 5_000,
    };
    assert_eq!(record.seal_context(), context());
    let signed = SignedEvidenceV1::sign(record.clone(), &secret(20)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(wire.len(), SIGNED_EVIDENCE_V1_LEN);
    assert_eq!(EVIDENCE_V1_LEN, 218);
    assert_eq!(&wire[..15], b"ABSL-EVIDENCE/1");
    assert_eq!(SignedEvidenceV1::decode(&wire).unwrap(), signed);
    // Only the party named can sign it, and nothing in it can be changed.
    assert_eq!(
        SignedEvidenceV1::sign(record.clone(), &secret(21)),
        Err(ProtocolError::InvalidEvidence)
    );
    for at in [20, 112, 113, 120, 150, 190, 215, 250] {
        let mut changed = wire;
        changed[at] ^= 1;
        assert!(SignedEvidenceV1::decode(&changed).is_err(), "byte {at}");
    }
    // A judge who opens the seal can check it against the record.
    let opened = open_statement(&sealed, &record.seal_context(), &judges[1]).unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&opened)),
        record.statement_hash
    );
}
