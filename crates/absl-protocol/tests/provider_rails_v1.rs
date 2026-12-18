use absl_protocol::{
    errors::ProtocolError,
    fiat_offer::rail_id,
    provider_rails::{ListedRail, MAX_RAILS, ProviderRailsV1, RailProof, SignedProviderRailsV1},
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn xonly(byte: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(byte)))
        .0
        .serialize()
}

fn rail(name: &str, currency: &[u8; 3], proof: RailProof) -> ListedRail {
    ListedRail {
        name: name.into(),
        currency: *currency,
        proof,
    }
}

fn list(rails: Vec<ListedRail>) -> ProviderRailsV1 {
    ProviderRailsV1 {
        chain_genesis_hash: [1; 32],
        provider_key: xonly(20),
        sequence: 3,
        issued_at: 5_000,
        rails,
    }
}

#[test]
fn round_trips_and_only_the_provider_can_sign() {
    let record = list(vec![
        rail("mpesa-tz", b"TZS", RailProof::OperatorStatement),
        rail("crdb-tz", b"TZS", RailProof::BankStatement),
        rail("luku-tz", b"TZS", RailProof::BillerReceipt),
    ]);
    let signed = SignedProviderRailsV1::sign(record.clone(), &secret(20)).unwrap();
    let wire = signed.encode().unwrap();
    assert_eq!(&wire[..12], b"ABSL-RAILS/1");
    assert_eq!(SignedProviderRailsV1::decode(&wire).unwrap(), signed);
    assert_eq!(
        SignedProviderRailsV1::sign(record, &secret(21)),
        Err(ProtocolError::InvalidProviderRails)
    );
    // Any changed byte breaks it, whether it lands in a field, a rail name,
    // a currency, a proof or the signature.
    for at in (16..wire.len()).step_by(7) {
        let mut changed = wire.clone();
        changed[at] ^= 1;
        assert!(
            SignedProviderRailsV1::decode(&changed).is_err(),
            "byte {at}"
        );
    }
    assert!(SignedProviderRailsV1::decode(&wire[..wire.len() - 1]).is_err());
    let mut longer = wire.clone();
    longer.push(0);
    assert!(SignedProviderRailsV1::decode(&longer).is_err());
}

#[test]
fn an_offer_finds_its_rail_by_the_same_id_offers_use() {
    let record = list(vec![
        rail("mpesa-tz", b"TZS", RailProof::OperatorStatement),
        rail("luku-tz", b"TZS", RailProof::BillerReceipt),
    ]);
    let found = record.rail(&rail_id("luku-tz").unwrap()).unwrap();
    assert_eq!(found.proof, RailProof::BillerReceipt);
    assert!(record.rail(&rail_id("tigopesa-tz").unwrap()).is_none());
}

#[test]
fn a_rail_cannot_be_listed_without_a_proof_or_twice() {
    // There is no proof value for cash in hand: an unknown proof byte is not
    // a list.
    let signed = SignedProviderRailsV1::sign(
        list(vec![rail("mpesa-tz", b"TZS", RailProof::OperatorStatement)]),
        &secret(20),
    )
    .unwrap();
    let mut wire = signed.encode().unwrap();
    let proof_at = wire.len() - 64 - 1;
    for unknown in [0, 4, 255] {
        wire[proof_at] = unknown;
        assert!(SignedProviderRailsV1::decode(&wire).is_err());
    }
    for bad in [
        list(vec![]),
        list(vec![
            rail("mpesa-tz", b"TZS", RailProof::OperatorStatement),
            rail("mpesa-tz", b"KES", RailProof::OperatorStatement),
        ]),
        list(vec![rail("MPESA", b"TZS", RailProof::OperatorStatement)]),
        list(vec![rail("mpesa-tz", b"tzs", RailProof::OperatorStatement)]),
        list(vec![rail("", b"TZS", RailProof::OperatorStatement)]),
        list(
            (0..=MAX_RAILS)
                .map(|n| rail(&format!("rail-{n}"), b"TZS", RailProof::BankStatement))
                .collect(),
        ),
        ProviderRailsV1 {
            sequence: 0,
            ..list(vec![rail("mpesa-tz", b"TZS", RailProof::OperatorStatement)])
        },
    ] {
        assert_eq!(bad.encode(), Err(ProtocolError::InvalidProviderRails));
    }
}
