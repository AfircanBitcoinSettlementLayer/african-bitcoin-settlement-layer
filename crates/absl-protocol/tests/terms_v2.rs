use absl_protocol::{errors::ProtocolError, terms::TermsV2};

const VECTOR: &str = include_str!("../../../spec/vectors/terms-v2/valid-mainnet-proposal.json");

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2, "hex value has the wrong width");
    let mut result = [0_u8; N];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("fixture hex is valid");
    }
    result
}

fn vector_terms() -> (TermsV2, serde_json::Value) {
    let vector: serde_json::Value = serde_json::from_str(VECTOR).expect("vector JSON is valid");
    let input = &vector["input"];
    let hash = |field: &str| bytes::<32>(input[field].as_str().expect("hash is a string"));
    let terms = TermsV2 {
        chain_genesis_hash: hash("chain_genesis_hash"),
        order_id: hash("order_id"),
        invoice_payment_hash: hash("invoice_payment_hash"),
        sats_amount: input["sats_amount"].as_u64().expect("amount is an integer"),
        invoice_created_at: input["invoice_created_at"]
            .as_u64()
            .expect("time is an integer"),
        invoice_expiry: input["invoice_expiry"]
            .as_u64()
            .expect("time is an integer"),
        window_seconds: u32::try_from(
            input["window_seconds"]
                .as_u64()
                .expect("window is an integer"),
        )
        .expect("window fits u32"),
        refund_onchain_commit: hash("refund_onchain_commit"),
        collateral_set_hash: hash("collateral_set_hash"),
        collateral_policy_hash: hash("collateral_policy_hash"),
        provider_key_epoch: input["provider_key_epoch"]
            .as_u64()
            .expect("epoch is an integer"),
        log_key_ref: hash("log_key_ref"),
        ln_payee_node_id: bytes::<33>(
            input["ln_payee_node_id"]
                .as_str()
                .expect("node id is a string"),
        ),
        parameter_set_hash: hash("parameter_set_hash"),
    };
    (terms, vector)
}

#[test]
fn valid_vector_matches_canonical_bytes_digest_and_round_trip() {
    let (terms, vector) = vector_terms();
    let encoded = terms.encode().expect("fixture terms are valid");
    let expected_hex = vector["expected"]["canonical_hex"]
        .as_str()
        .expect("expected bytes are a string");
    let expected_digest = vector["expected"]["terms_digest"]
        .as_str()
        .expect("expected digest is a string");

    assert_eq!(encoded.len(), 337);
    assert_eq!(encoded.as_slice(), bytes::<337>(expected_hex));
    assert_eq!(
        terms.digest().expect("digest succeeds"),
        bytes::<32>(expected_digest)
    );
    assert_eq!(TermsV2::decode(&encoded), Ok(terms));
}

#[test]
fn decoder_rejects_wrong_length_and_version() {
    let (terms, _) = vector_terms();
    let encoded = terms.encode().expect("fixture terms are valid");
    assert_eq!(
        TermsV2::decode(&encoded[..encoded.len() - 1]),
        Err(ProtocolError::WrongLength)
    );

    let mut unknown_version = encoded;
    unknown_version[0] ^= 1;
    assert_eq!(
        TermsV2::decode(&unknown_version),
        Err(ProtocolError::UnsupportedVersion)
    );
}

#[test]
fn validator_rejects_zero_principal_long_invoice_and_invalid_keys() {
    let (mut terms, _) = vector_terms();

    terms.sats_amount = 0;
    assert_eq!(terms.validate(), Err(ProtocolError::ZeroAmount));

    let (mut terms, _) = vector_terms();
    terms.provider_key_epoch = 0;
    assert_eq!(
        terms.validate(),
        Err(ProtocolError::InvalidProviderKeyEpoch)
    );

    let (mut terms, _) = vector_terms();
    // Ten minutes is allowed; a second more is not.
    terms.invoice_expiry = terms.invoice_created_at + 600;
    assert!(terms.validate().is_ok());
    terms.invoice_expiry = terms.invoice_created_at + 601;
    assert_eq!(terms.validate(), Err(ProtocolError::InvalidInvoiceWindow));

    let (mut terms, _) = vector_terms();
    terms.log_key_ref = [0; 32];
    assert_eq!(terms.validate(), Err(ProtocolError::InvalidXOnlyPublicKey));

    let (mut terms, _) = vector_terms();
    terms.ln_payee_node_id = [0; 33];
    assert_eq!(
        terms.validate(),
        Err(ProtocolError::InvalidCompressedPublicKey)
    );
}
