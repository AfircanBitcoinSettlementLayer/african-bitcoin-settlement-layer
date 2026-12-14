use absl_adapters::bitcoin_tx::{
    ClaimantPayoutV1, FixedPayoutError, FixedPayoutRequestV1, build_f1_payout_transaction_v1,
    check_f1_payout_transaction_v1,
};
use miniscript::bitcoin::{Amount, OutPoint, ScriptBuf, Txid, hashes::Hash};

fn script(byte: u8) -> ScriptBuf {
    // Minimal OP_TRUE script for structural fixture tests only.
    ScriptBuf::from_bytes(vec![byte])
}

fn make_request() -> FixedPayoutRequestV1 {
    FixedPayoutRequestV1 {
        source_outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 2),
        source_value_sats: 20_000,
        successor_script_pubkey: script(0x51),
        claims: vec![
            ClaimantPayoutV1 {
                order_id: [2; 32],
                script_pubkey: script(0x52),
                principal_sats: 5_000,
            },
            ClaimantPayoutV1 {
                order_id: [1; 32],
                script_pubkey: script(0x53),
                principal_sats: 4_000,
            },
        ],
        miner_fee_sats: 500,
        minimum_output_sats: 330,
    }
}

#[test]
fn f1_payout_sorts_claims_preserves_exact_sats_and_deducts_fee_from_successor() {
    let request = make_request();
    let transaction = build_f1_payout_transaction_v1(&request).unwrap();
    assert_eq!(
        transaction.version,
        miniscript::bitcoin::transaction::Version::TWO
    );
    assert_eq!(transaction.input.len(), 1);
    assert_eq!(
        transaction.input[0].previous_output,
        request.source_outpoint
    );
    assert_eq!(transaction.input[0].sequence.to_consensus_u32(), 288);
    assert_eq!(transaction.output.len(), 3);
    assert_eq!(transaction.output[0].value.to_sat(), 4_000);
    assert_eq!(transaction.output[0].script_pubkey, script(0x53));
    assert_eq!(transaction.output[1].value.to_sat(), 5_000);
    assert_eq!(transaction.output[1].script_pubkey, script(0x52));
    assert_eq!(transaction.output[2].value.to_sat(), 10_500);
    assert_eq!(
        check_f1_payout_transaction_v1(
            &transaction,
            request.source_outpoint,
            request.source_value_sats,
            &request.claims,
            &request.successor_script_pubkey,
            request.miner_fee_sats,
            request.minimum_output_sats,
        ),
        Ok(500)
    );
}

#[test]
fn f1_payout_rejects_below_floor_and_insufficient_successor() {
    let mut request = make_request();
    request.claims[0].principal_sats = 329;
    assert_eq!(
        build_f1_payout_transaction_v1(&request),
        Err(FixedPayoutError::OutputBelowConfiguredFloor)
    );

    let mut request = make_request();
    request.source_value_sats = 9_500;
    assert_eq!(
        build_f1_payout_transaction_v1(&request),
        Err(FixedPayoutError::InsufficientSuccessorValue)
    );
}

#[test]
fn independent_checker_rejects_changed_claim_amount_or_order() {
    let request = make_request();
    let mut transaction = build_f1_payout_transaction_v1(&request).unwrap();
    transaction.output[0].value = Amount::from_sat(4_001);
    assert_eq!(
        check_f1_payout_transaction_v1(
            &transaction,
            request.source_outpoint,
            request.source_value_sats,
            &request.claims,
            &request.successor_script_pubkey,
            request.miner_fee_sats,
            request.minimum_output_sats,
        ),
        Err(FixedPayoutError::OutputBelowConfiguredFloor)
    );

    let mut transaction = build_f1_payout_transaction_v1(&request).unwrap();
    transaction.output[2].script_pubkey = script(0x54);
    assert_eq!(
        check_f1_payout_transaction_v1(
            &transaction,
            request.source_outpoint,
            request.source_value_sats,
            &request.claims,
            &request.successor_script_pubkey,
            request.miner_fee_sats,
            request.minimum_output_sats,
        ),
        Err(FixedPayoutError::InvalidRequest)
    );

    let mut transaction = build_f1_payout_transaction_v1(&request).unwrap();
    transaction.output[2].value = Amount::from_sat(10_499);
    assert_eq!(
        check_f1_payout_transaction_v1(
            &transaction,
            request.source_outpoint,
            request.source_value_sats,
            &request.claims,
            &request.successor_script_pubkey,
            request.miner_fee_sats,
            request.minimum_output_sats,
        ),
        Err(FixedPayoutError::InvalidRequest)
    );

    let mut transaction = build_f1_payout_transaction_v1(&request).unwrap();
    transaction.output.swap(0, 1);
    assert_eq!(
        check_f1_payout_transaction_v1(
            &transaction,
            request.source_outpoint,
            request.source_value_sats,
            &request.claims,
            &request.successor_script_pubkey,
            request.miner_fee_sats,
            request.minimum_output_sats,
        ),
        Err(FixedPayoutError::OutputBelowConfiguredFloor)
    );
}
