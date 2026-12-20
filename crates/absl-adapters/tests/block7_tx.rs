use absl_adapters::bitcoin_tx::{
    ClaimantPayoutV1, FixedPayoutError, FixedPayoutRequestV1, build_p1_refund_transaction_v1,
    check_p1_refund_transaction_v1,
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
fn refund_payout_sorts_claims_preserves_exact_sats_and_deducts_fee_from_successor() {
    let request = make_request();
    let transaction = build_p1_refund_transaction_v1(&request).unwrap();
    assert_eq!(
        transaction.version,
        miniscript::bitcoin::transaction::Version::TWO
    );
    assert_eq!(transaction.input.len(), 1);
    assert_eq!(
        transaction.input[0].previous_output,
        request.source_outpoint
    );
    assert_eq!(
        transaction.input[0].sequence,
        miniscript::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME
    );
    assert_eq!(transaction.output.len(), 3);
    assert_eq!(transaction.output[0].value.to_sat(), 4_000);
    assert_eq!(transaction.output[0].script_pubkey, script(0x53));
    assert_eq!(transaction.output[1].value.to_sat(), 5_000);
    assert_eq!(transaction.output[1].script_pubkey, script(0x52));
    assert_eq!(transaction.output[2].value.to_sat(), 10_500);
    assert_eq!(
        check_p1_refund_transaction_v1(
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
fn refund_payout_rejects_below_floor_and_insufficient_successor() {
    let mut request = make_request();
    request.claims[0].principal_sats = 329;
    assert_eq!(
        build_p1_refund_transaction_v1(&request),
        Err(FixedPayoutError::OutputBelowConfiguredFloor)
    );

    let mut request = make_request();
    request.source_value_sats = 9_500;
    assert_eq!(
        build_p1_refund_transaction_v1(&request),
        Err(FixedPayoutError::InsufficientSuccessorValue)
    );
}

#[test]
fn independent_checker_rejects_changed_claim_amount_or_order() {
    let request = make_request();
    let mut transaction = build_p1_refund_transaction_v1(&request).unwrap();
    transaction.output[0].value = Amount::from_sat(4_001);
    assert_eq!(
        check_p1_refund_transaction_v1(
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

    let mut transaction = build_p1_refund_transaction_v1(&request).unwrap();
    transaction.output[2].script_pubkey = script(0x54);
    assert_eq!(
        check_p1_refund_transaction_v1(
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

    let mut transaction = build_p1_refund_transaction_v1(&request).unwrap();
    transaction.output[2].value = Amount::from_sat(10_499);
    assert_eq!(
        check_p1_refund_transaction_v1(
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

    let mut transaction = build_p1_refund_transaction_v1(&request).unwrap();
    transaction.output.swap(0, 1);
    assert_eq!(
        check_p1_refund_transaction_v1(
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

mod stage_up {
    use absl_adapters::bitcoin_tx::{
        StageUpError, StageUpRequestV1, TopUpInputV1, build_stage_up_transaction_v1,
        check_stage_up_transaction_v1,
    };
    use absl_engine::committee::CommitteeRuleError;
    use miniscript::bitcoin::{Amount, OutPoint, ScriptBuf, Txid, hashes::Hash};

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        }
    }

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, 0x20, byte, byte])
    }

    /// Stage one (1,000,000 under 2-of-3) to stage two (2,000,000 under 4-of-5).
    fn request() -> StageUpRequestV1 {
        StageUpRequestV1 {
            collateral_outpoint: outpoint(9),
            collateral_value_sats: 1_000_000,
            from_key_holders: 3,
            to_key_holders: 5,
            new_collateral_script_pubkey: script(1),
            new_collateral_sats: 2_000_000,
            top_up_inputs: vec![
                TopUpInputV1 {
                    outpoint: outpoint(8),
                    value_sats: 600_000,
                },
                TopUpInputV1 {
                    outpoint: outpoint(7),
                    value_sats: 450_000,
                },
            ],
            change_script_pubkey: Some(script(2)),
            miner_fee_sats: 5_000,
            minimum_output_sats: 330,
        }
    }

    #[test]
    fn stage_up_moves_all_collateral_plus_the_top_up_to_the_new_committee() {
        let request = request();
        let transaction = build_stage_up_transaction_v1(&request).unwrap();
        // Old collateral first, then top-ups in outpoint order.
        let inputs: Vec<OutPoint> = transaction
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        assert_eq!(inputs, vec![outpoint(9), outpoint(7), outpoint(8)]);
        assert_eq!(transaction.output[0].value, Amount::from_sat(2_000_000));
        assert_eq!(transaction.output[0].script_pubkey, script(1));
        // 1,000,000 + 1,050,000 in; 2,000,000 locked; 5,000 fee; 45,000 change.
        assert_eq!(transaction.output[1].value, Amount::from_sat(45_000));
        assert_eq!(
            check_stage_up_transaction_v1(&transaction, &request),
            Ok(5_000)
        );

        // A key holder checking a transaction that pays the collateral
        // elsewhere, or locks less, refuses it.
        let mut redirected = transaction.clone();
        redirected.output[0].script_pubkey = script(3);
        assert_eq!(
            check_stage_up_transaction_v1(&redirected, &request),
            Err(StageUpError::Mismatch)
        );
        let mut short = transaction;
        short.output[0].value = Amount::from_sat(1_999_999);
        assert_eq!(
            check_stage_up_transaction_v1(&short, &request),
            Err(StageUpError::Mismatch)
        );
    }

    #[test]
    fn stage_up_refuses_wrong_sizes_backward_moves_and_fees_taken_from_collateral() {
        let build = |change: &dyn Fn(&mut StageUpRequestV1)| {
            let mut request = request();
            change(&mut request);
            build_stage_up_transaction_v1(&request).map(|_| ())
        };
        // Stage two is exactly 2,000,000.
        assert_eq!(
            build(&|r| r.new_collateral_sats = 1_500_000),
            Err(StageUpError::Committee(
                CommitteeRuleError::CollateralOutsideStageLimits
            ))
        );
        assert_eq!(
            build(&|r| r.new_collateral_sats = 2_000_001),
            Err(StageUpError::Committee(
                CommitteeRuleError::CollateralOutsideStageLimits
            ))
        );
        // Same stage, or back to a smaller committee.
        assert_eq!(
            build(&|r| r.to_key_holders = 3),
            Err(StageUpError::NotALaterStage)
        );
        assert_eq!(
            build(&|r| {
                r.from_key_holders = 9;
                r.to_key_holders = 5;
            }),
            Err(StageUpError::NotALaterStage)
        );
        assert_eq!(
            build(&|r| r.to_key_holders = 7),
            Err(StageUpError::InvalidRequest)
        );
        // The top-up must cover the new size and the fee.
        assert_eq!(
            build(&|r| r.top_up_inputs.truncate(1)),
            Err(StageUpError::InsufficientFunds)
        );
        assert_eq!(build(&|r| r.miner_fee_sats = 0), Err(StageUpError::ZeroFee));
        assert_eq!(
            build(&|r| r.change_script_pubkey = None),
            Err(StageUpError::ChangeWithoutScript)
        );
        assert_eq!(
            build(&|r| r.miner_fee_sats = 49_900),
            Err(StageUpError::ChangeBelowConfiguredFloor)
        );
        assert_eq!(
            build(&|r| r.top_up_inputs[1].outpoint = r.collateral_outpoint),
            Err(StageUpError::DuplicateInput)
        );
        // Stage two to stage three: any size from 2,000,000 up, never less
        // than what is already locked.
        let to_three = |sats: u64| {
            build(&|r| {
                r.collateral_value_sats = 2_000_000;
                r.from_key_holders = 5;
                r.to_key_holders = 9;
                r.new_collateral_sats = sats;
                r.top_up_inputs[0].value_sats = 9_000_000;
            })
        };
        assert_eq!(to_three(2_000_000), Ok(()));
        assert_eq!(to_three(10_000_000), Ok(()));
        // A stage-three pool that grew cannot shrink on its way anywhere.
        assert_eq!(
            build(&|r| {
                r.collateral_value_sats = 2_500_000;
                r.from_key_holders = 5;
                r.to_key_holders = 9;
                r.new_collateral_sats = 2_000_000;
            }),
            Err(StageUpError::CollateralWouldDecrease)
        );
    }

    #[test]
    fn a_top_up_restores_the_fixed_size_under_the_same_committee() {
        use absl_adapters::bitcoin_tx::{build_top_up_transaction_v1, check_top_up_transaction_v1};
        // A stage-two pool left at 1,979,000 after a refund, topped back up.
        let top_up = || StageUpRequestV1 {
            collateral_value_sats: 1_979_000,
            from_key_holders: 5,
            to_key_holders: 5,
            new_collateral_sats: 2_000_000,
            top_up_inputs: vec![TopUpInputV1 {
                outpoint: outpoint(8),
                value_sats: 100_000,
            }],
            ..request()
        };
        let transaction = build_top_up_transaction_v1(&top_up()).unwrap();
        // Old collateral first, then the provider's input.
        assert_eq!(transaction.input[0].previous_output, outpoint(9));
        assert_eq!(transaction.output[0].value, Amount::from_sat(2_000_000));
        // 1,979,000 + 100,000 in; 2,000,000 locked; 5,000 fee; 74,000 change.
        assert_eq!(transaction.output[1].value, Amount::from_sat(74_000));
        assert_eq!(
            check_top_up_transaction_v1(&transaction, &top_up()),
            Ok(5_000)
        );
        // It is not a stage-up, and a stage-up is not a top-up.
        assert_eq!(
            check_stage_up_transaction_v1(&transaction, &top_up()),
            Err(StageUpError::NotALaterStage)
        );
        assert_eq!(
            build_top_up_transaction_v1(&request()),
            Err(StageUpError::InvalidRequest)
        );
        let build = |change: &dyn Fn(&mut StageUpRequestV1)| {
            let mut request = top_up();
            change(&mut request);
            build_top_up_transaction_v1(&request).map(|_| ())
        };
        // It must add something, and land exactly on the stage's size.
        assert_eq!(
            build(&|r| r.new_collateral_sats = 1_979_000),
            Err(StageUpError::NothingAdded)
        );
        assert_eq!(
            build(&|r| r.new_collateral_sats = 1_500_000),
            Err(StageUpError::NothingAdded)
        );
        assert_eq!(
            build(&|r| r.new_collateral_sats = 1_990_000),
            Err(StageUpError::Committee(
                CommitteeRuleError::CollateralOutsideStageLimits
            ))
        );
        assert_eq!(
            build(&|r| r.new_collateral_sats = 2_000_001),
            Err(StageUpError::Committee(
                CommitteeRuleError::CollateralOutsideStageLimits
            ))
        );
        // The provider's input must cover what is added and the fee.
        assert_eq!(
            build(&|r| r.top_up_inputs[0].value_sats = 20_000),
            Err(StageUpError::InsufficientFunds)
        );
        // A stage-three pool may be topped up to any larger amount.
        assert_eq!(
            build(&|r| {
                r.collateral_value_sats = 2_400_000;
                r.from_key_holders = 9;
                r.to_key_holders = 9;
                r.new_collateral_sats = 2_450_000;
            }),
            Ok(())
        );
    }
}
