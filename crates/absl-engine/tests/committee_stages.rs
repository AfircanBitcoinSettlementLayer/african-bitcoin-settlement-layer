use absl_engine::committee::{
    CommitteeRuleError, CommitteeSeat, CommitteeStage, JudgeStep, SeatClass,
    WORKING_MISSED_DRAWS_BEFORE_ORDER_HOLD, check_committee_composition, check_network_size,
    check_stage_collateral, first_judge_step, judging_duty_holds_new_orders,
    next_judge_step_after_no_answer,
};

fn seat(operator: u8, class: SeatClass) -> CommitteeSeat {
    CommitteeSeat {
        operator_id: [operator; 32],
        class,
    }
}

fn providers(operators: std::ops::RangeInclusive<u8>) -> Vec<CommitteeSeat> {
    operators.map(|id| seat(id, SeatClass::Provider)).collect()
}

#[test]
fn the_ladder_is_three_fixed_stages() {
    let one = CommitteeStage::One.rules();
    let two = CommitteeStage::Two.rules();
    let three = CommitteeStage::Three.rules();
    assert_eq!(
        (one.key_holders, one.threshold, one.min_providers),
        (3, 2, 4)
    );
    assert_eq!(
        (two.key_holders, two.threshold, two.min_providers),
        (5, 4, 6)
    );
    assert_eq!(
        (three.key_holders, three.threshold, three.min_providers),
        (9, 6, 10)
    );
    for stage in CommitteeStage::ALL {
        let rules = stage.rules();
        // A provider holds no key to its own pool.
        assert_eq!(rules.min_providers, rules.key_holders + 1);
        // Wallet seats can neither sign alone nor block alone.
        assert!(rules.max_wallet_seats < rules.threshold);
        assert!(rules.max_wallet_seats <= rules.key_holders - rules.threshold);
        assert_eq!(
            CommitteeStage::for_key_holders(rules.key_holders),
            Some(stage)
        );
    }
    for size in [0, 1, 2, 4, 6, 7, 8, 10, 15] {
        assert_eq!(CommitteeStage::for_key_holders(size), None);
    }
    assert_eq!(
        [
            CommitteeStage::One.number(),
            CommitteeStage::Two.number(),
            CommitteeStage::Three.number()
        ],
        [1, 2, 3]
    );
}

#[test]
fn the_network_size_decides_the_highest_stage() {
    for (count, expected) in [
        (0, None),
        (3, None),
        (4, Some(CommitteeStage::One)),
        (5, Some(CommitteeStage::One)),
        (6, Some(CommitteeStage::Two)),
        (9, Some(CommitteeStage::Two)),
        (10, Some(CommitteeStage::Three)),
        (50, Some(CommitteeStage::Three)),
    ] {
        assert_eq!(CommitteeStage::highest_for_providers(count), expected);
    }
    assert_eq!(
        check_network_size(CommitteeStage::One, 3),
        Err(CommitteeRuleError::TooFewProviders)
    );
    assert_eq!(check_network_size(CommitteeStage::One, 4), Ok(()));
    assert_eq!(
        check_network_size(CommitteeStage::Three, 9),
        Err(CommitteeRuleError::TooFewProviders)
    );
    assert_eq!(check_network_size(CommitteeStage::Three, 10), Ok(()));
}

#[test]
fn early_pools_are_a_fixed_size_and_full_pools_have_only_a_minimum() {
    let outside = Err(CommitteeRuleError::CollateralOutsideStageLimits);
    // Stage one: exactly 1,000,000 sats.
    assert_eq!(
        check_stage_collateral(CommitteeStage::One, 999_999),
        outside
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::One, 1_000_000),
        Ok(())
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::One, 1_000_001),
        outside
    );
    // Stage two: exactly 2,000,000 sats.
    assert_eq!(
        check_stage_collateral(CommitteeStage::Two, 1_000_000),
        outside
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::Two, 2_000_000),
        Ok(())
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::Two, 2_000_001),
        outside
    );
    // Stage three: at least 2,000,000 sats, no maximum.
    assert_eq!(
        check_stage_collateral(CommitteeStage::Three, 1_999_999),
        outside
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::Three, 2_000_000),
        Ok(())
    );
    assert_eq!(
        check_stage_collateral(CommitteeStage::Three, u64::MAX),
        Ok(())
    );
}

#[test]
fn a_committee_is_outside_operators_with_one_seat_each() {
    let pool_provider = [1; 32];
    // Four providers: provider 1's pool is guarded by providers 2, 3 and 4.
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &providers(2..=4)),
        Ok(())
    );
    // The pool's own provider cannot hold a key to it.
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &providers(1..=3)),
        Err(CommitteeRuleError::ProviderOnOwnCommittee)
    );
    // One operator, one seat.
    let mut doubled = providers(2..=4);
    doubled[2] = seat(2, SeatClass::Provider);
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &doubled),
        Err(CommitteeRuleError::OperatorHoldsTwoSeats)
    );
    // An operator cannot take a second seat by also registering as a wallet.
    doubled[2] = seat(2, SeatClass::Wallet);
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &doubled),
        Err(CommitteeRuleError::OperatorHoldsTwoSeats)
    );
    // The seat count must match the stage exactly.
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &providers(2..=3)),
        Err(CommitteeRuleError::WrongSeatCount)
    );
    assert_eq!(
        check_committee_composition(CommitteeStage::Two, &pool_provider, &providers(2..=4)),
        Err(CommitteeRuleError::WrongSeatCount)
    );
    let mut zero = providers(2..=4);
    zero[0].operator_id = [0; 32];
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &zero),
        Err(CommitteeRuleError::InvalidOperator)
    );
}

#[test]
fn wallets_take_seats_when_available_but_never_enough_to_decide() {
    let pool_provider = [1; 32];
    // Stage one: one wallet seat at most.
    let mut one_wallet = providers(2..=4);
    one_wallet[0] = seat(20, SeatClass::Wallet);
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &one_wallet),
        Ok(())
    );
    one_wallet[1] = seat(21, SeatClass::Wallet);
    assert_eq!(
        check_committee_composition(CommitteeStage::One, &pool_provider, &one_wallet),
        Err(CommitteeRuleError::TooManyWalletSeats)
    );
    // Stage three: nine providers is valid, so is seven providers and two
    // wallets, and three wallets is refused.
    assert_eq!(
        check_committee_composition(CommitteeStage::Three, &pool_provider, &providers(2..=10)),
        Ok(())
    );
    let mut full = providers(2..=10);
    full[0] = seat(20, SeatClass::Wallet);
    full[1] = seat(21, SeatClass::Wallet);
    assert_eq!(
        check_committee_composition(CommitteeStage::Three, &pool_provider, &full),
        Ok(())
    );
    full[2] = seat(22, SeatClass::Wallet);
    assert_eq!(
        check_committee_composition(CommitteeStage::Three, &pool_provider, &full),
        Err(CommitteeRuleError::TooManyWalletSeats)
    );
}

#[test]
fn a_case_always_reaches_someone_who_must_judge_it() {
    // Stage one: the key holders judge, however many payers are registered.
    assert_eq!(
        first_judge_step(CommitteeStage::One, 100, 5),
        JudgeStep::KeyHolders
    );
    // Later stages: outside judges first, if enough are eligible.
    for stage in [CommitteeStage::Two, CommitteeStage::Three] {
        assert_eq!(
            first_judge_step(stage, 5, 5),
            JudgeStep::OutsideJudges { attempt: 1 }
        );
        // Too few outside judges: straight to the key holders, no waiting.
        assert_eq!(first_judge_step(stage, 4, 5), JudgeStep::KeyHolders);
        assert_eq!(first_judge_step(stage, 0, 5), JudgeStep::KeyHolders);
    }

    // Nobody answers: one redraw, then the key holders, then nothing more.
    let first = JudgeStep::OutsideJudges { attempt: 1 };
    let second = next_judge_step_after_no_answer(first).unwrap();
    assert_eq!(second, JudgeStep::OutsideJudges { attempt: 2 });
    let fallback = next_judge_step_after_no_answer(second).unwrap();
    assert_eq!(fallback, JudgeStep::KeyHolders);
    assert_eq!(next_judge_step_after_no_answer(fallback), None);
}

#[test]
fn skipping_judging_duty_holds_new_orders_after_the_working_limit() {
    assert_eq!(WORKING_MISSED_DRAWS_BEFORE_ORDER_HOLD, 3);
    assert!(!judging_duty_holds_new_orders(0));
    assert!(!judging_duty_holds_new_orders(2));
    assert!(judging_duty_holds_new_orders(3));
    assert!(judging_duty_holds_new_orders(10));
}

#[test]
fn panels_are_three_then_five_and_a_strict_majority_decides() {
    use absl_engine::committee::{outside_judges_per_case, votes_to_decide};
    assert_eq!(outside_judges_per_case(CommitteeStage::One), 0);
    assert_eq!(outside_judges_per_case(CommitteeStage::Two), 3);
    assert_eq!(outside_judges_per_case(CommitteeStage::Three), 5);
    // Outside panels: two of three, three of five.
    assert_eq!(votes_to_decide(3), 2);
    assert_eq!(votes_to_decide(5), 3);
    // Key holders judging as a fallback: a majority of the committee.
    assert_eq!(votes_to_decide(9), 5);
    // Stage one never draws outside judges, whatever the count asked for.
    assert_eq!(
        first_judge_step(
            CommitteeStage::One,
            100,
            outside_judges_per_case(CommitteeStage::One)
        ),
        JudgeStep::KeyHolders
    );
}

#[test]
fn a_refund_needs_the_signers_and_a_split_goes_to_a_second_vote_before_it_binds() {
    use KeyHolderRuling::{BindingRefund, NoRefund, Refund, SecondVote, Undecided};
    use absl_engine::committee::{KeyHolderRuling, key_holder_ruling};
    // Stage one: three key holders, two sign. Two votes settle either way,
    // so there is never a second vote.
    assert_eq!(key_holder_ruling(3, 2, 2, 0, false), Refund);
    assert_eq!(key_holder_ruling(3, 2, 2, 1, false), Refund);
    assert_eq!(key_holder_ruling(3, 2, 1, 2, false), NoRefund);
    assert_eq!(key_holder_ruling(3, 2, 1, 1, false), Undecided);

    // Stage two: five key holders, four sign.
    // No refund needs only the majority: nothing has to be signed.
    assert_eq!(key_holder_ruling(5, 4, 0, 3, false), NoRefund);
    assert_eq!(key_holder_ruling(5, 4, 2, 3, false), NoRefund);
    // Four for a refund: the four who voted for it can sign it.
    assert_eq!(key_holder_ruling(5, 4, 4, 0, false), Refund);
    assert_eq!(key_holder_ruling(5, 4, 4, 1, false), Refund);
    // Three for a refund with two still to vote: wait, it can still reach four.
    assert_eq!(key_holder_ruling(5, 4, 3, 0, false), Undecided);
    assert_eq!(key_holder_ruling(5, 4, 3, 1, false), Undecided);
    // Three against two: a majority, but four cannot be reached. Vote again.
    assert_eq!(key_holder_ruling(5, 4, 3, 2, false), SecondVote);
    // The same split after the second vote binds the other two to sign.
    assert_eq!(key_holder_ruling(5, 4, 3, 2, true), BindingRefund);
    // A second vote can also settle it outright, either way.
    assert_eq!(key_holder_ruling(5, 4, 4, 1, true), Refund);
    assert_eq!(key_holder_ruling(5, 4, 2, 3, true), NoRefund);
    assert_eq!(key_holder_ruling(5, 4, 3, 0, true), Undecided);

    // Stage three: nine key holders, six sign.
    assert_eq!(key_holder_ruling(9, 6, 6, 0, false), Refund);
    assert_eq!(key_holder_ruling(9, 6, 5, 4, false), SecondVote);
    assert_eq!(key_holder_ruling(9, 6, 5, 3, false), Undecided);
    assert_eq!(key_holder_ruling(9, 6, 5, 4, true), BindingRefund);
    assert_eq!(key_holder_ruling(9, 6, 4, 5, false), NoRefund);
    // Impossible counts settle nothing.
    assert_eq!(key_holder_ruling(3, 2, 3, 3, false), Undecided);
}

#[test]
fn an_outside_judge_draw_depends_only_on_the_list_and_the_draw_value() {
    use absl_engine::committee::draw_outside_judges;
    let list: Vec<[u8; 32]> = (1..=9_u8).map(|n| [n; 32]).collect();
    let draw = draw_outside_judges(&[7; 32], &[1; 32], &[2; 32], 1, &list, 3);
    assert_eq!(draw.len(), 3);
    assert!(draw.windows(2).all(|pair| pair[0] < pair[1]));
    // The order the list is given in, or a key listed twice, changes nothing.
    let mut shuffled: Vec<[u8; 32]> = list.iter().rev().copied().collect();
    shuffled.push([4; 32]);
    assert_eq!(
        draw_outside_judges(&[7; 32], &[1; 32], &[2; 32], 1, &shuffled, 3),
        draw
    );
    // Another draw value, pool, order or round gives another ranking.
    let others = [
        draw_outside_judges(&[8; 32], &[1; 32], &[2; 32], 1, &list, 9),
        draw_outside_judges(&[7; 32], &[3; 32], &[2; 32], 1, &list, 9),
        draw_outside_judges(&[7; 32], &[1; 32], &[4; 32], 1, &list, 9),
        draw_outside_judges(&[7; 32], &[1; 32], &[2; 32], 2, &list, 9),
    ];
    // Asked for all nine, every draw returns the whole list.
    assert!(others.iter().all(|all| *all == list));
    let picks: Vec<Vec<[u8; 32]>> = [
        ([8; 32], [1; 32], [2; 32], 1),
        ([7; 32], [1; 32], [2; 32], 2),
    ]
    .iter()
    .map(|(entropy, pool, order, round)| {
        draw_outside_judges(entropy, pool, order, *round, &list, 3)
    })
    .collect();
    assert!(picks.iter().any(|pick| *pick != draw));
    // Fewer candidates than seats: everyone on the list, no more.
    assert_eq!(
        draw_outside_judges(&[7; 32], &[1; 32], &[2; 32], 1, &list[..2], 3).len(),
        2
    );
}
