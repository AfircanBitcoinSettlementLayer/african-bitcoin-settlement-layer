use absl_engine::{
    capacity::CapacityConditions,
    dispute::{
        CaseEvent, CaseState, PanelCandidate, PanelKind, PanelSeat, VoteOutcome, VoterClass,
        assign_panel_weights, default_award_sats, derive_panel_draw_seed,
        enforce_high_value_full_bench, order_event_for_case_state, select_panel,
        tally_verified_reveals, transition_case,
    },
    order::{ExposureBucket, OrderEvent, OrderState},
    reservation::ReservationBook,
};
use absl_protocol::dispute_vote::{DisputeVoteCommitV1, DisputeVoteOutcome, DisputeVoteRevealV1};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use std::collections::BTreeSet;

fn panel_candidates(providers: usize, wallets: usize) -> Vec<PanelCandidate> {
    let secp = Secp256k1::new();
    (1..=providers + wallets)
        .map(|n| {
            let secret = SecretKey::from_slice(&[n as u8; 32]).unwrap();
            let voter_id = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &secret))
                .0
                .serialize();
            let class = if n <= providers {
                VoterClass::Provider
            } else {
                VoterClass::Wallet
            };
            PanelCandidate {
                seat: PanelSeat {
                    voter_id,
                    class,
                    collateral_sats: if class == VoterClass::Provider {
                        n as u64 * 10_000
                    } else {
                        0
                    },
                    ownership_group_id: if class == VoterClass::Provider {
                        [n as u8; 32]
                    } else {
                        [0; 32]
                    },
                    is_trade_party: false,
                    shares_trade_party_control: false,
                },
                active: true,
                suspended: false,
                seasoned: true,
                wallet_admitted: class == VoterClass::Wallet,
                related_open_dispute: false,
                corridor_competitor: false,
            }
        })
        .collect()
}

fn signed_panel_tally(
    kind: absl_engine::dispute::PanelKind,
    outcomes: &[DisputeVoteOutcome],
) -> absl_engine::dispute::VoteTally {
    use absl_engine::dispute::{assign_panel_weights, expected_panel_seats};
    let (provider_count, wallet_count) = expected_panel_seats(kind);
    assert_eq!(outcomes.len(), provider_count + wallet_count);
    let secp = Secp256k1::new();
    let secrets: Vec<_> = (1..=outcomes.len())
        .map(|n| SecretKey::from_slice(&[n as u8; 32]).unwrap())
        .collect();
    let mut seats = Vec::with_capacity(outcomes.len());
    for (i, secret) in secrets.iter().enumerate() {
        let voter_id = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, secret))
            .0
            .serialize();
        let class = if i < provider_count {
            VoterClass::Provider
        } else {
            VoterClass::Wallet
        };
        seats.push(PanelSeat {
            voter_id,
            class,
            collateral_sats: if class == VoterClass::Provider {
                100
            } else {
                0
            },
            ownership_group_id: if class == VoterClass::Provider {
                [i as u8 + 1; 32]
            } else {
                [0; 32]
            },
            is_trade_party: false,
            shares_trade_party_control: false,
        });
    }
    let weights = assign_panel_weights(&seats).unwrap();
    let context = ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32], 1);
    let (mut commits, mut reveals) = (Vec::new(), Vec::new());
    for (i, (seat, outcome)) in seats.iter().zip(outcomes).enumerate() {
        let weight = weights
            .iter()
            .find(|(s, _)| s.voter_id == seat.voter_id)
            .unwrap()
            .1;
        let reveal = DisputeVoteRevealV1::sign(
            context.0,
            context.1,
            context.2,
            context.3,
            context.4,
            context.5,
            *outcome,
            [i as u8 + 70; 32],
            weight,
            &secrets[i],
        )
        .unwrap();
        commits.push(
            DisputeVoteCommitV1::sign(
                context.0,
                context.1,
                context.2,
                context.3,
                context.4,
                context.5,
                reveal.ballot_commitment().unwrap(),
                &secrets[i],
            )
            .unwrap(),
        );
        reveals.push(reveal);
    }
    tally_verified_reveals(
        context.0, context.1, context.2, context.3, context.4, context.5, kind, &seats, &commits,
        &reveals, 6_700,
    )
    .unwrap()
}

fn conditions() -> CapacityConditions {
    CapacityConditions {
        collateral_sats: Some(100_000),
        fee_reserve_sats: Some(5_000),
        provider_aggregate_cap_sats: Some(47_500),
        collateral_verified: true,
        ledger_verified: true,
        fork_resolved: true,
    }
}

fn order_id() -> [u8; 32] {
    [44; 32]
}

fn reach_block4_dispute() -> ReservationBook {
    let mut book = ReservationBook::default();
    book.reserve(0, conditions(), order_id(), 20_000).unwrap();
    book.apply_event(1, order_id(), OrderEvent::InvoiceDelivered)
        .unwrap();
    book.apply_event(2, order_id(), OrderEvent::PaymentAttemptStarted)
        .unwrap();
    book.apply_event(3, order_id(), OrderEvent::PaymentSettled)
        .unwrap();
    book.apply_event(4, order_id(), OrderEvent::FiatDeliveryStarted)
        .unwrap();
    book.record_fiat_paid(5, order_id(), 1_000).unwrap();
    book.file_appeal(6, order_id(), 1_001).unwrap();
    assert_eq!(book.exposure().unwrap().disputed_sats, 20_000);
    book
}

#[test]
fn full_default_decision_keeps_exposure_until_confirmed_payout() {
    let mut book = reach_block4_dispute();
    let state = transition_case(CaseState::Voting, CaseEvent::ProvisionalDefault).unwrap();
    let state = transition_case(state, CaseEvent::FinalizeDefault).unwrap();
    assert_eq!(
        order_event_for_case_state(state),
        Some(OrderEvent::DecisionRecorded)
    );
    let resolved = book
        .apply_event(7, order_id(), order_event_for_case_state(state).unwrap())
        .unwrap();
    assert_eq!(resolved.state, OrderState::Resolved);
    assert_eq!(resolved.state.exposure_bucket(), ExposureBucket::Disputed);
    assert_eq!(book.exposure().unwrap().disputed_sats, 20_000);

    let state = transition_case(state, CaseEvent::PayoutPlanPublished).unwrap();
    let state = transition_case(state, CaseEvent::QuietPeriodElapsed).unwrap();
    let state = transition_case(state, CaseEvent::CommitteeSpendSigned).unwrap();
    let state = transition_case(state, CaseEvent::TransactionBroadcast).unwrap();
    let state = transition_case(state, CaseEvent::TransactionConfirmed).unwrap();
    assert_eq!(
        order_event_for_case_state(state),
        Some(OrderEvent::CollateralPayoutConfirmed)
    );
    let closed = book
        .apply_event(8, order_id(), order_event_for_case_state(state).unwrap())
        .unwrap();
    assert_eq!(closed.state, OrderState::Closed);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 0);
}

#[test]
fn final_dismissal_releases_only_after_the_case_is_final() {
    let mut book = reach_block4_dispute();
    let provisional = transition_case(CaseState::Voting, CaseEvent::ProvisionalDismissal).unwrap();
    assert!(transition_case(provisional, CaseEvent::FinalizeDefault).is_err());
    assert_eq!(book.exposure().unwrap().disputed_sats, 20_000);

    let final_state = transition_case(provisional, CaseEvent::FinalizeDismissal).unwrap();
    let closed = book
        .apply_event(
            7,
            order_id(),
            order_event_for_case_state(final_state).unwrap(),
        )
        .unwrap();
    assert_eq!(closed.state, OrderState::Closed);
    assert_eq!(book.exposure().unwrap().active_sats().unwrap(), 0);
}

#[test]
fn final_frivolous_classification_does_not_create_a_provider_default() {
    let provisional = transition_case(CaseState::Voting, CaseEvent::ProvisionalFrivolous).unwrap();
    let final_state = transition_case(provisional, CaseEvent::FinalizeFrivolous).unwrap();
    assert_eq!(final_state, CaseState::FinalFrivolous);
    assert!(!absl_engine::dispute::retains_order_exposure(final_state));
    assert_eq!(
        order_event_for_case_state(final_state),
        Some(OrderEvent::FinalDisputeDismissed)
    );
}

#[test]
fn provider_wallet_weights_derive_from_seats_and_cap_provider_groups() {
    let mut seats = Vec::new();
    for i in 0..5u8 {
        seats.push(PanelSeat {
            voter_id: [i + 1; 32],
            class: VoterClass::Provider,
            collateral_sats: if i == 0 { 400 } else { 100 },
            ownership_group_id: [i + 20; 32],
            is_trade_party: false,
            shares_trade_party_control: false,
        });
    }
    for i in 0..2u8 {
        seats.push(PanelSeat {
            voter_id: [i + 10; 32],
            class: VoterClass::Wallet,
            collateral_sats: 0,
            ownership_group_id: [0; 32],
            is_trade_party: false,
            shares_trade_party_control: false,
        });
    }
    let weights = absl_engine::dispute::assign_panel_weights(&seats).unwrap();
    assert_eq!(weights.len(), 7);
    assert_eq!(weights.iter().map(|(_, w)| *w).sum::<u32>(), 1_000_000);
    let wallets: Vec<_> = weights
        .iter()
        .filter(|(s, _)| s.class == VoterClass::Wallet)
        .collect();
    assert_eq!(wallets.iter().map(|(_, w)| *w).sum::<u32>(), 285_714);
    let providers: Vec<_> = weights
        .iter()
        .filter(|(s, _)| s.class == VoterClass::Provider)
        .collect();
    let high = providers
        .iter()
        .find(|(s, _)| s.collateral_sats == 400)
        .unwrap()
        .1;
    let low = providers
        .iter()
        .find(|(s, _)| s.collateral_sats == 100)
        .unwrap()
        .1;
    assert!(high > low); // Raw sqrt weighting favors 4x collateral; the cap limits its final share.
    assert!(providers.iter().all(|(_, w)| *w <= 200_000)); // 20% of the whole panel.
    absl_engine::dispute::validate_panel_size(absl_engine::dispute::PanelKind::Standard, &seats)
        .unwrap();
}

#[test]
fn standard_small_and_appeal_panels_have_the_ratified_seat_counts() {
    use absl_engine::dispute::{PanelKind, expected_panel_seats};
    assert_eq!(expected_panel_seats(PanelKind::Standard), (5, 2));
    assert_eq!(expected_panel_seats(PanelKind::SmallClaim), (4, 1));
    assert_eq!(expected_panel_seats(PanelKind::Appeal), (8, 3));
    assert_eq!(
        expected_panel_seats(PanelKind::ProviderOnlyStandard),
        (5, 0)
    );
}

#[test]
fn seat_quorum_rounds_up_and_uses_original_panel_size() {
    use absl_engine::dispute::{
        minimum_panel_reveals, panel_reveals_meet_quorum, weight_meets_threshold,
    };
    assert_eq!(minimum_panel_reveals(7).unwrap(), 5);
    assert_eq!(minimum_panel_reveals(11).unwrap(), 8);
    assert_eq!(minimum_panel_reveals(5).unwrap(), 4);
    assert_eq!(minimum_panel_reveals(3).unwrap(), 3);
    assert!(!panel_reveals_meet_quorum(7, 3).unwrap());
    assert!(panel_reveals_meet_quorum(7, 5).unwrap());
    assert!(!weight_meets_threshold(4, 6, 6_700)); // 66.7% is below 67%.
    assert!(weight_meets_threshold(5, 7, 6_700));
}

#[test]
fn arbitrator_panel_requires_all_three_reveals_and_two_yes_votes() {
    use absl_engine::dispute::arbitrator_result;
    assert_eq!(arbitrator_result(2, 2).unwrap(), None);
    assert_eq!(arbitrator_result(3, 1).unwrap(), Some(false));
    assert_eq!(arbitrator_result(3, 2).unwrap(), Some(true));
    assert!(arbitrator_result(2, 3).is_err());
}

#[test]
fn cannot_proceed_keeps_exposure_and_only_flags_exit_freeze_review() {
    use absl_engine::dispute::{
        CaseEvent, CaseState, retains_order_exposure, stalled_case_triggers_exit_freeze,
        transition_case,
    };
    let stuck = transition_case(CaseState::Voting, CaseEvent::MarkCannotProceed).unwrap();
    assert_eq!(stuck, CaseState::CannotProceed);
    assert!(retains_order_exposure(stuck));
    assert!(stalled_case_triggers_exit_freeze(stuck));
    assert_eq!(
        transition_case(stuck, CaseEvent::ReopenAfterGovernance).unwrap(),
        CaseState::Arbitration
    );
    assert_eq!(
        transition_case(CaseState::AppealDefault, CaseEvent::OpenArbitration).unwrap(),
        CaseState::Arbitration
    );
    assert!(!stalled_case_triggers_exit_freeze(CaseState::Evidence));
}

#[test]
fn case_router_applies_tier_thresholds_and_fails_to_arbitrators_when_bench_is_small() {
    use absl_engine::dispute::{CasePanelRoute, CaseRoutingFacts, PanelKind, route_case};
    assert_eq!(
        route_case(CaseRoutingFacts {
            seasoned_members: 11,
            claim_sats: 10_000,
            eligible_providers: 7,
            eligible_wallets: 8,
            is_appeal: false,
        }),
        CasePanelRoute::FullBench {
            wallets_vote: false
        }
    );
    assert_eq!(
        route_case(CaseRoutingFacts {
            seasoned_members: 11,
            claim_sats: 10_000,
            eligible_providers: 6,
            eligible_wallets: 8,
            is_appeal: false,
        }),
        CasePanelRoute::IndependentArbitrators
    );
    assert_eq!(
        route_case(CaseRoutingFacts {
            seasoned_members: 12,
            claim_sats: 24_999_999,
            eligible_providers: 6,
            eligible_wallets: 1,
            is_appeal: false,
        }),
        CasePanelRoute::FixedPanel(PanelKind::Standard)
    );
    assert_eq!(
        route_case(CaseRoutingFacts {
            seasoned_members: 12,
            claim_sats: 25_000_000,
            eligible_providers: 6,
            eligible_wallets: 1,
            is_appeal: false,
        }),
        CasePanelRoute::FullBench { wallets_vote: true }
    );
}

#[test]
fn provider_only_default_needs_seat_majority_75_percent_and_review_window() {
    let passes = signed_panel_tally(
        absl_engine::dispute::PanelKind::ProviderOnlyStandard,
        &[
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Dismiss,
        ],
    );
    let decision = passes
        .qualifying_case_outcome(
            1_000_000,
            7_000,
            absl_engine::dispute::JuryRound::FirstInstance,
        )
        .unwrap()
        .unwrap();
    assert_eq!(decision.outcome, VoteOutcome::Default);
    assert_eq!(decision.provider_only_review_hours, Some(24));
    assert!(!decision.mandatory_dissent_appeal);
}

#[test]
fn wallet_concurrence_blocks_provider_only_default_but_not_other_outcomes() {
    let no_wallet_yes = signed_panel_tally(
        absl_engine::dispute::PanelKind::Standard,
        &[
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
        ],
    );
    let no_wallet_check = no_wallet_yes
        .qualifying_case_outcome(
            1_000_000,
            7_000,
            absl_engine::dispute::JuryRound::FirstInstance,
        )
        .unwrap()
        .unwrap();
    assert!(no_wallet_check.mandatory_dissent_appeal);
    let with_wallet_yes = signed_panel_tally(
        absl_engine::dispute::PanelKind::Standard,
        &[
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Dismiss,
        ],
    );
    assert_eq!(
        with_wallet_yes
            .qualifying_case_outcome(
                1_000_000,
                7_000,
                absl_engine::dispute::JuryRound::FirstInstance
            )
            .unwrap()
            .unwrap()
            .mandatory_dissent_appeal,
        false
    );
}

#[test]
fn sole_small_claim_wallet_dissent_requires_fresh_appeal() {
    let tally = signed_panel_tally(
        absl_engine::dispute::PanelKind::SmallClaim,
        &[
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Dismiss,
        ],
    );
    let check = tally
        .qualifying_case_outcome(
            1_000_000,
            7_000,
            absl_engine::dispute::JuryRound::FirstInstance,
        )
        .unwrap()
        .unwrap();
    assert_eq!(check.outcome, VoteOutcome::Default);
    assert!(check.mandatory_dissent_appeal);
}

#[test]
fn appeal_panel_is_terminal_even_if_all_wallets_dissent() {
    let tally = signed_panel_tally(
        absl_engine::dispute::PanelKind::Appeal,
        &[
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Dismiss,
            DisputeVoteOutcome::Cure,
            DisputeVoteOutcome::Cure,
            DisputeVoteOutcome::Cure,
        ],
    );
    let result = tally
        .qualifying_case_outcome(1_000_000, 7_000, absl_engine::dispute::JuryRound::Appeal)
        .unwrap()
        .unwrap();
    assert!(!result.mandatory_dissent_appeal);
}

#[test]
fn wallet_voting_activation_uses_the_12_member_tier_and_one_available_wallet() {
    use absl_engine::dispute::wallet_check_active;
    assert!(!wallet_check_active(11, 5));
    assert!(!wallet_check_active(12, 0));
    assert!(wallet_check_active(12, 1));
}

#[test]
fn partial_default_award_uses_exact_sats_and_rounds_up() {
    // Customer paid 1,000 sats for 3 equal fiat units, received 1 unit,
    // and already received a confirmed 100-sat refund.
    assert_eq!(default_award_sats(1_000, 3, 1, 100), Ok(567));
    assert_eq!(
        default_award_sats(1_000, 3, 4, 0),
        Err(absl_engine::dispute::DisputeError::InvalidTerms)
    );
}

#[test]
fn tally_verifies_commit_reveal_and_recomputes_provider_wallet_weights() {
    let tally = signed_panel_tally(
        absl_engine::dispute::PanelKind::Standard,
        &[
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
            DisputeVoteOutcome::Default,
        ],
    );
    assert_eq!(tally.revealed_weight(), 1_000_000);
    assert_eq!(tally.wallet_revealed_count(), 2);
    assert_eq!(
        tally
            .qualifying_case_outcome(
                1_000_000,
                7_000,
                absl_engine::dispute::JuryRound::FirstInstance
            )
            .unwrap()
            .unwrap()
            .outcome,
        VoteOutcome::Default
    );
}

#[test]
fn panel_draw_is_deterministic_order_independent_and_commits_frozen_roster() {
    let mut candidates = panel_candidates(7, 3);
    candidates[0].corridor_competitor = true;
    let original_competitor = candidates[0].seat.voter_id;
    let args = (
        PanelKind::Standard,
        [9; 32],
        true,
        BTreeSet::new(),
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        1,
    );
    let first = select_panel(
        args.0,
        &candidates,
        args.1,
        args.2,
        &args.3,
        args.4,
        args.5,
        args.6,
        args.7,
        args.8,
    )
    .unwrap();
    candidates.reverse();
    let second = select_panel(
        args.0,
        &candidates,
        args.1,
        args.2,
        &args.3,
        args.4,
        args.5,
        args.6,
        args.7,
        args.8,
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.seats.len(), 7);
    assert_eq!(
        first
            .seats
            .iter()
            .filter(|seat| seat.class == VoterClass::Provider)
            .count(),
        5
    );
    assert_eq!(
        first
            .seats
            .iter()
            .filter(|seat| seat.class == VoterClass::Wallet)
            .count(),
        2
    );
    assert!(
        !first
            .seats
            .iter()
            .any(|seat| seat.voter_id == original_competitor)
    );
    assert_ne!(first.commitment, [0; 32]);
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/vectors/dispute-v1/panel-selection.json"
    ))
    .unwrap();
    let commitment_hex: String = first
        .commitment
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let selected_hex: Vec<String> = first
        .seats
        .iter()
        .map(|seat| {
            seat.voter_id
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        })
        .collect();
    assert_eq!(
        commitment_hex,
        vector["expected"]["panel_commitment"].as_str().unwrap()
    );
    let expected_keys: Vec<_> = vector["expected"]["selected_voter_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(selected_hex, expected_keys);
}

#[test]
fn panel_draw_excludes_original_panel_for_appeal_and_fails_if_short() {
    let candidates = panel_candidates(14, 5);
    let excluded: BTreeSet<_> = candidates[..5]
        .iter()
        .map(|candidate| candidate.seat.voter_id)
        .collect();
    let appeal = select_panel(
        PanelKind::Appeal,
        &candidates,
        [9; 32],
        true,
        &excluded,
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        2,
    )
    .unwrap();
    assert_eq!(appeal.seats.len(), 11);
    assert!(
        appeal
            .seats
            .iter()
            .all(|seat| !excluded.contains(&seat.voter_id))
    );

    let small_roster = panel_candidates(8, 3);
    let all_original: BTreeSet<_> = small_roster
        .iter()
        .map(|candidate| candidate.seat.voter_id)
        .collect();
    assert_eq!(
        select_panel(
            PanelKind::Appeal,
            &small_roster,
            [9; 32],
            true,
            &all_original,
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            2,
        ),
        Err(absl_engine::dispute::DisputeError::InsufficientEligiblePanel)
    );
}

#[test]
fn panel_selection_uses_provider_only_before_wallet_activation() {
    let candidates = panel_candidates(5, 2);
    let panel = select_panel(
        PanelKind::Standard,
        &candidates,
        [9; 32],
        false,
        &BTreeSet::new(),
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        1,
    )
    .unwrap();
    assert_eq!(panel.kind, PanelKind::ProviderOnlyStandard);
    assert_eq!(panel.seats.len(), 5);
    assert!(
        panel
            .seats
            .iter()
            .all(|seat| seat.class == VoterClass::Provider)
    );
}

#[test]
fn standard_panel_uses_one_eligible_wallet_without_inventing_a_second() {
    let candidates = panel_candidates(6, 1);
    let panel = select_panel(
        PanelKind::Standard,
        &candidates,
        [8; 32],
        true,
        &BTreeSet::new(),
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        1,
    )
    .unwrap();
    assert_eq!(panel.kind, PanelKind::Standard);
    assert_eq!(panel.seats.len(), 6);
    assert_eq!(
        panel
            .seats
            .iter()
            .filter(|seat| seat.class == VoterClass::Wallet)
            .count(),
        1
    );
}

#[test]
fn full_bench_is_required_for_high_value_and_small_full_bench_uses_equal_weights() {
    assert_eq!(
        enforce_high_value_full_bench(25_000_000, PanelKind::Standard),
        Err(absl_engine::dispute::DisputeError::InvalidPanel)
    );
    assert_eq!(
        enforce_high_value_full_bench(25_000_000, PanelKind::FullBench),
        Ok(PanelKind::FullBench)
    );
    assert_eq!(
        enforce_high_value_full_bench(24_999_999, PanelKind::Standard),
        Ok(PanelKind::Standard)
    );

    let candidates = panel_candidates(4, 0);
    let panel = select_panel(
        PanelKind::FullBench,
        &candidates,
        [9; 32],
        true,
        &BTreeSet::new(),
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        1,
    )
    .unwrap();
    let weights = assign_panel_weights(&panel.seats).unwrap();
    assert!(weights.iter().all(|(_, weight)| *weight == 250_000));
    assert_eq!(
        select_panel(
            PanelKind::FullBench,
            &panel_candidates(2, 0),
            [9; 32],
            true,
            &BTreeSet::new(),
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            1,
        ),
        Err(absl_engine::dispute::DisputeError::InsufficientEligiblePanel)
    );
}

#[test]
fn entropy_anchor_requires_the_first_post_filing_block_and_six_confirmations() {
    let args = (
        [1; 32], [2; 32], [3; 32], [4; 32], [5; 32], 100, 101, 107, [8; 32],
    );
    let seed = derive_panel_draw_seed(
        args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7, args.8,
    )
    .unwrap();
    assert_eq!(
        seed.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "1652841adcbdce33f940331e4dd76280d29e2e9cfec92d4b7dbe04cf81ee6970"
    );
    assert_ne!(seed, [0; 32]);
    assert_eq!(
        derive_panel_draw_seed(
            args.0, args.1, args.2, args.3, args.4, args.5, 102, 108, args.8
        ),
        Err(absl_engine::dispute::DisputeError::InvalidDrawAnchor)
    );
    assert_eq!(
        derive_panel_draw_seed(
            args.0, args.1, args.2, args.3, args.4, args.5, args.6, 106, args.8
        ),
        Err(absl_engine::dispute::DisputeError::InvalidDrawAnchor)
    );
}

#[test]
fn appeal_final_outcome_can_be_any_adjudicated_classification() {
    for state in [
        CaseState::AppealDefault,
        CaseState::AppealDismissal,
        CaseState::AppealCure,
        CaseState::AppealFrivolous,
    ] {
        assert_eq!(
            transition_case(state, CaseEvent::AppealFinalizeFrivolous),
            Ok(CaseState::AppealFinalFrivolous)
        );
    }
}

#[test]
fn award_and_deadline_are_measured_against_the_signed_fiat_offer() {
    use absl_engine::dispute::{default_award_sats_for_offer, delivery_deadline_for_offer};
    use absl_protocol::fiat_offer::{
        DeliveryClass, DeliveryKind, FiatOfferV1, rail_id, recipient_commitment,
    };
    use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

    let key = |byte: u8| {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[byte; 32]).unwrap(),
        ))
        .0
        .serialize()
    };
    let rail = rail_id("mpesa-tz").unwrap();
    let offer = FiatOfferV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        sats_amount: 5_000,
        request_commitment: [4; 32],
        terms_digest: [5; 32],
        provider_key: key(1),
        payer_key: key(4),
        currency: *b"TZS",
        local_amount_minor: 750_000,
        rail_id: rail,
        delivery_kind: DeliveryKind::Money,
        delivery_class: DeliveryClass::Fast,
        delivery_window_seconds: 900,
        recipient_commitment: recipient_commitment(&rail, &[9; 32], b"+255700000001").unwrap(),
        issued_at: 100,
        expires_at: 160,
    };
    offer.validate().unwrap();
    // The rulebook's Appendix B vectors, now read from the signed offer.
    assert_eq!(default_award_sats_for_offer(&offer, 0, 0).unwrap(), 5_000);
    assert_eq!(
        default_award_sats_for_offer(&offer, 650_000, 0).unwrap(),
        667
    );
    assert_eq!(
        default_award_sats_for_offer(&offer, 600_000, 0).unwrap(),
        1_000
    );
    assert_eq!(default_award_sats_for_offer(&offer, 749_999, 0).unwrap(), 1);
    assert_eq!(default_award_sats_for_offer(&offer, 750_000, 0).unwrap(), 0);
    assert!(default_award_sats_for_offer(&offer, 800_000, 0).is_err());
    assert_eq!(delivery_deadline_for_offer(&offer, 1_000).unwrap(), 1_900);
    assert!(delivery_deadline_for_offer(&offer, u64::MAX).is_err());
}

#[test]
fn there_is_one_appeal_window_and_a_silent_provider_path() {
    use absl_engine::dispute::{AppealClock, DisputeError};

    // Provider reported at 10,000: appeal allowed for exactly 30 minutes.
    let paid = AppealClock::AfterFiatPaid {
        fiat_paid_recorded_at: 10_000,
    };
    assert_eq!(paid.opens_at(), 10_000);
    assert_eq!(paid.closes_at().unwrap(), Some(11_800));
    assert_eq!(paid.check_appeal(9_999), Err(DisputeError::ClaimTooEarly));
    paid.check_appeal(10_000).unwrap();
    paid.check_appeal(11_800).unwrap();
    assert_eq!(paid.check_appeal(11_801), Err(DisputeError::ClaimLate));
    // The retired rule allowed 72 hours; that is now late.
    assert_eq!(
        paid.check_appeal(10_000 + 72 * 60 * 60),
        Err(DisputeError::ClaimLate)
    );

    // Provider silent: opens 60 s + 45 min after acceptance and stays open.
    let silent = AppealClock::ProviderSilent {
        accepted_block_committed_at: 1_000,
    };
    assert_eq!(silent.opens_at(), 3_760);
    assert_eq!(silent.closes_at().unwrap(), None);
    assert_eq!(silent.check_appeal(3_759), Err(DisputeError::ClaimTooEarly));
    silent.check_appeal(3_760).unwrap();
    silent.check_appeal(u64::MAX).unwrap();

    assert_eq!(
        AppealClock::AfterFiatPaid {
            fiat_paid_recorded_at: u64::MAX
        }
        .closes_at(),
        Err(DisputeError::TimestampOverflow)
    );
}
