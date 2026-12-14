use absl_engine::claims::{
    Claim, ClaimDecision, ClaimPayout, ClaimsError, first_pass, second_pass,
};

fn claim(id: u8, principal_sats: u64, decision: ClaimDecision) -> Claim {
    Claim {
        claim_id: [id; 32],
        principal_sats,
        decision,
    }
}

#[test]
fn first_pass_pays_decided_share_and_holds_undecided_share() {
    let claims = [
        claim(1, 60, ClaimDecision::Allowed),
        claim(2, 60, ClaimDecision::Pending),
    ];
    let first = first_pass(100, &claims).unwrap();

    assert_eq!(
        first.payouts,
        vec![
            ClaimPayout {
                claim_id: [1; 32],
                sats: 50
            },
            ClaimPayout {
                claim_id: [2; 32],
                sats: 0
            }
        ]
    );
    assert_eq!(first.held_for_pending_sats, 50);
    assert_eq!(first.unallocated_sats, 0);
}

#[test]
fn second_pass_pays_decided_claims_now_and_redistributes_if_pending_claim_is_denied() {
    let snapshot = [
        claim(1, 60, ClaimDecision::Allowed),
        claim(2, 60, ClaimDecision::Pending),
    ];
    let first = first_pass(100, &snapshot).unwrap();
    let finalized = [
        claim(1, 60, ClaimDecision::Allowed),
        claim(2, 60, ClaimDecision::Denied),
    ];
    let second = second_pass(100, &finalized, &first).unwrap();

    assert_eq!(
        second.total_payouts,
        vec![
            ClaimPayout {
                claim_id: [1; 32],
                sats: 60
            },
            ClaimPayout {
                claim_id: [2; 32],
                sats: 0
            }
        ]
    );
    assert_eq!(second.second_pass_payouts[0].sats, 10);
    assert_eq!(second.unallocated_sats, 40);
}

#[test]
fn second_pass_matches_final_pro_rata_amounts_when_pending_claim_is_allowed() {
    let snapshot = [
        claim(1, 60, ClaimDecision::Allowed),
        claim(2, 60, ClaimDecision::Pending),
    ];
    let first = first_pass(100, &snapshot).unwrap();
    let finalized = [
        claim(1, 60, ClaimDecision::Allowed),
        claim(2, 60, ClaimDecision::Allowed),
    ];
    let second = second_pass(100, &finalized, &first).unwrap();

    assert_eq!(second.total_payouts[0].sats, 50);
    assert_eq!(second.total_payouts[1].sats, 50);
    assert_eq!(second.second_pass_payouts[0].sats, 0);
    assert_eq!(second.second_pass_payouts[1].sats, 50);
    assert_eq!(second.unallocated_sats, 0);
}

#[test]
fn second_pass_rejects_unresolved_claims_and_changed_snapshot() {
    let snapshot = [
        claim(1, 40, ClaimDecision::Allowed),
        claim(2, 40, ClaimDecision::Pending),
    ];
    let first = first_pass(50, &snapshot).unwrap();
    assert_eq!(
        second_pass(50, &snapshot, &first),
        Err(ClaimsError::PendingClaimsRemain)
    );
    let changed = [
        claim(1, 40, ClaimDecision::Allowed),
        claim(2, 41, ClaimDecision::Denied),
    ];
    assert_eq!(
        second_pass(50, &changed, &first),
        Err(ClaimsError::SnapshotMismatch)
    );
}

#[test]
fn ties_are_resolved_by_claim_id_and_input_order_does_not_change_result() {
    let claims = [
        claim(2, 1, ClaimDecision::Allowed),
        claim(1, 1, ClaimDecision::Allowed),
    ];
    let first = first_pass(1, &claims).unwrap();
    let finalized = [
        claim(2, 1, ClaimDecision::Allowed),
        claim(1, 1, ClaimDecision::Allowed),
    ];
    let second = second_pass(1, &finalized, &first).unwrap();
    assert_eq!(second.total_payouts[0].claim_id, [1; 32]);
    assert_eq!(second.total_payouts[0].sats, 1);
    assert_eq!(second.total_payouts[1].sats, 0);
}

#[test]
fn rejects_zero_or_duplicate_claim_identifiers_and_zero_principal() {
    assert_eq!(
        first_pass(100, &[claim(0, 1, ClaimDecision::Allowed)]),
        Err(ClaimsError::ZeroClaimId)
    );
    assert_eq!(
        first_pass(100, &[claim(1, 0, ClaimDecision::Allowed)]),
        Err(ClaimsError::ZeroPrincipal)
    );
    assert_eq!(
        first_pass(
            100,
            &[
                claim(1, 1, ClaimDecision::Allowed),
                claim(1, 2, ClaimDecision::Pending)
            ]
        ),
        Err(ClaimsError::DuplicateClaimId)
    );
}
