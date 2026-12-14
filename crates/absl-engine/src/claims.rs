//! Deterministic two-pass allocation for a collateral shortfall claims round.
//!
//! This module allocates sats only among claims whose eligibility has already
//! been decided by an external dispute process. It does not decide claim
//! validity, choose a claims-round cutoff, or authorize a Bitcoin spend.

use core::fmt;

/// A claim included in the frozen claims-round snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim {
    /// Stable, unique identifier used for deterministic tie-breaking.
    pub claim_id: [u8; 32],
    /// Exact protected principal in sats.
    pub principal_sats: u64,
    /// `Pending` claims count at their full principal in the first-pass
    /// denominator. `Allowed` claims are entitled to their exact principal.
    pub decision: ClaimDecision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimDecision {
    Pending,
    Allowed,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClaimPayout {
    pub claim_id: [u8; 32],
    pub sats: u64,
}

/// Result of the first pass. `held_for_pending_sats` is not paid out and must
/// remain protected until every claim in `snapshot` is decided.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstPassAllocation {
    pub snapshot: Vec<Claim>,
    pub payouts: Vec<ClaimPayout>,
    pub held_for_pending_sats: u64,
    pub unallocated_sats: u64,
}

/// Final result after all claims in the snapshot have been allowed or denied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecondPassAllocation {
    /// Total paid per claim across both passes, sorted by claim id.
    pub total_payouts: Vec<ClaimPayout>,
    /// Additional sats paid in the second pass, sorted by claim id.
    pub second_pass_payouts: Vec<ClaimPayout>,
    pub unallocated_sats: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimsError {
    ZeroClaimId,
    ZeroPrincipal,
    DuplicateClaimId,
    AmountOverflow,
    PendingClaimsRemain,
    SnapshotMismatch,
    InvalidFirstPass,
}

impl fmt::Display for ClaimsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ClaimsError {}

/// Pay already-decided claims pro rata against the full round snapshot.
/// Pending claims count at their full principal, so their provisional share is
/// retained. Integer rounding always favors the holdback in this pass.
///
/// # Errors
/// Returns [`ClaimsError`] when IDs or principals are invalid, IDs repeat, or
/// the round's aggregate principal exceeds the supported `u64` range.
pub fn first_pass(pool_sats: u64, claims: &[Claim]) -> Result<FirstPassAllocation, ClaimsError> {
    let snapshot = canonical_claims(claims)?;
    let denominator = round_weight(&snapshot)?;
    let mut payouts = Vec::with_capacity(snapshot.len());
    let mut paid = 0_u64;

    for claim in &snapshot {
        let sats = match claim.decision {
            ClaimDecision::Allowed if denominator > pool_sats => {
                proportional_floor(pool_sats, claim.principal_sats, denominator)?
            }
            ClaimDecision::Allowed => claim.principal_sats,
            ClaimDecision::Pending | ClaimDecision::Denied => 0,
        };
        paid = paid.checked_add(sats).ok_or(ClaimsError::AmountOverflow)?;
        payouts.push(ClaimPayout {
            claim_id: claim.claim_id,
            sats,
        });
    }

    let pending_total = sum_principals(
        snapshot
            .iter()
            .filter(|claim| claim.decision == ClaimDecision::Pending),
    )?;
    let held_for_pending_sats = if pending_total == 0 {
        0
    } else if denominator <= pool_sats {
        pending_total
    } else {
        // Hold all funds not yet paid to decided claimants. This covers the
        // pending share plus every rounding sat, so no pending claimant is
        // shorted by integer division.
        pool_sats.saturating_sub(paid)
    };
    let unallocated_sats = pool_sats
        .checked_sub(paid)
        .and_then(|left| left.checked_sub(held_for_pending_sats))
        .ok_or(ClaimsError::AmountOverflow)?;

    Ok(FirstPassAllocation {
        snapshot,
        payouts,
        held_for_pending_sats,
        unallocated_sats,
    })
}

/// Make the second allocation after all snapshot claims are decided.
///
/// Final targets use deterministic largest-remainder rounding. Since first-
/// pass amounts used floor rounding against a denominator that included every
/// pending maximum, a finalized claim's target cannot be less than the amount
/// it already received.
///
/// # Errors
/// Returns [`ClaimsError`] when claims remain unresolved, the final set differs
/// from the frozen snapshot, the first-pass result is invalid, or arithmetic
/// exceeds the supported `u64` range.
pub fn second_pass(
    pool_sats: u64,
    finalized_claims: &[Claim],
    first: &FirstPassAllocation,
) -> Result<SecondPassAllocation, ClaimsError> {
    let finalized = canonical_claims(finalized_claims)?;
    if finalized
        .iter()
        .any(|claim| claim.decision == ClaimDecision::Pending)
    {
        return Err(ClaimsError::PendingClaimsRemain);
    }
    if !same_claim_snapshot(&first.snapshot, &finalized) {
        return Err(ClaimsError::SnapshotMismatch);
    }

    let expected_first = first_pass(pool_sats, &first.snapshot)?;
    if expected_first != *first {
        return Err(ClaimsError::InvalidFirstPass);
    }

    let first_paid = sum_payouts(&first.payouts)?;
    let final_weights: Vec<(Claim, u64)> = finalized
        .iter()
        .copied()
        .map(|claim| {
            let entitlement = match claim.decision {
                ClaimDecision::Allowed => claim.principal_sats,
                ClaimDecision::Denied => 0,
                ClaimDecision::Pending => unreachable!("pending claims were rejected above"),
            };
            (claim, entitlement)
        })
        .collect();
    let final_entitlement = sum_weights(&final_weights)?;
    let final_paid_target = pool_sats.min(final_entitlement);
    let final_targets = largest_remainder_allocations(final_paid_target, &final_weights)?;

    let mut total_payouts = Vec::with_capacity(finalized.len());
    let mut second_pass_payouts = Vec::with_capacity(finalized.len());
    let mut second_paid = 0_u64;
    for (claim, target) in finalized.iter().zip(final_targets.iter()) {
        let already_paid = first
            .payouts
            .iter()
            .find(|payout| payout.claim_id == claim.claim_id)
            .map_or(0, |payout| payout.sats);
        let additional = target
            .sats
            .checked_sub(already_paid)
            .ok_or(ClaimsError::InvalidFirstPass)?;
        second_paid = second_paid
            .checked_add(additional)
            .ok_or(ClaimsError::AmountOverflow)?;
        total_payouts.push(*target);
        second_pass_payouts.push(ClaimPayout {
            claim_id: claim.claim_id,
            sats: additional,
        });
    }

    let paid_total = first_paid
        .checked_add(second_paid)
        .ok_or(ClaimsError::AmountOverflow)?;
    let unallocated_sats = pool_sats
        .checked_sub(paid_total)
        .ok_or(ClaimsError::InvalidFirstPass)?;

    Ok(SecondPassAllocation {
        total_payouts,
        second_pass_payouts,
        unallocated_sats,
    })
}

fn canonical_claims(claims: &[Claim]) -> Result<Vec<Claim>, ClaimsError> {
    let mut canonical = claims.to_vec();
    for claim in &canonical {
        if claim.claim_id.iter().all(|byte| *byte == 0) {
            return Err(ClaimsError::ZeroClaimId);
        }
        if claim.principal_sats == 0 {
            return Err(ClaimsError::ZeroPrincipal);
        }
    }
    canonical.sort_by_key(|claim| claim.claim_id);
    if canonical
        .windows(2)
        .any(|pair| pair[0].claim_id == pair[1].claim_id)
    {
        return Err(ClaimsError::DuplicateClaimId);
    }
    Ok(canonical)
}

fn same_claim_snapshot(first: &[Claim], finalized: &[Claim]) -> bool {
    first.len() == finalized.len()
        && first.iter().zip(finalized).all(|(old, new)| {
            old.claim_id == new.claim_id
                && old.principal_sats == new.principal_sats
                && match old.decision {
                    ClaimDecision::Pending => new.decision != ClaimDecision::Pending,
                    decided => decided == new.decision,
                }
        })
}

fn round_weight(claims: &[Claim]) -> Result<u64, ClaimsError> {
    sum_principals(
        claims
            .iter()
            .filter(|claim| claim.decision != ClaimDecision::Denied),
    )
}

fn sum_principals<'a>(claims: impl Iterator<Item = &'a Claim>) -> Result<u64, ClaimsError> {
    claims
        .map(|claim| claim.principal_sats)
        .try_fold(0_u64, |sum, amount| {
            sum.checked_add(amount).ok_or(ClaimsError::AmountOverflow)
        })
}

fn sum_weights(claims: &[(Claim, u64)]) -> Result<u64, ClaimsError> {
    claims.iter().try_fold(0_u64, |sum, (_, amount)| {
        sum.checked_add(*amount).ok_or(ClaimsError::AmountOverflow)
    })
}

fn sum_payouts(payouts: &[ClaimPayout]) -> Result<u64, ClaimsError> {
    payouts.iter().try_fold(0_u64, |sum, payout| {
        sum.checked_add(payout.sats)
            .ok_or(ClaimsError::AmountOverflow)
    })
}

fn proportional_floor(pool: u64, amount: u64, total: u64) -> Result<u64, ClaimsError> {
    let product = u128::from(pool) * u128::from(amount);
    u64::try_from(product / u128::from(total)).map_err(|_| ClaimsError::AmountOverflow)
}

fn largest_remainder_allocations(
    target: u64,
    claims: &[(Claim, u64)],
) -> Result<Vec<ClaimPayout>, ClaimsError> {
    let total_weight = sum_weights(claims)?;
    if total_weight == 0 {
        return Ok(claims
            .iter()
            .map(|(claim, _)| ClaimPayout {
                claim_id: claim.claim_id,
                sats: 0,
            })
            .collect());
    }

    let target = target.min(total_weight);
    let mut allocations = Vec::with_capacity(claims.len());
    let mut allocated = 0_u64;
    let mut remainders = Vec::with_capacity(claims.len());
    for (index, (claim, weight)) in claims.iter().enumerate() {
        let product = u128::from(target) * u128::from(*weight);
        let base = u64::try_from(product / u128::from(total_weight))
            .map_err(|_| ClaimsError::AmountOverflow)?;
        let remainder = product % u128::from(total_weight);
        allocated = allocated
            .checked_add(base)
            .ok_or(ClaimsError::AmountOverflow)?;
        allocations.push(ClaimPayout {
            claim_id: claim.claim_id,
            sats: base,
        });
        remainders.push((index, remainder, claim.claim_id));
    }

    let leftover = target
        .checked_sub(allocated)
        .ok_or(ClaimsError::AmountOverflow)?;
    remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
    for (index, _, _) in remainders
        .into_iter()
        .take(usize::try_from(leftover).map_err(|_| ClaimsError::AmountOverflow)?)
    {
        allocations[index].sats = allocations[index]
            .sats
            .checked_add(1)
            .ok_or(ClaimsError::AmountOverflow)?;
    }
    Ok(allocations)
}
