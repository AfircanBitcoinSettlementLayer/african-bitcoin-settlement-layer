//! Deterministic dispute timing, award arithmetic, and case-state policy.
//!
//! This module deliberately does not authenticate evidence, select jurors,
//! decide facts, sign Bitcoin transactions, or release collateral. Those
//! actions require protocol records, an authorized decision certificate, and
//! a confirmed spend or release event.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use absl_protocol::dispute_vote::{
    DisputeVoteCommitV1, DisputeVoteOutcome as WireVoteOutcome, DisputeVoteRevealV1,
};
use sha2::{Digest, Sha256};

use crate::{
    lifecycle::{PAID_APPEAL_WINDOW_SECONDS, silent_provider_appeal_opens_at},
    order::OrderEvent,
};

pub const DEFAULT_VOTE_THRESHOLD_BPS: u16 = 6_700;
pub const DEFAULT_PANEL_QUORUM_BPS: u16 = 7_000;
pub const CASE_WINDOW_SECONDS: u64 = 14 * 24 * 60 * 60;
pub const MAX_PAUSE_SECONDS: u64 = 72 * 60 * 60;
pub const PROVIDER_GROUP_CAP_BPS: u16 = 2_000;
pub const PROVIDER_ONLY_FALLBACK_THRESHOLD_BPS: u16 = 7_500;
pub const MAX_WALLET_CLASS_SHARE_BPS: u16 = 3_000;
pub const WALLET_CHECK_MIN_SEASONED_MEMBERS: u16 = 12;
pub const WALLET_CHECK_MIN_QUALIFIED_WALLETS: u16 = 1;
const TOTAL_WEIGHT: u64 = 1_000_000;
pub const DEFAULT_PAYOUT_QUIET_BLOCKS: u32 = 144;
pub const APPEAL_QUORUM_BPS: u16 = DEFAULT_PANEL_QUORUM_BPS;
pub const APPEAL_OVERTURN_THRESHOLD_BPS: u16 = 6_700;
pub const FULL_BENCH_MIN_CLAIM_SATS: u64 = 25_000_000;

/// Minimum revealed seats under the fixed 70% quorum, rounded up exactly.
pub fn minimum_panel_reveals(original_seats: u16) -> Result<u16, DisputeError> {
    if original_seats == 0 {
        return Err(DisputeError::InvalidPanel);
    }
    let required = (70_u32 * u32::from(original_seats) + 99) / 100;
    u16::try_from(required).map_err(|_| DisputeError::InvalidPanel)
}

pub fn panel_reveals_meet_quorum(original_seats: u16, reveals: u16) -> Result<bool, DisputeError> {
    let required = minimum_panel_reveals(original_seats)?;
    if reveals > original_seats {
        return Err(DisputeError::InvalidTally);
    }
    Ok(reveals >= required)
}

/// Exact integer comparison for weighted vote thresholds; no floating point
/// or rounded percentage is used.
pub fn weight_meets_threshold(yes_weight: u64, revealed_weight: u64, threshold_bps: u16) -> bool {
    revealed_weight > 0
        && yes_weight <= revealed_weight
        && threshold_bps > 0
        && threshold_bps <= 10_000
        && u128::from(yes_weight) * 10_000
            >= u128::from(revealed_weight) * u128::from(threshold_bps)
}

pub fn weight_is_strict_majority(yes_weight: u64, revealed_weight: u64) -> bool {
    revealed_weight > 0
        && yes_weight <= revealed_weight
        && u128::from(yes_weight) * 2 > u128::from(revealed_weight)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisputeError {
    InvalidTerms,
    TimestampOverflow,
    ClaimLate,
    ClaimTooEarly,
    InvalidVoteWeight,
    InvalidTally,
    InvalidAward,
    InvalidTransition,
    AlreadyAppealed,
    AppealLate,
    AppealNotOpen,
    PendingClaims,
    InvalidPanel,
    InvalidDrawAnchor,
    InsufficientEligiblePanel,
}

/// A one-for-one arbitration result after the registered alternate has had a
/// chance to replace a non-revealer. `None` is no quorum, never a case loss.
pub fn arbitrator_result(revealed: u8, yes_votes: u8) -> Result<Option<bool>, DisputeError> {
    if revealed > 3 || yes_votes > revealed {
        return Err(DisputeError::InvalidTally);
    }
    if revealed != 3 {
        return Ok(None);
    }
    Ok(Some(yes_votes >= 2))
}

pub const ARBITRATOR_QUORUM_SEATS: u8 = 3;
pub const ARBITRATOR_YES_THRESHOLD: u8 = 2;

impl fmt::Display for DisputeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DisputeError {}

/// The single appeal rule. There is one window, not a short appeal window
/// followed by a longer filing period.
///
/// - If the provider reported `FIAT_PAID`, the payer may appeal from the
///   sequencer's append time of that report until 30 minutes later.
/// - If the provider reported nothing, the payer may appeal once the public
///   silent-provider delay has passed since the accepting pool block. That
///   path has no closing time: the order stays reserved until someone acts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppealClock {
    AfterFiatPaid { fiat_paid_recorded_at: u64 },
    ProviderSilent { accepted_block_committed_at: u64 },
}

impl AppealClock {
    /// First sequencer time at which an appeal is accepted.
    pub fn opens_at(self) -> u64 {
        match self {
            Self::AfterFiatPaid {
                fiat_paid_recorded_at,
            } => fiat_paid_recorded_at,
            Self::ProviderSilent {
                accepted_block_committed_at,
            } => silent_provider_appeal_opens_at(accepted_block_committed_at),
        }
    }

    /// Last sequencer time at which an appeal is accepted, or `None` when the
    /// provider is silent and the path stays open.
    pub fn closes_at(self) -> Result<Option<u64>, DisputeError> {
        match self {
            Self::AfterFiatPaid {
                fiat_paid_recorded_at,
            } => fiat_paid_recorded_at
                .checked_add(PAID_APPEAL_WINDOW_SECONDS)
                .map(Some)
                .ok_or(DisputeError::TimestampOverflow),
            Self::ProviderSilent { .. } => Ok(None),
        }
    }

    pub fn check_appeal(self, filed_at: u64) -> Result<(), DisputeError> {
        if filed_at < self.opens_at() {
            return Err(DisputeError::ClaimTooEarly);
        }
        if self.closes_at()?.is_some_and(|close| filed_at > close) {
            return Err(DisputeError::ClaimLate);
        }
        Ok(())
    }
}

/// Exact-sats award for a full or partial delivery default.
///
/// `local_received` must be evidence-backed by the caller. The function only
/// performs the rulebook's integer calculation and never converts fiat to BTC.
pub fn default_award_sats(
    principal_sats: u64,
    quoted_local_amount: u64,
    local_received: u64,
    confirmed_refund_sats: u64,
) -> Result<u64, DisputeError> {
    if principal_sats == 0
        || quoted_local_amount == 0
        || local_received > quoted_local_amount
        || confirmed_refund_sats > principal_sats
    {
        return Err(DisputeError::InvalidTerms);
    }
    let undelivered = quoted_local_amount.saturating_sub(local_received);
    if undelivered == 0 {
        return Ok(0);
    }
    let numerator = u128::from(principal_sats)
        .checked_mul(u128::from(undelivered))
        .ok_or(DisputeError::InvalidAward)?;
    let denominator = u128::from(quoted_local_amount);
    let gross = numerator
        .checked_add(denominator - 1)
        .ok_or(DisputeError::InvalidAward)?
        / denominator;
    let gross = u64::try_from(gross).map_err(|_| DisputeError::InvalidAward)?;
    Ok(gross
        .min(principal_sats)
        .saturating_sub(confirmed_refund_sats))
}

/// Exact-sats award measured against the signed fiat offer. The quoted local
/// amount and the principal come from the record both parties signed, so a
/// panel cannot be handed a different promise than the one the payer accepted.
/// `offer` must already be verified for the order by the caller.
pub fn default_award_sats_for_offer(
    offer: &absl_protocol::fiat_offer::FiatOfferV1,
    local_received_minor: u64,
    confirmed_refund_sats: u64,
) -> Result<u64, DisputeError> {
    default_award_sats(
        offer.sats_amount,
        offer.local_amount_minor,
        local_received_minor,
        confirmed_refund_sats,
    )
}

/// Delivery deadline promised by the signed fiat offer, counted from
/// `window_start`. Which event starts the window (payment settlement as
/// recorded by the sequencer is the working reading) is a lifecycle rule that
/// is still to be adopted; this function only does the arithmetic.
pub fn delivery_deadline_for_offer(
    offer: &absl_protocol::fiat_offer::FiatOfferV1,
    window_start: u64,
) -> Result<u64, DisputeError> {
    window_start
        .checked_add(u64::from(offer.delivery_window_seconds))
        .ok_or(DisputeError::TimestampOverflow)
}

/// Return the case's latest completion time: 14 days from opening plus a
/// recorded pause extension capped at 72 hours. Pauses beyond the rulebook
/// allowance are rejected rather than silently extending the case.
pub fn case_deadline(opened_at: u64, recorded_pause_seconds: u64) -> Result<u64, DisputeError> {
    if recorded_pause_seconds > MAX_PAUSE_SECONDS {
        return Err(DisputeError::InvalidTerms);
    }
    opened_at
        .checked_add(CASE_WINDOW_SECONDS)
        .and_then(|deadline| deadline.checked_add(recorded_pause_seconds))
        .ok_or(DisputeError::TimestampOverflow)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoteOutcome {
    Default,
    Dismiss,
    Cure,
    Frivolous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevealedVote {
    pub outcome: VoteOutcome,
    /// Weight is a deterministic fixed-point unit assigned from the frozen
    /// eligible panel. It must be in the inclusive range 1..=1,000,000.
    pub weight_micros: u32,
}

/// An eligible seat in the frozen panel. Wallet seats carry voting power even
/// when their owner has posted no provider collateral. A trade party or a
/// seat controlled by the same ownership group as a trade party is ineligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PanelSeat {
    pub voter_id: [u8; 32],
    pub class: VoterClass,
    /// Provider collateral used for square-root provider-class weighting.
    /// Wallet seats must set this to zero.
    pub collateral_sats: u64,
    /// Stable beneficial-ownership group identifier. All provider seats
    /// controlled by the same owner must use the same value.
    pub ownership_group_id: [u8; 32],
    pub is_trade_party: bool,
    pub shares_trade_party_control: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoterClass {
    Provider,
    Wallet,
}

/// Assign fixed-point weights summing to exactly 1,000,000. The class share
/// derives from the frozen panel's seat counts, with wallets capped at 30%.
/// Wallets divide their class share equally. Providers divide theirs by
/// integer square-root collateral weight, subject to a 20% cap per ownership
/// group measured against the whole jury's weight. The cap is applied by
/// deterministic water-filling; an infeasible roster is rejected.
pub fn assign_panel_weights(seats: &[PanelSeat]) -> Result<Vec<(PanelSeat, u32)>, DisputeError> {
    let mut eligible: Vec<PanelSeat> = seats
        .iter()
        .copied()
        .filter(|seat| !seat.is_trade_party && !seat.shares_trade_party_control)
        .collect();
    if eligible.is_empty() {
        return Err(DisputeError::InvalidPanel);
    }
    eligible.sort_by_key(|seat| seat.voter_id);
    if eligible.iter().any(|seat| seat.voter_id == [0; 32])
        || eligible
            .windows(2)
            .any(|pair| pair[0].voter_id == pair[1].voter_id)
    {
        return Err(DisputeError::InvalidPanel);
    }
    if eligible.iter().any(|seat| match seat.class {
        VoterClass::Provider => seat.collateral_sats == 0 || seat.ownership_group_id == [0; 32],
        VoterClass::Wallet => seat.collateral_sats != 0,
    }) {
        return Err(DisputeError::InvalidPanel);
    }
    // V7 VOT-05's low-membership safeguard: a full bench with fewer than five
    // voters uses equal weights. The normal class/ collateral weighting applies
    // at five or more seats. This exception is relevant only to small full
    // benches; the fixed Block 5 panels contain at least five voting seats.
    if eligible.len() < 5 {
        let mut out = Vec::with_capacity(eligible.len());
        distribute_equal(&eligible, TOTAL_WEIGHT, &mut out);
        return Ok(out);
    }
    let provider_count = eligible
        .iter()
        .filter(|s| s.class == VoterClass::Provider)
        .count();
    let wallet_count = eligible.len() - provider_count;
    if provider_count == 0 {
        return Err(DisputeError::InvalidPanel);
    }
    let wallet_total = if wallet_count == 0 {
        0
    } else {
        (TOTAL_WEIGHT * wallet_count as u64 / eligible.len() as u64)
            .min(u64::from(MAX_WALLET_CLASS_SHARE_BPS) * TOTAL_WEIGHT / 10_000)
    };
    let provider_total = TOTAL_WEIGHT - wallet_total;
    let mut result = Vec::with_capacity(eligible.len());
    let wallets: Vec<_> = eligible
        .iter()
        .copied()
        .filter(|s| s.class == VoterClass::Wallet)
        .collect();
    distribute_equal(&wallets, wallet_total, &mut result);
    let providers: Vec<_> = eligible
        .iter()
        .copied()
        .filter(|s| s.class == VoterClass::Provider)
        .collect();
    if !providers.is_empty() {
        let provider_weights = provider_weights_with_group_cap(&providers, provider_total)?;
        result.extend(provider_weights);
    }
    result.sort_by_key(|(seat, _)| seat.voter_id);
    Ok(result)
}

fn distribute_equal(seats: &[PanelSeat], total: u64, out: &mut Vec<(PanelSeat, u32)>) {
    if seats.is_empty() {
        return;
    }
    let mut members = seats.to_vec();
    members.sort_by_key(|s| s.voter_id);
    let base = total / members.len() as u64;
    let remainder = total % members.len() as u64;
    for (i, seat) in members.into_iter().enumerate() {
        out.push((seat, (base + u64::from((i as u64) < remainder)) as u32));
    }
}

fn provider_weights_with_group_cap(
    providers: &[PanelSeat],
    total: u64,
) -> Result<Vec<(PanelSeat, u32)>, DisputeError> {
    let mut providers = providers.to_vec();
    providers.sort_by_key(|s| s.voter_id);
    let cap = TOTAL_WEIGHT * u64::from(PROVIDER_GROUP_CAP_BPS) / 10_000;
    let mut group_members: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (i, seat) in providers.iter().enumerate() {
        group_members
            .entry(seat.ownership_group_id)
            .or_default()
            .push(i);
    }
    if (group_members.len() as u64).saturating_mul(cap) < total || cap == 0 {
        return Err(DisputeError::InvalidPanel);
    }
    let roots: Vec<u64> = providers
        .iter()
        .map(|s| integer_sqrt(s.collateral_sats))
        .collect();
    let group_roots: BTreeMap<[u8; 32], u64> = group_members
        .iter()
        .map(|(id, members)| (*id, members.iter().map(|i| roots[*i].max(1)).sum()))
        .collect();
    let mut group_weight = BTreeMap::new();
    let mut active: BTreeSet<[u8; 32]> = group_members.keys().copied().collect();
    let mut remaining = total;
    loop {
        let active_root_sum: u64 = active.iter().map(|id| group_roots[id]).sum();
        let capped: Vec<_> = active
            .iter()
            .copied()
            .filter(|id| {
                (u128::from(remaining) * u128::from(group_roots[id]))
                    > (u128::from(cap) * u128::from(active_root_sum))
            })
            .collect();
        if capped.is_empty() {
            let mut floors = 0u64;
            for id in &active {
                let share = remaining * group_roots[id] / active_root_sum;
                group_weight.insert(*id, share);
                floors += share;
            }
            let mut residue = remaining - floors;
            for id in &active {
                if residue == 0 {
                    break;
                }
                *group_weight.get_mut(id).unwrap() += 1;
                residue -= 1;
            }
            break;
        }
        for id in capped {
            group_weight.insert(id, cap);
            remaining -= cap;
            active.remove(&id);
        }
    }
    let mut out = Vec::with_capacity(providers.len());
    for (group_id, members) in group_members {
        let group_total = group_weight[&group_id];
        let member_root_total: u64 = members.iter().map(|i| roots[*i].max(1)).sum();
        let mut shares: Vec<u64> = members
            .iter()
            .map(|i| group_total * roots[*i].max(1) / member_root_total)
            .collect();
        let mut residue = group_total - shares.iter().sum::<u64>();
        for share in &mut shares {
            if residue == 0 {
                break;
            }
            *share += 1;
            residue -= 1;
        }
        for (i, w) in members.iter().zip(shares) {
            out.push((providers[*i], w as u32));
        }
    }
    Ok(out)
}

fn integer_sqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x / 2 + x % 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PanelKind {
    SmallClaim,
    Standard,
    Appeal,
    ProviderOnlySmallClaim,
    ProviderOnlyStandard,
    ProviderOnlyAppeal,
    /// The full eligible bench is used for high-value cases. The caller
    /// selects this kind based on the signed order policy's value threshold.
    FullBench,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaseRoutingFacts {
    pub seasoned_members: u16,
    pub claim_sats: u64,
    pub eligible_providers: u16,
    pub eligible_wallets: u16,
    pub is_appeal: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CasePanelRoute {
    FullBench { wallets_vote: bool },
    FixedPanel(PanelKind),
    IndependentArbitrators,
}

/// Resolve the working Block 6 routing tree from a frozen eligibility count.
/// The caller must authenticate that snapshot and select the actual members.
pub fn route_case(facts: CaseRoutingFacts) -> CasePanelRoute {
    let total = facts
        .eligible_providers
        .saturating_add(facts.eligible_wallets);
    if facts.seasoned_members < WALLET_CHECK_MIN_SEASONED_MEMBERS {
        return if facts.eligible_providers >= 7 {
            CasePanelRoute::FullBench {
                wallets_vote: false,
            }
        } else {
            CasePanelRoute::IndependentArbitrators
        };
    }
    if facts.claim_sats >= FULL_BENCH_MIN_CLAIM_SATS {
        return if total >= 7 {
            CasePanelRoute::FullBench { wallets_vote: true }
        } else {
            CasePanelRoute::IndependentArbitrators
        };
    }
    // A fixed appeal requires eight provider voting seats. Standard routing
    // preserves the agreed six-provider minimum before using a 5-seat panel.
    let providers_needed = if facts.is_appeal { 8 } else { 6 };
    if facts.eligible_providers < providers_needed {
        return if total >= 7 {
            CasePanelRoute::FullBench { wallets_vote: true }
        } else {
            CasePanelRoute::IndependentArbitrators
        };
    }
    if facts.is_appeal {
        CasePanelRoute::FixedPanel(if facts.eligible_wallets == 0 {
            PanelKind::ProviderOnlyAppeal
        } else {
            PanelKind::Appeal
        })
    } else if facts.eligible_wallets == 0 {
        CasePanelRoute::FixedPanel(PanelKind::ProviderOnlyStandard)
    } else {
        CasePanelRoute::FixedPanel(PanelKind::Standard)
    }
}

pub const fn wallet_check_active(seasoned_members: u16, qualified_wallets: u16) -> bool {
    seasoned_members >= WALLET_CHECK_MIN_SEASONED_MEMBERS
        && qualified_wallets >= WALLET_CHECK_MIN_QUALIFIED_WALLETS
}

pub const fn expected_panel_seats(kind: PanelKind) -> (usize, usize) {
    match kind {
        PanelKind::SmallClaim => (4, 1),
        PanelKind::Standard => (5, 2),
        PanelKind::Appeal => (8, 3),
        PanelKind::ProviderOnlySmallClaim => (4, 0),
        PanelKind::ProviderOnlyStandard => (5, 0),
        PanelKind::ProviderOnlyAppeal => (8, 0),
        PanelKind::FullBench => (0, 0),
    }
}

/// High-value claims (0.25 BTC or more) must use the full eligible bench.
/// Smaller cases may still use a full bench when a ratified pool-size policy
/// requires it; this helper never guesses a lower-size routing threshold.
pub fn enforce_high_value_full_bench(
    claim_sats: u64,
    requested_kind: PanelKind,
) -> Result<PanelKind, DisputeError> {
    if claim_sats >= FULL_BENCH_MIN_CLAIM_SATS && requested_kind != PanelKind::FullBench {
        return Err(DisputeError::InvalidPanel);
    }
    Ok(requested_kind)
}

const PANEL_DRAW_SEED_DOMAIN: &[u8] = b"ABSL/JURY-DRAW-SEED/1\0";
const PANEL_DRAW_RANK_DOMAIN: &[u8] = b"ABSL/JURY-DRAW/1\0";
const PANEL_SNAPSHOT_DOMAIN: &[u8] = b"ABSL/PANEL-SNAPSHOT/1\0";

/// Candidate data supplied by the authenticated membership/collateral
/// registry. The draw algorithm checks these flags but cannot prove that the
/// registry's identity, affiliation, or collateral assertions are truthful.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PanelCandidate {
    pub seat: PanelSeat,
    pub active: bool,
    pub suspended: bool,
    pub seasoned: bool,
    pub wallet_admitted: bool,
    pub related_open_dispute: bool,
    pub corridor_competitor: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedPanel {
    pub kind: PanelKind,
    pub draw_seed: [u8; 32],
    pub commitment: [u8; 32],
    /// Canonical voter-key order, independent of input/relay order.
    pub seats: Vec<PanelSeat>,
}

/// The first block after a verified filing is the entropy anchor. The case
/// service must wait six further blocks before using its hash. This helper
/// verifies that timing and binds the public inputs into the draw seed.
pub fn derive_panel_draw_seed(
    chain_genesis_hash: [u8; 32],
    pool_id: [u8; 32],
    case_id: [u8; 32],
    order_id: [u8; 32],
    evidence_root: [u8; 32],
    filing_block_height: u32,
    anchor_block_height: u32,
    current_tip_height: u32,
    anchor_block_hash: [u8; 32],
) -> Result<[u8; 32], DisputeError> {
    let required_tip_height = anchor_block_height
        .checked_add(6)
        .ok_or(DisputeError::InvalidDrawAnchor)?;
    if chain_genesis_hash == [0; 32]
        || pool_id == [0; 32]
        || case_id == [0; 32]
        || order_id == [0; 32]
        || evidence_root == [0; 32]
        || anchor_block_hash == [0; 32]
        || filing_block_height.checked_add(1) != Some(anchor_block_height)
        || current_tip_height < required_tip_height
    {
        return Err(DisputeError::InvalidDrawAnchor);
    }
    let mut hash = Sha256::new();
    hash.update(PANEL_DRAW_SEED_DOMAIN);
    hash.update(chain_genesis_hash);
    hash.update(pool_id);
    hash.update(case_id);
    hash.update(order_id);
    hash.update(evidence_root);
    hash.update(filing_block_height.to_be_bytes());
    hash.update(anchor_block_height.to_be_bytes());
    hash.update(anchor_block_hash);
    Ok(hash.finalize().into())
}

/// Select and freeze a deterministic panel from a registry snapshot. Wallet
/// seats are only enabled when the network's ratified activation threshold is
/// met. For a fresh appeal panel, callers pass every original-panel voter key
/// in `excluded_voters`. The draw is deterministic given the seed and exact
/// candidate snapshot; authenticity/freshness of that snapshot is external.
pub fn select_panel(
    kind: PanelKind,
    candidates: &[PanelCandidate],
    draw_seed: [u8; 32],
    wallet_checks_active: bool,
    excluded_voters: &BTreeSet<[u8; 32]>,
    chain_genesis_hash: [u8; 32],
    pool_id: [u8; 32],
    case_id: [u8; 32],
    order_id: [u8; 32],
    round: u8,
) -> Result<SelectedPanel, DisputeError> {
    if draw_seed == [0; 32]
        || chain_genesis_hash == [0; 32]
        || pool_id == [0; 32]
        || case_id == [0; 32]
        || order_id == [0; 32]
        || round == 0
    {
        return Err(DisputeError::InvalidPanel);
    }

    let mut effective_kind = if wallet_checks_active {
        kind
    } else {
        match kind {
            PanelKind::SmallClaim | PanelKind::ProviderOnlySmallClaim => {
                PanelKind::ProviderOnlySmallClaim
            }
            PanelKind::Standard | PanelKind::ProviderOnlyStandard => {
                PanelKind::ProviderOnlyStandard
            }
            PanelKind::Appeal | PanelKind::ProviderOnlyAppeal => PanelKind::ProviderOnlyAppeal,
            PanelKind::FullBench => PanelKind::FullBench,
        }
    };

    let mut eligible = Vec::new();
    for candidate in candidates {
        let seat = candidate.seat;
        if !candidate.active
            || candidate.suspended
            || !candidate.seasoned
            || candidate.related_open_dispute
            || seat.is_trade_party
            || seat.shares_trade_party_control
            || excluded_voters.contains(&seat.voter_id)
        {
            continue;
        }
        match seat.class {
            VoterClass::Provider => {
                if seat.collateral_sats == 0 || seat.ownership_group_id == [0; 32] {
                    continue;
                }
            }
            VoterClass::Wallet => {
                if !wallet_checks_active || !candidate.wallet_admitted || seat.collateral_sats != 0
                {
                    continue;
                }
            }
        }
        eligible.push((draw_rank(draw_seed, seat.voter_id), seat));
    }

    // Competitors are excluded when the non-competitor roster can fill the
    // required seats. If it cannot, they are reintroduced in deterministic
    // rank order as allowed by the rulebook's “where enough members remain”
    // qualification. The full bench includes all eligible candidates.
    let (providers_needed, mut wallets_needed) = expected_panel_seats(effective_kind);
    if wallet_checks_active {
        let available_wallets = eligible
            .iter()
            .filter(|(_, seat)| seat.class == VoterClass::Wallet)
            .count();
        match effective_kind {
            PanelKind::Standard if available_wallets == 0 => {
                effective_kind = PanelKind::ProviderOnlyStandard;
                wallets_needed = 0;
            }
            PanelKind::Standard => wallets_needed = wallets_needed.min(available_wallets),
            PanelKind::Appeal if available_wallets == 0 => {
                effective_kind = PanelKind::ProviderOnlyAppeal;
                wallets_needed = 0;
            }
            PanelKind::Appeal => wallets_needed = wallets_needed.min(available_wallets),
            _ => {}
        }
    }
    eligible.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.voter_id.cmp(&b.1.voter_id)));
    if effective_kind == PanelKind::FullBench {
        let provider_only_minimum = if wallet_checks_active {
            expected_panel_seats(PanelKind::SmallClaim)
        } else {
            expected_panel_seats(PanelKind::ProviderOnlySmallClaim)
        };
        let non_competitor_counts =
            eligible
                .iter()
                .fold((0usize, 0usize), |mut counts, (_, seat)| {
                    let competitor = candidates.iter().any(|candidate| {
                        candidate.seat.voter_id == seat.voter_id && candidate.corridor_competitor
                    });
                    if !competitor {
                        match seat.class {
                            VoterClass::Provider => counts.0 += 1,
                            VoterClass::Wallet => counts.1 += 1,
                        }
                    }
                    counts
                });
        let exclude_competitors = non_competitor_counts.0 >= provider_only_minimum.0
            && non_competitor_counts.1 >= provider_only_minimum.1;
        let mut seats: Vec<_> = eligible.into_iter().map(|(_, seat)| seat).collect();
        if exclude_competitors {
            seats.retain(|seat| {
                !candidates.iter().any(|candidate| {
                    candidate.seat.voter_id == seat.voter_id && candidate.corridor_competitor
                })
            });
        }
        seats.sort_by_key(|seat| seat.voter_id);
        if seats.len() < 3 || !seats.iter().any(|s| s.class == VoterClass::Provider) {
            return Err(DisputeError::InsufficientEligiblePanel);
        }
        assign_panel_weights(&seats)?;
        let commitment = panel_snapshot_commitment(
            chain_genesis_hash,
            pool_id,
            case_id,
            order_id,
            round,
            effective_kind,
            draw_seed,
            &seats,
        )?;
        return Ok(SelectedPanel {
            kind: effective_kind,
            draw_seed,
            commitment,
            seats,
        });
    }

    let enough_without_competitors = |take_competitors: bool| {
        let mut counts = (0usize, 0usize);
        for (_, seat) in &eligible {
            let is_competitor = candidates.iter().any(|candidate| {
                candidate.seat.voter_id == seat.voter_id && candidate.corridor_competitor
            });
            if is_competitor && !take_competitors {
                continue;
            }
            match seat.class {
                VoterClass::Provider => counts.0 += 1,
                VoterClass::Wallet => counts.1 += 1,
            }
        }
        counts.0 >= providers_needed && counts.1 >= wallets_needed
    };
    let include_competitors = !enough_without_competitors(false);
    let mut selected = Vec::new();
    let mut providers = 0usize;
    let mut wallets = 0usize;
    for (_, seat) in eligible {
        let is_competitor = candidates.iter().any(|candidate| {
            candidate.seat.voter_id == seat.voter_id && candidate.corridor_competitor
        });
        if is_competitor && !include_competitors {
            continue;
        }
        match seat.class {
            VoterClass::Provider if providers < providers_needed => {
                selected.push(seat);
                providers += 1;
            }
            VoterClass::Wallet if wallets < wallets_needed => {
                selected.push(seat);
                wallets += 1;
            }
            _ => {}
        }
    }
    if providers != providers_needed || wallets != wallets_needed {
        return Err(DisputeError::InsufficientEligiblePanel);
    }
    selected.sort_by_key(|seat| seat.voter_id);
    validate_panel_size(effective_kind, &selected)?;
    let commitment = panel_snapshot_commitment(
        chain_genesis_hash,
        pool_id,
        case_id,
        order_id,
        round,
        effective_kind,
        draw_seed,
        &selected,
    )?;
    Ok(SelectedPanel {
        kind: effective_kind,
        draw_seed,
        commitment,
        seats: selected,
    })
}

fn draw_rank(seed: [u8; 32], voter_id: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PANEL_DRAW_RANK_DOMAIN);
    hash.update(seed);
    hash.update(voter_id);
    hash.finalize().into()
}

/// Hash the canonical frozen panel snapshot. This is the `panel_commitment`
/// bound into every signed ballot. The snapshot does not certify that the
/// registry data was honest; it makes later changes detectable.
pub fn panel_snapshot_commitment(
    chain_genesis_hash: [u8; 32],
    pool_id: [u8; 32],
    case_id: [u8; 32],
    order_id: [u8; 32],
    round: u8,
    kind: PanelKind,
    draw_seed: [u8; 32],
    seats: &[PanelSeat],
) -> Result<[u8; 32], DisputeError> {
    if chain_genesis_hash == [0; 32]
        || pool_id == [0; 32]
        || case_id == [0; 32]
        || order_id == [0; 32]
        || round == 0
        || draw_seed == [0; 32]
        || seats.is_empty()
        || seats.len() > usize::from(u16::MAX)
    {
        return Err(DisputeError::InvalidPanel);
    }
    if kind == PanelKind::FullBench {
        if !seats.iter().any(|seat| seat.class == VoterClass::Provider) {
            return Err(DisputeError::InvalidPanel);
        }
        assign_panel_weights(seats)?;
    } else {
        validate_panel_size(kind, seats)?;
    }
    let mut ordered = seats.to_vec();
    ordered.sort_by_key(|seat| seat.voter_id);
    let mut hash = Sha256::new();
    hash.update(PANEL_SNAPSHOT_DOMAIN);
    hash.update(chain_genesis_hash);
    hash.update(pool_id);
    hash.update(case_id);
    hash.update(order_id);
    hash.update([round, panel_kind_code(kind)]);
    hash.update(draw_seed);
    hash.update((ordered.len() as u16).to_be_bytes());
    for seat in ordered {
        hash.update(seat.voter_id);
        hash.update([match seat.class {
            VoterClass::Provider => 1,
            VoterClass::Wallet => 2,
        }]);
        hash.update(seat.collateral_sats.to_be_bytes());
        hash.update(seat.ownership_group_id);
    }
    Ok(hash.finalize().into())
}

const fn panel_kind_code(kind: PanelKind) -> u8 {
    match kind {
        PanelKind::SmallClaim => 1,
        PanelKind::Standard => 2,
        PanelKind::Appeal => 3,
        PanelKind::ProviderOnlySmallClaim => 4,
        PanelKind::ProviderOnlyStandard => 5,
        PanelKind::ProviderOnlyAppeal => 6,
        PanelKind::FullBench => 7,
    }
}

pub fn validate_panel_size(kind: PanelKind, seats: &[PanelSeat]) -> Result<(), DisputeError> {
    if kind == PanelKind::FullBench {
        if seats.len() < 3
            || !seats.iter().any(|seat| {
                seat.class == VoterClass::Provider
                    && !seat.is_trade_party
                    && !seat.shares_trade_party_control
            })
        {
            return Err(DisputeError::InvalidPanel);
        }
        assign_panel_weights(seats)?;
        return Ok(());
    }
    let (providers, wallets) = expected_panel_seats(kind);
    let provider_count = seats
        .iter()
        .filter(|s| {
            s.class == VoterClass::Provider && !s.is_trade_party && !s.shares_trade_party_control
        })
        .count();
    let wallet_count = seats
        .iter()
        .filter(|s| {
            s.class == VoterClass::Wallet && !s.is_trade_party && !s.shares_trade_party_control
        })
        .count();
    let wallet_count_valid = match kind {
        PanelKind::Standard | PanelKind::Appeal if wallets > 0 => {
            (1..=wallets).contains(&wallet_count)
        }
        _ => wallet_count == wallets,
    };
    if provider_count != providers || !wallet_count_valid {
        return Err(DisputeError::InvalidPanel);
    }
    assign_panel_weights(seats).map(|_| ())
}

pub fn eligible_panel_weight(seats: &[PanelSeat]) -> Result<u64, DisputeError> {
    Ok(assign_panel_weights(seats)?
        .into_iter()
        .map(|(_, weight)| u64::from(weight))
        .sum())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VoteTally {
    default_weight: u64,
    dismiss_weight: u64,
    cure_weight: u64,
    frivolous_weight: u64,
    revealed_weight: u64,
    seated_seats: u16,
    revealed_seats: u16,
    default_yes_seats: u16,
    threshold_bps: u16,
    wallet_seat_count: u16,
    wallet_revealed_count: u16,
    wallet_default_yes_count: u16,
    wallet_dismiss_count: u16,
    wallet_cure_count: u16,
    wallet_frivolous_count: u16,
}

/// Verify commit/reveal signatures, context, uniqueness, panel membership, and
/// recomputed voter weights before producing a tally. The caller still must
/// validate that `panel_commitment` names the authoritative frozen roster and
/// that the ballot phase is closed before evaluating quorum.
#[allow(clippy::too_many_arguments)]
pub fn tally_verified_reveals(
    chain_genesis_hash: [u8; 32],
    pool_id: [u8; 32],
    case_id: [u8; 32],
    order_id: [u8; 32],
    panel_commitment: [u8; 32],
    round: u8,
    panel_kind: PanelKind,
    seats: &[PanelSeat],
    commits: &[DisputeVoteCommitV1],
    reveals: &[DisputeVoteRevealV1],
    threshold_bps: u16,
) -> Result<VoteTally, DisputeError> {
    validate_panel_size(panel_kind, seats)?;
    let weights = assign_panel_weights(seats)?;
    if threshold_bps != DEFAULT_VOTE_THRESHOLD_BPS
        && threshold_bps != PROVIDER_ONLY_FALLBACK_THRESHOLD_BPS
    {
        return Err(DisputeError::InvalidTally);
    }
    let expected: BTreeMap<[u8; 32], u32> = weights
        .into_iter()
        .map(|(seat, weight)| (seat.voter_id, weight))
        .collect();
    let mut commits_by_voter = BTreeMap::new();
    for commit in commits {
        commit.verify().map_err(|_| DisputeError::InvalidTally)?;
        if commit.chain_genesis_hash != chain_genesis_hash
            || commit.pool_id != pool_id
            || commit.case_id != case_id
            || commit.order_id != order_id
            || commit.panel_commitment != panel_commitment
            || commit.round != round
            || !expected.contains_key(&commit.voter_key)
            || commits_by_voter.insert(commit.voter_key, commit).is_some()
        {
            return Err(DisputeError::InvalidTally);
        }
    }
    let mut seen = BTreeSet::new();
    let mut votes = Vec::with_capacity(reveals.len());
    for reveal in reveals {
        let commit = commits_by_voter
            .get(&reveal.voter_key)
            .ok_or(DisputeError::InvalidTally)?;
        reveal
            .verify_against(commit)
            .map_err(|_| DisputeError::InvalidTally)?;
        let expected_weight = expected
            .get(&reveal.voter_key)
            .ok_or(DisputeError::InvalidTally)?;
        if reveal.chain_genesis_hash != chain_genesis_hash
            || reveal.pool_id != pool_id
            || reveal.case_id != case_id
            || reveal.order_id != order_id
            || reveal.panel_commitment != panel_commitment
            || reveal.round != round
            || reveal.weight_micros != *expected_weight
            || !seen.insert(reveal.voter_key)
        {
            return Err(DisputeError::InvalidTally);
        }
        votes.push(RevealedVote {
            outcome: match reveal.outcome {
                WireVoteOutcome::Default => VoteOutcome::Default,
                WireVoteOutcome::Dismiss => VoteOutcome::Dismiss,
                WireVoteOutcome::Cure => VoteOutcome::Cure,
                WireVoteOutcome::Frivolous => VoteOutcome::Frivolous,
            },
            weight_micros: reveal.weight_micros,
        });
    }
    let mut tally = VoteTally::from_reveals(&votes, threshold_bps)?;
    tally.seated_seats = u16::try_from(
        seats
            .iter()
            .filter(|seat| !seat.is_trade_party && !seat.shares_trade_party_control)
            .count(),
    )
    .map_err(|_| DisputeError::InvalidPanel)?;
    tally.revealed_seats = u16::try_from(reveals.len()).map_err(|_| DisputeError::InvalidTally)?;
    tally.default_yes_seats = u16::try_from(
        reveals
            .iter()
            .filter(|reveal| reveal.outcome == WireVoteOutcome::Default)
            .count(),
    )
    .map_err(|_| DisputeError::InvalidTally)?;
    let wallet_voter_ids: BTreeSet<_> = seats
        .iter()
        .filter(|seat| {
            seat.class == VoterClass::Wallet
                && !seat.is_trade_party
                && !seat.shares_trade_party_control
        })
        .map(|seat| seat.voter_id)
        .collect();
    tally.wallet_seat_count = wallet_voter_ids.len() as u16;
    for reveal in reveals
        .iter()
        .filter(|reveal| wallet_voter_ids.contains(&reveal.voter_key))
    {
        tally.wallet_revealed_count += 1;
        match reveal.outcome {
            WireVoteOutcome::Default => tally.wallet_default_yes_count += 1,
            WireVoteOutcome::Dismiss => tally.wallet_dismiss_count += 1,
            WireVoteOutcome::Cure => tally.wallet_cure_count += 1,
            WireVoteOutcome::Frivolous => tally.wallet_frivolous_count += 1,
        }
    }
    Ok(tally)
}

impl VoteTally {
    fn from_reveals(votes: &[RevealedVote], threshold_bps: u16) -> Result<Self, DisputeError> {
        if votes.is_empty() || threshold_bps == 0 || threshold_bps > 10_000 {
            return Err(DisputeError::InvalidTally);
        }
        let mut tally = Self {
            default_weight: 0,
            dismiss_weight: 0,
            cure_weight: 0,
            frivolous_weight: 0,
            revealed_weight: 0,
            seated_seats: 0,
            revealed_seats: 0,
            default_yes_seats: 0,
            threshold_bps,
            wallet_seat_count: 0,
            wallet_revealed_count: 0,
            wallet_default_yes_count: 0,
            wallet_dismiss_count: 0,
            wallet_cure_count: 0,
            wallet_frivolous_count: 0,
        };
        for vote in votes {
            if vote.weight_micros == 0 || vote.weight_micros > 1_000_000 {
                return Err(DisputeError::InvalidVoteWeight);
            }
            tally.revealed_weight = tally
                .revealed_weight
                .checked_add(u64::from(vote.weight_micros))
                .ok_or(DisputeError::InvalidTally)?;
            let bucket = match vote.outcome {
                VoteOutcome::Default => &mut tally.default_weight,
                VoteOutcome::Dismiss => &mut tally.dismiss_weight,
                VoteOutcome::Cure => &mut tally.cure_weight,
                VoteOutcome::Frivolous => &mut tally.frivolous_weight,
            };
            *bucket = bucket
                .checked_add(u64::from(vote.weight_micros))
                .ok_or(DisputeError::InvalidTally)?;
        }
        Ok(tally)
    }

    /// Apply the Block 6 working quorum and case safeguards. First-instance
    /// defaults require a weighted supermajority and yes votes from more than
    /// half of the original seats. Provider-only defaults use 75% weight and
    /// open a review window before payout.
    pub fn qualifying_case_outcome(
        self,
        eligible_weight: u64,
        quorum_bps: u16,
        round: JuryRound,
    ) -> Result<Option<CaseDecisionCheck>, DisputeError> {
        if !self.has_quorum(eligible_weight, quorum_bps)? {
            return Ok(None);
        }
        let Some(outcome) = self.qualifying_case_result(round)? else {
            return Ok(None);
        };
        if round == JuryRound::Appeal
            && outcome == VoteOutcome::Default
            && self.wallet_revealed_count >= 2
            && self.wallet_default_yes_count == 0
        {
            // The sole appeal cannot confirm a default without the required
            // wallet concurrence; the claim stays unresolved and encumbered.
            return Ok(None);
        }
        let wallet_dissent_review = outcome == VoteOutcome::Default
            && self.wallet_revealed_count > 0
            && self.wallet_default_yes_count == 0;
        let provider_only_review =
            outcome == VoteOutcome::Default && self.wallet_revealed_count == 0;
        Ok(Some(CaseDecisionCheck {
            outcome,
            mandatory_dissent_appeal: round == JuryRound::FirstInstance && wallet_dissent_review,
            provider_only_review_hours: if round == JuryRound::FirstInstance && provider_only_review
            {
                Some(24)
            } else {
                None
            },
        }))
    }

    fn qualifying_case_result(self, round: JuryRound) -> Result<Option<VoteOutcome>, DisputeError> {
        if self.revealed_weight == 0 || self.revealed_seats == 0 || self.seated_seats == 0 {
            return Err(DisputeError::InvalidTally);
        }
        let weight_passes =
            |yes: u64, bps: u16| weight_meets_threshold(yes, self.revealed_weight, bps);
        let outcomes = [
            (VoteOutcome::Default, self.default_weight),
            (VoteOutcome::Dismiss, self.dismiss_weight),
            (VoteOutcome::Cure, self.cure_weight),
            (VoteOutcome::Frivolous, self.frivolous_weight),
        ];
        let mut winner = None;
        for (outcome, yes_weight) in outcomes {
            let passes = if round == JuryRound::Appeal {
                weight_passes(yes_weight, self.threshold_bps)
                    && (outcome != VoteOutcome::Default
                        || u32::from(self.default_yes_seats) * 2 > u32::from(self.seated_seats))
            } else if outcome == VoteOutcome::Default {
                let required = if self.wallet_revealed_count == 0 {
                    7_500
                } else {
                    6_700
                };
                weight_passes(yes_weight, required)
                    && u32::from(self.default_yes_seats) * 2 > u32::from(self.seated_seats)
            } else {
                weight_is_strict_majority(yes_weight, self.revealed_weight)
            };
            if passes {
                if winner.is_some() {
                    return Ok(None);
                }
                winner = Some(outcome);
            }
        }
        Ok(winner)
    }

    /// Check the configured quorum before applying the decision threshold.
    /// `eligible_weight` is the total weight in the frozen panel.
    pub fn has_quorum(self, eligible_weight: u64, quorum_bps: u16) -> Result<bool, DisputeError> {
        if eligible_weight == 0
            || quorum_bps != DEFAULT_PANEL_QUORUM_BPS
            || self.revealed_weight > eligible_weight
            || self.seated_seats == 0
            || self.revealed_seats > self.seated_seats
        {
            return Err(DisputeError::InvalidTally);
        }
        panel_reveals_meet_quorum(self.seated_seats, self.revealed_seats)
    }

    pub const fn default_weight(self) -> u64 {
        self.default_weight
    }
    pub const fn dismiss_weight(self) -> u64 {
        self.dismiss_weight
    }
    pub const fn cure_weight(self) -> u64 {
        self.cure_weight
    }
    pub const fn frivolous_weight(self) -> u64 {
        self.frivolous_weight
    }
    pub const fn revealed_weight(self) -> u64 {
        self.revealed_weight
    }
    pub const fn threshold_bps(self) -> u16 {
        self.threshold_bps
    }
    pub const fn wallet_seat_count(self) -> u16 {
        self.wallet_seat_count
    }
    pub const fn wallet_revealed_count(self) -> u16 {
        self.wallet_revealed_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaseDecisionCheck {
    pub outcome: VoteOutcome,
    pub mandatory_dissent_appeal: bool,
    pub provider_only_review_hours: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JuryRound {
    FirstInstance,
    Appeal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseState {
    Filed,
    Evidence,
    Cure,
    Voting,
    Arbitration,
    ProvisionalDefault,
    ProvisionalDismissal,
    ProvisionalCure,
    ProvisionalFrivolous,
    AppealDefault,
    AppealDismissal,
    AppealCure,
    AppealFrivolous,
    FinalDefault,
    FinalDismissed,
    FinalCured,
    FinalFrivolous,
    AppealFinalDefault,
    AppealFinalDismissed,
    AppealFinalCured,
    AppealFinalFrivolous,
    PayoutPlan,
    QuietPeriod,
    Signed,
    Broadcast,
    Confirmed,
    Stuck,
    CannotProceed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseEvent {
    EvidenceOpened,
    CureOpened,
    VoteOpened,
    ProvisionalDefault,
    ProvisionalDismissal,
    ProvisionalCure,
    ProvisionalFrivolous,
    AppealFiled,
    FinalizeDefault,
    FinalizeDismissal,
    FinalizeCure,
    FinalizeFrivolous,
    AppealFinalizeDefault,
    AppealFinalizeDismissal,
    AppealFinalizeCure,
    AppealFinalizeFrivolous,
    PayoutPlanPublished,
    QuietPeriodElapsed,
    CommitteeSpendSigned,
    TransactionBroadcast,
    TransactionConfirmed,
    PayoutStuck,
    MarkCannotProceed,
    ReopenAfterGovernance,
    OpenArbitration,
}

/// Case state transition policy. Callers must first verify event authority,
/// evidence and deadlines; this transition function never releases exposure.
pub fn transition_case(state: CaseState, event: CaseEvent) -> Result<CaseState, DisputeError> {
    use CaseEvent as E;
    use CaseState as S;
    match (state, event) {
        (S::Filed, E::EvidenceOpened) => Ok(S::Evidence),
        (S::Evidence, E::CureOpened) => Ok(S::Cure),
        (S::Evidence | S::Cure, E::VoteOpened) => Ok(S::Voting),
        (
            S::Voting | S::AppealDefault | S::AppealDismissal | S::AppealCure | S::AppealFrivolous,
            E::OpenArbitration,
        ) => Ok(S::Arbitration),
        (S::Voting | S::Arbitration, E::ProvisionalDefault) => Ok(S::ProvisionalDefault),
        (S::Voting | S::Arbitration, E::ProvisionalDismissal) => Ok(S::ProvisionalDismissal),
        (S::Voting | S::Arbitration, E::ProvisionalCure) => Ok(S::ProvisionalCure),
        (S::Voting | S::Arbitration, E::ProvisionalFrivolous) => Ok(S::ProvisionalFrivolous),
        (S::ProvisionalDefault, E::AppealFiled) => Ok(S::AppealDefault),
        (S::ProvisionalDismissal, E::AppealFiled) => Ok(S::AppealDismissal),
        (S::ProvisionalCure, E::AppealFiled) => Ok(S::AppealCure),
        (S::ProvisionalFrivolous, E::AppealFiled) => Ok(S::AppealFrivolous),
        (S::ProvisionalDismissal, E::FinalizeDismissal) => Ok(S::FinalDismissed),
        (S::ProvisionalCure, E::FinalizeCure) => Ok(S::FinalCured),
        (S::ProvisionalFrivolous, E::FinalizeFrivolous) => Ok(S::FinalFrivolous),
        (S::ProvisionalDefault, E::FinalizeDefault) => Ok(S::FinalDefault),
        // An appeal gets one terminal result. It cannot reopen into another
        // appeal cycle; an unresolved/no-quorum appeal stays encumbered.
        (S::AppealDefault | S::AppealDismissal | S::AppealCure, E::AppealFinalizeDefault) => {
            Ok(S::AppealFinalDefault)
        }
        (S::AppealDefault | S::AppealDismissal | S::AppealCure, E::AppealFinalizeDismissal) => {
            Ok(S::AppealFinalDismissed)
        }
        (S::AppealDefault | S::AppealDismissal | S::AppealCure, E::AppealFinalizeCure) => {
            Ok(S::AppealFinalCured)
        }
        (
            S::AppealDefault | S::AppealDismissal | S::AppealCure | S::AppealFrivolous,
            E::AppealFinalizeFrivolous,
        ) => Ok(S::AppealFinalFrivolous),
        (S::FinalDefault | S::AppealFinalDefault, E::PayoutPlanPublished) => Ok(S::PayoutPlan),
        (S::PayoutPlan, E::QuietPeriodElapsed) => Ok(S::QuietPeriod),
        (S::QuietPeriod, E::CommitteeSpendSigned) => Ok(S::Signed),
        (S::Signed, E::TransactionBroadcast) => Ok(S::Broadcast),
        (S::Broadcast, E::TransactionConfirmed) => Ok(S::Confirmed),
        (
            S::Voting
            | S::Arbitration
            | S::AppealDefault
            | S::AppealDismissal
            | S::AppealCure
            | S::AppealFrivolous,
            E::MarkCannotProceed,
        ) => Ok(S::CannotProceed),
        (S::CannotProceed, E::ReopenAfterGovernance) => Ok(S::Arbitration),
        (S::PayoutPlan | S::QuietPeriod | S::Signed | S::Broadcast, E::PayoutStuck) => Ok(S::Stuck),
        (S::Stuck, E::TransactionBroadcast) => Ok(S::Broadcast),
        _ => Err(DisputeError::InvalidTransition),
    }
}

/// Appeal disposition based on the v3e quorum and overturn threshold. The
/// appeal panel must be independently selected and exclude the original panel;
/// this helper only evaluates the signed, verified tally supplied by caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppealDisposition {
    NoQuorum,
    NoQualifyingOutcome,
    UpholdOriginal,
    Overturn(VoteOutcome),
}

pub fn evaluate_appeal(
    tally: VoteTally,
    eligible_weight: u64,
    original: VoteOutcome,
) -> Result<AppealDisposition, DisputeError> {
    if !tally.has_quorum(eligible_weight, APPEAL_QUORUM_BPS)? {
        return Ok(AppealDisposition::NoQuorum);
    }
    let Some(decision) =
        tally.qualifying_case_outcome(eligible_weight, APPEAL_QUORUM_BPS, JuryRound::Appeal)?
    else {
        return Ok(AppealDisposition::NoQualifyingOutcome);
    };
    let outcome = decision.outcome;
    if tally.threshold_bps != APPEAL_OVERTURN_THRESHOLD_BPS {
        return Err(DisputeError::InvalidTally);
    }
    if outcome == original {
        Ok(AppealDisposition::UpholdOriginal)
    } else {
        Ok(AppealDisposition::Overturn(outcome))
    }
}

/// An exposure remains encumbered until dismissal/cure is final, or a default
/// payout is confirmed. Signing or broadcasting alone is not closure.
pub const fn retains_order_exposure(state: CaseState) -> bool {
    !matches!(
        state,
        // A final frivolous finding releases only this case's disputed order
        // exposure, using the same reservation close event as dismissal. It
        // does not change any other order or provider-level obligation.
        CaseState::FinalDismissed
            | CaseState::FinalCured
            | CaseState::FinalFrivolous
            | CaseState::AppealFinalDismissed
            | CaseState::AppealFinalCured
            | CaseState::AppealFinalFrivolous
            | CaseState::Confirmed
    )
}

/// A case stalled beyond the bounded arbitration path remains relevant to
/// EXF-02 only. This flag does not create a payout or itself freeze Bitcoin.
pub const fn stalled_case_triggers_exit_freeze(state: CaseState) -> bool {
    matches!(state, CaseState::CannotProceed)
}

/// Translate a final Block 5 state into the existing Block 1–4 order-ledger
/// event. A default decision moves the order to `Resolved` but keeps its full
/// exposure until Bitcoin confirms the payout. A dismissal or cure closes the
/// disputed reservation only after the decision is final. The case itself
/// must pass through `Confirmed` after an on-chain payout before closure.
pub const fn order_event_for_case_state(state: CaseState) -> Option<OrderEvent> {
    match state {
        CaseState::FinalDefault | CaseState::AppealFinalDefault => {
            Some(OrderEvent::DecisionRecorded)
        }
        CaseState::FinalDismissed
        | CaseState::AppealFinalDismissed
        | CaseState::FinalFrivolous
        | CaseState::AppealFinalFrivolous => Some(OrderEvent::FinalDisputeDismissed),
        CaseState::FinalCured | CaseState::AppealFinalCured => Some(OrderEvent::FinalDisputeCured),
        CaseState::Confirmed => Some(OrderEvent::CollateralPayoutConfirmed),
        _ => None,
    }
}
