//! Staged committees: how many key holders guard a pool's collateral, how much
//! a pool may hold at each stage, who may hold a key, and who judges a dispute.
//!
//! The ladder is fixed here on purpose. Nobody raises a limit by hand: a pool
//! climbs only when its collateral moves to an output with the larger key
//! set. Agreed 2026-12-15; working draft, not ratified.
//!
//! Everything in this module is a pure rule. It does not draw anyone, hold a
//! key, or move collateral.

/// A pool's collateral is held as this many notes of equal value, so that
/// each order's refund, signed in advance by the provider, spends only its
/// own notes and paying one leaves every other signed refund working.
pub const NOTES_PER_POOL: usize = 20;

/// The fee rates, in sat/vB, at which the provider signs every order's refund
/// in advance: low, medium and the ceiling. When a refund is due the key
/// holders complete the cheapest one that will confirm.
pub const REFUND_FEE_LEVELS_SAT_PER_VB: [u64; 3] = [2, 15, 100];

/// The value of each note of a pool holding `collateral_sats`, if it splits
/// into [`NOTES_PER_POOL`] equal notes.
#[must_use]
pub const fn note_sats(collateral_sats: u64) -> Option<u64> {
    if collateral_sats == 0 || collateral_sats % NOTES_PER_POOL as u64 != 0 {
        None
    } else {
        Some(collateral_sats / NOTES_PER_POOL as u64)
    }
}

/// The three stages of a pool's committee.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CommitteeStage {
    /// Start-up: three outside key holders, two must sign.
    One,
    /// Five outside key holders, four must sign.
    Two,
    /// Full committee: nine outside key holders, six must sign.
    Three,
}

/// The fixed rules of one stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageRules {
    /// Outside key holders on the pool's collateral.
    pub key_holders: usize,
    /// How many of them must sign.
    pub threshold: usize,
    /// Providers the network needs before a pool can be at this stage. A
    /// provider holds no key to its own pool, so this is `key_holders + 1`.
    pub min_providers: usize,
    /// Least collateral a pool at this stage must lock, fee reserve included.
    pub min_collateral_sats: u64,
    /// Most it may lock. `None` means no maximum.
    pub max_collateral_sats: Option<u64>,
    /// Most key-holder seats that wallets and companies may take. Chosen so
    /// that those seats can neither sign alone nor block alone.
    pub max_wallet_seats: usize,
    /// Whether disputes go to outside judges first. At stage one the key
    /// holders judge, because with four providers nobody else exists.
    pub outside_judges_first: bool,
}

impl StageRules {
    /// The least collateral a pool may hold and still take new orders. A
    /// pool opens at the stage's full size; refunds it has paid may then
    /// leave it short, and it keeps running with a smaller order limit. Below
    /// half the stage's size it takes no new orders until it is topped up.
    #[must_use]
    pub const fn running_floor_sats(&self) -> u64 {
        self.min_collateral_sats / 2
    }
}

impl CommitteeStage {
    pub const ALL: [Self; 3] = [Self::One, Self::Two, Self::Three];

    #[must_use]
    pub const fn rules(self) -> StageRules {
        match self {
            Self::One => StageRules {
                key_holders: 3,
                threshold: 2,
                min_providers: 4,
                min_collateral_sats: 1_000_000,
                max_collateral_sats: Some(1_000_000),
                max_wallet_seats: 1,
                outside_judges_first: false,
            },
            Self::Two => StageRules {
                key_holders: 5,
                threshold: 4,
                min_providers: 6,
                min_collateral_sats: 2_000_000,
                max_collateral_sats: Some(2_000_000),
                max_wallet_seats: 1,
                outside_judges_first: true,
            },
            Self::Three => StageRules {
                key_holders: 9,
                threshold: 6,
                min_providers: 10,
                min_collateral_sats: 2_000_000,
                max_collateral_sats: None,
                max_wallet_seats: 2,
                outside_judges_first: true,
            },
        }
    }

    /// The stage a committee of this many key holders belongs to. Only three,
    /// five and nine are valid sizes.
    #[must_use]
    pub const fn for_key_holders(key_holders: usize) -> Option<Self> {
        match key_holders {
            3 => Some(Self::One),
            5 => Some(Self::Two),
            9 => Some(Self::Three),
            _ => None,
        }
    }

    /// The highest stage a network with this many providers can support, or
    /// `None` below four providers, where no pool can open.
    #[must_use]
    pub const fn highest_for_providers(providers: usize) -> Option<Self> {
        if providers >= 10 {
            Some(Self::Three)
        } else if providers >= 6 {
            Some(Self::Two)
        } else if providers >= 4 {
            Some(Self::One)
        } else {
            None
        }
    }

    /// Stage number as shown to users: 1, 2 or 3.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitteeRuleError {
    /// The collateral is below the stage's minimum or above its maximum.
    CollateralOutsideStageLimits,
    /// The network has too few providers for this stage.
    TooFewProviders,
    /// The seats do not number exactly the stage's key holders.
    WrongSeatCount,
    /// One operator holds more than one seat.
    OperatorHoldsTwoSeats,
    /// The pool's own provider holds a seat.
    ProviderOnOwnCommittee,
    /// Wallets and companies hold more seats than the stage allows.
    TooManyWalletSeats,
    /// An operator identifier is all zero.
    InvalidOperator,
}

/// Check a pool's locked collateral against its stage. Stages one and two are
/// a fixed size; stage three has a minimum and no maximum.
pub const fn check_stage_collateral(
    stage: CommitteeStage,
    collateral_sats: u64,
) -> Result<(), CommitteeRuleError> {
    let rules = stage.rules();
    if collateral_sats < rules.min_collateral_sats {
        return Err(CommitteeRuleError::CollateralOutsideStageLimits);
    }
    if let Some(maximum) = rules.max_collateral_sats {
        if collateral_sats > maximum {
            return Err(CommitteeRuleError::CollateralOutsideStageLimits);
        }
    }
    Ok(())
}

/// Check that the network is large enough for a pool to be at this stage.
pub const fn check_network_size(
    stage: CommitteeStage,
    providers_in_network: usize,
) -> Result<(), CommitteeRuleError> {
    if providers_in_network < stage.rules().min_providers {
        return Err(CommitteeRuleError::TooFewProviders);
    }
    Ok(())
}

/// What kind of operator holds a key-holder seat.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatClass {
    Provider,
    /// A registered payer: a wallet, an NGO, a betting company and so on.
    Wallet,
}

/// One key-holder seat on a pool's committee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitteeSeat {
    /// The operator's stable identity, not its committee signing key.
    pub operator_id: [u8; 32],
    pub class: SeatClass,
}

/// Check who sits on a pool's committee: exactly the stage's number of seats,
/// one per operator, none for the pool's own provider, and no more wallet
/// seats than the stage allows. A committee of providers only is valid.
pub fn check_committee_composition(
    stage: CommitteeStage,
    pool_provider_operator_id: &[u8; 32],
    seats: &[CommitteeSeat],
) -> Result<(), CommitteeRuleError> {
    let rules = stage.rules();
    if *pool_provider_operator_id == [0; 32] {
        return Err(CommitteeRuleError::InvalidOperator);
    }
    if seats.len() != rules.key_holders {
        return Err(CommitteeRuleError::WrongSeatCount);
    }
    let mut operators: Vec<[u8; 32]> = Vec::with_capacity(seats.len());
    let mut wallet_seats = 0_usize;
    for seat in seats {
        if seat.operator_id == [0; 32] {
            return Err(CommitteeRuleError::InvalidOperator);
        }
        if seat.operator_id == *pool_provider_operator_id {
            return Err(CommitteeRuleError::ProviderOnOwnCommittee);
        }
        if operators.contains(&seat.operator_id) {
            return Err(CommitteeRuleError::OperatorHoldsTwoSeats);
        }
        operators.push(seat.operator_id);
        if seat.class == SeatClass::Wallet {
            wallet_seats += 1;
        }
    }
    if wallet_seats > rules.max_wallet_seats {
        return Err(CommitteeRuleError::TooManyWalletSeats);
    }
    Ok(())
}

/// Who is asked to judge a dispute at a given moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JudgeStep {
    /// Registered payers who hold no key to this pool and are not a party to
    /// the dispute. `attempt` is 1 for the first draw and 2 for the redraw.
    OutsideJudges { attempt: u8 },
    /// The pool's key holders. They cannot skip: they have collateral in the
    /// network and a seat to lose.
    KeyHolders,
    /// The key holders vote a second time, with the first vote and its
    /// reasons open, because a refund had a majority but fewer supporters
    /// than the signatures a refund needs.
    KeyHoldersSecondVote,
}

/// The first step for a new case. Stage one goes straight to the key holders.
/// Later stages draw outside judges when enough are eligible, and otherwise
/// fall back at once so that a case never waits on judges who do not exist.
#[must_use]
pub const fn first_judge_step(
    stage: CommitteeStage,
    eligible_outside_judges: usize,
    judges_needed: usize,
) -> JudgeStep {
    if stage.rules().outside_judges_first
        && judges_needed > 0
        && eligible_outside_judges >= judges_needed
    {
        JudgeStep::OutsideJudges { attempt: 1 }
    } else {
        JudgeStep::KeyHolders
    }
}

/// How many outside judges are drawn for one case: three at stage two, five
/// at stage three. Stage one draws none; its key holders judge.
#[must_use]
pub const fn outside_judges_per_case(stage: CommitteeStage) -> usize {
    match stage {
        CommitteeStage::One => 0,
        CommitteeStage::Two => 3,
        CommitteeStage::Three => 5,
    }
}

/// Domain of the hash that orders the candidates of an outside-judge draw.
pub const JUDGE_DRAW_DOMAIN: &[u8] = b"ABSL/JUDGE-DRAW/1\0";

/// Draw the outside judges of one round from the published list of who could
/// be drawn. The candidates are ordered by a hash of the draw value, the pool,
/// the order, the round and their own key, and the first `count` are taken.
/// Nobody can steer the result without choosing the draw value, and anyone who
/// holds the list can repeat it. The input order of `candidates` does not
/// matter; a key listed twice counts once. The judges are returned in key
/// order.
#[must_use]
pub fn draw_outside_judges(
    entropy: &[u8; 32],
    pool_id: &[u8; 32],
    order_id: &[u8; 32],
    round: u8,
    candidates: &[[u8; 32]],
    count: usize,
) -> Vec<[u8; 32]> {
    use sha2::Digest;
    let mut ranked: Vec<([u8; 32], [u8; 32])> = candidates
        .iter()
        .map(|key| {
            let mut hash = sha2::Sha256::new();
            hash.update(JUDGE_DRAW_DOMAIN);
            hash.update(entropy);
            hash.update(pool_id);
            hash.update(order_id);
            hash.update([round]);
            hash.update(key);
            let rank: [u8; 32] = hash.finalize().into();
            (rank, *key)
        })
        .collect();
    ranked.sort_unstable();
    ranked.dedup();
    let mut judges: Vec<[u8; 32]> = ranked.into_iter().take(count).map(|(_, key)| key).collect();
    judges.sort_unstable();
    judges
}

/// Votes for the same outcome that decide a case: a strict majority of the
/// judges asked. Two of three, three of five, five of nine.
#[must_use]
pub const fn votes_to_decide(panel_size: usize) -> usize {
    panel_size / 2 + 1
}

/// The next step when the judges asked did not answer in time. Outside judges
/// are redrawn once; after that the pool's key holders judge. `None` means the
/// key holders themselves did not answer, which is a stalled case for the
/// case service to escalate, not something to retry here.
#[must_use]
pub const fn next_judge_step_after_no_answer(step: JudgeStep) -> Option<JudgeStep> {
    match step {
        JudgeStep::OutsideJudges { attempt: 1 } => Some(JudgeStep::OutsideJudges { attempt: 2 }),
        JudgeStep::OutsideJudges { .. } => Some(JudgeStep::KeyHolders),
        JudgeStep::KeyHolders | JudgeStep::KeyHoldersSecondVote => None,
    }
}

/// Working number: missed judging draws, since the payer last served on a
/// case, after which it may not send new orders until it serves on one.
pub const WORKING_MISSED_DRAWS_BEFORE_ORDER_HOLD: u32 = 3;

/// Whether a payer's new orders are on hold for skipping judging duty.
/// Orders it already has open are never affected.
#[must_use]
pub const fn judging_duty_holds_new_orders(missed_draws_since_last_served: u32) -> bool {
    missed_draws_since_last_served >= WORKING_MISSED_DRAWS_BEFORE_ORDER_HOLD
}

/// What a round of key holders has settled so far.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyHolderRuling {
    /// More votes are needed.
    Undecided,
    /// No refund: a majority is enough, because nothing has to be signed.
    NoRefund,
    /// Refund, supported by at least as many key holders as must sign it.
    Refund,
    /// Refund has a majority but can no longer reach the signing threshold in
    /// this round. The key holders vote once more.
    SecondVote,
    /// Refund still has only a majority after the second vote. The ruling
    /// stands and binds every key holder to sign.
    BindingRefund,
}

/// Rule a round of key holders. `threshold` is the number of signatures the
/// collateral needs; `refund` and `no_refund` are the votes cast so far.
///
/// A ruling of no refund needs a majority. A refund needs `threshold`
/// supporters, so that those who voted for it can sign it themselves. If a
/// refund has a majority but too few supporters, the first round goes to a
/// second vote, and the second round binds everyone.
#[must_use]
pub const fn key_holder_ruling(
    panel_size: usize,
    threshold: usize,
    refund: usize,
    no_refund: usize,
    second_vote: bool,
) -> KeyHolderRuling {
    if refund + no_refund > panel_size || threshold > panel_size {
        return KeyHolderRuling::Undecided;
    }
    let majority = votes_to_decide(panel_size);
    let unvoted = panel_size - refund - no_refund;
    if no_refund >= majority {
        KeyHolderRuling::NoRefund
    } else if refund >= threshold {
        KeyHolderRuling::Refund
    } else if refund >= majority && refund + unvoted < threshold {
        if second_vote {
            KeyHolderRuling::BindingRefund
        } else {
            KeyHolderRuling::SecondVote
        }
    } else {
        KeyHolderRuling::Undecided
    }
}
