//! Exact integer-satoshi capacity and cap calculations.

use crate::errors::EngineError;

/// Per-order limit as a share of `NetBase = max(C - F_res, 0)`.
pub const ORDER_CAP_DIVISOR: u64 = 4;
/// Protocol-wide Tier 1 exposure ceiling as a share of `NetBase`.
pub const AGGREGATE_CAP_DIVISOR: u64 = 2;
/// Limit on one payer's queued plus open orders in one pool, as a share of
/// `NetBase`. With the aggregate cap at half of `NetBase`, no payer can hold
/// more than half of a pool's usable capacity.
pub const PAYER_CAP_DIVISOR: u64 = 4;

/// The most one payer may have queued and open in a pool with this net base.
#[must_use]
pub const fn payer_exposure_cap_sats(net_base_sats: u64) -> u64 {
    net_base_sats / PAYER_CAP_DIVISOR
}

/// Current facts required before a wallet can treat capacity as insured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapacityConditions {
    /// Confirmed, unspent collateral across the active collateral set.
    pub collateral_sats: Option<u64>,
    /// Collateral-funded miner-fee reserve. Dispute-process costs are not here.
    pub fee_reserve_sats: Option<u64>,
    /// Provider-selected cap; the provider may lower but not raise the protocol cap.
    pub provider_aggregate_cap_sats: Option<u64>,
    pub collateral_verified: bool,
    pub ledger_verified: bool,
    pub fork_resolved: bool,
}

/// Exposure amounts are disjoint: each live order is counted in one bucket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExposureTotals {
    pub pending_sats: u64,
    pub open_sats: u64,
    pub disputed_sats: u64,
}

impl ExposureTotals {
    pub fn active_sats(self) -> Result<u64, EngineError> {
        self.pending_sats
            .checked_add(self.open_sats)
            .and_then(|value| value.checked_add(self.disputed_sats))
            .ok_or(EngineError::ExposureOverflow)
    }
}

/// Inputs for one deterministic capacity calculation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapacityInput {
    pub conditions: CapacityConditions,
    pub exposure: ExposureTotals,
}

/// Wallet-verifiable arithmetic result for the current snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapacityBreakdown {
    pub net_base_sats: u64,
    pub per_order_max_sats: u64,
    pub protocol_aggregate_cap_sats: u64,
    pub effective_aggregate_cap_sats: u64,
    pub active_exposure_sats: u64,
    /// Net collateral remaining after every pending, open, and disputed order
    /// is backed at its full principal amount.
    pub unencumbered_collateral_sats: u64,
    /// New exposure allowed by the stricter provider/protocol aggregate cap.
    pub available_sats: u64,
}

impl CapacityBreakdown {
    /// Reject an order that exceeds either independent limit.
    pub fn admit(&self, sats: u64) -> Result<(), EngineError> {
        if sats == 0 {
            return Err(EngineError::ZeroOrderAmount);
        }
        if sats > self.per_order_max_sats {
            return Err(EngineError::OrderAbovePerOrderLimit);
        }
        if sats > self.unencumbered_collateral_sats {
            return Err(EngineError::OrderAboveUnencumberedCollateral);
        }
        if sats > self.available_sats {
            return Err(EngineError::OrderAboveAvailableCapacity);
        }
        Ok(())
    }
}

/// Calculate capacity with exact integer arithmetic and fail closed whenever
/// a required input or verification result is missing.
pub fn calculate(input: CapacityInput) -> Result<CapacityBreakdown, EngineError> {
    let conditions = input.conditions;
    let collateral = conditions
        .collateral_sats
        .ok_or(EngineError::MissingCollateral)?;
    let fee_reserve = conditions
        .fee_reserve_sats
        .ok_or(EngineError::MissingFeeReserve)?;
    let provider_cap = conditions
        .provider_aggregate_cap_sats
        .ok_or(EngineError::MissingProviderCap)?;

    if !conditions.collateral_verified {
        return Err(EngineError::CollateralNotVerified);
    }
    if !conditions.ledger_verified {
        return Err(EngineError::LedgerNotVerified);
    }
    if !conditions.fork_resolved {
        return Err(EngineError::UnresolvedFork);
    }

    let net_base = collateral.saturating_sub(fee_reserve);
    let per_order_max = net_base / ORDER_CAP_DIVISOR;
    let protocol_aggregate_cap = net_base / AGGREGATE_CAP_DIVISOR;
    if provider_cap > protocol_aggregate_cap {
        return Err(EngineError::ProviderCapAboveProtocolLimit);
    }

    let active = input.exposure.active_sats()?;
    // Each accepted order consumes its exact principal from this balance.
    // The separate aggregate cap can be stricter, but can never make an
    // undercollateralized reservation acceptable.
    let unencumbered_collateral = net_base.saturating_sub(active);
    let available = provider_cap.saturating_sub(active);
    Ok(CapacityBreakdown {
        net_base_sats: net_base,
        per_order_max_sats: per_order_max,
        protocol_aggregate_cap_sats: protocol_aggregate_cap,
        effective_aggregate_cap_sats: provider_cap,
        active_exposure_sats: active,
        unencumbered_collateral_sats: unencumbered_collateral,
        available_sats: available,
    })
}
