//! Stable deterministic engine error codes.

use core::fmt;

/// Fail-closed reasons an engine operation cannot be accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineError {
    MissingCollateral,
    CollateralNotVerified,
    MissingFeeReserve,
    MissingProviderCap,
    ProviderCapAboveProtocolLimit,
    LedgerNotVerified,
    UnresolvedFork,
    ExposureOverflow,
    ZeroOrderId,
    ZeroOrderAmount,
    OrderAbovePerOrderLimit,
    OrderAboveUnencumberedCollateral,
    OrderAboveAvailableCapacity,
    StaleRevision,
    DuplicateOrder,
    UnknownOrder,
    IllegalTransition,
    RevisionOverflow,
    InvalidSnapshot,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for EngineError {}
