//! Fail-closed authorization boundary for the private Block 6 case journal.
//!
//! The journal validates signatures, append order, and coarse state transitions.
//! This service adds the missing boundary between an HTTP/API caller and that
//! journal: every event must be authorized for its case role, and the caller
//! must provide a trusted semantic check (order binding, deadline, ballot
//! finality, or Bitcoin observation) before the service signs an append receipt.
//! Implementations of `CaseTrust` are security-critical and must use the
//! authoritative order, roster, clock, and ballot sources; caller-supplied role
//! labels are deliberately not accepted.

use absl_protocol::{
    dispute_case::{DisputeCaseActionV1, DisputeCaseEventKind, SignedDisputeCaseEventV1},
    errors::ProtocolError,
};
use secp256k1::SecretKey;

use crate::case_store::{CaseAppendResult, CaseStoreError, SqliteCaseJournal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseRole {
    Claimant,
    Provider,
    CaseCoordinator,
    VerifiedJury,
    Governance,
    BitcoinObserver,
}

#[derive(Debug)]
pub enum CaseServiceError {
    Journal(CaseStoreError),
    Protocol(ProtocolError),
    Unauthorized,
    InvalidCaseSemantics,
    TimestampNotMonotonic,
}

impl std::fmt::Display for CaseServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Journal(error) => write!(f, "{error}"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::Unauthorized => f.write_str("actor is not authorized for this case event"),
            Self::InvalidCaseSemantics => {
                f.write_str("trusted case, order, deadline, or decision check failed")
            }
            Self::TimestampNotMonotonic => {
                f.write_str("case service time must advance beyond the previous event")
            }
        }
    }
}

impl std::error::Error for CaseServiceError {}

impl From<CaseStoreError> for CaseServiceError {
    fn from(value: CaseStoreError) -> Self {
        Self::Journal(value)
    }
}

impl From<ProtocolError> for CaseServiceError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Trusted source of case roles and event-specific facts.
///
/// `verify_event` must fail closed. For `Filed`, it verifies that the exact
/// order is accepted, paid, eligible for a claim, and not already terminal.
/// For decision events, it verifies the frozen panel, signed commit/reveal
/// records, computed tally, and applicable finality clock. For payout events,
/// it verifies the required Block 7 authorization or chain observation.
pub trait CaseTrust: Send + Sync {
    /// Return the service's authoritative current time (for example, from the
    /// configured monotonic/witnessed clock). The HTTP caller cannot supply it.
    fn now(&self) -> Result<u64, CaseServiceError>;

    fn role_for(
        &self,
        actor_key: &[u8; 32],
        case_id: &[u8; 32],
        order_id: &[u8; 32],
        at: u64,
    ) -> Result<CaseRole, CaseServiceError>;

    fn verify_event(
        &self,
        action: &DisputeCaseActionV1,
        prior_events: &[SignedDisputeCaseEventV1],
        at: u64,
    ) -> Result<(), CaseServiceError>;
}

/// Authenticated append facade. Keep the underlying journal private to the
/// service in production so API handlers cannot bypass role and semantic
/// checks by calling `SqliteCaseJournal::append` directly.
pub struct CaseService<T: CaseTrust> {
    journal: SqliteCaseJournal,
    service_key: SecretKey,
    trust: T,
}

impl<T: CaseTrust> CaseService<T> {
    pub fn new(journal: SqliteCaseJournal, service_key: SecretKey, trust: T) -> Self {
        Self {
            journal,
            service_key,
            trust,
        }
    }

    /// Verify actor signature, case role, and trusted event semantics, then
    /// append an ABSL-signed receipt. Time comes from `CaseTrust::now`, never
    /// from a client-supplied timestamp.
    pub fn append(
        &self,
        action: DisputeCaseActionV1,
    ) -> Result<CaseAppendResult, CaseServiceError> {
        action.verify()?;
        let at = self.trust.now()?;
        if at == 0 {
            return Err(CaseServiceError::InvalidCaseSemantics);
        }

        let prior = self.journal.replay(action.case_id)?;
        if let Some(last) = prior.last() {
            if at <= last.appended_at {
                return Err(CaseServiceError::TimestampNotMonotonic);
            }
            if last.action.order_id != action.order_id
                || last.action.chain_genesis_hash != action.chain_genesis_hash
                || last.action.pool_id != action.pool_id
            {
                return Err(CaseServiceError::InvalidCaseSemantics);
            }
        }

        let role = self
            .trust
            .role_for(&action.actor_key, &action.case_id, &action.order_id, at)?;
        if !role_may_emit(role, action.kind) {
            return Err(CaseServiceError::Unauthorized);
        }
        self.trust.verify_event(&action, &prior, at)?;

        let sequence = prior.last().map_or(Ok(1), |last| {
            last.sequence
                .checked_add(1)
                .ok_or(CaseServiceError::InvalidCaseSemantics)
        })?;
        let previous_hash = prior
            .last()
            .map(SignedDisputeCaseEventV1::event_hash)
            .transpose()?
            .unwrap_or([0; 32]);
        let event = SignedDisputeCaseEventV1::append(
            action,
            sequence,
            at,
            previous_hash,
            &self.service_key,
        )?;
        Ok(self.journal.append(&event)?)
    }

    pub fn replay(
        &self,
        case_id: [u8; 32],
    ) -> Result<Vec<SignedDisputeCaseEventV1>, CaseServiceError> {
        Ok(self.journal.replay(case_id)?)
    }
}

fn role_may_emit(role: CaseRole, kind: DisputeCaseEventKind) -> bool {
    use DisputeCaseEventKind as K;
    match kind {
        K::Filed => role == CaseRole::Claimant,
        K::EvidenceSubmitted => matches!(role, CaseRole::Claimant | CaseRole::Provider),
        K::ProviderResponse | K::CureProposed => role == CaseRole::Provider,
        K::VotingOpened | K::CannotProceed => role == CaseRole::CaseCoordinator,
        K::ProvisionalDefault
        | K::ProvisionalDismissal
        | K::ProvisionalCure
        | K::ProvisionalFrivolous
        | K::FinalDefault
        | K::FinalDismissal
        | K::FinalCure
        | K::FinalFrivolous
        | K::AppealFinalDefault
        | K::AppealFinalDismissal
        | K::AppealFinalCure
        | K::AppealFinalFrivolous => role == CaseRole::VerifiedJury,
        K::AppealFiled => matches!(role, CaseRole::Claimant | CaseRole::Provider),
        K::ArbitrationResumed => role == CaseRole::Governance,
        K::PayoutPlanPublished
        | K::QuietPeriodElapsed
        | K::CommitteeSpendSigned
        | K::PayoutBroadcast
        | K::PayoutConfirmed
        | K::PayoutStuck => role == CaseRole::BitcoinObserver,
        // Ambiguous legacy tags have no authority in the new case service.
        K::ProvisionalDecision | K::FinalDecision => false,
    }
}
