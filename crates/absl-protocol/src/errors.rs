//! Stable protocol encoding and validation error codes.

use core::fmt;

/// Failures returned while decoding or validating a canonical protocol record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    WrongLength,
    UnsupportedVersion,
    ZeroAmount,
    ZeroIdentifier,
    InvalidInvoiceWindow,
    InvalidProviderKeyEpoch,
    InvalidXOnlyPublicKey,
    InvalidCompressedPublicKey,
    InvalidSchnorrSignature,
    InvalidRecordChain,
    InvalidPoolBlock,
    InvalidOrderIntent,
    InvalidPoolRegistration,
    InvalidInvoiceBinding,
    ProviderIdentityMismatch,
    SequencerIdentityMismatch,
    TermsDigestMismatch,
    ReservationTermsMismatch,
    InvalidRefundScript,
    ReceiptTermsMismatch,
    PayerIdentityMismatch,
    InvalidDisputeRecord,
    InvalidPayerRegistration,
    RegistrarIdentityMismatch,
    InvalidFiatOffer,
    FiatOfferOrderMismatch,
    InvalidRecipientCommitment,
    InvalidRelayAccess,
    InvalidPayerBlock,
    InvalidLedgerHead,
    InvalidProviderRails,
    InvalidEvidence,
    InvalidSeal,
    InvalidProviderAdmission,
    InvalidCommitteeSeat,
    InvalidJudgeVote,
    InvalidJudgeDecision,
    InvalidSequencerFault,
    InvalidHandover,
    InvalidTakeover,
    InvalidBlockSignature,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::WrongLength => "record has a non-canonical length",
            Self::UnsupportedVersion => "record has an unsupported version tag",
            Self::ZeroAmount => "sats_amount must be greater than zero",
            Self::ZeroIdentifier => "a required identifier or commitment is all zero",
            Self::InvalidInvoiceWindow => {
                "invoice expiry must be after creation and within 10 minutes"
            }
            Self::InvalidProviderKeyEpoch => "provider_key_epoch must be greater than zero",
            Self::InvalidXOnlyPublicKey => "log_key_ref is not a valid x-only secp256k1 public key",
            Self::InvalidCompressedPublicKey => {
                "ln_payee_node_id is not a valid compressed secp256k1 public key"
            }
            Self::InvalidSchnorrSignature => "Schnorr signature is invalid",
            Self::InvalidRecordChain => "record does not extend the previous provider record",
            Self::InvalidPoolBlock => "pool block fields, ordering, or exposure totals are invalid",
            Self::InvalidOrderIntent => "order intent fields are invalid",
            Self::InvalidPoolRegistration => {
                "pool registration fields or collateral commitment are invalid"
            }
            Self::InvalidInvoiceBinding => "invoice binding does not match an accepted pool intent",
            Self::ProviderIdentityMismatch => "record was signed by a different provider identity",
            Self::SequencerIdentityMismatch => {
                "record was signed by a different sequencer identity"
            }
            Self::TermsDigestMismatch => "reservation does not match the expected order terms",
            Self::ReservationTermsMismatch => {
                "reservation chain, order, or amount does not match the terms record"
            }
            Self::InvalidRefundScript => "refund scriptPubKey has an invalid length",
            Self::ReceiptTermsMismatch => "payer receipt does not match the order terms",
            Self::PayerIdentityMismatch => "receipt was signed by a different payer identity",
            Self::InvalidDisputeRecord => {
                "dispute ballot fields, commitment, or signature are invalid"
            }
            Self::InvalidPayerRegistration => "payer registration fields or validity are invalid",
            Self::RegistrarIdentityMismatch => {
                "payer registration was admitted by a different registrar identity"
            }
            Self::InvalidFiatOffer => "fiat offer fields, window, or validity are invalid",
            Self::FiatOfferOrderMismatch => {
                "fiat offer does not match the accepted intent, terms, or invoice binding"
            }
            Self::InvalidRecipientCommitment => {
                "rail name, recipient identifier, salt, or commitment opening is invalid"
            }
            Self::InvalidProviderAdmission => {
                "provider admission is malformed, too long-lived, or not doubly signed"
            }
            Self::InvalidJudgeVote => "judge vote is malformed or not signed by its judge key",
            Self::InvalidSequencerFault => {
                "the two heads are not a proof that one sequencer key signed two records"
            }
            Self::InvalidBlockSignature => {
                "the key holder's signature on the pool block is malformed or invalid"
            }
            Self::InvalidTakeover => {
                "the takeover is not confirmed by enough of the pool's key holders for one of its standbys"
            }
            Self::InvalidHandover => {
                "the handover is not approved by enough of the pool's key holders for one new sequencer key"
            }
            Self::InvalidJudgeDecision => {
                "judging decision is malformed, not a majority, or not signed by its sequencer key"
            }
            Self::InvalidCommitteeSeat => {
                "committee seat is malformed, reuses a key across roles, or is not doubly signed"
            }
            Self::InvalidEvidence => {
                "evidence record is malformed or not signed by the party it names"
            }
            Self::InvalidSeal => {
                "sealed statement is malformed, not sealed to this key, or was changed"
            }
            Self::InvalidProviderRails => {
                "provider rails list is malformed, lists a rail twice or without a valid currency, or is not signed by its provider"
            }
            Self::InvalidLedgerHead => {
                "ledger head is malformed, not signed by its sequencer key, or its countersignature is invalid"
            }
            Self::InvalidPayerBlock => {
                "payer block record is malformed or not signed by its provider key"
            }
            Self::InvalidRelayAccess => {
                "relay access request is malformed, stale, or for a different order"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for ProtocolError {}
