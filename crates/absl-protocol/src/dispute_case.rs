//! Signed, append-only dispute-case event records.
//!
//! Private evidence is never carried in these records. `payload_commitment`
//! binds an encrypted evidence package or a canonical decision payload held
//! in the access-controlled case store. The record still reveals case/order
//! identifiers and actor keys, so it must not be published to public relays or
//! the public capacity ledger.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const DISPUTE_CASE_EVENT_V1_TAG: &[u8; 16] = b"ABSL-CASE-EVT/1\0";
pub const DISPUTE_CASE_EVENT_V1_LEN: usize = 385;

const ACTOR_SIGN_DOMAIN: &[u8] = b"ABSL/CASE-ACTION/1/sign\0";
const EVENT_SIGN_DOMAIN: &[u8] = b"ABSL/CASE-EVENT/1/sign\0";
const EVENT_HASH_DOMAIN: &[u8] = b"ABSL/CASE-EVENT/1/hash\0";

/// Case-service event kinds. Each case event commits to the private payload
/// separately; the event metadata remains visible to authorized case-service
/// participants and must not be copied to public infrastructure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DisputeCaseEventKind {
    Filed = 1,
    EvidenceSubmitted = 2,
    ProviderResponse = 3,
    CureProposed = 4,
    VotingOpened = 5,
    ProvisionalDecision = 6,
    AppealFiled = 7,
    FinalDecision = 8,
    PayoutPlanPublished = 9,
    PayoutConfirmed = 10,
    CannotProceed = 11,
    PayoutStuck = 12,
    ArbitrationResumed = 13,
    /// Outcome-specific kinds make the case state reconstructible from the
    /// private signed event stream without opening the evidence payload.
    ProvisionalDefault = 14,
    ProvisionalDismissal = 15,
    ProvisionalCure = 16,
    ProvisionalFrivolous = 17,
    FinalDefault = 18,
    FinalDismissal = 19,
    FinalCure = 20,
    FinalFrivolous = 21,
    AppealFinalDefault = 22,
    AppealFinalDismissal = 23,
    AppealFinalCure = 24,
    AppealFinalFrivolous = 25,
    QuietPeriodElapsed = 26,
    CommitteeSpendSigned = 27,
    PayoutBroadcast = 28,
}

impl TryFrom<u8> for DisputeCaseEventKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Filed),
            2 => Ok(Self::EvidenceSubmitted),
            3 => Ok(Self::ProviderResponse),
            4 => Ok(Self::CureProposed),
            5 => Ok(Self::VotingOpened),
            6 => Ok(Self::ProvisionalDecision),
            7 => Ok(Self::AppealFiled),
            8 => Ok(Self::FinalDecision),
            9 => Ok(Self::PayoutPlanPublished),
            10 => Ok(Self::PayoutConfirmed),
            11 => Ok(Self::CannotProceed),
            12 => Ok(Self::PayoutStuck),
            13 => Ok(Self::ArbitrationResumed),
            14 => Ok(Self::ProvisionalDefault),
            15 => Ok(Self::ProvisionalDismissal),
            16 => Ok(Self::ProvisionalCure),
            17 => Ok(Self::ProvisionalFrivolous),
            18 => Ok(Self::FinalDefault),
            19 => Ok(Self::FinalDismissal),
            20 => Ok(Self::FinalCure),
            21 => Ok(Self::FinalFrivolous),
            22 => Ok(Self::AppealFinalDefault),
            23 => Ok(Self::AppealFinalDismissal),
            24 => Ok(Self::AppealFinalCure),
            25 => Ok(Self::AppealFinalFrivolous),
            26 => Ok(Self::QuietPeriodElapsed),
            27 => Ok(Self::CommitteeSpendSigned),
            28 => Ok(Self::PayoutBroadcast),
            _ => Err(ProtocolError::InvalidDisputeRecord),
        }
    }
}

/// Authorization by the event's actor. The case service is responsible for
/// checking the actor's role and current-case authorization before appending.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeCaseActionV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub case_id: [u8; 32],
    pub order_id: [u8; 32],
    pub kind: DisputeCaseEventKind,
    pub actor_key: [u8; 32],
    pub payload_commitment: [u8; 32],
    pub actor_signature: [u8; 64],
}

impl DisputeCaseActionV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        case_id: [u8; 32],
        order_id: [u8; 32],
        kind: DisputeCaseEventKind,
        payload_commitment: [u8; 32],
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let mut action = Self {
            chain_genesis_hash,
            pool_id,
            case_id,
            order_id,
            kind,
            actor_key: XOnlyPublicKey::from_keypair(&keypair).0.serialize(),
            payload_commitment,
            actor_signature: [0; 64],
        };
        action.actor_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(action.actor_digest()?), &keypair)
            .serialize();
        action.verify()?;
        Ok(action)
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        let key = XOnlyPublicKey::from_slice(&self.actor_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.actor_signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature,
                &Message::from_digest(self.actor_digest()?),
                &key,
            )
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    fn validate_fields(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.case_id == [0; 32]
            || self.order_id == [0; 32]
            || self.payload_commitment == [0; 32]
            || XOnlyPublicKey::from_slice(&self.actor_key).is_err()
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        Ok(())
    }

    fn actor_digest(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate_fields()?;
        let mut hash = Sha256::new();
        hash.update(ACTOR_SIGN_DOMAIN);
        hash.update(DISPUTE_CASE_EVENT_V1_TAG);
        hash.update(self.chain_genesis_hash);
        hash.update(self.pool_id);
        hash.update(self.case_id);
        hash.update(self.order_id);
        hash.update([self.kind as u8]);
        hash.update(self.actor_key);
        hash.update(self.payload_commitment);
        Ok(hash.finalize().into())
    }

    fn unsigned_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.verify()?;
        let mut bytes = Vec::with_capacity(273);
        bytes.extend_from_slice(DISPUTE_CASE_EVENT_V1_TAG);
        bytes.extend_from_slice(&self.chain_genesis_hash);
        bytes.extend_from_slice(&self.pool_id);
        bytes.extend_from_slice(&self.case_id);
        bytes.extend_from_slice(&self.order_id);
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&self.actor_key);
        bytes.extend_from_slice(&self.payload_commitment);
        bytes.extend_from_slice(&self.actor_signature);
        Ok(bytes)
    }
}

/// Case-service append receipt. The actor signature authorizes the action;
/// the service signature binds sequence, append time, and predecessor hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDisputeCaseEventV1 {
    pub action: DisputeCaseActionV1,
    pub sequence: u64,
    pub appended_at: u64,
    pub previous_event_hash: [u8; 32],
    pub case_service_signature: [u8; 64],
}

impl SignedDisputeCaseEventV1 {
    pub fn append(
        action: DisputeCaseActionV1,
        sequence: u64,
        appended_at: u64,
        previous_event_hash: [u8; 32],
        service_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        action.verify()?;
        if sequence == 0 || appended_at == 0 || (sequence == 1) != (previous_event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        let mut event = Self {
            action,
            sequence,
            appended_at,
            previous_event_hash,
            case_service_signature: [0; 64],
        };
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, service_key);
        event.case_service_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(event.service_digest()?), &keypair)
            .serialize();
        Ok(event)
    }

    pub fn verify(&self, service_key: &[u8; 32]) -> Result<(), ProtocolError> {
        self.action.verify()?;
        if self.sequence == 0
            || self.appended_at == 0
            || (self.sequence == 1) != (self.previous_event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        let key = XOnlyPublicKey::from_slice(service_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.case_service_signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature,
                &Message::from_digest(self.service_digest()?),
                &key,
            )
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    fn service_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(EVENT_SIGN_DOMAIN);
        hash.update(self.action.unsigned_bytes()?);
        hash.update(self.sequence.to_be_bytes());
        hash.update(self.appended_at.to_be_bytes());
        hash.update(self.previous_event_hash);
        Ok(hash.finalize().into())
    }

    pub fn event_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let encoded = self.encode()?;
        let mut hash = Sha256::new();
        hash.update(EVENT_HASH_DOMAIN);
        hash.update(encoded);
        Ok(hash.finalize().into())
    }

    pub fn encode(&self) -> Result<[u8; DISPUTE_CASE_EVENT_V1_LEN], ProtocolError> {
        self.action.verify()?;
        let unsigned = self.action.unsigned_bytes()?;
        if self.sequence == 0
            || self.appended_at == 0
            || (self.sequence == 1) != (self.previous_event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        let mut bytes = Vec::with_capacity(DISPUTE_CASE_EVENT_V1_LEN);
        bytes.extend_from_slice(&unsigned);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.appended_at.to_be_bytes());
        bytes.extend_from_slice(&self.previous_event_hash);
        bytes.extend_from_slice(&self.case_service_signature);
        if bytes.len() != DISPUTE_CASE_EVENT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut out = [0; DISPUTE_CASE_EVENT_V1_LEN];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn decode(bytes: &[u8], service_key: &[u8; 32]) -> Result<Self, ProtocolError> {
        if bytes.len() != DISPUTE_CASE_EVENT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *DISPUTE_CASE_EVENT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let action = DisputeCaseActionV1 {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            case_id: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            kind: DisputeCaseEventKind::try_from(bytes[cursor])?,
            actor_key: {
                cursor += 1;
                take(bytes, &mut cursor)
            },
            payload_commitment: take(bytes, &mut cursor),
            actor_signature: take(bytes, &mut cursor),
        };
        let event = Self {
            action,
            sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            appended_at: u64::from_be_bytes(take(bytes, &mut cursor)),
            previous_event_hash: take(bytes, &mut cursor),
            case_service_signature: take(bytes, &mut cursor),
        };
        event.verify(service_key)?;
        Ok(event)
    }
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let out = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-size record was length checked");
    *cursor += N;
    out
}
