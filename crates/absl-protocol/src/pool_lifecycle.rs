//! Canonical actor-authorized, sequencer-appended order lifecycle events.
//!
//! Actor signatures authorize a status action. The sequencer signature binds
//! the accepted pool-block reference, append time, and per-pool event chain.
//! Neither signature proves fiat transfer or independent Lightning settlement.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const POOL_ORDER_ACTION_V1_TAG: &[u8; 16] = b"ABSL-OACTION/1\0\0";
pub const POOL_ORDER_ACTION_V1_LEN: usize = 265;
pub const POOL_LIFECYCLE_EVENT_V1_TAG: &[u8; 16] = b"ABSL-OEVENT/1\0\0\0";
pub const POOL_LIFECYCLE_EVENT_V1_LEN: usize = 377;
pub const PAID_APPEAL_WINDOW_SECONDS: u64 = 30 * 60;
/// How long after the accepting pool block a payer must wait before it may
/// appeal an order on which the provider has reported nothing. The sequencer
/// cannot see the private fiat offer, so it uses one public upper bound for
/// every order: the longest invoice lifetime (10 minutes) plus the longest
/// delivery class (45 minutes). A fast-class order therefore waits longer than its own
/// deadline before this path opens; that is the price of keeping the offer
/// private.
pub const SILENT_PROVIDER_APPEAL_DELAY_SECONDS: u64 =
    crate::terms::MAX_INVOICE_LIFETIME_SECONDS + 45 * 60;

/// Earliest sequencer time at which a payer may appeal an order whose
/// provider never reported `FIAT_PAID`.
pub const fn silent_provider_appeal_opens_at(accepted_block_committed_at: u64) -> u64 {
    accepted_block_committed_at.saturating_add(SILENT_PROVIDER_APPEAL_DELAY_SECONDS)
}

const ACTION_SIGN_DOMAIN: &[u8] = b"ABSL/OACTION/1/sign\0";
const EVENT_SIGN_DOMAIN: &[u8] = b"ABSL/OEVENT/1/sign\0";
const EVENT_HASH_DOMAIN: &[u8] = b"ABSL/OEVENT/1/hash\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PoolOrderActionKind {
    FiatPaid = 1,
    Appeal = 2,
    Release = 3,
}

impl TryFrom<u8> for PoolOrderActionKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::FiatPaid),
            2 => Ok(Self::Appeal),
            3 => Ok(Self::Release),
            _ => Err(ProtocolError::InvalidRecordChain),
        }
    }
}

/// A provider or payer's authorization for one order status action. The
/// sequencer adds its sequence, append time, and preceding event hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolOrderActionV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub accepted_block_sequence: u64,
    pub queue_sequence: u64,
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    pub request_commitment: [u8; 32],
    pub kind: PoolOrderActionKind,
    pub actor_key: [u8; 32],
    pub actor_signature: [u8; 64],
}

impl PoolOrderActionV1 {
    pub fn sign(
        chain_genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        accepted_block_sequence: u64,
        queue_sequence: u64,
        order_id: [u8; 32],
        sats_amount: u64,
        request_commitment: [u8; 32],
        kind: PoolOrderActionKind,
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        if kind == PoolOrderActionKind::Release {
            return Err(ProtocolError::InvalidRecordChain);
        }
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let actor_key = XOnlyPublicKey::from_keypair(&keypair).0.serialize();
        let mut action = Self {
            chain_genesis_hash,
            pool_id,
            accepted_block_sequence,
            queue_sequence,
            order_id,
            sats_amount,
            request_commitment,
            kind,
            actor_key,
            actor_signature: [0; 64],
        };
        let digest = action.actor_digest()?;
        action.actor_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize();
        action.validate_actor()?;
        Ok(action)
    }

    pub fn release_for(
        chain_genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        accepted_block_sequence: u64,
        queue_sequence: u64,
        order_id: [u8; 32],
        sats_amount: u64,
        request_commitment: [u8; 32],
    ) -> Self {
        Self {
            chain_genesis_hash,
            pool_id,
            accepted_block_sequence,
            queue_sequence,
            order_id,
            sats_amount,
            request_commitment,
            kind: PoolOrderActionKind::Release,
            actor_key: [0; 32],
            actor_signature: [0; 64],
        }
    }

    pub fn validate_actor(&self) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        if self.kind == PoolOrderActionKind::Release
            || XOnlyPublicKey::from_slice(&self.actor_key).is_err()
        {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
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
            || self.accepted_block_sequence == 0
            || self.queue_sequence == 0
            || self.order_id == [0; 32]
            || self.sats_amount == 0
            || self.request_commitment == [0; 32]
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    fn actor_digest(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate_fields()?;
        let mut hash = Sha256::new();
        hash.update(ACTION_SIGN_DOMAIN);
        hash.update(POOL_ORDER_ACTION_V1_TAG);
        hash.update(self.chain_genesis_hash);
        hash.update(self.pool_id);
        hash.update(self.accepted_block_sequence.to_be_bytes());
        hash.update(self.queue_sequence.to_be_bytes());
        hash.update(self.order_id);
        hash.update(self.sats_amount.to_be_bytes());
        hash.update(self.request_commitment);
        hash.update([self.kind as u8]);
        hash.update(self.actor_key);
        Ok(hash.finalize().into())
    }

    fn append_to(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(POOL_ORDER_ACTION_V1_TAG);
        bytes.extend_from_slice(&self.chain_genesis_hash);
        bytes.extend_from_slice(&self.pool_id);
        bytes.extend_from_slice(&self.accepted_block_sequence.to_be_bytes());
        bytes.extend_from_slice(&self.queue_sequence.to_be_bytes());
        bytes.extend_from_slice(&self.order_id);
        bytes.extend_from_slice(&self.sats_amount.to_be_bytes());
        bytes.extend_from_slice(&self.request_commitment);
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&self.actor_key);
        bytes.extend_from_slice(&self.actor_signature);
    }

    pub fn encode(&self) -> Result<[u8; POOL_ORDER_ACTION_V1_LEN], ProtocolError> {
        match self.kind {
            PoolOrderActionKind::Release => return Err(ProtocolError::InvalidRecordChain),
            PoolOrderActionKind::FiatPaid | PoolOrderActionKind::Appeal => self.validate_actor()?,
        }
        let mut bytes = [0; POOL_ORDER_ACTION_V1_LEN];
        let mut encoded = Vec::with_capacity(POOL_ORDER_ACTION_V1_LEN);
        self.append_to(&mut encoded);
        if encoded.len() != bytes.len() {
            return Err(ProtocolError::WrongLength);
        }
        bytes.copy_from_slice(&encoded);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != POOL_ORDER_ACTION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *POOL_ORDER_ACTION_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let action = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            accepted_block_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            queue_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            order_id: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            request_commitment: take(bytes, &mut cursor),
            kind: PoolOrderActionKind::try_from(bytes[cursor])?,
            actor_key: {
                cursor += 1;
                take(bytes, &mut cursor)
            },
            actor_signature: take(bytes, &mut cursor),
        };
        action.validate_actor()?;
        Ok(action)
    }
}

/// Sequencer-appended event. For FiatPaid and Appeal, `action` contains the
/// actor's signature. Release is sequencer-authorized and has no actor key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolLifecycleEventV1 {
    pub action: PoolOrderActionV1,
    pub event_sequence: u64,
    pub previous_event_hash: [u8; 32],
    pub appended_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPoolLifecycleEventV1 {
    pub record: PoolLifecycleEventV1,
    pub sequencer_signature: [u8; 64],
}

impl PoolLifecycleEventV1 {
    fn unsigned_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.action.validate_fields()?;
        match self.action.kind {
            PoolOrderActionKind::Release => {
                if self.action.actor_key != [0; 32] || self.action.actor_signature != [0; 64] {
                    return Err(ProtocolError::InvalidRecordChain);
                }
            }
            PoolOrderActionKind::FiatPaid | PoolOrderActionKind::Appeal => {
                self.action.validate_actor()?;
            }
        }
        if self.event_sequence == 0
            || self.appended_at == 0
            || (self.event_sequence == 1) != (self.previous_event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        let mut bytes = Vec::with_capacity(POOL_LIFECYCLE_EVENT_V1_LEN - 64);
        bytes.extend_from_slice(POOL_LIFECYCLE_EVENT_V1_TAG);
        bytes.extend_from_slice(&self.action.chain_genesis_hash);
        bytes.extend_from_slice(&self.action.pool_id);
        bytes.extend_from_slice(&self.action.accepted_block_sequence.to_be_bytes());
        bytes.extend_from_slice(&self.action.queue_sequence.to_be_bytes());
        bytes.extend_from_slice(&self.action.order_id);
        bytes.extend_from_slice(&self.action.sats_amount.to_be_bytes());
        bytes.extend_from_slice(&self.action.request_commitment);
        bytes.extend_from_slice(&self.event_sequence.to_be_bytes());
        bytes.extend_from_slice(&self.previous_event_hash);
        bytes.push(self.action.kind as u8);
        bytes.extend_from_slice(&self.action.actor_key);
        bytes.extend_from_slice(&self.appended_at.to_be_bytes());
        bytes.extend_from_slice(&self.action.actor_signature);
        debug_assert_eq!(bytes.len(), POOL_LIFECYCLE_EVENT_V1_LEN - 64);
        Ok(bytes)
    }
}

impl SignedPoolLifecycleEventV1 {
    pub fn sign(
        action: PoolOrderActionV1,
        event_sequence: u64,
        previous_event_hash: [u8; 32],
        appended_at: u64,
        sequencer_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        match action.kind {
            PoolOrderActionKind::Release => {
                if action.actor_key != [0; 32] || action.actor_signature != [0; 64] {
                    return Err(ProtocolError::InvalidRecordChain);
                }
                action.validate_fields()?;
            }
            PoolOrderActionKind::FiatPaid | PoolOrderActionKind::Appeal => {
                action.validate_actor()?;
            }
        }
        let record = PoolLifecycleEventV1 {
            action,
            event_sequence,
            previous_event_hash,
            appended_at,
        };
        let mut signed = Self {
            record,
            sequencer_signature: [0; 64],
        };
        let digest = signed.signing_digest()?;
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, sequencer_secret);
        signed.sequencer_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize();
        Ok(signed)
    }

    pub fn verify(&self, expected_sequencer_key: &[u8; 32]) -> Result<(), ProtocolError> {
        match self.record.action.kind {
            PoolOrderActionKind::Release => {
                if self.record.action.actor_key != [0; 32]
                    || self.record.action.actor_signature != [0; 64]
                {
                    return Err(ProtocolError::InvalidRecordChain);
                }
                self.record.action.validate_fields()?;
            }
            PoolOrderActionKind::FiatPaid | PoolOrderActionKind::Appeal => {
                self.record.action.validate_actor()?;
            }
        }
        let key = XOnlyPublicKey::from_slice(expected_sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.sequencer_signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature,
                &Message::from_digest(self.signing_digest()?),
                &key,
            )
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn event_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let encoded = self.encode()?;
        let mut hash = Sha256::new();
        hash.update(EVENT_HASH_DOMAIN);
        hash.update(encoded);
        Ok(hash.finalize().into())
    }

    fn signing_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(EVENT_SIGN_DOMAIN);
        hash.update(self.record.unsigned_bytes()?);
        Ok(hash.finalize().into())
    }

    pub fn encode(&self) -> Result<[u8; POOL_LIFECYCLE_EVENT_V1_LEN], ProtocolError> {
        let unsigned = self.record.unsigned_bytes()?;
        let mut bytes = [0; POOL_LIFECYCLE_EVENT_V1_LEN];
        bytes[..unsigned.len()].copy_from_slice(&unsigned);
        bytes[unsigned.len()..].copy_from_slice(&self.sequencer_signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], expected_sequencer_key: &[u8; 32]) -> Result<Self, ProtocolError> {
        if bytes.len() != POOL_LIFECYCLE_EVENT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *POOL_LIFECYCLE_EVENT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let chain_genesis_hash = take(bytes, &mut cursor);
        let pool_id = take(bytes, &mut cursor);
        let accepted_block_sequence = u64::from_be_bytes(take(bytes, &mut cursor));
        let queue_sequence = u64::from_be_bytes(take(bytes, &mut cursor));
        let order_id = take(bytes, &mut cursor);
        let sats_amount = u64::from_be_bytes(take(bytes, &mut cursor));
        let request_commitment = take(bytes, &mut cursor);
        let event_sequence = u64::from_be_bytes(take(bytes, &mut cursor));
        let previous_event_hash = take(bytes, &mut cursor);
        let kind = PoolOrderActionKind::try_from(bytes[cursor])?;
        cursor += 1;
        let actor_key = take(bytes, &mut cursor);
        let appended_at = u64::from_be_bytes(take(bytes, &mut cursor));
        let actor_signature = take(bytes, &mut cursor);
        let sequencer_signature = take(bytes, &mut cursor);
        let signed = Self {
            record: PoolLifecycleEventV1 {
                action: PoolOrderActionV1 {
                    chain_genesis_hash,
                    pool_id,
                    accepted_block_sequence,
                    queue_sequence,
                    order_id,
                    sats_amount,
                    request_commitment,
                    kind,
                    actor_key,
                    actor_signature,
                },
                event_sequence,
                previous_event_hash,
                appended_at,
            },
            sequencer_signature,
        };
        signed.verify(expected_sequencer_key)?;
        Ok(signed)
    }
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let value = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-width fields are bounded by checked record length");
    *cursor += N;
    value
}
